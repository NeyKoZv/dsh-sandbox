/**
 * Host half of dsh-linux-fs-acl.
 *
 * Replaces the built-in `sandbox` provider on Linux with a bubblewrap profile
 * that mounts ONLY the session workspace and the folders this conversation
 * allowlisted, then denies the harness's own file tools outside the same set.
 * The per-session grants live in `$DSH_PROFILE_DIR/linux-fs-acl.json`.
 *
 * @module dsh-linux-fs-acl
 */

import { spawnSync } from 'node:child_process'
import { AsyncLocalStorage } from 'node:async_hooks'
import {
  accessSync, constants, lstatSync, mkdirSync, readdirSync, readFileSync, readlinkSync, realpathSync,
  renameSync, writeFileSync,
} from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { buildBwrapArgs, coded, isUnder, systemDirs, systemMounts, validateRoot } from './profile.js'

/** Tools whose file access happens inside the harness process, outside bwrap. */
const READ_TOOLS = new Set(['read', 'read_image', 'grep', 'glob'])
/** Tools that mutate through the harness fs service; they need the same write grants. */
const WRITE_TOOLS = new Set(['write', 'edit'])
/** Credential-bearing home folders: global grants skip them, the sandbox masks them. */
const SENSITIVE_HOME_DIRS = [
  '.ssh', '.gnupg', '.aws', '.kube', '.docker', '.config', '.local', '.mozilla',
  '.copilot', '.vscode-server', '.vscode-remote-containers', '.password-store',
  '.azure', '.dsh',
]
/** Pending requests kept per session; the panel is a prompt, not a queue. */
const MAX_REQUESTS = 20
/** Sessions kept in the store; the oldest are dropped when the profile grows. */
const MAX_SESSIONS = 100
/** Roots whose mount would expose the host namespace, read or write. */
const NAMESPACE_ROOTS = ['/proc', '/sys', '/dev', '/run']
/** System roots that are readable anyway but must never become writable through a grant. */
const WRITE_REFUSED_ROOTS = ['/etc', '/usr', '/bin', '/sbin', '/lib', '/lib64', '/boot']
/** Store key holding grants that apply to every session. */
export const GLOBAL_SCOPE = '__global__'
/** The bulk preset still leaves out /mnt (explicitly requested) and /tmp (private tmpfs); everything else is fair game. */
const PRESET_SKIP_ROOTS = new Set(['/mnt', '/tmp'])

/**
 * Absolute real target of `path`, including paths that do not exist yet: the
 * deepest existing ancestor is realpath'd and the missing tail re-joined.
 *
 * A dangling symlink still points somewhere, so it is followed textually
 * (with a hop cap) instead of being treated as a plain name.
 */
export function canonicalTarget(path) {
  const absolute = resolve(path)
  let current = absolute
  const missing = []
  let hops = 0
  for (;;) {
    try {
      const real = realpathSync(current)
      return missing.length === 0 ? real : join(real, ...missing.reverse())
    } catch {
      try {
        const link = readlinkSync(current)
        if (++hops > 40) return absolute
        current = resolve(dirname(current), link)
        continue
      } catch {
        // Not a symlink (or unreadable): walk up to the nearest existing ancestor.
      }
    }
    const parent = dirname(current)
    if (parent === current) return absolute
    missing.push(basename(current))
    current = parent
  }
}

/**
 * The folder a grant should name for `target`: the target itself when it is a
 * directory, otherwise its nearest existing ancestor.
 * @returns canonical directory, or undefined when nothing exists above it.
 */
export function requestRoot(target) {
  let current = resolve(target)
  for (;;) {
    try {
      if (lstatSync(current).isDirectory()) return current
    } catch {
      // Keep walking up: the target may not exist yet.
    }
    const parent = dirname(current)
    if (parent === current) return undefined
    current = parent
  }
}

/** Whether `path` falls under any root. Roots are stored canonical, never re-resolved here. */
export function allows(path, roots) {
  return roots.some(root => isUnder(path, root))
}

/** Whether `root` names a credential-bearing folder under the user's home. */
export function sensitiveHomeRoot(root) {
  const home = canonicalTarget(homedir())
  return SENSITIVE_HOME_DIRS.some(name => isUnder(root, join(home, name)))
}

/**
 * Roots a read tool may open: the workspace, the policy's extra roots, this
 * session's grants, and the read-only system mounts the sandbox itself exposes
 * (so a shell and the file tools finally see the same paths).
 */
export function readRootsFor(options) {
  const {
    workspaceRoot, additionalWritableRoots = [], readRoots = [], writeRoots = [],
    profileRoot, allowProfile = false,
  } = options
  const roots = [workspaceRoot, ...additionalWritableRoots, ...readRoots, ...writeRoots, ...systemDirs()]
    .filter(root => typeof root === 'string' && root.length > 0)
  if (allowProfile && typeof profileRoot === 'string' && profileRoot.length > 0
    && !roots.includes(profileRoot)) roots.push(profileRoot)
  return roots
}

/** The path argument of a file tool, before resolution. */
export function fileToolTarget(name, args) {
  if (name === 'grep' || name === 'glob') {
    return typeof args?.path === 'string' ? args.path : undefined
  }
  return typeof args?.file_path === 'string' ? args.file_path : undefined
}

/** The profile directory the running server booted, when the host exposes it. */
let runtimeProfileDirectory

/** Directory holding the grant store: the live profile first, then the environment. */
function profileDirectory() {
  if (typeof runtimeProfileDirectory === 'string' && runtimeProfileDirectory.length > 0) {
    return runtimeProfileDirectory
  }
  const profile = process.env.DSH_PROFILE_DIR
  if (typeof profile === 'string' && profile.length > 0) return profile
  const home = process.env.DSH_HOME
  if (typeof home === 'string' && home.length > 0) {
    return join(home, 'profiles', process.env.DSH_PROFILE ?? 'web')
  }
  return join(homedir(), '.dsh')
}

/**
 * Refuse grants that would silence the sandbox or expose more than the user can
 * reason about.
 * @param directory - canonical grant path.
 * @param access - `read` or `write`; writes get the stricter set.
 * @returns a message when the folder must not be granted, `undefined` otherwise.
 */
export function grantProblem(directory, access = 'read') {
  if (directory === '/') {
    return access === 'write'
      ? 'linux-fs-acl: refusing write access to / (grant a subfolder instead)'
      : undefined
  }
  const profile = canonicalTarget(profileDirectory())
  // The profile is the one folder that always stays protected. A grant that
  // merely contains it (/, the home, ~/.dsh) is fine: the sandbox masks or
  // read-only-binds the profile itself. The profile-read toggle is the only way in.
  if (isUnder(directory, profile)) {
    return 'linux-fs-acl: refusing to grant a folder inside the DSH profile; use the profile-read toggle'
  }
  for (const root of NAMESPACE_ROOTS) {
    if (isUnder(directory, root)) {
      return `linux-fs-acl: refusing to grant ${root}: it would expose the host namespace`
    }
  }
  if (access === 'write') {
    for (const root of WRITE_REFUSED_ROOTS) {
      if (isUnder(directory, root)) return `linux-fs-acl: refusing write access to ${root}`
    }
  }
  return undefined
}

/** Whether the current user can traverse (and optionally write) a directory. */
function canUse(directory, write) {
  try {
    accessSync(directory, constants.R_OK | constants.X_OK)
    if (write) accessSync(directory, constants.W_OK | constants.X_OK)
    return true
  } catch {
    return false
  }
}

/**
 * Roots for the one-time "everything on this VM" global preset.
 *
 * The only forced exclusion is the DSH profile (toggled separately) and the
 * explicitly excluded /mnt. Credentials, toolchains, the DSH install and /tmp
 * are all included if they exist and are readable; write is added where the
 * guard and the filesystem permissions allow it.
 * @returns `{ dir, write }` entries.
 */
export function presetRoots() {
  const profile = canonicalTarget(profileDirectory())
  const home = canonicalTarget(homedir())
  const roots = []
  const add = (dir, allowWrite) => {
    if (roots.some(root => root.dir === dir)) return
    if (PRESET_SKIP_ROOTS.has(dir) || isUnder(dir, '/mnt')) return
    if (isUnder(dir, profile)) return
    // Credentials are per-conversation only; the bulk preset never adds them.
    if (sensitiveHomeRoot(dir)) return
    if (!validateRoot(dir, { optional: true })) return
    if (grantProblem(dir, 'read') !== undefined) return
    if (!canUse(dir, false)) return
    roots.push({
      dir,
      write: allowWrite && grantProblem(dir, 'write') === undefined && canUse(dir, true),
    })
  }
  let top = []
  try {
    top = readdirSync('/')
  } catch {
    // The preset is optional; keep whatever else can be read.
  }
  for (const name of top) {
    if (name === 'home' || name === 'mnt') continue
    add(join('/', name), true)
  }
  let entries = []
  try {
    entries = readdirSync(home)
  } catch {
    // No home directory: the system roots are all there is.
  }
  for (const name of entries) {
    add(join(home, name), true)
  }
  return roots
}

/**
 * Existing credential dirs under the home. The sandbox masks every one the
 * current session did not explicitly grant; a global `/` or home grant cannot
 * expose them.
 * @returns canonical directory paths.
 */
export function protectedRoots() {
  const home = canonicalTarget(homedir())
  const roots = SENSITIVE_HOME_DIRS.map(name => join(home, name))
    .filter(dir => validateRoot(dir, { optional: true }))
  // The per-user runtime dir is where the SSH keyring/agent sockets live.
  if (validateRoot('/run/user', { optional: true })) roots.push('/run/user')
  return roots
}

/**
 * Pure access decision for one file-tool call.
 *
 * Reads allow the workspace, read grants, write grants and the policy's extra
 * writable roots. Writes allow the workspace, the policy's roots and write
 * grants only — and are refused outright in read-only mode.
 * @returns `{ allow, target, reason? }`.
 */
export function decideFileAccess(options) {
  const {
    name, target, base, workspaceRoot, mode,
    readRoots = [], writeRoots = [], additionalWritableRoots = [],
    profileRoot, allowProfile = false, protectedRoots = [], allowProtected = [],
  } = options
  const write = WRITE_TOOLS.has(name)
  const wanted = typeof target === 'string' && target.trim().length > 0 ? target : base
  const absolute = canonicalTarget(resolve(base, wanted))
  if (write && mode === 'read-only') {
    return { allow: false, target: absolute, reason: 'linux-fs-acl: this conversation is read-only' }
  }
  if (profileRoot !== undefined && isUnder(absolute, profileRoot)) {
    if (write || !allowProfile) {
      return { allow: false, target: absolute, reason: 'linux-fs-acl: the DSH profile is not enabled for this conversation' }
    }
  } else {
    if (profileRoot !== undefined && !allowProfile && (name === 'grep' || name === 'glob')
      && isUnder(profileRoot, absolute)) {
      return {
        allow: false,
        target: absolute,
        reason: 'linux-fs-acl: this search root contains the DSH profile; use a narrower path or enable profile read for this conversation',
      }
    }
    for (const root of protectedRoots) {
      if (allowProtected.includes(root)) continue
      if (isUnder(absolute, root)) {
        return { allow: false, target: absolute, reason: `linux-fs-acl: ${root} is a credential folder; grant it to this conversation explicitly` }
      }
      if ((name === 'grep' || name === 'glob') && isUnder(root, absolute)) {
        return { allow: false, target: absolute, reason: `linux-fs-acl: this search root contains a credential folder (${root}); grant it to this conversation or use a narrower path` }
      }
    }
  }
  const roots = write
    ? [workspaceRoot, ...additionalWritableRoots, ...writeRoots]
      .filter(root => typeof root === 'string' && root.length > 0)
    : readRootsFor({ workspaceRoot, additionalWritableRoots, readRoots, writeRoots, profileRoot, allowProfile })
  if (allows(absolute, roots)) return { allow: true, target: absolute }
  return {
    allow: false,
    target: absolute,
    reason: `linux-fs-acl: ${absolute} is outside this conversation's allowed folders`,
  }
}

/** Durable per-session grants. */
export class GrantStore {
  constructor() {
    this.dir = profileDirectory()
    this.file = join(this.dir, 'linux-fs-acl.json')
    this.saveError = null
    this.loadError = null
    this.data = this.load()
  }

  load() {
    try {
      const parsed = JSON.parse(readFileSync(this.file, 'utf8'))
      return parsed !== null && typeof parsed === 'object' ? parsed : {}
    } catch (error) {
      if (error?.code !== 'ENOENT') this.loadError = error instanceof Error ? error.message : String(error)
      return {}
    }
  }

  /** Keep the newest sessions only; the store is per profile, not per conversation. */
  prune() {
    const ids = Object.keys(this.data).filter(id => id !== GLOBAL_SCOPE)
    if (ids.length <= MAX_SESSIONS) return
    ids.sort((a, b) => (this.data[a]?.updatedAt ?? 0) - (this.data[b]?.updatedAt ?? 0))
    for (const id of ids.slice(0, ids.length - MAX_SESSIONS)) delete this.data[id]
  }

  save() {
    try {
      mkdirSync(this.dir, { recursive: true })
      this.prune()
      const temporary = `${this.file}.tmp`
      writeFileSync(temporary, JSON.stringify(this.data, null, 2))
      renameSync(temporary, this.file)
      this.saveError = null
      this.loadError = null
      return true
    } catch (error) {
      this.saveError = error instanceof Error ? error.message : String(error)
      return false
    }
  }

  /** Mutable session record, created on demand. */
  entry(sessionId) {
    const existing = this.data[sessionId]
    return existing !== null && typeof existing === 'object' ? existing : (this.data[sessionId] = {})
  }

  of(sessionId) {
    const entry = sessionId === undefined ? undefined : this.data[sessionId]
    const list = value => (Array.isArray(value) ? value.filter(item => typeof item === 'string') : [])
    return { read: list(entry?.read), write: list(entry?.write) }
  }

  /** Whether this conversation may use SSH (network + forwarded agent). */
  sshOf(sessionId) {
    const entry = sessionId === undefined ? undefined : this.data[sessionId]
    return entry !== null && typeof entry === 'object' && entry.ssh === true
  }

  setSsh(sessionId, value) {
    const entry = this.entry(sessionId)
    this.data[sessionId] = { ...entry, ssh: value === true, updatedAt: Date.now() }
    this.save()
  }

  set(sessionId, grants) {
    const entry = this.entry(sessionId)
    this.data[sessionId] = { ...entry, read: grants.read, write: grants.write, updatedAt: Date.now() }
    this.save()
  }

  /** Pending access requests, oldest first. */
  requestsOf(sessionId) {
    const entry = this.data[sessionId]
    const list = entry !== null && typeof entry === 'object' && Array.isArray(entry.requests)
      ? entry.requests
      : []
    return list
      .filter(item => item !== null && typeof item === 'object' && typeof item.path === 'string')
      .map(item => ({
        path: item.path,
        requested: typeof item.requested === 'string' ? item.requested : item.path,
        access: item.access === 'write' ? 'write' : 'read',
      }))
  }

  /** Folders whose request the user denied; the agent is not asked again. */
  deniedOf(sessionId) {
    const entry = this.data[sessionId]
    const list = entry !== null && typeof entry === 'object' && Array.isArray(entry.denied) ? entry.denied : []
    return list.filter(item => typeof item === 'string')
  }

  /**
   * Record one request; the same folder updates its access instead of
   * repeating, and a denied folder is not requested again.
   * @returns whether the request was recorded.
   */
  addRequest(sessionId, request) {
    if (this.deniedOf(sessionId).includes(request.path)) return false
    const entry = this.entry(sessionId)
    const list = Array.isArray(entry.requests) ? entry.requests : (entry.requests = [])
    const requested = typeof request.requested === 'string' ? request.requested : request.path
    const existing = list.find(item => item?.path === request.path)
    if (existing === undefined) list.push({ path: request.path, requested, access: request.access })
    else {
      existing.access = request.access
      existing.requested = requested
    }
    // ponytail: a flat cap, not a queue with priorities; revisit if requests ever matter in bulk.
    if (list.length > MAX_REQUESTS) list.splice(0, list.length - MAX_REQUESTS)
    entry.updatedAt = Date.now()
    this.save()
    return true
  }

  /** Forget one request (approved or satisfied by a manual grant). */
  dropRequest(sessionId, path) {
    const entry = this.data[sessionId]
    if (entry === null || typeof entry !== 'object' || !Array.isArray(entry.requests)) return
    const next = entry.requests.filter(item => item?.path !== path)
    if (next.length === entry.requests.length) return
    entry.requests = next
    entry.updatedAt = Date.now()
    this.save()
  }

  /** Deny one request and remember the folder so the agent does not re-ask. */
  denyRequest(sessionId, path) {
    const entry = this.entry(sessionId)
    if (Array.isArray(entry.requests)) entry.requests = entry.requests.filter(item => item?.path !== path)
    const denied = Array.isArray(entry.denied) ? entry.denied : (entry.denied = [])
    if (!denied.includes(path)) denied.push(path)
    if (denied.length > MAX_REQUESTS) denied.splice(0, denied.length - MAX_REQUESTS)
    entry.updatedAt = Date.now()
    this.save()
  }

  /** Allow the agent to ask again about a folder the user previously denied. */
  clearDenied(sessionId, path) {
    const entry = this.data[sessionId]
    if (entry === null || typeof entry !== 'object' || !Array.isArray(entry.denied)) return
    const next = entry.denied.filter(item => item !== path)
    if (next.length === entry.denied.length) return
    entry.denied = next
    entry.updatedAt = Date.now()
    this.save()
  }
}

/** Whether this DSH exposes the per-session writable-root hook the fs tools read. */
export function supportsWriteGrants(ctx) {
  try {
    return typeof ctx.get('sandboxPolicy')?.registerWritableRoot === 'function'
  } catch {
    return false
  }
}

/** Register one write grant with the policy so fs tools honor it too. */
function ensureWriteRegistration(ctx, registered, session, sessionId, directory) {
  if (session === undefined) return
  if (!validateRoot(directory, { optional: true })) return
  const key = `${sessionId}\u0000${directory}`
  if (registered.has(key)) return
  const policy = ctx.get('sandboxPolicy')
  if (typeof policy?.registerWritableRoot !== 'function') return
  try {
    const dispose = policy.registerWritableRoot(session, directory)
    if (typeof dispose === 'function') registered.set(key, dispose)
  } catch {
    // Registration is a nicety for fs tools; the bwrap profile still enforces.
  }
}

/** JSON response. */
function json(payload, status = 200) {
  return new Response(JSON.stringify(payload), { status, headers: { 'content-type': 'application/json' } })
}

/** Read one folder-selection request's body. */
async function readPayload(request) {
  if (request.headers.get('content-type')?.split(';', 1)[0]?.trim().toLowerCase() !== 'application/json') {
    throw coded('content-type must be application/json', 'BAD_REQUEST')
  }
  try {
    return await request.json()
  } catch {
    throw coded('body is not JSON', 'BAD_REQUEST')
  }
}

export default {
  name: 'dsh-linux-fs-acl',
  inject: ['sandbox'],

  apply(ctx) {
    const profileContext = ctx.get('profileContext')
    if (typeof profileContext?.dir === 'string' && profileContext.dir.length > 0) {
      runtimeProfileDirectory = profileContext.dir
    }
    const store = new GrantStore()
    // One-time global default: every readable VM folder, read-only. The panel's
    // "Add all (read + write)" adds the writable subset when the user asks for it.
    // An existing __global__ entry (seeded, edited or emptied) is left alone.
    if (process.env.DSH_LINUX_FS_ACL_NO_PRESET !== '1' && store.data[GLOBAL_SCOPE] === undefined) {
      try {
        const roots = presetRoots()
        store.data[GLOBAL_SCOPE] = {
          read: roots.map(root => root.dir),
          write: [],
          preset: 'vm',
          updatedAt: Date.now(),
        }
        store.save()
      } catch {
        // Best-effort: the panel can add the folders again.
      }
    }
    // Credentials and the profile are per-conversation now: purge any that an
    // older build wrote into the global scope (including the old global profile
    // toggle).
    const profilePath = canonicalTarget(profileDirectory())
    const sensitivePaths = new Set(protectedRoots())
    const beforeGlobal = store.of(GLOBAL_SCOPE)
    const cleanRead = beforeGlobal.read.filter(path => path !== profilePath && !sensitivePaths.has(path))
    const cleanWrite = beforeGlobal.write.filter(path => path !== profilePath && !sensitivePaths.has(path))
    if (cleanRead.length !== beforeGlobal.read.length || cleanWrite.length !== beforeGlobal.write.length) {
      store.set(GLOBAL_SCOPE, { read: cleanRead, write: cleanWrite })
    }
    /** Global + per-session grants, the one set bwrap and the file-tool gate use. */
    const grantsFor = sessionId => {
      const global = store.of(GLOBAL_SCOPE)
      const scoped = store.of(sessionId)
      return { read: [...global.read, ...scoped.read], write: [...global.write, ...scoped.write] }
    }
    const registered = new Map()
    /** Read roots for the tool call currently dispatching; see the fs fence below. */
    const readGate = new AsyncLocalStorage()
    let runnerChecked = false
    let mismatchWarned = false

    // The policy owns each write registration; release them on unload so a
    // bundle disable cannot leave a widened write set behind.
    ctx.effect(() => () => {
      for (const dispose of registered.values()) {
        try {
          dispose()
        } catch {
          // Disposal is best-effort.
        }
      }
      registered.clear()
    })

    const ensureRunner = () => {
      if (runnerChecked) return
      // A real confined run, not --version: proves user namespaces work here.
      const probe = spawnSync('bwrap', [...systemMounts(), '--', '/usr/bin/true'], { stdio: 'ignore', timeout: 5000 })
      if (probe.status !== 0) {
        throw coded('linux-fs-acl: bwrap cannot create a namespace on this host; refusing to run unconfined', 'SANDBOX_UNAVAILABLE')
      }
      runnerChecked = true
    }

    const confine = async (argv, policy, signal) => {
      signal?.throwIfAborted()
      ensureRunner()
      const grants = grantsFor(policy.sessionId)
      const scoped = store.of(policy.sessionId)
      const profileRoot = canonicalTarget(profileDirectory())
      const allowProfile = scoped.read.includes(profileRoot)
      const allowSsh = store.sshOf(policy.sessionId)
      const sensitive = protectedRoots()
      const allowProtected = sensitive.filter(root => scoped.read.includes(root) || scoped.write.includes(root))
      const maskedRoots = sensitive.filter(root => !allowProtected.includes(root))
      const args = buildBwrapArgs({
        mode: policy.mode,
        workspaceRoot: canonicalTarget(policy.workspaceRoot),
        additionalWritableRoots: policy.additionalWritableRoots ?? [],
        readRoots: grants.read,
        writeRoots: grants.write,
        profileRoot,
        allowProfile,
        maskedRoots,
        unshareNet: !allowSsh,
        agentSocket: allowSsh ? process.env.SSH_AUTH_SOCK : undefined,
      })
      return {
        argv: ['bwrap', ...args, '--', ...argv],
        enforcement: 'full',
        denialSignatures: ['read-only file system'],
        runnerFailureRules: [{ fatalSignatures: ['bwrap: '] }],
      }
    }

    // Wrap the mounted provider: delegate every mode this plugin does not own,
    // and keep the stock provider's result fields (unknown future ones included)
    // while replacing only the argv for the two modes it does own.
    ctx.inject(['sandbox'], scope => {
      const provider = scope.sandbox
      if (provider === undefined) return
      const hadOwn = Object.hasOwn(provider, 'confine')
      const original = provider.confine
      provider.confine = async (argv, policy, signal) => {
        const mode = policy?.mode
        if (typeof original !== 'function') return confine(argv, policy, signal)
        if (mode !== 'read-only' && mode !== 'workspace-write') {
          return original.call(provider, argv, policy, signal)
        }
        let stock
        try {
          stock = await original.call(provider, argv, policy, signal)
        } catch (error) {
          // A write grant whose folder vanished makes the stock profile refuse
          // the run; our profile skips it, so keep the conversation alive.
          if (error?.code !== 'SANDBOX_INVALID_ROOT') throw error
        }
        const ours = await confine(argv, policy, signal)
        return stock !== null && typeof stock === 'object' && stock.argv !== undefined
          ? { ...stock, argv: ours.argv, enforcement: 'full' }
          : ours
      }
      scope.effect(() => () => {
        if (hadOwn) provider.confine = original
        else delete provider.confine
      })
    })

    const sessionOf = sessionId => ctx.get('agents')?.get(sessionId)?.session
    const modeOf = sessionId => {
      const session = sessionOf(sessionId)
      if (session === undefined) return undefined
      try {
        return ctx.get('sandboxPolicy')?.resolve({ session })?.mode
      } catch {
        return undefined
      }
    }
    /** The key `confine` will read grants under, so both halves see one bucket. */
    const keyOf = (resolved, session) => {
      const policyId = resolved?.sessionId
      if (typeof policyId === 'string' && policyId.length > 0) {
        if (!mismatchWarned && policyId !== session.id) {
          mismatchWarned = true
          console.warn('linux-fs-acl: policy.sessionId differs from session.id; grants key on policy.sessionId')
        }
        return policyId
      }
      return session.id
    }
    /** Same lookup for the route, which only has the client's session id. */
    const keyFor = sessionId => {
      const session = sessionOf(sessionId)
      if (session === undefined) return sessionId
      try {
        return keyOf(ctx.get('sandboxPolicy')?.resolve({ session }), session)
      } catch {
        return sessionId
      }
    }
    const snapshot = sessionId => {
      const key = keyFor(sessionId)
      const grants = store.of(key)
      const session = sessionOf(sessionId)
      const global = store.of(GLOBAL_SCOPE)
      const profile = canonicalTarget(profileDirectory())
      return {
        read: grants.read,
        write: grants.write,
        global,
        profile,
        allowProfile: grants.read.includes(profile),
        allowSsh: store.sshOf(key),
        requests: store.requestsOf(key),
        denied: store.deniedOf(key),
        cwd: session?.header?.cwd ?? null,
        writeTools: supportsWriteGrants(ctx),
        warning: store.saveError ?? store.loadError ?? null,
      }
    }
    const releaseWrite = (sessionId, directory) => {
      const key = `${sessionId}\u0000${directory}`
      const dispose = registered.get(key)
      if (dispose === undefined) return
      registered.delete(key)
      try {
        dispose()
      } catch {
        // Disposal is best-effort; the stored grant is already gone.
      }
    }

    /** Release a global write grant from every session that registered it. */
    const releaseWriteEverywhere = directory => {
      const suffix = `\u0000${directory}`
      for (const [key, dispose] of [...registered.entries()]) {
        if (!key.endsWith(suffix)) continue
        registered.delete(key)
        try {
          dispose()
        } catch {
          // Disposal is best-effort.
        }
      }
    }

    /** Drop write registrations whose folder disappeared before the policy is resolved. */
    const pruneStaleWriteGrants = (session, known) => {
      if (session === undefined) return
      let resolved = known
      if (resolved === undefined) {
        try {
          resolved = ctx.get('sandboxPolicy')?.resolve({ session })
        } catch {
          return
        }
      }
      if (resolved === undefined) return
      const sessionId = keyOf(resolved, session)
      for (const directory of store.of(sessionId).write) {
        if (!validateRoot(directory, { optional: true })) releaseWrite(sessionId, directory)
      }
    }

    /** The directory the file tools resolve relative paths against (not the immutable header cwd). */
    const workingDirectoryOf = async (exec, session) => {
      const service = ctx.get('workingDirectory')
      if (service !== undefined && typeof service.ensure === 'function') {
        try {
          return await service.ensure(exec.agent, exec.signal)
        } catch {
          // Fall through: the tool's own ensure will surface the failure.
        }
      }
      return typeof session.header?.cwd === 'string' ? canonicalTarget(session.header.cwd) : undefined
    }

    ctx.on('tools/pre-execute', async (exec, next) => {
      const read = READ_TOOLS.has(exec.name)
      const write = WRITE_TOOLS.has(exec.name)
      const session = exec.agent?.session
      if (!read && !write) {
        pruneStaleWriteGrants(session)
        return next()
      }
      if (session === undefined) {
        return { kind: 'deny', reason: 'linux-fs-acl: refusing a file tool without an agent session' }
      }
      let resolved
      try {
        resolved = ctx.get('sandboxPolicy')?.resolve({ session })
      } catch {
        resolved = undefined
      }
      if (resolved === undefined) {
        return { kind: 'deny', reason: 'linux-fs-acl: cannot resolve the sandbox policy' }
      }
      if (resolved.mode === 'danger-full-access') return next()
      const args = exec.arguments !== null && typeof exec.arguments === 'object' ? exec.arguments : {}
      // A one-call escalation is approved inside the tool body; let it run so the
      // user is asked instead of being denied here. Requesting the standing mode
      // asks for no approval, so it must not skip the gate.
      if (write && typeof args.sandbox_permissions === 'string'
        && args.sandbox_permissions !== resolved.mode) return next()
      pruneStaleWriteGrants(session, resolved)
      const cwd = await workingDirectoryOf(exec, session)
      const workspaceRoot = typeof resolved.workspaceRoot === 'string'
        ? canonicalTarget(resolved.workspaceRoot)
        : cwd
      const base = cwd ?? workspaceRoot
      if (base === undefined) {
        return { kind: 'deny', reason: 'linux-fs-acl: refusing a file tool without a workspace' }
      }
      const sessionId = keyOf(resolved, session)
      const grants = grantsFor(sessionId)
      const scoped = store.of(sessionId)
      if (write && resolved.mode === 'workspace-write') {
        for (const directory of grants.write) {
          ensureWriteRegistration(ctx, registered, session, sessionId, directory)
        }
      }
      const decision = decideFileAccess({
        name: exec.name,
        target: fileToolTarget(exec.name, args),
        base,
        workspaceRoot,
        mode: resolved.mode,
        readRoots: grants.read,
        writeRoots: grants.write,
        additionalWritableRoots: resolved.additionalWritableRoots ?? [],
        profileRoot: canonicalTarget(profileDirectory()),
        allowProfile: scoped.read.includes(canonicalTarget(profileDirectory())),
        protectedRoots: protectedRoots(),
        allowProtected: protectedRoots().filter(root => scoped.read.includes(root) || scoped.write.includes(root)),
      })
      const access = write ? 'write' : 'read'
      // DSH <= 0.2.1 hard-codes the file tools' writable roots (workspace, /tmp,
      // tmpdir) and exposes no per-session hook. A write grant reaches the shell
      // through bwrap, but write/edit cannot use it; say so instead of letting
      // the stock fence fail with an unrelated denial.
      const stockWritable = !write
        || isUnder(decision.target, workspaceRoot)
        || isUnder(decision.target, '/tmp')
        || isUnder(decision.target, canonicalTarget(tmpdir()))
      if (write && !stockWritable && !supportsWriteGrants(ctx)) {
        return {
          kind: 'deny',
          reason: 'linux-fs-acl: this DSH version cannot grant write access to the file tools outside the workspace; writable folders apply to shell commands only',
        }
      }
      if (decision.allow) return next()
      if (write && resolved.mode === 'read-only') return { kind: 'deny', reason: decision.reason }
      const root = requestRoot(decision.target)
      const grantable = root !== undefined
        && grantProblem(root, access) === undefined
        && !sensitiveHomeRoot(root)
      if (grantable && store.addRequest(sessionId, { path: root, requested: decision.target, access })) {
        return {
          kind: 'deny',
          reason: `${decision.reason}; an access request for ${root} was recorded — ask the user to answer it in the chat (No / Add to read-only), then retry once they answer`,
        }
      }
      return { kind: 'deny', reason: decision.reason }
    })

    // The pre-execute gate judges the path before the tool resolves it, so a
    // symlink swapped in between would be opened unguarded. Re-derive the
    // allowed roots for the dispatch and enforce them on the read methods, which
    // open the canonical target the tool resolved. A policy that cannot be
    // resolved arms the fence with no roots (fail closed), never disables it.
    ctx.on('tools/execute', async (exec, next) => {
      if (!READ_TOOLS.has(exec.name)) return next()
      const session = exec.agent?.session
      const profileRoot = canonicalTarget(profileDirectory())
      const sensitive = protectedRoots()
      const emptyGate = { roots: [], profileRoot, allowProfile: false, protectedRoots: sensitive, allowProtected: [] }
      if (session === undefined) return readGate.run(emptyGate, () => next())
      let resolved
      try {
        resolved = ctx.get('sandboxPolicy')?.resolve({ session })
      } catch {
        return readGate.run(emptyGate, () => next())
      }
      if (resolved?.mode === 'danger-full-access') return next()
      const cwd = typeof session.header?.cwd === 'string' ? canonicalTarget(session.header.cwd) : undefined
      const workspaceRoot = typeof resolved?.workspaceRoot === 'string'
        ? canonicalTarget(resolved.workspaceRoot)
        : cwd
      if (workspaceRoot === undefined) return readGate.run(emptyGate, () => next())
      const key = keyOf(resolved, session)
      const grants = grantsFor(key)
      const scoped = store.of(key)
      const allowProfile = scoped.read.includes(profileRoot)
      const allowProtected = sensitive.filter(root => scoped.read.includes(root) || scoped.write.includes(root))
      const roots = readRootsFor({
        workspaceRoot,
        additionalWritableRoots: resolved?.additionalWritableRoots ?? [],
        readRoots: grants.read,
        writeRoots: grants.write,
        profileRoot,
        allowProfile,
      })
      return readGate.run({
        roots,
        profileRoot,
        allowProfile,
        protectedRoots: sensitive,
        allowProtected,
      }, () => next())
    })

    ctx.inject(['fs'], scope => {
      const fs = scope.fs
      if (fs === undefined || typeof fs.resolve !== 'function') return
      const originals = new Map()
      for (const method of ['readText', 'streamText', 'readBytes']) {
        const original = fs[method]
        if (typeof original !== 'function') continue
        originals.set(method, original)
        fs[method] = function (target, ...args) {
            const gate = readGate.getStore()
          if (gate !== undefined) {
            const key = typeof target?.targetKey === 'string' ? target.targetKey : undefined
            const inProfile = gate.profileRoot !== undefined && key !== undefined && isUnder(key, gate.profileRoot)
            const profileDenied = inProfile && !gate.allowProfile
            const protectedDenied = !inProfile && key !== undefined
              && gate.protectedRoots.some(root => !gate.allowProtected.includes(root) && isUnder(key, root))
            if (key === undefined || profileDenied || protectedDenied || !allows(key, gate.roots)) {
              throw coded(`linux-fs-acl: ${key ?? String(target?.displayPath ?? 'a file')} is outside this conversation's allowed folders; move it into the workspace or grant it in the File access tab`, 'FS_SANDBOX_DENIED')
            }
          }
          return original.call(this, target, ...args)
        }
      }
      scope.effect(() => () => {
        for (const [method, original] of originals) fs[method] = original
      })
    })

    ctx.inject(['connection'], scope => {
      const connection = scope.connection
      if (connection === undefined) return
      scope.effect(() => connection.fetch.register({
        path: '/api/dsh-linux-fs-acl/grants',
        methods: ['POST'],
        requestBody: 'buffered',
        fetch: async request => {
          try {
            const payload = await readPayload(request)
            const sessionId = typeof payload?.sessionId === 'string' ? payload.sessionId : ''
            if (sessionId.length === 0) return json({ ok: false, error: { message: 'sessionId is required' } }, 400)
            const session = sessionOf(sessionId)
            const scope = payload.scope === 'global' ? 'global' : 'session'
            const key = scope === 'global' ? GLOBAL_SCOPE : keyFor(sessionId)
            const base = session?.header?.cwd ?? process.cwd()
            if (payload.action === 'setProfile') {
              const profile = canonicalTarget(profileDirectory())
              const sessionKey = keyFor(sessionId)
              const scoped = store.of(sessionKey)
              const read = payload.allow === true
                ? [...new Set([...scoped.read, profile])]
                : scoped.read.filter(item => item !== profile)
              store.set(sessionKey, { read, write: scoped.write })
              const global = store.of(GLOBAL_SCOPE)
              if (global.read.includes(profile) || global.write.includes(profile)) {
                store.set(GLOBAL_SCOPE, {
                  read: global.read.filter(item => item !== profile),
                  write: global.write.filter(item => item !== profile),
                })
              }
              return json({ ok: true, value: snapshot(sessionId) })
            }
            if (payload.action === 'setSsh') {
              store.setSsh(keyFor(sessionId), payload.allow === true)
              return json({ ok: true, value: snapshot(sessionId) })
            }
            if (payload.action === 'addAllVm') {
              const roots = presetRoots()
              const current = store.of(key)
              const both = payload.access !== 'read'
              const read = [...new Set([...current.read, ...roots.map(root => root.dir)])]
              const write = both
                ? [...new Set([...current.write, ...roots.filter(root => root.write).map(root => root.dir)])]
                : current.write
              store.set(key, { read, write })
              if (both && modeOf(sessionId) === 'workspace-write') {
                for (const directory of write) {
                  ensureWriteRegistration(ctx, registered, session, keyFor(sessionId), directory)
                }
              }
              return json({ ok: true, value: snapshot(sessionId) })
            }
            if (payload.action === 'deny' || payload.action === 'clearDenied') {
              if (scope === 'global') {
                return json({ ok: false, error: { message: 'access requests are per conversation' } }, 400)
              }
              const raw = typeof payload.path === 'string' ? payload.path.trim() : ''
              if (raw.length === 0) return json({ ok: false, error: { message: 'path is required' } }, 400)
              const directory = canonicalTarget(resolve(base, raw))
              if (payload.action === 'deny') store.denyRequest(key, directory)
              else store.clearDenied(key, directory)
              return json({ ok: true, value: snapshot(sessionId) })
            }
            if (payload.action === 'approve' || payload.action === 'add' || payload.action === 'remove') {
              if (scope === 'global' && payload.action === 'approve') {
                return json({ ok: false, error: { message: 'approve is per conversation; add the folder instead' } }, 400)
              }
              const access = payload.action === 'approve'
                ? (payload.access === 'read' ? 'read' : payload.access === 'write' ? 'write' : undefined)
                : (payload.kind === 'read' ? 'read' : payload.kind === 'write' ? 'write' : undefined)
              if (access === undefined) {
                return json({ ok: false, error: { message: 'access must be read or write' } }, 400)
              }
              const raw = typeof payload.path === 'string' ? payload.path.trim() : ''
              if (raw.length === 0) return json({ ok: false, error: { message: 'path is required' } }, 400)
              const directory = canonicalTarget(resolve(base, raw))
              if (payload.action !== 'remove') {
                const problem = grantProblem(directory, access)
                if (problem !== undefined) return json({ ok: false, error: { message: problem } }, 400)
                validateRoot(directory)
              }
              if (payload.action === 'add' && scope === 'global'
                && (sensitiveHomeRoot(directory) || protectedRoots().some(root => isUnder(directory, root)))) {
                return json({ ok: false, error: { message: 'credential folders can only be granted to one conversation' } }, 400)
              }
              const grants = store.of(key)
              if (payload.action === 'remove') {
                grants[access] = grants[access].filter(item => item !== directory)
                store.set(key, grants)
                if (access === 'write') {
                  if (scope === 'global') releaseWriteEverywhere(directory)
                  else releaseWrite(key, directory)
                }
              } else {
                if (!grants[access].includes(directory)) grants[access].push(directory)
                store.set(key, grants)
                if (scope !== 'global') {
                  store.dropRequest(key, directory)
                  store.clearDenied(key, directory)
                }
                if (access === 'write' && modeOf(sessionId) === 'workspace-write') {
                  ensureWriteRegistration(ctx, registered, session, keyFor(sessionId), directory)
                }
              }
            }
            return json({ ok: true, value: snapshot(sessionId) })
          } catch (error) {
            return json({ ok: false, error: { message: error instanceof Error ? error.message : String(error) } }, 400)
          }
        },
      }), 'dsh-linux-fs-acl grants route')
    })
  },
}
