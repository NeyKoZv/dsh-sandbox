/**
 * Pure bwrap profile builder for the read/write allowlist.
 *
 * The sandbox has no host root mount: /usr, /etc, the platform binaries and
 * the session roots are the only paths present in the namespace, so anything
 * else reads as "No such file or directory".
 *
 * @module dsh-linux-fs-acl/profile
 */

import { lstatSync, readlinkSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'

/** Directories the host builds its binary/library layout from; a distro may symlink them into /usr. */
const SYSTEM_DIRS = ['/bin', '/sbin', '/lib', '/lib64']

/** Build a coded Error. */
export function coded(message, code) {
  const error = new Error(message)
  error.code = code
  return error
}

/** Whether `path` is `root` or lies beneath it. */
export function isUnder(path, root) {
  return path === root || path.startsWith(root.endsWith('/') ? root : `${root}/`)
}

/** Absolute, duplicate-free paths. */
export function uniquePaths(paths) {
  const seen = new Set()
  const out = []
  for (const path of paths) {
    const absolute = resolve(path)
    if (seen.has(absolute)) continue
    seen.add(absolute)
    out.push(absolute)
  }
  return out
}

/**
 * Validate one allowlisted root.
 *
 * Policy roots must exist. User grants are optional: a grant that was deleted
 * (or replaced by a symlink) is skipped instead of making every command in the
 * conversation fail.
 * @param root - absolute path.
 * @param options.optional - return false instead of throwing.
 * @returns whether the root is a usable real directory.
 */
export function validateRoot(root, { optional = false } = {}) {
  let info
  try {
    info = lstatSync(root)
  } catch {
    if (optional) return false
    throw coded(`linux-fs-acl: allowlisted root does not exist: ${root}`, 'SANDBOX_PREPARATION_FAILED')
  }
  if (info.isSymbolicLink()) {
    if (optional) return false
    throw coded(`linux-fs-acl: allowlisted root is a symlink: ${root}`, 'SANDBOX_PREPARATION_FAILED')
  }
  if (!info.isDirectory()) {
    if (optional) return false
    throw coded(`linux-fs-acl: allowlisted root is not a directory: ${root}`, 'SANDBOX_PREPARATION_FAILED')
  }
  return true
}

/**
 * Toolchain directories under `$HOME` the harness process PATH points at.
 * `$HOME` is hidden from the sandbox, so node/npm/pnpm would otherwise
 * disappear with it. Only existing real directories are returned, plus the
 * sibling `lib` of a `bin` entry (npm and friends live there).
 * @returns absolute read-only directories.
 */
export function toolchainDirs() {
  const home = homedir()
  const candidates = (process.env.PATH ?? '').split(':').filter(dir => dir.startsWith('/'))
  for (const key of ['NVM_DIR', 'PNPM_HOME']) {
    const value = process.env[key]
    if (typeof value === 'string' && value.length > 0) candidates.push(value)
  }
  const dirs = []
  const seen = new Set()
  for (const dir of uniquePaths(candidates)) {
    if (dir === home || !isUnder(dir, home) || seen.has(dir)) continue
    let info
    try {
      info = lstatSync(dir)
    } catch {
      continue
    }
    if (info.isSymbolicLink() || !info.isDirectory()) continue
    seen.add(dir)
    dirs.push(dir)
    if (basename(dir) !== 'bin') continue
    const lib = join(dirname(dir), 'lib')
    if (seen.has(lib)) continue
    let libInfo
    try {
      libInfo = lstatSync(lib)
    } catch {
      continue
    }
    if (libInfo.isSymbolicLink() || !libInfo.isDirectory()) continue
    seen.add(lib)
    dirs.push(lib)
  }
  return dirs
}

/**
 * Read-only directories present in the sandbox for every confined command.
 * The file-tool gate reads the same list, so the two halves cannot disagree
 * about which paths are "inside" a read-only shell.
 * @returns absolute readable directories that exist on this host.
 */
export function systemDirs() {
  const dirs = []
  for (const dir of SYSTEM_DIRS) {
    let info
    try {
      info = lstatSync(dir)
    } catch {
      continue
    }
    if (!info.isSymbolicLink() && info.isDirectory()) dirs.push(dir)
  }
  dirs.push('/usr', '/etc', ...toolchainDirs())
  try {
    if (lstatSync('/run/systemd/resolve').isDirectory()) dirs.push('/run/systemd/resolve')
  } catch {
    // systemd-resolved absent: nothing to read.
  }
  return uniquePaths(dirs)
}

/** The read-only base every confined command needs. */
export function systemMounts() {
  const args = []
  for (const dir of SYSTEM_DIRS) {
    let info
    try {
      info = lstatSync(dir)
    } catch {
      continue
    }
    if (info.isSymbolicLink()) {
      args.push('--symlink', readlinkSync(dir).replace(/^\/+/u, ''), dir)
    } else if (info.isDirectory()) {
      args.push('--ro-bind', dir, dir)
    }
  }
  args.push('--ro-bind', '/usr', '/usr')
  args.push('--ro-bind', '/etc', '/etc')
  for (const dir of toolchainDirs()) args.push('--ro-bind', dir, dir)
  // systemd-resolved keeps its resolver config here; harmless when absent.
  args.push('--ro-bind-try', '/run/systemd/resolve', '/run/systemd/resolve')
  args.push('--dev', '/dev', '--proc', '/proc', '--unshare-pid', '--die-with-parent')
  return args
}

/**
 * Build the bwrap profile arguments for one execution.
 * @param options.mode - `read-only` or `workspace-write`.
 * @param options.workspaceRoot - the session workspace; always readable.
 * @param options.additionalWritableRoots - extra roots the policy resolved.
 * @param options.readRoots - per-session read grants.
 * @param options.writeRoots - per-session write grants.
 * @returns bwrap arguments, ending before the caller appends `--` and argv.
 */
export function buildBwrapArgs(options) {
  const { mode, workspaceRoot } = options
  if (mode !== 'read-only' && mode !== 'workspace-write') {
    throw coded(`linux-fs-acl: unsupported mode ${String(mode)}`, 'SANDBOX_PREPARATION_FAILED')
  }
  const workspace = uniquePaths([workspaceRoot])[0]
  validateRoot(workspace)
  // Policy roots are optional for the same reason user grants are: a folder that
  // disappeared must not brick every command in the session.
  const extraWrites = uniquePaths(options.additionalWritableRoots ?? [])
    .filter(root => validateRoot(root, { optional: true }))

  // In read-only mode the policy's extra writable roots and the session's write
  // grants stay readable (and writable roots are mounted read-only), matching
  // the file-tool gate.
  const extraReads = mode === 'workspace-write'
    ? []
    : uniquePaths([...extraWrites, ...(options.writeRoots ?? [])])
  const reads = uniquePaths([workspace, ...extraReads, ...(options.readRoots ?? [])])
    .filter(root => validateRoot(root, { optional: true }))
  const writes = mode === 'workspace-write'
    ? uniquePaths([workspace, ...extraWrites, ...(options.writeRoots ?? [])])
      .filter(root => validateRoot(root, { optional: true }))
    : []

  // A `/` read is applied first (like the stock profile) so the private
  // namespaces below still win; the profile is masked last, after every grant.
  const args = []
  if (reads.includes('/')) args.push('--ro-bind', '/', '/')
  args.push(...systemMounts())
  if (mode === 'workspace-write') args.push('--tmpfs', '/tmp')
  for (const root of reads) {
    if (root === '/') continue
    args.push('--ro-bind', root, root)
  }
  if (mode === 'workspace-write') {
    // Later binds win, so a shared read/write root becomes writable.
    for (const root of writes) args.push('--bind', root, root)
  }
  // Credential dirs the session did not explicitly grant are masked, even when
  // `/` or the home is readable (global grants never expose them).
  for (const root of options.maskedRoots ?? []) {
    if (validateRoot(root, { optional: true })) args.push('--tmpfs', root)
  }
  // The profile is the one path that never leaks, even through a `/`, home or
  // ~/.dsh grant. Read-only when the user enabled profile read, otherwise an
  // empty tmpfs.
  if (options.profileRoot !== undefined) {
    const mounted = reads.some(root => isUnder(options.profileRoot, root))
      || writes.some(root => isUnder(options.profileRoot, root))
    if (mounted) {
      if (options.allowProfile === true) args.push('--ro-bind', options.profileRoot, options.profileRoot)
      else args.push('--tmpfs', options.profileRoot)
    }
  }
  // Network is confined by default; SSH is a per-conversation opt-in. When it
  // is on, forward only the agent socket (not the whole host network) so the
  // ssh client can authenticate; when off, no network and no agent.
  if (options.unshareNet !== false) args.push('--unshare-net')
  if (typeof options.agentSocket === 'string' && options.agentSocket.length > 0) {
    const agentDir = dirname(options.agentSocket)
    if (validateRoot(agentDir, { optional: true })) args.push('--ro-bind', agentDir, agentDir)
    args.push('--setenv', 'SSH_AUTH_SOCK', options.agentSocket)
  } else {
    args.push('--unsetenv', 'SSH_AUTH_SOCK')
    args.push('--unsetenv', 'SSH_AGENT_PID')
  }
  return args
}
