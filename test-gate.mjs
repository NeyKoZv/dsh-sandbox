/**
 * Host-half checks: the file-tool decision, the grant guards, the request /
 * denial store, and the wiring through apply() (hook + route).
 */

import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join } from 'node:path'
import { buildBwrapArgs, systemDirs } from './profile.js'

const root = mkdtempSync(join(tmpdir(), 'dsh-acl-gate-'))
const workspace = join(root, 'workspace')
const outside = join(root, 'outside')
mkdirSync(workspace)
mkdirSync(outside)
writeFileSync(join(outside, 'secret.txt'), 'x')
const ws = realpathSync(workspace)
const out = realpathSync(outside)
symlinkSync(out, join(workspace, 'escape'))
symlinkSync(join(out, 'missing.txt'), join(workspace, 'dangling'))

process.env.DSH_PROFILE_DIR = join(root, 'profile')
// The "whole VM" preset would add the real host roots to this temp profile.
process.env.DSH_LINUX_FS_ACL_NO_PRESET = '1'
const pluginModule = await import('./index.js')
const {
  GLOBAL_SCOPE, GrantStore, canonicalTarget, decideFileAccess, fileToolTarget, grantProblem,
  presetRoots, requestRoot, sensitiveHomeRoot,
} = pluginModule
const plugin = pluginModule.default

const base = {
  base: ws,
  workspaceRoot: ws,
  mode: 'workspace-write',
  readRoots: [],
  writeRoots: [],
  additionalWritableRoots: [],
}

// Argument extraction covers every gated tool, including read_image.
assert.equal(fileToolTarget('read', { file_path: 'a' }), 'a')
assert.equal(fileToolTarget('read_image', { file_path: 'a.png' }), 'a.png')
assert.equal(fileToolTarget('write', { file_path: 'b' }), 'b')
assert.equal(fileToolTarget('edit', { file_path: 'b' }), 'b')
assert.equal(fileToolTarget('grep', { path: 'src' }), 'src')
assert.equal(fileToolTarget('glob', { path: 'src' }), 'src')
assert.equal(fileToolTarget('glob', {}), undefined)

// The workspace is readable; outside is not.
assert.equal(decideFileAccess({ ...base, name: 'read', target: 'ok.txt' }).allow, true)
assert.equal(decideFileAccess({ ...base, name: 'read', target: join(out, 'secret.txt') }).allow, false)
assert.equal(decideFileAccess({ ...base, name: 'read_image', target: join(out, 'secret.txt') }).allow, false)

// Symlink escapes are resolved before the decision, in both directions.
assert.equal(decideFileAccess({ ...base, name: 'read', target: 'escape/secret.txt' }).allow, false)
assert.equal(decideFileAccess({ ...base, name: 'write', target: 'escape/new.txt' }).allow, false)
assert.equal(decideFileAccess({ ...base, name: 'write', target: 'dangling' }).allow, false)

// Grants work per kind.
assert.equal(decideFileAccess({ ...base, name: 'read', target: join(out, 'secret.txt'), readRoots: [out] }).allow, true)
assert.equal(decideFileAccess({ ...base, name: 'write', target: join(out, 'x.txt'), readRoots: [out] }).allow, false)
assert.equal(decideFileAccess({ ...base, name: 'write', target: join(out, 'x.txt'), writeRoots: [out] }).allow, true)

// Read-only refuses writes regardless of roots.
assert.equal(decideFileAccess({ ...base, mode: 'read-only', name: 'write', target: 'ok.txt', writeRoots: [out] }).allow, false)

// A missing target under an allowed root is canonicalized through its parent.
assert.equal(canonicalTarget(join(ws, 'new', 'file.txt')), join(ws, 'new', 'file.txt'))

// A request names the nearest existing folder, file targets included.
assert.equal(requestRoot(join(out, 'secret.txt')), out)
assert.equal(requestRoot(join(out, 'missing', 'deep', 'file.txt')), out)

// Foot-gun guards: namespace roots both ways, system roots for writes.
// `/` is readable (stock-like) but never writable; the home is allowed with
// the profile protected; the profile itself is only reachable via allowProfile.
assert.equal(grantProblem('/'), undefined)
assert.ok(grantProblem('/', 'write'))
assert.equal(grantProblem(homedir()), undefined)
assert.ok(grantProblem(process.env.DSH_PROFILE_DIR))
assert.ok(grantProblem(join(process.env.DSH_PROFILE_DIR, 'nested')))
assert.ok(grantProblem('/proc'))
assert.ok(grantProblem('/run'))
assert.equal(grantProblem('/etc', 'read'), undefined)
assert.ok(grantProblem('/etc', 'write'))
assert.ok(grantProblem('/usr/local', 'write'))
assert.equal(grantProblem(join(root, 'plain')), undefined)
assert.equal(decideFileAccess({ ...base, name: 'read', target: join(process.env.DSH_PROFILE_DIR, 'x'), profileRoot: process.env.DSH_PROFILE_DIR, allowProfile: false }).allow, false)
assert.equal(decideFileAccess({ ...base, name: 'read', target: join(process.env.DSH_PROFILE_DIR, 'x'), profileRoot: process.env.DSH_PROFILE_DIR, allowProfile: true }).allow, true)
assert.equal(decideFileAccess({ ...base, name: 'write', target: join(process.env.DSH_PROFILE_DIR, 'x'), profileRoot: process.env.DSH_PROFILE_DIR, allowProfile: true }).allow, false)

// The file tools may read exactly what a confined shell can read.
assert.ok(systemDirs().includes('/usr') && systemDirs().includes('/etc'))
assert.equal(decideFileAccess({ ...base, name: 'read', target: '/etc/hostname' }).allow, true)
assert.equal(decideFileAccess({ ...base, name: 'read', target: '/usr/bin/env' }).allow, true)
assert.equal(decideFileAccess({ ...base, name: 'read', target: join(out, 'secret.txt') }).allow, false)

// Credential folders are never offered as an automatic request.
assert.equal(sensitiveHomeRoot(join(homedir(), '.ssh', 'id_rsa')), true)
assert.equal(sensitiveHomeRoot(join(out, 'plain')), false)

// Read-only mode mounts policy extras read-only, matching the gate.
const readOnlyArgs = buildBwrapArgs({ mode: 'read-only', workspaceRoot: ws, additionalWritableRoots: [out] })
assert.ok(readOnlyArgs.join(' ').includes(`--ro-bind ${out} ${out}`))
assert.ok(!readOnlyArgs.join(' ').includes(`--bind ${out} ${out}`))

// A vanished extra root is skipped instead of bricking every command.
assert.ok(buildBwrapArgs({
  mode: 'workspace-write', workspaceRoot: ws, additionalWritableRoots: [join(root, 'gone')],
}).join(' ').includes(ws))

// Read-only mode mounts write grants read-only too (the gate allows reading them).
const roWrite = buildBwrapArgs({ mode: 'read-only', workspaceRoot: ws, writeRoots: [out] })
assert.ok(roWrite.join(' ').includes(`--ro-bind ${out} ${out}`))

// Durable grant store round-trips.
const store = new GrantStore()
store.set('s1', { read: [out], write: [] })
assert.deepEqual(store.of('s1'), { read: [out], write: [] })
assert.deepEqual(store.of('unknown'), { read: [], write: [] })
assert.deepEqual(new GrantStore().of('s1'), { read: [out], write: [] })

// Requests: provenance, dedupe, persistence across a grant change.
store.addRequest('s1', { path: out, requested: join(out, 'secret.txt'), access: 'read' })
assert.deepEqual(store.requestsOf('s1'), [
  { path: out, requested: join(out, 'secret.txt'), access: 'read' },
])
store.addRequest('s1', { path: out, access: 'write' })
assert.deepEqual(store.requestsOf('s1'), [{ path: out, requested: out, access: 'write' }])
store.set('s1', { read: [out], write: [] })
assert.deepEqual(store.requestsOf('s1'), [{ path: out, requested: out, access: 'write' }])
store.dropRequest('s1', out)
assert.deepEqual(store.requestsOf('s1'), [])

// Denying is sticky: the folder is not requested again until cleared.
store.addRequest('s1', { path: out, access: 'read' })
store.denyRequest('s1', out)
assert.deepEqual(store.requestsOf('s1'), [])
assert.deepEqual(store.deniedOf('s1'), [out])
assert.equal(store.addRequest('s1', { path: out, access: 'read' }), false)
store.clearDenied('s1', out)
assert.deepEqual(store.deniedOf('s1'), [])
assert.equal(store.addRequest('s1', { path: out, access: 'read' }), true)
store.dropRequest('s1', out)

// Requests are capped.
for (let index = 0; index < 25; index += 1) {
  store.addRequest('cap', { path: join(root, `request-${index}`), access: 'read' })
}
assert.equal(store.requestsOf('cap').length, 20)

// A failed write is reported instead of disappearing.
const blocker = join(root, 'blocker')
writeFileSync(blocker, 'x')
const realDir = store.dir
store.dir = join(blocker, 'profile')
store.set('savefail', { read: [], write: [] })
assert.ok(store.saveError, 'a failed save was not reported')
store.dir = realDir
store.set('savefail', { read: [], write: [] })
assert.equal(store.saveError, null)

// The bulk VM preset skips /mnt, namespaces, the profile and credential folders.
const preset = presetRoots()
assert.ok(preset.length > 0, 'the VM preset found nothing')
assert.ok(preset.every(root => root.dir !== '/mnt' && !root.dir.startsWith('/mnt/')))
assert.ok(preset.every(root => !['/proc', '/sys', '/dev', '/run'].includes(root.dir)))
assert.ok(preset.every(root => !root.dir.startsWith(process.env.DSH_PROFILE_DIR)))
assert.ok(preset.every(root => !sensitiveHomeRoot(root.dir)), 'the preset must not include credential folders')
assert.ok(preset.some(root => root.dir === '/etc' && root.write === false), '/etc should be read-only in the preset')

// Old sessions are pruned instead of accumulating forever; global grants survive.
store.set(GLOBAL_SCOPE, { read: [join(root, 'global-only')], write: [] })
for (let index = 0; index < 105; index += 1) store.set(`prune-${index}`, { read: [], write: [] })
assert.ok(Object.keys(store.data).length <= 101, 'the session store grew past its cap')
assert.ok(store.data[GLOBAL_SCOPE], 'global grants were pruned')

// --- Wiring: apply() installs the hook and the route -------------------------

const session = { id: 'wire', header: { cwd: ws } }
const policy = { mode: 'workspace-write', workspaceRoot: ws, additionalWritableRoots: [], sessionId: 'wire' }
let hook
let executeHook
let route
let fsTarget = { targetKey: join(ws, 'ok.txt'), displayPath: join(ws, 'ok.txt') }
let wdPath = ws
let writeRegistration = true
const fsService = {
  resolve: async () => fsTarget,
  readText: async target => target,
  streamText: async target => [target],
  readBytes: async target => target,
}
const provider = {
  confine: async () => ({ argv: ['stock'], enforcement: 'stock', denialSignatures: ['stock'], extra: 'x' }),
}
const ctx = {
  effect: fn => { fn(); return () => {} },
  inject: (_services, callback) => {
    callback({
      sandbox: provider,
      connection: { fetch: { register: definition => { route = definition; return () => {} } } },
      fs: fsService,
      effect: fn => { fn(); return () => {} },
    })
  },
  on: (event, handler) => {
    if (event === 'tools/pre-execute') hook = handler
    if (event === 'tools/execute') executeHook = handler
  },
  get: name => {
    if (name === 'agents') return { get: id => (id === session.id ? { session } : undefined) }
    if (name === 'workingDirectory') return { ensure: async () => wdPath }
    if (name === 'sandboxPolicy') {
      return {
        resolve: () => policy,
        ...(writeRegistration ? { registerWritableRoot: () => () => {} } : {}),
      }
    }
    return undefined
  },
}
plugin.apply(ctx)
assert.equal(typeof hook, 'function')
assert.equal(typeof route?.fetch, 'function')
assert.equal(typeof executeHook, 'function')

const next = async () => ({ kind: 'allow' })
const call = (name, file) => hook({
  name,
  arguments: file === undefined ? {} : { file_path: file },
  agent: { session },
}, next)
const post = async payload => {
  const response = await route.fetch(new Request('http://127.0.0.1/api/dsh-linux-fs-acl/grants', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload),
  }))
  return response.json()
}

assert.equal((await call('read', join(ws, 'ok.txt'))).kind, 'allow')

// The DSH profile is read-protected until the addon toggle is on.
const profileFile = join(process.env.DSH_PROFILE_DIR, 'linux-fs-acl.json')
assert.equal((await call('read', profileFile)).kind, 'deny')
let prof = await post({ sessionId: session.id, action: 'setProfile', allow: true })
assert.equal(prof.value.allowProfile, true)
assert.ok(prof.value.read.includes(canonicalTarget(process.env.DSH_PROFILE_DIR)))
assert.ok(!prof.value.global.read.includes(canonicalTarget(process.env.DSH_PROFILE_DIR)))
assert.equal((await call('read', profileFile)).kind, 'allow')
assert.equal((await call('write', profileFile)).kind, 'deny')
prof = await post({ sessionId: session.id, action: 'setProfile', allow: false })
assert.equal(prof.value.allowProfile, false)
assert.equal((await call('read', profileFile)).kind, 'deny')

// SSH is a per-conversation opt-in; the default is network-isolated.
let sshState = await post({ sessionId: session.id, action: 'setSsh', allow: false })
assert.equal(sshState.value.allowSsh, false)
const isolated = await provider.confine(['/bin/echo'], policy, undefined)
assert.ok(isolated.argv.includes('--unshare-net'), 'SSH off must unshare the network')
sshState = await post({ sessionId: session.id, action: 'setSsh', allow: true })
assert.equal(sshState.value.allowSsh, true)
const connected = await provider.confine(['/bin/echo'], policy, undefined)
assert.ok(!connected.argv.includes('--unshare-net'), 'SSH on must not unshare the network')
await post({ sessionId: session.id, action: 'setSsh', allow: false })

// A denied call records the request; the agent asks the user and stops.
assert.equal((await call('read', join(out, 'secret.txt'))).kind, 'deny')
const pending = await post({ sessionId: session.id })
assert.deepEqual(pending.value.requests, [
  { path: out, requested: join(out, 'secret.txt'), access: 'read' },
])

// Add to read-only persists for this conversation.
await post({ sessionId: session.id, action: 'add', scope: 'session', kind: 'read', path: out })
assert.ok((await post({ sessionId: session.id })).value.read.includes(out))
assert.equal((await call('read', join(out, 'secret.txt'))).kind, 'allow')
await post({ sessionId: session.id, action: 'remove', scope: 'session', kind: 'read', path: out })

const denied = await call('read', join(out, 'secret.txt'))
assert.equal(denied.kind, 'deny')
assert.match(denied.reason, /access request/)
let state = await post({ sessionId: session.id })
assert.deepEqual(state.value.requests, [
  { path: out, requested: join(out, 'secret.txt'), access: 'read' },
])
assert.equal(state.value.warning, null)

assert.match((await call('read_image', join(out, 'secret.txt'))).reason, /access request/)

state = await post({ sessionId: session.id, action: 'deny', path: out })
assert.deepEqual(state.value.requests, [])
assert.deepEqual(state.value.denied, [out])
const refusedAgain = await call('read', join(out, 'secret.txt'))
assert.equal(refusedAgain.kind, 'deny')
assert.doesNotMatch(refusedAgain.reason, /access request/)

state = await post({ sessionId: session.id, action: 'approve', path: out, access: 'write' })
assert.deepEqual(state.value.write, [out])
assert.deepEqual(state.value.denied, [])
assert.equal((await call('read', join(out, 'secret.txt'))).kind, 'allow')
assert.equal((await call('write', join(out, 'new.txt'))).kind, 'allow')

// Without the writable-root hook, write grants reach the shell only; the file
// tools deny honestly instead of failing later in the stock fence.
assert.equal((await post({ sessionId: session.id })).value.writeTools, true)
writeRegistration = false
assert.equal((await post({ sessionId: session.id })).value.writeTools, false)
assert.equal((await post({ sessionId: session.id, action: 'add', scope: 'session', kind: 'write', path: '/var/tmp' })).ok, true)
const unwritable = await call('write', '/var/tmp/dsh-acl-test.txt')
assert.equal(unwritable.kind, 'deny')
assert.match(unwritable.reason, /file tools/)
await post({ sessionId: session.id, action: 'remove', scope: 'session', kind: 'write', path: '/var/tmp' })
writeRegistration = true

assert.equal((await post({ sessionId: session.id, action: 'add', path: '/etc', kind: 'write' })).ok, false)
assert.equal((await post({ sessionId: session.id, action: 'add', path: '/proc', kind: 'read' })).ok, false)

// The wrapper keeps the stock provider's fields and replaces only the argv;
// every mode it does not own is delegated untouched.
const confined = await provider.confine(['/bin/echo', 'hi'], policy, undefined)
assert.equal(confined.argv[0], 'bwrap')
assert.ok(confined.argv.includes('--') && confined.argv.includes(ws))
assert.equal(confined.enforcement, 'full')
assert.equal(confined.extra, 'x')
assert.deepEqual(confined.denialSignatures, ['stock'])
const delegated = await provider.confine(['/bin/echo'], { ...policy, mode: 'danger-full-access' }, undefined)
assert.deepEqual(delegated, { argv: ['stock'], enforcement: 'stock', denialSignatures: ['stock'], extra: 'x' })

// A denied read under a credential folder is not turned into a request.
const savedHome = process.env.HOME
process.env.HOME = join(root, 'home')
mkdirSync(join(process.env.HOME, '.ssh'), { recursive: true })
writeFileSync(join(process.env.HOME, '.ssh', 'id_rsa'), 'x')
const refused = await call('read', join(process.env.HOME, '.ssh', 'id_rsa'))
assert.equal(refused.kind, 'deny')
assert.doesNotMatch(refused.reason, /access request/)
assert.equal((await post({ sessionId: session.id })).value.requests.length, 0)
process.env.HOME = savedHome

// --- The fs read fence judges the target the tool actually opens --------------
// The tool resolves a path, then reads the resolved target: model that order.
const readOnce = async () => fsService.readText(await fsService.resolve('x'))
const execute = name => executeHook({ name, arguments: { file_path: 'x' }, agent: { session } }, readOnce)
await post({ sessionId: session.id, action: 'remove', path: out, kind: 'write' })

fsTarget = { targetKey: join(ws, 'ok.txt'), displayPath: join(ws, 'ok.txt') }
assert.equal((await execute('read')).targetKey, join(ws, 'ok.txt'))

// A symlink swapped after the pre-execute check resolves outside: the read is
// refused instead of returning the host file.
fsTarget = { targetKey: join(out, 'secret.txt'), displayPath: join(out, 'secret.txt') }
await assert.rejects(execute('read'), /outside this conversation's allowed folders/)

// The sandbox's system mounts are readable by the file tools too.
fsTarget = { targetKey: '/etc/hostname', displayPath: '/etc/hostname' }
assert.equal((await execute('read')).targetKey, '/etc/hostname')

// Global grants apply to every session, not only the one that added them.
let globalState = await post({ sessionId: session.id, action: 'add', scope: 'global', kind: 'read', path: out })
assert.ok(globalState.value.global.read.includes(out))
assert.equal((await call('read', join(out, 'secret.txt'))).kind, 'allow')
globalState = await post({ sessionId: session.id, action: 'remove', scope: 'global', kind: 'read', path: out })
assert.ok(!globalState.value.global.read.includes(out))
assert.equal((await call('read', join(out, 'secret.txt'))).kind, 'deny')

// Only read tools are fenced, and danger-full-access delegates untouched.
fsTarget = { targetKey: join(out, 'secret.txt'), displayPath: join(out, 'secret.txt') }
assert.equal((await executeHook(
  { name: 'write', arguments: { file_path: 'x' }, agent: { session } },
  readOnce,
)).targetKey, join(out, 'secret.txt'))
policy.mode = 'danger-full-access'
assert.equal((await execute('read')).targetKey, join(out, 'secret.txt'))
policy.mode = 'workspace-write'

// Relative paths are judged against the working directory the tools resolve
// against, not the immutable session header.
const callArgs = (name, args) => hook({ name, arguments: args, agent: { session } }, next)
assert.equal((await callArgs('grep', { path: '.' })).kind, 'allow')
wdPath = out
assert.equal((await callArgs('grep', { path: '.' })).kind, 'deny')
wdPath = ws

// A one-call escalation is left to the tool's own approval flow.
assert.equal((await callArgs('write', {
  file_path: join(out, 'x.txt'),
  sandbox_permissions: 'danger-full-access',
  justification: 'test',
})).kind, 'allow')

// Requesting the standing mode asks for no approval, so it must not skip the gate.
assert.equal((await callArgs('write', {
  file_path: join(out, 'x.txt'),
  sandbox_permissions: 'workspace-write',
  justification: 'no-op',
})).kind, 'deny')

// The bulk action can add read-only or read+write.
const readOnly = await post({ sessionId: session.id, action: 'addAllVm', scope: 'global', access: 'read' })
assert.ok(readOnly.value.global.read.length > 0, 'the VM preset added nothing')
assert.deepEqual(readOnly.value.global.write, [], 'read-only bulk add must not add writes')
const both = await post({ sessionId: session.id, action: 'addAllVm', scope: 'global', access: 'both' })
assert.ok(both.value.global.read.length >= readOnly.value.global.read.length)
assert.ok(both.value.global.write.length >= readOnly.value.global.write.length, 'read+write bulk add removed writes')

// The same bulk preset can target only this conversation.
const sessionRead = await post({ sessionId: session.id, action: 'addAllVm', scope: 'session', access: 'read' })
assert.ok(sessionRead.value.read.length > 0, 'session bulk add added nothing')
assert.deepEqual(sessionRead.value.global, both.value.global, 'session bulk add changed the global scope')
const sessionBoth = await post({ sessionId: session.id, action: 'addAllVm', scope: 'session', access: 'both' })
assert.ok(sessionBoth.value.write.length >= sessionRead.value.write.length, 'session read+write bulk add removed writes')

// `/` is grantable as readable (stock-like), never as writable.
const slash = await post({ sessionId: session.id, action: 'add', scope: 'global', kind: 'read', path: '/' })
assert.ok(slash.value.global.read.includes('/'))
assert.ok(!slash.value.global.write.includes('/'))
const noSlash = await post({ sessionId: session.id, action: 'remove', scope: 'global', kind: 'read', path: '/' })
assert.ok(!noSlash.value.global.read.includes('/'))

// Credential folders are per-conversation; a global grant is refused.
const fakeHome = join(root, 'fake-home')
mkdirSync(join(fakeHome, '.ssh'), { recursive: true })
writeFileSync(join(fakeHome, '.ssh', 'id_rsa'), 'x')
const savedCredentialHome = process.env.HOME
process.env.HOME = fakeHome
const sshDir = join(fakeHome, '.ssh')
const globalSsh = await post({ sessionId: session.id, action: 'add', scope: 'global', kind: 'read', path: sshDir })
assert.equal(globalSsh.ok, false, 'a global credential grant must be refused')
const sessionSsh = await post({ sessionId: session.id, action: 'add', scope: 'session', kind: 'read', path: sshDir })
assert.equal(sessionSsh.ok, true, 'a per-conversation credential grant must be allowed')
assert.ok(sessionSsh.value.read.includes(sshDir))
process.env.HOME = savedCredentialHome

rmSync(root, { recursive: true, force: true })
console.log('file-gate: all checks passed')
