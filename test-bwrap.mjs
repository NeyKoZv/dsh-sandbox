/**
 * Runnable check for the bwrap profile: allowed roots are readable/writable,
 * everything else is absent from the namespace, and a broken grant cannot
 * brick the profile.
 */

import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join } from 'node:path'
import { buildBwrapArgs } from './profile.js'

const root = mkdtempSync(join(tmpdir(), 'dsh-acl-test-'))
const allowed = join(root, 'allowed')
const denied = join(root, 'denied')
mkdirSync(allowed)
mkdirSync(denied)
writeFileSync(join(allowed, 'ok.txt'), 'allowed\n')
writeFileSync(join(denied, 'secret.txt'), 'denied\n')

function run(options, command) {
  const args = buildBwrapArgs(options)
  return spawnSync('bwrap', [...args, '--', 'sh', '-c', command], { encoding: 'utf8' })
}

// Workspace-write, only `allowed` granted.
const writeOptions = { mode: 'workspace-write', workspaceRoot: allowed, readRoots: [], writeRoots: [] }

let result = run(writeOptions, `cat ${join(allowed, 'ok.txt')}`)
assert.equal(result.status, 0, `allowed read failed: ${result.stderr}`)
assert.equal(result.stdout, 'allowed\n')

result = run(writeOptions, `cat ${join(denied, 'secret.txt')}`)
assert.notEqual(result.status, 0, 'denied read unexpectedly succeeded')

result = run(writeOptions, `/bin/sh -c 'echo written > ${join(allowed, 'written.txt')}'`)
assert.equal(result.status, 0, `allowed write failed: ${result.stderr}`)
assert.equal(readFileSync(join(allowed, 'written.txt'), 'utf8'), 'written\n')

result = run(writeOptions, `echo written > ${join(denied, 'written.txt')}`)
assert.notEqual(result.status, 0, 'denied write unexpectedly succeeded')

result = run(writeOptions, 'cat /etc/hostname')
assert.equal(result.status, 0, `base system read failed: ${result.stderr}`)

// Denied folder becomes readable once granted.
result = run({ ...writeOptions, readRoots: [denied] }, `cat ${join(denied, 'secret.txt')}`)
assert.equal(result.status, 0, `granted read failed: ${result.stderr}`)
assert.equal(result.stdout, 'denied\n')

// Read-only keeps the workspace readable but not writable.
result = run({ mode: 'read-only', workspaceRoot: allowed, readRoots: [], writeRoots: [] }, `cat ${join(allowed, 'ok.txt')}`)
assert.equal(result.status, 0, `read-only read failed: ${result.stderr}`)
result = run({ mode: 'read-only', workspaceRoot: allowed, readRoots: [], writeRoots: [] }, `echo nope > ${join(allowed, 'blocked.txt')}`)
assert.notEqual(result.status, 0, 'read-only write unexpectedly succeeded')

// A grant whose directory vanished is skipped instead of bricking the profile.
result = run({ ...writeOptions, readRoots: [join(root, 'gone')] }, `cat ${join(allowed, 'ok.txt')}`)
assert.equal(result.status, 0, `a stale grant broke the profile: ${result.stderr}`)

// A grant replaced by a symlink is skipped and must not widen access.
symlinkSync(allowed, join(root, 'link'))
result = run({ ...writeOptions, readRoots: [join(root, 'link')] }, `cat ${join(root, 'link', 'ok.txt')}`)
assert.notEqual(result.status, 0, 'a symlink grant added access')

// danger-full-access is not this plugin's mode; it must throw so the provider
// wrapper delegates to the stock provider instead of running it.
assert.throws(
  () => buildBwrapArgs({ mode: 'danger-full-access', workspaceRoot: allowed }),
  /unsupported mode/,
)
assert.throws(
  () => buildBwrapArgs({ mode: 'workspace-write', workspaceRoot: join(root, 'missing') }),
  /does not exist/,
)

// The host home stays out of the namespace (toolchain dirs are the exception).
result = run(writeOptions, `test -e ${join(homedir(), '.ssh')} && echo yes || echo no`)
assert.equal(result.stdout.trim(), 'no', 'the host home leaked into the sandbox')

// Only PATH/NVM/PNPM dirs under $HOME are mounted, read-only.
const fakeHome = join(root, 'home')
const toolbin = join(fakeHome, 'toolbin')
mkdirSync(toolbin, { recursive: true })
const savedHome = process.env.HOME
const savedPath = process.env.PATH
process.env.HOME = fakeHome
process.env.PATH = `${toolbin}:${savedPath}`
const toolchainArgs = buildBwrapArgs(writeOptions)
process.env.HOME = savedHome
process.env.PATH = savedPath
const toolbinIndex = toolchainArgs.indexOf(toolbin)
assert.ok(toolbinIndex > 0 && toolchainArgs[toolbinIndex - 1] === '--ro-bind',
  'a PATH dir under $HOME was not mounted read-only')
assert.ok(toolchainArgs.includes('SSH_AUTH_SOCK'), 'the SSH agent socket must be unset')
assert.ok(toolchainArgs.includes('--unshare-net'), 'network must be confined by default')
const agentArgs = buildBwrapArgs({ ...writeOptions, unshareNet: false, agentSocket: '/tmp/agent.sock' })
assert.ok(!agentArgs.includes('--unshare-net'), 'the SSH opt-in must not unshare the network')
assert.ok(agentArgs.includes('--setenv') && agentArgs.includes('SSH_AUTH_SOCK'), 'the SSH opt-in must forward the agent')

// A credential dir stays masked under a / read; the session has to grant it.
const credential = join(allowed, 'credential')
mkdirSync(credential)
writeFileSync(join(credential, 'key'), 'secret\n')
result = run({ ...writeOptions, readRoots: ['/'], maskedRoots: [credential] }, `cat ${join(credential, 'key')}`)
assert.notEqual(result.status, 0, 'a credential dir leaked under a / read')
result = run({ ...writeOptions, readRoots: ['/'] }, `cat ${join(credential, 'key')}`)
assert.equal(result.status, 0, `without the mask the / read should see it: ${result.stderr}`)

// The profile stays hidden under a / read unless profile read is enabled.
const profile = join(allowed, 'profile')
mkdirSync(profile)
writeFileSync(join(profile, 'secret.txt'), 'profile\n')
result = run({ ...writeOptions, readRoots: ['/'], profileRoot: profile, allowProfile: false }, `cat ${join(profile, 'secret.txt')}`)
assert.notEqual(result.status, 0, 'the profile leaked under a / read')
result = run({ ...writeOptions, readRoots: ['/'], profileRoot: profile, allowProfile: true }, `cat ${join(profile, 'secret.txt')}`)
assert.equal(result.status, 0, `profile read failed: ${result.stderr}`)
assert.equal(result.stdout, 'profile\n')

rmSync(root, { recursive: true, force: true })
console.log('bwrap-profile: all checks passed')
