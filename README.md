# dsh-linux-fs-acl

Global and per-conversation read **and** write allowlist for DeepSeek Harness on Linux.
The host half wraps the mounted `ctx.sandbox` provider: for the modes it owns
it replaces the `confine()` argv with a bubblewrap profile that mounts only the
session workspace plus the folders you grant, and denies the harness's own file
tools outside the same set. Every other mode is delegated to the stock provider.

## What it does

- **Covers every confined execution**: `bash`, PTY terminals, and any other
  consumer of `ctx.sandbox` run inside `bwrap` with a minimal root
  (`/usr`, `/etc`, `/dev`, `/proc`, temp, and the user's PATH/nvm/pnpm
  directories): the host root is not mounted, so paths outside the allowlist
  read as "No such file or directory".
- **Covers the harness's own file tools**: `read` and `read_image` are gated
  twice — a `tools/pre-execute` prompt against the directory the tool will
  resolve against, then on the fs read calls that open the resolved target —
  so a symlink swapped in between is refused. The residual race is an ancestor
  directory swapped in the same window (see Limits). `grep` and `glob` are
  gated by their `path` argument only (their packaged ripgrep child is not
  confined).
- **Keeps the harness escape hatch**: a one-call `sandbox_permissions`
  escalation on `write`/`edit` is left to the stock approval prompt instead of
  being denied here, and a write grant whose folder disappeared is skipped (and
  its policy registration dropped) instead of failing every command.
- **One set on both sides**: `/usr`, `/etc`, the platform dirs and the
  toolchain directories the sandbox mounts are readable by the file tools too,
  so a shell and a `read` agree about what exists.
- **Checks writes too**: `write` / `edit` are resolved through symlinks and
  denied outside the workspace, `/tmp` and the write grants (unless you approve
  a one-call `sandbox_permissions` escalation), on top of the stock `fs-sandbox`
  fence. On a DSH that exposes `sandboxPolicy.registerWritableRoot` the grants
  are registered with it, so the file tools and bwrap agree. DSH 0.2.1-rc.2 has
  no such hook: writable folders apply to **shell commands only**, and
  `write`/`edit` outside the workspace/`/tmp` are denied with that message
  instead of failing later in the stock fence (the File access panel says so).
- **One tab per conversation**: a "File access" Conversation view tab (next to
  Chat / Trajectory) lets you add/remove read and write folders. Grants live in
  `linux-fs-acl.json` in the DSH profile directory. A folder can be added to one
  conversation or, with **Add to all conversations**, to the global scope.
- **Global defaults**: the same tab has an "All conversations" section. The first
  run of this version seeds a one-time "everything on this VM" preset into the
  **read-only** global list: every readable top-level VM folder except `/mnt`
  (explicitly requested) and `/tmp` (kept private) plus every home subdirectory. There are no other forced
  folder skips: credentials, toolchains, the DSH install and `/tmp` are included
  like anything else — except credentials. Credential folders (`~/.ssh`,
  `~/.gnupg`, `~/.aws`, `~/.config`, `~/.local`, `~/.mozilla`, ...) are skipped
  by the preset, masked by the sandbox even under a `/`, home or global read,
  and only a **per-conversation** grant exposes one. The DSH profile is likewise
  masked; **Allow reading the DSH profile in this conversation** exposes just
  that folder read-only in this chat. Use **Add all (read + write)** to add the
  writable subset, **Add all (read only)** for reads only, and **Read everything
  (/)** to grant `/` as a read root (the stock read view; credentials stay
  masked, and `/` does include `/mnt` even though the preset list skips it).
  Global grants apply to **every** session, including subagents. The same two
  buttons under "This conversation" add the preset to only the current chat.
- **Before the first message**: the New Session hero shows a **File access**
  button next to the workspace/preset controls. The blank Session already has
  its id, so folders granted there (or in the global scope) are in effect when
  the first message starts the chat.
- **SSH is per conversation and off by default**: the File access tab has
  **Allow SSH in this conversation**. Off: `--unshare-net`, no agent, no host
  `/tmp` or `/run/user` sockets. On: the host network plus the forwarded agent
  (and the per-conversation `~/.ssh` grant if you add it). The flag is stored in
  the same file as the grants, so it is visible and revocable in the panel.
- **The conversation can ask**: when a file tool is denied and the folder is
  grantable, the call is denied and the request appears **above the composer**
  with **No** and **Add to read-only** (read + write for write requests). The agent stops and asks; the user answers, then tells it to retry.
  **No** remembers the refusal; **Add to read-only** persists in this conversation's grants (shown and
  removable in the tab). The File access tab lists the same request as a
  fallback.
- **Visible persistence**: if writing the grant file fails, the tab shows
  "Grants are in effect but not saved: …" instead of losing them silently.
- **Bounded state**: at most 20 pending requests / denials per session, and the
  store keeps the newest 100 sessions.
- **Fails closed**: a real confined `bwrap` probe runs once; if it fails,
  commands are refused instead of running unconfined. `danger-full-access` is
  delegated untouched to the stock provider (the session then bypasses this
  plugin by design).

## Safety rails

- `/` is grantable **read-only** (the stock read view); `/` write is refused.
  The home directory is grantable read or write.
- `/proc`, `/sys`, `/dev` and `/run` are never grantable: mounting them would
  expose the host namespace.
- Write access is refused for `/etc`, `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`
  and `/boot`; read access to those is already available to a shell.
- The current DSH profile is the only folder that is always protected. A grant
  inside it is refused; a grant that merely contains it (`/`, the home, `~/.dsh`)
  is allowed, but the sandbox masks the profile unless **Allow reading the DSH
  profile** is checked, which mounts the profile read-only.
- Credential folders under the home directory (`~/.ssh`, `~/.gnupg`, `~/.aws`,
  `~/.kube`, `~/.docker`, `~/.config`, `~/.local`, browser/editor stores, the
  DSH home) are never part of a global grant: a global add is refused and the
  sandbox masks them from `/`, home and global reads. Only an explicit grant in
  one conversation exposes one. `SSH_AUTH_SOCK` and `SSH_AGENT_PID` are unset in
  the sandbox, so the user's SSH agent cannot be used even if its socket path is
  visible.
- A grant whose directory was deleted or replaced by a symlink is *skipped*,
  not fatal: the conversation keeps working and the grant stays visible in the
  panel so you can remove it.
- Read grants are never re-resolved through `realpath` at decision time, so a
  grant that later becomes a symlink cannot widen access.

## Limits

- Linux + bubblewrap only. The `cordis.patch.yml` row is disabled on other
  platforms, so the stock sandbox provider runs untouched there. If bwrap
  cannot start, commands are refused rather than delegated to the stock
  chain's Landlock rung.
- `bash` gets a private, per-command tmpfs at `/tmp` unless `/tmp` is granted. Without a grant, files written there
  vanish with the command and never reach the host. The file tools run in the
  harness process and see the host filesystem, so the host temp area stays
  outside the allowlist; the VM preset leaves `/tmp` out (the private tmpfs). Stage files in
  the workspace. In read-only mode there is no `/tmp` at all (the stock profile
  leaves the host `/tmp` read-only instead).
- Network is confined by default (`--unshare-net`). **Allow SSH in this
  conversation** is the per-chat opt-in: it removes the network isolation and
  forwards the SSH agent socket, so the agent can use your keys; unticking it
  revokes both immediately. `/usr` and `/etc` stay readable (a shell needs
  them), so `/etc` exposes host configuration.
- `office`, `web_fetch`, PTC programs and the skill loader are not read-gated.
  `present` only hands paths to the UI; it does not read contents.
- Read enforcement checks the resolved target on the fs read call itself (the
  same target the backend opens); the residual race is an ancestor directory
  swapped between the tool's resolve and that read — the same accepted residual
  as the stock `fs-sandbox` write fence. Treat the workspace as written by the
  agent.
- `grep` and `glob` spawn the packaged ripgrep as an unconfined
  `ctx.subprocess` child; their `path` check is a policy gate, not a kernel
  boundary. When the config-gated `apply_patch` tool is mounted it is outside
  the read fence too; its writes are still fenced by the stock `fs-sandbox`.
- The sandbox inherits the harness environment (no `--clearenv`) except
  `SSH_AUTH_SOCK` and `SSH_AGENT_PID`, which are dropped unless the
  conversation's SSH toggle is on. Do not put secrets in the process env of
  `dsh web`.
- The user's `$HOME` is hidden. Only PATH entries / `NVM_DIR` / `PNPM_HOME`
  under `$HOME` are mounted read-only (plus the sibling `lib` of a `bin`
  entry), so `node`/`npm`/`pnpm` keep working but `~/.gitconfig`, `~/.ssh` and
  `~/.npm` do not. The list comes from the `dsh` server process PATH, not the
  shell's. Toolchains installed outside `$HOME` (e.g. `/opt`) are not mounted.
  Set `npm_config_cache` inside the workspace for installs.
- Grants are per session, plus the global scope. A subagent with its own session
  id does not inherit the parent conversation's session grants; **global** grants
  do apply to it.
- The only folder the preset always excludes is the DSH profile (the checkbox
  exposes it read-only); `/mnt` is excluded from the preset as requested, while
  the `/` read grant includes it. Unreadable and symlinked roots are skipped for
  technical reasons.
- Keep this package outside any agent-writable workspace. The client half is
  reloaded on a page refresh and the host half on a server restart; if the
  package lives in the session workspace, an injected agent can rewrite both and
  lift its own sandbox.
- Visible UI text is English-only; there is no locale bundle yet.

## Install

```sh
git clone git@github.com:NeyKoZv/dsh-sandbox.git
cd dsh-sandbox
dsh plugin --profile web add "link:$PWD"
```

Then refresh the Web page for the "File access" conversation tab. Disable the
bundle to fall back to the stock `dsh-sandbox-local` provider. Host-half edits
need a `dsh web` restart (or a bundle disable/enable); client edits only need a
page refresh.
The profile loads the package once at server start: if a change does not
appear, disable and re-enable the bundle, and reinstall it if the profile holds
a copy instead of the `link:` above.

## Skill

`skills/ask-file-access/` teaches an agent how to ask for a folder through the
File access tab (and why `sandbox_permissions` and a conversational
`ask_user_question` answer are not grants). Install it into the user skill root
so every project sees it:

```sh
mkdir -p ~/.dsh/skills
cp -r skills/ask-file-access ~/.dsh/skills/
```

A project can instead use `.dsh/skills/`. The skill catalog is rebuilt at the
next chat (or when the skill is loaded by name).

## Check

```sh
node test-bwrap.mjs
node test-gate.mjs
```

`test-bwrap.mjs` builds the same profile the provider uses and asserts allowed
reads/writes, denied reads/writes, base system access, a newly granted folder,
read-only mode, stale/symlink grants, the toolchain mount and `danger-full-access`
rejection. `test-gate.mjs` covers the file-tool decision (including
`read_image` and symlink escapes), the fs-level read fence (a target swapped
after the pre-execute check is refused), agreement with the sandbox's system
mounts, the grant guards and credential-folder auto-request suppression, the
request/denial store and its caps, the save-failure report, session pruning,
and the hook/route wiring through `apply()` against a fake ctx (not an
integration test).
