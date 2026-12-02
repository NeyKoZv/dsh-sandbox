---
name: ask-file-access
description: Use when a DSH file tool is denied with "outside this conversation's allowed folders", or when a task needs a host path outside the workspace (for example /mnt/ceph, a home folder, or the DSH profile). Explains the Linux sandbox addon's per-conversation access requests and how to ask the user to approve or revoke them.
---

# Asking for file access

The Linux filesystem addon confines the shell and the file tools to the
workspace plus the folders granted to **this conversation**. The jail's view is
not the host's: `/mnt`, `/home`, or `/etc` can look absent or incomplete even
when the host path exists. Do not conclude from `ls` inside the sandbox that a
host path is missing, and do not use `sandbox_permissions` for this — it is the
stock sandbox's one-shot escalation, not an addon grant, and it cannot create a
path or add an allowlist entry.

## Request flow

1. Make the real tool call for the path you need, for example
   `glob /mnt/ceph` or `read /mnt/ceph/...`. The addon hides host paths from the
   jail, so the call is denied and an access request is recorded.
2. The request appears **in the chat**, as a bar above the composer:
   **No**, **Add to read-only** (read + write for a write
   request). The user answers it; never click or fake it yourself.
   - **No** remembers the refusal for this conversation; later calls get a plain
     denial with no new request.
   - **Add to read-only** makes the folder a normal grant of this conversation,
     visible and removable in **File access**.
3. The denied call cannot resume: **stop and tell the user** which folder was
   requested. After they answer, retry the same call once.
4. Grants are per conversation. Other chats do not inherit them, and the user
   can revoke them in **File access**.

If no bar appears, ask the user to open **File access** and answer the request
there. A path that is not grantable (profile, credentials, kernel namespaces)
denies immediately; ask the user to add it manually under **This conversation**.

If the denial does **not** say an access request was recorded, the path is
outside what the addon can offer as an automatic request — the DSH profile, a
credential folder, a kernel namespace, or a write to `/`, `/etc`, `/usr`, and
similar. In that case ask the user to add the folder explicitly in the **This
conversation** input of the File access tab (untick "Add to all conversations"
for credentials), or to use the dedicated toggle described below.

## Special cases

- **DSH profile (addon work):** use **Allow reading the DSH profile in this
  conversation**. It is read-only and applies to this chat only; a normal folder
  grant inside the profile is refused.
- **SSH:** use **Allow SSH in this conversation**. It is off by default (no
  network, no agent). Turning it on grants the host network and forwards the SSH
  agent; add `~/.ssh` in **This conversation** only if key files are needed.
  A conversational "yes" through `ask_user_question` changes nothing; only the
  checkbox or the grants do, and the user can revoke them the same way.
- **Credential folders** (`~/.ssh`, `~/.gnupg`, `~/.config`, `~/.local`, ...)
  are never global: the user must grant one explicitly in one conversation.
- **Global vs this conversation:** **Add to all conversations** is for
  non-sensitive folders. Credential folders, `/mnt` (the bulk preset skips it),
  and the profile are per-conversation only.

## Ask correctly

Send one concise message with the exact path and access level, for example:

> The sandbox denied `/mnt/ceph/...`; it is outside this conversation's grants.
> Answer the request above the composer — **No**, **Add to read-only** — and tell me when done so I can retry.

Do not ask for a wider sandbox mode, do not treat `ask_user_question` as a
grant, do not click or fake the prompt yourself, do not copy the target into
the workspace, and do not request write access when read is enough. The addon's
host process checks the real host path, so a missing `/mnt` inside the jail is
not evidence that the host path is gone.
