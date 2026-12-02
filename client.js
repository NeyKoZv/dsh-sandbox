/**
 * Client half of dsh-linux-fs-acl: one Conversation view tab per session to
 * pick the folders its agent may read and write, and to answer the agent's
 * access requests.
 *
 * @module dsh-linux-fs-acl/client
 */

window.__ModuleLoader__.load({
  id: 'dsh-linux-fs-acl',
  factory(require) {
    const React = require('react')
    const h = React.createElement

    async function api(payload) {
      const response = await fetch('/api/dsh-linux-fs-acl/grants', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(payload),
      })
      const body = await response.json()
      if (body.ok !== true) throw new Error(body.error?.message ?? `HTTP ${response.status}`)
      return body.value
    }

    const rowStyle = { display: 'flex', alignItems: 'center', gap: 6, fontSize: 12, marginTop: 4 }
    const codeStyle = { flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }
    const buttonStyle = { cursor: 'pointer', background: 'transparent', border: 'none', color: 'inherit', fontSize: 14 }
    const actionStyle = { fontSize: 12, padding: '4px 8px' }
    const pathStyle = { display: 'block', marginTop: 4, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }

    function FolderList({ title, items, onRemove }) {
      return h('div', { style: { marginTop: 16 } },
        h('div', { style: { fontWeight: 600, fontSize: 12 } }, title),
        items.length === 0
          ? h('div', { style: { opacity: 0.55, fontSize: 12, marginTop: 4 } }, 'No folder')
          : items.map(path => h('div', { key: path, style: rowStyle },
              h('code', { style: codeStyle, title: path }, path),
              h('button', {
                type: 'button',
                style: buttonStyle,
                title: 'Remove',
                'aria-label': `Remove ${path}`,
                onClick: () => onRemove(path),
              }, '×'),
            )),
      )
    }

    function RequestList({ requests, busy, onApprove, onDeny }) {
      if (requests.length === 0) return null
      return h('div', { style: { marginTop: 16 } },
        h('div', { style: { fontWeight: 600, fontSize: 12 } }, 'Access requests'),
        requests.map(request => h('div', {
          key: request.path,
          style: { marginTop: 6, padding: 8, border: '1px solid currentColor', borderRadius: 4, fontSize: 11 },
        },
          h('div', { style: { opacity: 0.75 } },
            'The conversation asked for ',
            h('strong', null, request.access === 'write' ? 'read + write' : 'read'),
            ' access to'),
          h('code', { style: pathStyle, title: request.path }, request.path),
          request.requested === request.path ? null : h('div', { style: { opacity: 0.55, marginTop: 2 } },
            'tried ', h('code', null, request.requested)),
          h('div', { style: { display: 'flex', gap: 6, marginTop: 8 } },
            h('button', { type: 'button', disabled: busy, style: actionStyle, onClick: () => onApprove(request.path, 'read') }, 'Allow read'),
            h('button', { type: 'button', disabled: busy, style: actionStyle, onClick: () => onApprove(request.path, 'write') }, 'Allow read + write'),
            h('button', { type: 'button', disabled: busy, style: actionStyle, onClick: () => onDeny(request.path) }, 'Deny'),
          ),
        )),
      )
    }

    function FileAccessPanel({ sessionId }) {
      const [state, setState] = React.useState(null)
      const [path, setPath] = React.useState('')
      const [error, setError] = React.useState(null)
      const [busy, setBusy] = React.useState(false)
      const [globalAdd, setGlobalAdd] = React.useState(false)

      const load = React.useCallback(async () => {
        if (sessionId === undefined) return
        try {
          setState(await api({ sessionId }))
          setError(null)
        } catch (failure) {
          setError(failure.message)
        }
      }, [sessionId])

      React.useEffect(() => { void load() }, [load])
      // Pending requests are created by denied tool calls, so poll while open.
      React.useEffect(() => {
        const timer = setInterval(() => { void load() }, 3000)
        return () => clearInterval(timer)
      }, [load])

      const mutate = async payload => {
        setBusy(true)
        try {
          setState(await api({ sessionId, ...payload }))
          setError(null)
          return true
        } catch (failure) {
          setError(failure.message)
          return false
        } finally {
          setBusy(false)
        }
      }

      const add = async kind => {
        const value = path.trim()
        if (value.length === 0) return
        const scope = globalAdd ? 'global' : 'session'
        if (await mutate({ action: 'add', kind, path: value, scope })) setPath('')
      }

      const remove = (kind, target, scope = 'session') => { void mutate({ action: 'remove', kind, path: target, scope }) }
      const addAll = (mode, scope = 'global') => { void mutate({ action: 'addAllVm', scope, access: mode }) }
      const approve = (target, access) => { void mutate({ action: 'approve', path: target, access }) }
      const deny = target => { void mutate({ action: 'deny', path: target }) }
      const clearDenied = target => { void mutate({ action: 'clearDenied', path: target }) }

      if (sessionId === undefined) return h('div', { style: { padding: 16, fontSize: 12, opacity: 0.7 } }, 'No session selected.')
      if (state === null) {
        // Keep a retry path: a first-load failure must not leave a dead tab.
        return h('div', { style: { padding: 16, fontSize: 12, display: 'flex', alignItems: 'center', gap: 8 } },
          h('span', { style: { opacity: 0.7 } }, error ?? 'Loading…'),
          error === null ? null : h('button', { type: 'button', style: actionStyle, onClick: () => { void load() } }, 'Retry'),
        )
      }

      const global = state.global ?? { read: [], write: [] }

      return h('div', { style: { padding: 16, fontSize: 12, maxWidth: 720 } },
        h('div', { style: { fontWeight: 600, fontSize: 14 } }, 'File access'),
        h('div', { style: { opacity: 0.7, marginTop: 4, fontSize: 11 } },
          'The workspace is always readable. Every command and every harness file read runs through bwrap against this allowlist.'),
        state.cwd === null ? null : h('div', { style: { marginTop: 8, fontSize: 11, opacity: 0.7 } }, 'workspace: ', h('code', null, state.cwd)),
        typeof state.warning === 'string' && state.warning.length > 0 ? h('div', { style: { color: '#e5981f', marginTop: 8, fontSize: 11 } },
          `Grants are in effect but not saved: ${state.warning}`) : null,
        state.writeTools === false ? h('div', { style: { opacity: 0.6, marginTop: 8, fontSize: 11 } },
          'This DSH version cannot extend the file tools outside the workspace: writable folders apply to shell commands only.') : null,

        h('div', { style: { marginTop: 16, padding: 10, border: '1px solid currentColor', borderRadius: 6 } },
          h('div', { style: { fontWeight: 600, fontSize: 12 } }, 'All conversations (global)'),
          h('div', { style: { opacity: 0.6, fontSize: 11, marginTop: 2 } },
            'These folders are available in every chat. Only /mnt and the DSH profile are skipped. Credential folders (.ssh, .gnupg, .aws, .config, .local, ...) can only be added to one conversation; global and / reads mask them.'),
          h(FolderList, { title: 'Readable', items: global.read, onRemove: target => remove('read', target, 'global') }),
          h(FolderList, { title: 'Writable', items: global.write, onRemove: target => remove('write', target, 'global') }),
          h('div', { style: { display: 'flex', gap: 6, marginTop: 8, flexWrap: 'wrap' } },
            h('button', { type: 'button', disabled: busy, style: actionStyle, onClick: () => addAll('read') }, 'Add all (read only)'),
            h('button', { type: 'button', disabled: busy, style: actionStyle, onClick: () => addAll('both') }, 'Add all (read + write)'),
            h('button', { type: 'button', disabled: busy, style: actionStyle, onClick: () => { void mutate({ action: 'add', kind: 'read', path: '/', scope: 'global' }) } }, 'Read everything (/)'),
          ),
        ),

        h(RequestList, {
          requests: state.requests ?? [],
          busy,
          onApprove: approve,
          onDeny: deny,
        }),

        h(FolderList, { title: 'This conversation: readable', items: state.read, onRemove: target => remove('read', target) }),
        h(FolderList, { title: 'This conversation: writable', items: state.write, onRemove: target => remove('write', target) }),
        h('div', { style: { display: 'flex', gap: 6, marginTop: 8, flexWrap: 'wrap' } },
          h('button', { type: 'button', disabled: busy, style: actionStyle, onClick: () => addAll('read', 'session') }, 'Add all to this conversation (read only)'),
          h('button', { type: 'button', disabled: busy, style: actionStyle, onClick: () => addAll('both', 'session') }, 'Add all to this conversation (read + write)'),
        ),
        h('label', { style: { display: 'flex', alignItems: 'center', gap: 6, marginTop: 10, fontSize: 11 } },
          h('input', {
            type: 'checkbox',
            checked: state.allowProfile === true,
            disabled: busy,
            onChange: event => { void mutate({ action: 'setProfile', allow: event.target.checked }) },
          }),
          'Allow reading the DSH profile in this conversation (addon development)',
        ),
        state.profile === undefined ? null : h('code', { style: { ...pathStyle, opacity: 0.6 }, title: state.profile }, state.profile),
        h('label', { style: { display: 'flex', alignItems: 'center', gap: 6, marginTop: 10, fontSize: 11 } },
          h('input', {
            type: 'checkbox',
            checked: state.allowSsh === true,
            disabled: busy,
            onChange: event => { void mutate({ action: 'setSsh', allow: event.target.checked }) },
          }),
          'Allow SSH in this conversation (network + forwarded agent; off blocks it)',
        ),
        (state.denied ?? []).length === 0 ? null : h(FolderList, {
          title: 'Denied (the agent will not ask again)',
          items: state.denied,
          onRemove: clearDenied,
        }),

        h('div', { style: { display: 'flex', gap: 6, marginTop: 20 } },
          h('input', {
            type: 'text',
            value: path,
            placeholder: '/absolute/path or relative to the workspace',
            disabled: busy,
            onChange: event => setPath(event.target.value),
            onKeyDown: event => { if (event.key === 'Enter') void add('read') },
            style: { flex: 1, minWidth: 0, padding: '4px 6px', fontSize: 12, background: 'transparent', border: '1px solid currentColor', borderRadius: 4, color: 'inherit' },
          }),
        ),
        h('div', { style: { display: 'flex', gap: 6, marginTop: 8 } },
          h('label', { style: { display: 'flex', alignItems: 'center', gap: 6, fontSize: 11, opacity: 0.8 } },
            h('input', {
              type: 'checkbox',
              checked: globalAdd,
              disabled: busy,
              onChange: event => setGlobalAdd(event.target.checked),
            }),
            'Add to all conversations',
          ),
        ),
        h('div', { style: { display: 'flex', gap: 6, marginTop: 8 } },
          h('button', { type: 'button', disabled: busy, onClick: () => void add('read'), style: actionStyle }, '+ read'),
          h('button', { type: 'button', disabled: busy, onClick: () => void add('write'), style: actionStyle }, '+ write'),
          h('button', { type: 'button', disabled: busy, onClick: () => void load(), style: { ...actionStyle, marginLeft: 'auto' } }, 'Refresh'),
        ),
        error === null ? null : h('div', { style: { color: '#e5484d', marginTop: 12, fontSize: 12 } }, error),
      )
    }

    /**
     * New-session hero entry: a blank Session already exists before the first
     * message, so its id can be granted folders now; they apply when the chat
     * starts. The panel opens in a native dialog (top layer, no clipping).
     */
    function HeroFileAccess({ sessionId }) {
      const dialog = React.useRef(null)
      const [open, setOpen] = React.useState(false)
      React.useEffect(() => {
        const element = dialog.current
        if (element === null) return
        if (open && !element.open) element.showModal()
        if (!open && element.open) element.close()
      }, [open])
      if (sessionId === undefined) return null
      return h(React.Fragment, null,
        h('button', {
          type: 'button',
          style: { ...actionStyle, border: '1px solid currentColor', borderRadius: 4, cursor: 'pointer' },
          title: 'Grant folders before the first message',
          onClick: () => setOpen(true),
        }, 'File access'),
        h('dialog', {
          ref: dialog,
          onClose: () => setOpen(false),
          style: {
            padding: 0,
            border: '1px solid currentColor',
            borderRadius: 10,
            width: 'min(780px, 92vw)',
            maxHeight: '85vh',
            overflow: 'auto',
            background: 'Canvas',
            color: 'CanvasText',
          },
        }, open ? h('div', null,
          h('div', { style: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '8px 12px', borderBottom: '1px solid currentColor' } },
            h('span', { style: { fontWeight: 600, fontSize: 12 } }, 'File access for this new chat'),
            h('button', { type: 'button', style: actionStyle, onClick: () => setOpen(false) }, 'Close'),
          ),
          h(FileAccessPanel, { sessionId }),
        ) : null),
      )
    }

    /**
     * In-chat access prompt above the composer. A denied tool call already
     * failed; these answers decide the retry the agent will make.
     */
    function AccessPrompt({ sessionId }) {
      const [state, setState] = React.useState(null)
      const [busy, setBusy] = React.useState(false)
      const [error, setError] = React.useState(null)

      const load = React.useCallback(async () => {
        if (sessionId === undefined) return
        try {
          setState(await api({ sessionId }))
          setError(null)
        } catch (failure) {
          setError(failure.message)
        }
      }, [sessionId])

      React.useEffect(() => { void load() }, [load])
      React.useEffect(() => {
        const timer = setInterval(() => { void load() }, 3000)
        return () => clearInterval(timer)
      }, [load])

      const act = async payload => {
        setBusy(true)
        try {
          setState(await api({ sessionId, ...payload }))
          setError(null)
        } catch (failure) {
          setError(failure.message)
        } finally {
          setBusy(false)
        }
      }

      const request = state?.requests?.[0]
      if (request === undefined) return null
      const write = request.access === 'write'
      const promptButton = { ...actionStyle, fontSize: 13, padding: '6px 10px' }
      return h('div', {
        role: 'group',
        'aria-label': 'Access request',
        style: {
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 10,
          flexWrap: 'wrap',
          boxSizing: 'border-box',
          // Match the composer card (the chat column), not the full seat width.
          width: 'min(100%, var(--dsh-composer-card-max-width, calc(var(--dsh-chat-content-width, 760px) + 32px)))',
          margin: '0 auto',
          padding: '10px 14px',
          border: '1px solid currentColor',
          borderRadius: 8,
          fontSize: 14,
          lineHeight: 1.4,
        },
      },
        h('span', { style: { flex: '1 1 260px', minWidth: 0 } },
          'Access to ', h('code', { title: request.path }, request.path),
          write ? ' (read + write)' : '',
          ' was denied. Answer, then tell the agent to retry.'),
        h('span', { style: { display: 'flex', gap: 8, flex: 'none' } },
          h('button', { type: 'button', disabled: busy, style: promptButton, onClick: () => { void act({ action: 'deny', path: request.path }) } }, 'No'),
          h('button', {
            type: 'button',
            disabled: busy,
            style: promptButton,
            onClick: () => { void act({ action: 'add', kind: write ? 'write' : 'read', path: request.path, scope: 'session' }) },
          }, write ? 'Add to read + write' : 'Add to read-only')),
        error === null ? null : h('span', { style: { color: '#e5484d' } }, error),
      )
    }

    return {
      inject: ['slots'],
      apply(ctx) {
        ctx.slots.inject('conversation.view', () => ctx.slots.register({
          name: 'conversation.view',
          id: 'linux-fs-acl',
          order: 20,
          label: () => 'File access',
        }, FileAccessPanel))
        // The New Session hero row; grants land on the blank session id.
        ctx.slots.inject('conversation.hero.options', () => ctx.slots.register({
          name: 'conversation.hero.options',
          id: 'linux-fs-acl-prechat',
          order: 30,
        }, HeroFileAccess))
        // The access question belongs in the conversation, not a settings tab.
        ctx.slots.inject('conversation.input.dock', () => ctx.slots.register({
          name: 'conversation.input.dock',
          id: 'linux-fs-acl-prompt',
          order: 40,
          inject: sessionId => ({ sessionId }),
        }, AccessPrompt))
      },
    }
  },
})
