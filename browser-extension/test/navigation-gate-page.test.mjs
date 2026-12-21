import test from 'node:test'
import assert from 'node:assert/strict'

test('navigation gate without a download query uses the navigation flow', async () => {
  const elements = new Map()
  const messages = []
  globalThis.document = {
    getElementById(id) {
      if (!elements.has(id)) elements.set(id, { textContent: '', className: '', hidden: false, required: false, disabled: false, value: '', href: '', onclick: null })
      return elements.get(id)
    },
  }
  globalThis.window = {
    location: { hash: '', search: '', pathname: '/navigation-gate.html' },
    history: { replaceState() {} },
    close() {},
  }
  globalThis.chrome = {
    runtime: {
      async sendMessage(message) {
        messages.push(message)
        if (message.type === 'themis.navigation.current') return { status: 'observed', url: 'http://allowed.example:18800/' }
        if (message.type === 'themis.navigation.evaluate') return { status: 'observed', decision: { action: 'block' }, navigation_gate: { failure_mode: 'fail_closed' } }
        return null
      },
    },
  }

  await import('../src/navigation-gate-page.js')
  await new Promise((resolve) => setImmediate(resolve))

  assert.equal(messages[0]?.type, 'themis.navigation.current')
  assert.equal(messages.some((message) => message.type === 'themis.download.pending'), false)
})
