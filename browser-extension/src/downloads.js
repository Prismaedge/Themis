function downloadExtension(item) {
  const candidate = String(item.filename || '').replace(/\\/g, '/').split('/').pop() || new URL(item.finalUrl || item.url).pathname
  const match = candidate.toLowerCase().match(/\.[a-z0-9]{1,10}$/)
  return match?.[0] || ''
}

export function createDownloadController(navigation, browser = chrome) {
  if (!browser.downloads?.onCreated || !browser.tabs?.create) return { pending: async () => null, resume: async () => ({ status: 'incomplete', reason_code: 'downloads_unsupported' }), cancel: async () => ({ status: 'incomplete', reason_code: 'downloads_unsupported' }), authorizeOverride() {} }
  const pending = new Map()

  async function resume(id) {
    const record = pending.get(id)
    if (!record?.authorized || record.expires <= Date.now()) return { status: 'incomplete', reason_code: 'download_authorization_required' }
    pending.delete(id)
    try { await browser.downloads.resume(id); return { status: 'observed', reason_code: 'download_resumed' } } catch { return { status: 'unavailable', reason_code: 'download_resume_failed' } }
  }

  async function cancel(id) {
    pending.delete(id)
    try { await browser.downloads.cancel(id); return { status: 'observed', reason_code: 'download_cancelled' } } catch { return { status: 'unavailable', reason_code: 'download_cancel_failed' } }
  }

  async function created(item) {
    if (!Number.isInteger(item.id)) return
    const configuration = await navigation.settings()
    if (configuration.navigation_gate?.download_enabled !== true) return
    const url = item.finalUrl || item.url
    try {
      const parsed = new URL(url)
      if (!['http:', 'https:'].includes(parsed.protocol)) return
    } catch { return }
    try { await browser.downloads.pause(item.id) } catch { /* native decision still cancels an in-progress blocked item */ }
    const record = {
      id: item.id, url, response: null, authorized: false, expires: Date.now() + 30000,
      file_extension: downloadExtension(item), declared_size: Number.isSafeInteger(item.fileSize) ? Math.max(0, item.fileSize) : 0,
      media_type: String(item.mime || 'application/octet-stream').slice(0, 128),
    }
    const response = await navigation.evaluate({ url, capability: 'file_download', file_extension: record.file_extension, declared_size: record.declared_size, media_type: record.media_type }, {})
    record.response = response
    const action = response?.decision?.action
    if (action === 'allow' || action === 'observe') {
      record.authorized = true
      pending.set(item.id, record)
      await resume(item.id)
      return
    }
    if (action === 'warn') {
      pending.set(item.id, record)
      while (pending.size > 16) pending.delete(pending.keys().next().value)
      await browser.tabs.create({ url: browser.runtime.getURL(`navigation-gate.html?download=${item.id}`) })
      return
    }
    await cancel(item.id)
  }

  browser.downloads.onCreated.addListener((item) => {
    void created(item).catch(async () => {
      pending.delete(item.id)
      try {
        const configuration = await navigation.settings()
        if (configuration.navigation_gate?.failure_mode === 'fail_closed') await browser.downloads.cancel(item.id)
        else await browser.downloads.resume(item.id)
      } catch { /* the item remains paused when no failure policy can be read */ }
    })
  })
  return {
    pending: async (message) => {
      const record = pending.get(message.download_id)
      if (!record || record.expires <= Date.now() || record.response?.decision?.action !== 'warn') return null
      return { url: record.url, response: record.response, file_extension: record.file_extension, declared_size: record.declared_size }
    },
    resume: async (message) => resume(message.download_id),
    cancel: async (message) => cancel(message.download_id),
    authorizeOverride(message, response) {
      if (response?.decision?.action !== 'allow') return
      for (const record of pending.values()) if (record.response?.attempt_id === message.attempt_id) record.authorized = true
    },
  }
}
