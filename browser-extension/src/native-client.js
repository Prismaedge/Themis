export function createNativeClient(hostName = 'com.prismaedge.themis') {
  let port
  let pending

  function connect() {
    if (port) return port
    const connection = chrome.runtime.connectNative(hostName)
    port = connection
    connection.onMessage.addListener((message) => {
      if (port !== connection || !pending) return
      const request = pending
      pending = undefined
      clearTimeout(request.timer)
      request.resolve(message)
    })
    connection.onDisconnect.addListener(() => {
      if (port !== connection) return
      port = undefined
      if (pending) {
        const request = pending
        pending = undefined
        clearTimeout(request.timer)
        request.resolve({ status: 'unavailable', reason_code: 'agent_unavailable' })
      }
    })
    return connection
  }

  return {
    post(message, timeoutMs = 30000) {
      if (pending) return Promise.resolve({ status: 'incomplete', reason_code: 'invalid_stream' })
      const connection = connect()
      const timeout = Number.isInteger(timeoutMs) && timeoutMs > 0 ? timeoutMs : 30000
      return new Promise((resolve) => {
        const request = { resolve, timer: undefined }
        pending = request
        request.timer = setTimeout(() => {
          if (pending !== request) return
          pending = undefined
          resolve({ status: 'unavailable', reason_code: 'inspection_timeout' })
          try { connection.disconnect() } catch { /* disconnected */ }
        }, timeout)
        try {
          connection.postMessage(message)
        } catch {
          if (pending === request) pending = undefined
          clearTimeout(request.timer)
          resolve({ status: 'unavailable', reason_code: 'agent_unavailable' })
        }
      })
    },
    close() {
      const connection = port
      port = undefined
      if (pending) {
        const request = pending
        pending = undefined
        clearTimeout(request.timer)
        request.resolve({ status: 'unavailable', reason_code: 'agent_unavailable' })
      }
      if (connection) {
        try { connection.disconnect() } catch { /* already disconnected */ }
      }
    },
  }
}
