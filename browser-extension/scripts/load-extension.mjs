const port = Number(process.argv[2])
const extensionPath = process.argv[3]
if (!Number.isInteger(port) || !extensionPath) throw new Error('Usage: load-extension.mjs <port> <extension-path>')
const version = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json()
const socket = new WebSocket(version.webSocketDebuggerUrl)
let nextID = 1
const pending = new Map()
function call(method, params = {}) {
  return new Promise((resolve, reject) => {
    const id = nextID++
    pending.set(id, { resolve, reject })
    socket.send(JSON.stringify({ id, method, params }))
  })
}
socket.addEventListener('message', (event) => {
  const message = JSON.parse(event.data)
  if (message.id && pending.has(message.id)) {
    const { resolve, reject } = pending.get(message.id)
    pending.delete(message.id)
    if (message.error) reject(new Error(JSON.stringify(message.error)))
    else resolve(message.result)
  }
})
socket.addEventListener('open', async () => {
  try {
    const result = await call('Extensions.loadUnpacked', { path: extensionPath })
    console.log(JSON.stringify(result))
  } catch (error) {
    console.error(error.message)
    process.exitCode = 1
  } finally {
    socket.close()
  }
})
