const port = Number(process.argv[2])
const targetId = process.argv[3]
const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()
const target = targets.find((item) => item.id === targetId)
if (!target) throw new Error('fixture target not found')
const socket = new WebSocket(target.webSocketDebuggerUrl)
let nextID = 1
const pending = new Map()
const errors = []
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
  if (message.method === 'Runtime.exceptionThrown') errors.push(String(message.params.exceptionDetails?.exception?.description || message.params.exceptionDetails?.text || 'script error').slice(0, 2000))
})
await new Promise((resolve) => socket.addEventListener('open', resolve, { once: true }))
await call('Runtime.enable')
await call('Page.enable')
await call('Page.reload', { ignoreCache: true })
await new Promise((resolve) => setTimeout(resolve, 3000))
const state = await call('Runtime.evaluate', {
  expression: "JSON.stringify({ready:document.documentElement.dataset.themisReady||'',observation:document.documentElement.dataset.themisObservation||'',provider:document.documentElement.dataset.themisProvider||'',pdfError:document.documentElement.dataset.themisPdfError||''})",
  returnByValue: true,
})
console.log(JSON.stringify({ state: state.result?.value || '', errors }))
socket.close()
