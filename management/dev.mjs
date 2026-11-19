import { spawn } from 'node:child_process'

const api = spawn(process.execPath, ['server/index.mjs'], { stdio: 'inherit', env: process.env })
const viteArgs = ['node_modules/vite/bin/vite.js', ...process.argv.slice(2)]
const vite = spawn(process.execPath, viteArgs, { stdio: 'inherit', env: process.env })
let stopping = false

function stop(code = 0) {
  if (stopping) return
  stopping = true
  api.kill()
  vite.kill()
  setTimeout(() => process.exit(code), 100)
}

api.on('error', () => stop(1))
vite.on('error', () => stop(1))
api.on('exit', (code) => { if (!stopping && code) stop(code) })
vite.on('exit', (code) => { if (!stopping) stop(code || 0) })
process.on('SIGINT', () => stop(0))
process.on('SIGTERM', () => stop(0))
