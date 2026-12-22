import { copyFile, mkdir, readFile, rm, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { packageLayout } from '../server/browser_sensor_package.mjs'

const directory = path.dirname(fileURLToPath(import.meta.url))
const sourceDir = path.resolve(directory, '../../browser-extension')
const destinationDir = path.join(sourceDir, 'unpacked')
const { manifest, files } = await packageLayout(sourceDir)
const existing = JSON.parse(await readFile(path.join(destinationDir, 'manifest.json'), 'utf8'))
if (typeof existing.key !== 'string' || !existing.key || existing.key.includes('PRIVATE KEY')) throw new Error('The production unpacked package requires its established public key.')
for (const generated of ['dist', 'assets']) await rm(path.join(destinationDir, generated), { recursive: true, force: true })
for (const relative of files.slice(1)) {
  const destination = path.join(destinationDir, relative)
  await mkdir(path.dirname(destination), { recursive: true })
  await copyFile(path.join(sourceDir, relative), destination)
}
await writeFile(path.join(destinationDir, 'manifest.json'), `${JSON.stringify({ ...manifest, key: existing.key }, null, 2)}\n`)
console.log(`Prepared unpacked Themis Browser Sensor ${manifest.version} with the established public extension identity.`)
