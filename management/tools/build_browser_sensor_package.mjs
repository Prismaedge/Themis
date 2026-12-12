import { copyFile, mkdir } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { ensureBrowserSensorPackage } from '../server/browser_sensor_package.mjs'

const directory = path.dirname(fileURLToPath(import.meta.url))
const repo = path.resolve(directory, '../..')
process.env.THEMIS_DATA_DIR ||= path.join(repo, 'management', 'data')
process.env.THEMIS_MANAGEMENT_PUBLIC_URL ||= 'http://10.128.1.93:8081'
process.env.THEMIS_BROWSER_SENSOR_CODEBASE ||= `${process.env.THEMIS_MANAGEMENT_PUBLIC_URL}/browser-sensor/themis-browser-sensor.crx`

const result = await ensureBrowserSensorPackage()
const packageDir = path.join(repo, 'browser-extension', 'package')
await mkdir(packageDir, { recursive: true })
await copyFile(result.crxPath, path.join(packageDir, 'themis-browser-sensor.crx'))
await copyFile(result.manifestPath, path.join(packageDir, 'manifest.xml'))

console.log(JSON.stringify({
  id: result.id,
  version: result.version,
  sha256: result.sha256,
  files: ['browser-extension/package/themis-browser-sensor.crx', 'browser-extension/package/manifest.xml'],
}, null, 2))
