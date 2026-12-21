import { createHash, createPublicKey, generateKeyPairSync } from 'node:crypto'
import { chmodSync, existsSync } from 'node:fs'
import { copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import ChromeExtension from 'crx'

const directory = path.dirname(fileURLToPath(import.meta.url))
let pendingPackage

async function buildPackage(sourceDir, privateKeyPem, codebase) {
  const extension = new ChromeExtension({ privateKey: privateKeyPem, codebase })
  await extension.load(sourceDir)
  const crx = await extension.pack()
  return { crx, updateXML: extension.generateUpdateXML() }
}

export async function packBrowserSensor({ sourceDir, privateKeyPem, codebase }) {
  return (await buildPackage(sourceDir, privateKeyPem, codebase)).crx
}

export function extensionId(privateKeyPem) {
  const publicKey = createPublicKey(privateKeyPem).export({ type: 'spki', format: 'der' })
  const digest = createHash('sha256').update(publicKey).digest()
  let id = ''
  for (const byte of digest.subarray(0, 16)) {
    id += String.fromCharCode(97 + (byte >> 4), 97 + (byte & 15))
  }
  return id
}

export async function ensurePrivateKey(dataDir) {
  const keyPath = path.join(dataDir, 'browser-sensor-private.pem')
  if (!existsSync(keyPath)) {
    const pair = generateKeyPairSync('rsa', { modulusLength: 2048 })
    const pem = pair.privateKey.export({ type: 'pkcs8', format: 'pem' })
    return (async () => {
      await writeFile(keyPath, pem, { mode: 0o600, flag: 'wx' })
      chmodSync(keyPath, 0o600)
      return pem
    })()
  }
  chmodSync(keyPath, 0o600)
  return readFile(keyPath, 'utf8')
}

export async function packageLayout(sourceDir) {
  const manifest = JSON.parse(await readFile(path.join(sourceDir, 'manifest.json'), 'utf8'))
  if (manifest.manifest_version !== 3 || !/^\d+\.\d+\.\d+$/.test(manifest.version)) throw new Error('invalid browser sensor manifest')
  const scripts = [manifest.background?.service_worker, ...(manifest.content_scripts || []).flatMap((item) => item.js || [])].filter(Boolean)
  const icons = Object.values(manifest.icons || {})
  const resources = (manifest.web_accessible_resources || []).flatMap((item) => item.resources || [])
  for (const relative of resources) {
    if (typeof relative !== 'string' || !/^(?:dist|assets)\/[a-z0-9._-]+$|^navigation-gate\.(?:html|css)$/i.test(relative)) throw new Error('invalid browser sensor resource path')
  }
  for (const relative of scripts) {
    if (!/^dist\/[a-z0-9._-]+$/i.test(relative)) throw new Error('invalid browser sensor script path')
  }
  for (const relative of icons) {
    if (typeof relative !== 'string' || !/^assets\/[a-z0-9._-]+$/i.test(relative)) throw new Error('invalid browser sensor icon path')
  }
  return { manifest, files: ['manifest.json', ...new Set([...scripts, ...icons, ...resources, 'dist/pdf.worker.mjs'])] }
}

async function sourceFingerprint(sourceDir, files) {
  const hash = createHash('sha256')
  for (const relative of files) {
    hash.update(relative)
    hash.update(await readFile(path.join(sourceDir, relative)))
  }
  return hash.digest('hex')
}

function publicCodebase() {
  const value = process.env.THEMIS_BROWSER_SENSOR_CODEBASE || `${process.env.THEMIS_MANAGEMENT_PUBLIC_URL || 'http://127.0.0.1:8787'}/browser-sensor/themis-browser-sensor.crx`
  const url = new URL(value)
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) throw new Error('invalid browser sensor codebase')
  return url.toString()
}

async function ensureBrowserSensorPackageInternal() {
  const dataDir = process.env.THEMIS_DATA_DIR || path.resolve(directory, '../data')
  const sourceDir = process.env.THEMIS_BROWSER_SENSOR_SOURCE_DIR || path.resolve(directory, '../../browser-extension')
  const codebase = publicCodebase()
  await mkdir(dataDir, { recursive: true })
  const privateKeyPem = await ensurePrivateKey(dataDir)
  const id = extensionId(privateKeyPem)
  const { manifest, files } = await packageLayout(sourceDir)
  const fingerprint = await sourceFingerprint(sourceDir, files)
  const crxPath = path.join(dataDir, 'themis-browser-sensor.crx')
  const manifestPath = path.join(dataDir, 'themis-browser-sensor-manifest.xml')
  const cachePath = path.join(dataDir, 'browser-sensor-package.json')
  try {
    const cached = JSON.parse(await readFile(cachePath, 'utf8'))
    if (cached.sourceFingerprint === fingerprint && cached.codebase === codebase && cached.result?.id === id && existsSync(crxPath) && existsSync(manifestPath)) {
      return cached.result
    }
  } catch {
    // A missing or invalid cache is rebuilt from the signed source package.
  }
  const staging = await mkdtemp(path.join(tmpdir(), 'themis-browser-sensor-'))
  try {
    await mkdir(path.join(staging, 'dist'), { recursive: true })
    for (const relative of files.slice(1)) {
      const destination = path.join(staging, relative)
      await mkdir(path.dirname(destination), { recursive: true })
      await copyFile(path.join(sourceDir, relative), destination)
    }
    manifest.update_url = new URL('manifest.xml', codebase).toString()
    await writeFile(path.join(staging, 'manifest.json'), JSON.stringify(manifest))
    const { crx, updateXML } = await buildPackage(staging, privateKeyPem, codebase)
    // Chrome's off-store update check can reject an explicit prodversionmin
    // constraint it does not recognize; omit it so the forcelist applies.
    const sanitizedUpdateXML = String(updateXML).replace(/\s*prodversionmin='[^']*'/g, '')
    const result = {
      id,
      version: manifest.version,
      sha256: createHash('sha256').update(crx).digest('hex'),
      crxPath,
      manifestPath,
    }
    await writeFile(crxPath, crx)
    await writeFile(manifestPath, sanitizedUpdateXML)
    await writeFile(cachePath, JSON.stringify({ sourceFingerprint: fingerprint, codebase, result }), { mode: 0o600 })
    return result
  } finally {
    await rm(staging, { recursive: true, force: true })
  }
}

export async function ensureBrowserSensorPackage() {
  if (pendingPackage) return pendingPackage
  pendingPackage = ensureBrowserSensorPackageInternal()
  try {
    return await pendingPackage
  } finally {
    pendingPackage = undefined
  }
}
