import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto'
import { cp, mkdir, readFile, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const extensionRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const buildRoot = path.join(extensionRoot, '.build', 'fixture')
const extensionOutput = path.join(buildRoot, 'extension')
const configRoot = path.join(buildRoot, 'config')
await mkdir(extensionOutput, { recursive: true })
await mkdir(configRoot, { recursive: true })
await cp(path.join(extensionRoot, 'dist'), path.join(extensionOutput, 'dist'), { recursive: true })
await cp(path.join(extensionRoot, 'assets'), path.join(extensionOutput, 'assets'), { recursive: true })

const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
const publicDer = publicKey.export({ type: 'spki', format: 'der' })
const manifestKey = publicDer.toString('base64')
const digest = createHash('sha256').update(publicDer).digest()
const extensionId = [...digest.subarray(0, 16)]
  .flatMap((value) => [String.fromCharCode(97 + (value >> 4)), String.fromCharCode(97 + (value & 15))])
  .join('')
const manifest = JSON.parse(await readFile(path.join(extensionRoot, 'manifest.fixture.json'), 'utf8'))
manifest.key = manifestKey
await writeFile(path.join(extensionOutput, 'manifest.json'), JSON.stringify(manifest, null, 2), 'utf8')
await writeFile(path.join(buildRoot, 'extension-id.txt'), extensionId, 'utf8')
await writeFile(path.join(buildRoot, 'local-token.txt'), randomBytes(32).toString('hex'), 'utf8')
console.log(JSON.stringify({ extensionId, buildRoot, configRoot, extensionOutput }))
