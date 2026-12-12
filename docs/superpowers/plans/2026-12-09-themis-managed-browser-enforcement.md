# Themis Managed Browser Installation and Upload Enforcement Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver a managed Chrome/Edge extension that installs with the Themis agent, inspects supported uploads locally with Pipelock, and enforces audit/block policy with configurable failure handling.

**Architecture:** Management signs and serves one CRX package, the installer registers its exact native-messaging origin and managed browser policy, and the extension stages file actions before provider handlers receive them. Modern Office extraction reuses the existing agent parser, PDF text extraction uses browser-bundled `pdf.js`, and legacy Office files use bounded read-only Office automation when available.

**Tech Stack:** Go 1.26.11, Node 24, Manifest V3, `crx` 6.0.0, `pdfjs-dist` 6.5.438, Windows PowerShell COM automation, Chrome and Edge enterprise extension policy.

## Global Constraints

- Supported extensions are `.doc`, `.docx`, `.xls`, `.xlsx`, `.ppt`, `.pptx`, `.pdf`, `.txt`, and `.csv`.
- Audit mode never blocks. A confirmed block requires an active `block` policy and confirmed finding.
- `inspection_failure_mode` is `fail_open` by default and accepts only `fail_open` or `fail_closed`.
- Unsupported, incomplete, paused, timed-out, or unavailable inspection follows `inspection_failure_mode` and is never marked clean.
- No raw content, matched values, provider cookies, channel tokens, Management tokens, or signing private keys enter logs or public responses.
- The transport SHA-256 digest remains the digest of the original bytes. Correlation normalization is separate.
- CRX uses `Content-Type: application/x-chrome-extension`; its update manifest uses `Content-Type: application/xml`.
- The CRX private key remains in the Management data directory with mode `0600` and is never committed.
- Only `GET /browser-sensor/manifest.xml` and `GET /browser-sensor/themis-browser-sensor.crx` are unauthenticated additions.
- Do not restart or close the user's normal browser. Use isolated Chrome/Edge profiles for tests.
- Do not implement desktop kernel drivers in this plan.
- Preserve existing working-tree edits. Optional `BrowserContinue` and `BrowserFailClosed` policy metadata must not override the approved `inspection_failure_mode` behavior.
- Every task uses a failing test before implementation and commits only its reviewed files.

---

### Task 1: Management failure-mode settings

**Files:**
- Create: `management/server/browser_sensor_settings.mjs`
- Create: `management/server/browser_sensor_settings.test.mjs`
- Modify: `management/server/index.mjs`
- Modify: `management/src/types.ts`
- Modify: `management/src/api.ts`
- Create: `management/src/BrowserSensorSettings.tsx`
- Modify: `management/src/views.tsx`
- Modify: `management/src/App.tsx`
- Create: `management/tests/browser-sensor-settings-ui.test.mjs`

**Interfaces:**
- Produces: `getBrowserSensorSettings(store)` and `updateBrowserSensorSettings(store, patch)`.
- Produces: authenticated `GET/PATCH /api/browser-sensor/settings`.
- Produces DTO `{ inspection_failure_mode: 'fail_open' | 'fail_closed', updated_at: string }`.

- [ ] **Step 1: Write the failing settings tests**

```js
import test from 'node:test'
import assert from 'node:assert/strict'
import { getBrowserSensorSettings, updateBrowserSensorSettings } from './browser_sensor_settings.mjs'

test('browser sensor failure mode defaults, validates, and persists', () => {
  const store = {}
  assert.equal(getBrowserSensorSettings(store).inspection_failure_mode, 'fail_open')
  const updated = updateBrowserSensorSettings(store, { inspection_failure_mode: 'fail_closed' })
  assert.equal(updated.inspection_failure_mode, 'fail_closed')
  assert.ok(updated.updated_at)
  assert.throws(() => updateBrowserSensorSettings(store, { inspection_failure_mode: 'invalid' }), /fail_open or fail_closed/)
  assert.equal(getBrowserSensorSettings(store).inspection_failure_mode, 'fail_closed')
})
```

Add the console UI test in `management/tests/browser-sensor-settings-ui.test.mjs`:

```js
import test from 'node:test'
import assert from 'node:assert/strict'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { BrowserSensorSettings } from '../src/BrowserSensorSettings.tsx'

test('Management exposes fail-open and fail-closed choices', () => {
  const html = renderToStaticMarkup(createElement(BrowserSensorSettings, {
    settings: { inspection_failure_mode: 'fail_open', updated_at: '' },
    onUpdate: async () => {},
  }))
  assert.match(html, /Fail open/)
  assert.match(html, /Fail closed/)
  assert.match(html, /inspection_failure_mode/)
})
```

- [ ] **Step 2: Run the test and verify RED**

Run: `node --test server/browser_sensor_settings.test.mjs`
Expected: FAIL because the module does not exist.

- [ ] **Step 3: Implement the settings boundary**

```js
const failureModes = new Set(['fail_open', 'fail_closed'])

export function getBrowserSensorSettings(store) {
  const settings = store.browser_sensor_settings || {}
  return {
    inspection_failure_mode: settings.inspection_failure_mode || 'fail_open',
    updated_at: settings.updated_at || '',
  }
}

export function updateBrowserSensorSettings(store, patch) {
  if (!patch || !failureModes.has(patch.inspection_failure_mode)) {
    throw new Error('inspection_failure_mode must be fail_open or fail_closed')
  }
  store.browser_sensor_settings = {
    inspection_failure_mode: patch.inspection_failure_mode,
    updated_at: new Date().toISOString(),
  }
  return getBrowserSensorSettings(store)
}
```

Add `GET /api/browser-sensor/settings` next to the existing settings routes. Add `PATCH` with the same authentication and `await persist(store)` pattern used by Guardrail settings. Add the TypeScript type and API methods without changing existing Presidio or Guardrail interfaces.

Create `BrowserSensorSettings.tsx`:

```tsx
import { useState } from 'react'
import type { BrowserSensorSettings as BrowserSensorSettingsDto } from './types'

export function BrowserSensorSettings({ settings, onUpdate }: {
  settings: BrowserSensorSettingsDto
  onUpdate: (patch: { inspection_failure_mode: 'fail_open' | 'fail_closed' }) => Promise<void>
}) {
  const [mode, setMode] = useState(settings.inspection_failure_mode)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const apply = async () => {
    setSaving(true); setError('')
    try { await onUpdate({ inspection_failure_mode: mode }) }
    catch (cause) { setError(cause instanceof Error ? cause.message : 'Unable to apply browser setting') }
    finally { setSaving(false) }
  }
  return <section aria-label="Browser sensor settings" className="space-y-3 rounded-xl border border-slate-800 p-5">
    <h3 className="text-sm font-semibold text-slate-100">Browser upload inspection failure mode</h3>
    <p className="text-xs text-slate-500">Used only for unsupported, incomplete, paused, timed-out, or unavailable attachment inspection under block policy.</p>
    <label className="block text-sm text-slate-300">Inspection failure mode
      <select name="inspection_failure_mode" value={mode} onChange={(event) => setMode(event.target.value as typeof mode)} className="mt-2 block min-h-11 rounded-lg border border-slate-700 bg-[#0e1d28] px-3 text-slate-200">
        <option value="fail_open">Fail open</option>
        <option value="fail_closed">Fail closed</option>
      </select>
    </label>
    {error && <div role="alert" className="text-sm text-red-200">{error}</div>}
    <button type="button" disabled={saving} onClick={() => { void apply() }} className="min-h-11 rounded-lg bg-teal-300 px-4 text-sm font-semibold text-[#082023] disabled:opacity-40">{saving ? 'Applying…' : 'Apply browser setting'}</button>
  </section>
}
```

Add `updateBrowserSensor` in `App.tsx` using `api.updateBrowserSensorSettings(patch)` followed by `await refresh(true)`. Add the settings and callback to `Policies` in `views.tsx`, rendering `<BrowserSensorSettings settings={browserSensorSettings} onUpdate={onUpdateBrowserSensor} />` alongside the existing Presidio and Guardrail controls.

- [ ] **Step 4: Verify GREEN**

Run: `node --test server/browser_sensor_settings.test.mjs tests/browser-sensor-settings-ui.test.mjs`
Expected: PASS for the API validation and rendered fail-open/fail-closed console control.

- [ ] **Step 5: Commit**

```bash
git add management/server/browser_sensor_settings.mjs management/server/browser_sensor_settings.test.mjs management/server/index.mjs management/src/types.ts management/src/api.ts management/src/BrowserSensorSettings.tsx management/src/views.tsx management/src/App.tsx management/tests/browser-sensor-settings-ui.test.mjs
git commit -m "Add configurable browser inspection failure mode"
```

---

### Task 2: Signed browser policy and agent decision mapping

**Files:**
- Modify: `management/server/index.mjs`
- Create: `management/server/browser_sensor_signing.test.mjs`
- Modify: `agent/themis/browser_snapshot.go`
- Modify: `agent/cmd/themis/policy.go`
- Modify: `agent/cmd/themis/browser_evidence.go`
- Create: `agent/cmd/themis/browser_decision_test.go`

**Interfaces:**
- Management adds signed `browser_sensor`, `browser_sensor_payload`, and `browser_sensor_signature` fields.
- Go adds `signedBrowserSensor` and `themis.BrowserPolicy{Action, FailureMode}`.
- `Engine.SetBrowserPolicy(policy)` stores an immutable policy for `BrowserScanSnapshot()`.
- `completeBrowserObservation` returns `Response.Decision` using the existing `browserproto.BrowserDecision`.

- [ ] **Step 1: Add failing Management and Go tests**

Management test:

```js
import test from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const directory = path.dirname(fileURLToPath(import.meta.url))

test('browser sensor settings are included in a separately signed manifest', async (t) => {
  const dataDir = await mkdtemp(path.join(tmpdir(), 'themis-browser-signing-'))
  await writeFile(path.join(dataDir, 'store.json'), JSON.stringify({ version: 1, events: [], policies: [], endpoints: [] }))
  const port = 19000 + Math.floor(Math.random() * 500)
  const base = `http://127.0.0.1:${port}`
  const child = spawn(process.execPath, [path.join(directory, 'index.mjs')], {
    env: { ...process.env, THEMIS_DATA_DIR: dataDir, THEMIS_MANAGEMENT_PORT: String(port), THEMIS_MANAGEMENT_HOST: '127.0.0.1', THEMIS_MANAGEMENT_TOKEN: 'browser-signing-test' },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  t.after(async () => { child.kill(); await rm(dataDir, { recursive: true, force: true }) })
  for (let attempt = 0; attempt < 80; attempt += 1) {
    try { if ((await fetch(`${base}/api/health`)).ok) break } catch { /* server is starting */ }
    await new Promise((resolve) => setTimeout(resolve, 100))
  }
  const settings = await fetch(`${base}/api/browser-sensor/settings`, {
    method: 'PATCH', headers: { Authorization: 'Bearer browser-signing-test', 'Content-Type': 'application/json' },
    body: JSON.stringify({ inspection_failure_mode: 'fail_closed' }),
  })
  assert.equal(settings.status, 200)
  const response = await fetch(`${base}/api/policies/signed`, { headers: { Authorization: 'Bearer browser-signing-test' } })
  const manifest = await response.json()
  assert.equal(manifest.browser_sensor.inspection_failure_mode, 'fail_closed')
  assert.equal(manifest.browser_sensor_payload, `${manifest.version}\n${JSON.stringify(manifest.browser_sensor)}`)
  assert.equal(typeof manifest.browser_sensor_signature, 'string')
  assert.ok(manifest.browser_sensor_signature.length > 100)
})
```

Go test:

```go
func TestBrowserObservationMapsConfirmedBlock(t *testing.T) {
    sink := &recordingBrowserSink{}
    engine, err := themis.NewEngine(themis.Options{Mode: "balanced", Sinks: []themis.EvidenceSink{sink}})
    if err != nil { t.Fatal(err) }
    defer engine.Close()
    engine.SetBrowserPolicy(themis.BrowserPolicy{Action: "block", FailureMode: "fail_closed"})
    content := []byte("customer_id,email,hkid\n1,user@example.com,AB1234567\n")
    message := browserTestMessage()
    message.ArtifactKind = "attachment"
    message.MediaType = "text/csv"
    message.DeclaredSize = len(content)
    response := completeBrowserObservation(context.Background(), engine, CompletedAttempt{Message: message, Content: content, StartedAt: time.Now(), EndedAt: time.Now()})
    if response.Decision == nil || response.Decision.Action != "block" {
        t.Fatalf("decision=%+v", response.Decision)
    }
    if response.Decision.ContentFingerprint == "" || response.Decision.ExpiresAt.IsZero() {
        t.Fatal("decision identity or expiry missing")
    }
}
```

- [ ] **Step 2: Verify RED**

Run: `go test ./cmd/themis -run TestBrowserObservationMapsConfirmedBlock -count=1`
Expected: FAIL because `SetBrowserPolicy` and the decision producer are missing.

- [ ] **Step 3: Add the signed policy and mapping**

Add to the Management signed-manifest response without changing the existing policy/profile signatures:

```js
function signedBrowserSensorManifest(store, version) {
  const value = { inspection_failure_mode: getBrowserSensorSettings(store).inspection_failure_mode }
  const payload = `${version}\n${JSON.stringify(value)}`
  return {
    browser_sensor: value,
    browser_sensor_payload: payload,
    browser_sensor_signature: signPayload(null, Buffer.from(payload), updateKeys.privateKeyPem).toString('base64'),
  }
}
```

Import `getBrowserSensorSettings` from `./browser_sensor_settings.mjs`. Spread `...signedBrowserSensorManifest(store, version)` into the response returned by `signedPolicyManifest`.

Add these Go definitions:

```go
type BrowserPolicy struct {
    Action       string
    FailureMode  string
}

func (e *Engine) SetBrowserPolicy(policy BrowserPolicy) {
    e.policyMu.Lock()
    defer e.policyMu.Unlock()
    if policy.Action == "" { policy.Action = "observe" }
    if policy.FailureMode == "" { policy.FailureMode = "fail_open" }
    e.browserPolicy = policy
}
```

Add `browserPolicy BrowserPolicy` to `Engine` and return it from `BrowserScanSnapshot`.

Add optional `BrowserContinue *bool` and `BrowserFailClosed *bool` JSON fields to `signedPolicyItem` for compatibility with the existing working-tree projection test. They remain metadata only and never override `inspection_failure_mode`.

Include the projection used by that test:

```go
type browserPolicyProjection struct {
    Action        string
    AllowContinue bool
    FailClosed    bool
}

func browserPolicyFor(policies []signedPolicyItem) browserPolicyProjection {
    projected := browserPolicyProjection{Action: "observe"}
    for _, policy := range policies {
        if policy.ID != "secret-egress" || !policy.Enabled { continue }
        projected.Action = policy.Action
        if policy.BrowserContinue != nil { projected.AllowContinue = *policy.BrowserContinue }
        if policy.BrowserFailClosed != nil { projected.FailClosed = *policy.BrowserFailClosed }
    }
    return projected
}
```

Add these exact Go DTO definitions and fields to `signedPolicyManifest`:

```go
type signedBrowserSensor struct {
    InspectionFailureMode string `json:"inspection_failure_mode"`
}

// Add to signedPolicyManifest without changing the existing payload fields.
BrowserSensor           *signedBrowserSensor `json:"browser_sensor"`
BrowserSensorPayload    string               `json:"browser_sensor_payload"`
BrowserSensorSignature  string               `json:"browser_sensor_signature"`
```

Verify `browser_sensor_payload` with the existing Ed25519 public key before applying it. After `browser.ApplyPolicies`, map the enabled `secret-egress` action and verified failure mode into `engine.SetBrowserPolicy`.

In `completeBrowserObservation`, always include a decision for attachments. Use a 30-second expiry, the existing content fingerprint, safe finding summaries, and:

```go
action := "allow"
reason := response.ReasonCode
if len(decision.Findings) > 0 && snapshot.BrowserPolicy.Action == "block" {
    action = "block"
    reason = "sensitive_data"
} else if response.Status != browserproto.StatusObserved && snapshot.BrowserPolicy.FailureMode == "fail_closed" {
    action = "block"
}
```

Set `AllowContinue` to `action != "block"`, set `FailClosed` from the policy, and retain `PolicyHash`, `ReasonCode`, `ExpiresAt`, `ContentFingerprint`, and safe `Findings`.

- [ ] **Step 4: Verify GREEN**

Run: `go test ./cmd/themis -run 'BrowserObservation|BrowserDecision' -count=1`
Expected: PASS, including the existing policy projection test.

- [ ] **Step 5: Commit**

```bash
git add management/server/index.mjs management/server/browser_sensor_signing.test.mjs agent/themis/browser_snapshot.go agent/cmd/themis/policy.go agent/cmd/themis/browser_evidence.go agent/cmd/themis/browser_decision_test.go
git commit -m "Map signed browser policy to attachment verdicts"
```

---

### Task 3: Capture-phase upload gate

**Files:**
- Modify: `browser-extension/src/provider-adapters.js`
- Modify: `browser-extension/src/content.js`
- Modify: `browser-extension/src/fixture-content.js`
- Modify: `browser-extension/src/capture-events.js`
- Modify: `browser-extension/src/service-worker.js`
- Create: `browser-extension/src/upload-gate.js`
- Create: `browser-extension/test/upload-gate.test.mjs`

**Interfaces:**
- `stageFiles(event)` returns an immutable `File[]` snapshot and prevents provider propagation.
- `restoreFiles(target, files)` restores a file input with `DataTransfer`.
- `replayFileAction(event, files)` replays one marked action without recapture.
- `captureWithProvider(provider, root, emit, report)` accepts a separate outcome-reporting callback; existing three-argument callers remain valid.
- Agent decision `action === 'block'` suppresses replay; all other normalized outcomes follow the agent's failure-mode verdict.

- [ ] **Step 1: Add failing gate tests**

```js
import test from 'node:test'
import assert from 'node:assert/strict'
import { stageFiles, restoreFiles, replayFileAction } from './upload-gate.js'

class TestDataTransfer {
  #files = []
  constructor() { this.items = { add: (file) => this.#files.push(file) } }
  get files() { return this.#files }
}
globalThis.DataTransfer = TestDataTransfer

test('upload gate prevents initial delivery and restores allowed files once', () => {
  let prevented = false
  const file = { name: 'synthetic.csv', size: 12 }
  const input = { value: 'C:\\fake\\synthetic.csv', files: [file], dispatchCount: 0 }
  input.matches = () => true
  input.dispatchEvent = () => { input.dispatchCount += 1 }
  const event = {
    target: input,
    preventDefault() { prevented = true },
    stopImmediatePropagation() {},
  }
  const files = stageFiles(event)
  assert.equal(prevented, true)
  assert.equal(input.value, '')
  assert.deepEqual(files, [file])
  restoreFiles(input, files)
  assert.deepEqual(input.files, [file])
  replayFileAction(event, files)
  assert.equal(input.dispatchCount, 1)
})
```

- [ ] **Step 2: Verify RED**

Run: `node --test test/upload-gate.test.mjs`
Expected: FAIL because the gate module is missing.

- [ ] **Step 3: Implement the gate**

```js
export function stageFiles(event) {
  const files = [...(event.target?.files || event.dataTransfer?.files || [])]
  if (!files.length) return []
  event.preventDefault()
  event.stopImmediatePropagation()
  if (event.target?.matches?.('input[type="file"]')) event.target.value = ''
  return files
}

export function restoreFiles(target, files) {
  const transfer = new DataTransfer()
  for (const file of files) transfer.items.add(file)
  target.files = transfer.files
}

export function replayFileAction(event, files) {
  if (event.target?.matches?.('input[type="file"]')) {
    restoreFiles(event.target, files)
    event.target.dispatchEvent(new Event('change', { bubbles: true }))
    return
  }
  const transfer = new DataTransfer()
  for (const file of files) transfer.items.add(file)
  event.target.dispatchEvent(new DragEvent('drop', { bubbles: true, cancelable: true, dataTransfer: transfer }))
}
```

Change `capture-events.js` so native responses are returned after being reported:

```js
function reportResponse(response, show) {
  show(response)
  return response
}
```

Use `return reportResponse(response, show)` for prompt and file completion, early failures, and abort responses. Return `inspectFile` or `submitPrompt` from `emitCaptureEvent` instead of discarding its result.

In `provider-adapters.js`, use this signature:

```js
export function captureWithProvider(provider, root, emit, report = () => {}) {
```

Register `change` and `drop` with `true` for capture phase. Track `pendingUploads` and a `replaying` boolean. When a replayed event is seen, return immediately. On a new file action, call `stageFiles`, increment `pendingUploads`, and use `await emit(...)` to obtain the response. When it completes:

```js
if (response.decision?.action === 'block') {
  report({ status: 'blocked', reason_code: response.decision.reason_code })
  return
}
replaying = true
try {
  replayFileAction(event, files)
} finally {
  replaying = false
}
```

Pass `showObservation` as the fourth argument in both `content.js` and `fixture-content.js`. Decrement pending state in `finally` and release file references after replay or block.

While `pendingUploads > 0`, Enter and click submission handlers must call `preventDefault`, stop propagation, and call `report({ status: 'incomplete', reason_code: 'inspection_pending' })`.

- [ ] **Step 4: Verify GREEN**

Run: `node --test test/upload-gate.test.mjs test/provider-adapters.test.mjs`
Expected: PASS, including existing Enter and click-echo tests.

- [ ] **Step 5: Commit**

```bash
git add browser-extension/src/provider-adapters.js browser-extension/src/content.js browser-extension/src/fixture-content.js browser-extension/src/capture-events.js browser-extension/src/service-worker.js browser-extension/src/upload-gate.js browser-extension/test/upload-gate.test.mjs
git commit -m "Gate browser uploads before provider delivery"
```

---

### Task 4: PDF and legacy Office extraction

**Files:**
- Modify: `browser-extension/package.json`
- Modify: `browser-extension/package-lock.json`
- Create: `browser-extension/src/pdf-text.js`
- Create: `browser-extension/scripts/copy-pdf-worker.mjs`
- Create: `browser-extension/fixtures/text-bearing.pdf`
- Create: `browser-extension/fixtures/image-only.pdf`
- Create: `browser-extension/test/pdf-text.test.mjs`
- Modify: `browser-extension/src/capture-events.js`
- Modify: `browser-extension/src/service-worker.js`
- Modify: `agent/internal/browserproto/message.go`
- Create: `agent/internal/browserproto/extraction_test.go`
- Modify: `agent/cmd/themis/browser_evidence.go`
- Create: `agent/cmd/themis/readers/Read-LegacyOffice.ps1`
- Create: `agent/cmd/themis/legacy_office_test.go`

**Interfaces:**
- `extractPdfText(bytes)` resolves to bounded plain text or throws `unsupported`.
- `Message` adds `file_extension`, `inspection_text_base64`, and `inspection_text_sha256`.
- The transport digest remains the original file SHA-256.
- `readLegacyOfficeText(ctx, data, extension)` returns text only for `.doc`, `.xls`, and `.ppt`.
- Extracted text is limited to 512 KiB before base64 encoding so the complete native frame stays below 1 MiB.

- [ ] **Step 1: Add failing extraction and protocol tests**

```go
func TestBrowserMessageAcceptsBoundedInspectionText(t *testing.T) {
    message := validMessage()
    message.Type = "complete"
    message.FileExtension = ".pdf"
    message.InspectionTextBase64 = base64.StdEncoding.EncodeToString([]byte("synthetic PDF text"))
    sum := sha256.Sum256([]byte("synthetic PDF text"))
    message.InspectionTextSHA256 = hex.EncodeToString(sum[:])
    if err := ValidateMessage(message); err != nil { t.Fatal(err) }
}
```

Generate synthetic PDF fixtures with the managed Python runtime:

```python
from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import letter
from PIL import Image
import os

os.makedirs('browser-extension/fixtures', exist_ok=True)
page = canvas.Canvas('browser-extension/fixtures/text-bearing.pdf', pagesize=letter)
page.drawString(72, 720, 'synthetic PDF marker')
page.save()
Image.new('RGB', (8, 8), 'white').save('browser-extension/fixtures/image-only.png')
page = canvas.Canvas('browser-extension/fixtures/image-only.pdf', pagesize=letter)
page.drawImage('browser-extension/fixtures/image-only.png', 72, 720, width=8, height=8)
page.save()
os.remove('browser-extension/fixtures/image-only.png')
```

Add executable browser tests:

```js
import test from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { extractPdfText } from '../src/pdf-text.js'

test('text-bearing PDF returns local extracted text', async () => {
  const data = await readFile(new URL('../fixtures/text-bearing.pdf', import.meta.url))
  assert.match(await extractPdfText(new Uint8Array(data)), /synthetic PDF marker/)
})

test('image-only PDF is unsupported rather than clean', async () => {
  const data = await readFile(new URL('../fixtures/image-only.pdf', import.meta.url))
  await assert.rejects(extractPdfText(new Uint8Array(data)), /unsupported/)
})
```

- [ ] **Step 2: Verify RED**

Run: `go test ./internal/browserproto -run TestBrowserMessageAcceptsBoundedInspectionText -count=1`
Expected: FAIL because the new fields are missing.

- [ ] **Step 3: Implement PDF extraction and protocol fields**

```js
import * as pdfjs from 'pdfjs-dist/legacy/build/pdf.mjs'

if (globalThis.chrome?.runtime?.getURL) {
  pdfjs.GlobalWorkerOptions.workerSrc = chrome.runtime.getURL('dist/pdf.worker.mjs')
}

export async function extractPdfText(bytes) {
  const task = pdfjs.getDocument({ data: bytes, isEvalSupported: false, useWorkerFetch: false })
  const document = await task.promise
  const pages = []
  for (let pageNumber = 1; pageNumber <= document.numPages; pageNumber += 1) {
    const page = await document.getPage(pageNumber)
    const content = await page.getTextContent()
    pages.push(content.items.map((item) => item.str).join(' '))
  }
  const text = pages.join('\n')
  if (!text.trim()) throw new Error('unsupported')
  return text
}
```

Add `scripts/copy-pdf-worker.mjs` and invoke it after both `build` and `build:fixture`:

```js
import { copyFileSync, mkdirSync } from 'node:fs'

mkdirSync(new URL('../dist', import.meta.url), { recursive: true })
copyFileSync(
  new URL('../node_modules/pdfjs-dist/legacy/build/pdf.worker.mjs', import.meta.url),
  new URL('../dist/pdf.worker.mjs', import.meta.url),
)
```

Add `pdfjs-dist` 6.5.438 and `crx` 6.0.0 only to their owning packages. Add the protocol fields:

```go
FileExtension         string `json:"file_extension,omitempty"`
InspectionTextBase64 string `json:"inspection_text_base64,omitempty"`
InspectionTextSHA256 string `json:"inspection_text_sha256,omitempty"`
```

Validate `file_extension` with `^\.[a-z0-9]{1,10}$`, reject extracted text over 512 KiB, and require a matching SHA-256 digest whenever extracted text is present.

For legacy files, embed and execute this bounded PowerShell reader with a context deadline:

```powershell
param(
  [Parameter(Mandatory=$true)][string]$FilePath,
  [ValidateSet('word','excel','ppt')][string]$Kind
)
$ErrorActionPreference = 'Stop'
$app = $null
try {
  $parts = @()
  if ($Kind -eq 'word') {
    $app = New-Object -ComObject Word.Application
    $app.AutomationSecurity = 3
    $document = $app.Documents.Open($FilePath, $false, $true)
    $parts += $document.Content.Text
    $document.Close($false)
  } elseif ($Kind -eq 'excel') {
    $app = New-Object -ComObject Excel.Application
    $app.AutomationSecurity = 3
    $book = $app.Workbooks.Open($FilePath, 0, $true)
    foreach ($sheet in $book.Worksheets) {
      $parts += $sheet.Name
      $parts += $sheet.UsedRange.Value2
    }
    $book.Close($false)
  } else {
    $app = New-Object -ComObject PowerPoint.Application
    $presentation = $app.Presentations.Open($FilePath, $true, $false, $false)
    foreach ($slide in $presentation.Slides) {
      foreach ($shape in $slide.Shapes) {
        if ($shape.HasTextFrame -and $shape.TextFrame2.HasText) { $parts += $shape.TextFrame2.TextRange.Text }
      }
    }
    $presentation.Close()
  }
  $text = ($parts -join "`n")
  if ([Text.Encoding]::UTF8.GetByteCount($text) -gt 524288) { throw 'inspection text exceeds 512 KiB' }
  [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text))
} finally {
  if ($null -ne $app) { $app.Quit() }
}
```

Use `//go:embed readers/Read-LegacyOffice.ps1`, secure temporary files with the original extension, `exec.CommandContext`, and no shell string concatenation. Missing Office or a failed reader returns an incomplete/unsupported outcome, never a clean result.

When extracted text exists, scan that text through local Pipelock. Call `attachment.Inspect` on the original bytes for size/hash/format evidence and mark coverage full only after successful extraction. Do not rescan the raw PDF for DLP after a successful text extraction.

- [ ] **Step 4: Verify GREEN and format coverage**

Run:

```bash
go test ./internal/browserproto ./cmd/themis -count=1
npm test
npm run build
```

Expected: all Go and browser tests pass. The format matrix covers `.doc`, `.docx`, `.xls`, `.xlsx`, `.ppt`, `.pptx`, `.pdf`, `.txt`, and `.csv`; encrypted, corrupt, truncated, and image-only cases follow the configured failure mode.

- [ ] **Step 5: Commit**

```bash
git add browser-extension/package.json browser-extension/package-lock.json browser-extension/src/pdf-text.js browser-extension/scripts/copy-pdf-worker.mjs browser-extension/fixtures/text-bearing.pdf browser-extension/fixtures/image-only.pdf browser-extension/test/pdf-text.test.mjs browser-extension/src/capture-events.js browser-extension/src/service-worker.js agent/internal/browserproto/message.go agent/internal/browserproto/extraction_test.go agent/cmd/themis/browser_evidence.go agent/cmd/themis/readers/Read-LegacyOffice.ps1 agent/cmd/themis/legacy_office_test.go
git commit -m "Add local PDF and legacy Office upload extraction"
```

---

### Task 5: CRX packager and authenticated metadata

**Files:**
- Modify: `management/package.json`
- Create: `management/server/browser_sensor_package.mjs`
- Create: `management/server/browser_sensor_package.test.mjs`
- Modify: `management/server/index.mjs`

**Interfaces:**
- `ensureBrowserSensorPackage()` returns `{ id, version, sha256, crxPath, manifestPath }`.
- Authenticated `GET /api/browser-sensor/metadata` returns the ID, version, digest, and minimum compatible agent version.
- No private-key field appears in the returned object.

- [ ] **Step 1: Add the failing package test**

```js
import test from 'node:test'
import assert from 'node:assert/strict'
import { ensureBrowserSensorPackage } from './browser_sensor_package.mjs'

test('CRX package identity and digest remain stable', async () => {
  const first = await ensureBrowserSensorPackage()
  const second = await ensureBrowserSensorPackage()
  assert.match(first.id, /^[a-p]{32}$/)
  assert.equal(first.id, second.id)
  assert.equal(first.sha256, second.sha256)
  assert.equal(first.privateKey, undefined)
  assert.equal(Object.hasOwn(first, 'privateKeyPem'), false)
})
```

Use an isolated `THEMIS_DATA_DIR` so the test does not touch production keys.

- [ ] **Step 2: Verify RED**

Run: `node --test server/browser_sensor_package.test.mjs`
Expected: FAIL because the packager does not exist.

- [ ] **Step 3: Implement the CRX packager**

Use `crx` 6.0.0:

```js
import ChromeExtension from 'crx'

export async function packBrowserSensor({ sourceDir, privateKeyPem, codebase }) {
  const extension = new ChromeExtension({ privateKey: privateKeyPem, codebase })
  await extension.load(sourceDir)
  return extension.pack()
}
```

Generate an RSA 2048 key pair once with `generateKeyPairSync('rsa', { modulusLength: 2048 })`, store the private key at `<THEMIS_DATA_DIR>/browser-sensor-private.pem` with mode `0600`, and reuse it on restart. Derive the ID from the SHA-256 of the DER public key: take the first 16 bytes and encode them as lowercase base32 using the `a` through `p` alphabet.

Use `generateUpdateXML()` for the update manifest and set `codebase` to the public CRX URL. Compute the CRX SHA-256 after packaging. Validate that the manifest version and package manifest version match.

- [ ] **Step 4: Verify GREEN**

Run: `node --test server/browser_sensor_package.test.mjs`
Expected: PASS; no private-key property appears in metadata.

- [ ] **Step 5: Commit**

```bash
git add management/package.json management/package-lock.json management/server/browser_sensor_package.mjs management/server/browser_sensor_package.test.mjs management/server/index.mjs
git commit -m "Package the Themis browser sensor as a stable CRX"
```

---

### Task 6: Public package routes and Docker source inclusion

**Files:**
- Modify: `management/server/index.mjs`
- Create: `management/server/browser_sensor_routes.test.mjs`
- Modify: `deploy/management.Dockerfile`

**Interfaces:**
- Public `GET /browser-sensor/manifest.xml` serves XML.
- Public `GET /browser-sensor/themis-browser-sensor.crx` serves `application/x-chrome-extension`.
- Other downloads still require authentication.
- The Docker image includes `browser-extension/` at `/browser-extension` for the packager.

- [ ] **Step 1: Write failing route tests**

```js
test('only browser package files are public', async () => {
  const manifest = await fetch('http://127.0.0.1:18789/browser-sensor/manifest.xml')
  assert.equal(manifest.status, 200)
  assert.match(manifest.headers.get('content-type') || '', /application\/xml/)
  const packageResponse = await fetch('http://127.0.0.1:18789/browser-sensor/themis-browser-sensor.crx')
  assert.equal(packageResponse.status, 200)
  assert.equal(packageResponse.headers.get('content-type'), 'application/x-chrome-extension')
  const other = await fetch('http://127.0.0.1:18789/downloads/agent-update-private.pem')
  assert.equal(other.status, 401)
})
```

Use a disposable Management instance and synthetic extension package; do not read or serve a production private key.

- [ ] **Step 2: Verify RED**

Run: `node --test server/browser_sensor_routes.test.mjs`
Expected: FAIL because the package routes do not exist.

- [ ] **Step 3: Implement narrowly scoped public routes**

Before the existing `authorized(req)` check, match only these two exact paths. Read only `manifestPath` and `crxPath` returned by `ensureBrowserSensorPackage`, set `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, and the required MIME types. Do not add a wildcard public download route.

Add to `deploy/management.Dockerfile` in the runtime stage:

```dockerfile
COPY --chown=themis:themis browser-extension /browser-extension
```

- [ ] **Step 4: Verify GREEN**

Run: `node --test server/browser_sensor_routes.test.mjs`
Expected: PASS, including `401` for an unrelated download.

- [ ] **Step 5: Commit**

```bash
git add management/server/index.mjs management/server/browser_sensor_routes.test.mjs deploy/management.Dockerfile
git commit -m "Serve the managed browser package through scoped routes"
```

---

### Task 7: Installer registration and managed browser policy

**Files:**
- Create: `browser-extension/scripts/Install-ThemisManagedBrowser.ps1`
- Create: `browser-extension/scripts/Remove-ThemisManagedBrowser.ps1`
- Modify: `browser-extension/scripts/Register-ThemisNativeHost.ps1`
- Modify: `scripts/install-windows.ps1`
- Modify: `scripts/uninstall-windows.ps1`
- Modify: `installer/themis.iss`
- Create: `installer/tests/managed-browser-policy.test.ps1`

**Interfaces:**
- `Install-ThemisManagedBrowser -ManagementUrl <url> -ManagementToken <token> -AgentBinary <path>` authenticates metadata, registers the exact origin, and adds Chrome/Edge force-list entries.
- `Remove-ThemisManagedBrowser -ExtensionId <id>` removes only matching Themis values.
- The installer never restarts existing browsers.

- [ ] **Step 1: Add failing installer policy tests**

```powershell
test 'managed policy uses the authenticated extension identity' {
    $metadata = @{ id = 'oigbpcjejefmijmpmomgfdhncgecaoop'; version = '0.1.0'; sha256 = ('a' * 64) }
    $result = Resolve-ThemisBrowserPolicy -Metadata $metadata -ManagementBase 'http://10.128.1.93:8080'
    if ($result.ChromePolicyValue -ne 'oigbpcjejefmijmpmomgfdhncgecaoop;http://10.128.1.93:8080/browser-sensor/manifest.xml') {
        throw "Unexpected Chrome policy: $($result.ChromePolicyValue)"
    }
}
```

Use the repository's existing Pester-free PowerShell assertion style if Pester is unavailable. Add cleanup tests using a separate synthetic extension ID and prove unrelated force-list entries remain unchanged.

- [ ] **Step 2: Verify RED**

Run: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File installer/tests/managed-browser-policy.test.ps1`
Expected: FAIL because the installer policy functions do not exist.

- [ ] **Step 3: Implement policy and native-host registration**

Use these registry paths:

```text
HKCU:\Software\Policies\Google\Chrome\ExtensionInstallForcelist
HKCU:\Software\Policies\Microsoft\Edge\ExtensionInstallForcelist
```

Set a named value `ThemisBrowserSensor` to `<id>;<manifest-url>` only after authenticated metadata validation. Call `Register-ThemisNativeHost.ps1` with that exact ID, the installed agent binary, and `%LOCALAPPDATA%\Themis` as both config and native install roots.

Copy `Install-ThemisManagedBrowser.ps1` and `Remove-ThemisManagedBrowser.ps1` through Inno Setup's `[Files]` section. Invoke installation after the existing agent health configuration succeeds. Do not call browser executables, stop browser processes, or use `Start-Process` on Chrome/Edge.

- [ ] **Step 4: Verify GREEN**

Run: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File installer/tests/managed-browser-policy.test.ps1`
Expected: PASS; unrelated policy values remain unchanged.

- [ ] **Step 5: Commit**

```bash
git add browser-extension/scripts/Install-ThemisManagedBrowser.ps1 browser-extension/scripts/Remove-ThemisManagedBrowser.ps1 browser-extension/scripts/Register-ThemisNativeHost.ps1 scripts/install-windows.ps1 scripts/uninstall-windows.ps1 installer/themis.iss installer/tests/managed-browser-policy.test.ps1
git commit -m "Install the Themis browser sensor through managed browser policy"
```

---

### Task 8: Chrome and Edge fixture acceptance

**Files:**
- Modify: `browser-extension/fixtures/fixture-server.mjs`
- Modify: `browser-extension/fixtures/gemini.html`
- Modify: `browser-extension/fixtures/copilot.html`
- Modify: `browser-extension/scripts/Test-ThemisBrowserSensor.ps1`
- Create: `browser-extension/scripts/Test-ThemisManagedInstall.ps1`
- Create: `browser-extension/test/fixture-enforcement.test.mjs`

**Interfaces:**
- The fixture records whether the provider received a file and whether it was allowed, blocked, or failed open.
- `Test-ThemisBrowserSensor.ps1 -Browser Both` runs audit and block matrices in isolated profiles.
- `Test-ThemisManagedInstall.ps1 -Browser Both` verifies policy-driven CRX installation without loading unpacked source.

- [ ] **Step 1: Add failing fixture assertions**

```js
test('sensitive upload is blocked before provider delivery', async () => {
  const result = await runSyntheticUpload({ policy: 'block', fixture: 'sensitive.csv' })
  assert.equal(result.providerReceivedFile, false)
  assert.equal(result.decision.action, 'block')
  assert.equal(result.auditOutcome, 'blocked')
})
```

Add equivalent cases for benign allow, image-only PDF fail-open/fail-closed, native outage, pending prompt suppression, and replay de-duplication.

- [ ] **Step 2: Verify RED**

Run: `node --test test/fixture-enforcement.test.mjs`
Expected: FAIL because the fixture lacks enforcement outcomes.

- [ ] **Step 3: Implement fixture outcomes and managed-install runner**

Add a provider-receipt endpoint that stores only `{ provider, received_file: boolean, outcome }`. Do not store uploaded content. Extend the HTML fixtures with file input, drop target, editor, and submit button. Run the same matrix for Chrome and Edge, and write separate sanitized result files.

For managed-install tests, start a disposable Management server, register the policy only for the isolated test context, launch Chrome/Edge with a fresh `--user-data-dir`, wait for the extension ID from the browser target list, and verify native-host health. Do not call `load-extension.mjs` in this test.

- [ ] **Step 4: Verify GREEN in both browsers**

Run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File browser-extension/scripts/Test-ThemisBrowserSensor.ps1 -Browser Both
powershell.exe -NoProfile -ExecutionPolicy Bypass -File browser-extension/scripts/Test-ThemisManagedInstall.ps1 -Browser Both
```

Expected: both browsers report successful audit/block/failure-mode results and managed installation. No normal browser process is stopped.

- [ ] **Step 5: Commit**

```bash
git add browser-extension/fixtures/fixture-server.mjs browser-extension/fixtures/gemini.html browser-extension/fixtures/copilot.html browser-extension/scripts/Test-ThemisBrowserSensor.ps1 browser-extension/scripts/Test-ThemisManagedInstall.ps1 browser-extension/test/fixture-enforcement.test.mjs
git commit -m "Verify managed upload enforcement in Chrome and Edge"
```

---

### Task 9: Production deployment and acceptance

**Files:**
- Modify: `browser-extension/README.md`
- Modify: `deploy/README.md`
- Create: `docs/verification/managed-browser-production-acceptance.json`

**Interfaces:**
- Production Management serves the signed CRX and settings.
- The Windows agent installer configures the native host and managed policy.
- The acceptance record contains only versions, statuses, policy hashes, and synthetic test outcomes.

- [ ] **Step 1: Update operator documentation**

Document the Management failure-mode setting, supported extensions, managed browser policy, signing-key protection, audit-first rollout, and rollback. State explicitly that desktop proxy-bypass applications and kernel file-system blocking are outside this release.

- [ ] **Step 2: Run pre-deployment gates**

Run:

```bash
go test ./themis ./cmd/themis ./cmd/themis-firewall ./internal/browserproto -count=1
```

Run `npm test && npm run build` in `browser-extension`. Run all Management server/frontend tests plus build and lint. Expected: zero failures.

- [ ] **Step 3: Deploy with backup and health gates**

Deploy Management and the gateway using the active `compose.yaml`, `supabase.compose.yaml`, and `semantic.compose.yaml` model. Do not omit Supabase overrides and do not remove existing images, services, or volumes. Preserve backups before replacing containers.

Verify Management, Gateway, Firewall, Presidio, Guardrail, Supabase, and semantic health. Verify the public CRX MIME type and that unrelated downloads still return `401`.

- [ ] **Step 4: Install and verify the Windows endpoint**

Build and verify the signed installer. Install using the existing protected Management token flow, then confirm agent health, browser-sensor health, extension identity, and Chrome/Edge policy registration. Do not restart the user's normal browser; use the next launch or isolated acceptance profiles.

- [ ] **Step 5: Run synthetic production acceptance**

Verify benign allow, confirmed sensitive block, audit-only behavior, fail-open, fail-closed, no duplicate replay, and restart recovery. Write only sanitized outcomes to `docs/verification/managed-browser-production-acceptance.json`.

- [ ] **Step 6: Commit and update the PR**

```bash
git add browser-extension/README.md deploy/README.md docs/verification/managed-browser-production-acceptance.json
git commit -m "Document and verify managed browser enforcement"
git push origin feat/endpoint-user-identity
```

Expected: PR #4 updates with the verified implementation and no credentials or raw test content.

---

## Plan self-review

- Management settings, signed distribution, agent decisions, upload gating, supported formats, CRX packaging, public routes, installer policy, browser acceptance, production deployment, and rollback each map to a task.
- The same names are used throughout: `inspection_failure_mode`, `BrowserPolicy`, `SetBrowserPolicy`, `extractPdfText`, `readLegacyOfficeText`, `stageFiles`, `restoreFiles`, and `ensureBrowserSensorPackage`.
- Raw transport digests remain separate from normalized correlation fingerprints.
- Fail-open and fail-closed behavior is explicit for every unsupported or unavailable path.
- Desktop proxy-bypass and file-system drivers remain outside this implementation.
- No normal browser process is restarted or closed by the plan.
