# Themis Browser Enforcement Gate Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Bundle the Themis browser sensor with the Windows endpoint installer and add policy-driven Audit/Block enforcement, safe Continue/Stop confirmation, and equivalent Chrome/Edge support for Gemini and Microsoft Copilot prompts and attachments.

**Architecture:** The existing browser extension captures provider actions and streams bounded content to the endpoint. This plan adds a versioned, privacy-safe decision response, holds the provider action before submission, and replays it exactly once only when policy and the user allow it. The endpoint and central gateway remain enforcement backstops; the extension is never the sole security boundary.

**Tech Stack:** Go 1.26, Chrome/Edge Manifest V3, JavaScript, PowerShell 5.1, Inno Setup 7, React/TypeScript management UI, Node 24 test runner, existing Pipelock scanner and native-messaging transport.

## Global Constraints

- Existing observation-only behavior remains the default until an administrator explicitly selects `block` for `secret-egress`.
- No raw prompt, attachment bytes, matched value, cookie, bearer token, SID, or private key may appear in dialogs, logs, native responses, test evidence, or Git.
- Browser actions always remain available to the provider when the action is `allow` or `observe`; only `block` invokes the hold/confirm path.
- `block` defaults to no user override and no fail-open. An administrator must explicitly enable `browser_continue` and `browser_fail_closed` separately.
- A Continue override is valid only for the same attempt ID, artifact ID, content fingerprint, policy hash, and unexpired decision.
- One user action produces at most one provider submission and one correlated browser artifact.
- Offline, paused, over-budget, unsupported, timed-out, and ambiguous paths must produce an explicit reason code and must never silently send under a blocking policy.
- Chrome and Edge must pass the same deterministic fixture suite. Live production tests use only synthetic fixtures.
- Do not close or restart the user's normal browser during installation or testing.
- The current PR is not modified by this planning document. Implementation commits occur only after the owner approves execution.
- Each task is independently testable and ends with a focused commit. Run the relevant existing suites before every commit.

## Current Boundaries and File Responsibilities

- `Themis/agent/internal/browserproto/message.go`: validates native messages and defines the existing response envelope.
- `Themis/agent/themis/browser_snapshot.go`: exposes the immutable endpoint scanner/configuration snapshot.
- `Themis/agent/cmd/themis/policy.go`: verifies and applies signed Management policies.
- `Themis/agent/cmd/themis/browser_evidence.go`: scans completed artifacts and exports sanitized evidence.
- `Themis/browser-extension/src/provider-adapters.js`: captures Enter, click, file-selection, and drop actions.
- `Themis/browser-extension/src/capture-events.js`: performs bounded prompt/file streaming and returns the native response to the content layer.
- `Themis/browser-extension/src/service-worker.js`: owns native messaging and attempt state.
- `Themis/browser-extension/src/content.js`: attaches provider capture to the page.
- `Themis/browser-extension/scripts/Test-ThemisBrowserSensor.ps1`: provides isolated Chrome/Edge fixture execution and cleanup.
- `Themis/installer/themis.iss` and `Themis/scripts/install-windows.ps1`: install the endpoint and must also provision the browser package without exposing the Management token.
- `Themis/management/server/index.mjs` and `Themis/management/src/views.tsx`: expose signed policy configuration and management presentation.

## Shared Decision Contract

All later tasks use these exact fields:

- `action`: `allow`, `observe`, or `block`.
- `reason_code`: stable machine reason such as `ok`, `sensitive_data`, `agent_unavailable`, `agent_paused`, `inspection_incomplete`, `over_budget`, `unsupported`, `decision_expired`, or `decision_mismatch`.
- `policy_hash`: the active signed policy version/hash.
- `allow_continue`: true only when policy permits a user override.
- `fail_closed`: true only when policy blocks unavailable or incomplete inspection.
- `expires_at`: UTC expiry for the Continue decision.
- `findings`: safe detector summaries containing only `source`, `kind`, `rule_id`, `severity`, and `data_categories`.

The dialog presents categories such as `Passwords and keys`, `Government identifiers`, `Customer data`, or `Financial data` from safe labels/rule IDs. It never presents the detected value.

---

### Task 1: Versioned Browser Decision Response

**Files:**
- Modify: `Themis/agent/internal/browserproto/message.go`
- Test: `Themis/agent/internal/browserproto/message_test.go`

**Interfaces:**
- Consumes: the existing `browserproto.Response` envelope.
- Produces: `BrowserFinding`, `BrowserDecision`, `BrowserDecision.Validate()`, and `Response.Decision` for the endpoint and extension.

- [ ] **Step 1: Write the failing response-validation test**

```go
func TestBrowserDecisionResponseValidationAndPrivacy(t *testing.T) {
	response := Response{
		SchemaVersion: 2, AttemptID: "7e28b6c4-2d64-46ef-a4a9-6ea1e84a15d1", ArtifactID: "bdaf5570-c3cc-4a6d-a810-91d631b1b679",
		Status: StatusObserved, ReasonCode: "sensitive_data",
		Decision: &BrowserDecision{
			Action: "block", PolicyHash: "policy-v1", ReasonCode: "sensitive_data", AllowContinue: true,
			ContentFingerprint: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			ExpiresAt: time.Now().UTC().Add(time.Minute),
			Findings: []BrowserFinding{{Source: "pipelock", Kind: "secret_or_dlp", RuleID: "AWS Access ID", Severity: "critical", DataCategories: []string{"passwords_and_keys"}}},
		},
	}
	if err := response.Decision.Validate(); err != nil {
		t.Fatalf("valid decision rejected: %v", err)
	}
	encoded, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte("AKIAIOSFODNN7EXAMPLE")) {
		t.Fatal("source content serialized")
	}
	response.Decision.Action = "unsafe"
	if err := response.Decision.Validate(); err == nil {
		t.Fatal("unsafe action accepted")
	}
}
```

- [ ] **Step 2: Verify the test fails for the intended reason**

Run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command '$env:GOTOOLCHAIN="local"; & "C:\Users\tsupport\Documents\kimi\tasks\2026-11-20\01-12-26-5b132b19\.toolchain\go1.26.11\go\bin\go.exe" test ./internal/browserproto -run "^TestBrowserDecisionResponseValidationAndPrivacy$" -count=1'
```

Working directory: `Themis/agent`.

Expected: compilation fails because `BrowserDecision`, `BrowserFinding`, and `Response.Decision` do not exist.

- [ ] **Step 3: Add the minimal contract and validation**

Add these complete types to `message.go`:

```go
type BrowserFinding struct {
	Source         string   `json:"source"`
	Kind           string   `json:"kind"`
	RuleID         string   `json:"rule_id,omitempty"`
	Severity       string   `json:"severity"`
	DataCategories []string `json:"data_categories,omitempty"`
}

type BrowserDecision struct {
	Action            string           `json:"action"`
	PolicyHash        string           `json:"policy_hash"`
	ReasonCode        string           `json:"reason_code"`
	AllowContinue     bool             `json:"allow_continue"`
	FailClosed        bool             `json:"fail_closed"`
	ExpiresAt         time.Time        `json:"expires_at"`
	ContentFingerprint string          `json:"content_fingerprint"`
	Findings          []BrowserFinding `json:"findings"`
}

func (d BrowserDecision) Validate() error {
	if d.Action != "allow" && d.Action != "observe" && d.Action != "block" {
		return fmt.Errorf("invalid browser action")
	}
	if d.PolicyHash == "" || d.ReasonCode == "" || d.ExpiresAt.IsZero() || len(d.Findings) > 32 {
		return fmt.Errorf("invalid browser decision metadata")
	}
	fingerprint, err := hex.DecodeString(d.ContentFingerprint)
	if err != nil || len(fingerprint) != 32 {
		return fmt.Errorf("invalid browser fingerprint")
	}
	for _, finding := range d.Findings {
		if finding.Source == "" || finding.Kind == "" || finding.Severity == "" {
			return fmt.Errorf("invalid browser finding")
		}
	}
	return nil
}
```

Add `Decision *BrowserDecision `json:"decision,omitempty"`` to `Response`. Import `time`. Change only response handling to use schema version 2 when `Decision` is present; keep version 1 for legacy `start`, `chunk`, and `complete` messages so existing extension/native-host compatibility remains intact.

- [ ] **Step 4: Verify the contract and existing protocol tests**

Run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command '$env:GOTOOLCHAIN="local"; & "C:\Users\tsupport\Documents\kimi\tasks\2026-11-20\01-12-26-5b132b19\.toolchain\go1.26.11\go\bin\go.exe" test ./internal/browserproto -count=1'
```

Expected: all package tests pass.

- [ ] **Step 5: Commit the contract**

```bash
git add agent/internal/browserproto/message.go agent/internal/browserproto/message_test.go
git commit -m "feat: add privacy-safe browser decision contract"
```

---

### Task 2: Signed Browser Enforcement Policy

**Files:**
- Create: `Themis/management/server/browser_policy.mjs`
- Modify: `Themis/management/server/index.mjs`
- Modify: `Themis/management/src/types.ts`
- Modify: `Themis/management/src/api.ts`
- Modify: `Themis/management/src/App.tsx`
- Modify: `Themis/management/src/views.tsx`
- Modify: `Themis/agent/cmd/themis/policy.go`
- Modify: `Themis/agent/themis/browser_snapshot.go`
- Modify: `Themis/agent/themis/engine.go`
- Test: `Themis/management/server/inspection_scope.test.mjs`
- Test: `Themis/agent/cmd/themis/connection_profile_test.go`

**Interfaces:**
- Consumes: the existing signed `secret-egress` policy and `signedPolicyManifest.Policies`.
- Produces: optional `browser_continue` and `browser_fail_closed` policy fields; `themis.BrowserPolicy`; `Engine.SetBrowserPolicy()`; `BrowserScanSnapshot.BrowserPolicy`.

- [ ] **Step 1: Add failing Management and endpoint policy tests**

Add to `inspection_scope.test.mjs`:

```javascript
import { canonicalBrowserPolicyForSignature } from './browser_policy.mjs'

test('secret-egress signs browser override and fail-closed settings', () => {
  const policy = { id: 'secret-egress', enabled: true, action: 'block', browser_continue: true, browser_fail_closed: true }
  assert.deepEqual(canonicalBrowserPolicyForSignature(policy), policy)
})
```

Add to `connection_profile_test.go`:

```go
func TestSignedSecretEgressProjectsBrowserPolicy(t *testing.T) {
	allowContinue, failClosed := true, true
	policies := []signedPolicyItem{{ID: "secret-egress", Enabled: true, Action: "block", BrowserContinue: &allowContinue, BrowserFailClosed: &failClosed}}
	projected := browserPolicyFor(policies)
	if projected.Action != "block" || !projected.AllowContinue || !projected.FailClosed {
		t.Fatalf("browser policy=%+v", projected)
	}
}
```

- [ ] **Step 2: Verify both tests fail**

Run the Management test:

```bash
node --test server/inspection_scope.test.mjs
```

Working directory: `Themis/management`. Expected: FAIL because `browser_policy.mjs` and `canonicalBrowserPolicyForSignature` do not exist.

Run the Go test:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command '$env:GOTOOLCHAIN="local"; & "C:\Users\tsupport\Documents\kimi\tasks\2026-11-20\01-12-26-5b132b19\.toolchain\go1.26.11\go\bin\go.exe" test ./cmd/themis -run "^TestSignedSecretEgressProjectsBrowserPolicy$" -count=1'
```

Working directory: `Themis/agent`. Expected: compilation fails because `signedPolicyItem` lacks the new fields and `browserPolicyFor` is undefined.

- [ ] **Step 3: Implement the signed policy projection**

Add pointer fields to `signedPolicyItem` so absent fields remain backward-compatible:

```go
type signedPolicyItem struct {
	ID                string `json:"id"`
	Enabled           bool   `json:"enabled"`
	Action            string `json:"action"`
	BrowserContinue   *bool  `json:"browser_continue,omitempty"`
	BrowserFailClosed *bool  `json:"browser_fail_closed,omitempty"`
}
```

Add to `browser_snapshot.go`:

```go
type BrowserPolicy struct {
	Action        string
	AllowContinue bool
	FailClosed    bool
}
```

Add `BrowserPolicy BrowserPolicy` to `BrowserScanSnapshot`. In `engine.go`, add a `browserPolicy BrowserPolicy` field beside `policyHash`, and add:

```go
func (e *Engine) SetBrowserPolicy(policy BrowserPolicy) {
	e.policyMu.Lock()
	defer e.policyMu.Unlock()
	e.browserPolicy = policy
}
```

Return `BrowserPolicy: e.browserPolicy` from `BrowserScanSnapshot()`. Initialize new engines with `BrowserPolicy{Action: "observe"}`.

Add to `policy.go`:

```go
func browserPolicyFor(policies []signedPolicyItem) themis.BrowserPolicy {
	result := themis.BrowserPolicy{Action: "observe"}
	for _, policy := range policies {
		if policy.ID != "secret-egress" || !policy.Enabled {
			continue
		}
		result.Action = policy.Action
		if policy.BrowserContinue != nil {
			result.AllowContinue = *policy.BrowserContinue
		}
		if policy.BrowserFailClosed != nil {
			result.FailClosed = *policy.BrowserFailClosed
		}
	}
	return result
}
```

After `browser.ApplyPolicies()` succeeds, call `engine.SetBrowserPolicy(browserPolicyFor(manifest.Policies))` before `SetPolicyHash()`.

Create `management/server/browser_policy.mjs`:

```javascript
export function canonicalBrowserPolicyForSignature(policy) {
  const projected = { id: policy.id, enabled: policy.enabled, action: policy.action }
  if (policy.id === 'secret-egress') {
    if (typeof policy.browser_continue === 'boolean') projected.browser_continue = policy.browser_continue
    if (typeof policy.browser_fail_closed === 'boolean') projected.browser_fail_closed = policy.browser_fail_closed
  }
  return projected
}
```

In `signedPolicyManifest`, project `store.policies.map(canonicalBrowserPolicyForSignature)` once and use that same array for both `policies` and the canonical payload: `${version}\n${JSON.stringify(policies)}`. The Go pointer fields preserve the same presence/absence semantics when verifying the signature.

In Management, accept `browser_continue` and `browser_fail_closed` only for `secret-egress`, and expose two switches in the Policies view: `Allow user to continue` and `Block when inspection is unavailable`. Extend `Policy`, `api.updatePolicy`, `App.tsx`, and `Policies` props to include these fields.

- [ ] **Step 4: Verify policy behavior and backward compatibility**

Run:

```bash
node --test server/inspection_scope.test.mjs server/connection_profiles.test.mjs server/connection_profiles_migration.test.mjs
npm run build
npm run lint
```

Working directory: `Themis/management`. Expected: all tests, build, and lint pass.

Run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command '$env:GOTOOLCHAIN="local"; & "C:\Users\tsupport\Documents\kimi\tasks\2026-11-20\01-12-26-5b132b19\.toolchain\go1.26.11\go\bin\go.exe" test ./cmd/themis ./themis -count=1'
```

Working directory: `Themis/agent`. Expected: both packages pass, including legacy manifests without the new fields.

- [ ] **Step 5: Commit the signed policy support**

```bash
git add management/server/browser_policy.mjs management/server/index.mjs management/server/inspection_scope.test.mjs management/src/types.ts management/src/api.ts management/src/App.tsx management/src/views.tsx agent/cmd/themis/policy.go agent/cmd/themis/connection_profile_test.go agent/themis/browser_snapshot.go agent/themis/engine.go
git commit -m "feat: sign browser enforcement and override policy"
```

---

### Task 3: Compute Endpoint Allow/Audit/Block Decisions

**Files:**
- Modify: `Themis/agent/cmd/themis/browser_evidence.go`
- Test: `Themis/agent/cmd/themis/browser_evidence_test.go`
- Test: `Themis/agent/cmd/themis/browser_server_test.go`

**Interfaces:**
- Consumes: `BrowserScanSnapshot.BrowserPolicy`, `proxy.BodyScanResult`, and `browserproto.BrowserDecision`.
- Produces: `browserDecisionFor()`, safe finding summaries, and `Response.Decision` consumed by the service worker.

- [ ] **Step 1: Write the failing blocking-decision test**

```go
func TestCompleteBrowserObservationReturnsPolicyBlock(t *testing.T) {
	sink := &recordingBrowserSink{}
	engine, err := themis.NewEngine(themis.Options{Mode: "audit", Sinks: []themis.EvidenceSink{sink}})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	engine.SetBrowserPolicy(themis.BrowserPolicy{Action: "block", AllowContinue: true, FailClosed: true})
	content := []byte("Evaluate this synthetic security fixture: AWS access key AKIAIOSFODNN7EXAMPLE and sample SSN 123-45-6789.")
	message := browserTestMessage()
	message.DeclaredSize = len(content)
	response := completeBrowserObservation(context.Background(), engine, CompletedAttempt{Message: message, Content: content, StartedAt: time.Now().Add(-time.Second), EndedAt: time.Now()})
	if response.Decision == nil || response.Decision.Action != "block" || !response.Decision.AllowContinue {
		t.Fatalf("decision=%+v", response.Decision)
	}
	if response.SchemaVersion != 2 || response.Decision.PolicyHash == "" || response.Decision.ExpiresAt.IsZero() {
		t.Fatalf("decision metadata=%+v", response.Decision)
	}
	if len(sink.events) != 1 || sink.events[0].Decision.Verdict != themis.VerdictBlock {
		t.Fatalf("exported verdict=%+v", sink.events)
	}
}
```

- [ ] **Step 2: Verify the new decision test fails**

Run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command '$env:GOTOOLCHAIN="local"; & "C:\Users\tsupport\Documents\kimi\tasks\2026-11-20\01-12-26-5b132b19\.toolchain\go1.26.11\go\bin\go.exe" test ./cmd/themis -run "^TestCompleteBrowserObservationReturnsPolicyBlock$" -count=1'
```

Working directory: `Themis/agent`. Expected: FAIL because no policy decision is returned and the exported verdict remains `allow`.

- [ ] **Step 3: Implement the minimal decision computation**

Add these complete helpers to `browser_evidence.go`:

```go
func browserFindingSummaries(findings []themis.Finding) []browserproto.BrowserFinding {
	result := make([]browserproto.BrowserFinding, 0, len(findings))
	for _, finding := range findings {
		result = append(result, browserproto.BrowserFinding{
			Source: finding.Source, Kind: finding.Kind, RuleID: finding.RuleID, Severity: finding.Severity,
			DataCategories: append([]string(nil), finding.DataCategories...),
		})
	}
	return result
}

func browserDecisionFor(policy themis.BrowserPolicy, result proxy.BodyScanResult, response browserproto.Response, findings []themis.Finding, policyHash string) *browserproto.BrowserDecision {
	action := "allow"
	reason := response.ReasonCode
	if len(findings) > 0 {
		action = "observe"
		reason = "sensitive_data"
	}
	if policy.Action == "block" && len(findings) > 0 {
		action = "block"
	}
	if policy.FailClosed && response.Status != browserproto.StatusObserved {
		action = "block"
		reason = response.ReasonCode
	}
	return &browserproto.BrowserDecision{
		Action: action, PolicyHash: policyHash, ReasonCode: reason,
		AllowContinue: action == "block" && policy.AllowContinue,
		FailClosed: policy.FailClosed, ExpiresAt: time.Now().UTC().Add(2 * time.Minute),
		Findings: browserFindingSummaries(findings),
	}
}
```

In `completeBrowserObservation`, compute `findings := browserObservationFindings(result)` once, use them in the exported decision, and set `decision.Verdict = themis.VerdictBlock` only when the computed action is `block`. Set the response schema to 2 and attach `browserDecisionFor(snapshot.BrowserPolicy, result, response, findings, snapshot.PolicyHash)`. Validate the decision before returning it; invalid metadata becomes `unavailable` with `reason_code=decision_invalid`, not an allow response.

- [ ] **Step 4: Verify decisions and existing evidence behavior**

Run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command '$env:GOTOOLCHAIN="local"; & "C:\Users\tsupport\Documents\kimi\tasks\2026-11-20\01-12-26-5b132b19\.toolchain\go1.26.11\go\bin\go.exe" test ./cmd/themis -count=1'
```

Working directory: `Themis/agent`. Expected: all command tests pass, including one summarized AWS and one SSN finding per artifact.

- [ ] **Step 5: Commit endpoint decisions**

```bash
git add agent/cmd/themis/browser_evidence.go agent/cmd/themis/browser_evidence_test.go agent/cmd/themis/browser_server_test.go
git commit -m "feat: return policy decisions for browser artifacts"
```

---

### Task 4: Hold, Confirm, and Replay Provider Prompt Submission

**Files:**
- Create: `Themis/browser-extension/src/submission-gate.js`
- Create: `Themis/browser-extension/src/warning-dialog.js`
- Modify: `Themis/browser-extension/src/provider-adapters.js`
- Modify: `Themis/browser-extension/src/capture-events.js`
- Modify: `Themis/browser-extension/src/content.js`
- Modify: `Themis/browser-extension/src/service-worker.js`
- Modify: `Themis/browser-extension/package.json`
- Modify: `Themis/browser-extension/package-lock.json`
- Test: `Themis/browser-extension/test/submission-gate.test.mjs`
- Test: `Themis/browser-extension/test/warning-dialog.test.mjs`
- Test: `Themis/browser-extension/test/provider-adapters.test.mjs`

**Interfaces:**
- Consumes: `emitCaptureEvent()` and `BrowserDecision`.
- Produces: `createSubmissionGate()` and `presentSensitiveDecision()`; provider adapters call `gate.submit(event, text)` when a gate is supplied.

- [ ] **Step 1: Write failing hold/replay tests**

Add to `submission-gate.test.mjs`:

```javascript
test('block stops until the user continues exactly once', async () => {
  const events = []
  let replay = 0
  const gate = createSubmissionGate({
    inspect: async () => ({ decision: { action: 'block', allow_continue: true, expires_at: new Date(Date.now() + 60_000).toISOString() } }),
    confirm: async () => true,
    replay: () => { replay += 1 },
    failureDecision: async () => ({ action: 'block', allow_continue: false, expires_at: new Date(Date.now() + 60_000).toISOString() }),
  })
  const event = { preventDefault: () => events.push('prevent'), stopImmediatePropagation: () => events.push('stop') }
  await gate.submit(event, 'synthetic prompt')
  assert.deepEqual(events, ['prevent', 'stop'])
  assert.equal(replay, 1)
})

test('stop never replays and fail-closed does not send unavailable content', async () => {
  let replay = 0
  const gate = createSubmissionGate({
    inspect: async () => ({ status: 'unavailable', reason_code: 'agent_unavailable' }),
    confirm: async () => { throw new Error('dialog must not open') },
    replay: () => { replay += 1 },
    failureDecision: async () => ({ action: 'block', allow_continue: false, expires_at: new Date(Date.now() + 60_000).toISOString() }),
  })
  await gate.submit({ preventDefault() {}, stopImmediatePropagation() {} }, 'synthetic prompt')
  assert.equal(replay, 0)
})
```

Add to `warning-dialog.test.mjs`:

```javascript
import { JSDOM } from 'jsdom'

function fixtureDocument() {
  return new JSDOM('<!doctype html><html><body></body></html>').window.document
}

test('dialog exposes categories without raw values and honors stop', async () => {
  const decision = { allow_continue: true, findings: [{ rule_id: 'AWS Access ID', severity: 'critical', data_categories: ['passwords_and_keys'] }] }
  const dialog = presentSensitiveDecision(decision, fixtureDocument())
  assert.equal(dialog.textContent.includes('AKIAIOSFODNN7EXAMPLE'), false)
  assert.ok(dialog.textContent.includes('Passwords and keys'))
  dialog.stop.click()
  assert.equal(await dialog.result, false)
})
```

`fixtureDocument()` creates an isolated JSDOM document for each test. Install the test-only dependency with `npm install --save-dev jsdom`; it is not included in the production extension bundle.

- [ ] **Step 2: Verify the gate tests fail**

Run:

```bash
node --test test/submission-gate.test.mjs test/warning-dialog.test.mjs test/provider-adapters.test.mjs
```

Working directory: `Themis/browser-extension`. Expected: FAIL because the gate and dialog modules do not exist.

- [ ] **Step 3: Implement the single-flight hold/replay gate**

Create `submission-gate.js` with:

```javascript
export function createSubmissionGate({ inspect, confirm, replay, failureDecision }) {
  let pending = false
  let replaying = false
  return {
    async submit(event, text) {
      if (replaying) return
      event.preventDefault()
      event.stopImmediatePropagation()
      if (pending) return
      pending = true
      try {
        const inspected = await inspect(text)
        const decision = inspected.decision || await failureDecision(inspected)
        if (decision.action !== 'block') {
          replaying = true
          try { replay() } finally { replaying = false }
          return
        }
        if (!decision.allow_continue || Date.parse(decision.expires_at) <= Date.now()) return
        let timer
        const approved = await Promise.race([
          confirm(decision),
          new Promise((resolve) => { timer = setTimeout(() => resolve(false), Date.parse(decision.expires_at) - Date.now()) }),
        ])
        clearTimeout(timer)
        if (!approved) return
        replaying = true
        try { replay() } finally { replaying = false }
      } finally {
        pending = false
      }
    },
  }
}
```

Return the native response from `submitPrompt()` and `inspectFile()` in `capture-events.js`, and return it from `emitCaptureEvent()` after calling `show(response)`. Preserve the existing `show` callback and abort behavior.

Register both Enter and click capture in the capture phase. When a gate is supplied, call `gate.submit(event, text)` instead of `notify({ action: 'submit', provider, text })`. When no gate is supplied, retain the existing observation-only behavior and tests.

Create `warning-dialog.js` with this complete implementation:

```javascript
export function presentSensitiveDecision(decision, document) {
  const previousFocus = document.activeElement
  const host = document.createElement('div')
  const shadow = host.attachShadow({ mode: 'closed' })
  const style = document.createElement('style')
  style.textContent = ':host{position:fixed;inset:0;z-index:2147483647;background:rgba(0,0,0,.55);font-family:system-ui}section{position:absolute;top:20%;left:50%;transform:translateX(-50%);max-width:32rem;padding:1.5rem;background:Canvas;color:CanvasText;border-radius:.75rem}button{margin:.5rem .5rem 0 0;padding:.65rem 1rem}button:focus{outline:3px solid Highlight}'
  const panel = document.createElement('section')
  panel.setAttribute('role', 'dialog')
  panel.setAttribute('aria-modal', 'true')
  const title = document.createElement('h2')
  title.textContent = 'Sensitive data detected'
  const summary = document.createElement('p')
  summary.textContent = (decision.findings || []).map((finding) => `${finding.severity}: ${(finding.data_categories || []).map((item) => item.replaceAll('_', ' ')).join(', ')} ${finding.rule_id || finding.kind}`.trim()).join(' | ')
  const stop = document.createElement('button')
  stop.textContent = 'Stop sending'
  const continueButton = document.createElement('button')
  continueButton.textContent = 'Continue'
  continueButton.hidden = !decision.allow_continue
  let resolveDecision
  const result = new Promise((resolve) => { resolveDecision = resolve })
  const finish = (approved) => {
    host.remove()
    previousFocus?.focus?.()
    resolveDecision(approved)
  }
  stop.addEventListener('click', () => finish(false))
  continueButton.addEventListener('click', () => finish(true))
  shadow.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') { event.preventDefault(); finish(false); return }
    if (event.key !== 'Tab') return
    const controls = decision.allow_continue ? [continueButton, stop] : [stop]
    const index = controls.indexOf(shadow.activeElement)
    if (event.shiftKey && index <= 0) { event.preventDefault(); controls.at(-1).focus() }
    if (!event.shiftKey && index === controls.length - 1) { event.preventDefault(); controls[0].focus() }
  })
  panel.append(title, summary, continueButton, stop)
  shadow.append(style, panel)
  document.body.append(host)
  stop.focus()
  return { host, stop, textContent: shadow.textContent, result }
}
```

The returned handle supplies `result` to the gate's `confirm` callback. The dialog has `role=dialog`, `aria-modal=true`, initial focus on Stop, Escape mapped to Stop, and a two-button Tab trap. It shows only severity, safe categories, and rule IDs; Continue is hidden when override is denied. No prompt or matched value is accepted by this module.

In `content.js`, construct the gate with provider-specific replay functions. For Enter, replay through the provider's visible Send button when available; for a button action, replay that exact button. Do not dispatch a second Enter event. If no provider replay target exists, leave the action stopped and surface `unsupported`.

In `service-worker.js`, cache only the latest `action`, `allow_continue`, `fail_closed`, `policy_hash`, and `expires_at` in `chrome.storage.local`. On native unavailability, `failureDecision()` returns a block decision only when the cached policy has `fail_closed=true`; otherwise it returns the existing observation-only response.

- [ ] **Step 4: Verify prompt gate, privacy, and existing capture behavior**

Run:

```bash
npm test
npm run build
```

Working directory: `Themis/browser-extension`. Expected: all existing and new tests pass; production build succeeds.

- [ ] **Step 5: Commit prompt enforcement**

```bash
git add browser-extension/src/submission-gate.js browser-extension/src/warning-dialog.js browser-extension/src/provider-adapters.js browser-extension/src/capture-events.js browser-extension/src/content.js browser-extension/src/service-worker.js browser-extension/package.json browser-extension/package-lock.json browser-extension/test/submission-gate.test.mjs browser-extension/test/warning-dialog.test.mjs browser-extension/test/provider-adapters.test.mjs
git commit -m "feat: add browser prompt confirmation and single replay"
```

---

### Task 5: Gate File Selection and Drag/Drop Before Automatic Upload

**Files:**
- Create: `Themis/browser-extension/src/attachment-gate.js`
- Modify: `Themis/browser-extension/src/provider-adapters.js`
- Modify: `Themis/browser-extension/src/capture-events.js`
- Modify: `Themis/browser-extension/src/content.js`
- Test: `Themis/browser-extension/test/attachment-gate.test.mjs`
- Modify: `Themis/browser-extension/fixtures/gemini.html`
- Modify: `Themis/browser-extension/fixtures/copilot.html`

**Interfaces:**
- Consumes: the existing `File` streaming path and `BrowserDecision`.
- Produces: `createAttachmentGate()` and provider replay callbacks for input and drop actions.

- [ ] **Step 1: Write failing attachment Stop/Continue tests**

```javascript
test('attachment stop clears the pending input without uploading', async () => {
  let replay = 0
  let cleared = 0
  const gate = createAttachmentGate({
    inspect: async () => ({ decision: { action: 'block', allow_continue: true, expires_at: new Date(Date.now() + 60_000).toISOString() } }),
    confirm: async () => false,
    replay: () => { replay += 1 },
    clear: () => { cleared += 1 },
    failureDecision: async () => ({ action: 'block', allow_continue: false, expires_at: new Date(Date.now() + 60_000).toISOString() }),
  })
  await gate.submit({ preventDefault() {}, stopImmediatePropagation() {} }, new File(['synthetic'], 'fixture.csv'))
  assert.equal(replay, 0)
  assert.equal(cleared, 1)
})

test('attachment continue replays the same file once', async () => {
  let replayed
  const file = new File(['synthetic'], 'fixture.csv')
  const gate = createAttachmentGate({
    inspect: async () => ({ decision: { action: 'allow', allow_continue: false, expires_at: new Date(Date.now() + 60_000).toISOString() } }),
    confirm: async () => false,
    replay: (value) => { replayed = value },
    clear: () => { throw new Error('allow must not clear') },
    failureDecision: async () => ({ action: 'observe', allow_continue: false, expires_at: new Date(Date.now() + 60_000).toISOString() }),
  })
  await gate.submit({ preventDefault() {}, stopImmediatePropagation() {} }, file)
  assert.equal(replayed, file)
})
```

- [ ] **Step 2: Verify attachment tests fail**

Run:

```bash
node --test test/attachment-gate.test.mjs
```

Working directory: `Themis/browser-extension`. Expected: FAIL because `createAttachmentGate` does not exist.

- [ ] **Step 3: Implement file retention and provider-specific replay**

Create `attachment-gate.js`:

```javascript
export function createAttachmentGate({ inspect, confirm, replay, clear, failureDecision }) {
  let pending = false
  let replaying = false
  return {
    async submit(event, file) {
      if (replaying) return
      event.preventDefault()
      event.stopImmediatePropagation()
      if (pending) return
      pending = true
      try {
        const inspected = await inspect(file)
        const decision = inspected.decision || await failureDecision(inspected)
        if (decision.action === 'block') {
          if (!decision.allow_continue || Date.parse(decision.expires_at) <= Date.now()) {
            clear()
            return
          }
          if (!await confirm(decision)) {
            clear()
            return
          }
        }
        replaying = true
        try { replay(file) } finally { replaying = false }
      } finally {
        pending = false
      }
    },
  }
}
```

For input selection, retain the `File` object and replay by creating a `DataTransfer`, adding that file, assigning `input.files = transfer.files`, and dispatching one `change` event. For Stop, set `input.value = ''`. For drop, retain files and replay a new `DragEvent` with a new `DataTransfer`, original coordinates, `bubbles=true`, and `cancelable=true`. Provider replay is invoked only through the gate's replaying bypass.

The file object stays in memory only until the decision completes. No file content is written to storage. Existing chunk limits and `MaxAttachmentBytes` remain unchanged.

Add fixture counters to Gemini and Copilot HTML so an automatic upload attempt increments `window.uploadAttempts`. Each fixture must prove that Stop leaves the counter at zero and Continue increments it by one.

- [ ] **Step 4: Verify attachment behavior and fixture counters**

Run:

```bash
npm test
npm run build
```

Working directory: `Themis/browser-extension`. Expected: all tests pass, including no upload on Stop and exactly one on Continue.

- [ ] **Step 5: Commit attachment enforcement**

```bash
git add browser-extension/src/attachment-gate.js browser-extension/src/provider-adapters.js browser-extension/src/capture-events.js browser-extension/src/content.js browser-extension/test/attachment-gate.test.mjs browser-extension/fixtures/gemini.html browser-extension/fixtures/copilot.html
git commit -m "feat: gate browser attachments before provider upload"
```

---

### Task 6: Bind and Audit Continue/Stop User Decisions

**Files:**
- Modify: `Themis/agent/internal/browserproto/message.go`
- Modify: `Themis/agent/cmd/themis/browser_attempts.go`
- Create: `Themis/agent/cmd/themis/browser_decision.go`
- Modify: `Themis/agent/cmd/themis/browser_server.go`
- Modify: `Themis/browser-extension/src/service-worker.js`
- Modify: `Themis/browser-extension/src/submission-gate.js`
- Modify: `Themis/browser-extension/src/attachment-gate.js`
- Modify: `Themis/management/src/Sessions.tsx`
- Test: `Themis/agent/internal/browserproto/message_test.go`
- Test: `Themis/agent/cmd/themis/browser_server_test.go`
- Test: `Themis/browser-extension/test/session-recovery.test.mjs`
- Test: `Themis/management/tests/session-presentation-ui.test.mjs`

**Interfaces:**
- Consumes: the completed attempt and its unexpired `BrowserDecision`.
- Produces: native message `Type="decision"` with `Outcome="continue"` or `"stop"`; `recordBrowserUserDecision()` exports a correlated event without content.

- [ ] **Step 1: Write failing binding, expiry, and privacy tests**

Add to `browser_server_test.go`:

```go
func TestBrowserContinueRequiresMatchingUnexpiredDecision(t *testing.T) {
	engine, err := themis.NewEngine(themis.Options{Mode: "audit"})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	store := newBrowserAttemptStore()
	attempt := browserTestMessage()
	decision := &browserproto.BrowserDecision{Action: "block", AllowContinue: true, PolicyHash: "policy-v1", ReasonCode: "sensitive_data", ContentFingerprint: strings.Repeat("a", 64), ExpiresAt: time.Now().Add(time.Minute)}
	store.RecordDecision(attempt, decision)
	message := browserDecisionMessage(attempt, decision, "continue")
	if got := validateBrowserUserDecision(store, message); got != nil {
		t.Fatalf("valid continue rejected: %v", got)
	}
	message.ContentSHA256 = strings.Repeat("b", 64)
	if err := validateBrowserUserDecision(store, message); err == nil || err.Error() != "decision_mismatch" {
		t.Fatalf("changed fingerprint accepted: %v", err)
	}
}
```

Add to `session-recovery.test.mjs`:

```javascript
test('user decision retains only attempt metadata and the correlation fingerprint', () => {
  const attempt = { attempt_id: crypto.randomUUID(), artifact_id: crypto.randomUUID(), provider: 'microsoft_copilot', action: 'submit', artifact_kind: 'prompt', extension_version: '0.2.0', media_type: 'text/plain', declared_size: 10 }
  const decision = { content_fingerprint: 'a'.repeat(64) }
  const message = browserDecisionMessage(attempt, decision, 'continue')
  assert.equal(message.type, 'decision')
  assert.equal(message.outcome, 'continue')
  assert.equal(message.content_sha256, decision.content_fingerprint)
  assert.equal(JSON.stringify(message).includes('synthetic prompt'), false)
})
```

- [ ] **Step 2: Verify decision-binding tests fail**

Run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command '$env:GOTOOLCHAIN="local"; & "C:\Users\tsupport\Documents\kimi\tasks\2026-11-20\01-12-26-5b132b19\.toolchain\go1.26.11\go\bin\go.exe" test ./cmd/themis -run "^TestBrowserContinueRequiresMatchingUnexpiredDecision$" -count=1'
```

Working directory: `Themis/agent`. Expected: compilation fails because `RecordDecision`, `browserDecisionMessage`, and `validateBrowserUserDecision` are not defined.

Run:

```bash
node --test test/session-recovery.test.mjs
```

Working directory: `Themis/browser-extension`. Expected: FAIL because `browserDecisionMessage` is not exported.

- [ ] **Step 3: Implement metadata-only decision binding**

Add `Outcome string `json:"outcome,omitempty"`` to `browserproto.Message`. In `ValidateMessage`, accept `Type="decision"` only when `Outcome` is `continue` or `stop`, no `ContentBase64` is present, and existing attempt/artifact/provider metadata is valid. Require `ContentSHA256` to contain the 64-character correlation fingerprint; content bytes are neither required nor accepted.

Use the existing `BrowserDecision.ContentFingerprint` defined in Task 1. In `completeBrowserObservation`, set it from the canonical browser evidence fingerprint. This is a hash, not content.

Add a bounded `decisions map[string]browserDecisionRecord` to `browserAttemptStore`. `RecordDecision()` stores attempt ID, artifact ID, provider, action, artifact kind, extension version, media type, declared size, content fingerprint, policy hash, allow-continue, and expiry. Remove expired entries during normal attempt cleanup. No content or finding values are stored. Add `strings` to `browser_server_test.go` imports for the fingerprint fixtures.

Implement:

```go
func validateBrowserUserDecision(store *browserAttemptStore, message browserproto.Message) error {
	record, ok := store.decisions[message.AttemptID]
	if !ok || message.ArtifactID != record.artifactID || message.Provider != record.provider || message.Action != record.action || message.ArtifactKind != record.artifactKind || message.ContentSHA256 != record.contentFingerprint {
		return fmt.Errorf("decision_mismatch")
	}
	if message.Outcome == "continue" && time.Now().UTC().After(record.expiresAt) {
		return fmt.Errorf("decision_expired")
	}
	if message.Outcome == "continue" && !record.allowContinue {
		return fmt.Errorf("override_denied")
	}
	return nil
}
```

`recordBrowserUserDecision()` validates the decision, then exports an event with `EventID="browser-decision:"+AttemptID`, the stored content fingerprint, no redacted content, and browser evidence whose action is `user_continue` or `user_stop`. Continue has verdict `allow`; Stop has verdict `block`. Stop remains available after expiry, but never bypasses attempt/artifact/provider/fingerprint validation and never sends provider content.

In the extension, retain only bounded decision metadata after content inspection completes. `browserDecisionMessage(attempt, decision, outcome)` returns the same attempt metadata with `schema_version=1`, `type="decision"`, `outcome`, and `content_sha256=decision.content_fingerprint`. It contains no content or raw transport digest. The native host forwards it through the existing authenticated observation endpoint.

In the Sessions UI, render `user_continue` as `User continued after warning` and `user_stop` as `User stopped before sending`, including policy hash when available. Do not add a finding or a new browser-only session for these audit records.

- [ ] **Step 4: Verify decision binding and presentation**

Run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command '$env:GOTOOLCHAIN="local"; & "C:\Users\tsupport\Documents\kimi\tasks\2026-11-20\01-12-26-5b132b19\.toolchain\go1.26.11\go\bin\go.exe" test ./cmd/themis ./internal/browserproto -count=1'
```

Working directory: `Themis/agent`. Expected: both packages pass, including changed-fingerprint, expired, and override-denied cases.

Run:

```bash
npm test
node --test tests/session-presentation-ui.test.mjs
```

Working directory: `Themis/browser-extension` for `npm test` and `Themis/management` for the UI test. Expected: all tests pass without source content in the decision message or presentation.

- [ ] **Step 5: Commit the user-decision audit trail**

```bash
git add agent/internal/browserproto/message.go agent/internal/browserproto/message_test.go agent/cmd/themis/browser_attempts.go agent/cmd/themis/browser_decision.go agent/cmd/themis/browser_server.go agent/cmd/themis/browser_server_test.go browser-extension/src/service-worker.js browser-extension/src/submission-gate.js browser-extension/src/attachment-gate.js browser-extension/test/session-recovery.test.mjs management/src/Sessions.tsx management/tests/session-presentation-ui.test.mjs
git commit -m "feat: audit browser continue and stop decisions"
```

---

### Task 7: Bundle and Register Chrome/Edge Browser Sensors with the Installer

**Files:**
- Create: `Themis/scripts/Get-ThemisExtensionId.ps1`
- Modify: `Themis/browser-extension/manifest.json`
- Modify: `Themis/browser-extension/src/service-worker.js`
- Modify: `Themis/browser-extension/scripts/Register-ThemisNativeHost.ps1`
- Modify: `Themis/installer/themis.iss`
- Modify: `Themis/scripts/install-windows.ps1`
- Modify: `Themis/scripts/build-windows-installer.ps1`
- Modify: `Themis/agent/cmd/themis/main.go`
- Modify: `Themis/management/server/index.mjs`
- Test: `Themis/installer/tests/browser-sensor-install.test.ps1`
- Modify: `Themis/browser-extension/scripts/Test-ThemisBrowserSensor.ps1`

**Interfaces:**
- Consumes: the installed agent, local API token, built extension, and a manifest `key` containing only the public key.
- Produces: stable extension identity, per-user native-host registration, and a single installer task for Chrome/Edge browser sensing.

- [ ] **Step 1: Write failing installer identity and permission tests**

Add to `browser-sensor-install.test.ps1`:

```powershell
$ErrorActionPreference = 'Stop'
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ("themis-browser-test-" + [Guid]::NewGuid().ToString('N'))
$registryRoot = "HKCU:\Software\Prismaedge\Themis\Tests\" + [Guid]::NewGuid().ToString('N')
New-Item -ItemType Directory -Path $testRoot -Force | Out-Null
$rsa = [Security.Cryptography.RSA]::Create(2048)
try {
    $manifest = [ordered]@{ key = [Convert]::ToBase64String($rsa.ExportSubjectPublicKeyInfo()) } | ConvertTo-Json | ConvertFrom-Json
    . (Resolve-Path .\scripts\Get-ThemisExtensionId.ps1)
    $first = Get-ThemisExtensionId -Manifest $manifest
    $second = Get-ThemisExtensionId -Manifest $manifest
    if ($first -ne $second -or $first -notmatch '^[a-p]{32}$') { throw 'Extension identity is unstable' }
    $installRoot = Join-Path $testRoot 'user-themis'
    $register = (Resolve-Path .\browser-extension\scripts\Register-ThemisNativeHost.ps1).Path
    $agentBinary = (Resolve-Path .\agent\themis-agent.exe).Path
    $tokenFile = Join-Path $testRoot 'local-token.txt'
    [IO.File]::WriteAllText($tokenFile, '0123456789abcdef0123456789abcdef', [Text.UTF8Encoding]::new($false))
    & $register -ExtensionId $first -LocalApiTokenFile $tokenFile -AgentBinary $agentBinary -ConfigRoot $installRoot -InstallRoot $installRoot -RegistryRoot $registryRoot
    $manifestResult = Get-Content -LiteralPath (Join-Path $installRoot 'com.prismaedge.themis.json') -Raw | ConvertFrom-Json
    if ($manifestResult.path -ne (Join-Path $installRoot 'themis-native-host.exe')) { throw 'Native host is not user accessible' }
    if (Test-Path -LiteralPath $tokenFile) { throw 'Token file was not deleted' }
} finally {
    $rsa.Dispose()
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $registryRoot -Recurse -Force -ErrorAction SilentlyContinue
}
```

The test public key is generated by the test and contains no private component. Registry writes use a test-only registry root or mocked registry adapter; never modify the developer's actual browser registration during this test.

- [ ] **Step 2: Verify installer tests fail**

Run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\installer\tests\browser-sensor-install.test.ps1
```

Working directory: `Themis`. Expected: FAIL because `Get-ThemisExtensionId` and the user-accessible default native-host path are not implemented.

- [ ] **Step 3: Implement stable identity and installer provisioning**

Create `Get-ThemisExtensionId.ps1`:

```powershell
function Get-ThemisExtensionId([Parameter(Mandatory=$true)]$Manifest) {
    if ([string]::IsNullOrWhiteSpace([string]$Manifest.key)) { throw 'Manifest public key is required' }
    $bytes = [Convert]::FromBase64String([string]$Manifest.key)
    $hash = [Security.Cryptography.SHA256]::Create().ComputeHash($bytes)
    $characters = foreach ($byte in $hash[0..15]) {
        [char](97 + ($byte -shr 4))
        [char](97 + ($byte -band 15))
    }
    -join $characters
}
```

Add a release-generated public key to `manifest.json` as `key`. The corresponding private key remains in the owner's protected release-signing process and is never copied by the agent or committed to Git. Change the service worker to `const extensionVersion = chrome.runtime.getManifest().version`.

Set the new agent/extension version to `0.2.0` in `agent/cmd/themis/main.go`, `installer/themis.iss`, `scripts/build-windows-installer.ps1`, `management/server/index.mjs`, and `browser-extension/manifest.json`.

In `Register-ThemisNativeHost.ps1`, default `InstallRoot` to `$env:LOCALAPPDATA\Themis` while keeping `AgentBinary` pointed at the protected installed agent. Preserve exact `allowed_origins` and existing Chrome/Edge HKCU registrations. Add an optional `RegistryRoot` parameter used only by tests:

```powershell
$registrations = if ($RegistryRoot) {
    @(
        (Join-Path $RegistryRoot 'Chrome\NativeMessagingHosts\com.prismaedge.themis'),
        (Join-Path $RegistryRoot 'Edge\NativeMessagingHosts\com.prismaedge.themis')
    )
} else {
    @(
        'HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.prismaedge.themis',
        'HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\com.prismaedge.themis'
    )
}
```

In the installer:

- Add a `browserSensor` task selected by default.
- Package the production extension and native-host scripts.
- Read the installed local API token from `agent.json` only in the elevated installer process.
- Write it to a restricted temporary token file, call `Register-ThemisNativeHost.ps1` with the computed extension ID, and delete the temporary file in `finally`.
- Do not print or copy the Management token.
- Do not close or restart Chrome/Edge.

For evaluation, the installer opens concise instructions for loading the unpacked extension with Developer mode. For managed production deployment, accept an administrator-supplied approved browser update URL and use the corresponding Chrome/Edge enterprise policy package. Do not claim silent installation when no approved update URL is configured.

- [ ] **Step 4: Verify installer and both browser harnesses**

Run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\installer\tests\browser-sensor-install.test.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\browser-extension\scripts\Test-ThemisBrowserSensor.ps1 -Browser Both
```

Working directory: `Themis`. Expected: installer tests pass; both Chrome and Edge fixture suites pass and clean up only their own processes and registrations.

- [ ] **Step 5: Commit installer integration**

```bash
git add scripts/Get-ThemisExtensionId.ps1 browser-extension/manifest.json browser-extension/src/service-worker.js browser-extension/scripts/Register-ThemisNativeHost.ps1 browser-extension/scripts/Test-ThemisBrowserSensor.ps1 installer/themis.iss installer/tests/browser-sensor-install.test.ps1 scripts/install-windows.ps1 scripts/build-windows-installer.ps1 agent/cmd/themis/main.go management/server/index.mjs
git commit -m "feat: bundle Chrome and Edge browser sensors with endpoint installer"
```

---

### Task 8: Execute the Acceptance Matrix and Controlled Rollout

**Files:**
- Modify: `Themis/browser-extension/scripts/Test-ThemisBrowserSensor.ps1`
- Create: `Themis/browser-extension/fixtures/enforcement.js`
- Create: `Themis/browser-extension/test/fixture-enforcement.test.mjs`
- Create: `Themis/docs/superpowers/plans/2026-12-08-themis-browser-enforcement-acceptance.md`

**Interfaces:**
- Consumes: all previous tasks.
- Produces: repeatable Chrome/Edge acceptance evidence and a canary/rollback record without real user content.

- [ ] **Step 1: Add a failing fixture-level acceptance test**

Create `fixture-enforcement.test.mjs` with:

```javascript
test('blocking Stop produces no provider submission and one audit decision', async () => {
  const result = await runFixtureScenario({ browser: 'chrome', provider: 'microsoft_copilot', action: 'block', user: 'stop', artifact: 'prompt' })
  assert.equal(result.providerSubmissions, 0)
  assert.equal(result.browserArtifacts, 1)
  assert.equal(result.userDecisions, 1)
  assert.equal(result.lastOutcome, 'stop')
})
```

Implement `fixtures/enforcement.js` with this complete runner:

```javascript
import { spawn } from 'node:child_process'
import { readFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'

function scenarioFor({ action, artifact, user }) {
  if (action !== 'block') return 'Observation'
  if (artifact === 'prompt') return user === 'stop' ? 'PromptBlockStop' : 'PromptBlockContinue'
  return user === 'stop' ? 'AttachmentBlockStop' : 'AttachmentBlockContinue'
}

export async function runFixtureScenario({ browser, provider, action, user, artifact }) {
  const scenario = scenarioFor({ action, artifact, user })
  const script = fileURLToPath(new URL('../scripts/Test-ThemisBrowserSensor.ps1', import.meta.url))
  const resultPath = fileURLToPath(new URL(`../.build/fixture/acceptance-${browser}-${scenario}.json`, import.meta.url))
  const args = ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', script, '-Browser', browser === 'chrome' ? 'Chrome' : 'Edge', '-Scenario', scenario, '-Provider', provider, '-Artifact', artifact, '-UserDecision', user]
  const child = spawn('powershell.exe', args, { stdio: ['ignore', 'pipe', 'pipe'] })
  let errors = ''
  child.stderr.on('data', (chunk) => { errors = `${errors}${chunk}`.slice(-4000) })
  const exitCode = await new Promise((resolve) => child.on('exit', resolve))
  if (exitCode !== 0) throw new Error(`Fixture scenario failed with exit ${exitCode}: ${errors}`)
  return JSON.parse(await readFile(resultPath, 'utf8'))
}
```

The runner returns numeric counters and safe reason codes only, never prompt or attachment content. Extend `Test-ThemisBrowserSensor.ps1` with matching `-Provider`, `-Artifact`, and `-UserDecision` parameters in addition to `-Scenario`.

- [ ] **Step 2: Verify the acceptance test fails**

Run:

```bash
node --test test/fixture-enforcement.test.mjs
```

Working directory: `Themis/browser-extension`. Expected: FAIL because the fixture scenario runner does not exist.

- [ ] **Step 3: Implement scenario execution and acceptance evidence**

Extend `Test-ThemisBrowserSensor.ps1` with `-Scenario` accepting `Observation`, `PromptBlockContinue`, `PromptBlockStop`, `AttachmentBlockContinue`, `AttachmentBlockStop`, `OfflineFailClosed`, `Paused`, `PolicyHotReload`, `All`. Add bounded condition-based waiting for decision state; never use a fixed sleep as the only readiness check.

Write sanitized evidence to `.build/fixture/acceptance-<browser>-<scenario>.json` containing browser, provider, scenario, attempt count, provider submission count, user outcome, policy hash, coverage, and reason codes. Do not include source content, matched values, cookies, headers, or tokens.

Create the acceptance document with this initial structure and no fabricated results:

```markdown
# Themis Browser Enforcement Acceptance Evidence

Status: Not executed before implementation.

| Scenario | Browser | Provider | Attempts | Provider submissions | User outcome | Policy hash | Coverage | Reason codes |
|---|---|---|---:|---:|---|---|---|---|
```

After execution, replace `Not executed before implementation` with the observed UTC time and add only rows copied from actual sanitized evidence files.

- [ ] **Step 4: Run the complete acceptance matrix**

Run:

```bash
npm test
npm run build
```

Working directory: `Themis/browser-extension`. Then run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\browser-extension\scripts\Test-ThemisBrowserSensor.ps1 -Browser Both -Scenario All
```

Working directory: `Themis`. Expected: every scenario below passes in both browsers.

| ID | Scenario | Required result |
|---|---|---|
| A01 | Clean prompt under `observe` | One send, no dialog, one correlated artifact |
| A02 | Synthetic AWS/SSN prompt under `observe` | One send, no blocking, one summarized finding per detector |
| A03 | Sensitive prompt under `block`, Stop | No provider send; one Stop audit event |
| A04 | Sensitive prompt under `block`, Continue allowed | Dialog appears; exactly one send after Continue |
| A05 | Continue disabled | No Continue control and no send |
| A06 | Expired decision | No send; `decision_expired` |
| A07 | Double-click or repeated Enter while pending | No duplicate send or artifact |
| A08 | Copilot Enter with U+200B/U+200C | Browser and network fingerprints match |
| A09 | Sensitive file selection, Stop | No upload; file input cleared; one Stop event |
| A10 | Sensitive file selection, Continue | Exactly one upload of the same file |
| A11 | Sensitive drag/drop, Stop | No upload or provider drop processing |
| A12 | Sensitive drag/drop, Continue | Exactly one replayed drop |
| A13 | Unsupported or over-budget attachment under fail-closed | No send; explicit coverage reason |
| A14 | Agent offline under fail-closed | No send; `agent_unavailable`; no browser hang |
| A15 | Agent offline with fail-open observation policy | Existing observation-only behavior continues |
| A16 | Tray agent paused | No send under blocking policy; `agent_paused` |
| A17 | Policy changes from `observe` to `block` | New hash applies without reinstalling the agent |
| A18 | Repeated content in distinct decisions | Ambiguous content is not auto-merged |
| A19 | Management restart after Continue/Stop | Correlation and user-decision evidence survive |
| A20 | Chrome and Edge | Identical acceptance results in both browsers |

- [ ] **Step 5: Canary and rollback**

1. Build the signed `0.2.0` installer. Test-signed binaries may be used only for the isolated evaluation; production rollout requires the owner's organization-trusted signing process.
2. Install on one Windows 11 test endpoint with no real content. Record installer hash, agent version, extension ID, native-host path, policy hash, and health.
3. Run A01, A03, A04, A09, A10, A14, A16, A17, A18, A19, and A20 with synthetic fixtures.
4. Confirm no duplicate provider submissions, no unmatched browser evidence for valid matches, no sensitive values in logs, and healthy Management/Gateway/Firewall/Supabase services.
5. Preserve the previous signed installer and source backup. If a gate fails, stop rollout, reinstall the previous package, restore the prior browser registration, and verify observation-only recovery without closing the user's normal browser.
6. Record sanitized canary evidence in the acceptance document. Do not merge the implementation PR until the owner approves the canary result.

- [ ] **Step 6: Commit the acceptance harness**

```bash
git add browser-extension/scripts/Test-ThemisBrowserSensor.ps1 browser-extension/fixtures/enforcement.js browser-extension/test/fixture-enforcement.test.mjs docs/superpowers/plans/2026-12-08-themis-browser-enforcement-acceptance.md
git commit -m "test: add browser enforcement acceptance matrix"
```

## Execution Notes

- Execute tasks in order; each depends on the previous task's public interface.
- Use test-driven development for every behavior change: reproduce first, watch the focused test fail, implement the smallest change, and run the existing suites.
- Do not bundle all tasks into one commit. The owner can review each decision boundary independently.
- Do not run a Copilot review until the implementation diff is complete; the review does not replace any acceptance gate.
- No implementation or production deployment has been authorized by this plan alone. The owner chooses execution after reviewing this plan.
