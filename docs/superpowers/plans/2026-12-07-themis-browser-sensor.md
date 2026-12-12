# Themis Browser Sensor Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver an observation-only Chrome/Edge sensor for Gemini and Copilot that scans explicit prompts and files with the existing Themis Endpoint Pipelock engine and correlates browser and TLS evidence without duplicate primary incidents.

**Architecture:** A Manifest V3 extension streams bounded content through `themis-agent native-host` to an authenticated loopback route. The route stores attempts with strict resource limits, scans through the existing `themis.Engine` scanner and shared body-inspection helpers, exports sanitized events, and joins them to network evidence using content identities and unambiguous attempt context.

**Tech Stack:** Go 1.26, Manifest V3 JavaScript, Chrome/Edge native messaging, Node 24 built-in test runner, existing Themis React/TypeScript Management, PowerShell evaluation helpers.

## Global Constraints

- Follow `Themis/docs/superpowers/specs/2026-12-07-themis-browser-sensor-design.md` exactly.
- Observation only: never delay, block, redact, or alter a Gemini/Copilot action; existing TLS mediation remains unchanged.
- Support only normal tabs on `gemini.google.com`, `copilot.com`, `copilot.microsoft.com`, and `copilot.cloud.microsoft`.
- Do not enable a local TLS listener or construct another Pipelock scanner in the native host.
- Use the existing `themis.Engine` scanner in both central-gateway and endpoint-local modes.
- Raw chunks: 256 KiB maximum; prompts: 1 MiB; files: 25 MiB; attempts: 32 active, 512 MiB aggregate, 15-minute idle TTL.
- No raw content, matched values, filenames, paths, full URLs, tokens, or customer records in logs, storage, or Management evidence.
- `THEMIS_API_TOKEN` is mandatory on the observation route. The native host uses `%LOCALAPPDATA%\Themis\browser-sensor.json`, containing only the local token and loopback address.
- No production installation, live-provider rollout, signed installer change, automatic extension deployment, Presidio, or Guardrail work.
- Preserve current branch `feat/endpoint-user-identity` and all existing uncommitted work. Do not commit, push, merge, reset, revert, or create a worktree.
- Replace commit steps with review checkpoints. Do not use subagents unless the user explicitly requests them.
- Go 1.26 must be available as `go` before Task 1; the current shell does not expose it. Restore the approved toolchain rather than skipping Go tests or changing `go.mod`.
- Run all servers with bounded lifetime and stop them before handoff. Do not leave Node, Chrome, Vite, or agent test processes running.

---

### Task 1: Cross-runtime prompt fingerprint contract

**Files:**
- Create: `agent/themis/browser_fingerprint.go`
- Create: `agent/themis/browser_fingerprint_test.go`
- Create: `browser-extension/src/fingerprint.js`
- Create: `browser-extension/test/fingerprint.test.mjs`

**Interfaces:**
- Consumes: Go `golang.org/x/text/unicode/norm`, browser `crypto.subtle`, Node `node:test`.
- Produces: Go `BrowserPromptFingerprint(text string) string`; JS `canonicalPrompt(text)`, `promptFingerprint(text)`, and `digestHex(bytes)`.

- [ ] **Step 1: Write failing tests with one independent vector**

```go
package themis

import "testing"

func TestBrowserPromptFingerprint(t *testing.T) {
	got := BrowserPromptFingerprint("Themis\r\nCafe\u0301")
	want := "bacd119922f10b6b7629fd3220387ff30716caef140d546e7f51c326aa52c2a4"
	if got != want { t.Fatalf("fingerprint=%q want %q", got, want) }
	if BrowserPromptFingerprint("Themis\nCafé") != want { t.Fatal("canonical equivalents diverged") }
	if BrowserPromptFingerprint("different") == want { t.Fatal("different content collided") }
}
```

```js
import test from 'node:test'
import assert from 'node:assert/strict'
import { canonicalPrompt, promptFingerprint } from '../src/fingerprint.js'

test('prompt fingerprint matches the Go contract', async () => {
  const input = 'Themis\r\nCafe\u0301'
  assert.equal(canonicalPrompt(input), 'Themis\nCafé')
  assert.equal(await promptFingerprint(input), 'bacd119922f10b6b7629fd3220387ff30716caef140d546e7f51c326aa52c2a4')
  assert.equal(await promptFingerprint('Themis\nCafé'), 'bacd119922f10b6b7629fd3220387ff30716caef140d546e7f51c326aa52c2a4')
})
```

- [ ] **Step 2: Verify both tests fail**

Run: `go test ./themis -run TestBrowserPromptFingerprint -count=1` from `Themis/agent`.  
Expected: undefined `BrowserPromptFingerprint`.

Run: `node --test browser-extension/test/fingerprint.test.mjs` from `Themis`.  
Expected: module-not-found for `src/fingerprint.js`.

- [ ] **Step 3: Implement the canonicalization and digest functions**

```go
package themis

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"golang.org/x/text/unicode/norm"
)

const browserPromptDomain = "themis-browser-prompt-v1\x00"

func BrowserPromptFingerprint(text string) string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	text = norm.NFC.String(text)
	sum := sha256.Sum256([]byte(browserPromptDomain + text))
	return hex.EncodeToString(sum[:])
}
```

```js
export function canonicalPrompt(text) {
  return String(text).replace(/\r\n?/g, '\n').normalize('NFC')
}

export async function digestHex(bytes) {
  const digest = await crypto.subtle.digest('SHA-256', bytes)
  return [...new Uint8Array(digest)].map((value) => value.toString(16).padStart(2, '0')).join('')
}

export async function promptFingerprint(text) {
  return digestHex(new TextEncoder().encode(`themis-browser-prompt-v1\0${canonicalPrompt(text)}`))
}
```

- [ ] **Step 4: Verify both tests pass and checkpoint**

Run the two commands from Step 2. Expected: all fingerprint tests PASS. Review the Go/JS vector and confirm detection text itself is not canonicalized.

---

### Task 2: Strict browser message contract

**Files:**
- Create: `agent/internal/browserproto/message.go`
- Create: `agent/internal/browserproto/message_test.go`

**Interfaces:**
- Consumes: standard `encoding/json`, `encoding/base64`, `fmt`, and `github.com/google/uuid`.
- Produces: `Message`, `Response`, `ValidateMessage(Message) error`, `DecodeChunk(Message) ([]byte, error)`, and reason constants.

- [ ] **Step 1: Write failing validation tests**

```go
package browserproto

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

func validMessage() Message {
	return Message{SchemaVersion: 1, Type: "start", AttemptID: uuid.NewString(), ArtifactID: uuid.NewString(), Provider: "gemini", Action: "submit", ArtifactKind: "prompt", ExtensionVersion: "0.1.0", MediaType: "text/plain", DeclaredSize: 4}
}

func TestValidateMessage(t *testing.T) {
	valid := validMessage()
	if err := ValidateMessage(valid); err != nil { t.Fatal(err) }
	valid.Type = "chunk"
	valid.Sequence = 0
	valid.ContentBase64 = "VGVzdA=="
	if err := ValidateMessage(valid); err != nil { t.Fatal(err) }
	chunk, err := DecodeChunk(valid)
	if err != nil || string(chunk) != "Test" { t.Fatalf("chunk=%q err=%v", chunk, err) }
	bad := valid
	bad.ContentBase64 = strings.Repeat("A", MaxChunkBase64Bytes+1)
	if err := ValidateMessage(bad); err == nil { t.Fatal("oversized chunk accepted") }
}
```

- [ ] **Step 2: Verify the test fails**

Run: `go test ./internal/browserproto -run TestValidateMessage -count=1` from `Themis/agent`.  
Expected: undefined contract types and functions.

- [ ] **Step 3: Implement the contract**

```go
package browserproto

import (
	"encoding/base64"
	"fmt"

	"github.com/google/uuid"
)

const (
	MaxChunkBytes      = 256 * 1024
	MaxChunkBase64Bytes = 4 * ((MaxChunkBytes + 2) / 3)
	MaxPromptBytes     = 1 << 20
	MaxAttachmentBytes = 25 * 1024 * 1024
)

type Message struct {
	SchemaVersion   int    `json:"schema_version"`
	Type            string `json:"type"`
	AttemptID       string `json:"attempt_id"`
	ArtifactID      string `json:"artifact_id"`
	Provider        string `json:"provider"`
	Action          string `json:"action"`
	ArtifactKind    string `json:"artifact_kind"`
	ExtensionVersion string `json:"extension_version"`
	MediaType       string `json:"media_type"`
	DeclaredSize    int    `json:"declared_size"`
	Sequence        int    `json:"sequence"`
	ContentBase64   string `json:"content_base64,omitempty"`
	ContentSHA256   string `json:"content_sha256,omitempty"`
}

type Response struct {
	SchemaVersion int    `json:"schema_version"`
	AttemptID     string `json:"attempt_id"`
	ArtifactID    string `json:"artifact_id"`
	Status        string `json:"status"`
	ReasonCode    string `json:"reason_code"`
}

func ValidateMessage(m Message) error {
	if m.SchemaVersion != 1 { return fmt.Errorf("unsupported schema") }
	if _, err := uuid.Parse(m.AttemptID); err != nil { return fmt.Errorf("invalid attempt") }
	if _, err := uuid.Parse(m.ArtifactID); err != nil { return fmt.Errorf("invalid artifact") }
	if m.Provider != "gemini" && m.Provider != "microsoft_copilot" { return fmt.Errorf("invalid provider") }
	if m.Action != "paste" && m.Action != "file_select" && m.Action != "drop" && m.Action != "submit" { return fmt.Errorf("invalid action") }
	if m.ArtifactKind != "prompt" && m.ArtifactKind != "attachment" { return fmt.Errorf("invalid artifact kind") }
	if m.ExtensionVersion == "" || len(m.ExtensionVersion) > 32 || len(m.MediaType) > 128 { return fmt.Errorf("invalid metadata") }
	limit := MaxAttachmentBytes
	if m.ArtifactKind == "prompt" { limit = MaxPromptBytes }
	if m.DeclaredSize < 0 || m.DeclaredSize > limit { return fmt.Errorf("invalid declared size") }
	switch m.Type {
	case "start", "abort":
		return nil
	case "chunk":
		if m.Sequence < 0 || len(m.ContentBase64) == 0 || len(m.ContentBase64) > MaxChunkBase64Bytes { return fmt.Errorf("invalid chunk") }
		_, err := DecodeChunk(m)
		return err
	case "complete":
		if len(m.ContentSHA256) != 64 { return fmt.Errorf("invalid digest") }
		return nil
	default:
		return fmt.Errorf("invalid message type")
	}
}

func DecodeChunk(m Message) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(m.ContentBase64)
	if err != nil { return nil, fmt.Errorf("invalid base64") }
	if len(decoded) == 0 || len(decoded) > MaxChunkBytes { return nil, fmt.Errorf("invalid chunk size") }
	return decoded, nil
}
```

- [ ] **Step 4: Run tests and checkpoint**

Run: `go test ./internal/browserproto -count=1`. Expected: PASS. Confirm all response states are limited to `observed`, `incomplete`, and `unavailable` at call sites.

---

### Task 3: Bounded attempt state machine

**Files:**
- Create: `agent/cmd/themis/browser_attempts.go`
- Create: `agent/cmd/themis/browser_attempts_test.go`

**Interfaces:**
- Consumes: `browserproto.Message`, `ValidateMessage`, and `DecodeChunk`.
- Produces: `newBrowserAttemptStore()`, `(*browserAttemptStore).Apply(context.Context, browserproto.Message) browserproto.Response`, `(*browserAttemptStore).TakeCompleted(attemptID string) (CompletedAttempt, bool)`, and `CompletedAttempt` containing metadata, bytes, and timestamps.

- [ ] **Step 1: Write failing ordering, digest, and budget tests**

```go
package main

import (
	"context"
	"encoding/base64"
	"testing"

	"github.com/Prismaedge/Themis/agent/internal/browserproto"
)

func TestAttemptRejectsGapAndDigestMismatch(t *testing.T) {
	store := newBrowserAttemptStore()
	start := browserproto.Message{SchemaVersion: 1, Type: "start", AttemptID: "7e28b6c4-2d64-46ef-a4a9-6ea1e84a15d1", ArtifactID: "bdaf5570-c3cc-4a6d-a810-91d631b1b679", Provider: "gemini", Action: "submit", ArtifactKind: "prompt", ExtensionVersion: "0.1.0", MediaType: "text/plain", DeclaredSize: 4}
	if got := store.Apply(context.Background(), start); got.Status != "observed" { t.Fatalf("start=%+v", got) }
	chunk := start
	chunk.Type = "chunk"
	chunk.Sequence = 1
	chunk.ContentBase64 = base64.StdEncoding.EncodeToString([]byte("Test"))
	if got := store.Apply(context.Background(), chunk); got.ReasonCode != "invalid_stream" { t.Fatalf("gap=%+v", got) }
	chunk.Sequence = 0
	if got := store.Apply(context.Background(), chunk); got.Status != "observed" { t.Fatalf("chunk=%+v", got) }
	complete := start
	complete.Type = "complete"
	complete.ContentSHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
	if got := store.Apply(context.Background(), complete); got.ReasonCode != "digest_mismatch" { t.Fatalf("digest=%+v", got) }
}
```

- [ ] **Step 2: Verify the store test fails**

Run: `go test ./cmd/themis -run TestAttemptRejectsGapAndDigestMismatch -count=1`. Expected: undefined `newBrowserAttemptStore`.

- [ ] **Step 3: Implement attempt storage and transitions**

Use these exact state rules and bounds; `Apply` first calls `ValidateMessage`, cleans expired attempts, and rejects new attempts at 32 active or 512 MiB aggregate:

```go
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"

	"github.com/Prismaedge/Themis/agent/internal/browserproto"
)

const (
	browserMaxAttempts = 32
	browserMaxBuffered = 512 * 1024 * 1024
	browserAttemptTTL  = 15 * time.Minute
)

type CompletedAttempt struct {
	Message   browserproto.Message
	Content   []byte
	StartedAt time.Time
	EndedAt   time.Time
}

type browserAttempt struct {
	start        browserproto.Message
	chunks       [][]byte
	received     int
	startedAt    time.Time
	lastSeen     time.Time
	completed    *CompletedAttempt
	lastResponse browserproto.Response
}

type browserAttemptStore struct {
	mu       sync.Mutex
	attempts map[string]*browserAttempt
	buffered int
	now      func() time.Time
}

func newBrowserAttemptStore() *browserAttemptStore {
	return &browserAttemptStore{attempts: make(map[string]*browserAttempt), now: time.Now}
}

func (s *browserAttemptStore) Apply(_ context.Context, message browserproto.Message) browserproto.Response {
	s.mu.Lock()
	defer s.mu.Unlock()
	response := browserproto.Response{SchemaVersion: 1, AttemptID: message.AttemptID, ArtifactID: message.ArtifactID, Status: "observed", ReasonCode: "ok"}
	if err := browserproto.ValidateMessage(message); err != nil {
		response.Status, response.ReasonCode = "incomplete", "invalid_stream"
		return response
	}
	now := s.now()
	for id, attempt := range s.attempts {
		if now.Sub(attempt.lastSeen) > browserAttemptTTL {
			s.buffered -= attempt.received
			delete(s.attempts, id)
		}
	}
	attempt := s.attempts[message.AttemptID]
	if message.Type == "start" {
		if attempt != nil {
			if attempt.start != message { response.Status, response.ReasonCode = "incomplete", "invalid_stream"; return response }
			return attempt.lastResponse
		}
		if len(s.attempts) >= browserMaxAttempts {
			response.Status, response.ReasonCode = "incomplete", "over_budget"
			return response
		}
		attempt = &browserAttempt{start: message, startedAt: now, lastSeen: now}
		attempt.lastResponse = response
		s.attempts[message.AttemptID] = attempt
		return response
	}
	if attempt == nil {
		response.Status, response.ReasonCode = "incomplete", "invalid_stream"
		return response
	}
	if message.Type == "complete" && attempt.completed != nil {
		if attempt.completed.Message.ContentSHA256 != message.ContentSHA256 { response.Status, response.ReasonCode = "incomplete", "invalid_stream"; return response }
		return attempt.lastResponse
	}
	if attempt.completed != nil {
		response.Status, response.ReasonCode = "incomplete", "invalid_stream"
		return response
	}
	attempt.lastSeen = now
	switch message.Type {
	case "abort":
		s.buffered -= attempt.received
		delete(s.attempts, message.AttemptID)
		response.Status, response.ReasonCode = "incomplete", "cancelled"
	case "chunk":
		chunk, err := browserproto.DecodeChunk(message)
		if err != nil || message.Sequence != len(attempt.chunks) || s.buffered+len(chunk) > browserMaxBuffered || attempt.received+len(chunk) > message.DeclaredSize {
			response.Status, response.ReasonCode = "incomplete", "invalid_stream"
			return response
		}
		attempt.chunks = append(attempt.chunks, append([]byte(nil), chunk...))
		attempt.received += len(chunk)
		s.buffered += len(chunk)
	case "complete":
		if attempt.received != message.DeclaredSize {
			response.Status, response.ReasonCode = "incomplete", "invalid_stream"
			return response
		}
		content := make([]byte, 0, attempt.received)
		for _, chunk := range attempt.chunks { content = append(content, chunk...) }
		sum := sha256.Sum256(content)
		if hex.EncodeToString(sum[:]) != message.ContentSHA256 {
			response.Status, response.ReasonCode = "incomplete", "digest_mismatch"
			return response
		}
		attempt.completed = &CompletedAttempt{Message: message, Content: content, StartedAt: attempt.startedAt, EndedAt: now}
		attempt.chunks = nil
		attempt.received = len(content)
	}
	attempt.lastResponse = response
	return response
}

func (s *browserAttemptStore) TakeCompleted(attemptID string) (CompletedAttempt, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	attempt := s.attempts[attemptID]
	if attempt == nil || attempt.completed == nil || attempt.completed.Content == nil { return CompletedAttempt{}, false }
	result := *attempt.completed
	s.buffered -= len(result.Content)
	attempt.received = 0
	attempt.completed.Content = nil
	return result, true
}
```

`TakeCompleted` is called immediately after a valid complete message. It transfers the only retained content copy to the completion handler, releases it from the bounded store, and retains only the sanitized cached response for idempotent retries.

- [ ] **Step 4: Run state tests and checkpoint**

Run: `go test ./cmd/themis -run 'TestAttempt' -count=1`. Expected: all attempt tests PASS. Add failing tests for TTL, 32-attempt capacity, aggregate memory, duplicate completion, and abort cleanup before changing those paths.

---

### Task 4: Reuse the engine scanner and shared body inspection

**Files:**
- Modify: `agent/themis/engine.go:48-113`
- Create: `agent/themis/browser_snapshot.go`
- Create: `agent/themis/browser_snapshot_test.go`
- Create: `agent/internal/proxy/browser_observation.go`
- Create: `agent/internal/proxy/browser_observation_test.go`

**Interfaces:**
- Consumes: existing `config.Config`, `scanner.Scanner`, and unexported `scanRequestBody` inside `internal/proxy`.
- Produces: `themis.BrowserScanSnapshot`, `(*themis.Engine).BrowserScanSnapshot()`, and `proxy.ScanBrowserArtifact(context.Context, *config.Config, *scanner.Scanner, []byte, string, string) proxy.BodyScanResult`.

- [ ] **Step 1: Write failing snapshot and synthetic CSV tests**

```go
package themis

import "testing"

func TestEngineBrowserSnapshotReusesScanner(t *testing.T) {
	engine, err := NewEngine(Options{Mode: "audit"})
	if err != nil { t.Fatal(err) }
	defer engine.Close()
	snapshot := engine.BrowserScanSnapshot()
	if snapshot.Config == nil || snapshot.Scanner == nil || snapshot.PolicyHash == "" { t.Fatalf("incomplete snapshot: %+v", snapshot) }
}
```

```go
package proxy

import (
	"context"
	"testing"

	"github.com/Prismaedge/Themis/agent/internal/config"
	"github.com/Prismaedge/Themis/agent/internal/scanner"
)

func TestScanBrowserArtifactUsesExistingScanner(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	core := scanner.MustNew(cfg)
	defer core.Close()
	csv := []byte("customer_id,email,hkid\n1,user@example.com,AB1234567\n")
	result := ScanBrowserArtifact(context.Background(), cfg, core, csv, "text/csv", "gemini.google.com")
	if result.Attachment == nil || !result.Attachment.Complete || result.Attachment.SHA256 == "" { t.Fatalf("attachment=%+v", result.Attachment) }
	if result.Action != config.ActionWarn { t.Fatalf("action=%q", result.Action) }
}
```

- [ ] **Step 2: Verify both tests fail**

Run: `go test ./themis -run TestEngineBrowserSnapshotReusesScanner -count=1` and `go test ./internal/proxy -run TestScanBrowserArtifactUsesExistingScanner -count=1`. Expected: missing snapshot and artifact methods.

- [ ] **Step 3: Add the read-only snapshot and shared helper**

Add `cfg *config.Config` to `themis.Engine` and set `cfg: cfg` in `NewEngine`. The pointer is immutable after construction.

```go
package themis

import (
	"github.com/Prismaedge/Themis/agent/internal/config"
	"github.com/Prismaedge/Themis/agent/internal/scanner"
)

type BrowserScanSnapshot struct {
	Config     *config.Config
	Scanner    *scanner.Scanner
	PolicyHash string
}

func (e *Engine) BrowserScanSnapshot() BrowserScanSnapshot {
	e.policyMu.RLock()
	defer e.policyMu.RUnlock()
	return BrowserScanSnapshot{Config: e.cfg, Scanner: e.scanner, PolicyHash: e.policyHash}
}
```

```go
package proxy

import (
	"bytes"
	"context"
	"time"

	"github.com/Prismaedge/Themis/agent/internal/config"
	"github.com/Prismaedge/Themis/agent/internal/scanner"
)

func ScanBrowserArtifact(ctx context.Context, cfg *config.Config, core *scanner.Scanner, content []byte, contentType, host string) BodyScanResult {
	if cfg == nil || core == nil { return BodyScanResult{Clean: false, ScanError: "browser scanner unavailable", Action: config.ActionWarn} }
	request := BodyScanRequest{
		AuditMode: true, Body: bytes.NewReader(content), ContentType: contentType,
		MaxBytes: aiAttachmentMaxBodyBytes, Scanner: core, Host: host, AttachmentHost: host,
		Action: config.ActionWarn,
		DisablePatterns: cfg.RequestBodyScanning.DisablePatterns,
		PatternActions: cfg.RequestBodyScanning.PatternActions,
		ContentEntropyEnabled: cfg.RequestBodyScanning.ContentEntropyEnabled,
		ContentEntropyAction: cfg.RequestBodyScanning.ContentEntropyAction,
		ContentEntropyThreshold: cfg.RequestBodyScanning.ContentEntropyThreshold,
		ContentEntropyMinLength: cfg.RequestBodyScanning.ContentEntropyMinLength,
		ContentEntropyExclusions: config.ActiveEntropyExclusionHosts(cfg.RequestBodyScanning.ContentEntropyExclusions, time.Now()),
		ContentEntropyWarnRoutes: cfg.RequestBodyScanning.ContentEntropyWarnRoutes,
		SigV4CredentialRoutes: cfg.RequestBodyScanning.SigV4CredentialRoutes,
	}
	_, result := scanRequestBody(ctx, request)
	result.Action = config.ActionWarn
	return result
}
```

- [ ] **Step 4: Run focused and regression tests and checkpoint**

Run: `go test ./themis ./internal/proxy -run 'TestEngineBrowserSnapshotReusesScanner|TestScanBrowserArtifactUsesExistingScanner|TestAttachment' -count=1`. Expected: PASS. Run `go test ./internal/proxy -count=1` before leaving the task to catch accidental changes to existing body inspection.

---

### Task 5: Sanitized browser evidence and observation completion

**Files:**
- Modify: `agent/themis/types.go:169-213`
- Create: `agent/themis/browser_evidence.go`
- Create: `agent/themis/browser_evidence_test.go`
- Create: `agent/cmd/themis/browser_evidence.go`
- Create: `agent/cmd/themis/browser_evidence_test.go`

**Interfaces:**
- Consumes: `CompletedAttempt`, `BrowserScanSnapshot`, `proxy.BodyScanResult`, and `Engine.ExportMediated`.
- Produces: `themis.BrowserEvidence`, `Decision.BrowserEvidence`, and `completeBrowserObservation(context.Context, *themis.Engine, CompletedAttempt) browserproto.Response`.

- [ ] **Step 1: Write a failing sanitized-evidence test**

```go
package main

import (
	"bytes"
	"testing"

	"github.com/Prismaedge/Themis/agent/themis"
)

func TestBrowserEvidenceContainsNoSourceContent(t *testing.T) {
	evidence := themis.BrowserEvidence{AttemptID: "attempt", ArtifactID: "artifact", Provider: "gemini", Action: "submit", ArtifactKind: "attachment", ContentSHA256: "abc123", Coverage: "full", CorrelationState: "pending"}
	encoded, err := evidence.MarshalJSON()
	if err != nil { t.Fatal(err) }
	for _, forbidden := range []string{"customer@example.com", "AB1234567", "C:\\Users", "Bearer"} {
		if bytes.Contains(encoded, []byte(forbidden)) { t.Fatalf("sensitive field serialized: %s", encoded) }
	}
	if !evidence.Valid() { t.Fatal("valid evidence rejected") }
}
```

Also add an integration test that completes the Task 3 synthetic CSV attempt and asserts one exported event, `observed`, attachment metadata, and no raw CSV in JSON.

- [ ] **Step 2: Verify evidence tests fail**

Run: `go test ./themis ./cmd/themis -run 'TestBrowserEvidence|TestCompleteBrowserObservation' -count=1`. Expected: missing `BrowserEvidence` and completion function.

- [ ] **Step 3: Implement evidence conversion and export**

Define only sanitized fields and explicit coverage states:

```go
package themis

import (
	"encoding/json"
	"fmt"
	"time"
)

type BrowserEvidence struct {
	AttemptID        string    `json:"attempt_id"`
	ArtifactID       string    `json:"artifact_id"`
	Provider         string    `json:"provider"`
	Action           string    `json:"action"`
	ArtifactKind     string    `json:"artifact_kind"`
	ExtensionVersion string    `json:"extension_version"`
	ContentSHA256    string    `json:"content_sha256"`
	MediaType        string    `json:"media_type,omitempty"`
	SizeBytes        int       `json:"size_bytes"`
	Coverage         string    `json:"coverage"`
	ReasonCode       string    `json:"reason_code"`
	CorrelationState string    `json:"correlation_state"`
	CapturedAt       time.Time `json:"captured_at"`
	CompletedAt      time.Time `json:"completed_at"`
}

func (e BrowserEvidence) Valid() bool {
	return e.AttemptID != "" && e.ArtifactID != "" && e.ContentSHA256 != "" && e.Coverage != "" && e.CorrelationState != ""
}

func (e BrowserEvidence) MarshalJSON() ([]byte, error) {
	if !e.Valid() { return nil, fmt.Errorf("invalid browser evidence") }
	type alias BrowserEvidence
	return json.Marshal(alias(e))
}
```

Add `BrowserEvidence *BrowserEvidence `json:"browser_evidence,omitempty"`` and `ContentFingerprint string `json:"content_fingerprint,omitempty"`` to `themis.Decision`. In `completeBrowserObservation`, use `BrowserScanSnapshot`, call `proxy.ScanBrowserArtifact`, map `DLPMatches` and `InjectionMatches` to observe-only findings, set `Coverage` from attachment completeness/`FileInspectionIncomplete`/`ScanError`, set `ContentFingerprint` for prompts, then call `Engine.ExportMediated`. Do not populate `RedactedText` or finding match text. `Verdict` is always `allow`; network verdicts are never modified.

- [ ] **Step 4: Run evidence tests and checkpoint**

Run: `go test ./themis ./cmd/themis -run 'TestBrowserEvidence|TestCompleteBrowserObservation' -count=1`. Expected: PASS. Verify both central-gateway and local-mediation engine construction paths export through the same completion function.

---

### Task 6: Authenticated observation HTTP route

**Files:**
- Modify: `agent/cmd/themis/server.go:18-73`
- Create: `agent/cmd/themis/browser_server.go`
- Create: `agent/cmd/themis/browser_server_test.go`

**Interfaces:**
- Consumes: attempt store, `completeBrowserObservation`, `apiTokenFromEnvironment`, and paused state.
- Produces: `POST /v1/browser/observations`, strict JSON handling, constant-time bearer comparison, bounded bodies, and health field `browser_sensor`.

- [ ] **Step 1: Write failing authentication and pause tests**

```go
package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBrowserRouteRequiresToken(t *testing.T) {
	t.Setenv("THEMIS_API_TOKEN", "test-token")
	local := &localInspectionServer{browser: newBrowserObservationHandler(nil, nil)}
	request := httptest.NewRequest(http.MethodPost, "/v1/browser/observations", strings.NewReader(`{"schema_version":1}`))
	response := httptest.NewRecorder()
	local.browser.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized { t.Fatalf("status=%d", response.Code) }
}

func TestBrowserRoutePaused(t *testing.T) {
	t.Setenv("THEMIS_API_TOKEN", "test-token")
	local := &localInspectionServer{browser: newBrowserObservationHandler(nil, nil)}
	local.SetPaused(true)
	request := httptest.NewRequest(http.MethodPost, "/v1/browser/observations", strings.NewReader(`{}`))
	request.Header.Set("Authorization", "Bearer test-token")
	response := httptest.NewRecorder()
	local.browser.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable { t.Fatalf("status=%d", response.Code) }
}
```

- [ ] **Step 2: Verify route tests fail**

Run: `go test ./cmd/themis -run 'TestBrowserRoute' -count=1`. Expected: missing handler fields and methods.

- [ ] **Step 3: Implement the dedicated handler**

Add `browser http.Handler` to `localInspectionServer`. During construction, create the attempt store and handler, register it with `mux.Handle("POST /v1/browser/observations", local.browser)`, and expose `browser_sensor: available|unavailable|paused` in `/health`.

Use a 1 MiB `http.MaxBytesReader`, `DisallowUnknownFields`, one JSON object only, `subtle.ConstantTimeCompare` for the bearer token, and a required nonempty token. `start/chunk/abort` call the attempt store. For `complete`, call `Apply` once, return immediately for any non-`observed` result, then call `TakeCompleted`; if it returns false, return the cached response without rescanning, otherwise call Task 5 completion exactly once. Invalid JSON returns 400, unauthorized returns 401, paused returns 503, over-budget returns 200 with `incomplete/over_budget`, and all responses use `Cache-Control: no-store`. No error body contains parser input or credential values.

- [ ] **Step 4: Run route tests and checkpoint**

Run: `go test ./cmd/themis -run 'TestBrowserRoute|TestLocalInspection' -count=1`. Expected: PASS. Confirm an empty `THEMIS_API_TOKEN` never permits the request.

---

### Task 7: Native-messaging shim and per-user credential

**Files:**
- Modify: `agent/cmd/themis/main.go:54-88`
- Create: `agent/cmd/themis/native_host.go`
- Create: `agent/cmd/themis/native_host_test.go`
- Create: `agent/cmd/themis/native_host_config.go`
- Create: `agent/cmd/themis/native_host_config_test.go`
- Create: `browser-extension/native-host/com.prismaedge.themis.json`
- Create: `browser-extension/scripts/Register-ThemisNativeHost.ps1`

**Interfaces:**
- Consumes: Chrome length-prefixed native messaging and the observation HTTP route.
- Produces: `themis-agent native-host --listen 127.0.0.1:8765 --config "%LOCALAPPDATA%\Themis\browser-sensor.json"`, `serveNativeHost`, `readNativeHostConfig`, and evaluation registration.

- [ ] **Step 1: Write failing framing and config tests**

```go
package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestNativeFrameRoundTrip(t *testing.T) {
	var input bytes.Buffer
	payload := []byte(`{"schema_version":1,"type":"abort"}`)
	if err := binary.Write(&input, binary.LittleEndian, uint32(len(payload))); err != nil { t.Fatal(err) }
	input.Write(payload)
	got, err := readNativeFrame(&input, 1024)
	if err != nil || !bytes.Equal(got, payload) { t.Fatalf("payload=%q err=%v", got, err) }
}

func TestNativeConfigContainsOnlyLoopbackAndToken(t *testing.T) {
	config, err := parseNativeHostConfig([]byte(`{"listen":"127.0.0.1:8765","api_token":"local-token"}`))
	if err != nil { t.Fatal(err) }
	if config.Listen != "127.0.0.1:8765" || config.APIToken != "local-token" { t.Fatalf("config=%+v", config) }
	if _, err := parseNativeHostConfig([]byte(`{"listen":"10.128.1.93:8765","api_token":"local-token"}`)); err == nil { t.Fatal("remote listener accepted") }
}
```

- [ ] **Step 2: Verify native tests fail**

Run: `go test ./cmd/themis -run 'TestNative' -count=1`. Expected: missing native functions.

- [ ] **Step 3: Implement framing, forwarding, and registration**

Implement native messages using little-endian uint32 lengths, a 1 MiB inbound frame ceiling, one response per request, and stdout reserved for protocol frames. `readNativeHostConfig` rejects unknown fields, empty tokens, non-loopback hosts, and invalid ports. The HTTP client has no proxy, no redirects, and a 30-second timeout.

`Register-ThemisNativeHost.ps1` requires `-ExtensionId` matching `^[a-p]{32}$` and `-LocalApiTokenFile`. After loading the unpacked extension, the evaluator reads its actual ID from the browser’s extension page and supplies it explicitly; no signing key or ID guess is needed. The script writes this exact structure with the validated value:

```powershell
$manifest = [ordered]@{
  name = 'com.prismaedge.themis'
  description = 'Themis Browser Sensor'
  path = 'C:\ProgramData\Themis\themis-agent.exe'
  type = 'stdio'
  allowed_origins = @("chrome-extension://$ExtensionId/")
}
$manifest | ConvertTo-Json | Set-Content -LiteralPath $nativeManifestPath -Encoding UTF8
```

The script creates `%LOCALAPPDATA%\Themis\browser-sensor.json` with only `listen` and `api_token`, sets ACLs to the current user and SYSTEM, writes Chrome and Edge native-host registry entries, and deletes the supplied token file. It must not read or copy the Management token from `agent.json`.

- [ ] **Step 4: Run native tests and checkpoint**

Run: `go test ./cmd/themis -run 'TestNative' -count=1` and PowerShell parser validation for the registration script. Expected: PASS and no syntax errors. Verify stdout has no diagnostics and the config contains no Management fields.

---

### Task 8: Extension capture, hashing, and bounded streaming

**Files:**
- Create: `browser-extension/package.json`
- Create: `browser-extension/package-lock.json`
- Create: `browser-extension/manifest.json`
- Create: `browser-extension/src/service-worker.js`
- Create: `browser-extension/src/attempts.js`
- Create: `browser-extension/src/hashing.js`
- Create: `browser-extension/src/native-client.js`
- Create: `browser-extension/src/provider-adapters.js`
- Create: `browser-extension/src/content.js`
- Create: `browser-extension/test/attempts.test.mjs`
- Create: `browser-extension/test/provider-adapters.test.mjs`

**Interfaces:**
- Consumes: Task 1 fingerprints, Task 2 message contract, `@noble/hashes` 2.5.0, and `esbuild` 0.28.2.
- Produces: `startAttempt`, `appendAttemptChunk`, `completeAttempt`, `abortAttempt`, `createSha256`, `providerForOrigin`, and explicit-action content-script messages.

- [ ] **Step 1: Write failing capture and streaming tests**

```js
import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { providerForOrigin, normalizeAction } from '../src/provider-adapters.js'
import { chunksFor } from '../src/attempts.js'
import { createSha256 } from '../src/hashing.js'

test('provider allowlist and explicit actions', () => {
  assert.equal(providerForOrigin('https://gemini.google.com/app'), 'gemini')
  assert.equal(providerForOrigin('https://copilot.microsoft.com/'), 'microsoft_copilot')
  assert.equal(providerForOrigin('https://example.com/'), '')
  assert.equal(normalizeAction('paste'), 'paste')
  assert.throws(() => normalizeAction('keydown'))
})

test('chunks preserve bytes and streaming SHA-256 matches Node', () => {
  const input = new Uint8Array(256 * 1024 + 7).fill(65)
  const chunks = [...chunksFor(input)]
  assert.equal(chunks.length, 2)
  assert.equal(chunks[0].length, 256 * 1024)
  assert.equal(chunks[1].length, 7)
  const streaming = createSha256()
  for (const chunk of chunks) streaming.update(chunk)
  const expected = createHash('sha256').update(input).digest('hex')
  assert.equal(streaming.digestHex(), expected)
})
```

- [ ] **Step 2: Verify extension tests fail**

Run: `node --test browser-extension/test/attempts.test.mjs browser-extension/test/provider-adapters.test.mjs`. Expected: missing modules.

- [ ] **Step 3: Implement minimal extension modules and bundled dependencies**

Create `package.json` with exact versions and run `npm install --ignore-scripts` to generate the lock file:

```json
{
  "name": "themis-browser-sensor",
  "private": true,
  "version": "0.1.0",
  "type": "module",
  "scripts": {
    "build": "esbuild src/service-worker.js src/content.js --bundle --format=esm --outdir=dist",
    "test": "node --test test/*.test.mjs"
  },
  "dependencies": { "@noble/hashes": "2.5.0" },
  "devDependencies": { "esbuild": "0.28.2" }
}
```

Manifest permissions are limited to `nativeMessaging`, `storage`, and declared content-script matches. Its service worker and content scripts point to the bundled `dist` files. No `<all_urls>`, tabs, browsing-history, cookies, debugger, or web-request permission is granted.

```js
import { sha256 } from '@noble/hashes/sha2.js'
import { bytesToHex } from '@noble/hashes/utils.js'

export const CHUNK_BYTES = 256 * 1024

export function createSha256() {
  const state = sha256.create()
  return {
    update(chunk) { state.update(chunk); return this },
    digestHex() { return bytesToHex(state.digest()) },
  }
}

export function * chunksFor(bytes) {
  for (let offset = 0; offset < bytes.length; offset += CHUNK_BYTES) {
    yield bytes.slice(offset, Math.min(offset + CHUNK_BYTES, bytes.length))
  }
}

export async function * fileChunks(file) {
  for (let offset = 0; offset < file.size; offset += CHUNK_BYTES) {
    yield new Uint8Array(await file.slice(offset, Math.min(offset + CHUNK_BYTES, file.size)).arrayBuffer())
  }
}

export function normalizeAction(action) {
  if (!['paste', 'file_select', 'drop', 'submit'].includes(action)) throw new Error('unsupported action')
  return action
}

export function providerForOrigin(origin) {
  const host = new URL(origin).hostname.toLowerCase()
  if (host === 'gemini.google.com') return 'gemini'
  if (['copilot.com', 'copilot.microsoft.com', 'copilot.cloud.microsoft'].includes(host)) return 'microsoft_copilot'
  return ''
}
```

The service worker creates UUIDs with `crypto.randomUUID()`, streams each file independently, uses `promptFingerprint` for prompts and one incremental `createSha256` state per file, stores only resumable metadata in `chrome.storage.session`, and discards raw chunks after each native acknowledgement. `start` precedes sequence zero; `complete` follows the final acknowledged chunk; `abort` clears state. Every native failure returns an unavailable/incomplete observation without preventing the page action.

Implement `captureWithProvider(provider, root)` as the shared provider-adapter entry point. Production `content.js` calls it with `providerForOrigin(location.origin)`; the later fixture entry point calls it with the explicit fixture provider so both execute the same capture logic. It emits only `paste`, `change` on file inputs, `drop`, and provider-adapter submit events. Prompt text is captured at submit, while paste updates the active editor attempt without another incident. No `keydown`, `keypress`, `input`, clipboard-read, or periodic page-scraping listener is installed.

- [ ] **Step 4: Run extension tests, build, and checkpoint**

Run: `npm test` and `npm run build` from `Themis/browser-extension`. Expected: PASS and bundled `dist/service-worker.js` plus `dist/content.js`. Inspect `manifest.json` and grep `src/content.js` for forbidden listeners before proceeding.

---

### Task 9: Network fingerprints and deterministic Management correlation

**Files:**
- Modify: `agent/themis/mediation.go:180-240`
- Create: `agent/themis/mediation_browser_fingerprint_test.go`
- Create: `management/server/browser_correlation.mjs`
- Create: `management/server/browser_correlation.test.mjs`
- Modify: `management/server/index.mjs` at event ingestion
- Modify: `management/server/sessions.mjs:77-184`
- Modify: `management/server/sessions.test.mjs`

**Interfaces:**
- Consumes: `BrowserPromptFingerprint`, `Decision.ContentFingerprint`, `Decision.BrowserEvidence`, and existing attachment SHA-256.
- Produces: `correlateBrowserEvent(store.events, candidate)` and Sessions `browser_observations` with `matched`, `unmatched`, or `ambiguous` state.

- [ ] **Step 1: Write failing network and correlation tests**

```js
import test from 'node:test'
import assert from 'node:assert/strict'
import { correlateBrowserEvent } from './browser_correlation.mjs'

const browserEvent = {
  event_id: 'browser-1', endpoint_id: 'endpoint-1', occurred_at: '2026-12-07T00:00:00Z',
  decision: {
    id: 'browser-decision-1', session_id: 'browser:attempt-1', attribution: { provider: 'Gemini' }, findings: [],
    browser_evidence: { attempt_id: 'attempt-1', artifact_id: 'artifact-1', artifact_kind: 'attachment', content_sha256: 'abc', correlation_state: 'pending', coverage: 'full' },
  },
}

test('one exact attachment match joins network primary without duplication', () => {
  const network = {
    event_id: 'network-1', endpoint_id: 'endpoint-1', occurred_at: '2026-12-07T00:01:00Z',
    decision: { id: 'network-decision-1', session_id: 'c_73b1766d95cc7985', attribution: { provider: 'Gemini' }, findings: [{ source: 'pipelock', attachment: { sha256: 'abc' } }] },
  }
  const result = correlateBrowserEvent([network], structuredClone(browserEvent))
  assert.equal(result.decision.browser_evidence.correlation_state, 'matched')
  assert.equal(result.decision.browser_evidence.matched_event_id, 'network-1')
})

test('same content to another provider remains unmatched', () => {
  const other = { event_id: 'network-other', endpoint_id: 'endpoint-1', occurred_at: '2026-12-07T00:01:00Z', decision: { attribution: { provider: 'Microsoft Copilot' }, findings: [{ attachment: { sha256: 'abc' } }] } }
  const result = correlateBrowserEvent([other], structuredClone(browserEvent))
  assert.equal(result.decision.browser_evidence.correlation_state, 'unmatched')
})
```

- [ ] **Step 2: Verify correlation tests fail**

Run: `node --test management/server/browser_correlation.test.mjs` from `Themis`. Expected: missing module. Add the Go fingerprint assertion to `mediation_browser_fingerprint_test.go` and verify it fails before changing mediation.

- [ ] **Step 3: Implement unique candidate correlation**

For outbound decoded conversations, set `Decision.ContentFingerprint = BrowserPromptFingerprint(message text)` without storing the source text in the new field. File identity continues to use `finding.attachment.sha256`.

`correlateBrowserEvent` returns a copy, never mutates caller input, and selects candidates by endpoint ID, endpoint user when available, provider, artifact kind, content identity, and the 15-minute window. It marks zero candidates `unmatched`, exactly one `matched`, and multiple distinct attempts `ambiguous`. It attaches the matched event ID and attempt ID, never a raw URL or content. Idempotency uses event ID plus attempt ID. Network-primary session IDs remain unchanged.

Management invokes this function before persistence for both browser and network events. When a later network match arrives, update the existing browser observation’s state as part of the same persisted store update. `buildSessions` includes unmatched browser observations under `browser:<attempt_id>` and attaches matched observations to the existing network-primary session as `browser_observations`.

- [ ] **Step 4: Run correlation and existing Sessions tests and checkpoint**

Run: `node --test management/server/browser_correlation.test.mjs management/server/sessions.test.mjs` and `go test ./themis -run 'TestMediation.*Fingerprint|TestMediation' -count=1`. Expected: PASS. Add explicit duplicate, changed-prompt, different-user, and ambiguous-candidate tests before marking complete.

---

### Task 10: Sessions supporting-evidence presentation

**Files:**
- Modify: `management/src/types.ts`
- Modify: `management/src/Sessions.tsx`
- Modify: `management/src/findingPresentation.ts`
- Create: `management/src/browserEvidence.test.ts`

**Interfaces:**
- Consumes: Sessions `browser_observations` from Task 9.
- Produces: privacy-safe browser source, coverage, and correlation explanation in existing session details.

- [ ] **Step 1: Write a failing presentation test**

```ts
import assert from 'node:assert/strict'
import test from 'node:test'
import { browserEvidencePresentation } from './findingPresentation.ts'

test('browser evidence explains why it is supporting evidence', () => {
  const result = browserEvidencePresentation({ provider: 'Gemini', artifact_kind: 'attachment', coverage: 'full', correlation_state: 'matched', reason_code: 'ok' })
  assert.equal(result.title, 'Browser sensor observation')
  assert.match(result.explanation, /original file observed before provider encoding/i)
  assert.match(result.explanation, /supporting evidence/i)
})
```

- [ ] **Step 2: Verify the presentation test fails**

Run: `node --test --experimental-strip-types management/src/browserEvidence.test.ts`. Expected: missing export.

- [ ] **Step 3: Implement the presentation and types**

Add typed browser observation fields without raw content. Render a collapsed supporting-evidence row only when a matched network primary exists. Use these exact mappings:

```ts
export function browserEvidencePresentation(evidence) {
  const artifact = evidence.artifact_kind === 'attachment' ? 'original file' : 'prompt'
  const coverage = evidence.coverage === 'full' ? 'fully inspected' : `inspection ${evidence.coverage}`
  return {
    title: 'Browser sensor observation',
    explanation: `Supporting evidence: the ${artifact} was observed before provider encoding and ${coverage}; the mediated network decision remains primary.`,
  }
}
```

Unmatched observations show `Unmatched browser observation` and never invent a provider conversation. Ambiguous observations explain that multiple attempts share the same content identity and were not auto-merged. No hash is required in the visible UI.

- [ ] **Step 4: Run UI tests and Management build and checkpoint**

Run: `node --test --experimental-strip-types management/src/browserEvidence.test.ts management/src/findingPresentation.test.ts` and `npm run build` from `Themis/management`. Expected: PASS and a successful production build.

---

### Task 11: Deterministic Chrome/Edge fixtures and full verification

**Files:**
- Create: `browser-extension/manifest.fixture.json`
- Create: `browser-extension/src/fixture-content.js`
- Create: `browser-extension/fixtures/gemini.html`
- Create: `browser-extension/fixtures/copilot.html`
- Create: `browser-extension/fixtures/fixture-server.mjs`
- Create: `browser-extension/scripts/Test-ThemisBrowserSensor.ps1`
- Create: `browser-extension/README.md`

**Interfaces:**
- Consumes: the unpacked extension, native host, local observation route, shared `captureWithProvider(provider, root)` capture implementation, and synthetic fixture content.
- Produces: repeatable local verification and sanitized result records without live-provider traffic or localhost permissions in the production manifest.

- [ ] **Step 1: Add failing fixture assertions**

Each fixture includes a synthetic editor, file input, paste target, drop target, submit button, and a result region. It asserts that provider identity, attempt metadata, and native responses are present, and that the submit button remains enabled for `observed`, `incomplete`, and `unavailable` results. Include a synthetic CSV with fictional values only and a PDF marked as expected `metadata_only`.

- [ ] **Step 2: Verify fixtures fail before integration**

Run the fixture server and Test-ThemisBrowserSensor script with the native host stopped. Expected: `unavailable/agent_unavailable` while every fixture action remains usable.

- [ ] **Step 3: Implement bounded fixture execution and documentation**

`fixture-server.mjs` listens only on `127.0.0.1`, serves only the two fixture files and synthetic artifacts, and sets `Cache-Control: no-store`. Each HTML root declares `data-themis-provider="gemini"` or `data-themis-provider="microsoft_copilot"`. `fixture-content.js` passes that explicit value to the same `captureWithProvider(provider, root)` used by production `content.js`.

The production `manifest.json` never includes localhost. `manifest.fixture.json` includes only `http://127.0.0.1/*` content-script access and loads `dist/fixture-content.js`. The PowerShell runner builds that entry point, copies the extension into a temporary evaluation directory, replaces only the temporary manifest with `manifest.fixture.json`, and starts Chrome and Edge with separate temporary profiles and `--load-extension=<temporary evaluation path>`. It stops only those temporary browser processes and the fixture server in `finally`, then removes the temporary extension directory.

Document setup for an isolated evaluation agent, extension ID registration, unpacked extension loading, synthetic test actions, expected correlation states, and cleanup. Do not instruct users to disable existing TLS mediation or install into production.

- [ ] **Step 4: Run complete verification and checkpoint**

Run from `Themis/agent`:

```bash
go test ./themis ./internal/browserproto ./internal/proxy ./cmd/themis -count=1
```

Run from `Themis`:

```bash
node --test browser-extension/test/*.test.mjs
node --test management/server/*.test.mjs
node --test --experimental-strip-types management/src/*.test.ts
```

Run from `Themis/management`:

```bash
npm run lint
npm run build
```

Then run both browser fixture scripts and verify:

1. One exact synthetic prompt and one exact synthetic file create one matched network-primary session, not duplicate primary incidents.
2. Different destination/user/content, repeated attempts, and changed prompts follow the defined unmatched or ambiguous state.
3. Oversize, timeout, abort, unavailable agent, and unsupported PDF never block fixture actions and never claim full inspection.
4. No raw content or secrets appear in extension storage, native stdout/stderr, endpoint logs, or Management responses.
5. Existing TLS tests pass and no local TLS listener was introduced.
6. All temporary browser and server processes are stopped before handoff.
