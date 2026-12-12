# Numbat Themis Endpoint Integration Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add monitor-only Numbat installed-agent telemetry and local Themis entropy/DLP metrics to the Windows endpoint, and guarantee that reinstall/update stops the running Themis process before replacing it.

**Architecture:** A pinned Numbat binary writes bounded local NDJSON. A dedicated Themis reader validates, deduplicates, normalizes, and calculates entropy locally; only safe metadata/findings reach Management. A shared exact-path stop helper is called by Inno Setup, direct installation, and automatic updates.

**Tech Stack:** Go 1.26, Windows PowerShell 5.1, Inno Setup, Node.js 24, React/TypeScript, Numbat schema 0.5.0.

## Global Constraints

- Numbat baseline: commit `ddca6969e42d0dd3e1e30238ab01d5c66ac1d145`; schema `0.5.0`.
- Numbat hooks are monitor-only; do not pass `--enforce`.
- Supported initial targets: `gemini`, `copilot` (also VS Code), and `kimi`.
- No Numbat browser-upload coverage claims.
- Raw mapped content never leaves the endpoint; exported evidence contains metadata, findings, and entropy bands only.
- Existing Pipelock metric names remain unchanged.
- Sidecar failure does not interrupt Themis tray or gateway inspection.
- Stop only exact configured/installed Themis executable paths; never kill by filename alone.
- Produce Windows 11 x64 version `0.1.16`; preserve signing and rollback behavior.
- Do not commit or push; the working branch contains unrelated user changes.

---

### Task 1: Numbat record normalization and entropy evidence

**Files:**
- Modify: `agent/themis/types.go`
- Create: `agent/internal/numbat/record.go`
- Test: `agent/internal/numbat/record_test.go`

**Interfaces:**
- Produces: `numbat.Normalize(data []byte, endpointID string) (themis.Event, bool, error)`.
- Produces: `themis.SensorEvidence` and `Decision.Sensor *SensorEvidence`.

- [ ] **Step 1: Write failing tests for schema validation, provider mapping, entropy, and privacy**

```go
func TestNormalizeGeminiEventCalculatesEntropyWithoutRawContent(t *testing.T) {
    raw := []byte(`{"record_type":"event","schema_version":"0.5.0","event_id":"evt-1","session_id":"sess-1","source_agent":"gemini","source_type":"hook","event_type":"file.read","timestamp":"2026-12-05T00:00:00Z","content":"` + strings.Repeat("aB3!", 128) + `"}`)
    event, ok, err := Normalize(raw, "endpoint-1")
    if err != nil || !ok { t.Fatalf("Normalize() ok=%v err=%v", ok, err) }
    if event.Decision.Attribution.Provider != "Gemini" { t.Fatal(event.Decision.Attribution.Provider) }
    if event.Decision.Sensor == nil || event.Decision.Sensor.Name != "numbat" || event.Decision.Sensor.EntropyBand == "" { t.Fatalf("sensor=%+v", event.Decision.Sensor) }
    encoded, _ := json.Marshal(event)
    if strings.Contains(string(encoded), "aB3!") { t.Fatal("raw Numbat content escaped") }
}

func TestNormalizeRejectsUnsupportedSchemaAndOversizeRecord(t *testing.T) {
    if _, _, err := Normalize([]byte(`{"schema_version":"9.0","record_type":"event"}`), "e"); err == nil { t.Fatal("unsupported schema accepted") }
    if _, _, err := Normalize(make([]byte, MaxRecordBytes+1), "e"); err == nil { t.Fatal("oversize record accepted") }
}
```

- [ ] **Step 2: Run the tests and confirm compilation/behavior fails before implementation**

Run: `../../.tools/go/bin/go.exe test ./internal/numbat -count=1` from `Themis/agent`.
Expected: FAIL because `internal/numbat` does not exist.

- [ ] **Step 3: Implement bounded parsing and normalization**

```go
const MaxRecordBytes = 1 << 20

type SensorEvidence struct {
    Name string `json:"name"`
    Version string `json:"version"`
    RecordType string `json:"record_type"`
    EventType string `json:"event_type,omitempty"`
    EntropyBand string `json:"entropy_band,omitempty"`
    ContentBytes int `json:"content_bytes,omitempty"`
}

func EntropyBand(content string) string {
    if len(content) < 64 { return "insufficient" }
    counts := [256]int{}
    for _, b := range []byte(content) { counts[b]++ }
    entropy := 0.0
    for _, count := range counts {
        if count == 0 { continue }
        p := float64(count) / float64(len(content))
        entropy -= p * math.Log2(p)
    }
    switch { case entropy >= 5.3 && len(content) >= 256: return "high"; case entropy >= 3.5: return "medium"; default: return "low" }
}
```

`Normalize` must accept only `record_type=event|finding`, schema `0.5.0`, a stable source/event identity, and source agents `gemini`, `copilot`, `vscode`, and `kimi`. Namespace exported IDs with `numbat:`; use `source=numbat` for upstream findings and `source=numbat_entropy` with `rule_id=numbat.entropy.high`, `action=observe` for high entropy. Never copy `content`, `tool_input`, `tool_result`, previews, file bodies, or raw record JSON into the Themis event.

- [ ] **Step 4: Run focused and existing Themis tests**

Run: `../../.tools/go/bin/go.exe test ./internal/numbat ./themis -count=1`.
Expected: PASS; serialized event contains no source content.

### Task 2: Endpoint NDJSON reader and Management delivery

**Files:**
- Create: `agent/cmd/themis/numbat.go`
- Modify: `agent/cmd/themis/tray_windows.go`
- Modify: `agent/cmd/themis/server.go`
- Modify: `agent/cmd/themis/heartbeat.go`
- Test: `agent/cmd/themis/numbat_test.go`

**Interfaces:**
- Consumes: `numbat.Normalize`.
- Produces: `startNumbatSensor(ctx context.Context, opts *agentFlags)` and `numbatSensorHealth() map[string]any`.

- [ ] **Step 1: Write failing reader/delivery tests**

```go
func TestNumbatSensorDeliversOnlyNormalizedEvents(t *testing.T) {
    var received []themis.Event
    server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        var event themis.Event
        if err := json.NewDecoder(r.Body).Decode(&event); err != nil { t.Error(err) }
        received = append(received, event)
        w.WriteHeader(http.StatusAccepted)
    }))
    defer server.Close()
    spool := filepath.Join(t.TempDir(), "records.ndjson")
    line := `{"record_type":"event","schema_version":"0.5.0","event_id":"evt-1","session_id":"s","source_agent":"copilot","timestamp":"2026-12-05T00:00:00Z"}` + "\n"
    if err := os.WriteFile(spool, []byte(line), 0o600); err != nil { t.Fatal(err) }
    opts := &agentFlags{managementURL: server.URL}
    t.Setenv("THEMIS_NUMBAT_SPOOL", spool)
    if err := runNumbatBatch(t.Context(), opts); err != nil { t.Fatal(err) }
    if len(received) != 1 || received[0].Decision.Sensor == nil { t.Fatalf("received=%d", len(received)) }
}
```

- [ ] **Step 2: Run the test and verify RED**

Run: `../../.tools/go/bin/go.exe test ./cmd/themis -run NumbatSensor -count=1`.
Expected: FAIL because `runNumbatBatch` is undefined.

- [ ] **Step 3: Implement bounded offset-based polling**

```go
func startNumbatSensor(ctx context.Context, opts *agentFlags) {
    if opts.gatewayMode || opts.managementURL == "" || os.Getenv("THEMIS_NUMBAT_SPOOL") == "" { return }
    go func() {
        ticker := time.NewTicker(2 * time.Second)
        defer ticker.Stop()
        for {
            if err := runNumbatBatch(ctx, opts); err != nil { agentLog.Error("numbat_delivery_failed", "Numbat evidence batch failed", nil) }
            select { case <-ticker.C: case <-ctx.Done(): return }
        }
    }()
}
```

Use a mutex-protected offset, reset it when the file shrinks, limit each batch to 256 records/4 MiB, and retain a partial final line until the next poll. Management deduplicates namespaced event IDs after restart. Call the starter from `tray`. Add spool presence, configured version, and enabled status to `/health` and heartbeat without reporting hook activation as proven execution.

- [ ] **Step 4: Run reader and endpoint tests**

Run: `../../.tools/go/bin/go.exe test ./cmd/themis -run 'Numbat|Health|Heartbeat' -count=1`.
Expected: PASS; no raw record content in delivered events.

### Task 3: Management Numbat DLP metrics

**Files:**
- Create: `management/server/numbat_metrics.mjs`
- Create: `management/server/numbat_metrics.test.mjs`
- Modify: `management/server/index.mjs`
- Modify: `management/src/types.ts`
- Modify: `management/src/views.tsx`
- Test: `management/tests/numbat-ui.test.mjs`

**Interfaces:**
- Produces: `numbatMetrics(events)` returning `{events, findings, dlp_findings, entropy: {high, medium, low}, agents}`.

- [ ] **Step 1: Write failing metric tests**

```js
test('Numbat metrics count DLP and entropy without raw content', () => {
  const result = numbatMetrics([{ decision: { sensor: { name: 'numbat', entropy_band: 'high' }, attribution: { provider: 'Gemini' }, findings: [{ source: 'numbat_entropy', kind: 'secret_or_dlp' }] } }])
  assert.equal(result.events, 1)
  assert.equal(result.dlp_findings, 1)
  assert.equal(result.entropy.high, 1)
  assert.deepEqual(result.agents, ['Gemini'])
})
```

- [ ] **Step 2: Verify RED**

Run: `node --test server/numbat_metrics.test.mjs` from `Themis/management`.
Expected: FAIL because the module is absent.

- [ ] **Step 3: Implement aggregation and Overview cards**

Filter only `event.decision.sensor.name === 'numbat'`; count high/medium/low bands, unique providers, upstream findings, and `secret_or_dlp`/`pii` findings. Add `metrics.numbat = numbatMetrics(store.events)` and two Overview cards: `Numbat DLP findings` and `High entropy · Numbat`. Do not include raw event content in the response.

- [ ] **Step 4: Run Management validation**

Run: `node --test server/*.test.mjs && npm run build && npm run lint`.
Expected: PASS.

### Task 4: Package Numbat and install monitor-only hooks

**Files:**
- Create: `third_party/numbat/numbat.exe`
- Create: `third_party/numbat/SHA256SUMS`
- Create: `third_party/numbat/LICENSE`
- Create: `third_party/numbat/NOTICE`
- Create: `scripts/install-numbat.ps1`
- Modify: `scripts/install-windows.ps1`
- Modify: `scripts/uninstall-windows.ps1`
- Modify: `installer/themis.iss`

**Interfaces:**
- Produces: protected `%ProgramData%\Themis\numbat\records.ndjson` and `THEMIS_NUMBAT_SPOOL` in the launcher environment.

- [ ] **Step 1: Build the pinned Windows sidecar and record provenance**

```powershell
git clone https://github.com/perplexityai/numbat.git third_party/numbat-src
git -C third_party/numbat-src checkout ddca6969e42d0dd3e1e30238ab01d5c66ac1d145
$env:CGO_ENABLED='0'
go build -trimpath -o third_party/numbat/numbat.exe ./cmd/numbat
(Get-FileHash third_party/numbat/numbat.exe -Algorithm SHA256).Hash.ToLower() | Set-Content third_party/numbat/SHA256SUMS
```

Copy the upstream LICENSE and THIRD_PARTY_LICENSES text; remove the temporary source checkout after verification.

- [ ] **Step 2: Install hooks with explicit monitor/privacy flags**

```powershell
$targets = 'gemini','copilot','kimi'
foreach ($target in $targets) {
  & $NumbatBinary hook install --agent $target --emit all --content raw --output file --output-file $SpoolPath
  if ($LASTEXITCODE -ne 0) { throw "Numbat $target hook installation failed" }
}
```

The output directory ACL grants only SYSTEM and Administrators. Themis—not Numbat `ship`—delivers normalized evidence. Uninstall calls the matching `hook uninstall` commands and removes only owned integration files.

- [ ] **Step 3: Validate PowerShell syntax and package contents**

Run the PowerShell parser over all scripts and compile `installer/themis.iss`.
Expected: no parser errors; installer contains `numbat.exe`, license notices, and `install-numbat.ps1`.

### Task 5: Stop Themis before reinstall and automatic update

**Files:**
- Create: `scripts/stop-agent.ps1`
- Modify: `scripts/install-windows.ps1`
- Modify: `scripts/uninstall-windows.ps1`
- Modify: `installer/themis.iss`
- Modify: `agent/cmd/themis/update.go`
- Create: `installer/tests/stop-agent.test.ps1`

**Interfaces:**
- Produces: `stop-agent.ps1 -TaskName 'Themis Agent' -ConfigPath <path> -InstallRoot <path>`.

- [ ] **Step 1: Write failing static/dynamic tests for ordering and path safety**

```powershell
# The test double at an unrelated path must remain running.
$unexpected = Start-Process powershell.exe -ArgumentList '-NoProfile','-Command','Start-Sleep 30' -PassThru
& $stopScript -ConfigPath $fixtureConfig -InstallRoot $fixtureRoot
if (-not (Get-Process -Id $unexpected.Id -ErrorAction SilentlyContinue)) { throw 'Unrelated process was stopped' }
Stop-Process -Id $unexpected.Id -Force
# Installer and updater source must invoke stop before Copy-Item.
if ($installSource.IndexOf('stop-agent.ps1') -gt $installSource.IndexOf('Copy-Item -LiteralPath $BinaryPath')) { throw 'Installer copies before stop' }
```

- [ ] **Step 2: Verify RED**

Run the test script with PowerShell and inspect `update.go` helper source.
Expected: FAIL because no stop helper exists and updater only sleeps before copying.

- [ ] **Step 3: Implement exact-path stop and call it before every replacement**

```powershell
Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
$expected = @((Join-Path $InstallRoot 'themis-agent.exe'))
if (Test-Path $ConfigPath) {
  $configured = (Get-Content $ConfigPath -Raw | ConvertFrom-Json).binary_path
  if ($configured) { $expected += [IO.Path]::GetFullPath([string]$configured) }
}
$expected = $expected | Where-Object { Test-Path $_ } | ForEach-Object { (Resolve-Path $_).Path } | Select-Object -Unique
Get-CimInstance Win32_Process -Filter "Name='themis-agent.exe'" | Where-Object { $_.ExecutablePath -and $expected -contains [IO.Path]::GetFullPath($_.ExecutablePath) } | ForEach-Object {
  Stop-Process -Id $_.ProcessId -Force -ErrorAction Stop
  Wait-Process -Id $_.ProcessId -Timeout 10 -ErrorAction SilentlyContinue
}
```

Inno invokes the packaged helper in `PrepareToInstall`; direct install invokes it before `Copy-Item`; updater invokes `%ProgramData%\Themis\stop-agent.ps1` before backup/replacement and retains health rollback.

- [ ] **Step 4: Verify syntax, ordering, and updater tests**

Run: PowerShell parser/tests and `../../.tools/go/bin/go.exe test ./cmd/themis -run Update -count=1`.
Expected: PASS.

### Task 6: Build, sign, publish, and reinstall verification

**Files:**
- Modify: `agent/cmd/themis/main.go`
- Modify: `installer/themis.iss`
- Modify: `scripts/build-windows-installer.ps1`
- Modify: `management/src/App.tsx`
- Modify: `management/server/index.mjs`
- Create: `evidence/numbat-endpoint-v0.1.16-verification.json`

- [ ] **Step 1: Run all regressions and build signed artifacts**

Set version `0.1.16`; run Themis/Numbat/proxy/Management suites; build and Authenticode-sign `themis-agent.exe`, `numbat.exe`, and the installer. Verify every signature and SHA-256.

- [ ] **Step 2: Publish manifest/downloads and deploy Management metrics**

Use the existing signed-manifest path and rollback images. Do not change enforcement or connection profiles.

- [ ] **Step 3: Reinstall while the old endpoint is running**

Confirm the old process and tray are active, launch the new installer with the existing Management settings, verify the stop helper ran before replacement, then confirm v0.1.16 health, tray status, Numbat binary hash, monitor-only hooks, and normalized Management metrics. Restore the prior package if health fails.

- [ ] **Step 4: Record only safe verification evidence**

Write version, hashes, signature status, service health, hook target/status, event/finding/entropy counts, and raw-content-export verification. Do not include prompts, file bodies, tokens, cookies, or spool contents.
