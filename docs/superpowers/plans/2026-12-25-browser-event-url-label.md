# Browser Event Provider URL Labels Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Export actual event-time provider URL categories in new browser-navigation events and show them in a Browser Security Events URL Label column and CSV without historical relabeling or extra lookups.

**Architecture:** The agent copies validated in-memory provider verdict categories into an additive `Decision.DestinationCategories` evidence field. Management uses a focused pure metadata module to map canonical IDs to readable labels, with explicit Not exported behavior for legacy/missing data.

**Tech Stack:** Go 1.26, Node.js 22+, React 19, TypeScript, Vite, Node test runner, GitHub Actions, Docker Compose, signed Inno Setup installer.

## Global Constraints

- Follow `docs/superpowers/specs/2026-12-25-browser-event-url-label-design.md`.
- Only validated provider `URLVerdict.Categories` may populate new provider labels; never infer from matched policies or arbitrary flow metadata.
- `['unknown']` is verified unknown; absent/empty is **Not exported**.
- No historical backfill, render-time lookup, extra provider request, unmatched-allow event expansion, or native-protocol change.
- No changes to decisions, findings, policy hashes, provider cache behavior, Browser Sensor package, or event-emission conditions.
- Agent/installer release `0.1.28`; Browser Sensor remains `0.2.1`.
- Upgrade only `NGHKPC1002`; preserve SIC, Management token, connection arguments, native host, signatures, and current policy.
- Reviewed `bet.hkjc.com` revision 1, provider publication, AI feedback rejected-test history, canary scope, and Ollama remain unchanged.
- Merge and production changes require their established explicit approval gates.

## File Structure

| File | Responsibility |
|---|---|
| `agent/themis/types.go` | Additive Decision evidence DTO |
| `agent/cmd/themis/browser_navigation.go` | Provider-provenanced event projection |
| `agent/cmd/themis/browser_navigation_test.go` | Event category, unknown, nil, privacy, and call-count tests |
| `management/src/types.ts` | Optional Decision DTO field |
| `management/src/browserEventMetadata.ts` | Pure event row projection and URL labels |
| `management/src/browserEventMetadata.test.ts` | Label/legacy/search-projection unit tests |
| `management/src/BrowserEvents.tsx` | Table, search, and CSV integration |
| `management/tests/browser-security-console-ui.test.mjs` | Built UI contract additions |
| `agent/cmd/themis/main.go` | Release version 0.1.28 |
| `installer/themis.iss` | Installer release 0.1.28 |
| `scripts/build-windows-installer.ps1` | Build default release 0.1.28 |

---

### Task 1: Agent Provider-Category Evidence

**Files:**
- Modify: `agent/themis/types.go` Decision struct
- Modify: `agent/cmd/themis/browser_navigation.go`
- Test: `agent/cmd/themis/browser_navigation_test.go`

**Interfaces:**
- Consumes: existing `themis.URLVerdict.Categories` returned by `EvaluateWebPolicy`.
- Produces: `Decision.DestinationCategories []string` serialized as `destination_categories,omitempty`.

- [ ] **Step 1: Add failing navigation evidence tests**

Add a provider test using the existing `navigationVerdictProviderFunc`, `navigationHandler`, and `recordingBrowserSink`:

```go
func TestNavigationEvidenceExportsProviderCategoriesWithoutExtraLookup(t *testing.T) {
    sink := &recordingBrowserSink{}
    logging := true
    calls := 0
    handler := navigationHandler(t, sink, []themis.ChannelPolicy{{ID: "gambling-block", Channel: "web_access", Enabled: true, Action: "block", RiskCategories: []string{"gambling"}, MinimumAgentVersion: "0.1.26", LoggingEnabled: &logging}})
    if err := handler.engine.SetURLVerdictProvider(navigationVerdictProviderFunc(func(context.Context, string) (themis.URLVerdict, error) {
        calls++
        return themis.URLVerdict{Provider: "test-provider", ProviderVersion: "v1", Categories: []string{"gambling"}, Confidence: 1, ExpiresAt: time.Now().UTC().Add(15 * time.Minute)}, nil
    })); err != nil { t.Fatal(err) }
    response := handler.navigationResponse(context.Background(), navigationMessage("https://betting.example/"))
    if response.Decision == nil || response.Decision.Action != "block" || calls != 1 || len(sink.events) != 1 { t.Fatalf("response=%+v calls=%d events=%d", response, calls, len(sink.events)) }
    event := sink.events[0]
    if len(event.Decision.DestinationCategories) != 1 || event.Decision.DestinationCategories[0] != "gambling" { t.Fatalf("categories=%+v", event.Decision.DestinationCategories) }
    encoded, err := json.Marshal(event)
    if err != nil { t.Fatal(err) }
    if !strings.Contains(string(encoded), `"destination_categories":["gambling"]`) || calls != 1 { t.Fatalf("event=%s calls=%d", encoded, calls) }
    if event.EventID != "browser-navigation:"+navigationMessage("").AttemptID || event.Decision.Findings[0].RuleID != "gambling-block" { t.Fatalf("event identity changed=%+v", event) }
}
```

Add a verified-unknown test that combines a provider returning `Categories: []string{"unknown"}` with an explicit logging-enabled destination block for `unknown.example`; require one emitted event whose only destination category is `unknown`.

Add a table test for `warn` and `observe` using a catch-all malicious-category Block rule to enable the navigation gate plus a specific logging-enabled destination rule for the table action. Return provider category `gambling`, navigate to the specific destination, and assert:

```go
for _, action := range []string{"warn", "observe"} {
    t.Run(action, func(t *testing.T) {
        sink := &recordingBrowserSink{}
        logging := true
        handler := navigationHandler(t, sink, []themis.ChannelPolicy{
            {ID: "gate", Channel: "web_access", Enabled: true, Action: "block", RiskCategories: []string{"malicious"}, MinimumAgentVersion: "0.1.26", LoggingEnabled: &logging},
            {ID: "specific", Channel: "web_access", Enabled: true, Action: action, Destinations: []string{"specific.example"}, WarningText: "Controlled confirmation", OverrideAllowed: true, MinimumAgentVersion: "0.1.26", LoggingEnabled: &logging},
        })
        if err := handler.engine.SetURLVerdictProvider(navigationVerdictProviderFunc(func(context.Context, string) (themis.URLVerdict, error) {
            return themis.URLVerdict{Provider: "test-provider", ProviderVersion: "v1", Categories: []string{"gambling"}, Confidence: 1, ExpiresAt: time.Now().UTC().Add(15 * time.Minute)}, nil
        })); err != nil { t.Fatal(err) }
        response := handler.navigationResponse(context.Background(), navigationMessage("https://specific.example/"))
        if response.Decision == nil || response.Decision.Action != action || len(sink.events) != 1 { t.Fatalf("response=%+v events=%d", response, len(sink.events)) }
        event := sink.events[0]
        if event.Decision.Findings[0].Action != action || len(event.Decision.DestinationCategories) != 1 || event.Decision.DestinationCategories[0] != "gambling" { t.Fatalf("event changed=%+v", event) }
    })
}
```

Extend the existing explicit-destination block test to require `len(sink.events[0].Decision.DestinationCategories) == 0` and JSON not containing `destination_categories`. Add a provider-error test using `errors.New("provider unavailable")` and require the emitted failure event to omit the field.

Run before implementation:

```bash
cd agent
go test ./cmd/themis -run 'TestNavigationEvidenceExportsProviderCategoriesWithoutExtraLookup|TestNavigation.*Unknown|TestNavigationBlockAndAskUseNativeSignedPolicy' -count=1
```

Expected: compilation fails because `Decision.DestinationCategories` is undefined.

- [ ] **Step 2: Add the additive Decision field**

In `agent/themis/types.go`, immediately after `Host`:

```go
DestinationCategories []string `json:"destination_categories,omitempty"`
```

Run `gofmt -w agent/themis/types.go` from the repository root.

- [ ] **Step 3: Pass provider provenance into evidence export**

Change the helper signature to:

```go
func (h *browserObservationHandler) exportNavigationEvent(ctx context.Context, message browserproto.Message, host, policyVersion, action, kind, ruleID, description string, now time.Time, logging bool, destinationCategories []string)
```

Set this inside the Decision literal:

```go
DestinationCategories: append([]string(nil), destinationCategories...),
```

In `navigationResponse`, compute once after policy evaluation:

```go
var destinationCategories []string
if verdict != nil && verdictErr == nil {
    destinationCategories = append([]string(nil), verdict.Categories...)
}
```

Pass `nil` on the provider-error export and `destinationCategories` on the matched-policy export. Do not call `LookupURLVerdict`, `EvaluateWebPolicy`, or a policy helper from `exportNavigationEvent`.

- [ ] **Step 4: Run focused and existing navigation tests**

```bash
cd agent
gofmt -w cmd/themis/browser_navigation.go cmd/themis/browser_navigation_test.go
go test ./cmd/themis -run 'TestNavigation' -count=1
```

Expected: all navigation tests pass, 0 failures, with no provider call-count increase.

- [ ] **Step 5: Commit**

```bash
git add agent/themis/types.go agent/cmd/themis/browser_navigation.go agent/cmd/themis/browser_navigation_test.go
git commit -m "feat: export provider URL categories in events"
```

---

### Task 2: Management URL Label Projection and Table/CSV

**Files:**
- Modify: `management/src/types.ts` Decision interface
- Create: `management/src/browserEventMetadata.ts`
- Create: `management/src/browserEventMetadata.test.ts`
- Modify: `management/src/BrowserEvents.tsx`
- Modify: `management/tests/browser-security-console-ui.test.mjs`

**Interfaces:**
- Consumes: `event.decision.destination_categories?: string[]`.
- Produces: `browserEventMetadata(event, policies)` returning existing metadata plus `urlLabel`, `urlLabels`, and `urlLabelIDs`.

- [ ] **Step 1: Write failing pure metadata tests**

Create `browserEventMetadata.test.ts` with a minimal `ThemisEvent` factory and these assertions:

```ts
import test from 'node:test'
import assert from 'node:assert/strict'
import { browserEventMetadata } from './browserEventMetadata'
import type { ThemisEvent } from './types'

function event(categories?: string[]): ThemisEvent {
  return { event_id: 'evt-1', endpoint_id: 'NGHKPC1002', occurred_at: '2026-12-25T00:00:00Z', decision: { id: 'flow-1', session_id: 'session-1', verdict: 'block', transport: 'http', direction: 'outbound', created_at: '2026-12-25T00:00:00Z', host: 'bet.hkjc.com', ...(categories ? { destination_categories: categories } : {}), attribution: { provider: 'Browser Security', channel: 'web_access', evidence: 'native_navigation_policy', confidence: 1, shadow_ai: false }, findings: [], coverage: { mediated: false, content_inspected: false } } }
}

test('provider labels use catalog labels and retain canonical IDs', () => {
  const meta = browserEventMetadata(event(['gambling', 'adult_content', 'provider_custom']), [])
  assert.equal(meta.urlLabel, 'Gambling, Adult content, provider_custom')
  assert.deepEqual(meta.urlLabels, ['Gambling', 'Adult content', 'provider_custom'])
  assert.deepEqual(meta.urlLabelIDs, ['gambling', 'adult_content', 'provider_custom'])
})

test('verified unknown is distinct from legacy missing data', () => {
  assert.equal(browserEventMetadata(event(['unknown']), []).urlLabel, 'Unknown')
  assert.equal(browserEventMetadata(event(), []).urlLabel, 'Not exported')
  assert.equal(browserEventMetadata(event([]), []).urlLabel, 'Not exported')
})

test('matched policy categories are not used as a fallback', () => {
  const policies = [{ id: 'gambling-block', name: 'Policy label only', risk_categories: ['gambling'] }] as never[]
  assert.equal(browserEventMetadata(event(), policies).urlLabel, 'Not exported')
})
```

Run `node --experimental-strip-types --test src/browserEventMetadata.test.ts` from `management/`; expected FAIL because the module is missing.

- [ ] **Step 2: Implement the focused metadata module**

Move the existing `metadata` logic unchanged into `browserEventMetadata.ts`, export it as `browserEventMetadata`, and add:

```ts
import { urlCategoryCatalog } from './urlCategoryCatalog'

const categoryLabels = new Map(urlCategoryCatalog.map((item) => [item.id, item.label]))
const urlLabelIDs = event.decision.destination_categories || []
const urlLabels = urlLabelIDs.map((id) => categoryLabels.get(id) || id)
const urlLabel = urlLabels.length ? urlLabels.join(', ') : 'Not exported'
```

Return `{ capability, eventType, ruleName, dataTypes, resource, description, user, action, urlLabel, urlLabels, urlLabelIDs }`. Do not read policy `risk_categories` for URL labels.

Add `destination_categories?: string[]` to the TypeScript `Decision` interface.

- [ ] **Step 3: Integrate table, search, and CSV**

In `BrowserEvents.tsx`:

- Replace the local metadata function with `import { browserEventMetadata } from './browserEventMetadata'` and map rows using `browserEventMetadata(event, policies)`.
- Add `${meta.urlLabel} ${meta.urlLabelIDs.join(' ')}` to the global-search haystack.
- Insert `'URL Label'` after `'Resource'` in both the table headings and CSV headings.
- Insert `meta.urlLabels.join('; ')` after `meta.resource` in CSV rows.
- Insert a cell after Resource containing `meta.urlLabel` and a secondary canonical-ID line using `meta.urlLabelIDs.join(', ')`.
- Use `Not exported` unchanged when no IDs exist.
- Increase table `min-w-[1450px]` to `min-w-[1600px]`.

Add `'URL Label'` to the existing UI-contract required labels and assert source indexes place `Resource < URL Label < Description` in both heading arrays.

- [ ] **Step 4: Run metadata, UI, lint, and build gates**

```bash
cd management
node --experimental-strip-types --test src/browserEventMetadata.test.ts
node --test tests/browser-security-console-ui.test.mjs
npm run lint
npm run build
```

Expected: all pass with no TypeScript/ESLint errors.

- [ ] **Step 5: Commit**

```bash
git add management/src/types.ts management/src/browserEventMetadata.ts management/src/browserEventMetadata.test.ts management/src/BrowserEvents.tsx management/tests/browser-security-console-ui.test.mjs
git commit -m "feat: show provider URL labels in browser events"
```

---

### Task 3: Release Version and Full Verification

**Files:**
- Modify: `agent/cmd/themis/main.go`
- Modify: `installer/themis.iss`
- Modify: `scripts/build-windows-installer.ps1`

- [ ] **Step 1: Bump only release identity**

Set `agentVersion = "0.1.28"`, Inno `ThemisAppVersion "0.1.28"`, and build-script default `$Version = '0.1.28'`. Do not change compatibility fixtures or minimum-agent-version policy tests.

Run:

```bash
gofmt -w agent/cmd/themis/main.go
git diff --check
```

- [ ] **Step 2: Run all local release gates**

```bash
cd agent
go test -count=1 ./internal/browserproto ./themis ./themis/urlfeed ./cmd/themis ./cmd/themis-url-verdict
go build -o themis-agent.exe ./cmd/themis
./themis-agent.exe version
cd ../management
node --experimental-strip-types --test --test-concurrency=1 src/*.test.ts server/*.test.mjs tests/*.test.mjs
npm run lint
npm run build
cd ../browser-extension
npm test
npm run build
cd ..
powershell.exe -NoProfile -ExecutionPolicy Bypass -File installer/tests/unpacked-browser-package.test.ps1
```

Expected: agent reports 0.1.28, all tests pass, Browser Sensor remains 0.2.1.

- [ ] **Step 3: Commit the release identity**

```bash
git add agent/cmd/themis/main.go installer/themis.iss scripts/build-windows-installer.ps1
git commit -m "release: agent 0.1.28 provider URL labels"
```

- [ ] **Step 4: Review, push, PR, and CI**

Review `git diff origin/main...HEAD`; require no provider lookup in evidence export, no policy fallback in metadata, no historical mutation, and no unrelated files. Push `feature/browser-event-url-labels`, create a PR, and require agent, Management, Browser Sensor, and observability jobs to pass. Obtain explicit merge confirmation, merge, fetch `origin/main`, and set `RELEASE` to the exact merged SHA.

---

### Task 4: Signed Artifacts and Staging Acceptance

**Files:**
- Create outside the repository: `browser-event-url-label-staging-results.md`

- [ ] **Step 1: Build signed 0.1.28 Windows artifacts**

Use the established Inno Setup and Themis signing-certificate path. Require:

- Installer and agent Authenticode `Valid` with approved thumbprint `3B206D5B5966612844FE72642E1D12E9032A8716`.
- Installed binary reports `Themis endpoint agent v0.1.28`.
- Browser Sensor package remains 0.2.1 with the expected extension ID.
- Record byte sizes and SHA-256 values; do not copy signing private keys.

- [ ] **Step 2: Build and stage Management**

Archive exactly `RELEASE`, exclude env/key files from transfer, verify local/remote checksums, build `deploy/management.Dockerfile` in a named remote build session, and record the immutable image ID.

- [ ] **Step 3: Verify staging event labels**

Using disposable Management and agent/provider fixtures:

1. Emit a navigation event with provider categories `['gambling']`.
2. Require stored JSON `decision.destination_categories=['gambling']`.
3. Require the metadata projection returns `Gambling` and canonical ID `gambling`.
4. Require a legacy event without the field returns `Not exported`.
5. Require verified `['unknown']` returns `Unknown`.
6. Require the provider call count does not increase during evidence export or UI projection.
7. Require CSV column order `Resource, URL Label, Description`.

Stop all disposable containers/processes and remove only disposable volumes. Write actual artifact/image hashes and test results to `browser-event-url-label-staging-results.md`.

---

### Task 5: Production Backup, 0.1.28 Canary, and Management Rollout

**Files:**
- Create outside the repository: `browser-event-url-label-production-results.md`

- [ ] **Step 1: Back up current production state**

Create a protected host-only backup containing:

- Full Supabase Postgres dump and authoritative `themis_state`/`themis_events` counts.
- Management files/keys, deployment configuration, current image/container IDs.
- Current endpoint 0.1.27 files/configuration/SIC identity/native host and checksums.
- Reviewed `bet.hkjc.com` revision 1 and provider entry count 1.
- AI feedback registry revision 2, dataset revision 0, and rejected test audit history.

Verify all backup checksums before changing services.

- [ ] **Step 2: Upgrade only NGHKPC1002**

Use a checksummed elevated helper and the signed 0.1.28 binary through the established installation engine. Require:

- Pre-upgrade agent 0.1.27 and healthy Browser Sensor 0.2.1.
- SIC identity and Management token unchanged.
- Connection arguments and policy hash unchanged.
- Installed agent/native host hashes match and Authenticode is Valid.
- Agent health reports 0.1.28 and `browser_sensor=available`.
- No signed-policy sync failures and a fresh accepted heartbeat.

If any gate fails, stop and use the preserved 0.1.27 rollback path.

- [ ] **Step 3: Deploy only Management**

Tag the verified candidate as `themis-management:latest` and run the existing complete Compose chain with `up -d --no-deps --no-build management`. Require health, unchanged mounts, and unchanged unrelated container IDs. Fast-forward production source only after health passes.

- [ ] **Step 4: Generate controlled provider-labeled evidence**

Use the exact production Browser Sensor 0.2.1 and a fresh loopback browser profile. Map `bet.hkjc.com` to 127.0.0.1, disable proxy for the disposable browser only, and navigate to the synthetic HTTP destination. Require Activity blocked with zero destination contacts.

Query the new event and require:

- `decision.host='bet.hkjc.com'`.
- `decision.destination_categories=['gambling']`.
- Existing event ID/finding/policy hash semantics remain unchanged.
- No real bet.hkjc.com contact occurred.

Verify Browser Security Events shows `Gambling` with canonical `gambling`, global search finds both, and CSV has `Resource, URL Label, Description`. Verify a legacy event lacking the field is unchanged in storage and its metadata presentation is `Not exported`.

- [ ] **Step 5: Final compatibility and evidence**

Require reviewed revision/publication 1, provider reviewed entry count 1, AI feedback rejected history, deterministic feeds/update settings, canary-only navigation, download enforcement false, Ollama image/status unchanged, endpoint SIC/policy health, and unrelated container IDs all remain intact.

Record actual release/artifact/image IDs, backup paths/checksums, new event evidence, zero-contact proof, UI/CSV checks, cleanup, and rollback readiness in `browser-event-url-label-production-results.md`.

Rollback restores prior Management and signed 0.1.27 agent only; do not remove additive event fields or downgrade the provider/Ollama.
