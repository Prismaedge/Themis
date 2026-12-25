# Browser Security Events provider URL Label design

Date: 2026-12-25
Status: Approved design; implementation pending

## 1. Context

Browser Security Events currently shows Time, User, Capability, Event Type, Action, Resource, Description, Rule Name, Data Types, and Detail. Users need the URL classification that contributed to the decision.

Stored browser-navigation events currently contain the matched signed policy finding but not the provider verdict categories. For example, a `bet.hkjc.com` event contains `nghkpc1002-gambling-block` but no `url_verdict` or `destination_categories` field. Looking up the host again or inferring a category from the matched rule would not represent the provider verdict used at event time.

The active semantic-model container remains `ollama/ollama:0.12.10`. vLLM migration is independent and is not part of this feature.

## 2. Goals

1. Show the actual provider URL categories used when new browser-navigation evidence is emitted.
2. Add a readable **URL Label** column to Browser Security Events and CSV export.
3. Distinguish verified `unknown` from events that did not export provider categories.
4. Preserve historical events without backfilling or reclassification.
5. Add no provider request, unmatched-allow telemetry, policy change, or native-protocol change.
6. Deliver backward-compatible Management and agent changes through the existing canary endpoint.

## 3. Non-goals

- Inferring labels from matched policy `risk_categories`.
- Re-querying the provider when rendering or exporting events.
- Rewriting historical events.
- Adding labels for unmatched navigations that currently emit no event.
- Changing allow/block/ask behavior, event IDs, findings, policy hashes, or cache behavior.
- Replacing Ollama, deploying vLLM, AI webpage classification, or model training.

## 4. Event contract

Add an optional field to the Go `themis.Decision` and TypeScript `Decision` contracts:

```json
{
  "decision": {
    "host": "bet.hkjc.com",
    "destination_categories": ["gambling"]
  }
}
```

The Go field is:

```go
DestinationCategories []string `json:"destination_categories,omitempty"`
```

Rules:

- The field is populated only from a validated `themis.URLVerdict` returned by the configured provider during that navigation evaluation.
- Copy the validated values and order defensively; do not substitute policy categories or perform another lookup.
- Arbitrary caller-supplied `Flow.DestinationCategories` must not be relabeled as a provider verdict. The initial implementation covers browser-navigation evidence, where provider provenance is explicit.
- `["unknown"]` means the provider returned verified unknown.
- An absent or empty field means **Not exported**. It does not mean unknown.
- Existing provider validation remains the boundary for the 16-category maximum, 64-character category maximum, and forbidden NUL/CR/LF characters.
- The additive output field does not alter browser-proto messages, signed policy payloads, provider responses, or agent update manifests beyond the release version.

Older Management versions can ignore the field. New Management versions retain existing behavior when it is absent.

## 5. Agent collection path

The browser navigation handler already obtains `verdict *themis.URLVerdict` before calling `exportNavigationEvent`.

- Pass a defensive copy of `verdict.Categories` into the evidence-export function when a verdict exists.
- Set `Decision.DestinationCategories` on the emitted event.
- Pass nil when no provider verdict exists, including provider-error paths without usable categories.
- Do not perform an additional lookup for evidence export.
- Do not change the current event-emission conditions. In particular, `no_matching_policy` navigations that currently return without an event remain unchanged.
- Existing warn/block/off/observe actions and override handling remain unchanged.

The initial release does not synthesize provider labels for unrelated DLP, activity, or mediated events without explicit provider provenance; their column displays **Not exported** unless the field is already present from a compatible newer producer.

## 6. Management presentation

`BrowserEvents.metadata` derives a bounded URL-label projection from `event.decision.destination_categories`.

The table inserts **URL Label** between **Resource** and **Description** and increases its horizontal minimum width sufficiently to preserve readable existing columns.

For each category:

- Look up the canonical ID in `urlCategoryCatalog`.
- Display its human label, such as `Gambling`, `Adult Content`, `Phishing`, or `Unknown`.
- Preserve unknown provider-specific IDs as bounded text rather than dropping them.
- Show canonical IDs in a secondary line or tooltip so `Gambling` remains traceable to `gambling`.
- Join multiple categories in provider order without raw content or HTML rendering.

Missing or empty data displays **Not exported** with neutral styling. No policy-category fallback is shown.

Global search includes both human labels and canonical IDs. Existing capability, event type, action, user, resource, rule, data type, and time filters remain unchanged.

## 7. CSV export

Add **URL Label** immediately after **Resource**, matching the table position.

- Use the same human-readable labels shown in the table.
- Multiple values use `; ` inside the existing quoted CSV cell.
- Missing data exports `Not exported`.
- Preserve the existing Time, User, Capability, Event Type, Action, Description, Rule Name, Data Types order around the new column.
- No endpoint identity, URL path, query, raw content, or provider response body is added.

## 8. Compatibility and privacy

- No historical backfill or Management render-time provider request.
- No new hostname/path/query collection beyond the existing event host.
- No raw webpage content, credentials, cookies, prompts, or matched sensitive values.
- No new unmatched-allow event volume.
- Existing event ingestion continues to accept older events without the field.
- Existing events with the field remain valid if an older Management UI is restored; the old UI simply does not show the column.
- Rollback does not require event deletion or provider downgrade.

## 9. Release and rollout scope

- Agent and Windows installer version: `0.1.28`.
- Browser Sensor remains `0.2.1`; no extension package update is required.
- Management receives the additive DTO/table/CSV changes.
- URL provider, reviewed classification revision, AI feedback registry, and Ollama remain unchanged.

Rollout sequence:

1. Use test-first Go and Management changes with focused regressions.
2. Require full serial Management tests, focused Go packages, Browser Sensor tests, lint/build, and all four CI jobs.
3. Build a signed 0.1.28 installer and Management image from the merged release.
4. Back up current Management/Postgres state and endpoint installation, including reviewed revision 1 and AI feedback audit history.
5. Upgrade only `NGHKPC1002`, preserving SIC identity, Management token, connection arguments, native host, signature validity, and policy state.
6. Deploy only Management with the existing Compose chain and volumes.
7. Generate controlled loopback browser-navigation evidence with a known provider category.
8. Verify the stored event contains the exact `destination_categories`, Browser Security Events shows the readable URL Label, and CSV places it correctly.
9. Verify older stored events remain unchanged and the missing-field presentation is **Not exported**.
10. Verify `bet.hkjc.com` reviewed revision 1, provider publication, AI feedback rejected-test history, canary scope, feeds, and endpoint SIC/policy health remain intact.

Rollback restores the prior Management image and signed 0.1.27 agent through the established preservation flow. New additive event fields require no cleanup.

## 10. Testing

### Go

- Block evidence exports the exact provider categories used for the decision.
- Warn/observe evidence retains the same categories without action changes.
- Verified `unknown` remains `['unknown']` rather than absent.
- No-verdict and provider-error paths omit the field.
- The provider call count is unchanged by evidence export.
- Existing event IDs, findings, policy versions, and actions remain unchanged.
- JSON serialization uses `destination_categories` and omits nil/empty values.

### Management

- Canonical IDs map to readable labels and retain canonical ID traceability.
- Provider-specific IDs are preserved safely.
- Verified unknown and Not exported are distinct.
- Table header and cell order match the approved position.
- Global search matches labels and IDs.
- CSV header and row order match the table and preserve all prior columns.
- Missing fields in legacy events do not throw or alter filtering.

### Acceptance

- Real Chrome/Edge-path controlled navigation after the 0.1.28 upgrade produces a new categorized event with no extra provider lookup.
- The production built bundle contains URL Label and Not exported behavior.
- SIC heartbeat, current policy, native host, reviewed/provider publication, AI feedback history, and unrelated container IDs remain healthy.

## 11. Success criteria

A new event shows the provider category used at decision time in both Browser Security Events and CSV; verified unknown is explicit; legacy/missing data says Not exported; no historical rewrite, extra lookup, unmatched-event expansion, policy change, or Ollama/vLLM change occurs.
