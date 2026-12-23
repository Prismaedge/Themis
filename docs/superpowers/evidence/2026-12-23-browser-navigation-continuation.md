# Browser Navigation Continuation Acceptance — 2026-12-23

## Decision

**GO for the controlled, isolated acceptance scope.** Every required build gate, real-Chrome and real-Edge scenario, restart-sensitive regression, failure-handling check, and cleanup check passed. This is not approval for production navigation enablement or deployment.

## Tested source and environment

- Tested source: `fix/browser-navigation-continuation` at `87e10e0d1a215987ebc6c9b68fb39e216616b779` (`87e10e0`, `fix: recover browser navigation continuation state`). The brief's current-source substitution was used, not the historical runbook pin.
- Tracked source remained unchanged throughout acceptance. Generated `dist/`, `unpacked/`, and agent binaries were not committed.
- Endpoint candidate: `Themis endpoint agent v0.1.26`; agent and provider executables were built from the tested source. The candidate and disposable wrapper target had identical SHA-256 `6c3c8d1aef0d23aae68bdf6496d23764e11c8434bc6f68da42a84d5588dd079b`.
- Browser Sensor: `0.2.0`; extension ID `lgcmhecfokmbihbepahpgjkjgdhkddfk` preserved.
- Chrome for Testing: `159.0.8154.112`, CDP `19222`.
- Microsoft Edge: `159.0.4402.55`, CDP `19224`.
- Toolchain: Node `v24.21.0`, npm `11.12.1`, Go `1.26.0`.
- Disposable fixture: `.cache/browser-navigation-continuation-2026-12-23`.
- Disposable sensor: `.cache/browser-acceptance/extension-continuation-2026-12-23`.
- Fresh profiles: `continuation-chrome-2026-12-23` and `continuation-edge-2026-12-23`.
- Native host: only `com.prismaedge.themis.acceptance`; both browsers returned navigation `enabled=true`, `failure_mode=fail_closed`, and `download_enabled=false` before navigation.
- Matrix policy hash: `2026-12-23T15:58:27.986Z`. Final disabled isolated policy hash: `2026-12-23T16:08:27.578Z`.
- Both browser launch environments set `COMSPEC=C:\Windows\System32\cmd.exe`, used `--host-resolver-rules=MAP *.example 127.0.0.1`, and used only loopback synthetic destinations.

## Commands and gate outputs

The complete build/package gates were run as follows:

```bash
cd themis-updated/agent
ROOT="$(cd ../.. && pwd -W)"
export GOCACHE="$ROOT/.cache/go-build" GOMODCACHE="$ROOT/.cache/go-mod" GOPATH="$ROOT/.cache/go-path" GOTMPDIR="$ROOT/.cache/go-tmp" GOTOOLCHAIN=local
../../.toolchains/go1.26.0-py/go/bin/go.exe test -count=1 ./internal/browserproto ./themis ./themis/urlfeed ./cmd/themis ./cmd/themis-url-verdict
../../.toolchains/go1.26.0-py/go/bin/go.exe build -o .cache/navigation-agent-0.1.26.exe ./cmd/themis
../../.toolchains/go1.26.0-py/go/bin/go.exe build -o .cache/navigation-url-verdict.exe ./cmd/themis-url-verdict
./.cache/navigation-agent-0.1.26.exe version

cd ../browser-extension
npm test
npm run build:unpacked

cd ..
powershell.exe -NoProfile -ExecutionPolicy Bypass -File installer/tests/unpacked-browser-package.test.ps1
```

Actual results:

| Gate | Actual result |
|---|---|
| Focused Go tests | 5/5 packages `ok`: `internal/browserproto`, `themis`, `themis/urlfeed`, `cmd/themis`, `cmd/themis-url-verdict` |
| Isolated builds | Both executables built; agent reported `Themis endpoint agent v0.1.26` |
| Browser Sensor tests | **83/83 passed**, 0 failed, 0 skipped |
| Unpacked build | Completed; established public extension identity preserved |
| Installer resource contract | Passed for `lgcmhecfokmbihbepahpgjkjgdhkddfk` |
| Named restart/native regressions | **2/2 passed**, 0 failed |
| Shared Zero Phishing cache regression | `ok github.com/Prismaedge/Themis/agent/cmd/themis` |

The required named regression command was:

```bash
cd themis-updated/browser-extension
node --test --test-name-pattern='redirect context and one-time Allow authorization survive controller restart|incomplete native responses follow signed failure mode' test/navigation.test.mjs
```

It passed `redirect context and one-time Allow authorization survive controller restart` and `incomplete native responses follow signed failure mode and fail open with an authorized continuation`.

The shared-cache gate was:

```bash
cd themis-updated/agent
go test ./cmd/themis -run '^TestCombinedNavigationEvaluatesZeroPhishingWithSharedVerdictCache$'
```

(The command used the runbook's isolated Go environment and toolchain path.)

## Verified provider miss and real-browser continuation

Before either gated browser navigation, the required provider and native requests were executed:

```bash
curl -fsS -X POST -H 'Authorization: Bearer acceptance-provider-token' -H 'Content-Type: application/json' \
  -d '{"url":"http://unknown.example:18800/"}' http://127.0.0.1:18790/v1/verdict

curl -fsS -X POST -H 'Authorization: Bearer acceptance-native-token' -H 'Content-Type: application/json' \
  -d '{"schema_version":1,"type":"web_policy","attempt_id":"00000000-0000-4000-8000-000000000001","artifact_id":"00000000-0000-4000-8000-000000000002","provider":"browser","action":"connect","artifact_kind":"navigation","extension_version":"0.2.0","extension_id":"lgcmhecfokmbihbepahpgjkjgdhkddfk","media_type":"","declared_size":0,"url":"http://unknown.example:18800/","capability":"navigation"}' \
  http://127.0.0.1:18765/v1/browser/observations
```

Actual assertions:

- Provider: `provider=themis-open-verdict`, `categories=["unknown"]`.
- Native: `decision.action=allow`, `decision.reason_code=no_matching_policy`.
- Native verdict: `url_verdict.status=verified`, `url_verdict.categories=["unknown"]`, `observed_at=2026-12-23T16:00:18.796398Z`; this was not an outage fail-open result.
- Automated assertion output: `VERIFIED_UNKNOWN_PRECONDITION_PASS`.

Each browser first loaded `http://127.0.0.1:18800/source` through session DNR exception rule `1800000000`; the source rendered `Synthetic destination reached.` and the exception was removed before gated navigation. Gated navigation did not start from `about:blank`.

```bash
for port in 19222 19224; do
  CDP_PORT="$port" node .cache/browser-acceptance/cdp-navigate-page.mjs 'http://unknown.example:18800/'
  CDP_PORT="$port" node .cache/browser-acceptance/cdp-wait-text.mjs 'unknown.example:18800' 'Synthetic destination reached'
done
```

| Browser | Actual page | Root requests | Optional favicon | Checking/Invalid request remaining | Result |
|---|---|---:|---:|---|---|
| Chrome for Testing | `http://unknown.example:18800/` — `Synthetic destination reached.` | 1 | 1 | No | Pass |
| Microsoft Edge | `http://unknown.example:18800/` — `Synthetic destination reached.` | 1 | 1 | No | Pass |

Machine evidence: `verified-unknown-provider.json`, `verified-unknown-native.json`, and `verified-unknown-browser.json`.

## Existing isolated matrix

The matrix used the existing CDP helpers with bounded waits and queried destination state around every scenario. The disposable runner was `run-browser-matrix.mjs`; it asserted page text, exact destination-contact deltas, correlated current-policy Management events, evidence privacy, and cache keys. It did not alter production source or relax any required result.

```bash
node .cache/browser-navigation-continuation-2026-12-23/run-browser-matrix.mjs chrome main
node .cache/browser-navigation-continuation-2026-12-23/run-browser-matrix.mjs edge main
```

| Scenario | Chrome for Testing | Microsoft Edge |
|---|---|---|
| Native host and signed gate | Pass — enabled/fail-closed; downloads disabled | Pass — enabled/fail-closed; downloads disabled |
| Real HTTP source bootstrap | Pass | Pass |
| Verified `unknown` continuation | Pass — one root contact | Pass — one root contact |
| Allow | Pass — root 1, favicon 1 | Pass — root 1, favicon 1 |
| Block | Pass — `Activity blocked`; 0 contacts; 1 correlated decision | Pass — `Activity blocked`; 0 contacts; 1 correlated decision |
| Ask initial | Pass — confirmation page; 0 contacts | Pass — confirmation page; 0 contacts |
| Ask Cancel | Pass — `Navigation cancelled`; 0 contacts | Pass — `Navigation cancelled`; 0 contacts |
| Blank justification | Pass — required message; 0 contacts | Pass — required message; 0 contacts |
| Justified Continue | Pass — root 1 only after approval; favicon 1 | Pass — root 1 only after approval; favicon 1 |
| Exact-URL binding | Pass — fresh Ask for `/other?private=acceptance`; 0 `/other` contacts | Pass — fresh Ask for `/other?private=acceptance`; 0 `/other` contacts |
| One-time authorization | Pass — fresh Ask on original root; 0 second approved root contacts | Pass — fresh Ask on original root; 0 second approved root contacts |
| Malicious category | Pass — `acceptance-malicious-category`, `web_access`; 0 contacts; 1 decision | Pass — same; 0 contacts; 1 decision |
| Gambling category | Pass — `acceptance-gambling-category`, `web_access`; 0 contacts; 1 decision | Pass — same; 0 contacts; 1 decision |
| Adult category | Pass — `acceptance-adult-category`, `web_access`; 0 contacts; 1 decision | Pass — same; 0 contacts; 1 decision |
| Zero Phishing | Pass — `acceptance-zero-phishing`, `phishing_protection`; 0 contacts; 1 decision | Pass — same; 0 contacts; 1 decision |
| Repeated Zero Phishing/cache | Pass — second block, 0 contacts, 1 new decision, unchanged `observed_at` | Pass — second block, 0 contacts, 1 new decision, unchanged `observed_at` |

There were exactly two current-policy override events, one per browser. Both had:

- `justification_sha256=7cd321b87f60f17aac2798ecc31b84f23f7e3a3aa40f390d9152d2999a53c698`, matching SHA-256 of the test justification.
- `justification_length=38`.
- No raw justification in the new events, complete isolated `events.jsonl`, or Management `store.json`.

The phishing cache entry retained `observed_at=2026-12-23T16:05:58.1203602Z` across both browsers' repeated attempts. Eight origin-only cache keys existed after the main matrix; after outage recovery there were ten entries and zero keys with paths, queries, fragments, or credentials.

Machine evidence: `chrome-evidence.json` (14/14 rows pass), `edge-evidence.json` (14/14 rows pass), `management-data/events.jsonl`, and `verdict-cache.json`.

## Provider outage and recovery

Only the disposable provider on `127.0.0.1:18790` was stopped. The existing outage scenarios were then run:

```bash
node .cache/browser-navigation-continuation-2026-12-23/run-browser-matrix.mjs chrome outage
node .cache/browser-navigation-continuation-2026-12-23/run-browser-matrix.mjs edge outage
```

| Browser | Uncached URL | Actual result | Destination contacts |
|---|---|---|---:|
| Chrome for Testing | `http://reputation.example:18801/` | `Activity blocked` with `reputation_unavailable` | 0 |
| Microsoft Edge | `http://gambling.example:18801/` | `Activity blocked` with `reputation_unavailable` | 0 |

After restarting only the disposable provider, its health returned `{"service":"themis-url-verdict","status":"ok"}`. Fresh native `search_reputation` lookups returned verified `themis-open-verdict` results: `malicious` for Chrome's recovery URL and `gambling` for Edge's recovery URL. Machine evidence: `chrome-outage-evidence.json`, `edge-outage-evidence.json`, `provider-recovery-chrome.json`, and `provider-recovery-edge.json`.

## Cleanup and unchanged-production verification

- Chrome, Edge, the isolated agent, isolated Management, isolated provider, and destination server were stopped.
- Post-cleanup inspection: **0 isolated listeners** on ports `18765`, `18790`, `18791`, `18800`, `19222`, and `19224`; **0 disposable browser/service/wrapper processes**.
- Removed exactly the Chrome and Edge HKCU values for `com.prismaedge.themis.acceptance`; both are absent.
- Production Chrome and Edge `com.prismaedge.themis` registrations remain present and unchanged at `C:\Users\tsupport\AppData\Local\Themis\com.prismaedge.themis.json`.
- Production browser settings before and after: `inspection_failure_mode=fail_open`, `navigation_enforcement_enabled=false`, `navigation_enforcement_endpoint_ids=["NGHKPC1002"]`, `download_enforcement_enabled=false`, `updated_at=2026-12-23T09:26:23.052Z`.
- Installed production endpoint before and after: `status=ok`, `version=0.1.26`, `policy_hash=2026-12-23T13:01:15.269Z`, `browser_sensor=available`.
- Final remote read-only health check: `themis-management-1` healthy and `themis-url-verdict-1` healthy.
- Final isolated settings were restored to navigation disabled, download disabled, fail-closed at `2026-12-23T16:08:27.578Z`; the isolated agent applied that hash before shutdown.

## Production rollout boundary

No production endpoint policy, native-host registration, installed extension, canary configuration, endpoint package, remote container, or production service was changed. Production deployment and navigation enablement require separate approval.

---

## Final Review Addendum: Worker-stop-after-permit verification — 2026-12-24

### Tested source and scope

- Tested source: `45cad12e63b7b7d5f2f7fc581d3842cb8fa62886` (`fix: restore navigation session rules after worker restart`).
- Browser Sensor `0.2.0`, extension ID `lgcmhecfokmbihbepahpgjkjgdhkddfk`, using a fresh disposable copy bound only to `com.prismaedge.themis.acceptance`.
- Chrome for Testing `159.0.8154.112` on CDP `19222`; Microsoft Edge `159.0.4402.55` on CDP `19224`; both used fresh `worker-restart-*-2026-12-24` profiles.
- The existing isolated provider, Management, endpoint agent, and synthetic destination were used only on loopback. Isolated enabled policy hash: `2026-12-23T17:08:54.598Z`; downloads remained disabled and failure mode remained `fail_closed`.
- Each run bootstrapped from the real HTTP source, held an Ask gate without contacting its destination, and used the existing runtime messages to evaluate, override, and permit a different unique exact URL. This held the real controller in the required post-`permit()`/pre-`release()` state without modifying source or weakening assertions.

### Commands and actual results

```bash
node .cache/browser-navigation-continuation-2026-12-23/run-worker-restart-check.mjs chrome
node .cache/browser-navigation-continuation-2026-12-23/run-worker-restart-check.mjs edge
```

The runner used CDP `ServiceWorker.stopWorker`, required the old service-worker target to disappear, and required a different reconstructed target after a runtime message. It inspected `chrome.declarativeNetRequest.getSessionRules()` before stopping, after reconstruction, after continuation, and after repeat navigation. Native evaluation was established by distinct `browser-navigation:<attempt_id>` Management events with an `acceptance-ask` finding whose action was `warn`; the visible repeat Ask page and exact destination-contact deltas were asserted independently.

| Assertion | Chrome for Testing | Microsoft Edge |
|---|---|---|
| Owned Allow before stop | ID `1900000000`, exact URL, tab `695251508`, `main_frame`; 0 target contacts | ID `1900000000`, exact URL, tab `508255453`, `main_frame`; 0 target contacts |
| Worker reconstruction | Target `A7E0C6A350B33F78842639A7F2DC1A17` stopped; target `60ABA2FD7C210FCA41D2BAFFFCE105EC` started | Target `93C57A13232DCC3040556C3A7382856C` stopped; target `85551E072284C54455FE5843730461E3` started |
| Owned rule after reconstruction | Same canonical rule preserved | Same canonical rule preserved |
| Continued navigation and release | Exactly 1 target contact; owned rules `[]` | Exactly 1 target contact; owned rules `[]` |
| Repeated identical navigation | Fresh Ask; new native attempt `87b0d761-431c-4840-a996-2e84bf44891c`; 0 additional target contacts; owned rules `[]` | Fresh Ask; new native attempt `c11026cd-a710-4299-b8b5-0c939e0f121c`; 0 additional target contacts; owned rules `[]` |
| Final result | Pass | Pass |

Initial authorized native attempts were `7e73f8bb-956d-47df-a368-8c8cd5638ebc` for Chrome and `a3e53a45-234d-486a-8268-1c226fd0e7c4` for Edge; each repeat attempt ID was different. Machine evidence: `chrome-worker-restart-evidence.json`, `edge-worker-restart-evidence.json`, and the corresponding output files in `.cache/browser-navigation-continuation-2026-12-23/`.

Early disposable-runner setup attempts did not constitute product failures: the existing helper could not navigate a fresh `about:blank` target, the browser-level CDP endpoint did not expose `ServiceWorker.enable`, and one event collector checked the top-level navigation verdict rather than the Ask finding action. The final runner used the supported page-target ServiceWorker domain and required both a fresh Ask page and a distinct native `warn` finding. Final paths were unique per run so cumulative destination history could not weaken zero-contact assertions.

### Cleanup and production boundary

- Isolated navigation was restored to disabled at hash `2026-12-23T17:18:18.370Z`; the isolated agent applied that hash. Direct `getSessionRules()` inspection in both browsers then returned owned session-rule arrays `[]`.
- Chrome, Edge, the isolated agent, Management, provider, and destination were stopped. Post-cleanup inspection found **0 isolated listeners**, **0 disposable browser processes**, and **0 disposable service processes**.
- Only the Chrome and Edge `com.prismaedge.themis.acceptance` registrations were removed; both remain absent.
- Production Chrome and Edge `com.prismaedge.themis` registrations remain present at `C:\Users\tsupport\AppData\Local\Themis\com.prismaedge.themis.json`.
- Installed production endpoint health after cleanup remained `status=ok`, `version=0.1.26`, `policy_hash=2026-12-23T13:01:15.269Z`, `browser_sensor=available`, matching the pre-run sample. No production settings, endpoint policy, installed extension, registration, remote service, or container was modified.

This evidence supplements the prior isolated acceptance; it does not authorize production navigation enablement or deployment.
