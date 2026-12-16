# Themis next-endpoint pilot observation checklist

**Status:** Template prepared; no pilot endpoint has been enabled by this document.

**Recommended observation window:** Day 0 validation plus five business days. Extend the window for unresolved failures; do not shorten it merely because no incidents occur.

Record installation, synthetic browser, privacy, and rollback evidence with the [Day 0 evidence sheet](verification/next-endpoint-day0-evidence-sheet.md). Keep the evidence metadata-only; never attach raw conversations, matched values, or secrets.

## 1. Pilot record

| Field | Value to complete |
| --- | --- |
| Pilot endpoint ID / canonical hostname | `<PILOT-ENDPOINT-ID>` |
| Windows device owner | `<OWNER>` |
| Operations owner | `<OWNER>` |
| Security/privacy approver | `<APPROVER>` |
| Installation date / Day 0 | `<DATE>` |
| Planned exit review | `<DATE>` |
| Source commit and CI run | `<COMMIT>` / `<CI-RUN>` |
| Agent / Browser Sensor versions | `0.1.23` / `0.1.2`, or a separately approved newer baseline |
| Installer SHA-256 actually downloaded | `<SHA-256>` |
| Signed policy version applied | `<POLICY-VERSION>` |
| Approval reference for adding this endpoint | `<APPROVAL-REFERENCE>` |

Current verified installer baseline, if still the version offered by Management:

- File: `Themis-Endpoint-Agent-0.1.23-Windows-x64.exe`
- Size: 27,580,832 bytes
- SHA-256: `303d298cadb0fb202f9f607f1642d29cec52c286eff1036fc4581df3273a7b1c`
- Signer: `Themis Test Code Signing`

If the bytes, version, or signer differ, stop and validate the new artifact rather than assuming it is equivalent.

## 2. Non-negotiable scope

- [ ] Only `<PILOT-ENDPOINT-ID>` is added. Existing `NGHKPC1002` remains unchanged and no wildcard or empty allowlist is used.
- [ ] Semantic content mode remains `redacted`; `THEMIS_SEMANTIC_RAW_ENABLED=0` and raw approval references remain empty.
- [ ] Presidio and Guardrail run in shadow/observe mode. This pilot does not enable blocking enforcement.
- [ ] Normal gateway inspection remains enabled. Do not bypass the gateway or change its proxy configuration for semantic analysis.
- [ ] Tests use synthetic fixtures only. Do not submit real customer data, credentials, production prompts, or sensitive user conversations.
- [ ] No private SIC keys, Management tokens, KEK files, or endpoint identity files are copied into tickets, chat, scripts, or shared folders.
- [ ] Test-signed binaries are used only on the approved controlled pilot device. This is not production signing approval.
- [ ] Mandatory SIC, fleet-wide capture, and production rollout are outside this pilot's authority.

## 3. Entry gates

### 3.1 Approval and rollback readiness

- [ ] Endpoint owner, operations, and security/privacy approvers accept the scope and five-business-day window.
- [ ] The controlled-device approval explicitly covers the test-signed agent and installer.
- [ ] A supported Windows 11 device and supported Chrome and Edge installations are available.
- [ ] Existing endpoint configuration is backed up through the approved protected process. Private identity material is not placed in an ordinary backup folder.
- [ ] The previous approved agent package and configuration rollback procedure are available.
- [ ] The installer is downloaded through the authenticated Management console and its byte count, SHA-256, and Authenticode signer are verified before execution.

### 3.2 Server baseline

Record evidence from read-only checks on `tsupport@10.128.1.93`:

- [ ] All 15 current Themis containers are healthy, or any approved service-count difference is documented before installation.
- [ ] Semantic analysis is enabled only for the existing canary; raw mode is disabled, queue depth is zero, and raw-content pending count is zero.
- [ ] `themis_themis_management_data` and the separate `themis_themis_semantic_keys` volume remain mounted.
- [ ] The semantic KEK remains in its protected volume with restricted ownership and mode; it is not copied to the endpoint or another server.
- [ ] The authoritative Supabase/PostgreSQL store is available and existing semantic results are queryable.
- [ ] Gateway image, start time, health, and Windows proxy baseline are recorded for later comparison.
- [ ] Rollback Management images remain available. No images or shared volumes are removed during pilot setup.

## 4. Installation and installation-time SIC enrollment

- [ ] Provision only the approved **public** internal CA bundle through the endpoint installation process.
- [ ] Use Management URL `https://10.128.1.93:18443/api/events`; do not substitute HTTP, port 80, or port 443.
- [ ] Install using the approved installation-time internal SIC PKI enrollment flow and a unique one-time activation. Do not run a second enrollment flow over the same installation.
- [ ] Confirm the activated identity belongs to the canonical `<PILOT-ENDPOINT-ID>`, not an IP alias or demonstration endpoint.
- [ ] Verify the activation cannot be reused and no activation token or private key appears in setup, launcher, or agent logs.
- [ ] Verify agent version `0.1.23` and expected Authenticode status/signer.
- [ ] Verify local `/health` reports `status=ok` and `browser_sensor=available`.
- [ ] Verify the Windows proxy remains `10.128.1.93:8889`, including its existing local/Management bypass entries.
- [ ] Install Browser Sensor `0.1.2` from the governed package in the Themis installation directory in both Chrome and Edge.
- [ ] Confirm extension ID `lgcmhecfokmbihbepahpgjkjgdhkddfk` and native-host connectivity in both browsers. Do not use the older test package or an unexpected extension ID.
- [ ] Confirm the native semantic gate reports enabled, `redacted`, and maximum 262144 bytes.
- [ ] Verify Management reports `trust=established`, advancing heartbeat, `policy_status=current`, and `compliance=compliant` before enabling semantic capture.

## 5. Restrict semantic enablement to the pilot endpoint

This is a controlled configuration change requiring the approval recorded above.

- [ ] Add only `<PILOT-ENDPOINT-ID>` to `THEMIS_SEMANTIC_ENDPOINT_ALLOWLIST`; retain `NGHKPC1002` and reject all other endpoint IDs.
- [ ] Add only `<PILOT-ENDPOINT-ID>` to the signed policy's `endpoint_ids`; retain the existing canary scope.
- [ ] Sign and publish a policy with these settings:

```json
{
  "enabled": true,
  "endpoint_ids": ["NGHKPC1002", "<PILOT-ENDPOINT-ID>"],
  "content_mode": "redacted",
  "max_text_bytes": 262144,
  "retention_seconds": 120,
  "engines": ["presidio", "ai_guardrail"]
}
```

- [ ] Verify the policy signature, new policy version, and endpoint policy hash. Do not reuse the old hash after changing the signed policy.
- [ ] Confirm raw mode remains disabled and raw approval references remain empty after every Management recreation.
- [ ] Confirm the original Management data volume and separate semantic-key volume are still mounted.
- [ ] Do not restart or reconfigure the gateway for this change.
- [ ] Confirm `NGHKPC1002` still has current policy and healthy semantic processing after the new endpoint is enabled.

## 6. Day 0 functional and privacy validation

Use the existing approved synthetic security fixture. Do not place its plaintext into evidence reports; record only test IDs, status, counts, and hashes.

| Test | Required evidence | Pass criteria |
| --- | --- | --- |
| Installation-time enrollment | Endpoint ID, trust, signature verification result | Unique identity; activation single-use; no secret leakage |
| Signed policy download | Policy version/hash and sync status | Signature valid; `policy_status=current` |
| Heartbeat and compliance | Before/after heartbeat timestamps | Heartbeat advances; endpoint remains compliant |
| Raw-mode negative test | Synthetic request ID and HTTP status only | Unapproved raw submission returns HTTP 403; no accepted raw job or retained content |
| Chrome Gemini conversation | New analysis ID and browser conversation correlation | Both engines complete; Presidio detects the positive fixture; all finding actions are `observe` |
| Edge Gemini conversation | New analysis ID and browser conversation correlation | Both engines complete; Presidio detects the positive fixture; all finding actions are `observe` |
| Sensor provenance | Extension/agent versions and policy status | Both live captures identify extension `0.1.2`, agent `0.1.23`, and current signed policy |
| Source-content lifecycle | `content_handling` and persisted job metadata | Redacted mode; raw not retained; `content_deleted_at` populated; no remaining ciphertext slot |
| Privacy scan | Boolean match results and counts only | Tested prompt, name, card, and SSN strings absent from agent/Management logs, PostgreSQL state, and legacy JSON snapshot |
| Queue recovery | Pending count before/after delivery | Encrypted endpoint spool drains; Management queue and raw pending return to zero |
| Duplicate request test, if separately authorized | Duplicate HTTP status and result count | Same signed request is idempotent; no duplicate analysis result |

Guardrail finding count can legitimately differ between equivalent conversations. A zero Guardrail finding count is not by itself a failure when the engine completes and the expected Presidio detection is present. Investigate missing engines, `partial`/`failed` states, missing positive detection, or unexpected enforcement.

Do not stop shared Management, Presidio, Guardrail, gateway, or Supabase services as a routine pilot test. Any outage/replay or infrastructure rollback exercise requires a separate approved maintenance window.

## 7. Daily observation — Days 1 through 5

Record metadata only. Never attach raw conversations or matched secrets.

| Check | Day 1 | Day 2 | Day 3 | Day 4 | Day 5 |
| --- | --- | --- | --- | --- | --- |
| Endpoint trust established | [ ] | [ ] | [ ] | [ ] | [ ] |
| Heartbeat advancing at configured interval | [ ] | [ ] | [ ] | [ ] | [ ] |
| Policy current and compliant | [ ] | [ ] | [ ] | [ ] | [ ] |
| Agent/Browser Sensor versions unchanged | [ ] | [ ] | [ ] | [ ] | [ ] |
| Only two approved endpoint IDs in semantic scope | [ ] | [ ] | [ ] | [ ] | [ ] |
| Raw mode disabled; no raw pending content | [ ] | [ ] | [ ] | [ ] | [ ] |
| Semantic queue drains without unexplained growth | [ ] | [ ] | [ ] | [ ] | [ ] |
| New results complete with deleted source content | [ ] | [ ] | [ ] | [ ] | [ ] |
| Findings remain observe-only | [ ] | [ ] | [ ] | [ ] | [ ] |
| No plaintext or secrets in sampled logs/state | [ ] | [ ] | [ ] | [ ] | [ ] |
| Themis containers healthy; no startup failures | [ ] | [ ] | [ ] | [ ] | [ ] |
| Gateway image/proxy/start state unchanged | [ ] | [ ] | [ ] | [ ] | [ ] |
| Reviewer initials and timestamp recorded | [ ] | [ ] | [ ] | [ ] | [ ] |

For each day, attach or reference:

- [ ] Analysis IDs and engine status/finding counts, not content.
- [ ] Any `partial`, `failed`, retry, or duplicate events with an explanation and owner.
- [ ] Any missed heartbeat or policy drift with duration and resolution.
- [ ] Any user-reported browsing or agent issue, recorded without conversation text.
- [ ] Confirmation that the original `NGHKPC1002` canary remains healthy.

## 8. Stop and rollback triggers

Stop expanding the pilot and investigate immediately if any of these occurs:

- Plaintext prompt/response content, matched secrets, or unredacted synthetic values appear in persisted state or logs.
- Raw mode becomes enabled, raw content is accepted without approval, or an unapproved endpoint can submit.
- Any finding produces an unexpected `block` or other non-observe action.
- SIC trust fails, signed policy verification fails, or an unexpected signer/version is installed.
- Semantic spool or Management queue grows without successful recovery, or jobs repeatedly fail.
- Presidio or Guardrail is repeatedly unavailable or returns unexplained partial results.
- Gateway inspection/proxy behavior changes unexpectedly, shared containers become unhealthy, or the original canary regresses.

### Containment and rollback checklist

- [ ] Disable semantic capture only for `<PILOT-ENDPOINT-ID>` through the signed policy and endpoint allowlist. Preserve `NGHKPC1002` if it is unaffected.
- [ ] Revoke the pilot endpoint's SIC identity if compromise or unauthorized use is suspected.
- [ ] Preserve normal gateway inspection. Do not disable the endpoint proxy as a first response.
- [ ] Preserve Management data, Supabase history, and the shared semantic-key volume. Do not delete shared volumes during rollback.
- [ ] Record timestamps, analysis IDs, versions, policy hashes, and safe error codes. Do not copy plaintext evidence into the incident record.
- [ ] If a package defect is confirmed, restore the approved prior agent/sensor package using the documented endpoint rollback procedure.
- [ ] Verify the pilot endpoint cannot submit semantic jobs after its scope is removed, while ordinary heartbeat/policy remains healthy if the agent is retained.
- [ ] Verify the original canary, gateway, and shared services remain healthy.

## 9. Exit gates and sign-off

The pilot passes only when all applicable items are true:

- [ ] Day 0 and five business days of evidence are complete; gaps have documented explanations.
- [ ] No plaintext leakage, unauthorized endpoint scope, raw-content acceptance, or unexpected blocking occurred.
- [ ] Both real Chrome and Edge synthetic conversations completed both analyzers with expected positive detection and observe-only findings.
- [ ] All pilot semantic jobs have deleted source content; no encrypted content remains pending; final queue and raw pending counts are zero.
- [ ] Endpoint trust, heartbeat, signed policy, and compliance are healthy at exit.
- [ ] The original canary is unaffected and all shared services remain healthy.
- [ ] Gateway state, data volumes, key protection, and rollback images remain intact.
- [ ] All incidents and retries are resolved or have an approved extension/rollback decision.
- [ ] Test-signed versus organization-signed release status is explicitly recorded; no production-signing claim is made.

| Role | Decision: pass / extend / rollback | Name | Date / evidence reference |
| --- | --- | --- | --- |
| Endpoint owner |  |  |  |
| Operations |  |  |  |
| Security/privacy |  |  |  |

A passing pilot authorizes only the next separately reviewed pilot decision. It does not by itself authorize mandatory SIC, raw capture, blocking enforcement, production signing claims, or fleet rollout.
