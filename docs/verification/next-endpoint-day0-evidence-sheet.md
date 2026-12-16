# Themis Day 0 evidence sheet

**Status:** Unfilled template. Completing this sheet does not enable an endpoint.

Use one copy per pilot endpoint. Follow the [next-endpoint pilot observation checklist](../next-endpoint-pilot-checklist.md) on Themis `main` (PR `#1`, merge commit `e8c2f69039cf9ed10efbe89aab5a97f46b6fd153`).

> **Evidence safety:** Record only endpoint IDs, analysis/request IDs, timestamps, versions, hashes, counts, statuses, and safe error codes. Never record raw prompts or responses, matched values, real customer data, credentials, activation tokens, private SIC keys, Management tokens, KEK material, or endpoint identity-file contents. Do not attach screenshots or logs containing conversation content.

## 1. Pilot identification

| Field | Entry |
| --- | --- |
| Pilot endpoint ID | `<PILOT-ENDPOINT-ID>` |
| Canonical hostname | `<CANONICAL-HOSTNAME>` |
| Device owner | `<OWNER>` |
| Operations owner | `<OWNER>` |
| Security/privacy approver | `<APPROVER>` |
| Evidence recorder | `<NAME>` |
| Day 0 start / end (include timezone) | `<START>` / `<END>` |
| Approval reference for this endpoint | `<APPROVAL-REFERENCE>` |
| Source commit / CI run | `<COMMIT>` / `<CI-RUN>` |
| Agent / Browser Sensor baseline | `0.1.23` / `0.1.2`, or separately approved: `<VERSIONS>` |
| Synthetic fixture ID and SHA-256, not its contents | `<FIXTURE-ID>` / `<SHA-256>` |
| Signed policy version / endpoint policy hash | `<VERSION>` / `<SHA-256>` |
| Five-business-day observation start / reviewer | `<DATE>` / `<NAME>` |

## 2. Entry and installer gates

### 2.1 Approval and rollback readiness

| Check | Expected | Actual evidence / safe reference | Pass |
| --- | --- | --- | --- |
| Controlled-device approval | Covers this endpoint and test-signed package | `<REFERENCE>` | [ ] |
| Previous configuration backup | Approved protected process; no private key in ordinary folders | `<REFERENCE>` | [ ] |
| Previous package rollback | Approved package and procedure available | `<REFERENCE>` | [ ] |
| Supported device | Windows 11 with supported Chrome and Edge | `<VERSIONS>` | [ ] |
| Observation window | Day 0 plus five business days accepted | `<REFERENCE>` | [ ] |

### 2.2 Installer actually downloaded

Current verified baseline is shown for comparison. If any value differs, record the separately approved artifact validation instead of assuming equivalence.

| Field | Current verified baseline | Actual downloaded artifact | Pass |
| --- | --- | --- | --- |
| Filename | `Themis-Endpoint-Agent-0.1.23-Windows-x64.exe` | `<FILENAME>` | [ ] |
| Byte count | `27580832` | `<BYTES>` | [ ] |
| SHA-256 | `303d298cadb0fb202f9f607f1642d29cec52c286eff1036fc4581df3273a7b1c` | `<SHA-256>` | [ ] |
| Authenticode status | `Valid` on the approved controlled device | `<STATUS>` | [ ] |
| Signer | `Themis Test Code Signing` | `<SIGNER>` | [ ] |
| Authenticated Management download | `/downloads/Themis-Endpoint-Agent-0.1.23-Windows-x64.exe` | `<HTTP-STATUS>` | [ ] |
| Production-signing representation | Test-signed only; no production-signing claim | `<CONFIRMED>` | [ ] |

### 2.3 Server baseline before endpoint enablement

| Check | Expected | Actual evidence | Pass |
| --- | --- | --- | --- |
| Themis containers on `10.128.1.93` | 15 healthy, or approved difference documented | `<COUNT/STATUS>` | [ ] |
| Semantic endpoint scope | Existing canary only before this change | `<ENDPOINT-COUNT>` | [ ] |
| Raw content | Disabled; no raw approval references; no raw pending | `<VALUES>` | [ ] |
| Semantic queue | Depth zero | `<COUNT>` | [ ] |
| Management data volume | `themis_themis_management_data` mounted at `/data` | `<CONFIRMED>` | [ ] |
| Semantic-key volume | Separate `themis_themis_semantic_keys` mounted | `<CONFIRMED>` | [ ] |
| PostgreSQL/Supabase persistence | Authoritative state queryable | `<SAFE-REFERENCE>` | [ ] |
| Gateway baseline | Image/start/health/proxy recorded; no planned change | `<SAFE-REFERENCE>` | [ ] |
| Rollback images | Prior Management images available | `<SAFE-REFERENCE>` | [ ] |

## 3. Installation-time SIC and Browser Sensor evidence

| Check | Expected | Actual evidence | Pass |
| --- | --- | --- | --- |
| Public internal CA bundle | Approved public CA only; fingerprint recorded | `<CA-FINGERPRINT>` | [ ] |
| Management URL | `https://10.128.1.93:18443/api/events` | `<URL>` | [ ] |
| Installation-time enrollment | Approved internal SIC PKI flow used once | `<SAFE-REFERENCE>` | [ ] |
| Activation expiry | Expiry timestamp only; never record token | `<TIMESTAMP>` | [ ] |
| Activation single-use | Reuse rejected; safe HTTP/error code only | `<STATUS>` | [ ] |
| Endpoint identity | Canonical `<PILOT-ENDPOINT-ID>`; no alias/demo record | `<ENDPOINT-ID>` | [ ] |
| Private identity protection | Protected ACL confirmed; contents not inspected into evidence | `<CONFIRMED>` | [ ] |
| Agent | Version `0.1.23`; expected Authenticode status/signer | `<VERSION/STATUS>` | [ ] |
| Local health | `status=ok`; `browser_sensor=available` | `<STATUS>` | [ ] |
| Windows proxy | `10.128.1.93:8889`; existing local bypasses retained | `<SAFE-REFERENCE>` | [ ] |
| Chrome extension | Sensor `0.1.2`; expected governed extension ID | `<VERSION/STATUS>` | [ ] |
| Edge extension | Sensor `0.1.2`; expected governed extension ID | `<VERSION/STATUS>` | [ ] |
| Extension ID for both browsers | `lgcmhecfokmbihbepahpgjkjgdhkddfk` | `<CONFIRMED>` | [ ] |
| Native-host connectivity | Available in both browsers | `<STATUS>` | [ ] |
| Native semantic gate | Enabled; `redacted`; maximum `262144` bytes | `<VALUES>` | [ ] |
| Trust | `established` | `<STATUS>` | [ ] |
| Heartbeat | Advances at configured interval | `<BEFORE/AFTER>` | [ ] |
| Policy/compliance before semantic enablement | `current` / `compliant` | `<STATUS>` | [ ] |

## 4. Restricted semantic policy evidence

| Field | Required value | Actual value | Pass |
| --- | --- | --- | --- |
| Semantic endpoint allowlist | Exactly `NGHKPC1002` and `<PILOT-ENDPOINT-ID>` | `<ENDPOINT-IDS>` | [ ] |
| Signed `endpoint_ids` | Same two approved endpoint IDs | `<ENDPOINT-IDS>` | [ ] |
| Enabled | `true` | `<VALUE>` | [ ] |
| Content mode | `redacted` | `<VALUE>` | [ ] |
| Maximum text bytes | `262144` | `<VALUE>` | [ ] |
| Retention seconds | `120` | `<VALUE>` | [ ] |
| Engines | `presidio`, `ai_guardrail` | `<VALUES>` | [ ] |
| Evaluation/enforcement | Shadow; all findings observe-only | `<VALUES>` | [ ] |
| Raw enabled | `false` | `<VALUE>` | [ ] |
| Raw approval references | Empty | `<VALUE>` | [ ] |
| Policy signature | Valid under approved signing key | `<SAFE-REFERENCE>` | [ ] |
| Policy version/hash | New version; hash matches endpoint; old hash not reused | `<VERSION/SHA-256>` | [ ] |
| Original canary after change | Trust established; policy current; healthy analysis | `<STATUS>` | [ ] |
| Gateway | No restart, bypass, or proxy change | `<CONFIRMED>` | [ ] |
| Data/key volumes | Original mounts and key protection preserved | `<CONFIRMED>` | [ ] |

## 5. Day 0 functional tests

### 5.1 Raw-mode negative test

| Field | Entry |
| --- | --- |
| Synthetic request ID | `<REQUEST-ID>` |
| HTTP status | `<EXPECTED-403>` |
| Accepted raw job created? | `<EXPECTED-NO>` |
| Raw content retained? | `<EXPECTED-NO>` |
| Safe error code / evidence reference | `<CODE/REFERENCE>` |
| Result | `<PASS/FAIL>` |

### 5.2 Real Chrome Gemini conversation

| Field | Entry |
| --- | --- |
| Analysis ID | `<ANALYSIS-ID>` |
| Conversation correlation hash | `<SHA-256>` |
| Extension / agent versions | `<VERSIONS>` |
| Sensor health / policy status | `<AVAILABLE/CURRENT>` |
| Policy hash | `<SHA-256>` |
| Overall status / disposition | `<COMPLETED/OBSERVE>` |
| Presidio status / finding count | `<COMPLETED>` / `<COUNT>` |
| Guardrail status / finding count | `<COMPLETED>` / `<COUNT>` |
| All finding actions | `<OBSERVE-ONLY>` |
| Content mode / raw retained | `<REDACTED/FALSE>` |
| Source content deleted at | `<TIMESTAMP>` |
| Remaining encrypted content slot | `<EXPECTED-NONE>` |
| Evidence reference without content | `<SAFE-REFERENCE>` |
| Result | `<PASS/FAIL>` |

### 5.3 Real Edge Gemini conversation

| Field | Entry |
| --- | --- |
| Analysis ID | `<ANALYSIS-ID>` |
| Conversation correlation hash | `<SHA-256>` |
| Extension / agent versions | `<VERSIONS>` |
| Sensor health / policy status | `<AVAILABLE/CURRENT>` |
| Policy hash | `<SHA-256>` |
| Overall status / disposition | `<COMPLETED/OBSERVE>` |
| Presidio status / finding count | `<COMPLETED>` / `<COUNT>` |
| Guardrail status / finding count | `<COMPLETED>` / `<COUNT>` |
| All finding actions | `<OBSERVE-ONLY>` |
| Content mode / raw retained | `<REDACTED/FALSE>` |
| Source content deleted at | `<TIMESTAMP>` |
| Remaining encrypted content slot | `<EXPECTED-NONE>` |
| Evidence reference without content | `<SAFE-REFERENCE>` |
| Result | `<PASS/FAIL>` |

A zero Guardrail finding count can be acceptable when Guardrail completes and the expected Presidio positive detection is present. Missing engines, `partial`/`failed` states, missing positive detection, or any non-observe action require investigation.

### 5.4 Optional separately authorized idempotency test

| Field | Entry |
| --- | --- |
| Analysis/request ID | `<REQUEST-ID>` |
| Initial submission status | `<STATUS>` |
| Duplicate submission status | `<STATUS>` |
| Result count for this analysis ID | `<EXPECTED-1>` |
| Evidence reference | `<SAFE-REFERENCE>` |
| Result / not-run reason | `<RESULT/REASON>` |

## 6. Privacy and queue verification

Use boolean match results and counts only. Do not place the searched plaintext into this sheet.

| Check | Expected | Actual evidence | Pass |
| --- | --- | --- | --- |
| Endpoint agent logs | No tested plaintext or secrets | `<BOOLEAN/COUNT>` | [ ] |
| Management logs | No tested plaintext or secrets; no startup failure | `<BOOLEAN/COUNT>` | [ ] |
| PostgreSQL authoritative payload | No tested plaintext; deleted source content | `<BOOLEAN/COUNT>` | [ ] |
| Legacy JSON snapshot | No tested plaintext | `<BOOLEAN/COUNT>` | [ ] |
| Browser live results | `raw_content_retained=false`; `content_deleted_at` set | `<VALUES>` | [ ] |
| Persisted semantic jobs | No remaining encrypted content ciphertext slot | `<COUNT>` | [ ] |
| Endpoint encrypted spool | Drained after delivery | `<PENDING-COUNT>` | [ ] |
| Management semantic queue | Returns to zero | `<PENDING-COUNT>` | [ ] |
| Raw pending content | Zero | `<COUNT>` | [ ] |
| Unexpected enforcement | None; all findings observe-only | `<COUNT>` | [ ] |
| Original canary privacy/health | Unaffected | `<STATUS>` | [ ] |

## 7. Infrastructure and rollback readiness at Day 0 exit

| Check | Expected | Actual evidence | Pass |
| --- | --- | --- | --- |
| Themis containers | Healthy; no new startup failures | `<COUNT/STATUS>` | [ ] |
| Management image / start state | Expected approved image; no unexplained change | `<SAFE-REFERENCE>` | [ ] |
| Gateway image / start state | Unchanged from entry baseline | `<SAFE-REFERENCE>` | [ ] |
| Windows proxy | Unchanged from approved enrollment | `<SAFE-REFERENCE>` | [ ] |
| Management data volume | Preserved | `<CONFIRMED>` | [ ] |
| Semantic-key volume / file | Preserved; protected ownership and mode `0600` | `<CONFIRMED>` | [ ] |
| Rollback images | Preserved and available | `<SAFE-REFERENCE>` | [ ] |
| Rollback procedure | Endpoint-specific containment steps reviewed | `<REFERENCE>` | [ ] |
| Original canary | Trust/current/compliant; analysis healthy | `<STATUS>` | [ ] |

## 8. Exceptions, containment, and outcome

| Field | Entry |
| --- | --- |
| Stop/rollback trigger observed? | `<YES/NO>` |
| Safe error codes / affected analysis IDs | `<CODES/IDS>` |
| Containment started at / by | `<TIMESTAMP/NAME>` |
| Pilot semantic scope disabled, if required | `<STATUS>` |
| SIC identity revoked, if required | `<STATUS>` |
| Original canary/shared services verified unaffected | `<STATUS>` |
| Data/key volumes preserved | `<STATUS>` |
| Unresolved issue, owner, and due date | `<ISSUE/OWNER/DATE>` |
| Day 0 decision | `<PASS/FAIL/EXTEND/ROLLBACK>` |
| Reason and safe evidence reference | `<SUMMARY/REFERENCE>` |

Do not record raw evidence while describing an incident. Follow the merged checklist for containment; do not disable normal gateway inspection or delete shared volumes as a first response.

## 9. Day 0 acceptance and sign-off

- [ ] All mandatory entry, installation, policy, browser, privacy, and infrastructure checks passed or have an approved documented exception.
- [ ] Raw-mode negative test returned HTTP 403 and created no accepted raw job or retained content.
- [ ] Real Chrome and Edge conversations completed both analyzers with expected positive detection and observe-only findings.
- [ ] Source content was deleted, no encrypted content remains pending, and queue/raw-pending counts are zero.
- [ ] Endpoint trust is established, heartbeat advances, policy is current, and compliance is healthy.
- [ ] Original canary, gateway, shared services, data volumes, key protection, and rollback images remain intact.
- [ ] No plaintext leakage, unauthorized endpoint scope, unexpected blocking, or production-signing claim occurred.
- [ ] Five-business-day observation owner and start date are recorded.

| Role | Decision | Name / signature | Date / safe evidence reference |
| --- | --- | --- | --- |
| Endpoint owner | `<PASS/FAIL/EXTEND/ROLLBACK>` |  |  |
| Operations | `<PASS/FAIL/EXTEND/ROLLBACK>` |  |  |
| Security/privacy | `<PASS/FAIL/EXTEND/ROLLBACK>` |  |  |

Passing Day 0 starts the observation period only. It does not authorize raw capture, blocking enforcement, mandatory SIC, production-signing claims, or fleet rollout.
