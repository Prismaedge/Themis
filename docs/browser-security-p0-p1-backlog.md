# Themis Browser Security P0/P1 implementation backlog

## Purpose and guardrails

This backlog prioritizes the gaps identified against the 86-page Check Point Browser Security Administration Guide and the current modified Themis worktree.

Every work item must preserve these invariants:

1. No console label may claim coverage without a working enforcement and evidence path.
2. Mediated, endpoint-submitted, browser-extension, and uninspected traffic remain distinguishable.
3. Raw passwords, activation tokens, matched secrets, and private keys are never logged or exported.
4. Policy changes remain signed, validated before activation, versioned, and rollback-safe.
5. Ask/override evidence retains justification hashes rather than raw justification by default.
6. Existing bearer-token deployments migrate without downtime before mandatory SIC is enabled.

Status terms used below:

- **Done**: the complete acceptance criterion is demonstrated on the stated platform.
- **Integrated**: the feature is available to a supported adapter and covered by end-to-end tests.
- **Decision-only**: an API can evaluate supplied metadata but no source adapter exists. Decision-only is never sufficient to close a P0 browser scenario.

---

# P0 communication topology constraints

## Endpoint-to-Management routing

The endpoint agent must **not** route control-plane communication through the AI Firewall/analysis worker. That worker has a different trust boundary, scaling profile, and failure domain. Routing enrollment, policy, heartbeat, or logs through it would create avoidable circular dependencies and could make a worker outage look like a Management outage.

Use this topology instead:

```text
Endpoint agent
  └─ HTTPS SIC, host TCP 18443 (selected for the optional management-edge profile; verify availability before deployment)
      └─ Dedicated management-edge ingress container
          └─ Management API on the private Docker network

Endpoint mediated web traffic
  └─ Central Gateway on its existing separate proxy port

Management
  └─ Asynchronous analysis/enrichment through AI Firewall or worker services
```

- Do not expose Themis endpoint communication on host TCP 80 or 443.
- `18443` is the selected endpoint SIC port. The optional `management-edge` implementation is available through the `sic` Compose profile, but it is not enabled until that profile is started and host-port availability is verified.
- The administrative UI may retain its separate non-80/443 port.
- Management and worker containers must not need direct public exposure.
- A dedicated stateless reverse proxy is acceptable only when it is deployed as **management-edge**, not as the AI analysis worker.
- The ingress must preserve the request method, path, query, and exact body so SIC signatures remain valid. It must not rewrite JSON or inject fields into signed requests.
- TLS termination may occur at management-edge with HTTP only on the isolated Docker network. If end-to-end TLS to Management is required, use an L4/TCP proxy instead.
- Policy downloads, heartbeat, enrollment, and event ingestion must remain available during AI Firewall/worker restart.
- High-volume evidence processing may be moved to a dedicated ingestion service later, using the same SIC identity and custom-port policy; it still must not create a control-plane dependency on the analysis worker.

**Acceptance criteria**

- No Themis endpoint control listener uses host TCP 80 or 443.
- Worker restart does not interrupt enrollment, signed policy download, heartbeat, or Management event acceptance.
- Signed requests verify unchanged through management-edge, including encoded paths and queries.
- Endpoint package, gateway proxy, administrative UI, and SIC ports are documented separately and covered by deployment smoke tests.

**Staging evidence (10.128.1.93):** An isolated `themis-edge-staging` image and container were built without changing the live Compose project. TLS 1.2 and 1.3 health checks returned HTTP 200, authenticated signed-policy retrieval returned HTTP 200, and an invalid signed heartbeat returned HTTP 401. The staging listener was then stopped, host port 18443 was verified closed, and live Management remained healthy. Production endpoint migration and worker-restart acceptance remain open.

---

# P0 — Production truth and real scenario enforcement

## P0.1 Establish a stable, guide-compatible policy contract

**Priority:** Highest; other policy work depends on this decision.

**Scope**

- Choose and document either ordered first-match semantics or an intentional Themis-specific model. For Check Point behavioral alignment, implement per-capability ordered rule lists with stable priorities.
- Add rule comments, per-rule logging enable/disable, and explicit Allow/Off, Block, Ask/Warn, Detect/Observe, Prevent, and Redact semantics.
- Separate Access Control, Secure Browsing, and DLP policy versions in signed manifests and endpoint heartbeats.
- Add clone, reorder, and safe delete operations with reference checks.
- Migrate existing specificity-scored rules deterministically without silently changing their effective outcome.

**Dependencies:** None.

**Current worktree progress:** Explicit-priority first-match execution, all-zero legacy specificity migration, stable Management priorities, and clone/move/custom-delete APIs are implemented with tests. Per-rule logging, comments, separate Access/Secure/DLP versions, full operator reorder UI, and end-to-end migration acceptance remain open.

**Acceptance criteria**

- Rule A above Rule B produces the documented first-match result; moving B above A changes the result after signed rollout.
- Exact destination Off/Allow exceptions continue to work after migration.
- Disabled logging suppresses only rule-generated event display, not enforcement or security-critical audit failures.
- Access, Secure Browsing, and DLP versions are reported independently by every endpoint.
- Invalid manifests leave the previous policy active; rollback restores the prior rule order and versions.
- Existing signed-policy, browser upload, and web-policy API tests pass with the migrated contract.

## P0.2 Implement real browser navigation mediation and Ask Before Access

**Scope**

- Build a Chrome/Edge navigation adapter that evaluates destinations before protected access and enforces the local `/v1/web-policy/evaluate` contract.
- Add browser UI for Block, Ask, cancellation, justification, timeout, unavailable agent, and expired exception.
- Use the existing single-use, five-minute, policy-bound override token for approved exceptions.
- Emit separate events for Ask shown, canceled without justification, override accepted, override expired, and Block enforced.
- Preserve an explicit fail-open/fail-closed setting for inspection failure.

**Dependencies:** P0.1; existing web-policy decision/override APIs.

**Acceptance criteria**

- A restricted file-sharing destination is held before page content is usable.
- Ask with valid justification grants only the approved destination and expires; it does not create a global allow rule.
- Closing Ask without justification leaves access denied and the event action as Ask.
- Block prevents navigation in balanced/strict mode; audit records without blocking.
- A policy change invalidates an earlier pending exception.
- Agent timeout follows the configured failure mode and produces an incomplete-inspection event.
- Tests cover subdomains, related URLs, redirects, tabs, browser restart, and native-host disconnect.

## P0.3 Integrate verified destination categories and phishing verdicts

**Scope**

- Define a verdict-provider contract with source, signed/pinned identity, category taxonomy, confidence, observed-at, and expiry.
- Integrate an initial approved category/reputation provider or a locally administered signed verdict feed.
- Add bounded caching, offline behavior, stale-verdict handling, and failure policy.
- Feed Access Control categories and Secure Browsing phishing/malicious decisions without conflating the two.

**Dependencies:** P0.1; provider selection and trust configuration.

**Acceptance criteria**

- Gambling/unknown categories block only when the matching signed rule and valid category evidence exist.
- A phishing verdict triggers Prevent in real time; an ordinary URL block is never reported as phishing detection.
- No verdict produces no phishing finding unless an explicit unknown-category access rule applies.
- Expired or unverifiable verdicts cannot silently authorize Prevent; behavior follows the documented failure mode.
- Verdict source, age, and evidence basis appear in redacted event details without exposing credentials.
- Load tests establish cache limits and acceptable navigation latency.

## P0.4 Implement a safe password-reuse sensor and verifier

**Scope**

- Add password-field submission metadata capture for supported Chrome/Edge destinations.
- Keep approved/protected domains and exclusions in signed policy.
- Define actual corporate-password verification before claiming reuse. A password-field event alone is only password-entry evidence.
- If actual reuse verification is deployed, use endpoint-local enrollment/verifier material designed so raw passwords and reusable unsalted hashes never leave the endpoint.
- Connect Ask/Block/Detect decisions and controlled overrides to the browser UI.

**Dependencies:** P0.1 and P0.2; security review of the verifier design.

**Acceptance criteria**

- No password value, password field value, or reusable plaintext-equivalent verifier appears in native messages, logs, Management events, or crash dumps.
- Approved domains bypass reuse enforcement as configured.
- A verified corporate-password reuse on an unapproved site triggers Ask/Prevent as configured.
- A generic password-field submission is labeled password entry when corporate reuse cannot be verified.
- Canceling Ask prevents submission and leaves an Ask event; accepted overrides follow policy expiry and justification rules.
- Tests cover password managers, autofill, pasted passwords, hidden fields, iframes, and form replacement.

## P0.5 Complete DLP action semantics and browser event coverage

**Scope**

- Align Allow, Detect, Ask, Block, Prevent, and Redact behavior with data-type requirements.
- Add unconditional event/source/destination Block without requiring a content finding.
- Require protected-data detection for Prevent and Ask where the policy contract requires it.
- Expand supported browser events beyond the current Gemini/Copilot prompt/upload surfaces: paste, copy, download, and additional approved GenAI applications.
- Make redaction support explicit per data type and event; never claim file redaction when only metadata enforcement exists.

**Dependencies:** P0.1 and P0.2.

**Acceptance criteria**

- An unconditional Block rule stops a matching upload/download without requiring a data type.
- Prevent stops only when protected data is detected; Detect allows and logs.
- Ask requires confirmation/justification and preserves cancellation behavior.
- Redact removes only supported sensitive spans and documents unsupported types.
- Paste, copy, upload, download, and prompt tests identify event, source, destination, rule, data type, and outcome.
- Current malformed-PII matrix, browser upload override tests, and Presidio tests remain green.

## P0.6 Prove SIC on real Windows endpoints and finish client batching

**Scope**

- Execute fresh install, upgrade, re-enrollment, rotation, revocation, uninstall, and rollback on Windows 11.
- Validate HTTPS CA pinning, TLS 1.2/1.3, optional mTLS, clock skew, offline recovery, and Management restart.
- Make the evidence client consume server flush interval and batch-size settings while preserving queue order and deduplication.
- Protect identity files through upgrade and uninstall according to an explicit retain/remove policy.

**Dependencies:** Current SIC implementation; P0.1 for separate policy-version reporting.

**Acceptance criteria**

- A fresh Windows endpoint enrolls using a one-time activation token and downloads signed policy over HTTPS.
- Activation reuse, wrong CA, revoked identity, excessive clock skew, and replay are rejected.
- Heartbeats report independent policy versions and accurate policy-state compliance.
- Batched events preserve event-ID deduplication, bounded memory, offline ordering, and endpoint identity after restart.
- Mandatory SIC is enabled only after every test endpoint succeeds; legacy fallback can be restored during rollback.
- Setup and launcher logs contain no activation token, private key, client secret, or matched content.

## P0.7 Release gate: CI, staging, security review, and truthful coverage

**Scope**

- Commit only after the relevant P0 acceptance tests pass.
- Run full CI and deployment smoke tests in staging before production rollout.
- Perform threat-model review of native messaging, local API tokens, override tokens, verdict trust, and installer ACLs.
- Reconcile console labels, documentation, and health fields with measured coverage.

**Acceptance criteria**

- CI includes the new Go, Management, browser-extension, and scenario suites.
- Staging demonstrates all six scenarios with real endpoint evidence rather than seeded events.
- No unsupported capability is labeled Active in the console.
- Rollback preserves policy, evidence, endpoint trust, and prior browser configuration.
- Production release notes explicitly list supported browsers, hosts, adapters, verdict providers, and uninspected paths.

---

# P1 — Enterprise console and policy parity

## P1.1 Add reusable Internal Assets, Managed Applications, and File Profiles

**Scope**

- Implement signed reusable objects with CRUD, validation, reference counts, and safe deletion.
- Internal Assets: domains, URLs, IPs, subdomain behavior, comments, and policy references.
- Managed Applications: organization identifiers plus custom AI apps with main/related URLs.
- File Profiles: file-type rules and explicit inspection/failure behavior; do not expose emulation settings until an emulation backend exists.

**Acceptance criteria**

- Editing an object updates every referencing signed policy without rewriting rule identity.
- Deletion shows affected policies and cannot leave an unnoticed enforce-everything rule.
- Custom app main/related URLs produce the same decision in Access Control and DLP.
- File profiles are reusable and versioned; unsupported emulation fields remain unavailable.

## P1.2 Complete policy operations, event filtering, and detailed evidence

**Scope**

- Add clone above/below, move, delete, comments, and per-rule logging to all policy pages.
- Add event filters for capability, event type, action, user, resource, description, rule, data type, and time.
- Expand detail views with application, browser, OS/client version, IP where authorized, override state, and evidence basis.

**Acceptance criteria**

- Every documented filter composes correctly with time range and search.
- Event details identify the responsible rule and policy version without exposing matched content.
- Ask shown/canceled/accepted and expired states are distinguishable.
- Pagination and filtering remain correct after Management restart and event enrichment.

## P1.3 Add Virtual Groups, IdP synchronization, and RBAC

**Scope**

- Implement reusable user-only virtual groups and reference-aware deletion.
- Integrate an initial IdP for users/groups used by policy sources.
- Add administrator and read-only roles; separate user administration permission from policy administration.

**Acceptance criteria**

- Group changes apply to all referencing policies after signed rollout.
- Empty-source rules cannot silently apply to the entire organization.
- IdP group changes reconcile without duplicating users or deleting historical evidence.
- Read-only users cannot mutate policy, endpoint trust, enrollment, or incident state.

## P1.4 Implement third-party extension inventory and enforcement

**Scope**

- Discover extension ID, browser/profile, store, version, permissions, enabled state, and device/user ownership.
- Add inventory search, details, events, permission summaries, and installation trends.
- Enforce signed Allow/Disable rules by supported target attributes.

**Acceptance criteria**

- Disabling turns off but does not uninstall the extension; Allow creates a scoped exception.
- Themis’s own required extension cannot be accidentally disabled without an explicit break-glass control.
- Inventory deduplicates browser profiles correctly and preserves install/update/enable/disable history.
- Store rating/global-install fields are optional and marked unavailable without a store metadata provider.

## P1.5 Add Microsoft Purview labels and a central Data Types Manager

**Scope**

- Manage custom data types, groups, detection methods, and policy references centrally.
- Add Purview label name/UUID mapping and assignment to signed DLP rules.
- Define supported metadata extraction and redaction behavior per file type.

**Acceptance criteria**

- Label/data-type edits propagate to every referencing policy with versioned rollback.
- Synthetic labeled documents produce the expected finding without exporting label content or document body.
- Unsupported detection methods are not selectable and cannot produce empty no-op rules.

## P1.6 Integrate file emulation/CDR only with a real inspection backend

**Scope**

- Select and trust a sandbox/emulation or extraction provider.
- Implement background/wait modes, size limits, unsupported files, failure behavior, and TEX events.

**Acceptance criteria**

- Malicious/synthetic test artifacts follow Prevent/Inform User behavior without executing on the endpoint.
- Timeout, encrypted file, oversized file, and provider outage follow configured Open/Close behavior.
- File-extension-only decisions remain labeled metadata enforcement, never malware detection.

## P1.7 Add migration, MDM, and platform coverage

**Scope**

- Import supported Classic/Endpoint threat-prevention rules and exclusions without overwriting existing policy.
- Add prioritized MDM deployment/synchronization connectors.
- Expand browser/OS support only with platform-specific acceptance tests.

**Acceptance criteria**

- Migration is additive, reports imported counts, and requires explicit user/group assignment.
- Each MDM connector uses least-privilege credentials and preserves device/user mapping after restart.
- A platform is marked supported only after installation, policy, browser, heartbeat, upgrade, and uninstall tests pass there.

---

# Recommended delivery sequence

1. **Foundation release:** P0.1 and P0.6, followed by the SIC/policy migration gate in P0.7.
2. **Real browser scenarios:** P0.2, P0.3, P0.4, and P0.5; finish with the scenario acceptance gate in P0.7.
3. **Enterprise objects and evidence:** P1.1 and P1.2.
4. **Identity and extension governance:** P1.3 and P1.4.
5. **Advanced content and ecosystem:** P1.5 through P1.7, selected by actual deployment requirements.

## Global definition of done

No item is complete until it has:

- Unit and integration tests, including negative and tamper cases.
- At least one real supported browser/endpoint acceptance path where applicable.
- Signed migration and rollback verification.
- Bounded resource usage and restart recovery.
- Privacy-safe evidence and no secret-bearing logs.
- Updated console coverage, deployment documentation, and operator troubleshooting guidance.
