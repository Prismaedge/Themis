# Reviewed URL Classification Acceptance — 2026-12-24

## Decision

**GO for isolated acceptance only.** Production deployment, installer publication, feed-schedule changes, and policy rollout remain separate approvals.

Implementation source: `4843b11e010ee18fed9b0dfefb7b9943b6eff848` on `feat/reviewed-url-classifications`.

## Automated verification

- Management: **183 server/UI tests passed**, lint passed, production build passed.
- Exact serial CI command including TypeScript tests: **211 tests passed** after adding the required JSON import attribute to the shared catalog import.
- Browser Sensor: **91 tests passed**, unpacked build passed, installer package wiring passed for extension `lgcmhecfokmbihbepahpgjkjgdhkddfk`.
- Focused Go packages: **5/5 passed** — `internal/browserproto`, `themis`, `themis/urlfeed`, `cmd/themis`, and `cmd/themis-url-verdict`.
- Provider regressions cover additive feed conflicts, parent-domain matching, idempotent revision retry, stale/conflicting revision rejection, IP-literal rejection, and empty-snapshot revocation.
- Agent regressions cover signed revision verification, tamper rejection, legacy manifest compatibility, fresh/persisted cache invalidation, and unchanged `browser_sensor` payload behavior.

## Real loopback Management/provider acceptance

Fresh isolated Management and Go provider processes used test-only identities and databases. Endpoint lookups used an Ed25519 SIC identity for `REVIEWED-E2E`; administrative mutations used a separate test administrator token.

Passed behavior:

1. An invalid second CSV row returned HTTP 400 with row 3 diagnostics and zero partial entries.
2. Importing `https://bet.hkjc.com/zh/?private=acceptance` created one host-only pending `bet.hkjc.com` record; no raw query appeared in the record or Management store.
3. Before approval, the real SIC lookup returned `unknown`.
4. Approval published revision 1; the lookup returned `gambling`, publication `published_revision=1`, and provider source `themis-reviewed` reported version `1:f4b386c0b1d91d52` with one row.
5. The standalone signed revision payload matched `version + "\n1"`; the existing `browser_sensor` object contained no revision field.
6. Active duplicate submission was rejected without changing revision.
7. Audit contained `submitted` and `approved` actions with actor `management-admin`.
8. Management restart republished the identical revision without conflict and preserved the gambling verdict.
9. Revocation advanced to revision 2, emptied the approved snapshot, and restored `unknown`; audit recorded `revoked`.
10. During provider outage, `recovery.example` approval returned HTTP 503 while retaining approved state, revision 3, and publication status `failed`.
11. Provider restart plus manual reconciliation returned `business`, marked publication `published`, and a subsequent Management restart preserved the same verdicts.

## Isolated Docker acceptance

Build host: `tsupport@10.128.1.93`. Source archive SHA-256 `ec4b7d18a8d3679fdc50189aa5ba10638e174f782ceb138628b638c5ffd7ef64` matched on both sides. Build sentinel: `DONE_0`.

Candidate images retained for review:

- `themis-management:reviewed-urls-candidate` — `sha256:f907c2dd998c1109f92f37e672ac6af1e0bf040224e3efb2e6f24e557c0c9e6f`
- `themis-url-verdict:reviewed-urls-candidate` — `sha256:0e628eb02e295d322acecb1e0f1326c9f4e2f03eb1475aacbd6d77c4f139fd6a`

The runtime used a dedicated internal Docker network, fresh disposable volumes/directories, and a one-day test certificate generated directly on the remote host. No production certificate or private key was copied. The internal network published no host ports; API calls ran inside the isolated network.

Passed behavior:

- Management image contained the 60-entry shared `url_category_catalog.json` and served the reviewed console/API.
- Pending import returned `unknown`; approval published revision 1 and returned `gambling` through Management-to-provider HTTPS.
- Standalone signed revision and legacy `browser_sensor` compatibility checks passed.
- Management container restart reconciled idempotently; revocation advanced to revision 2 and returned `unknown`.
- Provider outage retained approved recovery state with failed publication status.
- Provider restart and manual reconciliation returned `business` at revision 3; final Management startup reconciliation preserved `business` for recovery and `unknown` for the revoked host.

## Cleanup and production preservation

- All local isolated processes were stopped.
- Both candidate containers, the dedicated network, disposable volumes/data, and the test private key were removed.
- No `themis-reviewed-*` containers remain.
- Production `themis-management-1` and `themis-url-verdict-1` were verified `running` after cleanup.
- No production policy, cache, registration, feed schedule, image tag, Compose project, volume, or container was changed.
- Generated build output, local databases, test tokens, private keys, and `.cache` evidence were not committed.

## Evidence locations

- Isolated scripts and machine results: `.cache/reviewed-url-classification-acceptance/`
- Remote build log: `/home/tsupport/sshops-reviewed-docker-build.log`
- Remote build sentinel: `/home/tsupport/sshops-reviewed-docker-build.done`
