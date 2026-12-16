# Themis SIC and web-security controls

Themis uses a SIC-inspired trust model for endpoint-to-Management communication. It is **not Check Point SIC protocol interoperability**. The implementation follows the same operational principles: one-time activation, per-device identity, certificate-verified TLS, signed policy, periodic compliance heartbeat, and authenticated evidence upload.

## Communication architecture

| Flow | Endpoint authentication | Server authentication | Additional integrity |
| --- | --- | --- | --- |
| Endpoint enrollment | One-time activation token | HTTPS CA / public CA | Ed25519 public key pinned at enrollment |
| Signed policy download | Per-endpoint Ed25519 request signature | HTTPS CA / public CA | Existing signed policy, profile, browser, and channel-policy manifests |
| Agent update manifest/key and gateway CA | Per-endpoint Ed25519 request signature, or administrator Basic auth | HTTPS CA / public CA | Signed update manifest, SHA-256 binary digest, and pinned update public key |
| Agent binary download | Per-endpoint Ed25519 request signature, or administrator Basic auth | HTTPS CA / public CA | Exact `/downloads/agent/themis-agent.exe` path only; manifest signature and SHA-256 verification |
| Heartbeat | Per-endpoint Ed25519 request signature | HTTPS CA / public CA | Endpoint ID, policy status, compliance, timestamp, nonce, and body digest |
| Event/log upload | Per-endpoint Ed25519 request signature | HTTPS CA / public CA | Endpoint ID binding, event deduplication, timestamp, nonce, and body digest |
| Event batch upload | Same as event upload | HTTPS CA / public CA | One endpoint per batch; 1–1000 events and existing request-size limit |

Every SIC request signs `THEMIS-SIC-v1`, method, exact request target, Unix timestamp, random nonce, and SHA-256 body digest. Management allows five minutes of clock skew and retains used nonces for ten minutes. Endpoint keys can be rotated with a new one-time activation token or revoked without deleting historical evidence.

Mandatory SIC rejects bearer-only endpoint requests on policy, heartbeat, evidence, update, and agent-binary routes. Administrator Basic authentication remains available for update/download administration. Other download paths retain their existing administrator authorization. The Windows installer uses Basic authentication for administrative CA/key/metadata downloads; enrolled agents use SIC for routine signed updates.

HTTPS requires TLS 1.2 or newer. Enrolled endpoints reject non-loopback plain-HTTP Management URLs, and initial enrollment also requires HTTPS off-loopback. Optional mutual TLS can be enabled independently of Ed25519 request signing. The legacy shared Management bearer token remains accepted during migration unless `THEMIS_REQUIRE_SIC=1`.

## Management edge HTTPS (recommended)

Endpoint control traffic does not pass through the AI Firewall/analysis worker. It uses a dedicated `management-edge` container: endpoint → host TCP `18443` → edge TLS termination → Management over the private Docker network. The worker can restart without interrupting enrollment, policy, heartbeat, or evidence acceptance.

Place `management.crt` and `management.key` in `deploy/tls`, then enable the optional profile:

```sh
cd deploy
docker compose --profile sic up -d --build management-edge
```

The profile is disabled by default so deployments without certificates remain unchanged. Do not use host TCP 80 or 443 for this control channel, and do not enable direct Management TLS at the same time as edge TLS termination.

The edge runs as `THEMIS_EDGE_UID`/`THEMIS_EDGE_GID` (default `1000:1000`). Set these to the owner of `deploy/tls` so the container can traverse the mount and read the key while it remains mode `0600`. Do not make the private key world-readable.

Optional client-certificate authentication at the edge:

```sh
THEMIS_EDGE_TLS_CA_FILE=/tls/sic-ca.pem
THEMIS_EDGE_TLS_REQUIRE_CLIENT_CERT=1
```

The edge preserves the exact method, request target, SIC headers, and body. Use an organization-issued certificate whose SAN matches the Management DNS name or IP used by endpoints. The private key must never be copied into endpoint packages or committed to Git. Container health checks are loopback-only and do not replace endpoint CA verification.

Endpoint environment before enrollment or installation:

```powershell
$env:THEMIS_MANAGEMENT_CA_FILE = 'C:\ProgramData\Themis\management-ca.pem'
$env:THEMIS_MANAGEMENT_REQUIRE_HTTPS = '1'
# Optional mutual TLS:
$env:THEMIS_MANAGEMENT_CERT_FILE = 'C:\ProgramData\Themis\sic-client.crt'
$env:THEMIS_MANAGEMENT_KEY_FILE = 'C:\ProgramData\Themis\sic-client.key'
```

`THEMIS_MANAGEMENT_TLS_SERVER_NAME` can pin the expected TLS DNS name when connecting through a different address. Do not disable certificate verification.

## Endpoint activation and enrollment

Create a one-time activation through the authenticated Management API:

```sh
curl -X POST https://themis.example.com:18443/api/endpoints/activations \
  -H 'Authorization: Bearer <management-token>' \
  -H 'Content-Type: application/json' \
  -d '{"endpoint_id":"WIN11-ENDPOINT-01","expires_in_seconds":900}'
```

The activation value is returned once and expires after 60–3600 seconds. Only its SHA-256 digest is stored by Management.

Set it in the endpoint process environment, not in a script, command-line argument, or repository:

```powershell
$env:THEMIS_ACTIVATION_TOKEN = '<one-time-activation>'
& 'C:\ProgramData\Themis\themis-agent.exe' enroll `
  --management-url 'https://themis.example.com:18443/api/events'
Remove-Item Env:THEMIS_ACTIVATION_TOKEN
```

The elevated Windows installer also consumes `THEMIS_ACTIVATION_TOKEN` automatically. It stores the private identity as `C:\ProgramData\Themis\sic-identity.json`, protects it under the existing SYSTEM/Administrators ACL, and removes the activation token from its process environment. The activation token is never written to the identity file.

Only after synthetic enrollment, policy download, heartbeat, and evidence tests pass for every endpoint should Management enable:

```sh
THEMIS_REQUIRE_SIC=1
```

To revoke trust without deleting endpoint history:

```sh
curl -X POST 'https://themis.example.com:18443/api/endpoints/WIN11-ENDPOINT-01/revoke' \
  -H 'Authorization: Bearer <management-token>'
```

## Heartbeat and log cadence

Defaults are a 60-second heartbeat, a 30-second event-flush setting, and 100 events per batch. Administrators can bound these values through `GET/PATCH /api/sic/settings`:

```json
{
  "heartbeat_interval_seconds": 120,
  "event_flush_interval_seconds": 30,
  "event_batch_size": 100
}
```

Heartbeat acknowledgements return server time, active policy version, and these settings. The endpoint adopts a valid server heartbeat interval and reports `current`, `outdated`, or `failed` policy status plus compliance metadata. `THEMIS_HEARTBEAT_INTERVAL_SECONDS` can set the initial endpoint interval before the first server response.

Single-event ingestion remains available. `POST /api/events/batch` accepts `{ "events": [...] }`, requires one endpoint identity per batch, and preserves existing event-ID deduplication.

## Signed web-access and file controls

The channel-policy rule base now includes:

- `web_access`: destination and URL-pattern controls for mediated HTTP flows.
- `browser_download`: inbound mediated download and normalized endpoint download activity controls.
- `browser_upload`: existing content DLP plus optional file-extension restrictions.
- Existing clipboard, USB, file, print, desktop, HTTP, MCP, and WebSocket activity uses the same signed channel-policy decision path when submitted to the inspection boundary.

Example destination rule:

```json
{
  "name": "Block unapproved file sharing",
  "channel": "web_access",
  "enabled": true,
  "action": "block",
  "activity_actions": ["connect"],
  "destinations": ["*.file-sharing.example", "https://*.example.com/personal/*"],
  "file_extensions": []
}
```

Example file-type rule:

```json
{
  "name": "Block executable uploads",
  "channel": "browser_upload",
  "enabled": true,
  "action": "block",
  "activity_actions": ["upload"],
  "destinations": [],
  "file_extensions": [".exe", ".msi", ".scr"]
}
```

Rules evaluate in ascending `priority` order and the first match wins. Management assigns stable priorities and supports clone, move, and custom-rule deletion. Legacy manifests with all-zero priorities migrate once to the former specificity/action order and are then pinned, preserving existing exceptions. In an explicit ordered rule set, place approved Off/Allow exceptions before broader rules. `web_access` and extension-scoped rules can block without a DLP finding. Other Warn/Block rules still require a finding and any configured entity category.

Audit mode records an observation without blocking. Blocked decisions clear redacted content. File-type-only browser blocks use `policy_restricted` and do not invent sensitive-data findings.

## Browser Security scenario decision API

Authenticated local endpoint APIs provide scenario decisions for browser or mediation adapters:

- `POST /v1/web-policy/evaluate` accepts `{ "capability": "web_access|password_reuse|phishing_protection", "flow": { "url": "https://…", "destination_categories": ["gambling"] } }`.
- `web_access` supports destination, URL-pattern, and supplied risk-category rules.
- `password_reuse` evaluates password-field submission metadata. Requests containing `flow.text` or conversation turns are rejected; password content is never accepted.
- `phishing_protection` requires supplied phishing/malicious verdict metadata. No built-in reputation provider is claimed.
- More specific `off` rules represent approved password or web destinations during legacy migration; explicit ordered policies should place approved Off/Allow exceptions first.

A matching Warn decision can include a five-minute, single-use `override_token`. `POST /v1/web-policy/override` accepts the token and optional/required justification. Overrides bind to the active policy version and export only the actor, policy identity, reason code, justification SHA-256, and length. Raw justification and destination content are not logged. A policy change invalidates the pending exception.

The APIs provide decision and evidence capability. A browser adapter is still required to hold navigation or display a password-reuse prompt, and a reputation provider is required to originate phishing/malicious categories.

## Coverage and remaining phases

These controls do not claim parity with every Check Point Browser Security capability:

- Web-access enforcement applies to mediated HTTP flows or explicit endpoint activity submissions. It is not a browser-wide navigation blocker by itself.
- The current managed extension covers supported Gemini and Microsoft Copilot prompt/upload surfaces. Native all-browser download cancellation, Safe Search redirection, password-reuse detection, and zero-phishing page analysis require separate browser-policy work.
- No sandbox, threat emulation, content disarm and reconstruction, OCR, or malicious-file verdict is claimed. File-extension policy is metadata enforcement, not malware detection.
- TLS passthrough remains uninspected. Direct/unmediated applications remain outside content coverage.
- Heartbeat/event cadence settings are operational controls, not evidence that every application is mediated.

These boundaries should remain explicit in deployment acceptance and UI reporting.

## Pilot observation

Before adding another endpoint, use the [next-endpoint pilot observation checklist](next-endpoint-pilot-checklist.md). It defines entry gates, installation-time SIC enrollment, redacted-only semantic analysis, synthetic Chrome and Edge validation, five business days of observation, stop/rollback triggers, and sign-off criteria. Raw capture, blocking enforcement, mandatory SIC, and fleet rollout require separate approvals.
