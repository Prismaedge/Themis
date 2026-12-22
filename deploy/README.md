# Docker deployment

Themis runs five services on the private management host:

- **Themis Management**: authenticated dashboard and API on `8081`.
- **Themis central Pipelock gateway**: browser HTTP/HTTPS/WebSocket proxy on `8889`; health is internal-only.
- **Themis AI Firewall**: analyzer-only orchestration, finding correlation, and asynchronous evidence enrichment on `9091`.
- **Microsoft Presidio Analyzer**: confidence-scored PII/PHI analysis on `5003`.
- **Themis AI Guardrail**: independent semantic-challenger boundary on `9082`; the default is explicitly `shadow`/`semantic_unconfigured` until a model is configured.

Pipelock traffic mediation, provider attribution, and policy enforcement run on the server, not the Windows endpoint. AI Firewall does not repeat native Pipelock scans. It forwards the original safe provider, host, MCP method, existing findings, and policy version to analyzers. Presidio enriches individual events immediately. A bounded session coordinator then debounces traffic and sends the latest outbound prompt with response-completion metadata as one completed turn to Guardrail; generated response bodies are not sent for intent inference, and partial streaming chunks never become separate model jobs. Updates reuse the original event IDs and timestamped intent cannot overwrite declared or newer purpose. The thin endpoint package supplies tray/status controls, heartbeat, gateway proxy enrollment, and trusted-CA installation. It does not start a local Pipelock listener in gateway mode.

When `THEMIS_SEMANTIC_ENABLED=true`, an isolated Ollama container runs `qwen3:4b` with up to 16 CPU threads, an 8 GiB memory limit, one loaded model, and no public port. Guardrail sends only redacted content and bounded safe finding metadata. Structured output supplies observation-only intent, sensitive-data, possible-leakage, phishing, and instruction-boundary findings with confidence basis and policy version; weak evidence abstains and a busy model slot skips inference without delaying other events. Authenticated Management settings control temperature, seed, thinking mode, context and output limits, threads, timeout, keep-alive, content limit, and finding-confidence threshold, with restart recovery. The model has no tools, policy privileges, or ability to authorize or block traffic. Confidence is model-reported evidence strength, not a calibrated leakage probability. vLLM is not enabled on the current CPU-only host; a supported GPU host and a separately validated OpenAI-compatible adapter are required before changing the serving runtime.

For browser compatibility, WebSocket forwarding preserves the original `Origin`, browser user agent, and session cookies only for the original upstream destination. Cookie and authorization values are never included in gateway connection logs. SignalR and other chat frames remain available for content inspection and redacted Sessions export.

## Inspection scope and queue control

The default Copilot and Gemini profiles use **conversation** mode for their approved chat hosts, including Gemini's `geminiweb-pa.clients6.google.com` session backend. DeepSeek, Kimi, and Grok default to **discovery** mode: provider attribution and Shadow AI metadata remain visible without TLS content inspection. Other web traffic is also discovery-only. Change provider mode, domains, and conversation URLs in **Firewall policies → AI agent connection profiles**. Explicit conversation domains take precedence over broad bypass patterns such as `*.microsoft.com`.

URL entries guide conversation decoders; TLS inspection is enabled at host level because CONNECT does not expose a path. Authentication and Cloudflare challenge hosts remain passthrough.

Discovery metadata is sampled per provider, host, and session over two minutes. Repeated observation-only findings with the same signature coalesce over 30 seconds; unique findings, blocks, and conversations remain immediate. `THEMIS_SSRF_IP_ALLOWLIST=10.128.0.0/16` trusts only the approved corporate network instead of treating every private destination as SSRF. Streaming response snapshots remain visible in Sessions but skip expensive enrichment; prompts and final responses are analyzed normally.

If the asynchronous evidence queue reaches capacity, low-priority discovery metadata is shed with an informational log instead of a gateway error; queue-full conversation or security evidence still reports an error. The separate Docker connection log remains available for troubleshooting sampled connections. Existing offline evidence is preserved during upgrades and may take time to replay.

## Optional URL category and reputation service

The `url-verdict` profile provides a separate authenticated SQLite-backed service using UT1 and Phishing.Database. It is not started by the ordinary stack. Feed updates are disabled unless `THEMIS_URL_VERDICT_UPDATE=1` is set explicitly.

```sh
cd /home/tsupport/Themis/deploy
# Set a dedicated THEMIS_URL_VERDICT_TOKEN in .env and provision TLS files first.
docker compose --profile url-verdict up -d --build url-verdict
```

The service uses `deploy/tls/url-verdict.crt`, `url-verdict.key`, and the configured issuing CA. The default host binding is `127.0.0.1:9092`; expose it remotely only after TLS and authorization checks. UT1 uses the direct `heimdall2.ut-capitole.fr` HTTPS endpoint because redirects are not followed. UT1 data is CC BY-SA 4.0 (Université Toulouse Capitole / Fabrice Prigent); Phishing.Database is MIT. Phishing feed downloads are SHA-256 verified. A failed feed update preserves the last working transactional dataset. Up to 10,000 malformed records per UT1 or text-feed import are skipped with an aggregate log; exceeding that bound rolls back the update. URLhaus is not enabled implicitly.

For an approved offline phishing snapshot, run `themis-url-verdict import --db /data/url-verdict.db --file /snapshots/phishing.txt --name phishing-database-domains --kind domain --license 'MIT — Phishing.Database' --sha256 <published-sha256>` in the provider's secure container context with the snapshot mounted read-only. The command verifies the bytes before a transactional import and does not enable scheduled updates. Use `--kind url` for a links snapshot.

The endpoint adapter uses host-only provider requests by default. Set `url_verdict_scope=url` in the protected endpoint configuration only when exact URL IOC matching and path/query disclosure have been approved. See [Windows deployment](../docs/windows-deployment.md) for the provider contract and policy behavior.

## Start and verify

The active source directory is `/home/tsupport/Themis`:

```sh
/home/tsupport/Themis/themis-service.sh start
/home/tsupport/Themis/themis-service.sh status
curl http://127.0.0.1:8081/api/health
curl http://127.0.0.1:9091/health
cd /home/tsupport/Themis/deploy && docker compose exec -T gateway wget -q -O - http://127.0.0.1:8766/health
```

`stop`, `start`, `restart`, `status`, and `logs [lines]` are available through `themis-service.sh`. Stop/restart preserves credentials, event history, the central CA, and the offline evidence queue. Do not remove the `themis_gateway_ca` volume during an upgrade: doing so invalidates endpoint trust.

## Gateway connection logs

```sh
cd /home/tsupport/Themis/deploy
docker compose logs --tail 100 gateway
docker compose logs -f gateway
```

JSON connection events contain the timestamp, socket-derived endpoint IP, request ID, provider, hostname, transport, direction, session ID, and verdict. URL paths/query strings, cookies, authorization values, bodies, matched secrets, raw reasons/errors, and raw prompts/responses are excluded. Native Pipelock audit output is passed through the same field allowlist. Routine TLS-interception notices are suppressed; expected disconnects are informational; handshake failures and scanner categories use safe diagnostic codes. `tls_passthrough` confirms a bypassed hostname without inner HTTP logs. Docker rotation is capped at five 20 MB files.

Only private, loopback, and link-local socket peers can use the proxy; forwarding headers do not alter this check. Restrict host port `8889` to the endpoint VLAN with host/network firewall rules as well. No public proxy exposure is supported.

## Management SIC edge

Endpoint control traffic can use the optional `management-edge` container instead of connecting directly to Management or routing through the AI Firewall worker. Enable its `sic` profile after placing `management.crt` and `management.key` in `deploy/tls`:

```sh
cd /home/tsupport/Themis/deploy
docker compose --profile sic up -d --build management-edge
```

The endpoint URL becomes `https://10.128.1.93:18443/api/events`. The edge preserves signed request targets and bodies and uses HTTP only on the private Docker network. Host TCP 80/443 are not used. Set `THEMIS_EDGE_UID`/`THEMIS_EDGE_GID` to the certificate-file owner (default `1000:1000`) so a mode-`0600` private key remains protected. See [SIC and web-security controls](../docs/sic-web-security.md) before enabling the profile or mandatory SIC.

## Endpoint enrollment

For per-endpoint SIC identity, one-time activation, HTTPS/mTLS configuration, signed heartbeat/policy/evidence flows, and web-access/file rules, see [SIC and web-security controls](../docs/sic-web-security.md). Legacy shared-token enrollment below remains available during migration.

Place `Themis-Endpoint-Agent-0.1.21-Windows-x64.exe` and `Themis-Test-Code-Signing.cer` in `deploy/downloads`. Sign in to `http://10.128.1.93:8081` with username `themis` and the Management token, then use **Endpoint package**. The supplied package is test-signed; use an organization-trusted code-signing certificate for production.

The installer obtains the public central CA from authenticated `GET /api/gateway/ca`, verifies its Themis identity, installs it into the machine root store, and sets the Windows proxy to `10.128.1.93:8889`. Management remains in the proxy bypass list. The CA private key stays in the server-only `themis_gateway_ca` volume.

Existing endpoints running local Pipelock require this one-time enrollment migration. Later policy and connection-profile changes are signed by Management and hot-reloaded by the gateway. Uninstallation restores the previous proxy configuration and removes the enrolled gateway CA by thumbprint.

## Managed browser upload enforcement

Management 0.1.21 builds and signs one Chrome/Edge CRX from the production extension manifest and built files. Set `THEMIS_MANAGEMENT_PUBLIC_URL=http://10.128.1.93:8081` (or the appropriate external base URL) so the update manifest is reachable by endpoints. The Management image uses Node 26 for the pinned `crx` 6 runtime.

The Windows installer authenticates `/api/browser-sensor/metadata`, registers the exact extension origin, and writes `<id>;<manifest-url>` to Chrome and Edge `ExtensionInstallForcelist`. Browsers install on their next launch; installation never restarts an existing browser. Only `/browser-sensor/manifest.xml` and `/browser-sensor/themis-browser-sensor.crx` are public. Metadata and all other Management/download routes retain authentication.

Start with `secret-egress` in **Observe** and `inspection_failure_mode=fail_open`. Under **Firewall policies → Browser upload inspection failure mode**, select **Fail closed** only after synthetic and endpoint acceptance. Fail-open/fail-closed applies to unsupported, incomplete, paused, timed-out, or unavailable inspection under block policy; observe mode never blocks. Supported suffixes are `.doc`, `.docx`, `.xls`, `.xlsx`, `.ppt`, `.pptx`, `.pdf`, `.txt`, and `.csv`. Legacy Office requires installed Office for bounded read-only extraction. No OCR is performed.

Back up `/data/browser-sensor-private.pem` in the Management volume without exposing it. Losing that key changes the extension identity and requires a new managed rollout. Rollback removes only the matching Themis force-list/native-host values; preserve unrelated browser policies and all Management/Supabase/semantic volumes. Desktop proxy-bypass applications and kernel file-system blocking are outside this release.

## Policies and Sessions

Management policies remain observe-only until explicitly changed. Signed policies and provider bypass profiles roll out to the central gateway. Microsoft authentication hosts remain outside HTTPS interception in the Copilot profile.

**Sessions** includes only decoded, redacted conversation messages. Connection telemetry is visible in gateway logs, not inserted into chat history. Each session includes provider, endpoint, start/end/duration, message count, transport, attribution confidence, and related findings. Seed/demo records are not proof of live provider inspection; validate each provider through an enrolled Windows browser before treating its coverage as production-ready.

## Optional Supabase, Postgres, and S3 persistence

Prismaedge's reference stack combines Supabase services with MinIO/S3. Themis follows that separation: Supabase supplies Postgres, Auth, PostgREST, Storage, and Studio; MinIO supplies an S3-compatible endpoint for redacted evidence artifacts. The Management API retains its existing authentication during this migration; Supabase Auth is not yet a replacement for Themis SSO.

The default `docker compose up` path remains unchanged. First deploy the normal update to obtain streaming JSONL recovery and atomic metadata writes. Then explicitly enable the optional stack from the authenticated Windows deployment host:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\Users\tsupport\Documents\kimi\tasks\2026-11-20\01-12-26-5b132b19\remote-deploy\Enable-ThemisSupabase.ps1"
```

The enablement script preserves existing credentials, generates only missing secrets, and retrieves a protected local `themis-supabase-access.env` file. It does not print secrets or delete existing images, services, or volumes. Postgres stores event metadata and enrichment state; S3 receives only redacted event contracts. Existing JSONL evidence is migrated transactionally with a completion marker so partial imports retry without overwriting newer enrichment.

Supabase Studio is bound to `127.0.0.1:8000`. Use an SSH tunnel rather than exposing it publicly:

```powershell
ssh -i "$HOME\.ssh\themis_10_128_1_93_ed25519" -L 8000:127.0.0.1:8000 tsupport@10.128.1.93
```

Then open `http://127.0.0.1:8000` using `DASHBOARD_USERNAME` and `DASHBOARD_PASSWORD` from the access file. Do not commit the access file. Live Postgres/S3 service verification runs during enablement; existing Management evidence is not replaced with synthetic conversations.
