<div align="center">
  <img src="docs/assets/themis-logo.png" alt="Themis logo" width="96" />
  <h1>Themis</h1>
</div>

Themis is a Windows 11-first AI endpoint security foundation. It inspects **mediated** HTTP, MCP, and WebSocket content for secret leakage, prompt injection, and MCP tool poisoning; attributes traffic to common AI providers; and exports privacy-safe evidence to an AI Firewall or the included management console.

## Included

- A single Go inspection boundary, `themis.Engine.Inspect`, covering validation, provider/process attribution, Pipelock detection, bounded WebSocket session context, external analyzers, redaction, verdict composition, and evidence delivery.
- Pipelock HTTP/WebSocket and MCP mediation commands, plus signed community and healthcare/PHI rule bundles.
- Gemini, Microsoft Copilot, DeepSeek, Kimi, OpenAI, and Anthropic host/process attribution. Browser and installed-application attribution depends on the destination and peer evidence supplied to the agent.
- Optional Microsoft Presidio PII analysis and local offset-based redaction.
- An AI Guardrail verdict adapter and HTTP evidence adapters for AI Firewall and Themis Management.
- A local management console with Shadow AI, throughput, incidents, endpoint coverage, firewall/DLP policy settings, and provider-filtered conversation history/export.
- Windows 11 build and startup-task installation scripts.

## Repository layout

| Path | Purpose |
| --- | --- |
| `agent/themis` | Deep inspection module and boundary tests |
| `agent/cmd/themis` | Windows agent CLI and local HTTP API |
| `agent/internal` | Apache-2.0 Pipelock core |
| `agent/configs` | Pipelock policy presets |
| `rules/published` | Signed Pipelock rule bundles |
| `management` | React console and local Node.js API |
| `scripts` | Windows installation and startup scripts |
| `docs` | Architecture, API, deployment, and rulebase evaluation |

## Build the Windows agent

Requires Go 1.26 or newer on Windows 11.

```powershell
cd agent
go test ./themis
go build -o themis-agent.exe ./cmd/themis
.\themis-agent.exe version
```

Run the unified local inspection API:

```powershell
.\themis-agent.exe serve --listen 127.0.0.1:8765 --rules ..\rules\published
```

For the Windows tray icon and the same local API, use `tray` instead of `serve`:

```powershell
.\themis-agent.exe tray --listen 127.0.0.1:8765 --rules ..\rules\published --management-url http://127.0.0.1:8787/api/events
```

The tray menu shows the agent version, running/paused status, live Themis Management connectivity, and canonical policy hash. **Pause inspection** returns HTTP 503 for new inspection requests; it does not stop or reconfigure a separately running Pipelock proxy. **Resume inspection** restores the API, and **Quit Themis** stops the API and removes the icon.

Inspect one synthetic outbound flow:

```powershell
'{"id":"demo-1","transport":"http","direction":"outbound","url":"https://api.deepseek.com/v1/chat/completions","text":"Synthetic credential AKIAIOSFODNN7EXAMPLE","peer":{"process_name":"deepseek.exe"}}' | .\themis-agent.exe inspect
```

The expected verdict is `block`; the response and exported evidence do not contain the matched credential.

### Optional analyzers and evidence destinations

```powershell
$env:THEMIS_API_TOKEN = "replace-with-a-local-api-token"
$env:THEMIS_MANAGEMENT_TOKEN = "replace-if-the-ingestion-endpoint-requires-auth"
.\themis-agent.exe serve `
  --listen 127.0.0.1:8765 `
  --rules ..\rules\published `
  --presidio-url http://127.0.0.1:5002 `
  --guardrail-url http://127.0.0.1:9080/evaluate `
  --firewall-url http://127.0.0.1:9090/events `
  --management-url http://127.0.0.1:8787/api/events `
  --approved-providers "Gemini,Microsoft Copilot"
```

Presidio and AI Guardrail receive submitted flow text for analysis. Run Presidio locally when content must remain on the endpoint. External analyzer failures are fail-open with a warning finding by default; use `--fail-closed` when policy requires blocking on analyzer failure.

## Run Themis Management

Requires Node.js 22 or newer.

```powershell
cd management
npm ci
npm run dev -- --host 127.0.0.1 --port 3000
```

Open `http://127.0.0.1:3000`. The API listens on `127.0.0.1:8787` and stores data in `management/data/store.json`. The initial dashboard uses synthetic demonstration events; live agent events are appended through `POST /api/events`.

```powershell
npm run lint
npm run build
```

For production-style local serving, set `THEMIS_MANAGEMENT_TOKEN` and run `npm run server` after the build. The server then protects the UI and API with Bearer authentication or browser Basic authentication (username `themis`); `/api/health` remains public.

## Docker deployment

`deploy/compose.yaml` builds Themis Management on port `8080` and the AI Firewall inspection gateway on port `9090`. Copy `deploy/.env.example` to `deploy/.env`, replace both tokens with independent random values, then run:

```sh
cd deploy
docker compose up -d --build
```

See [Docker deployment](deploy/README.md) for authentication, endpoint configuration, and network-security requirements.

## Coverage boundary

Themis can inspect only traffic submitted to its inspection API or handled by a configured Pipelock mediation path. This repository does **not** automatically intercept all Windows applications, bypass TLS, inspect process memory, or claim coverage for direct/unmediated connections. TLS passthrough is not content inspection.

The unified `serve` API and Pipelock browser mediator export supported capture decisions through Themis Engine without rescanning them. Setup enables loopback TLS browser mediation by default; `-DisableBrowserMediation` selects API-only mode. Console policy changes currently persist in the management store; signed policy compilation and endpoint rollout remain implementation work. The Docker deployment provides token authentication but not tenant isolation, high availability, or TLS termination.

See [Windows deployment](docs/windows-deployment.md), [architecture](docs/architecture.md), [API](docs/api.md), [observability contracts and rollout](docs/observability.md), and the [rulebase/Guardrail/Presidio evaluation](docs/rulebase-evaluation.md).

For controlled endpoint expansion, use the [next-endpoint pilot observation checklist](docs/next-endpoint-pilot-checklist.md). It covers installation-time SIC enrollment, redacted-only semantic analysis, synthetic browser validation, daily observation, rollback triggers, and pilot sign-off.

## License and provenance

The extracted Pipelock core and published rules are Apache-2.0. The ELv2 `enterprise/` tree and enterprise build-tagged files were deliberately excluded. See `LICENSE`, `NOTICE`, `agent/LICENSE`, and `rules/LICENSE`.
