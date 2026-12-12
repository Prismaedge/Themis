# Themis contributor guide

## Project overview

Themis is a Windows 11-first AI endpoint security foundation. It inspects **mediated** HTTP, Model Context Protocol (MCP), and WebSocket traffic for secret leakage, prompt injection, MCP tool poisoning, and PII. It attributes traffic to AI providers, composes `allow`, `block`, or `redact` decisions, and exports privacy-conscious evidence to Themis Management or an AI Firewall.

The repository contains three main implementations:

- A Go 1.26 agent and inspection engine, including an extracted Apache-2.0 Pipelock core.
- A React 19, TypeScript, Vite, and Tailwind CSS management UI, served with a dependency-light Node.js API.
- Docker, Windows installer, and PowerShell deployment automation.

Themis does not automatically intercept every application, bypass TLS, or inspect direct/unmediated connections. Do not describe TLS passthrough as content inspection. Coverage claims must be limited to flows submitted to the inspection API or handled by a configured mediation path.

## Key files and repository layout

| Path | Purpose |
| --- | --- |
| `go.work`, `agent/go.mod`, `agent/go.sum` | Go workspace and the single `github.com/Prismaedge/Themis/agent` module; both require Go 1.26. |
| `agent/themis/` | Public Themis inspection boundary, provider attribution, external analyzers, evidence sinks, mediation observer, and offline evidence queue. |
| `agent/cmd/themis/` | Main agent executable: local API, Windows tray, browser mediation, heartbeat, signed policy/update handling, and Pipelock command delegation. |
| `agent/cmd/themis-guardrail/` | Standalone authenticated Guardrail evaluation and metrics service. |
| `agent/cmd/pipelock/` | Extracted Pipelock CLI entry point. |
| `agent/internal/` | Large Pipelock core. Important areas include `proxy`, `scanner`, `mcp`, `capture`, `config`, `rules`, `contract`, `signing`, `receipt`, `evidence`, and `cli`. Go `internal` import rules apply. |
| `agent/configs/` | Embedded YAML policy presets, including `audit`, `balanced`, and `strict`. |
| `agent/schemas/` | JSON schemas for agent and fleet receipts. |
| `rules/published/` | Versioned Pipelock rule bundles with detached signatures and lock files. |
| `rules/compatibility/` | Rule-format schema and compatibility contract with pinned bundle/schema digests. |
| `management/package.json`, `management/package-lock.json` | npm scripts and locked front-end/toolchain dependencies. |
| `management/src/` | React UI. `App.tsx` owns navigation and data flow, `views.tsx` implements the main views, `api.ts` wraps fetch calls, and `types.ts` mirrors event contracts. |
| `management/src/components/ui/` | shadcn/Radix-style UI primitives; this directory is excluded from ESLint. |
| `management/server/` | Plain Node `.mjs` HTTP server, JSON persistence, conversation import, policy/update signing, and Node integration tests. |
| `management/tools/` | Standard-library Python utility and tests for redacted Gemini HAR conversation imports. |
| `deploy/` | Four-service Compose deployment, Dockerfiles, environment template, and service helper. |
| `scripts/`, `installer/` | Windows installation, startup, uninstall, signing, and Inno Setup installer build. |
| `docs/` | Architecture, API, Windows deployment, and detection/rulebase notes. |
| `.github/workflows/ci.yml` | Authoritative CI checks for the agent and Management. |

There is no Python package manifest or Python runtime dependency in the main agent or Management server. The Python HAR utility is auxiliary and uses only the standard library.

## Runtime architecture

### Inspection engine

`agent/themis/types.go` defines the shared `Flow`, `Decision`, `Event`, `Finding`, `Analyzer`, and `EvidenceSink` contracts. `agent/themis/engine.go` is the central boundary:

1. `Engine.Inspect` validates a mediated flow and establishes flow/session identity and provider attribution.
2. It scans the destination URL and then protocol-aware HTTP, MCP, or WebSocket content with Pipelock.
3. Bounded per-session WebSocket context detects patterns split across text frames.
4. Configured external analyzers run if no earlier layer has blocked the flow.
5. Themis applies redaction offsets locally, deduplicates findings, and composes the final verdict.
6. Evidence is sent to configured sinks; failed deliveries can use the bounded persistent queue in `agent/themis/queue.go`.

`Engine.ExportMediated` exports decisions already produced by Pipelock mediation without rescanning them. `MediationObserver` in `agent/themis/mediation.go` converts capture records to Themis evidence and deliberately avoids copying raw wire content into ordinary findings.

Provider/process catalog entries live in `agent/themis/catalog.go`; current providers are Gemini, Microsoft Copilot, DeepSeek, Grok, Kimi, OpenAI, and Anthropic. Unknown destinations remain `Unclassified`. Combined process and destination evidence receives higher confidence than either signal alone.

External integrations in `agent/themis/adapters.go` are:

- Microsoft Presidio `POST /analyze`, returning PII offsets for local redaction.
- A generic AI Guardrail evaluation endpoint returning an action and findings.
- HTTP evidence sinks for AI Firewall and Themis Management.

Presidio and Guardrail receive submitted flow text. Analyzer failures are fail-open with a warning by default; `--fail-closed` turns analyzer failure into a block. Audit mode is observe-only.

### Agent executables and APIs

`agent/cmd/themis/main.go` provides:

- `inspect`: read one `Flow` JSON object from standard input.
- `serve`: run the local inspection API, normally on `127.0.0.1:8765`.
- `tray`: run the same API with Windows tray pause/resume/quit controls.
- `run`, `mcp`, and `tls`: delegate to Pipelock mediation/TLS commands.
- `version`: print the agent version.

The API exposes unauthenticated `GET /health` and `POST /v1/inspect`. Set `THEMIS_API_TOKEN` to require Bearer authentication for inspection. Inspection bodies are limited to 1 MiB and unknown JSON fields are rejected. A paused tray returns HTTP 503 with code `agent_paused`; it does not silently allow traffic.

The agent can send events and heartbeats to Management. Current Windows deployment also supports pinned-key Ed25519 agent updates and signed console-policy rollout; do not rely on older documentation passages that describe these as entirely unimplemented.

### Management

`management/dev.mjs` starts both the Node API and Vite. The API defaults to `127.0.0.1:8787`; Vite defaults to port `3000` and proxies `/api` to the API.

The server uses Node built-ins rather than Express or another web framework. It derives metrics, incidents, conversations, and behavior analytics from events and persists state to `management/data/store.json` by default. First run seeds synthetic demonstration data. `THEMIS_DATA_DIR` changes the storage location. The server also provides signed policy manifests, signed agent update manifests, endpoint package downloads, and redacted offline conversation import.

When `THEMIS_MANAGEMENT_TOKEN` is set, Management protects the UI and non-health endpoints with Bearer authentication or browser Basic authentication (username `themis`). `GET /api/health` remains public. The event ingestion endpoint is `POST /api/events`; the endpoint heartbeat endpoint is `POST /api/endpoints/heartbeat`.

The UI uses React hooks, React Router's browser wrapper, Radix/shadcn-style components, Lucide icons, Recharts, and Tailwind utility classes. `npm run server` serves the built `dist/` UI and API from the Node process.

### Docker runtime

`deploy/compose.yaml` starts four services:

| Service | Host port | Container purpose |
| --- | --- | --- |
| Management | `8080` | Built UI and API on container port `8787`; state in the `themis_management_data` volume. |
| Firewall/agent | `9090` | Inspection API on container port `8765`; sends evidence to Management over the Compose network. |
| Presidio Analyzer | `5002` | Microsoft PII analyzer on container port `3000`. |
| Guardrail | `9081` | Themis Guardrail on container port `9080`. |

Images run as non-root with all Linux capabilities dropped, read-only root filesystems, and `no-new-privileges`. The firewall and Guardrail copy signed rules into writable temporary directories because rule freshness state is written beside active rules. Compose starts the analyzer services, but the firewall's default command only configures its Management evidence sink; analyzer URLs must be explicitly wired when customizing agent invocation.

This is a single-store deployment, not a multi-tenant or highly available control plane. It does not provide TLS termination or automatic interception of unmediated endpoint traffic.

## Build, run, and test commands

### Agent

Use Go 1.26 or newer. CI builds and tests on Windows. From `agent/`:

```powershell
go test -count=1 ./themis ./cmd/themis
go build -o themis-agent.exe ./cmd/themis
.\themis-agent.exe version
```

Build the standalone Guardrail service with:

```powershell
go build -o themis-guardrail.exe ./cmd/themis-guardrail
```

Run the local API from `agent/` after building:

```powershell
.\themis-agent.exe serve --listen 127.0.0.1:8765 --rules ..\rules\published
```

Use `tray` instead of `serve` for the Windows tray. Use `--management-url http://127.0.0.1:8787/api/events` to export evidence. Optional flags include `--presidio-url`, `--guardrail-url`, `--firewall-url`, `--approved-providers`, `--fail-closed`, and `--include-redacted-content`.

The focused `./themis ./cmd/themis` tests are the CI gate. The extracted Pipelock core has extensive additional colocated tests; run `go test ./...` for broad Go changes when time and platform support allow. Windows-specific behavior must still be checked on Windows.

### Management

Use Node.js 22 or newer and the committed npm lockfile. From `management/`:

```powershell
npm ci
npm run dev -- --host 127.0.0.1 --port 3000
npm run lint
npm run build
```

For production-style local serving, build first and then run:

```powershell
npm run server
```

There is no `npm test` script and no front-end unit-test framework. Run the existing Node API integration test directly:

```powershell
node --test server/conversation_import.test.mjs
```

The test starts a real server on loopback port `18787`, so that port must be free when running it.

Run the auxiliary Python HAR utility tests from `management/tools/`:

```sh
python3 -m unittest -v test_gemini_har.py
```

### Continuous integration

`.github/workflows/ci.yml` has three jobs:

- `agent` on `windows-latest`: `go test -count=1 ./themis ./cmd/themis`, build `themis-agent.exe`, and run `version`.
- `management` on `ubuntu-latest` with Node 22: `npm ci`, `npm run lint`, and `npm run build`.
- `observability` on `ubuntu-latest` with Node 22: `npm ci` and `npm run validate` for the event, activity, metric, and alert contracts.

The standalone Node and Python tests are useful additional checks but are not currently CI steps. CI does not run the entire Pipelock `go test ./...` suite or build the Compose deployment.

## Code style and change conventions

### Go

- Follow standard Go formatting with `gofmt` and the existing package structure.
- Keep Themis-specific public contracts in `agent/themis`; Pipelock implementation packages remain under `agent/internal`.
- Preserve existing copyright and SPDX headers and Apache-2.0 provenance. Do not reintroduce the deliberately excluded ELv2 enterprise tree or enterprise build-tagged files.
- Tests use the standard `testing` package in colocated `*_test.go` files, table-driven cases, `httptest`, and test cleanup helpers. Add regression tests near the changed package.
- Keep detection, redaction, verdict composition, and evidence privacy behind `Engine.Inspect`; do not duplicate scanner/session logic across callers.

### TypeScript, React, and Node

- TypeScript is strict, with unused locals/parameters rejected and `erasableSyntaxOnly` enabled. The build runs `tsc -b` before Vite.
- Use the `@/` alias for `management/src` imports. Use ES modules and the existing React function-component/hooks style.
- Match the prevailing single-quote, no-semicolon style in application and server source. No separate formatter is configured.
- Use existing Tailwind classes and UI primitives rather than introducing another component or styling system.
- `npm run lint` covers TypeScript/TSX and ignores `dist` and `src/components/ui/**`; it does not replace testing the `.mjs` server.
- The server deliberately uses built-in Node APIs and a serialized JSON write chain. Preserve request size limits, authentication checks, path containment, and write ordering when changing it.
- Event JSON contracts are mirrored in `agent/themis/types.go`, `management/src/types.ts`, server validation/derivation code, and `docs/api.md`. Update every affected layer together.

### Rules and configuration

- Built-in policy presets are embedded from `agent/configs/*.yaml` by `configs/embed.go`.
- Published bundles contain `bundle.yaml`, `bundle.yaml.sig`, and `bundle.lock`. Do not treat a YAML-only edit as a valid bundle update: preserve the established signing, lock, version, and rollback process, and update compatibility digests when the format or published bundle changes.
- Invalid signed-rule loading fails engine startup rather than silently weakening policy. Preserve that behavior.
- Keep fixtures and golden files under the existing package `testdata` or rule compatibility locations.

Some historical sections of `docs/architecture.md` and `docs/rulebase-evaluation.md` predate current mediation observation and signed policy rollout. Cross-check behavior against current source, the root `README.md`, and `docs/windows-deployment.md` before changing integration claims.

## Security and privacy requirements

- Never log or export matched secrets, raw prompts, tool arguments, cookies, authorization headers, private keys, or adapter response bodies. Findings should contain metadata and safe descriptions, not matched values.
- Blocked decisions clear `RedactedText`. Exported `Event.Decision.RedactedText` is always empty. Top-level `Event.RedactedText` is included only when redacted-content export is explicitly enabled.
- The Windows installation script enables redacted conversation export by default; `-DisableConversationContent` selects metadata-only evidence. Account for this installer default when changing privacy behavior.
- Offline evidence queues are JSONL files with a 250 MiB per-destination limit and 0600 creation/write modes. `THEMIS_DISABLE_QUEUE=1` disables queue retention; `THEMIS_QUEUE_DIR` overrides its location.
- Use independent high-entropy `THEMIS_MANAGEMENT_TOKEN` and `THEMIS_API_TOKEN` values for Docker. `THEMIS_GUARDRAIL_TOKEN`, `THEMIS_PRESIDIO_TOKEN`, and `THEMIS_FIREWALL_TOKEN` configure their respective adapters when needed.
- Keep local APIs on loopback unless deployment controls explicitly require otherwise. Health endpoints are public; protect other exposed endpoints and put TLS termination in front of untrusted-network deployments.
- Treat Presidio and Guardrail as content trust boundaries: submitted text leaves the engine for those configured analyzers. Prefer endpoint-local or trusted private analyzer deployments.
- Do not commit `deploy/.env`, Management `data/`, downloaded installers/certificates, generated update private keys, installer output, local configuration, or logs. These paths are intentionally ignored.
- Windows setup modifies the root trust store, user proxy settings, ACLs, and scheduled tasks. Test install, pause/resume, uninstall, proxy restoration, signed update rollback, and policy rollout on Windows before changing these paths.

## Windows installer and deployment

Build the agent first, or use the installer build script to build it automatically. Inno Setup and Windows SDK `signtool.exe` are required for the normal signed package flow:

```powershell
.\scripts\build-windows-installer.ps1 `
  -ISCC C:\Tools\InnoSetup\ISCC.exe `
  -SignTool C:\Tools\WindowsSDK\x64\signtool.exe `
  -CreateTestCertificate
```

The output is `installer/output/Themis-Endpoint-Agent-0.1.4-Windows-x64.exe`. A test certificate is self-signed and untrusted by default; use an organization code-signing certificate for production and never distribute its private key. Override `-ManagementUrl` and analyzer URLs for the target deployment.

`scripts/install-windows.ps1` must run elevated. It installs under `C:\ProgramData\Themis`, creates a protected local configuration and random API token, provisions signed-update trust, and registers an interactive at-logon tray task. Browser mediation is enabled by default; `-DisableBrowserMediation` selects API-only mode. The default policy mode is `audit`; validate before selecting `balanced` or `strict` enforcement.

For Docker, copy `deploy/.env.example` to `deploy/.env`, replace both token placeholders, then run from `deploy/`:

```sh
docker compose up -d --build
```

The root `themis-service.sh` wraps ordinary `start`, `stop`, `restart`, `status`, and `logs` operations. Rebuild explicitly after source changes; ordinary restart does not rebuild images. See `deploy/README.md` and `docs/windows-deployment.md` for operational verification and rollback details.
