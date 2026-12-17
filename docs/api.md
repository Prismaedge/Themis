# Themis local API contracts

## Agent inspection API

Default address: `127.0.0.1:8765`. Set `THEMIS_API_TOKEN` to require `Authorization: Bearer <token>` on inspection requests.

### `GET /health`

Returns agent service, version, canonical policy hash, configured management server, and `ok` or `paused` status. No content is accepted.

### `POST /v1/inspect`

Content-Type: `application/json`. Maximum request body: 1 MiB. Unknown JSON fields are rejected. When paused from the Windows tray, the endpoint returns HTTP 503 with `{"error":"agent paused","code":"agent_paused"}`; paused requests are not silently allowed.

```json
{
  "id": "optional-flow-id",
  "session_id": "optional-stable-session-id",
  "transport": "http",
  "direction": "outbound",
  "url": "https://api.deepseek.com/v1/chat/completions",
  "text": "content submitted for inspection",
  "peer": {
    "process_id": 1234,
    "process_name": "deepseek.exe"
  },
  "tool_method": "tools/list"
}
```

`transport` is `http`, `mcp`, or `websocket`; `direction` is `outbound` or `inbound`. At least one of `url`, `host`, or `text` is required. `tool_method` is used for MCP tool-list recognition.

The response is a `Decision` with a final `allow`, `block`, or `redact` verdict, attribution, findings, coverage, and optional redacted text. A blocked decision never returns `redacted_text`.

```json
{
  "id": "demo-1",
  "session_id": "demo-session",
  "verdict": "block",
  "transport": "http",
  "direction": "outbound",
  "attribution": {
    "provider": "DeepSeek",
    "channel": "desktop_or_browser",
    "evidence": "process+destination",
    "confidence": 0.98,
    "shadow_ai": true
  },
  "findings": [
    {
      "source": "pipelock",
      "kind": "secret_or_dlp",
      "rule_id": "AWS Access ID",
      "severity": "critical",
      "action": "block",
      "description": "Sensitive data detected; matched content withheld",
      "confidence": 1
    }
  ],
  "coverage": {
    "mediated": true,
    "content_inspected": true,
    "note": "Only content submitted through this inspection boundary is covered."
  },
  "created_at": "2026-11-20T00:00:00Z"
}
```

## Signed DLP match thresholds

Signed channel policies support `minimum_match_count` from 1 through 1000; omitted and legacy values default to 1. Findings can carry the privacy-safe `match_count` occurrence count without exporting matched values. Repeated category aliases on one summarized finding are counted once.

The browser prompt sensor maps the checksum-validated `Hong Kong Identity Card` Pipelock detector to the `HKID` category. The built-in `hkid-bulk-ask` rule requires agent 0.1.24 or newer and applies Action Ask when a Gemini or Copilot prompt contains four or more checksum-valid HKID occurrences. Three or fewer, including candidates with invalid check digits, do not meet this rule's threshold. A valid checksum confirms format consistency, not that an identifier is issued or active.

Ask holds the supported submission and displays Cancel and Continue controls. This built-in rule permits continuation without mandatory justification; other Ask rules retain their configured justification requirement.

## Management ingestion API

Default address: `127.0.0.1:8787`.

### `POST /api/events`

Accepts one Themis `Event`. Required fields are `event_id`, `endpoint_id`, `decision.verdict`, and `decision.attribution.provider`. Duplicate event IDs are acknowledged without being appended.

The agent always clears `decision.redacted_text` in exported evidence. Top-level `redacted_text` is omitted unless the agent was started with `--include-redacted-content`.

The agent supplies `THEMIS_MANAGEMENT_TOKEN` as a bearer token. Management enforces this token when configured; the Docker deployment requires it. Events also create or update the corresponding endpoint record.

### `POST /api/endpoints/heartbeat`

Accepts endpoint metadata including `endpoint_id`, `hostname`, `version`, `os`, `status`, `policy_hash`, and `last_seen`. The tray and headless server send an authenticated heartbeat immediately after engine startup and then every 60 seconds, allowing enrollment before the first inspection event.

### Other local endpoints

- `GET /api/health` — management health.
- `GET /api/bootstrap` — metrics, events, incidents, policies, endpoints, conversations, and integrations.
- `PATCH /api/policies/:id` — accepts a boolean `enabled` and/or `block`, `redact`, or `observe` action.
- `POST /api/incidents/:id/resolve` — marks an incident resolved.

These endpoints currently use a local JSON store. They are not a multi-tenant or internet-facing API.
