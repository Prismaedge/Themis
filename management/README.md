# Themis Management

Local management foundation for the Themis Windows endpoint agent.

## Run

```powershell
npm ci
npm run dev -- --host 127.0.0.1 --port 3000
```

The web UI is at `http://127.0.0.1:3000`; the API listens on `127.0.0.1:8787`.

## Validate

```powershell
npm run lint
npm run build
```

The server seeds synthetic demonstration data on first run and persists subsequent changes to `data/store.json`. This directory is intentionally excluded from Git. Delete the local store to recreate demonstration data.

## Live events

Start the agent with:

```powershell
themis-agent.exe serve --management-url http://127.0.0.1:8787/api/events
```

The event contract is documented in `../docs/api.md`. Content is metadata-only by default.

## Scope

This server binds to localhost and is not a production remote control plane. Authentication, tenant isolation, a production database, TLS, retention, audit logging, and signed endpoint policy rollout are still required.
