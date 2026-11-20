# Docker deployment

This deployment runs four services on one private host:

- **Atlas Management**: dashboard and API on host port `8080`.
- **Atlas AI Firewall gateway**: flow inspection API on host port `9090`.
- **Microsoft Presidio Analyzer**: PII detection API on host port `5002`.
- **Atlas AI Guardrail**: authenticated evaluation and metrics on host port `9081`.

Both containers run without Linux capabilities or root privileges. Management state is stored in the `atlas_management_data` named volume. The firewall submits privacy-safe evidence to Management over the internal Compose network.

## Configure

Copy `.env.example` to `.env` and generate two independent tokens:

```sh
openssl rand -hex 32   # ATLAS_MANAGEMENT_TOKEN
openssl rand -hex 32   # ATLAS_API_TOKEN
```

Do not commit `.env`. Management uses the same token for endpoint ingestion and browser access. Sign in with username `atlas` and the Management token when the browser displays its authentication prompt. The firewall inspection API requires `Authorization: Bearer <ATLAS_API_TOKEN>`.

## Start and verify

The active server source directory is `/home/tsupport/Atlas`. Use the installed service-control script:

```sh
/home/tsupport/Atlas/atlas-service.sh start
/home/tsupport/Atlas/atlas-service.sh status
curl http://127.0.0.1:8080/api/health
curl http://127.0.0.1:9090/health
```

Additional controls:

```sh
/home/tsupport/Atlas/atlas-service.sh stop
/home/tsupport/Atlas/atlas-service.sh restart
/home/tsupport/Atlas/atlas-service.sh logs 100
```

`stop` and `restart` preserve containers, images, credentials, and named volumes. Run `docker compose up -d --build` from `/home/tsupport/Atlas/deploy` only when rebuilding changed source.

The dashboard is available at `http://<host>:8080`. The firewall health endpoint is unauthenticated; inspection requires the API token. Restrict both published ports to trusted networks and place TLS termination in front of them before untrusted-network exposure.

## Endpoint package downloads

Place `Atlas-Endpoint-Agent-0.1.0-Windows-x64.exe` and `Atlas-Test-Code-Signing.cer` in `deploy/downloads`. The console's **Endpoint package** button downloads the installer through the authenticated `/downloads/` route. The directory is mounted read-only into Management; installer binaries and deployment credentials are not committed to Git.

## Endpoint connection

Set the endpoint Management URL to:

```text
http://<host>:8080/api/events
```

Use `ATLAS_MANAGEMENT_TOKEN` as the endpoint Management token. Configure mediated HTTP, MCP, or WebSocket clients to submit flows to the firewall gateway at `http://<host>:9090/v1/inspect` with the firewall API token.

This single-store deployment is not multi-tenant. It does not provide signed policy rollout, high availability, or automatic interception of unmediated endpoint traffic.
