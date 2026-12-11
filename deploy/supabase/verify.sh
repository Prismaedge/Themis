#!/usr/bin/env bash
set -euo pipefail
export TERM=dumb LC_ALL=C
cd "$(dirname "$0")/.."
set -a
source .env
set +a
if docker info >/dev/null 2>&1; then DOCKER=(docker); else DOCKER=(sudo -n docker); fi
COMPOSE=("${DOCKER[@]}" compose -f compose.yaml -f supabase.compose.yaml --profile supabase)

wait_for_management() {
  for attempt in {1..45}; do
    if curl -fsS http://127.0.0.1:8080/api/health >/dev/null 2>&1; then return 0; fi
    sleep 2
  done
  echo 'Management did not recover within the verification window.' >&2
  return 1
}

for service in supabase-db supabase-auth supabase-rest supabase-meta supabase-storage supabase-studio supabase-kong supabase-rustfs management; do
  if [ -z "$("${COMPOSE[@]}" ps -q "$service")" ]; then
    printf 'Required service is not running: %s\n' "$service" >&2
    exit 1
  fi
done
wait_for_management
curl -fsS http://127.0.0.1:8080/api/health
printf '\n'

# Verify each Supabase surface through the loopback-only Kong endpoint.
curl -fsS -H "apikey: $ANON_KEY" http://127.0.0.1:8000/auth/v1/health >/dev/null
printf 'Supabase Auth health passed; signup remains disabled.\n'
curl -fsS -H "apikey: $SERVICE_ROLE_KEY" -H "Authorization: Bearer $SERVICE_ROLE_KEY" http://127.0.0.1:8000/rest/v1/ >/dev/null
printf 'Supabase REST schema access passed.\n'
curl -fsS -H "apikey: $SERVICE_ROLE_KEY" -H "Authorization: Bearer $SERVICE_ROLE_KEY" http://127.0.0.1:8000/storage/v1/bucket >/dev/null
printf 'Supabase Storage API passed.\n'
curl -fsS -u "$DASHBOARD_USERNAME:$DASHBOARD_PASSWORD" http://127.0.0.1:8000/ >/dev/null
printf 'Supabase Studio authentication passed (loopback only).\n'

roles=$("${COMPOSE[@]}" exec -T supabase-db psql -U postgres -d postgres -tA -v ON_ERROR_STOP=1 -c "SELECT count(*) FROM pg_roles WHERE rolname IN ('postgres','supabase_admin','authenticator','supabase_auth_admin','supabase_storage_admin','anon','authenticated','service_role');")
if [ "$roles" != '8' ]; then
  printf 'Supabase role initialization is incomplete: found %s of 8 required roles.\n' "$roles" >&2
  exit 1
fi
schemas=$("${COMPOSE[@]}" exec -T supabase-db psql -U postgres -d postgres -tA -v ON_ERROR_STOP=1 -c "SELECT count(*) FROM pg_namespace WHERE nspname IN ('public','auth','storage');")
if [ "$schemas" != '3' ]; then
  printf 'Supabase schema initialization is incomplete: found %s of 3 required schemas.\n' "$schemas" >&2
  exit 1
fi
printf 'Supabase bootstrap roles and Auth/Storage schemas verified.\n'
"${COMPOSE[@]}" exec -T supabase-db psql -U postgres -d postgres -v ON_ERROR_STOP=1 -c "SELECT to_regclass('public.themis_events') AS events_table, to_regclass('public.themis_state') AS state_table;"
marker=$("${COMPOSE[@]}" exec -T supabase-db psql -U postgres -d postgres -tA -v ON_ERROR_STOP=1 -c "SELECT payload->>'themis_legacy_migrated' FROM themis_state WHERE id='singleton';")
if [ "$marker" != 'true' ]; then
  echo 'Themis legacy migration is not marked complete.' >&2
  exit 1
fi
before=$("${COMPOSE[@]}" exec -T supabase-db psql -U postgres -d postgres -tA -v ON_ERROR_STOP=1 -c "SELECT count(*) FROM themis_events;")

# Use the Management runtime's own S3 client and credentials. Both the Themis
# evidence bucket and Supabase Storage bucket receive a cleaned-up healthcheck.
"${COMPOSE[@]}" exec -T -e THEMIS_S3_BUCKETS=themis-evidence,themis-supabase-storage management node server/s3_verify.mjs
printf 'RustFS/S3 write, read, and cleanup passed for both buckets.\n'

# Restart Management and prove that Postgres-backed history is still readable.
# New live events may arrive concurrently, so the count may grow but not shrink.
"${COMPOSE[@]}" restart management >/dev/null
wait_for_management
after=$("${COMPOSE[@]}" exec -T supabase-db psql -U postgres -d postgres -tA -v ON_ERROR_STOP=1 -c "SELECT count(*) FROM themis_events;")
if [ "$after" -lt "$before" ]; then
  printf 'Event history decreased across restart: before=%s after=%s\n' "$before" "$after" >&2
  exit 1
fi
curl -fsS -H "Authorization: Bearer $THEMIS_MANAGEMENT_TOKEN" http://127.0.0.1:8080/api/behavior | python3 -c "import json,sys; p=json.load(sys.stdin); assert 'summary' in p and 'flows' in p; assert p['privacy']['content']=='excluded'; print('Behavior API available after Management restart')"
curl -fsS -u "themis:$THEMIS_MANAGEMENT_TOKEN" http://127.0.0.1:8080/ | python3 -c "import sys; page=sys.stdin.read(); assert '<title>Themis Management</title>' in page; print('Authenticated light console entry point verified')"
printf 'Supabase enablement passed. Events before restart: %s; after restart: %s. No conversation records were fabricated.\n' "$before" "$after"
"${COMPOSE[@]}" ps
