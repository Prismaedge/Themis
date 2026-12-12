#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat >"$tmp/docker" <<'FAKE'
#!/usr/bin/env bash
if [ "${1:-}" = info ]; then exit 0; fi
if [ "${1:-}" = ps ]; then
  case "$*" in
    *themis-supabase-db-1*) printf 'database-container\n' ;;
  esac
  exit 0
fi
if [ "${1:-}" = compose ]; then
  printf '%s\n' "$*" >>"$DOCKER_LOG"
  exit 0
fi
exit 0
FAKE
chmod +x "$tmp/docker"
export DOCKER_LOG="$tmp/compose.log"
PATH="$tmp:$PATH" bash "$root/deploy/themis-service.sh" recreate-management
log=$(<"$DOCKER_LOG")
case "$log" in
  *'-f supabase.compose.yaml --profile supabase'*) ;;
  *) printf 'Supabase Compose model missing: %s\n' "$log" >&2; exit 1 ;;
esac
case "$log" in
  *'up -d --no-deps --no-build management'*) ;;
  *) printf 'Management recreation command missing: %s\n' "$log" >&2; exit 1 ;;
esac
if ! grep -Fq 'COPY --from=browser-build --chown=themis:themis /browser-extension/assets /browser-extension/assets' "$root/deploy/management.Dockerfile"; then
  printf 'Management image is missing browser icon assets.\n' >&2
  exit 1
fi
printf 'Supabase-aware Management recreation command verified.\n'
