#!/usr/bin/env bash
set -euo pipefail
export TERM=dumb LC_ALL=C

script_dir=$(cd "$(dirname "$0")" && pwd)
if [ "$(basename "$script_dir")" = 'deploy' ]; then
  themis_root=$(cd "$script_dir/.." && pwd)
else
  themis_root="$script_dir"
fi
deploy_dir="$themis_root/deploy"
if [ ! -s "$deploy_dir/compose.yaml" ]; then
  printf 'Themis Compose configuration not found: %s\n' "$deploy_dir/compose.yaml" >&2
  exit 1
fi
cd "$deploy_dir"

if docker info >/dev/null 2>&1; then
  DOCKER=(docker)
elif sudo -n docker info >/dev/null 2>&1; then
  DOCKER=(sudo -n docker)
else
  echo 'Docker access requires the docker group or passwordless sudo.' >&2
  exit 1
fi

COMPOSE=("${DOCKER[@]}" compose -f compose.yaml)
supabase_enabled=false
if [ -n "$("${DOCKER[@]}" ps -aq --filter 'name=^themis-supabase-db-1$')" ]; then
  supabase_enabled=true
elif [ -s .env ] && awk -F= '$1=="THEMIS_SUPABASE_ENABLED" && $2=="true" { found=1 } END { exit !found }' .env; then
  supabase_enabled=true
fi
if [ "$supabase_enabled" = true ]; then
  COMPOSE+=(-f supabase.compose.yaml --profile supabase)
fi
semantic_enabled=false
if [ -n "$("${DOCKER[@]}" ps -aq --filter 'name=^themis-semantic-model-1$')" ]; then
  semantic_enabled=true
elif [ -s .env ] && awk -F= '$1=="THEMIS_SEMANTIC_ENABLED" && $2=="true" { found=1 } END { exit !found }' .env; then
  semantic_enabled=true
fi
if [ "$semantic_enabled" = true ]; then
  COMPOSE+=(-f semantic.compose.yaml --profile semantic)
fi

status() {
  "${COMPOSE[@]}" ps -a
}

health() {
  local failures=0
  for entry in 'Management:8080/api/health' 'AI-Firewall:9090/health' 'Gateway:8888/health' 'Presidio:5002/health' 'Guardrail:9081/health'; do
    local name=${entry%%:*} path=${entry#*:}
    if curl -fsS --max-time 8 "http://127.0.0.1:$path" >/dev/null 2>&1; then
      printf '%s: healthy\n' "$name"
    else
      printf '%s: unhealthy\n' "$name" >&2
      failures=$((failures + 1))
    fi
  done
  if [ "$supabase_enabled" = true ]; then
    set -a; source .env; set +a
    if curl -fsS --max-time 8 -H "apikey: $ANON_KEY" http://127.0.0.1:8000/auth/v1/health >/dev/null 2>&1; then
      printf 'Supabase-Auth-Kong: healthy\n'
    else
      printf 'Supabase-Auth-Kong: unhealthy\n' >&2
      failures=$((failures + 1))
    fi
    for container in themis-supabase-db-1 themis-supabase-rest-1 themis-supabase-meta-1 themis-supabase-storage-1 themis-supabase-studio-1 themis-supabase-rustfs-1; do
      local state
      state=$("${DOCKER[@]}" inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$container" 2>/dev/null || true)
      if [ "$state" = healthy ] || [ "$state" = running ]; then
        printf '%s: %s\n' "$container" "$state"
      else
        printf '%s: %s\n' "$container" "${state:-missing}" >&2
        failures=$((failures + 1))
      fi
    done
  fi
  if [ "$semantic_enabled" = true ]; then
    state=$("${DOCKER[@]}" inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' themis-semantic-model-1 2>/dev/null || true)
    if [ "$state" = healthy ]; then
      printf 'themis-semantic-model-1: healthy\n'
    else
      printf 'themis-semantic-model-1: %s\n' "${state:-missing}" >&2
      failures=$((failures + 1))
    fi
    if curl -fsS --max-time 8 http://127.0.0.1:9081/health | python3 -c 'import json,sys; p=json.load(sys.stdin); assert p.get("evaluation_mode")=="shadow"; assert p.get("semantic_evaluator") not in ("", "unconfigured")' >/dev/null 2>&1; then
      printf 'Semantic-Guardrail: configured shadow mode\n'
    else
      printf 'Semantic-Guardrail: model configuration unavailable\n' >&2
      failures=$((failures + 1))
    fi
  fi
  if [ "$failures" -gt 0 ]; then
    printf '%s service check(s) failed.\n' "$failures" >&2
    return 1
  fi
  printf 'All enabled Themis services passed health checks.\n'
}

case "${1:-}" in
  recreate-management)
    # Build is intentionally separate. Preserve the active Supabase/semantic
    # Compose model while replacing only Management and its existing volumes.
    "${COMPOSE[@]}" up -d --no-deps --no-build management
    ;;
  start)
    # No build is performed and no volume is deleted or recreated manually.
    "${COMPOSE[@]}" up -d --no-build
    status
    ;;
  stop)
    # Stop containers only. All named volumes and evidence are preserved.
    "${COMPOSE[@]}" stop
    status
    ;;
  restart)
    "${COMPOSE[@]}" restart
    status
    ;;
  status)
    status
    ;;
  health)
    health
    ;;
  logs)
    lines=${2:-100}
    if ! [[ "$lines" =~ ^[0-9]+$ ]]; then
      echo 'Log lines must be a non-negative integer.' >&2
      exit 2
    fi
    "${COMPOSE[@]}" logs --tail "$lines"
    ;;
  help|--help|-h)
    echo 'Usage: themis-service.sh {recreate-management|start|stop|restart|status|health|logs [lines]}'
    ;;
  *)
    echo 'Usage: themis-service.sh {recreate-management|start|stop|restart|status|health|logs [lines]}' >&2
    exit 2
    ;;
esac
