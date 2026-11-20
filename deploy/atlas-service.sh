#!/usr/bin/env bash
set -euo pipefail
export TERM=dumb LC_ALL=C

atlas_root=$(cd "$(dirname "$0")" && pwd)
cd "$atlas_root/deploy"

if docker info >/dev/null 2>&1; then
  DOCKER=(docker)
elif sudo -n docker info >/dev/null 2>&1; then
  DOCKER=(sudo -n docker)
else
  echo 'Docker access requires the docker group or passwordless sudo.' >&2
  exit 1
fi

case "${1:-}" in
  start)
    "${DOCKER[@]}" compose up -d
    "${DOCKER[@]}" compose ps
    ;;
  stop)
    "${DOCKER[@]}" compose stop
    ;;
  restart)
    "${DOCKER[@]}" compose restart
    "${DOCKER[@]}" compose ps
    ;;
  status)
    "${DOCKER[@]}" compose ps
    ;;
  logs)
    "${DOCKER[@]}" compose logs --tail "${2:-100}"
    ;;
  *)
    echo 'Usage: atlas-service.sh {start|stop|restart|status|logs [lines]}' >&2
    exit 2
    ;;
esac
