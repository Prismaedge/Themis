#!/bin/sh
set -eu
curl --fail --silent --show-error --cacert "${THEMIS_URL_VERDICT_CA_FILE:-/tls/sic-ca.pem}" "${THEMIS_URL_VERDICT_HEALTH_URL:-https://localhost:8790/health}" >/dev/null
