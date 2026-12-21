#!/bin/sh
set -eu
: "${THEMIS_URL_VERDICT_TOKEN:?Set an independent URL verdict provider token}"
certificate="${THEMIS_URL_VERDICT_TLS_CERT_FILE:-/tls/url-verdict.crt}"
key="${THEMIS_URL_VERDICT_TLS_KEY_FILE:-/tls/url-verdict.key}"
if [ ! -r "$certificate" ] || [ ! -r "$key" ]; then
    echo "Themis URL verdict requires a readable TLS certificate and private key." >&2
    exit 1
fi
set -- --listen 0.0.0.0:8790 --db "${THEMIS_URL_VERDICT_DB:-/data/url-verdict.db}" --tls-cert "$certificate" --tls-key "$key"
if [ "${THEMIS_URL_VERDICT_UPDATE:-0}" = "1" ]; then
    set -- "$@" --update
fi
exec /usr/local/bin/themis-url-verdict "$@"
