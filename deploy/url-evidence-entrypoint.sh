#!/bin/sh
set -eu
: "${THEMIS_URL_EVIDENCE_TOKEN:?Set an independent URL evidence token}"
certificate="${THEMIS_URL_EVIDENCE_TLS_CERT_FILE:-/tls/url-verdict.crt}"
key="${THEMIS_URL_EVIDENCE_TLS_KEY_FILE:-/tls/url-verdict.key}"
if [ ! -r "$certificate" ] || [ ! -r "$key" ]; then
    echo "Themis URL evidence requires a readable TLS certificate and private key." >&2
    exit 1
fi
exec /usr/local/bin/themis-url-evidence --listen 0.0.0.0:8791 --tls-cert "$certificate" --tls-key "$key"
