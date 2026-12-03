#!/bin/sh
set -eu

# The CA private key never leaves this persistent server-side volume. The
# public certificate is shared read-only with Management for enrollment.
mkdir -p /tmp/atlas-rules /tmp/atlas-logs
cp -R /app/rules/published/. /tmp/atlas-rules/
if [ ! -s /tls/ca.pem ] || [ ! -s /tls/ca-key.pem ]; then
  /usr/local/bin/atlas-agent tls init --out /tls --org 'Atlas Central AI Gateway'
  chmod 600 /tls/ca-key.pem
  chmod 644 /tls/ca.pem
fi
cp /tls/ca.pem /public/ca.pem
chmod 644 /public/ca.pem
exec /usr/local/bin/atlas-agent serve \
  --listen 0.0.0.0:8766 \
  --gateway \
  --browser-listen 0.0.0.0:8888 \
  --tls-ca-cert /tls/ca.pem --tls-ca-key /tls/ca-key.pem \
  --rules /tmp/atlas-rules --mode audit \
  --update-public-key /public-keys/agent-update-public.pem \
  --management-url "${ATLAS_MANAGEMENT_URL:-http://management:8787/api/events}" \
  --firewall-url "${ATLAS_FIREWALL_URL:-http://firewall:8765/api/events}" \
  --include-redacted-content
