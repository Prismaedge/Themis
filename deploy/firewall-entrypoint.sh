#!/bin/sh
set -eu

# Keep the image's signed rule source immutable. Pipelock writes freshness
# state beside its active rules, so use a private writable runtime copy.
mkdir -p /tmp/themis-rules
cp -R /app/rules/published/. /tmp/themis-rules/
exec /usr/local/bin/themis-agent "$@"
