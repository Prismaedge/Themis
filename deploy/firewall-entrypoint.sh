#!/bin/sh
set -eu

# Keep the image's signed rule source immutable. Pipelock writes freshness
# state beside its active rules, so use a private writable runtime copy.
mkdir -p /tmp/atlas-rules
cp -R /app/rules/published/. /tmp/atlas-rules/
exec /usr/local/bin/atlas-agent "$@"
