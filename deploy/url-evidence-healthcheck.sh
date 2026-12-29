#!/bin/sh
set -eu
# Loopback health only; callers on the internal network must verify the service CA.
curl --fail --silent --show-error --insecure "https://127.0.0.1:8791/health" >/dev/null
