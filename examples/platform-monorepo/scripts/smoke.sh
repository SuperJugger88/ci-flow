#!/usr/bin/env sh
set -eu

target_url="${1:-http://localhost:8080/healthz}"
curl --fail --silent --show-error "$target_url" >/dev/null
printf 'ok: %s\n' "$target_url"
