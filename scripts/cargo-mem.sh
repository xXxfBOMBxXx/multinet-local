#!/usr/bin/env bash
# Run cargo under a memory cap so a build cannot OOM a small desktop.
# Ignored when systemd user scopes are unavailable.
set -euo pipefail
if command -v systemd-run >/dev/null && systemd-run --user --scope -p MemoryMax=64M --quiet true 2>/dev/null; then
  exec systemd-run --user --scope -p "MemoryMax=${MN_MEM_MAX:-2500M}" -p MemorySwapMax=0 --quiet cargo "$@"
fi
exec cargo "$@"
