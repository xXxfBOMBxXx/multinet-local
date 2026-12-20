#!/usr/bin/env bash
# Check a built .deb without root and without installing it.
#
#   1. unpack it with dpkg-deb -x into a temporary directory
#   2. load the packaged per-user systemd unit with only ExecStart overridden, so every
#      hardening line of the shipped unit is in effect
#   3. API: token and Host header checks, SSE
#   4. live: exit address through the pinned path, SOCKS5, HTTP CONNECT, a small download
#   5. stop: clean shutdown, daemon.json removed
#   6. negative: a state directory outside the unit's writable paths must fail with a
#      message that names the directory
#
# Usage: scripts/verify-package.sh [package.deb]      (default: the one in target/packages)
#        SMALL_URL=http://...                          small file for the download check
# Needs systemd --user, curl, python3 and network access. Leaves nothing behind: a real
# installation (~/.config/systemd/user/multinet-local.service or ~/.local/state/multinet-local)
# makes it refuse to run.
set -euo pipefail
umask 077

ROOT=$(cd "$(dirname "$0")/.." && pwd)
DEB=${1:-$(ls -t "$ROOT"/target/packages/*.deb 2>/dev/null | head -1)}
[[ -f "$DEB" ]] || { echo "package not found: $DEB" >&2; exit 2; }
SMALL_URL=${SMALL_URL:-http://ir.archive.ubuntu.com/ubuntu/dists/noble/InRelease}
PORT=17999
STATE_DEFAULT=$HOME/.local/state/multinet-local
UNIT_DIR=$HOME/.config/systemd/user
UNIT=multinet-verify-$$.service
[[ ! -e $UNIT_DIR/multinet-local.service && ! -e $STATE_DEFAULT ]] || {
  echo "refusing to run: $UNIT_DIR/multinet-local.service or $STATE_DEFAULT exists (a real installation?)" >&2
  exit 2
}
# Not under /tmp: the shipped unit has PrivateTmp=yes, so a service cannot see files there.
BASE=${XDG_RUNTIME_DIR:-$HOME/.cache}
mkdir -p "$BASE"
WORK=$(mktemp -d "$BASE/multinet-verify.XXXXXX")
# The daemon uses the unit's own StateDirectory (the only writable place besides its config
# and download folders), exactly as after a real installation.
STATE=$STATE_DEFAULT
FAILS=0
cleanup() {
  systemctl --user stop "$UNIT" 2>/dev/null || true
  rm -f "$UNIT_DIR/$UNIT"
  systemctl --user daemon-reload
  systemctl --user reset-failed "$UNIT" 2>/dev/null || true
  rm -rf "$WORK"
  # The pre-check above made sure this directory did not exist before the run, so it is ours.
  rm -rf "$STATE_DEFAULT"
}
trap cleanup EXIT

say() { printf '%s\n' "$*"; }
check() { # check <label> <got> <want>
  if [[ "$2" == "$3" ]]; then say "PASS  $1 -> $2"; else say "FAIL  $1 -> $2 (want $3)"; FAILS=$((FAILS + 1)); fi
}

dpkg-deb -x "$DEB" "$WORK/root"
BIN=$WORK/root/usr/bin
say "package: $DEB"
say "sha256:  $(sha256sum "$DEB" | cut -c1-64)   size: $(stat -c %s "$DEB") bytes"
say "binaries from the package: $($BIN/multinetd --version 2>&1 | head -1) | $($BIN/multinetctl --version 2>&1 | head -1)"
say "shared libraries: $(ldd "$BIN/multinetd" | awk '{print $1}' | grep -v linux-vdso | tr '\n' ' ')"

mkdir -p "$UNIT_DIR"
printf '[proxy]\nsocks_port = 11080\nhttp_port = 13128\n[download]\ndir = "%s/downloads"\n' "$STATE" > "$WORK/config.toml"
{
  sed "s#^ExecStart=.*#ExecStart=$BIN/multinetd --port $PORT --config $WORK/config.toml#" \
    "$WORK/root/usr/lib/systemd/user/multinet-local.service"
} > "$UNIT_DIR/$UNIT"
systemctl --user daemon-reload
systemctl --user start "$UNIT"
export PATH=$BIN:$PATH
for _ in $(seq 80); do multinetctl status >/dev/null 2>&1 && break; sleep 0.25; done
TOKEN=$(python3 -I -c "import json,sys;print(json.load(open(sys.argv[1]))['token'])" "$STATE/daemon.json" 2>/dev/null || true)
api() { curl -s -o /dev/null -w '%{http_code}' -m 8 "$@"; }

say "-- packaged systemd user unit (hardening lines as shipped)"
check "unit state" "$(systemctl --user is-active "$UNIT")" "active"
check "daemon.json mode" "$(stat -c %a "$STATE/daemon.json")" "600"
check "API without token" "$(api "http://127.0.0.1:$PORT/api/v1/overview")" "401"
check "API with foreign Host header" "$(api -H 'Host: evil.example' -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$PORT/api/v1/overview")" "403"
check "API with token" "$(api -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$PORT/api/v1/overview")" "200"
check "API with cookie token" "$(api -H "Cookie: mn_token=$TOKEN" "http://127.0.0.1:$PORT/api/v1/overview")" "200"
check "dashboard page with token" "$(curl -s -o "$WORK/index.html" -w '%{http_code} %{content_type}' -m 8 -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$PORT/")" "200 text/html; charset=utf-8"
check "SSE event stream starts with" "$(timeout 5 curl -s -N -m 5 -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$PORT/api/v1/events" | head -c 5)" "data:"
check "sockets are loopback only" "$(ss -ltn 2>/dev/null | awk -v p=":$PORT" '$4 ~ p {print $4}' | grep -vc '^127\.0\.0\.1:' || true)" "0"
say "capabilities: $(curl -s -m 8 -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$PORT/api/v1/capabilities" | cut -c1-220)"
PATHS_OUT=$(multinetctl paths 2>&1 || true)
say "paths: $(printf '%s\n' "$PATHS_OUT" | grep -c ' enabled$' || true) enabled, $(printf '%s\n' "$PATHS_OUT" | grep -c 'EXCLUDED' || true) excluded"

say "-- live network through the pinned interface"
sleep 2
EXIT_IPS=$(multinetctl exit-ip 2>&1 | head -2 | tr '\n' ' ' || true)
say "exit address via the pinned path: $EXIT_IPS"
if [[ "$EXIT_IPS" == *'"'*'.'* ]]; then say "PASS  exit address lookup answered"; else say "FAIL  exit address lookup"; FAILS=$((FAILS + 1)); fi
multinetctl proxy-enable >/dev/null 2>&1
sleep 1
S5=$(curl -s -m 25 -x socks5h://127.0.0.1:11080 https://checkip.amazonaws.com || true)
HC=$(curl -s -m 25 -x http://127.0.0.1:13128 https://checkip.amazonaws.com || true)
say "SOCKS5 127.0.0.1:11080 -> $S5"
say "HTTP CONNECT 127.0.0.1:13128 -> $HC"
if [[ "$S5" =~ ^[0-9.]+$ ]]; then say "PASS  SOCKS5 CONNECT (remote DNS, TLS) works"; else say "FAIL  SOCKS5"; FAILS=$((FAILS + 1)); fi
if [[ "$HC" =~ ^[0-9.]+$ ]]; then say "PASS  HTTP CONNECT works"; else say "FAIL  HTTP CONNECT"; FAILS=$((FAILS + 1)); fi
multinetctl download "$SMALL_URL" --out "$STATE/downloads/probe-file" --wait > "$WORK/download.log" 2>&1 \
  && say "PASS  engine download: $(tr '\r' '\n' < "$WORK/download.log" | grep -v '^$' | tail -3 | head -1 | sed 's/^ *//')" \
  || { say "FAIL  engine download: $(tr '\r' '\n' < "$WORK/download.log" | grep -v '^$' | tail -1)"; FAILS=$((FAILS + 1)); }

systemctl --user stop "$UNIT"
sleep 1
check "unit after stop" "$(systemctl --user is-active "$UNIT" 2>&1 || true)" "inactive"
check "daemon.json removed on shutdown" "$([ -e "$STATE/daemon.json" ] && echo present || echo removed)" "removed"
check "processes left" "$(pgrep -c -x multinetd || true)" "0"
WARN=$(journalctl --user -u "$UNIT" --no-pager -o cat --since "-3min" 2>/dev/null | grep -cE ' (ERROR) |panicked|SIGSYS|status=[0-9]+/FAILURE' || true)
check "ERROR/SIGSYS lines in the unit journal" "$WARN" "0"

say "-- negative: state directory outside the unit's writable paths"
printf '\n[Service]\nEnvironment=MULTINET_STATE_DIR=%s/outside-state\n' "$WORK" >> "$UNIT_DIR/$UNIT"
systemctl --user daemon-reload
systemctl --user start "$UNIT" || true
sleep 3
systemctl --user stop "$UNIT" 2>/dev/null || true
MSG=$(journalctl --user -u "$UNIT" --no-pager -o cat --since "-20s" 2>/dev/null | grep 'cannot write the daemon info file' | tail -1 || true)
if [[ -n "$MSG" ]]; then say "PASS  read-only state refused with a clear message: ${MSG:0:150}…"; else say "FAIL  expected the read-only state directory to be refused"; FAILS=$((FAILS + 1)); fi

say ""
if [[ "$FAILS" == 0 ]]; then say "RESULT: all checks passed"; else say "RESULT: $FAILS check(s) failed"; exit 1; fi
