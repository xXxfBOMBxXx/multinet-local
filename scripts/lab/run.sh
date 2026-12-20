#!/usr/bin/env bash
# Rootless multi-path lab for MultiNet Local.
#
# Builds a tiny internet inside a user + network namespace (no root on the host):
#
#   host ns (multinetd) --eth-wan1-- gw1 --+
#                          192.168.11.0/24 |        +-- server 203.0.113.10:8000
#                          eth-wan2-- gw2 --+       |   (8 MiB/s via WAN1, 24 MiB/s via WAN2)
#                          192.168.22.0/24
#
# Both WAN interfaces have a default route, so without interface pinning every packet would
# take the better one (WAN2). Two layouts can be tested, and the daemon must work in both by
# pinning its sockets alone:
#   ROUTING=policy  each default route lives in its own table behind a source-based rule
#   ROUTING=metric  both default routes sit in the main table with different metrics, which is
#                   what NetworkManager and most desktops do
# The script then downloads one file through the daemon, cuts WAN1 in the middle of the
# transfer, restores it, and reports per-interface byte counters.
#
# Usage: scripts/lab/run.sh                 (needs `unshare`, `ip`, `python3`)
#   SIZE=536870912        bytes to download (default 512 MiB)
#   CUT_AT=3 RESTORE_AT=6  seconds after start to cut / restore WAN1
#   MODE=link|gateway|daemon
#                         cut the host-side link; kill forwarding inside gw1; or SIGKILL the
#                         daemon mid-download and resume the download on a restarted daemon
#   ROUTING=policy|metric routing layout on the host side (default policy)
#   BIN=target/release    binaries to test (default target/debug)
#   SEQ=1 FILE=/lab/norange.bin   single-stream mode: the server ignores Range, so one TCP
#                         connection carries the whole file and the download can only move
#                         to another link (restart) when its link fails
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BIN=${BIN:-$ROOT/target/debug}
SIZE=${SIZE:-536870912}
CUT_AT=${CUT_AT:-3}
RESTORE_AT=${RESTORE_AT:-6}
MODE=${MODE:-link}
ROUTING=${ROUTING:-policy}
SEQ=${SEQ:-0}
FILE=${FILE:-/lab/file.bin}
EVIDENCE=${EVIDENCE:-$ROOT/docs/evidence}

if [[ "${1:-}" != "__inner__" ]]; then
  command -v unshare >/dev/null || { echo "unshare is required" >&2; exit 2; }
  [[ -x "$BIN/multinetd" && -x "$BIN/multinetctl" ]] || { echo "build first: $BIN/multinetd missing" >&2; exit 2; }
  mkdir -p "$EVIDENCE"
  exec unshare --user --map-root-user --net --mount --propagation private bash "$0" __inner__
fi

LAB=$(mktemp -d /tmp/multinet-lab.XXXXXx 2>/dev/null || mktemp -d /tmp/multinet-lab.XXXXXX)
PORT=17991
NS_PIDS=()
cleanup() {
  [[ -n "${DL_PID:-}" ]] && kill "$DL_PID" 2>/dev/null || true
  [[ -n "${D_PID:-}" ]] && kill "$D_PID" 2>/dev/null || true
  [[ -n "${SRV_PID:-}" ]] && kill "$SRV_PID" 2>/dev/null || true
  for p in "${NS_PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done
  # The evidence has been copied out by then; the 512 MiB file itself is not kept.
  [[ -n "${LAB:-}" && -d "$LAB" ]] && rm -rf "$LAB"
}
trap cleanup EXIT

# Unnamed network namespaces (owned by our user namespace): `ip netns` would need /run/netns,
# which belongs to the real root. Each namespace is just a sleeping process we enter by pid.
new_ns() { unshare --net sleep 100000 >/dev/null 2>&1 & NS_PIDS+=($!); echo $!; }
in_ns() { nsenter --net="/proc/$1/ns/net" "${@:2}"; }

log() { printf '%s %s\n' "$(date +%H:%M:%S.%3N)" "$*"; }

# ---- topology -----------------------------------------------------------------------------------------------
ip link set lo up
# sysfs shows the mount namespace's original network namespace; remount it for this one so
# /sys/class/net/*/statistics below belong to the lab interfaces.
mount --make-rprivate / 2>/dev/null || true
umount /sys 2>/dev/null || true
mount -t sysfs sysfs /sys
NS_SRV=$(new_ns); NS_GW1=$(new_ns); NS_GW2=$(new_ns)
sleep 0.3
for ns in "$NS_SRV" "$NS_GW1" "$NS_GW2"; do in_ns "$ns" ip link set lo up; done
ip link add eth-wan1 type veth peer name p-gw1
ip link set p-gw1 netns "$NS_GW1"
ip link add eth-wan2 type veth peer name p-gw2
ip link set p-gw2 netns "$NS_GW2"
ip link add s-gw1 netns "$NS_SRV" type veth peer name g1-srv
ip link add s-gw2 netns "$NS_SRV" type veth peer name g2-srv
ip link set g1-srv netns "$NS_GW1"
ip link set g2-srv netns "$NS_GW2"

ip addr add 192.168.11.2/24 dev eth-wan1
ip addr add 192.168.22.2/24 dev eth-wan2
ip link set eth-wan1 up
ip link set eth-wan2 up

in_ns "$NS_GW1" ip addr add 192.168.11.1/24 dev p-gw1
in_ns "$NS_GW1" ip link set p-gw1 up
in_ns "$NS_GW1" ip addr add 10.11.0.2/30 dev g1-srv
in_ns "$NS_GW1" ip link set g1-srv up
in_ns "$NS_GW1" sysctl -qw net.ipv4.ip_forward=1

in_ns "$NS_GW2" ip addr add 192.168.22.1/24 dev p-gw2
in_ns "$NS_GW2" ip link set p-gw2 up
in_ns "$NS_GW2" ip addr add 10.12.0.2/30 dev g2-srv
in_ns "$NS_GW2" ip link set g2-srv up
in_ns "$NS_GW2" sysctl -qw net.ipv4.ip_forward=1

in_ns "$NS_SRV" ip addr add 203.0.113.10/32 dev lo
in_ns "$NS_SRV" ip addr add 10.11.0.1/30 dev s-gw1
in_ns "$NS_SRV" ip link set s-gw1 up
in_ns "$NS_SRV" ip addr add 10.12.0.1/30 dev s-gw2
in_ns "$NS_SRV" ip link set s-gw2 up
in_ns "$NS_SRV" sysctl -qw net.ipv4.ip_forward=1
in_ns "$NS_SRV" ip route add 192.168.11.0/24 via 10.11.0.2
in_ns "$NS_SRV" ip route add 192.168.22.0/24 via 10.12.0.2
in_ns "$NS_GW1" ip route add default via 10.11.0.1
in_ns "$NS_GW2" ip route add default via 10.12.0.1

if [[ "$ROUTING" == "metric" ]]; then
  # Desktop layout: one main table, two default routes, the faster link preferred.
  ip route add default via 192.168.11.1 dev eth-wan1 metric 100
  ip route add default via 192.168.22.1 dev eth-wan2 metric 50
else
  # Policy routing: per-interface tables and source-based rules; the main table keeps only
  # the connected routes, so nothing has a default route without a rule.
  ip route add 192.168.11.0/24 dev eth-wan1 src 192.168.11.2 table 101
  ip route add default via 192.168.11.1 dev eth-wan1 table 101
  ip route add 192.168.22.0/24 dev eth-wan2 src 192.168.22.2 table 102
  ip route add default via 192.168.22.1 dev eth-wan2 table 102
  ip rule add from 192.168.11.2 lookup 101 pref 101
  ip rule add from 192.168.22.2 lookup 102 pref 102
fi

log "lab ready ($ROUTING routing): $(ip -br addr show eth-wan1 | tr -s ' ') | $(ip -br addr show eth-wan2 | tr -s ' ')"

# ---- services -----------------------------------------------------------------------------------------------
in_ns "$NS_SRV" python3 "$ROOT/scripts/lab/server.py" 8000 > "$LAB/server.log" 2>&1 &
SRV_PID=$!
mkdir -p "$LAB/home" "$LAB/state" "$LAB/out"
cat > "$LAB/home/config.toml" <<EOF
[health]
tcp_probe_targets = ["203.0.113.10:8000"]
probe_interval = "1s"
connect_timeout = "2s"
[download]
dir = "$LAB/out"
max_connections_per_path = 4
min_chunk = "1MiB"
max_chunk = "4MiB"
stall_timeout = "3s"
EOF
export MULTINET_HOME="$LAB/home" MULTINET_STATE_DIR="$LAB/state"
start_daemon() {
  "$BIN/multinetd" --port $PORT >> "$LAB/daemon.log" 2>&1 &
  D_PID=$!
  for _ in $(seq 50); do
    "$BIN/multinetctl" status >/dev/null 2>&1 && return
    sleep 0.2
  done
  log "ERROR: daemon did not answer"
}
start_daemon
sleep 3   # let health probing settle
echo "== paths seen by the daemon inside the lab =="
"$BIN/multinetctl" paths | sed 's/^/   /'

rx() { cat "/sys/class/net/$1/statistics/rx_bytes"; }
( while true; do
    printf '%s,%s,%s\n' "$(date +%s.%N)" "$(rx eth-wan1)" "$(rx eth-wan2)"
    sleep 0.25
  done ) > "$LAB/counters.csv" &
SAMPLER=$!

EXPECTED=$(python3 -B -c "import sys; sys.path.insert(0,'$ROOT/scripts/lab'); import server; print(server.expected_sha256($SIZE))")
URL="http://203.0.113.10:8000$FILE?size=$SIZE"
T0=$(date +%s.%N)
"$BIN/multinetctl" download "$URL" --wait --out "$LAB/out/file.bin" > "$LAB/download.log" 2>&1 &
DL_PID=$!
log "download started ($SIZE bytes)"

sleep "$CUT_AT"
T_CUT=$(date +%s.%N)
if [[ "$MODE" == "gateway" ]]; then
  in_ns "$NS_GW1" ip link set g1-srv down
  log "FAULT: gw1 lost its upstream (WAN1 link stays up, internet is gone behind it)"
elif [[ "$MODE" == "link" ]]; then
  ip link set eth-wan1 down
  log "FAULT: eth-wan1 set down"
elif [[ "$MODE" != "daemon" ]]; then
  echo "unknown MODE=$MODE (link|gateway|daemon)" >&2
  exit 2
fi
if [[ "$MODE" == "daemon" ]]; then
  kill -9 "$D_PID"
  wait "$D_PID" 2>/dev/null || true
  D_PID=
  log "FAULT: daemon killed with SIGKILL (no clean shutdown; .part and state file stay on disk)"
fi
sleep 3
echo "== daemon status 3s after the fault =="
if [[ "$MODE" == "daemon" ]]; then
  "$BIN/multinetctl" status 2>&1 | head -2 | sed 's/^/   /' || true
else
  "$BIN/multinetctl" status | sed -n '/paths:/,/proxy:/p' | sed 's/^/   /'
fi
sleep $(( RESTORE_AT - CUT_AT - 3 ))
if [[ "$MODE" == "daemon" ]]; then
  # The CLI of the killed daemon has returned by now. Start a new daemon and give it the same
  # command: the engine must pick up <target>.part and <target>.mnet.json instead of starting over.
  kill "$DL_PID" 2>/dev/null || true
  wait "$DL_PID" 2>/dev/null || true
  start_daemon
  sleep 3
  log "daemon restarted (pid $D_PID); re-issuing the same download command"
  "$BIN/multinetctl" download "$URL" --wait --out "$LAB/out/file.bin" >> "$LAB/download.log" 2>&1 &
  DL_PID=$!
  T_RESTORE=$(date +%s.%N)
else
if [[ "$MODE" == "gateway" ]]; then
  in_ns "$NS_GW1" ip link set g1-srv up
  in_ns "$NS_GW1" ip route replace default via 10.11.0.1
else
  ip link set eth-wan1 up
fi
# A link going down flushes every route that used it (all tables). A real NetworkManager
# re-installs them; here the script does that job.
if [[ "$ROUTING" == "metric" ]]; then
  ip route replace default via 192.168.11.1 dev eth-wan1 metric 100
  ip route replace 192.168.11.0/24 dev eth-wan1 src 192.168.11.2
else
  ip route replace 192.168.11.0/24 dev eth-wan1 src 192.168.11.2 table 101
  ip route replace default via 192.168.11.1 dev eth-wan1 table 101
  ip route replace 192.168.11.0/24 dev eth-wan1 src 192.168.11.2
fi
T_RESTORE=$(date +%s.%N)
log "WAN1 restored (routes re-installed)"
fi

wait "$DL_PID" && DL_RC=0 || DL_RC=$?
DL_PID=
T1=$(date +%s.%N)
kill "$SAMPLER" 2>/dev/null || true

echo
echo "== download result =="
tr '\r' '\n' < "$LAB/download.log" | grep -v '^$' | tail -9 | sed 's/^/   /'
echo
ACTUAL=$(sha256sum "$LAB/out/file.bin" | cut -c1-64)
[[ "$ACTUAL" == "$EXPECTED" ]] && INTEGRITY=PASS || INTEGRITY=FAIL
B1=$(( $(rx eth-wan1) )); B2=$(( $(rx eth-wan2) ))
echo "routing=$ROUTING fault=$MODE file=$FILE single_stream=$SEQ size=$SIZE bytes binaries=$BIN kernel=$(uname -r) date=$(date -Is)" > "$LAB/summary.txt"
python3 - "$LAB/counters.csv" "$T0" "$T_CUT" "$T_RESTORE" "$B1" "$B2" "$SIZE" "$DL_RC" "$MODE" "$SEQ" >> "$LAB/summary.txt" <<'EOF'
import sys
csv, t0, tcut, trest, b1, b2, size, rc, mode, seq = sys.argv[1:11]
t0, tcut, trest = float(t0), float(tcut), float(trest)
rows = []
for line in open(csv):
    f = line.strip().split(",")
    if len(f) == 3:
        rows.append((float(f[0]), int(f[1]), int(f[2])))
rows = [r for r in rows if r[0] >= t0 - 0.3]
base = rows[0] if rows else (t0, int(b1), int(b2))
at_cut = max((r for r in rows if r[0] <= tcut + 0.6), key=lambda r: r[0], default=base)
after = [r for r in rows if r[0] >= trest + 0.5]
w1_total = int(b1) - base[1]
w2_total = int(b2) - base[2]
w1_before = at_cut[1] - base[1]
w2_before = at_cut[2] - base[2]
w1_after = (int(b1) - after[0][1]) if after else 0
w2_after = (int(b2) - after[0][2]) if after else 0
peak = {}
for i in range(1, len(rows)):
    dt = rows[i][0] - rows[i - 1][0]
    if 0 < dt < 1.5:
        for k, idx in (("wan1", 1), ("wan2", 2)):
            peak[k] = max(peak.get(k, 0), (rows[i][idx] - rows[i - 1][idx]) / dt)
mb = lambda b: "%.1f MiB" % (b / 1048576)
print("interface byte counters (kernel /sys, measured independently of the daemon):")
print("  WAN1 total %s | before fault %s | after restore %s | peak %s" % (mb(w1_total), mb(w1_before), mb(w1_after), "%.1f MiB/s" % (peak.get("wan1", 0) / 1048576)))
print("  WAN2 total %s | before fault %s | after restore %s | peak %s" % (mb(w2_total), mb(w2_before), mb(w2_after), "%.1f MiB/s" % (peak.get("wan2", 0) / 1048576)))
print("  file %s | download rc=%s" % (mb(int(size)), rc))
multi = min(w1_total, w2_total) > 0.10 * int(size)
failover = rc == "0"
rejoin = w1_after > 1048576
if seq == "1":
    print("INFO single stream (server ignores Range): WAN1 carried %s, WAN2 %s; one TCP connection at a time, so one link at a time" % (mb(w1_total), mb(w2_total)))
else:
    print("CHECK multi-path (each WAN carried >10%% of the file): %s" % ("PASS" if multi else "FAIL"))
print("CHECK failover (download completed despite the fault): %s" % ("PASS" if failover else "FAIL"))
if seq == "1":
    moved = failover and w1_before > 1048576 and w2_after > 0.1 * int(size)
    print("CHECK single stream restarted on another link (started on WAN1, finished over WAN2): %s" % ("PASS" if moved else "FAIL"))
elif mode == "daemon":
    again = w1_after + w2_after
    print("CHECK resume (daemon killed and restarted; %s of the %s file were fetched again, < 95%% required): %s"
          % (mb(again), mb(int(size)), "PASS" if again < 0.95 * int(size) else "FAIL"))
else:
    print("CHECK rejoin (WAN1 carried data again after restore): %s" % ("PASS" if rejoin else "FAIL"))
EOF
sed 's/^/   /' "$LAB/summary.txt"
echo "CHECK integrity (sha256 equals deterministic lab content): $INTEGRITY"
echo "   expected $EXPECTED"
echo "   actual   $ACTUAL"
printf 'CHECK integrity (sha256 equals deterministic lab content): %s\n   expected %s\n   actual   %s\n' "$INTEGRITY" "$EXPECTED" "$ACTUAL" >> "$LAB/summary.txt"
echo
echo "== stall / requeue events in the daemon log =="
printf '   stalled chunks cancelled: %s\n' "$(grep -c 'stalled chunk cancelled' "$LAB/daemon.log" || true)"
grep -E 'chunk failed|download completed|download started|resuming download' "$LAB/daemon.log" | cut -c1-200 | sed 's/^/   /' | tail -6 || true

STAMP=$(date +%Y%m%d-%H%M%S)
mkdir -p "$EVIDENCE"
OUT="$EVIDENCE/lab-$ROUTING-$MODE${SEQ:+-single-stream}-$STAMP"
mkdir -p "$OUT"
cp "$LAB/counters.csv" "$LAB/summary.txt" "$LAB/download.log" "$LAB/daemon.log" "$LAB/server.log" "$OUT/"
echo "evidence saved to $OUT"
[[ "$INTEGRITY" == PASS && "$DL_RC" == 0 ]] || exit 1
