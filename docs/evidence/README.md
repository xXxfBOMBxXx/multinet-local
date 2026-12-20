# Evidence index

Raw outputs of every test mentioned in the reports, in the order they were produced. Each
folder holds the files the test wrote; nothing in here was edited afterwards (where a note was
needed it was appended and says so).

Machine: one board, kernel `7.0.0-44-generic`, Debian-style userland, **one real uplink**
(USB Wi-Fi, `wlx105a95e71878`) plus a tunnel (`xray_tun`) that owns the system default route,
12 GiB RAM, no swap, user `fbomb` without any capability (`CapEff: 0000000000000000`).

| Folder | What it shows | Result |
|---|---|---|
| `lab-metric-link-20261220-005500` | Lab, desktop routing (two default routes in the main table), WAN1 link cut at 3 s and restored at 6 s | 4 checks PASS |
| `lab-metric-gateway-20261220-005539` | Same routing; WAN1 link stays up but its gateway loses the upstream | 4 checks PASS |
| `lab-policy-link-20261220-005618` | Lab, policy routing (per-interface tables + source rules), link cut | 4 checks PASS |
| `lab-policy-gateway-20261220-005657` | Same routing, gateway fault | 4 checks PASS |
| `lab-metric-daemon-20261220-012303` | Lab, desktop routing; the daemon is killed with `SIGKILL` at 3 s, restarted at 6 s and given the same download command | 4 checks PASS (resume included) |
| `lab-policy-daemon-20261220-012352` | Same with policy routing | 4 checks PASS (resume included) |
| `lab-metric-link-single-stream-20261220-014045` | Server ignores `Range`: one connection carries the file; WAN1 is cut after 32 MiB and the download restarts on WAN2 | 3 checks PASS |
| `live-final-20261219-235219` | Real Wi-Fi uplink: exit address, SOCKS5, HTTP CONNECT, a 39 MiB download with kernel receive counters of Wi-Fi and tunnel | all through the Wi-Fi uplink |
| `live-first-run-20261219` | Daemon log of the first live download (40.9 MB, 40 chunks, 3 stalled chunks re-issued) | completed |
| `pinning-probe.txt` | Output of `scripts/lab/pinning_probe.py`: which socket option moves traffic off the default route | only `SO_BINDTODEVICE` |
| `refused-pinning-20261219-235011` | Pinning made to fail (`MULTINET_BIND=none`): exit lookup, SOCKS5 and a download must fail instead of using the default route | refused, nothing leaked |
| `rejected-unicast-if-20261219-233253` | The daemon forced onto `IP_UNICAST_IF`: exit address equal to the default route's (the tunnel) | rejected as a fallback |
| `package-and-api-final` | `scripts/verify-package.sh` on the final `.deb`: unpacked, its user unit started as shipped (hardening active), token/Host checks, exit address, proxies, a small download, clean stop, and the read-only failure message | 18 PASS |
| `under-memory-pressure-20261220/` | Four lab runs made while the machine was out of memory (kernel OOM kills at 00:05 and 00:17, reboot at 00:36). One run (`lab-metric-gateway-20261220-001343`) took 87 s instead of 19 s | see the report |

## Lab folders

`summary.txt` — parameters, kernel byte counters per WAN, the three checks and the SHA-256
comparison. `counters.csv` — `/sys/class/net/<wan>/statistics/rx_bytes` sampled every 250 ms,
independent of the daemon. `download.log` — what `multinetctl download --wait` printed.
`daemon.log`, `server.log` — both sides of the transfer.

The seven top-level `lab-*` folders were produced by the binaries that are inside the final
`.deb`. Every lab run exits non-zero if the download or the SHA-256 check fails; the script
removes its 512 MiB working file afterwards, the logs are what is kept.

## Live folders

`live-final` was recorded on the build right before the last code change (a startup error
message; see the report). The live checks of the final build itself are in
`package-and-api-final`, run under the packaged systemd unit.

In `package-and-api-final/summary.txt` is the untouched output of `scripts/verify-package.sh`
run against the final `.deb` (its SHA-256 is the first line of the file); the dashboard page
itself is public and holds no data, which is why it is fetched with a token but not listed as
a check.

## Not in here

Nothing was run on Windows; the NSIS installer, the CI workflow and `dpkg -i` as root were
never executed.
