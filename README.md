# MultiNet Local

**A link-aware segmented download engine, a multipath local proxy and a fast failover layer
for Linux (Debian/Ubuntu) and Windows — with no server of your own.**

If a machine has two or more independent internet connections (LAN + Wi-Fi, USB tethering,
a modem), MultiNet Local uses them at the same time:

| What | How |
|---|---|
| **One file, several links** | Splits the download into byte ranges and fetches them over every healthy link (server must support HTTP `Range`). Failed or stalled ranges move to another link. |
| **A proxy other apps can use** | Local SOCKS5 and HTTP CONNECT proxy on `127.0.0.1`. Each new connection is assigned to a healthy link by the chosen policy; if that dial fails the next-best link is tried. |
| **Failover** | Probes each link through that link. A link is dropped after repeated failures and used again once it recovers; queued work is re-scheduled without restarting the download. |
| **Resume** | Progress is written at its final offsets and mirrored to a `.mnet.json` state file, so a cut connection resumes without re-fetching finished ranges. |

## What it is not

MultiNet Local **does not bond a single TCP stream**. Without a cooperating endpoint on the
far side (a VPN server, an MPTCP proxy, a TLB box) one connection cannot use two uplinks. A
server that ignores `Range` is therefore downloaded sequentially on one healthy link and
restarted on another link if that one fails. Existing proxy connections stay on the
link they started on: TCP sockets cannot move between interfaces.

## Quick start

```sh
cargo build --release -p multinet-daemon -p multinet-cli     # needs libssl-dev on Debian/Ubuntu
multinetctl daemon            # start multinetd in the background (loopback API + web UI)
multinetctl paths             # what was discovered, and why other interfaces are excluded
multinetctl proxy-enable      # SOCKS5 on 127.0.0.1:1080, HTTP CONNECT on 127.0.0.1:3128
multinetctl download https://example.com/file.iso --wait
multinetctl open              # dashboard at http://127.0.0.1:17923/?token=...
```

Point any SOCKS5-aware program at `127.0.0.1:1080`, or set it as the system HTTP proxy
(`127.0.0.1:3128`). Policies: `auto`, `balanced`, `max_throughput`, `lowest_latency`
(`multinetctl policy balanced`).

On Debian/Ubuntu you can also install the package: `scripts/build-deb.sh` produces
`target/packages/multinet-local_<version>_amd64.deb`; it ships a per-user systemd unit
(`systemctl --user enable --now multinet-local`).

## How paths are discovered

Every interface with a globally scoped address and a default route is a path. Others are
listed with the reason they were excluded (link down, no address, LAN-only). The daemon
reports for each path its name, MAC, addresses, gateway, DNS, connection type (Ethernet,
Wi-Fi, USB tethering, mobile modem, PPP, tunnel, virtual), link state, latency, jitter,
loss and measured throughput.

- **Tunnels start disabled.** A TUN/TAP/WireGuard adapter usually rides on one of the other
  interfaces, so its capacity is not its own. Enable it explicitly if it is a real second
  uplink. This machine, for example, shows one Wi-Fi link plus a tunnel over it: the daemon
  reports exactly one usable path.
- **Shared routers are flagged.** Paths whose gateway is the same device are marked
  `shared_gateway`; VLANs on one card share an uplink group.
- **No routing table changes.** Every socket the daemon opens is bound to one interface
  (`SO_BINDTODEVICE` on Linux, `IP_UNICAST_IF` on Windows). Nothing depends on the system
  default route and nothing is rewritten. On Linux this needs no privilege: the kernel checks
  `CAP_NET_RAW` only when an already bound socket is re-bound, and every connection gets a
  fresh socket. If the kernel refuses `SO_BINDTODEVICE`, the status shows `no interface
  pinning` and connections fail — the daemon never quietly falls back to the default route.
  (`IP_UNICAST_IF` was tried as a Linux fallback and rejected: the kernel accepts it, but TCP
  connections still leave through the default route. `scripts/lab/pinning_probe.py` shows it.)

## Proven here, and not

Raw outputs are in `docs/evidence/` (start with `docs/evidence/README.md`); the write-up is
in `docs/reports/`. In short:

- Unit tests: `cargo test --workspace` — 54 passed (core 42, engine 6, ipc 2, proxy 4).
- Package: the `.deb` is unpacked and its per-user unit is started as shipped (hardening
  active: read-only file system outside the daemon's directories, system-call filter); the
  daemon answers the API with the token, refuses a foreign `Host` header (403) and missing
  tokens (401), exits through the pinned interface, serves SOCKS5 and HTTP CONNECT and stops
  cleanly.
- Lab (`scripts/lab/run.sh`, rootless network namespaces): a 512 MiB file over two links
  with different capacities (8 and 24 MiB/s). Both links carry data and the SHA-256 matches
  in every run. Three faults, each run in both routing layouts (`ROUTING=metric` — two default
  routes in the main table, as on a desktop — and `ROUTING=policy`, per-interface tables):
  the WAN1 link is cut at 3 s and restored at 6 s; WAN1 stays up but its gateway loses the
  upstream; the daemon is killed with `SIGKILL` at 3 s and the download resumes on a restarted
  daemon. **6 of 6 runs pass**. Link faults: 25–28 MiB/s aggregate, WAN1 carries 124–145 MiB
  and WAN2 369–389 MiB of the file, WAN1 carries data again after the restore. Daemon kill:
  the restarted daemon logs `resumed_bytes=…` (about 62 MiB already on disk) and fetches the
  remaining 417–421 MiB. A seventh run uses a server that ignores `Range`: one connection
  carries the file, WAN1 is cut after 32 MiB, the download restarts on WAN2 and completes
  with the right SHA-256. The byte counts come from the kernel's
  `/sys/class/net/*/statistics`, not from the daemon.
- Live, one real Wi-Fi uplink, as a user without any capability, while a tunnel owns the
  default route: exit address, SOCKS5 and HTTP CONNECT all show the Wi-Fi uplink
  (`2.177.35.21`) and not the tunnel's (`86.38.98.67`); a 39 MiB download through the engine
  raised the Wi-Fi interface's kernel receive counter by 48.7 MiB and the tunnel's by 6.9 MiB
  (other traffic of the machine).
- Refusal path: with pinning made to fail (`MULTINET_BIND=none`), the status reports
  `no interface pinning`, and exit lookup, SOCKS5 and downloads fail — nothing leaves through
  the default route.
- **Not** proven: anything on Windows beyond `cargo check --target x86_64-pc-windows-msvc`
  (never run there; NSIS installer untested); multi-path on real physical links (the lab is
  virtual; the machine this was built on has one uplink); `dpkg -i` as root (the package was
  unpacked with `dpkg-deb -x` and, in an earlier check, with `dpkg --instdir` inside a user
  namespace, its maintainer scripts run by hand); the CI workflow (never executed).

## Configuration

`~/.config/multinet-local/config.toml` (Linux) or `%APPDATA%\multinet-local\config.toml`
(Windows). Unknown keys are rejected; every value is validated with a message naming the
key. `multinetctl config` prints the effective configuration.

```toml
[health]
probe_interval = "2s"
tcp_probe_targets = ["1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443"]
fail_threshold = 3

[download]
dir = "~/Downloads"
max_connections_per_path = 6

[proxy]
enabled = false
socks_port = 1080
http_port = 3128
policy = "auto"          # auto | balanced | max_throughput | lowest_latency

[[paths.overrides]]
name = "tun0"            # enable a tunnel that is a real uplink
enabled = true
```

The proxy listens on loopback only. Binding it to another address requires
`allow_lan = true`. Passwords are never written to the config file: use
`multinetctl passwd` (owner-only file; DPAPI-encrypted on Windows).

## Layout

```
crates/multinet-core      platform layer, discovery, config, per-path DNS, health, meters
crates/multinet-engine    segmented downloader (work stealing, resume, ramp-up)
crates/multinet-proxy     SOCKS5 + HTTP CONNECT proxy and path selection
crates/multinet-ipc       local API client and daemon discovery
crates/multinet-daemon    multinetd: loopback HTTP API + web UI
crates/multinet-cli       multinetctl
ui/index.html             dashboard (served by the daemon)
scripts/lab               rootless multi-path test lab (run.sh) and pinning_probe.py
scripts/build-deb.sh      .deb packaging
scripts/verify-package.sh unpacks the .deb, runs its systemd unit, checks API and proxies
docs/evidence             raw test outputs; docs/reports the write-up
```

## Known limits

- No SOCKS `UDP ASSOCIATE` (uTP/DHT inside BitTorrent), no `BIND`, no plain absolute-form
  HTTP proxying (HTTPS via CONNECT works).
- Gateway ICMP probes are Linux-only (and only where the OS allows unprivileged ping
  sockets); everywhere else health uses TCP handshakes.
- No checksum verification of downloaded files yet.
- The control channel is loopback HTTP with a random token, not a Unix socket or named pipe.
- No Tauri/tray shell yet: the dashboard runs in your browser.
- The engine writes chunks with blocking file I/O from its async tasks. On a healthy disk
  this is invisible; when the host ran out of memory (no swap, page cache gone) one lab run's
  supervisor loop missed 48 s and the last 10 MiB took a minute. Moving the writes to a
  blocking thread pool is the next engine change.
- A single-stream download (no `Range`) starts on the healthy link with the lowest latency,
  not the one with the most capacity; in the lab that was the 8 MiB/s link while a 24 MiB/s
  link was idle. It moves only when its link fails.
- With a single link the engine cannot beat the link; one live run measured a lower aggregate
  than the single-connection peak (129 vs 349 KiB/s on a noisy Wi-Fi uplink), another a higher
  one (420 vs 186 KiB/s). Its purpose is several links.

## License

MIT OR Apache-2.0, at your option.
