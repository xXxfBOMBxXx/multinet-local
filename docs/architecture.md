# Architecture

```
                ┌──────────────────────────── multinetd (user process) ───────────────────────────┐
 applications   │  ┌──────────┐   paths + health   ┌───────────┐   selection   ┌─────────────────┐  │
 (browser,      │  │ discovery│ ─────────────────▶ │  health   │ ─────────────▶ │ proxy           │  │
 curl, ...)     │  │ (rtnetlink│   every 3 s       │  monitor  │   per second   │ SOCKS5 / CONNECT│  │
      │         │  │ / Win32) │                    │ TCP + ICMP│                └───────┬─────────┘  │
      │ SOCKS5  │  └──────────┘                    └───────────┘                        │ dial      │
      │ CONNECT │  ┌────────────────────────┐    ┌──────────────────────────┐           ▼           │
      └────────▶ │  │ engine: range plan,    │──▶ │ per-path dialer          │ ────────────────────────┼──▶ eth0
                │  │ workers, re-queue,     │    │ DNS on the path, pinned  │ ────────────────────────┼──▶ wlan0
 loopback API ◀─┤  │ resume state           │    │ socket, TLS, HTTP/1.1    │ ────────────────────────┼──▶ usb0
                │  └────────────────────────┘    └──────────────────────────┘                       │
                └─────────────────────────────────────────────────────────────────────────────────────┘
```

## Interface pinning instead of routing changes

A socket is bound to exactly one interface before it connects:

| Platform | Mechanism | Fallback | Needs privilege |
|---|---|---|---|
| Linux | `SO_BINDTODEVICE` | none — the connection fails | none for a fresh socket: kernels from 5.4 to 7.0 check `CAP_NET_RAW` only when an already bound socket is re-bound |
| Windows | `IP_UNICAST_IF` (index in network byte order) | — | none |

There is deliberately no fallback on Linux. `IP_UNICAST_IF` looks like one (it is accepted
without any privilege) but the kernel never consults it for TCP connections: `tcp_v4_connect`
passes `sk_bound_dev_if` to the route lookup and nothing else. Measured on the machine this was
built on, which has a tunnel owning the default route:

| Socket option | Exit address |
|---|---|
| none | `86.38.98.67` (the tunnel) |
| source address of the Wi-Fi bound | `86.38.98.67` (the tunnel) |
| `IP_UNICAST_IF` = Wi-Fi | `86.38.98.67` (the tunnel) |
| `SO_BINDTODEVICE` = Wi-Fi, run as a user without any capability | `2.190.192.7` (the Wi-Fi uplink) |

`scripts/lab/pinning_probe.py` reproduces this on any machine. Had the daemon "fallen back"
to `IP_UNICAST_IF`, an unprivileged user would have seen every download and every proxied
connection leave through the default route while the dashboard claimed several paths. So when
the kernel refuses `SO_BINDTODEVICE`, the capability summary says `no interface pinning` and
the connection fails.

Consequences:

- The data plane, the health probes and the proxy never use the system default route, so a
  VPN tunnel that captures the default route (common with proxy clients) does not swallow
  the daemon's traffic.
- Policy routing is not required and the daemon does not install routes or rules. A link that
  has its own routing table works as well as a NetworkManager-style multi-metric main table;
  the lab runs both layouts (`ROUTING=policy` / `ROUTING=metric`).
- Because all of the daemon's traffic is pinned, a loop can only form if the *client* of the
  proxy is itself the tunnel carrying one of the paths. The proxy therefore refuses
  loopback connections whose process name matches a known tunnel client (`peer_process`
  via `SO_PEERCRED` on Linux) and logs it.

## DNS per path

Names are resolved on the path that will connect: static servers from the rule, then
systemd-resolved's per-link lookup (`ResolveHostname` with `ifindex`), with the system
resolver running concurrently as a fallback and a 60 s cache. Each uplink therefore sees the
CDN edges of its own provider.

## Health

Every `probe_interval` a path dials the probe targets through its own interface, trying the
next target after a failure; the path is unreachable only when none answers. Metrics:
EWMA latency, EWMA jitter, loss over a 20-probe window. `fail_threshold` consecutive
failures mark the path down, `recover_threshold` successes bring it back. An optional ICMP
echo to the gateway separates "router down" from "internet down".

## Download engine

1. **Probe** — `GET` with `Range: bytes=0-0`, following redirects. A `206` means ranges are
   honoured and gives the size; a `200` means sequential mode. `ETag` is kept for `If-Range`.
2. **Plan** — the missing ranges of the file become a queue. Each path first runs a single
   connection for two seconds (ramps up afterwards), which also yields the path's measured
   single-connection speed shown next to the aggregate.
3. **Work stealing** — a worker takes the next range, sized by its path's measured rate. A
   failed or stalled range returns to the queue with what was already written credited, and
   is picked up by whichever path asks next.
4. **Durability** — writes go to `<target>.part` at their final offsets; the set of finished
   ranges is flushed to `<target>.mnet.json`. On start, a state file that matches URL,
   `ETag` and size resumes the download; anything else is discarded.
5. **Finish** — size check, rename to the target, state file removed.

## Security model

- Control API and web UI bind to `127.0.0.1` only, require a random per-run token (written
  owner-only to the state directory), and reject unexpected `Host` headers.
- Proxy listens on loopback; another address requires `allow_lan = true`. Optional
  username/password (`multinetctl passwd`): stored owner-only, DPAPI-encrypted on Windows.
- Config files are written `0600`; secrets never appear in logs (`SecretString` masks
  itself). Unknown configuration keys are rejected; every field is validated.
- No telemetry and no outbound traffic other than the user's own downloads, probes and
  optional exit-address checks (`multinetctl exit-ip`).
