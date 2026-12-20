//! Domain model shared by every MultiNet Local component.
//!
//! Everything that crosses the daemon boundary (API, CLI, UI) is a plain serialisable value
//! from this module.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// How a local interface is connected to the outside world.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    #[default]
    Unknown,
    /// Wired Ethernet NIC (also VM paravirtual NICs).
    Lan,
    Wifi,
    /// Phone / USB network sharing (RNDIS, NCM, iPhone Ethernet).
    UsbTethering,
    /// Cellular modem (QMI / MBIM / RNDIS modem).
    MobileModem,
    /// PPP link such as PPPoE: a real uplink carried over another interface.
    Ppp,
    /// TUN / TAP / WireGuard / GRE style device. Its traffic rides on *some other* path.
    Tunnel,
    /// Bridge / VLAN / bond / veth / other layer-2 virtual device.
    Virtual,
    Loopback,
}

impl LinkKind {
    pub fn is_tunnel(self) -> bool {
        self == Self::Tunnel
    }

    /// Devices whose capacity comes from another device listed in the inventory.
    pub fn rides_on_lower_device(self) -> bool {
        matches!(self, Self::Virtual | Self::Ppp)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Unknown => "Network",
            Self::Lan => "Ethernet",
            Self::Wifi => "Wi-Fi",
            Self::UsbTethering => "USB Tethering",
            Self::MobileModem => "Mobile Modem",
            Self::Ppp => "PPP",
            Self::Tunnel => "Tunnel",
            Self::Virtual => "Virtual",
            Self::Loopback => "Loopback",
        }
    }
}

/// Where the DNS servers of an interface were learned from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsSource {
    #[default]
    None,
    /// systemd-resolved owns DNS; lookups are issued per-link through its varlink API.
    SystemResolved,
    /// Global servers from `/etc/resolv.conf` (or the Windows adapter configuration).
    SystemConfig,
    /// Per-path override from the MultiNet Local configuration.
    Static,
}

/// A network interface as seen by the operating system.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Interface {
    pub index: u32,
    pub name: String,
    /// OS-level alias (`ip link set alias`), when set.
    pub alias: Option<String>,
    pub mac: Option<String>,
    pub kind: LinkKind,
    /// Kernel driver bound to the device, when known.
    pub driver: Option<String>,
    /// Hardware bus: `usb`, `pci`, `sdio`, `platform`, ...
    pub bus: Option<String>,
    /// Lower device for bridges / VLANs / bonds / macvlans.
    pub parent: Option<String>,
    pub mtu: u32,
    /// Administrative state (`ip link set up`).
    pub up: bool,
    /// Lower layer is up (carrier present / associated).
    pub carrier: bool,
    /// Globally scoped addresses only (no link-local, no loopback).
    pub addrs: Vec<Cidr>,
    /// Next hops of default routes that use this interface.
    pub gateways: Vec<IpAddr>,
    pub has_default_route: bool,
    pub default_route_metric: Option<u32>,
    pub dns: Vec<IpAddr>,
    pub dns_source: DnsSource,
    /// Link-layer speed in Mbit/s when the OS reports one.
    pub link_speed_mbps: Option<f64>,
    /// Wi-Fi signal in dBm when known.
    pub signal_dbm: Option<f32>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    /// MAC of a gateway when the neighbour table already knows it.
    pub gateway_mac: Option<String>,
    /// Platform scratch data used to classify the device before it is published.
    #[serde(skip)]
    pub(crate) info_kind: Option<String>,
    #[serde(skip)]
    pub(crate) link_type_hint: u16,
}

impl Interface {
    pub fn oper_up(&self) -> bool {
        self.up && self.carrier
    }

    /// First globally scoped IPv4 address.
    pub fn ipv4(&self) -> Option<std::net::Ipv4Addr> {
        self.addrs.iter().find_map(|a| match a.addr {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        })
    }

    /// First internet-routable IPv6 address (2000::/3); ULA and link-local do not count.
    pub fn ipv6_global(&self) -> Option<std::net::Ipv6Addr> {
        self.addrs.iter().find_map(|a| match a.addr {
            IpAddr::V6(v6) if v6.is_global_unicast_routable() => Some(v6),
            _ => None,
        })
    }

    pub fn gateway_v4(&self) -> Option<std::net::Ipv4Addr> {
        self.gateways.iter().find_map(|g| match g {
            IpAddr::V4(v4) => Some(*v4),
            IpAddr::V6(_) => None,
        })
    }
}

trait Ipv6Routable {
    fn is_global_unicast_routable(&self) -> bool;
}

impl Ipv6Routable for std::net::Ipv6Addr {
    fn is_global_unicast_routable(&self) -> bool {
        // 2000::/3 = global unicast. `Ipv6Addr::is_global` (unstable at the MSRV) also accepts
        // special-purpose ranges that never reach the public internet.
        let seg = self.segments()[0];
        (seg & 0xe000) == 0x2000
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Cidr {
    pub addr: IpAddr,
    pub prefix: u8,
}

/// Why an interface cannot carry internet traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExclusionReason {
    LinkDown,
    NoAddress,
    NoDefaultRoute,
}

impl ExclusionReason {
    pub fn label(self) -> &'static str {
        match self {
            Self::LinkDown => "link is down",
            Self::NoAddress => "no IP address",
            Self::NoDefaultRoute => "no default route (LAN-only interface)",
        }
    }
}

/// How confident we are that a path has capacity of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Independence {
    /// Not evaluated yet.
    #[default]
    Unverified,
    /// Own physical hardware, no evidence of sharing.
    Independent,
    /// A tunnel: its carrier interface is unknown, so its capacity may be borrowed.
    TunnelOverUnknownLink,
    /// Shares the same router (gateway MAC) with at least one other path.
    SharedGateway,
}

/// A usable or potentially usable internet path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Path {
    /// Stable identifier across renames (`mac-<addr>` for hardware, `name-<if>` otherwise).
    pub id: String,
    pub label: String,
    pub interface: Interface,
    /// Enabled by the user (tunnels start disabled because their carrier is unverified).
    pub enabled: bool,
    pub exclusion: Option<ExclusionReason>,
    pub independence: Independence,
    /// Paths in the same group draw from the same physical uplink.
    pub uplink_group: String,
}

/// Connection-selection policy for the local proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Policy {
    /// Balanced, weighted by measured capacity, latency and stability.
    #[default]
    Auto,
    /// Spread new connections evenly across healthy paths.
    Balanced,
    /// Favour the path with the highest measured throughput.
    MaxThroughput,
    /// Always the healthiest low-latency path; others only on failure.
    LowestLatency,
}

impl Policy {
    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "Auto",
            Self::Balanced => "Balanced",
            Self::MaxThroughput => "Maximum throughput",
            Self::LowestLatency => "Lowest latency",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PathState {
    #[default]
    Unknown,
    Up,
    Degraded,
    Down,
}

/// Rolling health figures for one path.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct PathMetrics {
    /// Exponentially smoothed TCP handshake time to a probe target, in ms.
    pub latency_ms: Option<f64>,
    /// Exponentially smoothed absolute difference between successive RTTs, in ms.
    pub jitter_ms: Option<f64>,
    /// Fraction of failed probes in the sliding window (0..=1).
    pub packet_loss: f64,
    /// Smoothed downstream throughput measured on live transfers, in bit/s.
    pub bandwidth_down_bps: Option<f64>,
    /// ICMP round trip to the gateway, in ms. `Some` with `latency_ms: None` means
    /// "router answers, internet does not".
    pub gateway_latency_ms: Option<f64>,
    /// Result of the optional real-HTTP check.
    pub internet_ok: Option<bool>,
    pub state: PathState,
    pub consecutive_failures: u32,
    pub state_changed_unix: Option<u64>,
}

/// Byte counters for one path since daemon start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Counters {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    /// Subset of `rx_bytes` fetched by the download engine.
    pub engine_rx_bytes: u64,
    /// Subset of `rx_bytes` relayed through the local proxy.
    pub proxy_rx_bytes: u64,
    pub probe_tx_packets: u64,
}

/// Result of the optional exit-address check for one path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitInfo {
    pub path_id: String,
    pub addresses: Vec<IpAddr>,
    pub error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_routable_accepts_only_global_unicast() {
        assert!("2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().is_global_unicast_routable());
        assert!("2606:4700::1111".parse::<std::net::Ipv6Addr>().unwrap().is_global_unicast_routable());
        assert!(!"fd00::1".parse::<std::net::Ipv6Addr>().unwrap().is_global_unicast_routable());
        assert!(!"fe80::1".parse::<std::net::Ipv6Addr>().unwrap().is_global_unicast_routable());
        assert!(!"::1".parse::<std::net::Ipv6Addr>().unwrap().is_global_unicast_routable());
    }

    #[test]
    fn interface_address_selectors() {
        let mut itf = Interface::default();
        itf.addrs = vec![
            Cidr { addr: "10.0.0.5".parse().unwrap(), prefix: 24 },
            Cidr { addr: "fd00::5".parse().unwrap(), prefix: 64 },
            Cidr { addr: "2606:4700::5".parse().unwrap(), prefix: 64 },
        ];
        itf.gateways = vec!["fe80::1".parse().unwrap(), "10.0.0.1".parse().unwrap()];
        assert_eq!(itf.ipv4(), Some("10.0.0.5".parse().unwrap()));
        assert_eq!(itf.ipv6_global(), Some("2606:4700::5".parse().unwrap()));
        assert_eq!(itf.gateway_v4(), Some("10.0.0.1".parse().unwrap()));
        assert!(!itf.oper_up());
    }
}
