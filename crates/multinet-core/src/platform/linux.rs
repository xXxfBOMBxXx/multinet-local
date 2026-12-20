//! Linux platform layer.
//!
//! * **Inventory**: read-only rtnetlink dumps (`RTM_GETLINK` / `GETADDR` / `GETROUTE` /
//!   `GETNEIGH`), enriched from sysfs and `/proc/net/wireless`. No privileges are needed and
//!   no external tools are spawned.
//! * **Interface pinning**: `SO_BINDTODEVICE` only. It needs no capability for a fresh socket
//!   (`CAP_NET_RAW` is checked only when an already bound socket is re-bound); `IP_UNICAST_IF`
//!   does not steer TCP connections and is deliberately not used.
//! * **Latency**: unprivileged ICMP echo ("ping") sockets, pinned like every other socket.

use std::{
    collections::HashMap,
    fs,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::unix::io::RawFd,
    path::PathBuf,
    ptr,
    sync::OnceLock,
    time::{Duration, Instant},
};

use socket2::{Domain, Protocol, Socket, Type};

use crate::platform::{BindMethod, Capabilities};
use crate::model::{Cidr, DnsSource, Interface, LinkKind};

// ---- rtnetlink ABI (UAPI; stable since Linux 2.4) -------------------------------- -----------------------

const NL_HDR: usize = 16;
const NLMSG_NOOP: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_DUMP: u16 = 0x300;
const RTM_GETLINK: u16 = 18;
const RTM_GETADDR: u16 = 22;
const RTM_GETROUTE: u16 = 26;
const RTM_GETNEIGH: u16 = 30;
const RTM_NEWLINK: u16 = 16;
const RTM_NEWADDR: u16 = 20;
const RTM_NEWROUTE: u16 = 24;
const RTM_NEWNEIGH: u16 = 28;

const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_LINKINFO: u16 = 18;
const IFLA_IFALIAS: u16 = 21;
const IFLA_INFO_KIND: u16 = 1;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const RT_SCOPE_UNIVERSE: u8 = 0;

const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_TABLE: u16 = 15;
const RTN_UNICAST: u8 = 1;
const RT_TABLE_LOCAL: u32 = 255;
const RTM_F_CLONED: u32 = 0x200;

const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
/// REACHABLE | STALE | DELAY | PROBE | PERMANENT
const NUD_VALID: u16 = 0x02 | 0x04 | 0x08 | 0x10 | 0x80;

const AF_UNSPEC: u8 = 0;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;

const IFF_UP: u32 = 0x1;
const IFF_LOWER_UP: u32 = 0x1_0000;

const ARPHRD_ETHER: u16 = 1;
const ARPHRD_INFINIBAND: u16 = 32;
const ARPHRD_LOOPBACK: u16 = 772;

/// link info kinds that encapsulate traffic in *another* interface.
const TUNNEL_KINDS: &[&str] = &[
    "tun", "tap", "wireguard", "wg", "gre", "gretap", "ip6gre", "ip6gretap", "ipip", "sit", "vti", "vti6",
    "ip6tnl", "erspan", "ip6erspan", "xfrm", "xfrminterface", "l2tpeth", "6to4", "ip4ip6",
];
/// link info kinds that virtualise layer 2 on top of other interfaces.
const VIRTUAL_KINDS: &[&str] = &[
    "veth", "bridge", "vlan", "macvlan", "macvtap", "ipvlan", "ipvtap", "vxlan", "geneve", "dummy", "bond",
    "team", "openvswitch", "gtp", "nlmon", "ifb", "vrf", "bareudp", "netdevsim", "batadv", "hsr", "netkit",
];
/// Drivers of cellular modems presented as network cards.
const MODEM_DRIVERS: &[&str] = &[
    "qmi_wwan", "cdc_mbim", "sierra_net", "cdc_wdm", "hso", "gobi_net", "huawei_cdc_ncm", "mhi_net", "wwan",
    "rndis_wlan",
];
/// Drivers used by phones and other hosts sharing their connection over USB.
const TETHER_DRIVERS: &[&str] = &[
    "rndis_host", "cdc_ether", "cdc_ncm", "ipheth", "cdc_subset", "usbnet", "lg-vl600", "cdc-ncm",
];

// ---- small parsing helpers ---------------------------------------------------------------------------------

fn u16_at(b: &[u8], off: usize) -> io::Result<u16> {
    let chunk = b.get(off..off + 2).ok_or_else(corrupt)?;
    Ok(u16::from_ne_bytes([chunk[0], chunk[1]]))
}

fn u32_at(b: &[u8], off: usize) -> io::Result<u32> {
    let chunk = b.get(off..off + 4).ok_or_else(corrupt)?;
    Ok(u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
}

fn i32_at(b: &[u8], off: usize) -> io::Result<i32> {
    Ok(u32_at(b, off)? as i32)
}

fn corrupt() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "malformed rtnetlink message")
}

/// `length`-prefixed attributes that follow a fixed-size header of `skip` bytes.
fn attrs<'a>(payload: &'a [u8], skip: usize) -> Vec<(u16, &'a [u8])> {
    nested(payload.get(skip..).unwrap_or(&[]))
}

fn nested<'a>(data: &'a [u8]) -> Vec<(u16, &'a [u8])> {
    let mut out = Vec::new();
    let mut off = 0;
    while off + 4 <= data.len() {
        let len = u16::from_ne_bytes([data[off], data[off + 1]]) as usize;
        if len < 4 || off + len > data.len() {
            break;
        }
        let ty = u16::from_ne_bytes([data[off + 2], data[off + 3]]);
        out.push((ty, &data[off + 4..off + len]));
        off += (len + 3) & !3;
    }
    out
}

fn attr_bytes<'a>(attrs: &'a [(u16, &'a [u8])], want: u16) -> Option<&'a [u8]> {
    attrs.iter().find(|(t, _)| *t == want).map(|(_, d)| *d)
}

fn attr_u32(attrs: &[(u16, &[u8])], want: u16) -> Option<u32> {
    attr_bytes(attrs, want).filter(|d| d.len() == 4).map(|d| u32::from_ne_bytes([d[0], d[1], d[2], d[3]]))
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

fn parse_ip(family: u8, bytes: &[u8]) -> Option<IpAddr> {
    match (family, bytes.len()) {
        (AF_INET, 4) => Some(IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))),
        (AF_INET6, 16) => Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?))),
        _ => None,
    }
}

fn format_mac(b: &[u8]) -> Option<String> {
    if b.len() != 6 || b.iter().all(|&x| x == 0) {
        return None;
    }
    Some(b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":"))
}

/// Visit every netlink message in `buf`. Returns `Ok(true)` once DONE (or a successful ACK) is seen.
fn walk_messages<'a>(
    buf: &'a [u8],
    mut visit: impl FnMut(u16, &'a [u8]) -> io::Result<()>,
) -> io::Result<bool> {
    let mut off = 0;
    while off + NL_HDR <= buf.len() {
        let len = u32_at(buf, off)? as usize;
        if len < NL_HDR || off + len > buf.len() {
            return Err(corrupt());
        }
        let ty = u16_at(buf, off + 4)?;
        let payload = &buf[off + NL_HDR..off + len];
        match ty {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => {
                let code = i32_at(payload, 0)?;
                if code == 0 {
                    return Ok(true);
                }
                return Err(io::Error::from_raw_os_error(-code));
            }
            NLMSG_NOOP => {}
            _ => visit(ty, payload)?,
        }
        off += (len + 3) & !3;
    }
    if off != buf.len() {
        return Err(corrupt());
    }
    Ok(false)
}

struct NlSock {
    fd: RawFd,
}

impl NlSock {
    fn open() -> io::Result<Self> {
        // SAFETY: plain socket(2); the returned descriptor is checked before use.
        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let sock = Self { fd };
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // SAFETY: `addr` is a fully initialised sockaddr_nl that outlives the call.
        if unsafe {
            libc::bind(fd, ptr::from_ref(&addr).cast(), size_of::<libc::sockaddr_nl>() as libc::socklen_t)
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        let size: libc::c_int = 1 << 21;
        // SAFETY: valid descriptor and a pointer to an initialised integer.
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                ptr::from_ref(&size).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        let tv = libc::timeval { tv_sec: 3, tv_usec: 0 };
        // SAFETY: valid descriptor and a pointer to an initialised timeval.
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                ptr::from_ref(&tv).cast(),
                size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
        Ok(sock)
    }

    /// Dump one netlink table; replies carry the RTM_NEW* type, so pass it as `reply_type`.
    fn dump(&self, msg_type: u16, reply_type: u16, family: u8) -> io::Result<Vec<Vec<u8>>> {
        const REQ_LEN: usize = NL_HDR + 4; // nlmsghdr + rtgenmsg padded to 4 bytes
        let mut req = [0u8; REQ_LEN];
        req[0..4].copy_from_slice(&(REQ_LEN as u32).to_ne_bytes());
        req[4..6].copy_from_slice(&msg_type.to_ne_bytes());
        req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
        req[8..12].copy_from_slice(&1u32.to_ne_bytes());
        req[NL_HDR] = family;
        // SAFETY: `req` outlives the call; a dump request is a single datagram.
        if unsafe { libc::send(self.fd, ptr::from_ref(&req).cast(), REQ_LEN, 0) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut out = Vec::new();
        let mut buf = vec![0u8; 1 << 17];
        loop {
            // SAFETY: `buf` is valid for writes of exactly its own length.
            let n = unsafe { libc::recv(self.fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            let n = n as usize;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "rtnetlink dump ended without NLMSG_DONE"));
            }
            let done = walk_messages(&buf[..n], |ty, payload| {
                if ty == reply_type {
                    out.push(payload.to_vec());
                }
                Ok(())
            })?;
            if done {
                return Ok(out);
            }
        }
    }
}

impl Drop for NlSock {
    fn drop(&mut self) {
        // SAFETY: `fd` was returned by socket(2) and is closed exactly once.
        unsafe { libc::close(self.fd) };
    }
}

// ---- classification ----------------------------------------------------------------------------------------

fn classify(
    link_type: u16,
    info_kind: Option<&str>,
    bus: Option<&str>,
    driver: Option<&str>,
    devtype: Option<&str>,
    wireless: bool,
    has_device: bool,
) -> LinkKind {
    if link_type == ARPHRD_LOOPBACK {
        return LinkKind::Loopback;
    }
    let base = if let Some(kind) = info_kind {
        if TUNNEL_KINDS.contains(&kind) {
            LinkKind::Tunnel
        } else if VIRTUAL_KINDS.contains(&kind) {
            LinkKind::Virtual
        } else if kind == "ppp" {
            LinkKind::Ppp
        } else {
            LinkKind::Unknown
        }
    } else if !has_device && !matches!(link_type, ARPHRD_ETHER | ARPHRD_INFINIBAND | 801) {
        // No hardware behind it and not Ethernet/802.11/InfiniBand: TUN, PPP, GRE, SIT...
        LinkKind::Tunnel
    } else {
        LinkKind::Unknown
    };
    if base != LinkKind::Unknown {
        return base;
    }
    match devtype {
        Some("wlan") => return LinkKind::Wifi,
        Some("wwan") => return LinkKind::MobileModem,
        _ => {}
    }
    if driver.is_some_and(|d| MODEM_DRIVERS.contains(&d)) {
        return LinkKind::MobileModem;
    }
    if wireless || link_type == 801 {
        return LinkKind::Wifi;
    }
    if bus == Some("usb") && driver.is_some_and(|d| TETHER_DRIVERS.contains(&d)) {
        return LinkKind::UsbTethering;
    }
    LinkKind::Lan
}

fn read_u64_file(path: PathBuf) -> Option<u64> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// Wi-Fi signal level per interface, in dBm, from `/proc/net/wireless`.
fn wireless_levels() -> HashMap<String, f32> {
    let mut out = HashMap::new();
    let Ok(text) = fs::read_to_string("/proc/net/wireless") else {
        return out;
    };
    for line in text.lines().skip(2) {
        let Some((name, rest)) = line.split_once(':') else { continue };
        // status  link  level  noise  nwid  crypt  frag  retry  misc  beacon
        let mut fields = rest.split_whitespace();
        let Some(level) = fields.nth(2) else { continue };
        if let Ok(dbm) = level.trim_end_matches('.').parse::<f32>() {
            if dbm < 0.0 && dbm > -200.0 {
                out.insert(name.trim().to_string(), dbm);
            }
        }
    }
    out
}

fn enrich_from_sysfs(itf: &mut Interface) {
    let root = PathBuf::from(format!("/sys/class/net/{}", itf.name));
    let dev = root.join("device");
    let has_device = dev.exists();

    itf.bus = fs::canonicalize(&dev).ok().and_then(|real| {
        let s = real.to_string_lossy();
        let bus = if s.contains("/usb") {
            "usb"
        } else if s.contains("/pci") {
            "pci"
        } else if s.contains("/sdio") {
            "sdio"
        } else if s.contains("/platform") || s.contains("/soc") {
            "platform"
        } else {
            "other"
        };
        Some(bus.to_string())
    });
    itf.driver = fs::read_link(dev.join("driver"))
        .ok()
        .and_then(|d| d.file_name().map(|n| n.to_string_lossy().to_string()));

    let uevent = fs::read_to_string(root.join("uevent")).unwrap_or_default();
    let devtype = uevent.lines().find_map(|l| l.strip_prefix("DEVTYPE="));
    let wireless = root.join("wireless").exists() || root.join("phy80211").exists();

    itf.parent = fs::read_dir(&root).ok().and_then(|rd| {
        rd.filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().to_string())
            .find(|n| n.starts_with("lower_"))
            .map(|n| n["lower_".len()..].to_string())
    });
    itf.link_speed_mbps = fs::read_to_string(root.join("speed"))
        .ok()
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|v| *v > 0.0 && *v < 1_000_000.0);
    itf.rx_bytes = read_u64_file(root.join("statistics/rx_bytes")).unwrap_or(itf.rx_bytes);
    itf.tx_bytes = read_u64_file(root.join("statistics/tx_bytes")).unwrap_or(itf.tx_bytes);

    itf.kind = classify(
        itf.link_type_hint,
        itf.info_kind.as_deref(),
        itf.bus.as_deref(),
        itf.driver.as_deref(),
        devtype,
        wireless,
        has_device,
    );
}

/// DNS servers the system as a whole uses. With systemd-resolved in stub mode the real
/// per-link servers are not readable by unprivileged users; lookups then go through
/// resolved's per-link varlink API instead (see `dns`).
pub fn system_dns() -> (Vec<IpAddr>, DnsSource) {
    static CACHE: OnceLock<(Vec<IpAddr>, DnsSource)> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            let text = fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
            let servers: Vec<IpAddr> = text
                .lines()
                .filter_map(|l| l.strip_prefix("nameserver "))
                .filter_map(|s| s.trim().parse().ok())
                .collect();
            if servers.iter().any(|s| s.to_string() == "127.0.0.53") {
                (Vec::new(), DnsSource::SystemResolved)
            } else if servers.is_empty() {
                (Vec::new(), DnsSource::None)
            } else {
                (servers, DnsSource::SystemConfig)
            }
        })
        .clone()
}

// ---- public API --------------------------------------------------------------------------------------------

pub fn interfaces() -> io::Result<Vec<Interface>> {
    let sock = NlSock::open()?;
    let mut map: HashMap<u32, Interface> = HashMap::new();

    for p in sock.dump(RTM_GETLINK, RTM_NEWLINK, AF_UNSPEC)? {
        if p.len() < 16 {
            continue;
        }
        let index = u32_at(&p, 4)?;
        let a = attrs(&p, 16);
        let name = attr_bytes(&a, IFLA_IFNAME).map(cstr).unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        let info_kind = attr_bytes(&a, IFLA_LINKINFO)
            .map(nested)
            .unwrap_or_default()
            .iter()
            .find(|(t, _)| *t == IFLA_INFO_KIND)
            .map(|(_, d)| cstr(d));
        let flags = u32_at(&p, 8)?;
        let alias = attr_bytes(&a, IFLA_IFALIAS).map(cstr).filter(|s| !s.is_empty());
        map.insert(
            index,
            Interface {
                index,
                name,
                alias,
                mac: attr_bytes(&a, IFLA_ADDRESS).and_then(format_mac),
                mtu: attr_u32(&a, IFLA_MTU).unwrap_or(0),
                up: flags & IFF_UP != 0,
                carrier: flags & IFF_LOWER_UP != 0,
                info_kind,
                link_type_hint: u16_at(&p, 2)?,
                ..Default::default()
            },
        );
    }

    for p in sock.dump(RTM_GETADDR, RTM_NEWADDR, AF_UNSPEC)? {
        if p.len() < 8 || p[3] != RT_SCOPE_UNIVERSE {
            continue;
        }
        let index = u32_at(&p, 4)?;
        let a = attrs(&p, 8);
        let bytes = attr_bytes(&a, IFA_LOCAL).or_else(|| attr_bytes(&a, IFA_ADDRESS));
        let Some(addr) = bytes.and_then(|b| parse_ip(p[0], b)) else { continue };
        if addr.is_loopback() {
            continue;
        }
        if let Some(itf) = map.get_mut(&index) {
            itf.addrs.push(Cidr { addr, prefix: p[1] });
        }
    }

    for p in sock.dump(RTM_GETROUTE, RTM_NEWROUTE, AF_UNSPEC)? {
        // Unicast default routes only (dst_len == 0, src_len == 0).
        if p.len() < 12 || p[7] != RTN_UNICAST || p[1] != 0 || p[2] != 0 {
            continue;
        }
        let a = attrs(&p, 12);
        if attr_u32(&a, RTA_TABLE).unwrap_or(p[4] as u32) == RT_TABLE_LOCAL {
            continue;
        }
        if u32_at(&p, 8)? & RTM_F_CLONED != 0 {
            continue;
        }
        let Some(oif) = attr_u32(&a, RTA_OIF) else { continue };
        let Some(itf) = map.get_mut(&oif) else { continue };
        itf.has_default_route = true;
        let metric = attr_u32(&a, RTA_PRIORITY).unwrap_or(0);
        itf.default_route_metric = Some(match itf.default_route_metric {
            Some(m) => m.min(metric),
            None => metric,
        });
        if let Some(g) = attr_bytes(&a, RTA_GATEWAY).and_then(|d| parse_ip(p[0], d)) {
            if !itf.gateways.contains(&g) {
                itf.gateways.push(g);
            }
        }
    }

    // Hardware address of each gateway, to recognise paths that share one router.
    let mut neigh: HashMap<(u32, IpAddr), String> = HashMap::new();
    for p in sock.dump(RTM_GETNEIGH, RTM_NEWNEIGH, AF_UNSPEC)? {
        if p.len() < 12 || u16_at(&p, 8)? & NUD_VALID == 0 {
            continue;
        }
        let a = attrs(&p, 12);
        let (Some(dst), Some(ll)) = (attr_bytes(&a, NDA_DST), attr_bytes(&a, NDA_LLADDR)) else { continue };
        let (Some(ip), Some(mac)) = (parse_ip(p[0], dst), format_mac(ll)) else { continue };
        neigh.insert((u32_at(&p, 4)?, ip), mac);
    }
    drop(sock);

    let signals = wireless_levels();
    let (dns, dns_source) = system_dns();
    let mut out: Vec<Interface> = map.into_values().collect();
    for itf in &mut out {
        enrich_from_sysfs(itf);
        itf.signal_dbm = signals.get(&itf.name).copied();
        itf.dns.clone_from(&dns);
        itf.dns_source = dns_source;
        if itf.kind == LinkKind::Tunnel && itf.mac.as_deref().is_some_and(|m| m == "00:00:00:00:00:00") {
            itf.mac = None;
        }
        itf.gateway_mac = itf.gateways.iter().find_map(|g| neigh.get(&(itf.index, *g)).cloned());
    }
    out.sort_by_key(|i| i.index);
    Ok(out)
}

/// Test hook: `MULTINET_BIND=none` makes every pinning attempt fail with `PermissionDenied`,
/// the way a kernel that insists on `CAP_NET_RAW` would. It exists to prove that the daemon
/// then refuses to work instead of silently sending over the system default route.
fn simulated_refusal() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var("MULTINET_BIND").as_deref() == Ok("none"))
}

/// Pin a socket to one interface before it is connected: `SO_BINDTODEVICE`, and nothing else.
///
/// Linux needs no privilege for this: the kernel checks `CAP_NET_RAW` only when a socket that is
/// already bound is re-bound (true for every kernel from 5.4 to 7.0), and each connection gets a
/// fresh socket. `IP_UNICAST_IF` is *not* a fallback — the TCP connect path never consults it
/// (`tcp_v4_connect` passes `sk_bound_dev_if` only), which was measured here: a socket "pinned"
/// that way left through the default route, through the tunnel. A refusal is therefore returned
/// to the caller as an error instead of being papered over.
pub fn bind_to_interface(sock: &Socket, _index: u32, name: &str, _ipv4: bool) -> io::Result<BindMethod> {
    if simulated_refusal() {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "SO_BINDTODEVICE disabled by MULTINET_BIND=none"));
    }
    sock.bind_device(Some(name.as_bytes()))?;
    Ok(BindMethod::Device)
}

/// Interface index by name (`lo` is 1).
pub fn if_index(name: &str) -> io::Result<u32> {
    let cname = std::ffi::CString::new(name).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface name"))?;
    // SAFETY: `cname` is a valid NUL-terminated string that outlives the call.
    let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if idx == 0 {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("interface {name} not found")));
    }
    Ok(idx)
}

const PING_MAGIC: [u8; 4] = [0x4d, 0x4e, 0x50, 0x47]; // "MNPG"
const PING_PAYLOAD: [u8; 16] = [0u8; 16];

/// ICMP echo round trip through one interface, using an unprivileged "ping socket".
pub async fn ping(dest: IpAddr, index: u32, name: &str, timeout: Duration) -> io::Result<Duration> {
    let (domain, protocol) = match dest {
        IpAddr::V4(_) => (Domain::IPV4, Protocol::ICMPV4),
        IpAddr::V6(_) => (Domain::IPV6, Protocol::ICMPV6),
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(protocol))?;
    bind_to_interface(&sock, index, name, dest.is_ipv4())?;
    sock.set_nonblocking(true)?;
    let udp = tokio::net::UdpSocket::from_std(std::net::UdpSocket::from(sock))?;

    let seq: u16 = rand::random();
    let mut payload = Vec::with_capacity(PING_PAYLOAD.len() + 6);
    payload.extend_from_slice(&PING_MAGIC);
    payload.extend_from_slice(&seq.to_be_bytes());
    payload.extend_from_slice(&PING_PAYLOAD);

    let target = SocketAddr::new(dest, 0);
    let started = Instant::now();
    udp.send_to(&payload, &target).await?;

    let mut buf = [0u8; 2048];
    let deadline = tokio::time::Instant::from_std(started + timeout);
    loop {
        let n = match tokio::time::timeout_at(deadline, udp.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) => n,
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "ping reply not received")),
        };
        // The kernel prepends the ICMP header for some socket flavours and not for others;
        // locate our marker instead of assuming a layout.
        let data = &buf[..n];
        if let Some(pos) = data.windows(PING_MAGIC.len()).position(|w| w == PING_MAGIC) {
            let got = u16::from_be_bytes([data[pos + 4], data[pos + 5]]);
            if got == seq {
                return Ok(started.elapsed());
            }
        }
    }
}

fn effective_capabilities_bits() -> (bool, bool) {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return (false, false);
    };
    let eff = status
        .lines()
        .find_map(|l| l.strip_prefix("CapEff:"))
        .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
        .unwrap_or(0);
    // CAP_NET_ADMIN = 12, CAP_NET_RAW = 13
    (eff & (1 << 12) != 0, eff & (1 << 13) != 0)
}

pub fn capabilities() -> Capabilities {
    let (net_admin, net_raw) = effective_capabilities_bits();
    let mut caps = Capabilities {
        running_as_root: // SAFETY: geteuid(2) cannot fail.
        unsafe { libc::geteuid() } == 0,
        can_manage_routing: net_admin,
        raw_privilege: net_raw,
        ..Default::default()
    };
    let tcp = || Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP));
    caps.bind_to_device = tcp().map(|s| s.bind_device(Some(b"lo")).is_ok()).unwrap_or(false);
    caps.icmp_ping = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4)).is_ok();

    let mut parts = Vec::new();
    parts.push(if caps.running_as_root { "root" } else { "unprivileged user" });
    parts.push(match (caps.bind_to_device, simulated_refusal()) {
        (true, true) => "SO_BINDTODEVICE disabled (MULTINET_BIND=none): no interface pinning",
        (true, false) => "SO_BINDTODEVICE",
        (false, _) => "no interface pinning (SO_BINDTODEVICE refused; this kernel needs CAP_NET_RAW)",
    });
    if !caps.icmp_ping {
        parts.push("ICMP ping unavailable (TCP probes only)");
    }
    caps.summary = parts.join(", ");
    caps
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr_block(items: &[(u16, &[u8])]) -> Vec<u8> {
        let mut v = Vec::new();
        for (ty, data) in items {
            let len = (4 + data.len()) as u16;
            v.extend_from_slice(&len.to_ne_bytes());
            v.extend_from_slice(&ty.to_ne_bytes());
            v.extend_from_slice(data);
            while v.len() % 4 != 0 {
                v.push(0);
            }
        }
        v
    }

    #[test]
    fn parses_nested_and_flat_attributes() {
        let inner = attr_block(&[(IFLA_INFO_KIND, b"tun\0")]);
        let block = attr_block(&[(IFLA_IFNAME, b"xray_tun\0"), (IFLA_LINKINFO, &inner), (IFLA_MTU, &1500u32.to_ne_bytes())]);
        let a = nested(&block);
        assert_eq!(cstr(attr_bytes(&a, IFLA_IFNAME).unwrap()), "xray_tun");
        assert_eq!(attr_u32(&a, IFLA_MTU), Some(1500));
        let info = nested(attr_bytes(&a, IFLA_LINKINFO).unwrap());
        assert_eq!(cstr(attr_bytes(&info, IFLA_INFO_KIND).unwrap()), "tun");
    }

    #[test]
    fn malformed_attribute_length_stops_parsing() {
        let mut bad = vec![0u8, 0, 1, 0];
        assert!(nested(&bad).is_empty());
        bad = vec![6, 0, 1, 0, 0];
        assert!(nested(&bad).is_empty(), "attribute longer than its buffer must be rejected");
        let mut ok = vec![8, 0, 1, 0, 1, 2, 3, 4];
        assert_eq!(nested(&ok).len(), 1);
        ok.extend_from_slice(&[8, 0, 2, 0, 9, 0, 0, 0]);
        assert_eq!(nested(&ok).len(), 2);
    }

    #[test]
    fn classifies_devices_by_kind_and_hardware() {
        assert_eq!(classify(772, None, None, None, None, false, false), LinkKind::Loopback);
        assert_eq!(classify(65534, Some("tun"), None, None, None, false, false), LinkKind::Tunnel);
        assert_eq!(classify(65534, Some("wireguard"), None, None, None, false, false), LinkKind::Tunnel);
        assert_eq!(classify(1, Some("tap"), None, None, None, false, false), LinkKind::Tunnel);
        assert_eq!(classify(512, None, None, None, None, false, false), LinkKind::Tunnel);
        assert_eq!(classify(1, Some("bridge"), None, None, None, false, false), LinkKind::Virtual);
        assert_eq!(classify(1, Some("veth"), None, None, None, false, false), LinkKind::Virtual);
        assert_eq!(classify(1, Some("ppp"), None, None, None, false, false), LinkKind::Ppp);
        assert_eq!(classify(1, None, Some("usb"), Some("rndis_host"), None, false, true), LinkKind::UsbTethering);
        assert_eq!(classify(1, None, Some("usb"), Some("cdc_ncm"), None, false, true), LinkKind::UsbTethering);
        assert_eq!(classify(1, None, Some("usb"), Some("qmi_wwan"), None, false, true), LinkKind::MobileModem);
        assert_eq!(classify(1, None, Some("usb"), Some("r8152"), None, false, true), LinkKind::Lan);
        assert_eq!(classify(1, None, Some("usb"), Some("rtl8xxxu"), None, true, true), LinkKind::Wifi);
        assert_eq!(classify(801, None, Some("pci"), Some("iwlwifi"), Some("wlan"), true, true), LinkKind::Wifi);
        assert_eq!(classify(1, None, Some("pci"), Some("e1000e"), None, false, true), LinkKind::Lan);
        assert_eq!(classify(1, None, Some("pci"), Some("virtio_net"), None, false, true), LinkKind::Lan);
        assert_eq!(classify(1, None, None, None, None, false, false), LinkKind::Lan);
        assert_eq!(classify(768, None, None, None, None, false, false), LinkKind::Tunnel);
    }

    #[test]
    fn formats_and_parses_addresses() {
        assert_eq!(format_mac(&[0x10, 0x5a, 0x95, 0xe7, 0x18, 0x78]).as_deref(), Some("10:5a:95:e7:18:78"));
        assert_eq!(format_mac(&[0; 6]), None);
        assert_eq!(format_mac(&[1, 2]), None);
        assert_eq!(parse_ip(AF_INET, &[192, 168, 1, 1]), Some("192.168.1.1".parse().unwrap()));
        assert_eq!(parse_ip(AF_INET, &[1, 2, 3]), None);
        assert_eq!(parse_ip(AF_INET6, &[0u8; 16]).map(|_| ()), Some(()));
    }

    #[test]
    fn walk_messages_handles_done_and_errors() {
        let mut buf = Vec::new();
        let msg = |ty: u16, payload: &[u8], out: &mut Vec<u8>| {
            let len = (NL_HDR + payload.len() + 3) & !3;
            out.extend_from_slice(&(len as u32).to_ne_bytes());
            out.extend_from_slice(&ty.to_ne_bytes());
            out.extend_from_slice(&[0, 0, 1, 0, 0, 0, 0, 0, 0, 0]);
            out.extend_from_slice(payload);
            while out.len() % 4 != 0 {
                out.push(0)
            }
        };
        msg(16, &[1, 2, 3], &mut buf);
        msg(NLMSG_DONE, &[], &mut buf);
        let mut seen = 0;
        assert!(walk_messages(&buf, |_, _| {
            seen += 1;
            Ok(())
        })
        .unwrap());
        assert_eq!(seen, 1);

        let mut err = Vec::new();
        let mut payload = 13i32.to_ne_bytes().to_vec();
        payload.extend_from_slice(&[0u8; 16]);
        msg(NLMSG_ERROR, &payload, &mut err);
        let e = walk_messages(&err, |_, _| Ok(())).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(-13));

        let mut truncated = Vec::new();
        truncated.extend_from_slice(&100u32.to_ne_bytes());
        assert!(walk_messages(&truncated, |_, _| Ok(())).is_err());
    }
}
