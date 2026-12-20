//! Windows platform layer.
//!
//! * **Inventory**: `GetAdaptersAddresses` (no privileges needed). A default route is assumed
//!   where Windows reports a gateway for the adapter.
//! * **Interface pinning**: `IP_UNICAST_IF` / `IPV6_UNICAST_IF` with the interface index.
//! * **Latency**: TCP handshake probes only; the gateway ICMP probe is not implemented on
//!   Windows in this version.

use std::{
    ffi::CStr,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::windows::io::AsRawSocket,
    time::Duration,
};

use socket2::{Domain, Protocol, Socket, Type};
use windows_sys::Win32::{
    Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR},
    NetworkManagement::{
        IpHelper::{
            GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211,
            IF_TYPE_PPP, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, IP_ADAPTER_ADDRESSES_LH,
        },
        Ndis::{IfOperStatusDown, IfOperStatusNotPresent, IfOperStatusUp, TUNNEL_TYPE_NONE},
    },
    Networking::WinSock::{
        setsockopt, AF_INET, AF_INET6, AF_UNSPEC, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
        WSAGetLastError,
    },
    UI::Shell::IsUserAnAdmin,
};

use crate::platform::{BindMethod, Capabilities};
use crate::model::{Cidr, DnsSource, Interface, LinkKind};

/// `ws2ipdef.h`: IPV6_UNICAST_IF is 75 (the crate constant is not relied upon).
const IPV6_UNICAST_IF: i32 = 75;

/// NDIS interface types of cellular modems.
const IF_TYPE_WWANPP: u32 = 243;
const IF_TYPE_WWANPP2: u32 = 244;

/// Caller guarantees `sa` is null or points to a valid socket address.
unsafe fn sockaddr_to_ip(sa: *const SOCKADDR) -> Option<IpAddr> {
    // SAFETY: guaranteed by the caller; each branch reinterprets only after checking the family.
    unsafe {
        if sa.is_null() {
            return None;
        }
        match (*sa).sa_family as u32 {
            f if f == AF_INET as u32 => {
                let v4 = &*(sa as *const SOCKADDR_IN);
                let octets = v4.sin_addr.S_un.S_addr.to_ne_bytes();
                Some(IpAddr::V4(Ipv4Addr::from(octets)))
            }
            f if f == AF_INET6 as u32 => {
                let v6 = &*(sa as *const SOCKADDR_IN6);
                Some(IpAddr::V6(Ipv6Addr::from(v6.sin6_addr.u.Byte)))
            }
            _ => None,
        }
    }
}

/// Caller guarantees `p` is null or NUL-terminated UTF-16 (bounded to 512 units regardless).
unsafe fn wide_to_string(mut p: *const u16) -> Option<String> {
    // SAFETY: guaranteed by the caller; the loop never runs past a NUL or 512 units.
    unsafe {
        if p.is_null() {
            return None;
        }
        let mut len = 0usize;
        while len < 512 && *p.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(p, len);
        Some(String::from_utf16_lossy(slice))
    }
}

fn classify(if_type: u32, tunnel_type: i32, description: &str) -> LinkKind {
    let d = description.to_ascii_lowercase();
    if if_type == IF_TYPE_SOFTWARE_LOOPBACK {
        return LinkKind::Loopback;
    }
    if if_type == IF_TYPE_TUNNEL || tunnel_type != TUNNEL_TYPE_NONE || d.contains("tap-") || d.contains("wintun") || d.contains("wireguard") {
        return LinkKind::Tunnel;
    }
    if if_type == IF_TYPE_PPP {
        return LinkKind::Ppp;
    }
    if if_type == IF_TYPE_IEEE80211 {
        // Mobile broadband modems often expose an 802.11-style interface.
        if d.contains("mobile broadband") || d.contains("lte") || d.contains("5g") || d.contains("4g") {
            return LinkKind::MobileModem;
        }
        return LinkKind::Wifi;
    }
    if if_type == IF_TYPE_WWANPP || if_type == IF_TYPE_WWANPP2 {
        return LinkKind::MobileModem;
    }
    if d.contains("ndis") || d.contains("apple mobile device ethernet") || d.contains("usb tethering") {
        return LinkKind::UsbTethering;
    }
    if if_type == IF_TYPE_ETHERNET_CSMACD
        && ["virtual", "hyper-v", "vmware", "virtualbox", "loopback", "bluetooth", "wan miniport"].iter().any(|k| d.contains(k))
    {
        return LinkKind::Virtual;
    }
    LinkKind::Lan
}

pub fn interfaces() -> io::Result<Vec<Interface>> {
    let mut size: u32 = 16 * 1024;
    let mut buffer: Vec<u8>;
    loop {
        buffer = vec![0u8; size as usize];
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
        // SAFETY: the buffer is exactly `size` bytes and is only read by the API; `size` is a
        // valid, initialised u32 that the API updates on ERROR_BUFFER_OVERFLOW.
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                std::ptr::null(),
                buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut size,
            )
        };
        if rc == NO_ERROR {
            break;
        }
        if rc != ERROR_BUFFER_OVERFLOW {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
    }

    let mut out = Vec::new();
    let mut cursor = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    // SAFETY: every pointer in the list is either null or inside `buffer`, which lives for
    // the whole loop; the list is terminated by a null `Next`.
    unsafe {
        while !cursor.is_null() {
            let a = &*cursor;
            let index = a.Anonymous1.Anonymous.IfIndex;
            let name = wide_to_string(a.FriendlyName).unwrap_or_else(|| CStr::from_ptr(a.AdapterName as *const std::ffi::c_char).to_string_lossy().into_owned());
            let description = wide_to_string(a.Description).unwrap_or_default();

            let mut addrs = Vec::new();
            let mut u = a.FirstUnicastAddress;
            while !u.is_null() {
                let ua = &*u;
                if let Some(addr) = sockaddr_to_ip(ua.Address.lpSockaddr) {
                    if !addr.is_loopback() {
                        let prefix = if addr.is_ipv4() { ua.OnLinkPrefixLength } else { ua.OnLinkPrefixLength.min(128) };
                        addrs.push(Cidr { addr, prefix });
                    }
                }
                u = ua.Next;
            }
            let mut gateways = Vec::new();
            let mut g = a.FirstGatewayAddress;
            while !g.is_null() {
                let ga = &*g;
                if let Some(ip) = sockaddr_to_ip(ga.Address.lpSockaddr) {
                    if !gateways.contains(&ip) {
                        gateways.push(ip);
                    }
                }
                g = ga.Next;
            }
            let mut dns = Vec::new();
            let mut s = a.FirstDnsServerAddress;
            while !s.is_null() {
                let sa = &*s;
                if let Some(ip) = sockaddr_to_ip(sa.Address.lpSockaddr) {
                    if !dns.contains(&ip) {
                        dns.push(ip);
                    }
                }
                s = sa.Next;
            }

            let mac_len = (a.PhysicalAddressLength as usize).min(a.PhysicalAddress.len());
            let mac = if mac_len == 6 && a.PhysicalAddress[..6].iter().any(|&b| b != 0) {
                Some(a.PhysicalAddress[..6].iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":"))
            } else {
                None
            };
            let kind = classify(a.IfType, a.TunnelType, &description);
            let has_default_route = !gateways.is_empty() && kind != LinkKind::Loopback;
            let speed = a.TransmitLinkSpeed;
            out.push(Interface {
                index,
                name,
                alias: None,
                mac,
                kind,
                driver: if description.is_empty() { None } else { Some(description) },
                bus: None,
                parent: None,
                mtu: a.Mtu,
                up: a.OperStatus != IfOperStatusDown && a.OperStatus != IfOperStatusNotPresent,
                carrier: a.OperStatus == IfOperStatusUp,
                addrs,
                gateways,
                has_default_route,
                default_route_metric: Some(a.Ipv4Metric),
                dns_source: if dns.is_empty() { DnsSource::None } else { DnsSource::SystemConfig },
                dns,
                link_speed_mbps: if (1..1_000_000_000_000).contains(&speed) { Some(speed as f64 / 1_000_000.0) } else { None },
                signal_dbm: None,
                rx_bytes: 0,
                tx_bytes: 0,
                gateway_mac: None,
                info_kind: None,
                link_type_hint: 0,
            });
            cursor = a.Next;
        }
    }
    out.sort_by_key(|i| i.index);
    Ok(out)
}

/// Pin a socket to one interface before it is connected.
pub fn bind_to_interface(sock: &Socket, index: u32, _name: &str, ipv4: bool) -> io::Result<BindMethod> {
    if index == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "interface index is 0"));
    }
    // Both options take the interface index as a DWORD in network byte order.
    let value: i32 = index.to_be() as i32;
    let (level, option) = if ipv4 { (IPPROTO_IP, IP_UNICAST_IF) } else { (IPPROTO_IPV6, IPV6_UNICAST_IF) };
    // SAFETY: live socket and a valid pointer to a 4-byte option value.
    let rc = unsafe { setsockopt(sock.as_raw_socket() as usize, level, option, (&value as *const i32).cast::<u8>(), std::mem::size_of::<i32>() as i32) };
    if rc != 0 {
        // SAFETY: WSAGetLastError has no preconditions.
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() } as i32));
    }
    Ok(BindMethod::Index)
}

/// Not implemented on Windows in this version: health probes use TCP handshakes.
pub async fn ping(_dest: IpAddr, _index: u32, _name: &str, _timeout: Duration) -> io::Result<Duration> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "ICMP gateway probe is not available on Windows; TCP probes are used"))
}

pub fn capabilities() -> Capabilities {
    // SAFETY: IsUserAnAdmin has no preconditions.
    let elevated = unsafe { IsUserAnAdmin() } != 0;
    let mut caps = Capabilities {
        running_as_root: elevated,
        raw_privilege: elevated,
        can_manage_routing: elevated,
        icmp_ping: false,
        ..Default::default()
    };
    if let Ok(s) = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)) {
        caps.bind_to_index = bind_to_interface(&s, 1, "", true).is_ok();
    }
    let method = if caps.bind_to_index { "IP_UNICAST_IF" } else { "no interface pinning" };
    caps.summary = format!(
        "{} user, {method}, gateway ICMP unavailable (TCP probes only)",
        if elevated { "administrator" } else { "standard" }
    );
    caps
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_windows_adapter_types() {
        assert_eq!(classify(IF_TYPE_SOFTWARE_LOOPBACK, 0, "Loopback Pseudo-Interface 1"), LinkKind::Loopback);
        assert_eq!(classify(IF_TYPE_IEEE80211, 0, "Intel(R) Wi-Fi 6 AX201 160MHz"), LinkKind::Wifi);
        assert_eq!(classify(IF_TYPE_ETHERNET_CSMACD, 0, "Realtek Gaming 2.5GbE Family Controller"), LinkKind::Lan);
        assert_eq!(classify(IF_TYPE_ETHERNET_CSMACD, 0, "Remote NDIS based Internet Sharing Device"), LinkKind::UsbTethering);
        assert_eq!(classify(IF_TYPE_ETHERNET_CSMACD, 0, "Apple Mobile Device Ethernet"), LinkKind::UsbTethering);
        assert_eq!(classify(IF_TYPE_ETHERNET_CSMACD, 0, "TAP-Windows Adapter V9"), LinkKind::Tunnel);
        assert_eq!(classify(IF_TYPE_ETHERNET_CSMACD, 0, "WireGuard Tunnel"), LinkKind::Tunnel);
        assert_eq!(classify(IF_TYPE_TUNNEL, 0, "Teredo Tunneling Pseudo-Interface"), LinkKind::Tunnel);
        assert_eq!(classify(IF_TYPE_PPP, 0, "PPPoE"), LinkKind::Ppp);
        assert_eq!(classify(IF_TYPE_WWANPP, 0, "Sierra Wireless EM7455"), LinkKind::MobileModem);
        assert_eq!(classify(IF_TYPE_IEEE80211, 0, "Mobile Broadband 5G"), LinkKind::MobileModem);
        assert_eq!(classify(IF_TYPE_ETHERNET_CSMACD, 0, "Hyper-V Virtual Ethernet Adapter"), LinkKind::Virtual);
        assert_eq!(classify(IF_TYPE_ETHERNET_CSMACD, 0, "WAN Miniport (IP)"), LinkKind::Virtual);
        assert_eq!(classify(IF_TYPE_ETHERNET_CSMACD, 0, "Bluetooth Device (Personal Area Network)"), LinkKind::Virtual);
    }

    #[test]
    fn interface_index_goes_on_the_wire_in_network_order() {
        let index: u32 = 27;
        let value: i32 = index.to_be() as i32;
        assert_eq!(value.to_ne_bytes(), [0, 0, 0, 27], "little-endian hosts must send the index big-endian");
    }
}
