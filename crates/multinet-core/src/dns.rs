//! Name resolution per path.
//!
//! The same host is queried *through each interface*, so every path sees the CDN edges of
//! its own ISP. Order: static servers from the path rule, servers from the interface's DNS
//! configuration, then the system resolver as a last resort (the connection itself stays
//! pinned to the path either way).

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr, UdpSocket as StdUdp},
    sync::Arc,
    time::Duration,
};

use crate::{config::Config, model::Path, platform};

#[derive(Debug, Clone)]
pub struct DnsResolver {
    config: Arc<Config>,
    /// (path id, host) -> (when, addresses). Short TTL: CDN answers rotate.
    cache: Arc<parking_lot::RwLock<HashMap<(String, String), (std::time::Instant, Vec<IpAddr>)>>>,
}

const CACHE_TTL: Duration = Duration::from_secs(60);
/// Per-link lookup gets this long before the system resolver's answer is accepted instead.
const RESOLVED_BUDGET: Duration = Duration::from_millis(1500);
const TOTAL_BUDGET: Duration = Duration::from_secs(6);

impl DnsResolver {
    pub fn new(config: Arc<Config>) -> Self {
        Self { config, cache: Arc::new(parking_lot::RwLock::new(HashMap::new())) }
    }

    /// Servers configured for this path (rule override, then interface setting).
    pub fn servers_for(&self, path: &Path) -> Vec<IpAddr> {
        if let Some(rule) = self.config.path_rule(&path.id, &path.interface.name) {
            if let Some(dns) = &rule.dns {
                if !dns.is_empty() {
                    return dns.clone();
                }
            }
        }
        if path.interface.dns_source == crate::model::DnsSource::Static {
            return path.interface.dns.clone();
        }
        Vec::new()
    }

    pub async fn resolve(&self, path: &Path, host: &str) -> io::Result<Vec<IpAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let key = (path.id.clone(), host.to_string());
        if let Some((at, ips)) = self.cache.read().get(&key) {
            if at.elapsed() < CACHE_TTL {
                return Ok(ips.clone());
            }
        }
        let found = self.resolve_uncached(path, host).await?;
        self.cache.write().insert(key, (std::time::Instant::now(), found.clone()));
        Ok(found)
    }

    async fn resolve_uncached(&self, path: &Path, host: &str) -> io::Result<Vec<IpAddr>> {
        for server in self.servers_for(path) {
            if let Ok(ips) = udp_query(path, server, host, Duration::from_secs(3)).await {
                if !ips.is_empty() {
                    return Ok(dedupe(ips));
                }
            }
        }
        // The system resolver runs concurrently as the fallback; it is usually slower here and
        // not specific to this interface, but it is independent of the per-link lookup.
        let host_owned = host.to_string();
        let sys = tokio::spawn(async move {
            tokio::net::lookup_host((host_owned.as_str(), 80u16)).await.ok().map(|it| it.map(|s| s.ip()).collect::<Vec<IpAddr>>()).filter(|v| !v.is_empty())
        });
        let deadline = tokio::time::Instant::now() + TOTAL_BUDGET;
        // systemd-resolved answers per link through its varlink API: no privileges needed and
        // the answer matches the DNS configuration of *this* interface.
        if path.interface.dns_source == crate::model::DnsSource::SystemResolved {
            if let Ok(Ok(ips)) = tokio::time::timeout(RESOLVED_BUDGET, resolve_via_resolved(path.interface.index, host)).await {
                if !ips.is_empty() {
                    sys.abort();
                    return Ok(dedupe(ips));
                }
            }
        }
        if let Ok(Ok(Some(ips))) = tokio::time::timeout_at(deadline, sys).await {
            return Ok(dedupe(ips));
        }
        Err(io::Error::new(io::ErrorKind::TimedOut, format!("no address for {host:?} from any resolver")))
    }
}

/// One varlink call to systemd-resolved: `ResolveHostname(name, ifindex)`.
#[cfg(unix)]
pub async fn resolve_via_resolved(ifindex: u32, host: &str) -> io::Result<Vec<IpAddr>> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    const SOCKET: &str = "/run/systemd/resolve/io.systemd.Resolve";
    let sock = tokio::net::UnixStream::connect(SOCKET).await?;
    let mut reader = tokio::io::BufReader::new(sock);
    let request = serde_json::json!({
        "method": "io.systemd.Resolve.ResolveHostname",
        "parameters": { "ifindex": ifindex, "name": host, "flags": 0 }
    });
    reader.get_mut().write_all(format!("{request}\n").as_bytes()).await?;
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line)).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "resolved did not answer"))??;
    let reply: serde_json::Value = serde_json::from_str(&line)?;
    if let Some(err) = reply.get("error") {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("resolved: {err}")));
    }
    let mut out = Vec::new();
    if let Some(list) = reply.pointer("/parameters/addresses").and_then(|v| v.as_array()) {
        for a in list {
            let family = a.get("family").and_then(|f| f.as_u64()).unwrap_or(0);
            let bytes: Vec<u8> = a.get("address").and_then(|v| v.as_array()).map(|arr| arr.iter().filter_map(|b| b.as_u64()).map(|b| b as u8).collect()).unwrap_or_default();
            match (family, bytes.len()) {
                (2, 4) => out.push(IpAddr::V4(std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))),
                (10, 16) => {
                    let mut arr = [0u8; 16];
                    arr.copy_from_slice(&bytes);
                    out.push(IpAddr::V6(arr.into()));
                }
                _ => {}
            }
        }
    }
    Ok(out)
}

#[cfg(not(unix))]
pub async fn resolve_via_resolved(_ifindex: u32, _host: &str) -> io::Result<Vec<IpAddr>> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "systemd-resolved is only available on Linux"))
}

fn dedupe(v: Vec<IpAddr>) -> Vec<IpAddr> {
    let mut seen = std::collections::HashSet::new();
    v.into_iter().filter(|ip| seen.insert(*ip)).collect()
}

// ---- minimal UDP DNS client --------------------------------------------------------------------------------

const DNS_PORT: u16 = 53;

fn build_query(id: u16, host: &str, want_aaaa: bool) -> Vec<u8> {
    let mut q = Vec::with_capacity(host.len() + 24);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00]); // RD
    q.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 || q.len() + label.len() + 1 > 253 {
            return Vec::new();
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&(if want_aaaa { 28u16 } else { 1 }).to_be_bytes());
    q.extend_from_slice(&[0x00, 0x01]); // IN
    q
}

/// Skip a possibly compressed name; returns the offset after it.
fn skip_name(buf: &[u8], mut off: usize) -> Option<usize> {
    let mut jumps = 0usize;
    loop {
        let len = *buf.get(off)? as usize;
        if len & 0xC0 == 0xC0 {
            jumps += 1;
            if jumps > 32 {
                return None; // compression loop
            }
            return Some(off + 2);
        }
        off += 1 + len;
        if len == 0 {
            return Some(off);
        }
    }
}

fn parse_answers(buf: &[u8], want_aaaa: bool) -> Vec<IpAddr> {
    let mut out = Vec::new();
    if buf.len() < 12 || u16::from_be_bytes([buf[6], buf[7]]) == 0 || buf[3] & 0x0F != 0 {
        return out;
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]);
    let mut off = 12;
    for _ in 0..qd {
        let Some(next) = skip_name(buf, off) else { return out };
        off = next + 4;
    }
    let an = u16::from_be_bytes([buf[6], buf[7]]);
    for _ in 0..an {
        let Some(p0) = skip_name(buf, off) else { return out };
        if p0 + 10 > buf.len() {
            return out;
        }
        let rtype = u16::from_be_bytes([buf[p0], buf[p0 + 1]]);
        let rdlen = u16::from_be_bytes([buf[p0 + 8], buf[p0 + 9]]) as usize;
        let Some(rdata) = buf.get(p0 + 10..p0 + 10 + rdlen) else { return out };
        match (rtype, rdlen) {
            (1, 4) => out.push(IpAddr::V4(std::net::Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]))),
            (28, 16) if want_aaaa => {
                let mut a = [0u8; 16];
                a.copy_from_slice(rdata);
                out.push(IpAddr::V6(a.into()));
            }
            _ => {}
        }
        off = p0 + 10 + rdlen;
    }
    out
}

/// One-shot UDP DNS query through a pinned socket; sends A and AAAA, merges (A first).
async fn udp_query(path: &Path, server: IpAddr, host: &str, timeout: Duration) -> io::Result<Vec<IpAddr>> {
    if server.is_loopback() || server.is_unspecified() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "unsuitable DNS server"));
    }
    let id: u16 = rand::random();
    let q4 = build_query(id, host, false);
    if q4.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad hostname"));
    }
    let q6 = build_query(id.wrapping_add(1), host, true);

    let itf = &path.interface;
    let sock = socket2::Socket::new(
        if server.is_ipv4() { socket2::Domain::IPV4 } else { socket2::Domain::IPV6 },
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    sock.set_nonblocking(true)?;
    platform::bind_to_interface(&sock, itf.index, &itf.name, server.is_ipv4())?;
    let udp = tokio::net::UdpSocket::from_std(StdUdp::from(sock))?;

    let target = SocketAddr::new(server, DNS_PORT);
    udp.send_to(&q4, target).await?;
    let _ = udp.send_to(&q6, target).await;

    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + timeout;
    let mut out = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, udp.recv_from(&mut buf)).await {
            Ok(Ok((n, src))) => {
                if src.ip() != server || n < 12 {
                    continue;
                }
                let got = &buf[..n];
                let is6 = got[0] == q6[0] && got[1] == q6[1];
                let is4 = got[0] == q4[0] && got[1] == q4[1];
                if !(is4 || is6) {
                    continue;
                }
                out.extend(parse_answers(got, is6));
                if out.len() >= 2 {
                    break;
                }
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => break,
        }
    }
    if out.is_empty() {
        return Err(io::Error::new(io::ErrorKind::TimedOut, format!("no DNS answer from {server}")));
    }
    out.sort_by_key(|ip| !ip.is_ipv4());
    Ok(dedupe(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_build_and_parse() {
        let q = build_query(0x1234, "example.com", false);
        assert_eq!(q.len(), 12 + 13 + 4);
        let mut resp = Vec::new();
        resp.extend_from_slice(&0x1234u16.to_be_bytes());
        resp.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        resp.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0]);
        resp.extend_from_slice(&[0, 1, 0, 1]);
        resp.extend_from_slice(&[0xC0, 12]);
        resp.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
        let ips = parse_answers(&resp, false);
        assert_eq!(ips, vec!["93.184.216.34".parse::<IpAddr>().unwrap()]);
        assert!(parse_answers(&resp[..20], false).is_empty());
        let mut refused = resp.clone();
        refused[3] = 0x81 | 5;
        assert!(parse_answers(&refused, false).is_empty());
    }

    #[test]
    fn aaaa_and_bad_names() {
        assert!(build_query(1, "", false).is_empty());
        assert!(build_query(1, &format!("{}.{}", "a".repeat(64), "com"), false).is_empty());
        let mut resp = Vec::new();
        resp.extend_from_slice(&[0, 1, 0x80, 0, 0, 1, 0, 1, 0, 0, 0, 0]);
        resp.extend_from_slice(&[3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0]);
        resp.extend_from_slice(&[0, 28, 0, 1]);
        resp.extend_from_slice(&[0xC0, 12]);
        resp.extend_from_slice(&[0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
        resp.extend_from_slice(&[0x26, 6, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x68, 0x10]);
        let ips = parse_answers(&resp, true);
        assert_eq!(ips.len(), 1);
        assert!(ips[0].is_ipv6());
    }
}
