//! Multipath local proxy: SOCKS5 (RFC 1928 + RFC 1929) and HTTP CONNECT.
//!
//! Every new client connection is assigned to one healthy path by the selected policy and
//! dialed *through that interface*. If the dial fails the next-best path is tried before the
//! client hears about it. Once established, a TCP connection stays on its path: a live TCP
//! stream cannot be moved between interfaces, so failover here means "new connections stop
//! using the dead path", not "existing sockets survive".
//!
//! Not supported on purpose: SOCKS `BIND`, `UDP ASSOCIATE` (uTP/DHT), and plain absolute-form
//! HTTP proxy requests (answer 501). HTTPS traffic uses CONNECT and works.

use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, SocketAddr},

    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use multinet_core::{
    dial,
    dns::DnsResolver,
    health::{auto_weight, HealthSnapshot},
    model::{Path, PathState, Policy},
    secrets::SecretString,
    util,
};
use multinet_core::config::Config;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnInfo {
    pub id: u64,
    pub client: String,
    pub target: String,
    pub path_id: String,
    pub label: String,
    pub proto: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub started_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProxyStatus {
    pub running: bool,
    pub listen: String,
    pub socks_port: u16,
    pub http_port: u16,
    pub policy: Policy,
    pub auth_required: bool,
    pub active_connections: usize,
    pub total_connections: u64,
    pub refused: u64,
    pub conns: Vec<ConnInfo>,
}

/// Where a client wants to go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl Target {
    fn describe(&self) -> String {
        match self {
            Target::Ip(a) => a.to_string(),
            Target::Domain(h, p) => format!("{h}:{p}"),
        }
    }
}

// ---- path selection ----------------------------------------------------------------------------------------

/// Picks the path for each new proxy connection.
pub struct Selector {
    policy: RwLock<Policy>,
    paths: watch::Receiver<Arc<Vec<Path>>>,
    health: watch::Receiver<Arc<HealthSnapshot>>,
    dns: Arc<DnsResolver>,
    active: RwLock<HashMap<String, usize>>,
    connect_timeout: Duration,
}

impl Selector {
    pub fn new(
        policy: Policy,
        paths: watch::Receiver<Arc<Vec<Path>>>,
        health: watch::Receiver<Arc<HealthSnapshot>>,
        dns: Arc<DnsResolver>,
        connect_timeout: Duration,
    ) -> Arc<Self> {
        Arc::new(Self { policy: RwLock::new(policy), paths, health, dns, active: RwLock::new(HashMap::new()), connect_timeout })
    }

    pub fn set_policy(&self, p: Policy) {
        *self.policy.write() = p;
    }

    pub fn policy(&self) -> Policy {
        *self.policy.read()
    }

    fn weight(&self, metrics: &multinet_core::model::PathMetrics) -> f64 {
        let w = match self.policy() {
            Policy::Balanced => 1.0,
            Policy::MaxThroughput => metrics.bandwidth_down_bps.unwrap_or(1.0).max(1.0),
            Policy::LowestLatency => 1.0 / metrics.latency_ms.unwrap_or(400.0).max(1.0),
            Policy::Auto => auto_weight(metrics),
        };
        // Paths never probed yet are usable but yield to known-good ones.
        if metrics.state == PathState::Unknown {
            w * 0.5
        } else {
            w
        }
    }

    /// Healthy paths, best first, spread over by current connection count.
    pub fn candidates(&self) -> Vec<Arc<Path>> {
        let paths = self.paths.borrow().clone();
        let health = self.health.borrow().clone();
        let active = self.active.read().clone();
        let mut scored: Vec<(f64, Arc<Path>)> = paths
            .iter()
            .filter_map(|p| {
                let m = health.metrics_of(&p.id);
                if m.state == PathState::Down {
                    return None;
                }
                let load = active.get(&p.id).copied().unwrap_or(0) as f64;
                Some((self.weight(&m) / (1.0 + load), Arc::new(p.clone())))
            })
            .collect();
        scored.sort_by(|a, b| b.0.total_cmp(&a.0));
        scored.into_iter().map(|(_, p)| p).collect()
    }

    /// Connect to `target` through exactly one path (names are resolved on that path).
    pub async fn dial(&self, path: &Path, target: &Target) -> io::Result<TcpStream> {
        let addrs: Vec<SocketAddr> = match target {
            Target::Ip(a) => vec![*a],
            Target::Domain(host, port) => self
                .dns
                .resolve(path, host)
                .await?
                .into_iter()
                .map(|ip| SocketAddr::new(ip, *port))
                .collect(),
        };
        let mut last = io::Error::new(io::ErrorKind::AddrNotAvailable, "no address");
        for a in addrs {
            match dial::connect_tcp(path, a, self.connect_timeout).await {
                Ok(s) => return Ok(s),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    fn begin(&self, id: &str) {
        *self.active.write().entry(id.to_string()).or_default() += 1;
    }

    fn end(&self, id: &str) {
        if let Some(n) = self.active.write().get_mut(id) {
            *n = n.saturating_sub(1);
        }
    }
}

// ---- wire helpers ------------------------------------------------------------------------------------------

fn read_port(b: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes([*b.first()?, *b.get(1)?]))
}

/// Parse a SOCKS5 request starting at the version byte. Returns (command, target, bytes used).
pub fn parse_socks_request(b: &[u8]) -> Option<(u8, Target, usize)> {
    if b.len() < 5 || b[0] != 5 {
        return None;
    }
    let cmd = b[1];
    match b[3] {
        1 => {
            if b.len() < 10 {
                return None;
            }
            let ip = Ipv4Addr::new(b[4], b[5], b[6], b[7]);
            Some((cmd, Target::Ip(SocketAddr::from((ip, read_port(&b[8..])?))), 10))
        }
        3 => {
            let n = *b.get(4)? as usize;
            if n == 0 || b.len() < 5 + n + 2 {
                return None;
            }
            let host = String::from_utf8(b[5..5 + n].to_vec()).ok()?;
            Some((cmd, Target::Domain(host, read_port(&b[5 + n..])?), 5 + n + 2))
        }
        4 => {
            if b.len() < 22 {
                return None;
            }
            let ip = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&b[4..20]).ok()?);
            Some((cmd, Target::Ip(SocketAddr::from((ip, read_port(&b[20..])?))), 22))
        }
        _ => None,
    }
}

fn socks_reply(rep: u8) -> [u8; 10] {
    [5, rep, 0, 1, 0, 0, 0, 0, 0, 0]
}

/// Constant-time comparison for credentials.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn check_auth(username: &str, password: Option<&SecretString>, user: &str, pass: &str) -> bool {
    match password {
        Some(pw) => ct_eq(username.as_bytes(), user.as_bytes()) && ct_eq(pw.reveal().as_bytes(), pass.as_bytes()),
        None => false,
    }
}

// ---- server -------------------------------------------------------------------------------------------------

#[derive(Clone)]
struct Ctx {
    cfg: Arc<Config>,
    selector: Arc<Selector>,
    password: Option<SecretString>,
    conns: Arc<RwLock<HashMap<u64, ConnInfo>>>,
    total: Arc<AtomicU64>,
    refused: Arc<AtomicU64>,
    next_id: Arc<AtomicU64>,
    meters: Option<multinet_core::meter::Meters>,
}

impl Ctx {
    fn target_allowed(&self, t: &Target) -> bool {
        // The proxy never reaches the private/loopback range of the host itself unless the
        // client is local and the user allowed LAN exposure: prevents relaying into
        // services bound to 127.0.0.1 of other machines via a LAN-exposed proxy.
        if !self.cfg.proxy.allow_lan {
            return true;
        }
        match t {
            Target::Ip(a) => !a.ip().is_loopback(),
            Target::Domain(_, _) => true,
        }
    }

    async fn connect_via(&self, target: &Target) -> Option<(Arc<Path>, TcpStream)> {
        let cands = self.selector.candidates();
        let max = (1 + self.cfg.proxy.failover_attempts as usize).min(cands.len());
        for p in cands.into_iter().take(max) {
            match tokio::time::timeout(self.cfg.proxy.connect_timeout, self.selector.dial(&p, target)).await {
                Ok(Ok(s)) => return Some((p, s)),
                Ok(Err(e)) => tracing::debug!(target: "proxy", path = %p.label, error = %e, "dial failed; trying next path"),
                Err(_) => tracing::debug!(target: "proxy", path = %p.label, "dial timed out; trying next path"),
            }
        }
        None
    }
}

#[cfg(target_os = "linux")]
fn peer_process(stream: &TcpStream) -> Option<String> {
    use std::os::unix::io::AsRawFd;
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: valid fd and pointers to initialised memory of the stated length.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 || cred.pid <= 0 {
        return None;
    }
    std::fs::read_to_string(format!("/proc/{}/comm", cred.pid)).ok().map(|s| s.trim().to_string())
}

#[cfg(not(target_os = "linux"))]
fn peer_process(_stream: &TcpStream) -> Option<String> {
    None
}

async fn relay(client: TcpStream, upstream: TcpStream, idle: Duration, rx: &AtomicU64, tx: &AtomicU64) -> io::Result<()> {
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut ur, mut uw) = tokio::io::split(upstream);
    let idle_err = || io::Error::new(io::ErrorKind::TimedOut, "idle timeout");
    let up = async {
        let mut b = vec![0u8; 32 * 1024];
        loop {
            let n = tokio::time::timeout(idle, cr.read(&mut b)).await.map_err(|_| idle_err())??;
            if n == 0 {
                break;
            }
            uw.write_all(&b[..n]).await?;
            tx.fetch_add(n as u64, Ordering::Relaxed);
        }
        let _ = uw.shutdown().await;
        Ok::<(), io::Error>(())
    };
    let down = async {
        let mut b = vec![0u8; 32 * 1024];
        loop {
            let n = tokio::time::timeout(idle, ur.read(&mut b)).await.map_err(|_| idle_err())??;
            if n == 0 {
                break;
            }
            cw.write_all(&b[..n]).await?;
            rx.fetch_add(n as u64, Ordering::Relaxed);
        }
        let _ = cw.shutdown().await;
        Ok::<(), io::Error>(())
    };
    tokio::select! {
        r = up => r,
        r = down => r,
    }
}

fn tracked(ctx: &Ctx, target: &Target) -> Option<u64> {
    let max = ctx.cfg.proxy.max_connections as usize;
    if ctx.conns.read().len() >= max {
        ctx.refused.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(target: "proxy", target = %target.describe(), "connection refused: max_connections reached");
        return None;
    }
    Some(ctx.next_id.fetch_add(1, Ordering::Relaxed))
}

fn insert_conn(ctx: &Ctx, id: u64, client: String, target: &Target, path: &Path, proto: &'static str) {
    ctx.conns.write().insert(
        id,
        ConnInfo {
            id,
            client,
            target: target.describe(),
            path_id: path.id.clone(),
            label: path.label.clone(),
            proto: proto.to_string(),
            rx_bytes: 0,
            tx_bytes: 0,
            started_unix: util::now_unix(),
        },
    );
    ctx.total.fetch_add(1, Ordering::Relaxed);
}

impl Ctx {
    fn meters_note(&self, path_id: &str, rx: u64, tx: u64) {
        if let Some(m) = &self.meters {
            m.add_proxy_bytes(path_id, rx, tx);
        }
    }
}

/// Connect the client through the best healthy path. `Ok` carries the chosen path and the
/// established upstream socket; `Err` carries the SOCKS reply code for the failure.
async fn connect_client(ctx: &Ctx, target: &Target) -> Result<(Arc<Path>, TcpStream), u8> {
    if !ctx.target_allowed(target) {
        return Err(2); // connection not allowed by ruleset
    }
    ctx.connect_via(target).await.ok_or(5) // connection refused
}

async fn relay_tracked(ctx: Ctx, client: TcpStream, upstream: TcpStream, path: Arc<Path>, target: Target, proto: &'static str) {
    let peer = client.peer_addr().map(|a| a.to_string()).unwrap_or_default();
    let Some(id) = tracked(&ctx, &target) else { return };
    ctx.selector.begin(&path.id);
    insert_conn(&ctx, id, peer, &target, &path, proto);
    let rx = AtomicU64::new(0);
    let tx = AtomicU64::new(0);
    let result = relay(client, upstream, ctx.cfg.proxy.idle_timeout, &rx, &tx).await;
    {
        let mut conns = ctx.conns.write();
        if let Some(c) = conns.get_mut(&id) {
            c.rx_bytes = rx.load(Ordering::Relaxed);
            c.tx_bytes = tx.load(Ordering::Relaxed);
        }
        conns.remove(&id);
    }
    ctx.selector.end(&path.id);
    ctx.meters_note(&path.id, rx.load(Ordering::Relaxed), tx.load(Ordering::Relaxed));
    if let Err(e) = result {
        tracing::debug!(target: "proxy", target = %target.describe(), error = %e, "relay ended");
    }
}

async fn serve_socks(ctx: Ctx, mut conn: TcpStream) {
    let _ = conn.set_nodelay(true);
    let mut head = [0u8; 2];
    if conn.read_exact(&mut head).await.is_err() || head[0] != 5 {
        return;
    }
    let mut methods = vec![0u8; head[1] as usize];
    if conn.read_exact(&mut methods).await.is_err() {
        return;
    }
    let auth = ctx.password.is_some();
    let method = if auth {
        if methods.contains(&2) {
            2
        } else {
            let _ = conn.write_all(&[5, 0xFF]).await;
            ctx.refused.fetch_add(1, Ordering::Relaxed);
            return;
        }
    } else if methods.contains(&0) {
        0
    } else {
        let _ = conn.write_all(&[5, 0xFF]).await;
        return;
    };
    if conn.write_all(&[5, method]).await.is_err() {
        return;
    }
    if method == 2 {
        let mut v = [0u8; 1];
        if conn.read_exact(&mut v).await.is_err() || v[0] != 1 {
            return;
        }
        let mut l = [0u8; 1];
        if conn.read_exact(&mut l).await.is_err() {
            return;
        }
        let mut user = vec![0u8; l[0] as usize];
        if conn.read_exact(&mut user).await.is_err() {
            return;
        }
        let mut lp = [0u8; 1];
        if conn.read_exact(&mut lp).await.is_err() {
            return;
        }
        let mut pass = vec![0u8; lp[0] as usize];
        if conn.read_exact(&mut pass).await.is_err() {
            return;
        }
        let (u, p) = (String::from_utf8_lossy(&user).to_string(), String::from_utf8_lossy(&pass).to_string());
        if !check_auth(&ctx.cfg.proxy.username, ctx.password.as_ref(), &u, &p) {
            let _ = conn.write_all(&[1, 1]).await;
            ctx.refused.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(target: "proxy", "SOCKS5 authentication failed");
            return;
        }
        if conn.write_all(&[1, 0]).await.is_err() {
            return;
        }
    }
    // Request: read incrementally because the address length varies.
    let mut buf = Vec::with_capacity(22);
    let mut tmp = [0u8; 64];
    let (cmd, target, _used) = loop {
        if let Some(parsed) = parse_socks_request(&buf) {
            break parsed;
        }
        match conn.read(&mut tmp).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.len() > 300 {
                    return;
                }
            }
        }
    };
    if cmd != 1 {
        let _ = conn.write_all(&socks_reply(7)).await;
        ctx.refused.fetch_add(1, Ordering::Relaxed);
        tracing::info!(target: "proxy", cmd, "unsupported SOCKS command (only CONNECT is implemented)");
        return;
    }
    // The success reply is sent only once the upstream connection really exists.
    match connect_client(&ctx, &target).await {
        Ok((path, upstream)) => {
            if conn.write_all(&socks_reply(0)).await.is_err() {
                return;
            }
            relay_tracked(ctx, conn, upstream, path, target, "socks5").await;
        }
        Err(code) => {
            ctx.refused.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(target: "proxy", target = %target.describe(), reply = code, "no healthy path could reach the target");
            let _ = conn.write_all(&socks_reply(code)).await;
        }
    }
}

fn http_reply(status: &str, body: &str) -> Vec<u8> {
    format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
}

async fn serve_http(ctx: Ctx, mut conn: TcpStream) {
    let _ = conn.set_nodelay(true);
    let mut head: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 2048];
    loop {
        let n = match tokio::time::timeout(Duration::from_secs(15), conn.read(&mut tmp)).await {
            Ok(Ok(n)) => n,
            _ => return,
        };
        if n == 0 {
            return;
        }
        let had = head.len();
        head.extend_from_slice(&tmp[..n]);
        if head.windows(4).any(|w| w == b"\r\n\r\n") {
            let _ = had;
            break;
        }
        if head.len() > 16 * 1024 {
            let _ = conn.write_all(&http_reply("431 Request Header Fields Too Large", "")).await;
            return;
        }
    }
    let end = head.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(head.len());
    let text = String::from_utf8_lossy(&head[..end]).to_string();
    let mut lines = text.split("\r\n");
    let Some(line) = lines.next() else { return };
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target_text = parts.next().unwrap_or("");
    if !method.eq_ignore_ascii_case("CONNECT") {
        let _ = conn.write_all(&http_reply("501 Not Implemented", "Use CONNECT; absolute-form HTTP proxying is not supported.")).await;
        ctx.refused.fetch_add(1, Ordering::Relaxed);
        return;
    }
    if ctx.password.is_some() {
        let mut ok = false;
        for l in lines {
            if let Some(v) = l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case("proxy-authorization")).map(|(_, v)| v.trim()) {
                if let Some(b64) = v.strip_prefix("Basic ") {
                    if let Some((u, p)) = decode_basic(b64.trim()) {
                        ok = check_auth(&ctx.cfg.proxy.username, ctx.password.as_ref(), &u, &p);
                    }
                }
            }
        }
        if !ok {
            let _ = conn.write_all(&http_reply("407 Proxy Authentication Required", "")).await;
            ctx.refused.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(target: "proxy", "HTTP CONNECT authentication failed");
            return;
        }
    }
    let Some((host, port)) = split_host_port(target_text) else {
        let _ = conn.write_all(&http_reply("400 Bad Request", "")).await;
        return;
    };
    let target = match host.parse::<std::net::IpAddr>() {
        Ok(ip) => Target::Ip(SocketAddr::from((ip, port))),
        Err(_) => Target::Domain(host.trim_matches(['[', ']']).to_string(), port),
    };
    match connect_client(&ctx, &target).await {
        Ok((path, upstream)) => {
            if conn.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await.is_err() {
                return;
            }
            relay_tracked(ctx, conn, upstream, path, target, "http-connect").await;
        }
        Err(_) => {
            ctx.refused.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(target: "proxy", target = %target.describe(), "no healthy path could reach the target");
            let _ = conn.write_all(&http_reply("502 Bad Gateway", "no healthy path could reach the target")).await;
        }
    }
}

fn split_host_port(s: &str) -> Option<(String, u16)> {
    if let Some(rest) = s.strip_prefix('[') {
        let (h, p) = rest.split_once(']')?;
        return Some((h.to_string(), p.trim_start_matches(':').parse().ok()?));
    }
    let (h, p) = s.rsplit_once(':')?;
    Some((h.to_string(), p.parse().ok()?))
}

fn decode_basic(b64: &str) -> Option<(String, String)> {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut out = Vec::new();
    for c in b64.bytes().filter(|b| *b != b'=') {
        let v = A.iter().position(|x| *x == c)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    let text = String::from_utf8(out).ok()?;
    let (u, p) = text.split_once(':')?;
    Some((u.to_string(), p.to_string()))
}

// ---- lifecycle ---------------------------------------------------------------------------------------------

pub struct ProxyHandle {
    pub status: watch::Receiver<ProxyStatus>,
    pub selector: Arc<Selector>,
    cancel: CancellationToken,
}

impl ProxyHandle {
    pub fn stop(&self) {
        self.cancel.cancel();
    }
}

/// Bind the listeners and serve until the returned handle is stopped.
pub async fn start(
    cfg: Arc<Config>,
    selector: Arc<Selector>,
    password: Option<SecretString>,
    meters: multinet_core::meter::Meters,
) -> io::Result<ProxyHandle> {
    let ctx = Ctx {
        cfg: cfg.clone(),
        selector: selector.clone(),
        password,
        conns: Arc::new(RwLock::new(HashMap::new())),
        total: Arc::new(AtomicU64::new(0)),
        refused: Arc::new(AtomicU64::new(0)),
        next_id: Arc::new(AtomicU64::new(1)),
        meters: Some(meters),
    };
    let (status_tx, status_rx) = watch::channel(status_of(&ctx, true));
    let cancel = CancellationToken::new();
    let addr: SocketAddr = format!("{}:{}", cfg.proxy.listen, cfg.proxy.socks_port).parse().map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "proxy.listen"))?;
    let socks: Option<TcpListener> = if cfg.proxy.socks_port != 0 { Some(TcpListener::bind(addr).await?) } else { None };
    let http: Option<TcpListener> = if cfg.proxy.http_port != 0 { Some(TcpListener::bind((addr.ip(), cfg.proxy.http_port)).await?) } else { None };
    tracing::info!(target: "proxy", socks = ?socks.as_ref().map(|l| l.local_addr()), http = ?http.as_ref().map(|l| l.local_addr()), policy = ?selector.policy(), "proxy listening");

    for (listener, is_socks) in [(socks, true), (http, false)] {
        let Some(listener) = listener else { continue };
        let ctx = ctx.clone();
        let cancel = cancel.clone();
        let guard: Vec<String> = cfg.proxy.loop_guard_processes.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    acc = listener.accept() => match acc {
                        Ok((conn, _)) => {
                            if let Some(comm) = peer_process(&conn) {
                                if guard.iter().any(|g| g.eq_ignore_ascii_case(&comm)) {
                                    ctx.refused.fetch_add(1, Ordering::Relaxed);
                                    tracing::warn!(target: "proxy", process = %comm, "loop guard: refusing a tunnel client");
                                    continue;
                                }
                            }
                            let ctx = ctx.clone();
                            tokio::spawn(async move {
                                if is_socks {
                                    serve_socks(ctx, conn).await;
                                } else {
                                    serve_http(ctx, conn).await;
                                }
                            });
                        }
                        Err(e) => {
                            tracing::warn!(target: "proxy", error = %e, "accept failed");
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                    },
                }
            }
        });
    }
    {
        let ctx = ctx.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => {
                        let _ = status_tx.send(status_of(&ctx, false));
                        break;
                    }
                    _ = tick.tick() => {
                        status_tx.send_if_modified(|s| {
                            let fresh = status_of(&ctx, true);
                            let changed = fresh != *s;
                            *s = fresh;
                            changed
                        });
                    }
                }
            }
        });
    }
    Ok(ProxyHandle { status: status_rx, selector, cancel })
}

fn status_of(ctx: &Ctx, running: bool) -> ProxyStatus {
    let conns: Vec<ConnInfo> = {
        let mut v: Vec<ConnInfo> = ctx.conns.read().values().cloned().collect();
        v.sort_by_key(|c| std::cmp::Reverse(c.started_unix));
        v
    };
    ProxyStatus {
        running,
        listen: ctx.cfg.proxy.listen.clone(),
        socks_port: ctx.cfg.proxy.socks_port,
        http_port: ctx.cfg.proxy.http_port,
        policy: ctx.selector.policy(),
        auth_required: ctx.password.is_some(),
        active_connections: conns.len(),
        total_connections: ctx.total.load(Ordering::Relaxed),
        refused: ctx.refused.load(Ordering::Relaxed),
        conns,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_socks5_requests() {
        let b = vec![5, 1, 0, 1, 10, 0, 0, 1, 0, 80];
        let (cmd, t, used) = parse_socks_request(&b).unwrap();
        assert_eq!((cmd, used), (1, 10));
        assert_eq!(t, Target::Ip("10.0.0.1:80".parse().unwrap()));
        let mut d = vec![5, 1, 0, 3, 11];
        d.extend_from_slice(b"example.com");
        d.extend_from_slice(&[0x01, 0xBB]);
        let (_, t, used) = parse_socks_request(&d).unwrap();
        assert_eq!(t, Target::Domain("example.com".into(), 443));
        assert_eq!(used, d.len());
        assert!(parse_socks_request(&d[..d.len() - 1]).is_none(), "truncated request must not parse");
        let mut v6 = vec![5, 3, 0, 4];
        v6.extend_from_slice(&[0u8; 16]);
        v6.extend_from_slice(&[0, 22]);
        let (cmd, _, _) = parse_socks_request(&v6).unwrap();
        assert_eq!(cmd, 3);
        assert!(parse_socks_request(&[4, 1, 0, 1, 1, 2, 3, 4, 0, 80]).is_none(), "not SOCKS5");
    }

    #[test]
    fn auth_is_exact() {
        let pw = SecretString::new("s3cret".into());
        assert!(check_auth("alice", Some(&pw), "alice", "s3cret"));
        assert!(!check_auth("alice", Some(&pw), "alice", "s3creT"));
        assert!(!check_auth("alice", Some(&pw), "bob", "s3cret"));
        assert!(!check_auth("alice", None, "alice", "s3cret"));
        assert!(!check_auth("alice", Some(&pw), "alice", "s3cretextra"));
    }

    #[test]
    fn basic_auth_decodes() {
        assert_eq!(decode_basic("YWxpY2U6czNjcmV0"), Some(("alice".into(), "s3cret".into())));
        assert_eq!(decode_basic("Og=="), Some(("".into(), "".into())));
        assert_eq!(decode_basic("!!!"), None);
    }

    #[test]
    fn host_port_splitting() {
        assert_eq!(split_host_port("example.com:443"), Some(("example.com".into(), 443)));
        assert_eq!(split_host_port("[::1]:80"), Some(("::1".into(), 80)));
        assert_eq!(split_host_port("example.com"), None);
        assert_eq!(split_host_port("example.com:99999"), None);
    }
}
