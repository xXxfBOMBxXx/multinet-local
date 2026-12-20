//! Per-path dialing: TCP/TLS streams and an HTTP client, all pinned to one interface.
//!
//! Every connection MultiNet Local makes goes through [`connect_tcp`] (raw streams for the
//! proxy and probes) or a [`PathClient`] (HTTP for the download engine and health checks).
//! Sockets are pinned to one interface (`SO_BINDTODEVICE` on Linux, `IP_UNICAST_IF` on
//! Windows), so the system default route is irrelevant to our traffic.

use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use hyper::Uri;
use hyper_util::{
    client::legacy::{connect::Connection, Client},
    rt::TokioExecutor,
};
use pin_project_lite::pin_project;
use tower_service::Service;

use socket2::SockAddr;
use crate::{
    dns,
    model::Path,
    platform,
    USER_AGENT,
};

pin_project! {
    #[project = MStreamProj]
    pub enum MStream {
        Plain { #[pin] s: tokio::net::TcpStream },
        Tls { #[pin] s: tokio_native_tls::TlsStream<tokio::net::TcpStream> },
    }
}

impl hyper::rt::Read for MStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, mut buf: hyper::rt::ReadBufCursor<'_>) -> Poll<io::Result<()>> {
        // Bridge hyper's ReadBufCursor to tokio's ReadBuf through a small staging buffer.
        let spare = buf.remaining();
        let mut tmp = vec![0u8; spare];
        let mut tbuf = tokio::io::ReadBuf::new(&mut tmp);
        let res = match self.project() {
            MStreamProj::Plain { s } => tokio::io::AsyncRead::poll_read(s, cx, &mut tbuf),
            MStreamProj::Tls { s } => tokio::io::AsyncRead::poll_read(s, cx, &mut tbuf),
        };
        if let Poll::Ready(Ok(())) = res {
            buf.put_slice(tbuf.filled());
        }
        res
    }
}

impl hyper::rt::Write for MStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.project() {
            MStreamProj::Plain { s } => tokio::io::AsyncWrite::poll_write(s, cx, buf),
            MStreamProj::Tls { s } => tokio::io::AsyncWrite::poll_write(s, cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.project() {
            MStreamProj::Plain { s } => tokio::io::AsyncWrite::poll_flush(s, cx),
            MStreamProj::Tls { s } => tokio::io::AsyncWrite::poll_flush(s, cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.project() {
            MStreamProj::Plain { s } => tokio::io::AsyncWrite::poll_shutdown(s, cx),
            MStreamProj::Tls { s } => tokio::io::AsyncWrite::poll_shutdown(s, cx),
        }
    }
}

impl Connection for MStream {
    fn connected(&self) -> hyper_util::client::legacy::connect::Connected {
        // We terminate TLS ourselves; the transport below is a direct socket.
        hyper_util::client::legacy::connect::Connected::new()
    }
}

/// Connect a raw TCP stream through one interface.
///
/// The local source address is bound as well when the interface has one; that keeps the
/// kernel happy on systems where the device binding alone is not honoured.
pub async fn connect_tcp(path: &Path, dest: SocketAddr, timeout: Duration) -> io::Result<tokio::net::TcpStream> {
    let itf = &path.interface;
    let socket = socket2::Socket::new(
        if dest.is_ipv4() { socket2::Domain::IPV4 } else { socket2::Domain::IPV6 },
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    socket.set_nonblocking(true)?;
    platform::bind_to_interface(&socket, itf.index, &itf.name, dest.is_ipv4())?;
    if let Some(src) = if dest.is_ipv4() { itf.ipv4().map(IpAddr::V4) } else { itf.ipv6_global().map(IpAddr::V6) } {
        let _ = socket.bind(&SocketAddr::new(src, 0).into());
    }
    // Non-blocking connect: EINPROGRESS on Unix, WSAEWOULDBLOCK on Windows (WouldBlock).
    match socket.connect(&SockAddr::from(dest)) {
        Ok(()) => {}
        // A non-blocking connect reports "in progress" (EINPROGRESS, WSAEWOULDBLOCK).
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {}
        Err(e) => return Err(e),
    }
    let stream = tokio::net::TcpStream::from_std(std::net::TcpStream::from(socket))?;
    let deadline = tokio::time::Instant::now() + timeout;
    use tokio::io::Interest;
    loop {
        match tokio::time::timeout_at(deadline, stream.ready(Interest::WRITABLE)).await {
            Ok(Ok(_ready)) => {
                if let Some(e) = stream.take_error()? {
                    return Err(e);
                }
                return Ok(stream);
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(io::Error::new(io::ErrorKind::TimedOut, format!("connect to {dest} timed out")))
            }
        }
    }
}

/// Wrap a connected TCP stream in TLS for one destination host.
pub async fn connect_tls(
    path: &Path,
    host: &str,
    dest: SocketAddr,
    timeout: Duration,
    tls: &tokio_native_tls::TlsConnector,
) -> io::Result<tokio_native_tls::TlsStream<tokio::net::TcpStream>> {
    let tcp = connect_tcp(path, dest, timeout).await?;
    tokio::time::timeout(timeout, tls.connect(host, tcp))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("TLS handshake with {host} timed out")))?
        .map_err(|e| io::Error::other(format!("TLS handshake with {host} failed: {e}")))
}

/// Connector used by [`PathClient`]: resolves names per path, dials pinned, speaks TLS.
#[derive(Clone)]
pub struct PathConnector {
    path: Arc<Path>,
    dns: Arc<dns::DnsResolver>,
    tls: Arc<tokio_native_tls::TlsConnector>,
    connect_timeout: Duration,
}

/// Concrete boxed future: `Pin<Box<..>>` is `Unpin`, satisfying the connector contract.
pub struct ConnectFuture(Pin<Box<dyn Future<Output = io::Result<MStream>> + Send>>);

impl Future for ConnectFuture {
    type Output = io::Result<MStream>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.0.as_mut().poll(cx)
    }
}

impl Service<Uri> for PathConnector {
    type Response = MStream;
    type Error = io::Error;
    type Future = ConnectFuture;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, dst: Uri) -> Self::Future {
        let this = self.clone();
        ConnectFuture(Box::pin(async move {
            let host = dst.host().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "URI without host"))?;
            let port = match dst.port_u16() {
                Some(p) => p,
                None if dst.scheme_str() == Some("https") => 443,
                _ => 80,
            };
            let addrs = this.dns.resolve(&this.path, host).await?;
            let mut last = None;
            for addr in addrs {
                let dest = SocketAddr::new(addr, port);
                match dst.scheme_str() {
                    Some("https") => match connect_tls(&this.path, host, dest, this.connect_timeout, &this.tls).await {
                        Ok(s) => return Ok(MStream::Tls { s }),
                        Err(e) => last = Some(e),
                    },
                    _ => match connect_tcp(&this.path, dest, this.connect_timeout).await {
                        Ok(s) => return Ok(MStream::Plain { s }),
                        Err(e) => last = Some(e),
                    },
                }
            }
            Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no resolved address")))
        }))
    }
}

/// HTTP/1 client that only ever uses one path.
#[derive(Clone)]
pub struct PathClient {
    path: Arc<Path>,
    inner: Client<PathConnector, http_body_util::Full<bytes::Bytes>>,
}

impl PathClient {
    pub fn new(path: &Path, dns: Arc<dns::DnsResolver>, connect_timeout: Duration) -> Self {
        let tls = native_tls::TlsConnector::builder().build().expect("TLS backend");
        let connector = PathConnector {
            path: Arc::new(path.clone()),
            dns,
            tls: Arc::new(tokio_native_tls::TlsConnector::from(tls)),
            connect_timeout,
        };
        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(20))
            .pool_max_idle_per_host(2)
            .retry_canceled_requests(false)
            .build(connector);
        Self { path: Arc::new(path.clone()), inner: client }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Send one GET and return status, headers and body (bounded).
    pub async fn get(&self, url: &str, extra_headers: &[(&str, &str)], max_body: usize) -> Result<(hyper::StatusCode, Vec<(String, String)>, Vec<u8>), String> {
        let mut req = hyper::Request::builder()
            .method(hyper::Method::GET)
            .uri(url)
            .header(hyper::header::USER_AGENT, USER_AGENT)
            .header(hyper::header::ACCEPT, "*/*");
        for (k, v) in extra_headers {
            req = req.header(*k, *v);
        }
        let req = req.body(http_body_util::Full::from(bytes::Bytes::new())).map_err(|e| e.to_string())?;
        let mut resp = self.inner.request(req).await.map_err(|e| e.to_string())?;
        let status = resp.status();
        let headers: Vec<(String, String)> = resp
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str().to_ascii_lowercase(), v.to_str().unwrap_or_default().to_string()))
            .collect();
        let mut body = Vec::new();
        use http_body_util::BodyExt;
        while let Some(chunk) = std::pin::Pin::new(resp.body_mut()).frame().await {
            let data = chunk.map_err(|e| e.to_string())?.into_data().unwrap_or_default();
            body.extend_from_slice(&data);
            if body.len() > max_body {
                return Err(format!("body exceeds {max_body} bytes"));
            }
        }
        Ok((status, headers, body))
    }
}

/// Services that answer "what is my exit address". Simple HTTP endpoints chosen for
/// reachability from plain ISPs; checked in order until one answers.
pub const EXIT_CHECK_URLS: &[&str] = &["http://checkip.amazonaws.com/", "http://icanhazip.com/"];

/// Public exit address of one path. `Err` when every service failed (offline path).
pub async fn exit_ip(client: &PathClient) -> Result<Vec<IpAddr>, String> {
    for url in EXIT_CHECK_URLS {
        if let Ok((status, _, body)) = client.get(url, &[], 256).await {
            if status.is_success() {
                let text = String::from_utf8_lossy(&body);
                let ip = text.trim().parse::<IpAddr>().map_err(|_| format!("unparsable reply {text:?}"))?;
                return Ok(vec![ip]);
            }
        }
    }
    Err("all exit-address services failed".into())
}

/// Send a request and hand back the streaming response (for large downloads).
pub type StreamResponse = hyper::Response<hyper::body::Incoming>;

impl PathClient {
    pub async fn request_stream(
        &self,
        method: hyper::Method,
        url: &str,
        headers: &[(&str, &str)],
    ) -> Result<StreamResponse, String> {
        let mut req = hyper::Request::builder().method(method).uri(url);
        req = req.header(hyper::header::USER_AGENT, USER_AGENT);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let req = req.body(http_body_util::Full::from(bytes::Bytes::new())).map_err(|e| e.to_string())?;
        self.inner.request(req).await.map_err(|e| describe_error(&e))
    }
}

/// Full error chain: hyper wraps the connector's io::Error as its `source`.
pub fn describe_error(e: &hyper_util::client::legacy::Error) -> String {
    use std::error::Error;
    let mut text = e.to_string();
    let mut cur = e.source();
    while let Some(src) = cur {
        let next = format!("{text}: {src}");
        text = next;
        cur = src.source();
    }
    text
}
