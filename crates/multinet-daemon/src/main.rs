//! `multinetd` — the MultiNet Local background daemon.
//!
//! Owns path discovery, health probing, the download engine and the local proxy, and exposes
//! them on a loopback-only HTTP API guarded by a random per-run token. It never touches the
//! host routing table: all of its own sockets are pinned to one interface at a time.

use std::{
    collections::{HashMap, VecDeque},
    io::{self, Write},
    path::PathBuf,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use clap::Parser;
use http_body_util::{combinators::BoxBody, BodyExt, Full};
use hyper::{body::Incoming, server::conn::http1, service::service_fn, Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use multinet_core::{
    config::Config,
    dial::{self, PathClient},
    discover,
    dns::DnsResolver,
    health::{self, HealthMonitor},
    meter::Meters,
    model::{Counters, Path, PathMetrics, Policy},
    platform,
    secrets::{SecretStore, SecretString},
    util, VERSION,
};
use multinet_engine::{Control, DownloadSnapshot, Engine};
use multinet_proxy::{ProxyHandle, ProxyStatus, Selector};
use parking_lot::{Mutex, RwLock};
use tokio::{net::TcpListener, sync::watch};
use tokio_util::sync::CancellationToken;

const INDEX_HTML: &str = include_str!("../../../ui/index.html");

#[derive(Parser)]
#[command(name = "multinetd", version, about = "MultiNet Local daemon (link-aware download engine, multipath proxy, failover)")]
struct Args {
    /// Configuration file (default: <config dir>/multinet-local/config.toml).
    #[arg(long)]
    config: Option<PathBuf>,
    /// Loopback port for the control API and web UI. 0 picks a free port.
    #[arg(long, default_value_t = 17923)]
    port: u16,
    /// Do not start the proxy even if the configuration enables it.
    #[arg(long)]
    no_proxy: bool,
}

// ---- logging with an in-memory ring ------------------------------------------------------------------------

struct LogRing {
    lines: Mutex<VecDeque<String>>,
}

impl LogRing {
    fn push(&self, line: &str) {
        let mut l = self.lines.lock();
        if l.len() >= 2000 {
            l.pop_front();
        }
        l.push_back(line.to_string());
    }
}

struct TeeWriter {
    ring: Arc<LogRing>,
    buf: Vec<u8>,
}

impl Write for TeeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            let line = String::from_utf8_lossy(&self.buf).trim_end().to_string();
            let mut err = io::stderr().lock();
            let _ = writeln!(err, "{line}");
            self.ring.push(&line);
            self.buf.clear();
        }
        Ok(())
    }
}

impl Drop for TeeWriter {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

struct MakeTee {
    ring: Arc<LogRing>,
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for MakeTee {
    type Writer = TeeWriter;

    fn make_writer(&'a self) -> Self::Writer {
        TeeWriter { ring: self.ring.clone(), buf: Vec::new() }
    }
}

// ---- application state -------------------------------------------------------------------------------------

struct App {
    cfg: RwLock<Arc<Config>>,
    config_path: PathBuf,
    all_tx: watch::Sender<Arc<Vec<Path>>>,
    all_rx: watch::Receiver<Arc<Vec<Path>>>,
    active_tx: watch::Sender<Arc<Vec<Path>>>,
    health: HealthMonitor,
    meters: Meters,
    dns: Arc<DnsResolver>,
    engine: Arc<Engine>,
    proxy: Mutex<Option<ProxyHandle>>,
    logs: Arc<LogRing>,
    token: String,
    port: u16,
    started: Instant,
    speeds: Mutex<HashMap<String, f64>>,
    total_bps: Mutex<f64>,
    caps: platform::Capabilities,
    rescan: AtomicBool,
    shutdown: CancellationToken,
}

impl App {
    fn cfg(&self) -> Arc<Config> {
        self.cfg.read().clone()
    }

    fn proxy_status(&self) -> Option<ProxyStatus> {
        let guard = self.proxy.lock();
        guard.as_ref().map(|h| h.status.borrow().clone())
    }

    fn policy(&self) -> Policy {
        self.proxy.lock().as_ref().map(|h| h.selector.policy()).unwrap_or(self.cfg().proxy.policy)
    }
}

#[derive(serde::Serialize)]
struct PathView {
    #[serde(flatten)]
    path: Path,
    metrics: PathMetrics,
    counters: Counters,
    rx_bps: f64,
}

#[derive(serde::Serialize)]
struct Overview {
    version: &'static str,
    uptime_secs: u64,
    capabilities: platform::Capabilities,
    paths: Vec<PathView>,
    proxy: Option<ProxyStatus>,
    proxy_configured: bool,
    downloads: Vec<DownloadSnapshot>,
    total_rx_bps: f64,
    policy: Policy,
    config_path: String,
    web_ui_language: String,
}

fn overview(app: &App) -> Overview {
    let paths = app.all_rx.borrow().clone();
    let health = app.health.current();
    let counters = app.meters.snapshot();
    let speeds = app.speeds.lock();
    let views = paths
        .iter()
        .map(|p| PathView {
            path: p.clone(),
            metrics: health.metrics_of(&p.id),
            counters: counters.get(&p.id).copied().unwrap_or_default(),
            rx_bps: speeds.get(&p.id).copied().unwrap_or(0.0),
        })
        .collect();
    Overview {
        version: VERSION,
        uptime_secs: app.started.elapsed().as_secs(),
        capabilities: app.caps.clone(),
        paths: views,
        proxy: app.proxy_status(),
        proxy_configured: app.cfg().proxy.enabled,
        downloads: app.engine.snapshots(),
        total_rx_bps: *app.total_bps.lock(),
        policy: app.policy(),
        config_path: app.config_path.display().to_string(),
        web_ui_language: app.cfg().general.language.clone(),
    }
}

// ---- proxy lifecycle ---------------------------------------------------------------------------------------

fn resolve_password(cfg: &Config) -> Result<Option<SecretString>, String> {
    if cfg.proxy.username.is_empty() {
        return Ok(None);
    }
    if let Some(file) = &cfg.proxy.password_file {
        let store = SecretStore::open_default().map_err(|e| format!("cannot open secrets directory: {e}"))?;
        return store
            .read(file)
            .map_err(|e| format!("cannot read secret {file}: {e}"))?
            .map(Some)
            .ok_or_else(|| format!("proxy password file {file:?} is missing; run `multinetctl passwd`"));
    }
    if let Some(env) = &cfg.proxy.password_env {
        return std::env::var(env)
            .ok()
            .filter(|s| !s.is_empty())
            .map(|v| Some(SecretString::new(v)))
            .ok_or_else(|| format!("environment variable {env} is not set"));
    }
    Err("proxy authentication needs proxy.password_file or proxy.password_env".into())
}

async fn start_proxy(app: &Arc<App>) -> Result<(), String> {
    if app.proxy.lock().is_some() {
        return Ok(());
    }
    let cfg = app.cfg();
    let password = resolve_password(&cfg)?;
    let selector = Selector::new(
        cfg.proxy.policy,
        app.active_tx.subscribe(),
        app.health.subscribe(),
        app.dns.clone(),
        cfg.proxy.connect_timeout,
    );
    let handle = multinet_proxy::start(cfg, selector, password, app.meters.clone()).await.map_err(|e| e.to_string())?;
    *app.proxy.lock() = Some(handle);
    Ok(())
}

fn stop_proxy(app: &Arc<App>) {
    if let Some(h) = app.proxy.lock().take() {
        h.stop();
        tracing::info!(target: "proxy", "proxy stopped");
    }
}

async fn set_proxy_enabled(app: &Arc<App>, enabled: bool) -> Result<(), String> {
    if enabled {
        match start_proxy(app).await {
            Ok(()) => Ok(()),
            Err(e) => {
                // Keep the config honest: a proxy that failed to start is not "enabled".
                let mut cfg = (*app.cfg()).clone();
                cfg.proxy.enabled = false;
                let _ = cfg.save(Some(&app.config_path));
                *app.cfg.write() = Arc::new(cfg);
                Err(e)
            }
        }
    } else {
        stop_proxy(app);
        Ok(())
    }
}

// ---- background loops --------------------------------------------------------------------------------------

async fn discovery_loop(app: Arc<App>, cancel: CancellationToken) {
    let mut last = String::new();
    let mut last_run = Instant::now() - Duration::from_secs(10);
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tick.tick() => {}
        }
        let forced = app.rescan.swap(false, Ordering::Relaxed);
        if !forced && last_run.elapsed() < Duration::from_secs(3) {
            continue;
        }
        last_run = Instant::now();
        let Ok(inventory) = platform::interfaces() else { continue };
        let paths = discover::build_paths(&inventory, &app.cfg());
        let key = format!(
            "{:?}",
            paths.iter().map(|p| (p.id.clone(), p.enabled, p.exclusion, p.interface.addrs.clone(), p.interface.has_default_route, p.label.clone())).collect::<Vec<_>>()
        );
        if key == last {
            continue;
        }
        last = key;
        let active: Vec<Path> = discover::active_paths(&paths).into_iter().cloned().collect();
        for p in &paths {
            if p.exclusion.is_none() {
                tracing::info!(target: "paths", path = %p.label, interface = %p.interface.name, enabled = p.enabled, independence = ?p.independence, "path discovered");
            }
        }
        let _ = app.all_tx.send(Arc::new(paths));
        let _ = app.active_tx.send(Arc::new(active));
    }
}

async fn speed_loop(app: Arc<App>, cancel: CancellationToken) {
    let mut last: HashMap<String, u64> = HashMap::new();
    let mut last_total = 0u64;
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tick.tick() => {}
        }
        let counters = app.meters.snapshot();
        let mut speeds = app.speeds.lock();
        let mut total = 0.0;
        for (id, c) in &counters {
            let prev = last.get(id).copied().unwrap_or(c.rx_bytes);
            let bps = c.rx_bytes.saturating_sub(prev) as f64;
            last.insert(id.clone(), c.rx_bytes);
            speeds.insert(id.clone(), bps);
            total += bps;
        }
        let grand: u64 = counters.values().map(|c| c.rx_bytes).sum();
        let prev_total = if last_total == 0 { grand } else { last_total };
        *app.total_bps.lock() = grand.saturating_sub(prev_total) as f64;
        last_total = grand;
        let _ = total;
    }
}

async fn shutdown_signal(cancel: CancellationToken) {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                match term.as_mut() {
                    Some(t) => {
                        t.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
    cancel.cancel();
}

// ---- HTTP helpers ------------------------------------------------------------------------------------------

type BoxErr = Box<dyn std::error::Error + Send + Sync + 'static>;
type Res = Response<BoxBody<bytes::Bytes, io::Error>>;
type RouteFuture = Pin<Box<dyn std::future::Future<Output = Result<Res, BoxErr>> + Send>>;
/// Unexpected errors become a 500 response, so the server side is infallible.
type HandlerFuture = Pin<Box<dyn std::future::Future<Output = Result<Res, std::convert::Infallible>> + Send>>;

fn handle(app: Arc<App>, req: Request<Incoming>) -> HandlerFuture {
    Box::pin(async move {
        let resp = match route(app, req).await {
            Ok(r) => r,
            Err(e) => error_body(StatusCode::INTERNAL_SERVER_ERROR, e).unwrap_or_else(|_| {
                Response::builder().status(StatusCode::INTERNAL_SERVER_ERROR).body(Full::new(bytes::Bytes::from_static(b"error")).map_err(|e: std::convert::Infallible| match e {}).boxed()).unwrap_or_else(|_| unreachable!())
            }),
        };
        Ok(resp)
    })
}

fn full(status: StatusCode, ctype: &'static str, body: bytes::Bytes) -> Result<Res, BoxErr> {
    let body = Full::new(body).map_err(|e: std::convert::Infallible| match e {}).boxed();
    Ok(Response::builder().status(status).header("content-type", ctype).header("cache-control", "no-store").body(body)?)
}

fn json(status: StatusCode, value: &impl serde::Serialize) -> Result<Res, BoxErr> {
    full(status, "application/json; charset=utf-8", bytes::Bytes::from(serde_json::to_vec(value)?))
}

fn error_body(status: StatusCode, message: impl std::fmt::Display) -> Result<Res, BoxErr> {
    json(status, &serde_json::json!({ "error": message.to_string() }))
}

fn authorized(app: &App, req: &Request<Incoming>) -> bool {
    let ok = |t: &str| constant_eq(t, &app.token);
    if let Some(h) = req.headers().get(hyper::header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(t) = h.strip_prefix("Bearer ") {
            return ok(t.trim());
        }
    }
    if let Some(c) = req.headers().get(hyper::header::COOKIE).and_then(|v| v.to_str().ok()) {
        for part in c.split(';') {
            if let Some(t) = part.trim().strip_prefix("mn_token=") {
                return ok(t);
            }
        }
    }
    false
}

fn constant_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// DNS-rebinding protection: only our own loopback names may address the API.
fn host_ok(req: &Request<Incoming>) -> bool {
    let Some(h) = req.headers().get(hyper::header::HOST).and_then(|v| v.to_str().ok()) else { return false };
    let name = h.rsplit_once(':').map(|(a, _)| a).unwrap_or(h);
    matches!(name, "127.0.0.1" | "localhost" | "[::1]")
}

// ---- routes -------------------------------------------------------------------------------------------------

fn route(app: Arc<App>, req: Request<Incoming>) -> RouteFuture {
    Box::pin(async move {
        let method = req.method().clone();
        let path = req.uri().path().trim_end_matches('/').to_string();
        let path = if path.is_empty() { "/".to_string() } else { path };
        let segs: Vec<String> = path.trim_matches('/').split('/').map(str::to_string).collect();

        if path == "/" && method == Method::GET {
            return full(StatusCode::OK, "text/html; charset=utf-8", bytes::Bytes::from_static(INDEX_HTML.as_bytes()));
        }
        if path == "/favicon.ico" {
            return full(StatusCode::NOT_FOUND, "text/plain", bytes::Bytes::from_static(b""));
        }
        if !segs.first().map(|s| s == "api").unwrap_or(false) {
            return error_body(StatusCode::NOT_FOUND, "not found");
        }
        if !host_ok(&req) {
            return error_body(StatusCode::FORBIDDEN, "unexpected Host header");
        }
        if !authorized(&app, &req) {
            return error_body(StatusCode::UNAUTHORIZED, "missing or invalid token");
        }
        let api: Vec<&str> = segs.iter().skip(2).map(String::as_str).collect();

        match (method.clone(), api.as_slice()) {
            (Method::GET, ["overview"]) => json(StatusCode::OK, &overview(&app)),
            (Method::GET, ["status"]) => json(StatusCode::OK, &overview(&app)),
            (Method::GET, ["paths"]) => json(StatusCode::OK, &overview(&app).paths),
            (Method::GET, ["capabilities"]) => json(StatusCode::OK, &app.caps),
            (Method::GET, ["logs"]) => {
                let n: usize = req.uri().query().and_then(|q| q.strip_prefix("n=")).and_then(|n| n.parse().ok()).unwrap_or(200).min(2000);
                let lines: Vec<String> = app.logs.lines.lock().iter().rev().take(n).cloned().collect();
                let mut lines = lines;
                lines.reverse();
                json(StatusCode::OK, &lines)
            }
            (Method::GET, ["config"]) => json(StatusCode::OK, &*app.cfg()),
            (Method::PUT, ["config"]) => {
                let body = read_json(req).await?;
                let new: Config = serde_json::from_value(body).map_err(|e| format!("config is not valid: {e}"))?;
                let issues = new.validate();
                if !issues.is_empty() {
                    return json(StatusCode::BAD_REQUEST, &serde_json::json!({ "error": "config validation failed", "issues": issues }));
                }
                new.save(Some(&app.config_path))?;
                let proxy_was = app.cfg().proxy.enabled;
                *app.cfg.write() = Arc::new(new.clone());
                if let Some(h) = app.proxy.lock().as_ref() {
                    h.selector.set_policy(new.proxy.policy);
                }
                if new.proxy.enabled != proxy_was {
                    set_proxy_enabled(&app, new.proxy.enabled).await.map_err(io::Error::other)?;
                }
                app.rescan.store(true, Ordering::Relaxed);
                tracing::info!(target: "config", "configuration updated");
                json(StatusCode::OK, &*app.cfg())
            }
            (Method::POST, ["paths", id, "toggle"]) => {
                let body = read_json(req).await?;
                let enabled = body.get("enabled").and_then(|v| v.as_bool()).ok_or("body needs {\"enabled\": true|false}")?;
                let mut cfg = (*app.cfg()).clone();
                match cfg.paths.overrides.iter_mut().find(|r| r.id.as_deref() == Some(id)) {
                    Some(r) => r.enabled = Some(enabled),
                    None => cfg.paths.overrides.push(multinet_core::config::PathRule {
                        id: Some(id.to_string()),
                        enabled: Some(enabled),
                        ..Default::default()
                    }),
                }
                cfg.paths.exclude.retain(|e| e != id);
                cfg.save(Some(&app.config_path))?;
                *app.cfg.write() = Arc::new(cfg);
                app.rescan.store(true, Ordering::Relaxed);
                json(StatusCode::OK, &serde_json::json!({ "ok": true, "id": id, "enabled": enabled }))
            }
            (Method::GET, ["downloads"]) => json(StatusCode::OK, &app.engine.snapshots()),
            (Method::POST, ["downloads"]) => {
                let body = read_json(req).await?;
                let url = body.get("url").and_then(|v| v.as_str()).ok_or("body needs a \"url\"")?.trim().to_string();
                if !(url.starts_with("http://") || url.starts_with("https://")) {
                    return error_body(StatusCode::BAD_REQUEST, "only http:// and https:// URLs are supported");
                }
                let target = body.get("target").and_then(|v| v.as_str()).filter(|t| !t.is_empty()).map(|t| {
                    util::expand_home(t).unwrap_or_else(|| PathBuf::from(t))
                });
                let job = app.engine.start(url, target);
                json(StatusCode::OK, &job.snapshot())
            }
            (Method::POST, ["downloads", id, action]) => {
                let control = match *action {
                    "pause" => Control::Pause,
                    "resume" => Control::Resume,
                    "cancel" => Control::Cancel,
                    _ => return error_body(StatusCode::NOT_FOUND, "unknown action"),
                };
                if !app.engine.control(id, control) {
                    return error_body(StatusCode::NOT_FOUND, "no such download");
                }
                json(StatusCode::OK, &serde_json::json!({ "ok": true }))
            }
            (Method::GET, ["proxy"]) => match app.proxy_status() {
                Some(s) => json(StatusCode::OK, &s),
                None => error_body(StatusCode::NOT_FOUND, "proxy is not running"),
            },
            (Method::POST, ["proxy", "enable"]) => match set_proxy_enabled(&app, true).await {
                Ok(()) => json(StatusCode::OK, &app.proxy_status()),
                Err(e) => error_body(StatusCode::CONFLICT, e),
            },
            (Method::POST, ["proxy", "disable"]) => {
                set_proxy_enabled(&app, false).await.map_err(io::Error::other)?;
                json(StatusCode::OK, &serde_json::json!({ "ok": true }))
            },
            (Method::PUT, ["proxy", "policy"]) => {
                let body = read_json(req).await?;
                let policy: Policy = serde_json::from_value(body.get("policy").cloned().ok_or("body needs {\"policy\": ...}")?)
                    .map_err(|e| format!("unknown policy: {e}"))?;
                let mut cfg = (*app.cfg()).clone();
                cfg.proxy.policy = policy;
                cfg.save(Some(&app.config_path))?;
                *app.cfg.write() = Arc::new(cfg);
                if let Some(h) = app.proxy.lock().as_ref() {
                    h.selector.set_policy(policy);
                }
                json(StatusCode::OK, &serde_json::json!({ "ok": true, "policy": policy }))
            }
            (Method::POST, ["exit-ip"]) => {
                let paths = app.active_tx.borrow().clone();
                let mut tasks = Vec::new();
                for p in paths.iter() {
                    let dns = app.dns.clone();
                    let p = Arc::new(p.clone());
                    tasks.push(tokio::spawn(async move {
                        let client = PathClient::new(&p, dns, Duration::from_secs(5));
                        let r = tokio::time::timeout(Duration::from_secs(10), dial::exit_ip(&client)).await;
                        let (addresses, error) = match r {
                            Ok(Ok(ips)) => (ips, None),
                            Ok(Err(e)) => (Vec::new(), Some(e)),
                            Err(_) => (Vec::new(), Some("timed out".to_string())),
                        };
                        multinet_core::model::ExitInfo { path_id: p.id.clone(), addresses, error }
                    }));
                }
                let mut out = futures::future::join_all(tasks).await.into_iter().filter_map(Result::ok).collect::<Vec<_>>();
                out.sort_by(|a, b| a.path_id.cmp(&b.path_id));
                json(StatusCode::OK, &out)
            }
            (Method::POST, ["shutdown"]) => {
                let app2 = app.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    app2.shutdown_token().cancel();
                });
                json(StatusCode::OK, &serde_json::json!({ "ok": true }))
            }
            (Method::GET, ["events"]) => {
                let (mut tx, body) = http_body_util::channel::Channel::<bytes::Bytes, io::Error>::new(16);
                let app2 = app.clone();
                tokio::spawn(async move {
                    let mut tick = tokio::time::interval(Duration::from_secs(1));
                    loop {
                        tick.tick().await;
                        let chunk = format!("data: {}\n\n", serde_json::to_string(&overview(&app2)).unwrap_or_default());
                        if tx.try_send(hyper::body::Frame::data(bytes::Bytes::from(chunk))).is_err() {
                            break;
                        }
                    }
                });
                let body = body.boxed();
                Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "text/event-stream")
                    .header("cache-control", "no-store")
                    .body(body)?)
            }
            _ => error_body(StatusCode::NOT_FOUND, format!("no route for {method} {path}")),
        }
    })
}

impl App {
    fn shutdown_token(&self) -> &CancellationToken {
        &self.shutdown
    }
}

async fn read_json(req: Request<Incoming>) -> Result<serde_json::Value, BoxErr> {
    let bytes = req.into_body().collect().await?.to_bytes();
    if bytes.is_empty() {
        return Ok(serde_json::Value::Null);
    }
    Ok(serde_json::from_slice(&bytes)?)
}

// ---- main ---------------------------------------------------------------------------------------------------

fn write_info(port: u16, token: &str) -> anyhow::Result<()> {
    let info = multinet_ipc::DaemonInfo { pid: std::process::id(), port, token: token.to_string() };
    let path = multinet_ipc::info_path();
    // Fatal and worth explaining: without this file neither the CLI nor the UI can find the
    // daemon, and a bare "Read-only file system" does not tell the user which directory to fix.
    util::atomic_write(&path, &serde_json::to_vec(&info)?)
        .map_err(|e| anyhow::anyhow!("cannot write the daemon info file {}: {e}. The state directory must be writable (MULTINET_STATE_DIR; ~/.local/state/multinet-local by default)", path.display()))?;
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let loaded = Config::load(args.config.as_deref()).map_err(|e| anyhow::anyhow!(e.to_string()))?;
    let ring = Arc::new(LogRing { lines: Mutex::new(VecDeque::new()) });
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(&loaded.config.general.log_level));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_ansi(false)
        .with_writer(MakeTee { ring: ring.clone() })
        .init();
    for w in &loaded.warnings {
        tracing::warn!("{w}");
    }
    let cfg = Arc::new(loaded.config);
    let caps = platform::capabilities();
    tracing::info!(version = VERSION, capabilities = %caps.summary, "multinetd starting");

    let listener = TcpListener::bind(("127.0.0.1", args.port)).await?;
    let port = listener.local_addr()?.port();
    let mut token_bytes = [0u8; 16];
    rand::fill(&mut token_bytes);
    let token: String = token_bytes.iter().map(|b| format!("{b:02x}")).collect();

    let meters = Meters::new();
    let dns = Arc::new(DnsResolver::new(cfg.clone()));
    let (all_tx, all_rx) = watch::channel(Arc::new(Vec::new()));
    let (active_tx, active_rx) = watch::channel(Arc::new(Vec::new()));
    let health = HealthMonitor::new(meters.clone());
    let engine = Engine::new(cfg.clone(), dns.clone(), meters.clone(), active_rx, health.subscribe());
    let app = Arc::new(App {
        cfg: RwLock::new(cfg.clone()),
        config_path: loaded.path.clone(),
        all_tx,
        all_rx,
        active_tx,
        health: health.clone(),
        meters: meters.clone(),
        dns: dns.clone(),
        engine: engine.clone(),
        proxy: Mutex::new(None),
        logs: ring.clone(),
        token: token.clone(),
        port,
        started: Instant::now(),
        speeds: Mutex::new(HashMap::new()),
        total_bps: Mutex::new(0.0),
        caps,
        rescan: AtomicBool::new(false),
        shutdown: CancellationToken::new(),
    });

    let cancel = app.shutdown.clone();
    tokio::spawn(discovery_loop(app.clone(), cancel.clone()));
    tokio::spawn(health::run_forever(health.clone(), cfg.clone(), dns.clone(), app.active_tx.subscribe()));
    tokio::spawn(speed_loop(app.clone(), cancel.clone()));
    tokio::spawn(shutdown_signal(cancel.clone()));

    if cfg.proxy.enabled && !args.no_proxy {
        if let Err(e) = start_proxy(&app).await {
            tracing::error!(target: "proxy", error = %e, "proxy could not start; fix the configuration and enable it from the UI");
        }
    }

    write_info(port, &token)?;
    println!("multinetd {} on 127.0.0.1:{port} (pid {})", VERSION, std::process::id());
    println!("Web UI: http://127.0.0.1:{port}/?token={token}");
    println!("CLI:   multinetctl status");

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            acc = listener.accept() => match acc {
                Ok((stream, _)) => {
                    let app = app.clone();
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req| handle(app.clone(), req));
                        let _ = http1::Builder::new().keep_alive(true).serve_connection(io, svc).await;
                    });
                }
                Err(e) => {
                    tracing::warn!(target: "api", error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
        }
    }

    tracing::info!("shutting down");
    engine.shutdown();
    stop_proxy(&app);
    tokio::time::sleep(Duration::from_millis(400)).await;
    let _ = std::fs::remove_file(multinet_ipc::info_path());
    Ok(())
}
