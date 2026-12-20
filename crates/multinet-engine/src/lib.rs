//! Link-aware segmented download engine.
//!
//! A file is split into byte ranges. One worker set per path pulls ranges from a shared
//! queue; fast paths take more (and larger) ranges, a failed or stalled range goes back to
//! the queue and is picked up by another path ("work stealing"). Progress is written to a
//! `.part` file at its final offsets and mirrored to a `.mnet.json` state file, so an
//! interrupted download resumes without re-fetching completed ranges.
//!
//! What this engine *can* do: aggregate the capacity of several paths for one file when the
//! server honours `Range`. What it cannot do: make a single TCP stream faster. A server
//! without `Range` support is downloaded sequentially on the best healthy path, restarted on
//! the next path if that one fails.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs::{self, File, OpenOptions},
    io,
    path::{Path as FsPath, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use http_body_util::BodyExt;
use multinet_core::{
    dial::PathClient,
    dns::DnsResolver,
    health::HealthSnapshot,
    meter::Meters,
    model::{Path, PathState},
    util,
};
use multinet_core::config::Config;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DownloadState {
    Queued,
    Probing,
    Downloading,
    Paused,
    Completed,
    Failed,
    Cancelled,
}

impl DownloadState {
    pub fn terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Control {
    Pause,
    Resume,
    Cancel,
}

/// Sorted, non-overlapping half-open byte ranges.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Intervals(pub Vec<(u64, u64)>);

impl Intervals {
    pub fn insert(&mut self, start: u64, end: u64) {
        if end <= start {
            return;
        }
        let mut v = std::mem::take(&mut self.0);
        v.push((start, end));
        v.sort_unstable();
        let mut out: Vec<(u64, u64)> = Vec::with_capacity(v.len());
        for (s, e) in v {
            match out.last_mut() {
                Some((_, le)) if s <= *le => *le = (*le).max(e),
                _ => out.push((s, e)),
            }
        }
        self.0 = out;
    }

    pub fn covered(&self) -> u64 {
        self.0.iter().map(|(s, e)| e - s).sum()
    }

    /// Ranges of `0..total` that are *not* covered, cut into pieces of at most `piece`.
    pub fn missing(&self, total: u64, piece: u64) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        let mut cursor = 0u64;
        for (s, e) in self.0.iter().copied().chain(std::iter::once((total, total))) {
            let mut p = cursor.min(s);
            while p < s {
                let q = (p + piece).min(s);
                out.push((p, q));
                p = q;
            }
            cursor = cursor.max(e);
        }
        out
    }
}

/// `bytes 0-1023/20480` -> (start, end_inclusive, total)
pub fn parse_content_range(v: &str) -> Option<(u64, u64, Option<u64>)> {
    let v = v.trim().strip_prefix("bytes")?.trim();
    let (range, total) = v.split_once('/')?;
    let (s, e) = range.split_once('-')?;
    let start = s.trim().parse().ok()?;
    let end = e.trim().parse().ok()?;
    let total = match total.trim() {
        "*" => None,
        t => Some(t.parse().ok()?),
    };
    Some((start, end, total))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PathShare {
    pub path_id: String,
    pub label: String,
    pub rx_bytes: u64,
    pub chunks_done: u64,
    pub errors: u32,
    pub speed_bps: f64,
    /// Fastest rate seen on this path while it carried exactly one connection.
    pub single_stream_speed_bps: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadSnapshot {
    pub id: String,
    pub url: String,
    pub final_url: String,
    pub target: String,
    pub state: DownloadState,
    pub total_bytes: Option<u64>,
    pub downloaded_bytes: u64,
    pub speed_bps: f64,
    pub eta_secs: Option<u64>,
    pub range_supported: bool,
    pub active_chunks: usize,
    pub completed_chunks: u64,
    /// Sum of per-path single-connection speeds: what a one-link download would have got.
    pub single_stream_sum_bps: f64,
    pub per_path: Vec<PathShare>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct PathStat {
    rx: u64,
    last_rx: u64,
    chunks_done: u64,
    errors: u32,
    speed: f64,
    single_max: f64,
    /// Bytes received while the path still ran a single connection (ramp-up window).
    ramp_rx: u64,
    ramp_done: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StateFile {
    version: u32,
    url: String,
    etag: Option<String>,
    total: Option<u64>,
    done: Vec<(u64, u64)>,
}

struct Inflight {
    start: u64,
    end: u64,
    written: u64,
    path_id: String,
    last_progress: Instant,
    token: CancellationToken,
}

struct Chunk {
    id: u64,
    start: u64,
    end: u64,
    attempts: u32,
}

#[derive(Default)]
struct Plan {
    total: Option<u64>,
    pending: VecDeque<(u64, u64, u32)>,
    done: Intervals,
    inflight: HashMap<u64, Inflight>,
    seq: u64,
    failed: bool,
}

impl Plan {
    /// Take the next range, cut to at most `max_len`: a fast path takes a large piece, a
    /// slow one a small piece, and the remainder stays available to everyone.
    fn next_chunk(&mut self, path_id: &str, parent: &CancellationToken, max_len: u64) -> Option<Chunk> {
        let (start, full_end, attempts) = self.pending.pop_front()?;
        let end = if full_end - start > max_len {
            let cut = start + max_len;
            self.pending.push_front((cut, full_end, attempts));
            cut
        } else {
            full_end
        };
        self.seq += 1;
        let id = self.seq;
        self.inflight.insert(
            id,
            Inflight {
                start,
                end,
                written: 0,
                path_id: path_id.to_string(),
                last_progress: Instant::now(),
                token: parent.child_token(),
            },
        );
        Some(Chunk { id, start, end, attempts })
    }

    fn idle(&self) -> bool {
        self.pending.is_empty() && self.inflight.is_empty()
    }
}

struct Shared {
    id: String,
    url: String,
    target: PathBuf,
    state: Mutex<DownloadState>,
    total: AtomicU64,
    downloaded: AtomicU64,
    final_url: Mutex<String>,
    etag: Mutex<Option<String>>,
    range_supported: AtomicBool,
    error: Mutex<Option<String>>,
    paused: Mutex<bool>,
    cancel: CancellationToken,
    completed_chunks: AtomicU64,
    speed: Mutex<f64>,
    samples: Mutex<VecDeque<(Instant, u64)>>,
    stats: Mutex<HashMap<String, PathStat>>,
    dirty: AtomicBool,
}

impl Shared {
    fn set_state(&self, s: DownloadState) {
        *self.state.lock() = s;
    }

    fn fail(&self, msg: impl Into<String>) {
        *self.error.lock() = Some(msg.into());
        self.set_state(DownloadState::Failed);
        self.cancel.cancel();
    }
}

struct Ctx {
    shared: Arc<Shared>,
    plan: Mutex<Plan>,
    file: Mutex<Option<Arc<Mutex<File>>>>,
    cfg: Arc<Config>,
    dns: Arc<DnsResolver>,
    meters: Meters,
    part_path: PathBuf,
    state_path: PathBuf,
    paths_rx: watch::Receiver<Arc<Vec<Path>>>,
    health_rx: watch::Receiver<Arc<HealthSnapshot>>,
    workers: Mutex<HashMap<String, (CancellationToken, Vec<tokio::task::JoinHandle<()>>)>>,
    /// When a path first joined this job: connections ramp up from one.
    joined: Mutex<HashMap<String, Instant>>,
}

impl Ctx {
    fn healthy_paths(&self) -> Vec<Arc<Path>> {
        let paths = self.paths_rx.borrow().clone();
        let health = self.health_rx.borrow().clone();
        paths
            .iter()
            .filter(|p| health.metrics_of(&p.id).state != PathState::Down)
            .map(|p| Arc::new(p.clone()))
            .collect()
    }

    fn client_for(&self, path: &Path) -> Arc<PathClient> {
        Arc::new(PathClient::new(path, self.dns.clone(), self.cfg.health.connect_timeout))
    }

    fn connections_for(&self, path: &Path) -> usize {
        self.cfg
            .path_rule(&path.id, &path.interface.name)
            .and_then(|r| r.max_connections)
            .unwrap_or(self.cfg.download.max_connections_per_path)
            .clamp(1, 64) as usize
    }

    fn label_of(&self, id: &str) -> String {
        self.paths_rx.borrow().iter().find(|p| p.id == id).map(|p| p.label.clone()).unwrap_or_else(|| id.to_string())
    }
}

// ---- file helpers ------------------------------------------------------------------------------------------

fn write_at(file: &Mutex<Option<Arc<Mutex<File>>>>, offset: u64, data: &[u8]) -> io::Result<()> {
    let guard = file.lock();
    let Some(f) = guard.as_ref() else {
        return Err(io::Error::new(io::ErrorKind::NotFound, "download file is closed"));
    };
    let f = f.lock();
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        f.write_all_at(data, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let n = f.seek_write(data, offset)?;
        if n != data.len() {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short write"));
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (f, offset, data);
        Err(io::Error::new(io::ErrorKind::Unsupported, "unsupported platform"))
    }
}

fn sidecar(target: &FsPath, suffix: &str) -> PathBuf {
    let mut s = target.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

// ---- HTTP helpers ------------------------------------------------------------------------------------------

struct Probe {
    final_url: String,
    etag: Option<String>,
    total: Option<u64>,
    range: bool,
}

fn resolve_url(base: &str, loc: &str) -> String {
    if loc.starts_with("http://") || loc.starts_with("https://") {
        return loc.to_string();
    }
    let Some(scheme_end) = base.find("://") else { return loc.to_string() };
    let after = &base[scheme_end + 3..];
    let authority_end = after.find('/').map(|i| i + scheme_end + 3).unwrap_or(base.len());
    if loc.starts_with('/') {
        format!("{}{loc}", &base[..authority_end])
    } else {
        let dir_end = base.rfind('/').map(|i| i + 1).unwrap_or(base.len());
        format!("{}{loc}", &base[..dir_end])
    }
}

async fn probe(client: &PathClient, url: &str) -> Result<Probe, String> {
    let mut url = url.to_string();
    for _ in 0..6 {
        let resp = client.request_stream(hyper::Method::GET, &url, &[("Range", "bytes=0-0")]).await?;
        let status = resp.status();
        let header = |k: &str| resp.headers().get(k).and_then(|v| v.to_str().ok()).map(str::to_string);
        if status.is_redirection() {
            let Some(loc) = header("location") else { return Err("redirect without Location".into()) };
            drop(resp);
            url = resolve_url(&url, &loc);
            continue;
        }
        let etag = header("etag");
        if status == hyper::StatusCode::PARTIAL_CONTENT {
            let (_, _, total) =
                parse_content_range(&header("content-range").unwrap_or_default()).ok_or("server sent an unusable Content-Range")?;
            return Ok(Probe { final_url: url, etag, total, range: true });
        }
        if status.is_success() {
            let total = header("content-length").and_then(|v| v.parse().ok());
            return Ok(Probe { final_url: url, etag, total, range: false });
        }
        return Err(format!("server answered HTTP {status}"));
    }
    Err("too many redirects".into())
}

// ---- job driver --------------------------------------------------------------------------------------------

async fn run_job(ctx: Arc<Ctx>) {
    ctx.shared.set_state(DownloadState::Probing);
    let Some(path) = ctx.healthy_paths().into_iter().next() else {
        ctx.shared.fail("no healthy internet path available");
        return;
    };
    let probed = match probe(&ctx.client_for(&path), &ctx.shared.url).await {
        Ok(p) => p,
        Err(e) => {
            ctx.shared.fail(format!("probe failed through {}: {e}", path.label));
            return;
        }
    };
    *ctx.shared.final_url.lock() = probed.final_url.clone();
    *ctx.shared.etag.lock() = probed.etag.clone();
    ctx.shared.range_supported.store(probed.range, Ordering::Relaxed);

    if let Some(dir) = ctx.shared.target.parent() {
        if !dir.as_os_str().is_empty() {
            if let Err(e) = fs::create_dir_all(dir) {
                ctx.shared.fail(format!("cannot create target directory: {e}"));
                return;
            }
        }
    }
    if ctx.shared.target.exists() && !ctx.part_path.exists() {
        ctx.shared.fail(format!("target already exists: {}", ctx.shared.target.display()));
        return;
    }

    // Resume only when the saved state belongs to this exact resource.
    let mut resumed: Option<StateFile> = None;
    if ctx.state_path.exists() && ctx.part_path.exists() {
        match fs::read(&ctx.state_path).ok().and_then(|b| serde_json::from_slice::<StateFile>(&b).ok()) {
            Some(st) if st.url == ctx.shared.url && st.etag == probed.etag && st.total == probed.total => resumed = Some(st),
            _ => {
                let _ = fs::remove_file(&ctx.state_path);
                let _ = fs::remove_file(&ctx.part_path);
            }
        }
    }

    let file = match OpenOptions::new().read(true).write(true).create(true).open(&ctx.part_path) {
        Ok(f) => Arc::new(Mutex::new(f)),
        Err(e) => {
            ctx.shared.fail(format!("cannot open {}: {e}", ctx.part_path.display()));
            return;
        }
    };
    *ctx.file.lock() = Some(file.clone());

    {
        let mut plan = ctx.plan.lock();
        plan.total = probed.total;
        if let Some(st) = &resumed {
            plan.done = Intervals(st.done.clone());
        }
        if let (Some(total), true) = (probed.total, probed.range) {
            let piece = ctx.cfg.download.min_chunk.max(1);
            for (s, e) in plan.done.clone().missing(total, piece) {
                plan.pending.push_back((s, e, 0));
            }
            let _ = file.lock().set_len(total);
        }
    }
    if let Some(st) = &resumed {
        let have: u64 = st.done.iter().map(|(s, e)| e - s).sum();
        ctx.shared.downloaded.store(have, Ordering::Relaxed);
        tracing::info!(target: "engine", resumed_bytes = have, "resuming download");
    }
    ctx.shared.total.store(probed.total.unwrap_or(0), Ordering::Relaxed);
    ctx.shared.set_state(DownloadState::Downloading);
    tracing::info!(target: "engine", url = %probed.final_url, range = probed.range, total = ?probed.total, "download started");

    if probed.range {
        run_segmented(ctx).await;
    } else {
        run_sequential(ctx).await;
    }
}

fn stop_workers(ctx: &Ctx) {
    for (_, (token, _)) in ctx.workers.lock().drain() {
        token.cancel();
    }
}

async fn run_segmented(ctx: Arc<Ctx>) {
    let stall = ctx.cfg.download.stall_timeout;
    let flush_every = ctx.cfg.download.state_flush_interval;
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    let mut last_flush = Instant::now();
    loop {
        tick.tick().await;
        if ctx.shared.cancel.is_cancelled() {
            if *ctx.shared.state.lock() == DownloadState::Downloading || *ctx.shared.state.lock() == DownloadState::Paused {
                ctx.shared.set_state(DownloadState::Cancelled);
            }
            break;
        }
        supervise(&ctx);
        let now = Instant::now();
        {
            let plan = ctx.plan.lock();
            if plan.failed {
                ctx.shared.fail("too many failed attempts on the remaining chunks");
                break;
            }
            if plan.total.is_some_and(|t| plan.done.covered() >= t) {
                ctx.shared.downloaded.store(plan.done.covered(), Ordering::Relaxed);
                ctx.shared.set_state(DownloadState::Completed);
                break;
            }
        }
        let stalled: Vec<CancellationToken> = {
            let plan = ctx.plan.lock();
            plan.inflight
                .values()
                .filter(|f| now.duration_since(f.last_progress) > stall)
                .map(|f| f.token.clone())
                .collect()
        };
        for t in stalled {
            tracing::warn!(target: "engine", "stalled chunk cancelled; it will be re-issued on another path");
            t.cancel();
        }
        sample_speed(&ctx);
        if last_flush.elapsed() >= flush_every && ctx.shared.dirty.swap(false, Ordering::Relaxed) {
            flush_state(&ctx);
            last_flush = now;
        }
    }
    stop_workers(&ctx);
    finish(&ctx);
}

async fn run_sequential(ctx: Arc<Ctx>) {
    let url = ctx.shared.final_url.lock().clone();
    let mut attempts = 0u32;
    let max = ctx.cfg.download.max_retries.max(1);
    let stall = ctx.cfg.download.stall_timeout;
    let outcome = loop {
        if ctx.shared.cancel.is_cancelled() {
            break Err("cancelled".to_string());
        }
        let paths = ctx.healthy_paths();
        let Some(path) = paths.get(attempts as usize % paths.len().max(1)).cloned().or_else(|| paths.first().cloned()) else {
            break Err("no healthy internet path available".to_string());
        };
        let client = ctx.client_for(&path);
        ctx.shared.downloaded.store(0, Ordering::Relaxed);
        tracing::info!(target: "engine", path = %path.label, attempt = attempts + 1, "sequential download");
        let result: Result<(), String> = async {
            let resp = client.request_stream(hyper::Method::GET, &url, &[]).await?;
            if !resp.status().is_success() {
                return Err(format!("HTTP {}", resp.status()));
            }
            let mut body = resp.into_body();
            let mut offset = 0u64;
            let mut last = Instant::now();
            while let Some(frame) = body.frame().await {
                if ctx.shared.cancel.is_cancelled() {
                    return Err("cancelled".into());
                }
                if last.elapsed() > stall {
                    return Err("stalled".into());
                }
                let data = frame.map_err(|e| e.to_string())?.into_data().map_err(|_| "bad frame".to_string())?;
                write_at(&ctx.file, offset, &data).map_err(|e| e.to_string())?;
                let n = data.len() as u64;
                offset += n;
                last = Instant::now();
                ctx.shared.downloaded.fetch_add(n, Ordering::Relaxed);
                ctx.meters.add_engine_rx(&path.id, n);
                note_bytes(&ctx, &path.id, n);
                sample_speed(&ctx);
            }
            if let Some(t) = ctx.plan.lock().total {
                if offset != t {
                    return Err(format!("short body: {offset} of {t} bytes"));
                }
            }
            Ok(())
        }
        .await;
        match result {
            Ok(()) => break Ok(()),
            Err(e) if e == "cancelled" => break Err(e),
            Err(e) => {
                attempts += 1;
                tracing::warn!(target: "engine", error = %e, "sequential attempt failed; restarting on another path");
                if attempts >= max {
                    break Err(format!("download failed after {attempts} attempts: {e}"));
                }
            }
        }
    };
    match outcome {
        Ok(()) => ctx.shared.set_state(DownloadState::Completed),
        Err(e) if e == "cancelled" => ctx.shared.set_state(DownloadState::Cancelled),
        Err(e) => ctx.shared.fail(e),
    }
    let _ = fs::remove_file(&ctx.state_path);
    finish(&ctx);
}

fn note_bytes(ctx: &Ctx, path_id: &str, n: u64) {
    let mut stats = ctx.shared.stats.lock();
    let s = stats.entry(path_id.to_string()).or_default();
    s.rx += n;
    if !s.ramp_done {
        s.ramp_rx += n;
    }
}

/// Seconds a new path runs with a single connection before the rest join. Gives a clean
/// single-connection measurement and is gentler to the origin server.
const RAMP_UP: Duration = Duration::from_secs(2);

fn supervise(ctx: &Arc<Ctx>) {
    let mut workers = ctx.workers.lock();
    for (_, handles) in workers.values_mut() {
        handles.retain(|h| !h.is_finished());
    }
    let healthy = ctx.healthy_paths();
    let healthy_ids: HashSet<String> = healthy.iter().map(|p| p.id.clone()).collect();
    // Paths that disappeared or went down are cancelled right away; their in-flight chunks
    // are re-queued by the workers and picked up by whoever is left.
    workers.retain(|id, (token, _)| {
        if healthy_ids.contains(id) {
            true
        } else {
            token.cancel();
            false
        }
    });
    if ctx.shared.cancel.is_cancelled() {
        return;
    }
    for path in healthy {
        let now = Instant::now();
        let joined = *ctx.joined.lock().entry(path.id.clone()).or_insert(now);
        let full = ctx.connections_for(&path);
        let on_ramp = now.duration_since(joined) < RAMP_UP;
        let desired = if on_ramp { 1 } else { full };
        if !on_ramp {
            // Ramp-up just ended: the path carried exactly one connection for RAMP_UP, so
            // this is its measured single-connection speed.
            let mut stats = ctx.shared.stats.lock();
            let s = stats.entry(path.id.clone()).or_default();
            if !s.ramp_done {
                s.ramp_done = true;
                let secs = now.duration_since(joined).as_secs_f64().max(0.5);
                s.single_max = (s.ramp_rx as f64 / secs).max(1024.0);
            }
        }
        let entry = workers.entry(path.id.clone()).or_insert_with(|| (ctx.shared.cancel.child_token(), Vec::new()));
        let token = entry.0.clone();
        let client = ctx.client_for(&path);
        while entry.1.len() < desired {
            entry.1.push(tokio::spawn(conn_loop(ctx.clone(), path.clone(), client.clone(), token.clone())));
        }
    }
}

fn chunk_len(ctx: &Ctx, path_id: &str) -> u64 {
    let d = &ctx.cfg.download;
    let speed = ctx.shared.stats.lock().get(path_id).map(|s| s.speed).unwrap_or(0.0);
    let total = ctx.plan.lock().total.unwrap_or(d.max_chunk);
    if speed > 0.0 {
        (speed * 4.0).clamp(d.min_chunk as f64, d.max_chunk as f64) as u64
    } else {
        (total / 32).clamp(d.min_chunk, d.max_chunk)
    }
}

async fn conn_loop(ctx: Arc<Ctx>, path: Arc<Path>, client: Arc<PathClient>, path_token: CancellationToken) {
    loop {
        if path_token.is_cancelled() || ctx.shared.cancel.is_cancelled() {
            return;
        }
        while *ctx.shared.paused.lock() {
            if ctx.shared.cancel.is_cancelled() || path_token.is_cancelled() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // Compute the size before taking the plan lock: `chunk_len` reads the plan itself and
        // the mutex is not re-entrant.
        let max_len = chunk_len(&ctx, &path.id);
        let chunk = ctx.plan.lock().next_chunk(&path.id, &path_token, max_len);
        let Some(chunk) = chunk else {
            if ctx.plan.lock().idle() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
            continue;
        };
        match fetch_chunk(&ctx, &path, &client, &chunk).await {
            Ok(()) => {
                let mut plan = ctx.plan.lock();
                plan.inflight.remove(&chunk.id);
                plan.done.insert(chunk.start, chunk.end);
                drop(plan);
                ctx.shared.completed_chunks.fetch_add(1, Ordering::Relaxed);
                ctx.shared.dirty.store(true, Ordering::Relaxed);
                ctx.shared.stats.lock().entry(path.id.clone()).or_default().chunks_done += 1;
            }
            Err(e) => {
                let cancelled = e == "cancelled";
                let mut plan = ctx.plan.lock();
                let written = plan.inflight.remove(&chunk.id).map(|f| f.written).unwrap_or(0);
                let got = chunk.start.saturating_add(written);
                plan.done.insert(chunk.start, got);
                if got < chunk.end {
                    let attempts = chunk.attempts + u32::from(!cancelled);
                    if attempts > ctx.cfg.download.max_retries {
                        plan.failed = true;
                    } else {
                        plan.pending.push_back((got, chunk.end, attempts));
                    }
                }
                drop(plan);
                ctx.shared.dirty.store(true, Ordering::Relaxed);
                ctx.shared.stats.lock().entry(path.id.clone()).or_default().errors += 1;
                if !cancelled {
                    tracing::warn!(target: "engine", path = %path.label, range = %format!("{}-{}", chunk.start, chunk.end), error = %e, "chunk failed; re-queued");
                }
            }
        }
    }
}

async fn fetch_chunk(ctx: &Arc<Ctx>, path: &Arc<Path>, client: &Arc<PathClient>, chunk: &Chunk) -> Result<(), String> {
    let range = format!("bytes={}-{}", chunk.start, chunk.end - 1);
    let mut headers: Vec<(&str, &str)> = vec![("Range", range.as_str())];
    let etag = ctx.shared.etag.lock().clone();
    if let Some(e) = etag.as_deref() {
        headers.push(("If-Range", e));
    }
    let url = ctx.shared.final_url.lock().clone();
    let token = ctx.plan.lock().inflight.get(&chunk.id).map(|f| f.token.clone()).ok_or("chunk vanished")?;
    let resp = tokio::select! {
        r = client.request_stream(hyper::Method::GET, &url, &headers) => r?,
        _ = token.cancelled() => return Err("cancelled".into()),
    };
    if resp.status() != hyper::StatusCode::PARTIAL_CONTENT {
        return Err(format!("HTTP {} for a range request", resp.status()));
    }
    let cr = resp.headers().get("content-range").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    let (s, e, _) = parse_content_range(&cr).ok_or("unusable Content-Range")?;
    if s != chunk.start || e != chunk.end - 1 {
        return Err(format!("Content-Range mismatch: asked {}-{}, got {s}-{e}", chunk.start, chunk.end - 1));
    }
    let mut body = resp.into_body();
    let mut offset = chunk.start;
    loop {
        let frame = tokio::select! {
            f = body.frame() => f,
            _ = token.cancelled() => return Err("cancelled".into()),
        };
        let Some(frame) = frame else { break };
        let data = frame.map_err(|e| e.to_string())?.into_data().map_err(|_| "non-data frame".to_string())?;
        if data.is_empty() {
            continue;
        }
        let n = data.len() as u64;
        if offset + n > chunk.end {
            return Err("server sent more bytes than requested".into());
        }
        write_at(&ctx.file, offset, &data).map_err(|e| e.to_string())?;
        offset += n;
        {
            let mut plan = ctx.plan.lock();
            if let Some(f) = plan.inflight.get_mut(&chunk.id) {
                f.written = offset - chunk.start;
                f.last_progress = Instant::now();
            }
        }
        ctx.shared.downloaded.fetch_add(n, Ordering::Relaxed);
        ctx.meters.add_engine_rx(&path.id, n);
        note_bytes(ctx, &path.id, n);
    }
    if offset != chunk.end {
        return Err(format!("short body: {} of {} bytes", offset - chunk.start, chunk.end - chunk.start));
    }
    Ok(())
}

fn sample_speed(ctx: &Ctx) {
    let now = Instant::now();
    let dl = ctx.shared.downloaded.load(Ordering::Relaxed);
    {
        let mut samples = ctx.shared.samples.lock();
        samples.push_back((now, dl));
        while samples.front().is_some_and(|(t, _)| now.duration_since(*t) > Duration::from_secs(10)) {
            samples.pop_front();
        }
        if let (Some((t0, v0)), Some((t1, v1))) = (samples.front().copied(), samples.back().copied()) {
            let secs = t1.saturating_duration_since(t0).as_secs_f64().max(0.5);
            *ctx.shared.speed.lock() = v1.saturating_sub(v0) as f64 / secs;
        }
    }
    let mut stats = ctx.shared.stats.lock();
    for s in stats.values_mut() {
        let delta = s.rx.saturating_sub(s.last_rx);
        s.last_rx = s.rx;
        s.speed = delta as f64;
    }
}

fn flush_state(ctx: &Ctx) {
    let plan = ctx.plan.lock();
    let mut done = plan.done.clone();
    for f in plan.inflight.values() {
        done.insert(f.start, f.start + f.written);
    }
    let st = StateFile {
        version: 1,
        url: ctx.shared.url.clone(),
        etag: ctx.shared.etag.lock().clone(),
        total: plan.total,
        done: done.0,
    };
    drop(plan);
    if let Ok(bytes) = serde_json::to_vec(&st) {
        let _ = util::atomic_write(&ctx.state_path, &bytes);
    }
}

fn finish(ctx: &Arc<Ctx>) {
    if *ctx.shared.state.lock() == DownloadState::Completed {
        let expect = ctx.shared.total.load(Ordering::Relaxed);
        let actual = fs::metadata(&ctx.part_path).map(|m| m.len()).unwrap_or(0);
        if ctx.shared.range_supported.load(Ordering::Relaxed) && expect != actual {
            ctx.shared.fail(format!("size mismatch: expected {expect} bytes, file has {actual}"));
        } else if let Err(e) = fs::rename(&ctx.part_path, &ctx.shared.target) {
            ctx.shared.fail(format!("cannot move finished file into place: {e}"));
        } else {
            let _ = fs::remove_file(&ctx.state_path);
            tracing::info!(target: "engine", target = %ctx.shared.target.display(), bytes = actual, "download completed");
        }
    }
    *ctx.file.lock() = None;
    if *ctx.shared.state.lock() != DownloadState::Completed {
        flush_state(ctx);
    }
}

fn snapshot(ctx: &Ctx) -> DownloadSnapshot {
    let total = ctx.shared.total.load(Ordering::Relaxed);
    let total = if total == 0 { None } else { Some(total) };
    let downloaded = ctx.shared.downloaded.load(Ordering::Relaxed);
    let speed = *ctx.shared.speed.lock();
    let eta = match (total, speed) {
        (Some(t), s) if s > 1.0 => Some((t.saturating_sub(downloaded)) as f64 / s),
        _ => None,
    };
    let active = ctx.plan.lock().inflight.len();
    let mut per_path: Vec<PathShare> = ctx
        .shared
        .stats
        .lock()
        .iter()
        .map(|(id, s)| PathShare {
            path_id: id.clone(),
            label: ctx.label_of(id),
            rx_bytes: s.rx,
            chunks_done: s.chunks_done,
            errors: s.errors,
            speed_bps: s.speed,
            single_stream_speed_bps: s.single_max,
        })
        .collect();
    per_path.sort_by(|a, b| b.rx_bytes.cmp(&a.rx_bytes));
    DownloadSnapshot {
        id: ctx.shared.id.clone(),
        url: ctx.shared.url.clone(),
        final_url: ctx.shared.final_url.lock().clone(),
        target: ctx.shared.target.display().to_string(),
        state: ctx.shared.state.lock().clone(),
        total_bytes: total,
        downloaded_bytes: downloaded,
        speed_bps: speed,
        eta_secs: eta.map(|e| e as u64),
        range_supported: ctx.shared.range_supported.load(Ordering::Relaxed),
        active_chunks: active,
        completed_chunks: ctx.shared.completed_chunks.load(Ordering::Relaxed),
        single_stream_sum_bps: per_path.iter().map(|p| p.single_stream_speed_bps).sum(),
        per_path,
        error: ctx.shared.error.lock().clone(),
    }
}

// ---- public engine -----------------------------------------------------------------------------------------

/// Handle to one running or finished download.
pub struct Job {
    ctx: Arc<Ctx>,
    cancel: CancellationToken,
}

impl Job {
    pub fn id(&self) -> String {
        self.ctx.shared.id.clone()
    }

    pub fn snapshot(&self) -> DownloadSnapshot {
        snapshot(&self.ctx)
    }

    pub fn control(&self, c: Control) {
        let st = *self.ctx.shared.state.lock();
        match c {
            Control::Pause if st == DownloadState::Downloading => {
                *self.ctx.shared.paused.lock() = true;
                self.ctx.shared.set_state(DownloadState::Paused);
            }
            Control::Resume if st == DownloadState::Paused => {
                *self.ctx.shared.paused.lock() = false;
                self.ctx.shared.set_state(DownloadState::Downloading);
            }
            Control::Cancel => self.cancel.cancel(),
            _ => {}
        }
    }

    /// Resolve once the download reaches a terminal state.
    pub async fn wait(&self) -> DownloadSnapshot {
        loop {
            let s = self.snapshot();
            if s.state.terminal() {
                return s;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
}

/// Owns all downloads. Paths and health arrive as watch channels, so a link that comes
/// back is used again without restarting the job.
pub struct Engine {
    cfg: Arc<Config>,
    dns: Arc<DnsResolver>,
    meters: Meters,
    paths_rx: watch::Receiver<Arc<Vec<Path>>>,
    health_rx: watch::Receiver<Arc<HealthSnapshot>>,
    jobs: Mutex<Vec<Arc<Job>>>,
}

impl Engine {
    pub fn new(
        cfg: Arc<Config>,
        dns: Arc<DnsResolver>,
        meters: Meters,
        paths_rx: watch::Receiver<Arc<Vec<Path>>>,
        health_rx: watch::Receiver<Arc<HealthSnapshot>>,
    ) -> Arc<Self> {
        Arc::new(Self { cfg, dns, meters, paths_rx, health_rx, jobs: Mutex::new(Vec::new()) })
    }

    pub fn start(self: &Arc<Self>, url: String, target: Option<PathBuf>) -> Arc<Job> {
        let name = url.rsplit('/').next().unwrap_or("download");
        let name = name.split('?').next().unwrap_or("download");
        let name = if name.is_empty() || name.len() > 120 { "download" } else { name };
        let target = target.unwrap_or_else(|| self.cfg.download_dir().join(name));
        let part_path = sidecar(&target, ".part");
        let state_path = sidecar(&target, ".mnet.json");
        let shared = Arc::new(Shared {
            id: util::new_id("dl"),
            url,
            target,
            state: Mutex::new(DownloadState::Queued),
            total: AtomicU64::new(0),
            downloaded: AtomicU64::new(0),
            final_url: Mutex::new(String::new()),
            etag: Mutex::new(None),
            range_supported: AtomicBool::new(true),
            error: Mutex::new(None),
            paused: Mutex::new(false),
            cancel: CancellationToken::new(),
            completed_chunks: AtomicU64::new(0),
            speed: Mutex::new(0.0),
            samples: Mutex::new(VecDeque::new()),
            stats: Mutex::new(HashMap::new()),
            dirty: AtomicBool::new(false),
        });
        let ctx = Arc::new(Ctx {
            shared,
            plan: Mutex::new(Plan::default()),
            file: Mutex::new(None),
            cfg: self.cfg.clone(),
            dns: self.dns.clone(),
            meters: self.meters.clone(),
            part_path,
            state_path,
            paths_rx: self.paths_rx.clone(),
            health_rx: self.health_rx.clone(),
            workers: Mutex::new(HashMap::new()),
            joined: Mutex::new(HashMap::new()),
        });
        let job = Arc::new(Job { cancel: ctx.shared.cancel.clone(), ctx: ctx.clone() });
        tokio::spawn(async move {
            run_job(ctx).await;
        });
        let mut jobs = self.jobs.lock();
        // Keep the most recent finished jobs for the UI; drop the oldest beyond that.
        let finished = jobs.iter().filter(|j| snapshot(&j.ctx).state.terminal()).count();
        if finished >= 20 {
            if let Some(pos) = jobs.iter().position(|j| snapshot(&j.ctx).state.terminal()) {
                jobs.remove(pos);
            }
        }
        jobs.push(job.clone());
        job
    }

    pub fn snapshots(&self) -> Vec<DownloadSnapshot> {
        self.jobs.lock().iter().map(|j| j.snapshot()).collect()
    }

    pub fn get(&self, id: &str) -> Option<Arc<Job>> {
        self.jobs.lock().iter().find(|j| j.ctx.shared.id == id).cloned()
    }

    pub fn control(&self, id: &str, c: Control) -> bool {
        match self.get(id) {
            Some(j) => {
                j.control(c);
                true
            }
            None => false,
        }
    }

    /// Cancel everything (daemon shutdown). State files are kept so downloads resume later.
    pub fn shutdown(&self) {
        for j in self.jobs.lock().iter() {
            if !j.snapshot().state.terminal() {
                j.control(Control::Cancel);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intervals_merge_and_report_missing() {
        let mut d = Intervals::default();
        d.insert(10, 20);
        d.insert(30, 40);
        d.insert(20, 25);
        assert_eq!(d.0, vec![(10, 25), (30, 40)]);
        assert_eq!(d.covered(), 25);
        assert_eq!(d.missing(50, 10), vec![(0, 10), (25, 30), (40, 50)]);
        let mut full = Intervals::default();
        full.insert(0, 100);
        assert!(full.missing(100, 10).is_empty());
        d.insert(5, 5);
        assert_eq!(d.0.len(), 2, "empty ranges are ignored");
        assert_eq!(Intervals::default().missing(7, 3), vec![(0, 3), (3, 6), (6, 7)]);
    }

    #[test]
    fn content_range_parsing() {
        assert_eq!(parse_content_range("bytes 0-0/20480"), Some((0, 0, Some(20480))));
        assert_eq!(parse_content_range("bytes 100-199/*"), Some((100, 199, None)));
        assert_eq!(parse_content_range("items 0-1/2"), None);
        assert_eq!(parse_content_range("bytes a-b/c"), None);
        assert_eq!(parse_content_range(""), None);
    }

    #[test]
    fn redirects_resolve_relative_to_current_url() {
        assert_eq!(resolve_url("http://h/a/b", "/c"), "http://h/c");
        assert_eq!(resolve_url("http://h/a/b", "c"), "http://h/a/c");
        assert_eq!(resolve_url("http://h/a/b", "https://x/y"), "https://x/y");
        assert_eq!(resolve_url("http://h", "/c"), "http://h/c");
    }

    #[test]
    fn state_file_round_trip() {
        let st = StateFile { version: 1, url: "http://x/f".into(), etag: Some("\"abc\"".into()), total: Some(10), done: vec![(0, 4), (6, 10)] };
        let back: StateFile = serde_json::from_slice(&serde_json::to_vec(&st).unwrap()).unwrap();
        assert_eq!(back.done, st.done);
        assert_eq!(back.etag.as_deref(), Some("\"abc\""));
    }

    #[test]
    fn plan_hands_out_chunks_and_tracks_inflight() {
        let parent = CancellationToken::new();
        let mut p = Plan::default();
        p.total = Some(100);
        p.pending.push_back((0, 60, 0));
        p.pending.push_back((60, 100, 0));
        let c1 = p.next_chunk("a", &parent, 25).unwrap();
        assert_eq!((c1.start, c1.end), (0, 25), "a slow path takes a small piece");
        assert_eq!(p.pending.front(), Some(&(25, 60, 0)), "the remainder stays queued");
        let c2 = p.next_chunk("b", &parent, 500).unwrap();
        assert_eq!((c2.start, c2.end), (25, 60));
        let c3 = p.next_chunk("b", &parent, 500).unwrap();
        assert_eq!((c3.start, c3.end), (60, 100));
        assert!(p.next_chunk("a", &parent, 10).is_none());
        assert_eq!(p.inflight.len(), 3);
        p.inflight.remove(&c1.id);
        p.done.insert(0, 25);
        assert!(!p.idle());
        p.inflight.remove(&c2.id);
        p.inflight.remove(&c3.id);
        assert!(p.idle());
    }

    #[test]
    fn sidecar_names_are_appended_not_replaced() {
        let t = FsPath::new("/tmp/a.tar.gz");
        assert_eq!(sidecar(t, ".part"), PathBuf::from("/tmp/a.tar.gz.part"));
    }
}
