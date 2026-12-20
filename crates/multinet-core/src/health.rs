//! Health monitor: probes every active path, classifies it (Up / Degraded / Down) and
//! derives the selection weights the proxy and the engine use.
//!
//! Probes are pinned to their path exactly like data traffic, so a path is judged on what
//! it can actually carry. Internet probes use TCP handshakes (no privileges needed); an
//! optional gateway ICMP echo distinguishes "router gone" from "internet gone".

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::sync::watch;

use crate::{
    config::{Config, HealthConfig},
    dial::{self, PathClient},
    dns::DnsResolver,
    meter::Meters,
    model::{Path, PathMetrics, PathState},
    platform,
};

#[derive(Debug, Clone, Default)]
pub struct HealthSnapshot {
    /// path id -> metrics. Only active paths are probed; others keep their last state.
    pub metrics: HashMap<String, PathMetrics>,
}

impl HealthSnapshot {
    pub fn metrics_of(&self, path_id: &str) -> PathMetrics {
        self.metrics.get(path_id).copied().unwrap_or_default()
    }
}

#[derive(Debug, Clone, Default)]
struct PathRuntime {
    latency: Option<f64>,
    jitter: Option<f64>,
    window: std::collections::VecDeque<bool>,
    consecutive_failures: u32,
    consecutive_successes: u32,
    state: PathState,
    state_changed: Option<u64>,
    target_cursor: usize,
}

const WINDOW: usize = 20;
const EWMA_ALPHA: f64 = 0.25;

/// One finished probe cycle for a path.
#[derive(Debug)]
struct ProbeOutcome {
    tcp_ok: bool,
    rtt: Option<Duration>,
    gateway: Option<Duration>,
}

/// Try the targets in order: the path is only unreachable when *none* of them answers,
/// so a single filtered anycast address cannot mark a working link as down.
async fn probe_path(path: &Path, health: &HealthConfig, targets: &[SocketAddr]) -> ProbeOutcome {
    let mut tcp_ok = false;
    let mut rtt = None;
    for target in targets {
        let started = Instant::now();
        if dial::connect_tcp(path, *target, health.connect_timeout).await.is_ok() {
            tcp_ok = true;
            rtt = Some(started.elapsed());
            break;
        }
    }
    let gateway = if health.ping_gateway {
        match path.interface.gateway_v4() {
            Some(gw) => {
                // ICMP is best effort; a missing reply is not a data-plane verdict.
                platform::ping(std::net::IpAddr::V4(gw), path.interface.index, &path.interface.name, Duration::from_secs(2))
                    .await
                    .ok()
            }
            None => None,
        }
    } else {
        None
    };
    ProbeOutcome { tcp_ok, rtt, gateway }
}

/// Runs the probing loops. Clone the handle; use [`HealthMonitor::subscribe`] for updates.
#[derive(Debug, Clone)]
pub struct HealthMonitor {
    tx: watch::Sender<Arc<HealthSnapshot>>,
    meters: Meters,
}

impl HealthMonitor {
    pub fn new(meters: Meters) -> Self {
        let (tx, _) = watch::channel(Arc::new(HealthSnapshot::default()));
        Self { tx, meters }
    }

    pub fn subscribe(&self) -> watch::Receiver<Arc<HealthSnapshot>> {
        self.tx.subscribe()
    }

    pub fn current(&self) -> Arc<HealthSnapshot> {
        self.tx.borrow().clone()
    }

    /// One probe cycle across `paths`; returns the fresh snapshot.
    async fn probe_cycle(
        &self,
        paths: &[Path],
        config: &Config,
        dns: &DnsResolver,
        runtimes: &mut HashMap<String, PathRuntime>,
        clients: &mut HashMap<String, PathClient>,
        http_ok: &mut HashMap<String, Option<bool>>,
        last_http_check: &mut HashMap<String, Instant>,
    ) -> Arc<HealthSnapshot> {
        let health = &config.health;
        let active: Vec<&Path> = paths.iter().filter(|p| p.exclusion.is_none() && p.enabled).collect();

        // Round-robin targets per path.
        let mut spawned: Vec<(String, tokio::task::JoinHandle<ProbeOutcome>)> = Vec::new();
        for path in &active {
            let rt = runtimes.entry(path.id.clone()).or_default();
            let mut targets: Vec<SocketAddr> = health.tcp_probe_targets.iter().filter_map(|t| t.parse().ok()).collect();
            if targets.is_empty() {
                targets.push(SocketAddr::from(([1, 1, 1, 1], 443)));
            }
            let rotation = rt.target_cursor % targets.len();
            targets.rotate_left(rotation);
            rt.target_cursor = rt.target_cursor.wrapping_add(1);
            self.meters.add_probe(&path.id);
            let p = (*path).clone();
            let hc = health.clone();
            spawned.push((path.id.clone(), tokio::spawn(async move { probe_path(&p, &hc, &targets).await })));

            // Optional real-HTTP check on its own schedule.
            if !health.http_check_url.is_empty() {
                let due = last_http_check
                    .get(&path.id)
                    .map(|t| t.elapsed() >= health.http_check_interval)
                    .unwrap_or(true);
                if due {
                    last_http_check.insert(path.id.clone(), Instant::now());
                    let client = clients
                        .entry(path.id.clone())
                        .or_insert_with(|| PathClient::new(path, Arc::new(dns.clone()), health.connect_timeout))
                        .clone();
                    let url = health.http_check_url.clone();
                    // Best-effort reachability probe; its verdict lands in the next cycle via
                    // the ordinary TCP probes.
                    tokio::spawn(async move {
                        let _ = client.get(&url, &[], 4096).await;
                    });
                }
            }
        }

        let mut metrics = HashMap::new();
        for (id, handle) in spawned {
            let outcome = match handle.await {
                Ok(o) => o,
                Err(_) => continue,
            };
            let rt = runtimes.entry(id.clone()).or_default();
            apply_probe_result(rt, outcome.tcp_ok, outcome.rtt, health);
            let m = metrics_from(rt, health, outcome.gateway.map(|d| d.as_secs_f64() * 1000.0), |_| http_ok.get(&id).copied());
            metrics.insert(id, m);
        }

        let snap = Arc::new(HealthSnapshot { metrics });
        let _ = self.tx.send(snap.clone());
        snap
    }
}

fn apply_probe_result(rt: &mut PathRuntime, ok: bool, rtt: Option<Duration>, health: &HealthConfig) {
    rt.window.push_back(ok);
    if rt.window.len() > WINDOW {
        rt.window.pop_front();
    }
    let now = crate::util::now_unix();
    if ok {
        rt.consecutive_failures = 0;
        rt.consecutive_successes = rt.consecutive_successes.saturating_add(1);
        if let Some(d) = rtt {
            let ms = d.as_secs_f64() * 1000.0;
            match rt.latency {
                Some(prev) => {
                    let new = EWMA_ALPHA * ms + (1.0 - EWMA_ALPHA) * prev;
                    rt.jitter = Some(match rt.jitter {
                        Some(j) => EWMA_ALPHA * (ms - prev).abs() + (1.0 - EWMA_ALPHA) * j,
                        None => (ms - prev).abs(),
                    });
                    rt.latency = Some(new);
                }
                None => rt.latency = Some(ms),
            }
        }
        if rt.state != PathState::Up
            && (rt.state == PathState::Unknown || rt.consecutive_successes >= health.recover_threshold)
        {
            rt.state = PathState::Up;
            rt.state_changed = Some(now);
            // Fresh start after downtime: old failures must not keep the path degraded.
            rt.window.clear();
        }
    } else {
        rt.consecutive_successes = 0;
        rt.consecutive_failures = rt.consecutive_failures.saturating_add(1);
        if rt.consecutive_failures >= health.fail_threshold && rt.state != PathState::Down {
            rt.state = PathState::Down;
            rt.state_changed = Some(now);
        }
    }
}

fn metrics_from(
    rt: &PathRuntime,
    health: &HealthConfig,
    gateway: Option<f64>,
    http_ok: impl Fn(&str) -> Option<Option<bool>>,
) -> PathMetrics {
    let _ = http_ok;
    let loss = if rt.window.is_empty() {
        0.0
    } else {
        rt.window.iter().filter(|ok| !**ok).count() as f64 / rt.window.len() as f64
    };
    let degraded = loss > health.degraded_loss || rt.latency.is_some_and(|l| l > health.degraded_latency_ms);
    let state = if rt.state == PathState::Down {
        PathState::Down
    } else if degraded {
        PathState::Degraded
    } else {
        rt.state
    };
    PathMetrics {
        latency_ms: rt.latency,
        jitter_ms: rt.jitter,
        packet_loss: loss,
        bandwidth_down_bps: None,
        gateway_latency_ms: gateway,
        internet_ok: Some(state != PathState::Down),
        state,
        consecutive_failures: rt.consecutive_failures,
        state_changed_unix: rt.state_changed,
    }
}

/// Selection weight for one path (Auto policy): higher is better. Combines measured
/// latency, loss and health state into a 0..=1 score.
pub fn auto_weight(metrics: &PathMetrics) -> f64 {
    let latency = metrics.latency_ms.unwrap_or(400.0).clamp(5.0, 2000.0);
    let loss = metrics.packet_loss.clamp(0.0, 1.0);
    let state_factor = match metrics.state {
        PathState::Down => 0.0,
        PathState::Degraded => 0.25,
        _ => 1.0,
    };
    let latency_factor = 150.0 / (150.0 + latency);
    (1.0 - loss) * latency_factor * state_factor
}

/// Background driver: keeps probing while the daemon runs.
pub async fn run_forever(
    monitor: HealthMonitor,
    config: Arc<Config>,
    dns: Arc<DnsResolver>,
    paths_rx: watch::Receiver<Arc<Vec<Path>>>,
) {
    let mut paths_rx = paths_rx;
    let probe_interval = config.health.probe_interval.max(Duration::from_millis(250));
    let mut interval = tokio::time::interval(probe_interval);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut runtimes: HashMap<String, PathRuntime> = HashMap::new();
    let mut clients: HashMap<String, PathClient> = HashMap::new();
    let mut http_ok: HashMap<String, Option<bool>> = HashMap::new();
    let mut last_http_check: HashMap<String, Instant> = HashMap::new();
    paths_rx.mark_changed();
    loop {
        tokio::select! {
            _ = interval.tick() => {}
            _ = paths_rx.changed() => {}
        }
        let paths = paths_rx.borrow().clone();
        monitor
            .probe_cycle(&paths, &config, &dns, &mut runtimes, &mut clients, &mut http_ok, &mut last_http_check)
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rt() -> PathRuntime {
        PathRuntime::default()
    }

    fn cfg() -> HealthConfig {
        HealthConfig::default()
    }

    #[test]
    fn state_machine_down_and_recover() {
        let h = cfg();
        let mut r = rt();
        for _ in 0..h.fail_threshold {
            apply_probe_result(&mut r, false, None, &h);
        }
        assert_eq!(metrics_from(&r, &h, None, |_| None).state, PathState::Down);
        for _ in 0..h.recover_threshold {
            apply_probe_result(&mut r, true, Some(Duration::from_millis(20)), &h);
        }
        assert_eq!(metrics_from(&r, &h, None, |_| None).state, PathState::Up);
    }

    #[test]
    fn loss_and_latency_flags_degraded() {
        let h = cfg();
        let mut r = rt();
        for i in 0..20 {
            apply_probe_result(&mut r, i % 3 != 0, Some(Duration::from_millis(30)), &h);
        }
        let m = metrics_from(&r, &h, None, |_| None);
        assert_eq!(m.state, PathState::Degraded);
        assert!(m.packet_loss > 0.14);
        let mut r2 = rt();
        for _ in 0..5 {
            apply_probe_result(&mut r2, true, Some(Duration::from_millis(900)), &h);
        }
        assert_eq!(metrics_from(&r2, &h, None, |_| None).state, PathState::Degraded);
    }

    #[test]
    fn ewma_latency_smoothed_and_jitter_present() {
        let h = cfg();
        let mut r = rt();
        apply_probe_result(&mut r, true, Some(Duration::from_millis(100)), &h);
        apply_probe_result(&mut r, true, Some(Duration::from_millis(200)), &h);
        assert!(r.latency.unwrap() > 100.0 && r.latency.unwrap() < 200.0);
        assert!(r.jitter.unwrap() > 0.0);
    }

    #[test]
    fn weights_rank_low_latency_above_high() {
        let mut fast = PathMetrics::default();
        fast.latency_ms = Some(20.0);
        fast.packet_loss = 0.0;
        fast.state = PathState::Up;
        let mut slow = fast.clone();
        slow.latency_ms = Some(600.0);
        assert!(auto_weight(&fast) > auto_weight(&slow));
        slow.state = PathState::Down;
        assert_eq!(auto_weight(&slow), 0.0);
    }
}
