//! Byte counters per path. Written by the engine, the proxy and the health probes;
//! read by the API, the CLI and the UI.

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};

use parking_lot::RwLock;

use crate::model::Counters;

#[derive(Default)]
struct PathMeter {
    rx: AtomicU64,
    tx: AtomicU64,
    engine_rx: AtomicU64,
    proxy_rx: AtomicU64,
    probes: AtomicU64,
    /// High-water mark of concurrent relayed connections (proxy).
    live_proxy: AtomicU64,
    active_proxy: AtomicU64,
}

impl PathMeter {
    fn snapshot(&self) -> Counters {
        Counters {
            rx_bytes: self.rx.load(Ordering::Relaxed),
            tx_bytes: self.tx.load(Ordering::Relaxed),
            engine_rx_bytes: self.engine_rx.load(Ordering::Relaxed),
            proxy_rx_bytes: self.proxy_rx.load(Ordering::Relaxed),
            probe_tx_packets: self.probes.load(Ordering::Relaxed),
        }
    }
}

/// Counters for every known path. Unknown path ids are created on demand so late-arriving
/// paths (plugged-in adapters) still get consistent accounting.
#[derive(Clone, Default)]
pub struct Meters {
    inner: Arc<RwLock<HashMap<String, Arc<PathMeter>>>>,
}

impl std::fmt::Debug for Meters {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.snapshot().fmt(f)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ProxyDelta {
    pub rx: u64,
    pub tx: u64,
    pub live_delta: i64,
}

impl Meters {
    pub fn new() -> Self {
        Self::default()
    }

    fn meter(&self, path_id: &str) -> Arc<PathMeter> {
        self.inner.write().entry(path_id.to_string()).or_default().clone()
    }

    pub fn add_engine_rx(&self, path_id: &str, n: u64) {
        let m = self.meter(path_id);
        m.rx.fetch_add(n, Ordering::Relaxed);
        m.engine_rx.fetch_add(n, Ordering::Relaxed);
    }

    pub fn add_proxy_bytes(&self, path_id: &str, rx: u64, tx: u64) {
        let m = self.meter(path_id);
        m.rx.fetch_add(rx, Ordering::Relaxed);
        m.tx.fetch_add(tx, Ordering::Relaxed);
        m.proxy_rx.fetch_add(rx, Ordering::Relaxed);
    }

    pub fn add_probe(&self, path_id: &str) {
        self.meter(path_id).probes.fetch_add(1, Ordering::Relaxed);
    }

    pub fn proxy_opened(&self, path_id: &str) {
        let m = self.meter(path_id);
        m.active_proxy.fetch_add(1, Ordering::Relaxed);
        m.live_proxy.fetch_max(m.active_proxy.load(Ordering::Relaxed), Ordering::Relaxed);
    }

    pub fn proxy_closed(&self, path_id: &str) {
        let m = self.meter(path_id);
        if m.active_proxy.load(Ordering::Relaxed) > 0 {
            m.active_proxy.fetch_sub(1, Ordering::Relaxed);
        }
    }

    pub fn snapshot(&self) -> HashMap<String, Counters> {
        self.inner
            .read()
            .iter()
            .map(|(k, v)| (k.clone(), v.snapshot()))
            .collect()
    }

    /// Live relayed connections per path right now.
    pub fn active_proxy_connections(&self) -> HashMap<String, u64> {
        self.inner
            .read()
            .iter()
            .map(|(k, v)| (k.clone(), v.active_proxy.load(Ordering::Relaxed)))
            .collect()
    }

    pub fn peak_proxy_connections(&self) -> HashMap<String, u64> {
        self.inner
            .read()
            .iter()
            .map(|(k, v)| (k.clone(), v.live_proxy.load(Ordering::Relaxed)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_accumulate_independently() {
        let m = Meters::new();
        m.add_engine_rx("p1", 100);
        m.add_engine_rx("p1", 50);
        m.add_proxy_bytes("p2", 10, 5);
        m.add_probe("p1");
        m.proxy_opened("p2");
        m.proxy_opened("p2");
        m.proxy_closed("p2");
        let snap = m.snapshot();
        let c1 = snap["p1"];
        assert_eq!(c1.rx_bytes, 150);
        assert_eq!(c1.engine_rx_bytes, 150);
        assert_eq!(c1.proxy_rx_bytes, 0);
        let c2 = snap["p2"];
        assert_eq!(c2.rx_bytes, 10);
        assert_eq!(c2.proxy_rx_bytes, 10);
        assert_eq!(m.active_proxy_connections()["p2"], 1);
        assert_eq!(m.peak_proxy_connections()["p2"], 2);
        let c1b = snap.get("p1").unwrap();
        assert_eq!(c1b.probe_tx_packets, 1);
    }
}
