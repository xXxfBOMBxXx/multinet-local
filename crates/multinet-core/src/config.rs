//! Configuration: defaults, loading, validation with precise locations, atomic saving.
//!
//! Unknown keys are rejected so a typo never silently disables a safety setting.

use std::{
    fs,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};

use serde::{Deserialize, Serialize};

use crate::model::Policy;
use crate::util;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub general: General,
    pub paths: PathsConfig,
    pub health: HealthConfig,
    pub download: DownloadConfig,
    pub proxy: ProxyConfig,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct General {
    /// `trace`, `debug`, `info`, `warn` or `error`.
    pub log_level: String,
    /// UI language: `en` or `fa`.
    pub language: String,
}

impl Default for General {
    fn default() -> Self {
        Self { log_level: "info".into(), language: "en".into() }
    }
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PathsConfig {
    /// Tunnels (TUN/TAP/WireGuard) start disabled because their carrier link cannot be
    /// verified. Set to true to use every tunnel that has a default route.
    pub enable_tunnels: bool,
    /// Interface names or path ids that must never carry traffic.
    pub exclude: Vec<String>,
    /// Per-path settings; `[[paths.overrides]]` in TOML.
    pub overrides: Vec<PathRule>,
}

/// Settings applied to one interface, matched by `name` or `id`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PathRule {
    pub name: Option<String>,
    pub id: Option<String>,
    /// Friendly name shown in the UI.
    pub alias: Option<String>,
    pub enabled: Option<bool>,
    /// DNS servers queried *through this path* instead of the system configuration.
    pub dns: Option<Vec<IpAddr>>,
    pub max_connections: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HealthConfig {
    #[serde(with = "dur")]
    pub probe_interval: Duration,
    /// `ip:port` targets for TCP handshake probes. IP literals only: probing must never depend
    /// on name resolution.
    pub tcp_probe_targets: Vec<String>,
    #[serde(with = "dur")]
    pub connect_timeout: Duration,
    /// ICMP echo to the interface gateway, to tell "router down" from "internet down".
    pub ping_gateway: bool,
    /// Real HTTP fetch through each path to detect captive portals. Empty disables it.
    pub http_check_url: String,
    #[serde(with = "dur")]
    pub http_check_interval: Duration,
    /// Consecutive failed probes before a path is declared down.
    pub fail_threshold: u32,
    /// Consecutive successful probes before a down path is used again.
    pub recover_threshold: u32,
    pub degraded_latency_ms: f64,
    /// Loss ratio (0..=1) above which a path is degraded.
    pub degraded_loss: f64,
}

impl Default for HealthConfig {
    fn default() -> Self {
        Self {
            probe_interval: Duration::from_secs(2),
            tcp_probe_targets: vec!["1.1.1.1:443".into(), "8.8.8.8:443".into(), "9.9.9.9:443".into()],
            connect_timeout: Duration::from_secs(3),
            ping_gateway: true,
            http_check_url: String::new(),
            http_check_interval: Duration::from_secs(60),
            fail_threshold: 3,
            recover_threshold: 2,
            degraded_latency_ms: 350.0,
            degraded_loss: 0.15,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DownloadConfig {
    pub dir: String,
    pub max_connections_per_path: u32,
    #[serde(with = "size")]
    pub min_chunk: u64,
    #[serde(with = "size")]
    pub max_chunk: u64,
    /// A chunk that makes no progress for this long is cancelled and re-issued elsewhere.
    #[serde(with = "dur")]
    pub stall_timeout: Duration,
    #[serde(with = "dur")]
    pub state_flush_interval: Duration,
    /// Attempts per chunk before the whole download fails.
    pub max_retries: u32,
    /// Overrides the default `MultiNet-Local/<version>` User-Agent.
    pub user_agent: Option<String>,
}

impl Default for DownloadConfig {
    fn default() -> Self {
        Self {
            dir: "~/Downloads".into(),
            max_connections_per_path: 6,
            min_chunk: 1 << 20,
            max_chunk: 64 << 20,
            stall_timeout: Duration::from_secs(15),
            state_flush_interval: Duration::from_secs(1),
            max_retries: 8,
            user_agent: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProxyConfig {
    pub enabled: bool,
    /// Loopback only unless `allow_lan` is true.
    pub listen: String,
    /// 0 disables the listener.
    pub socks_port: u16,
    /// 0 disables the listener.
    pub http_port: u16,
    pub policy: Policy,
    /// Empty user name disables authentication.
    pub username: String,
    /// File name inside the secrets directory holding the password (owner-only permissions).
    pub password_file: Option<String>,
    /// Environment variable read once at start-up instead of a file.
    pub password_env: Option<String>,
    pub allow_lan: bool,
    pub max_connections: u32,
    #[serde(with = "dur")]
    pub idle_timeout: Duration,
    #[serde(with = "dur")]
    pub connect_timeout: Duration,
    /// How many *other* paths are tried when the selected path cannot complete a connect.
    pub failover_attempts: u32,
    /// Loopback clients whose process name is listed here are refused. Prevents a tunnel
    /// client (which may honour the system proxy) from routing our own traffic back into us.
    pub loop_guard_processes: Vec<String>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: "127.0.0.1".into(),
            socks_port: 1080,
            http_port: 3128,
            policy: Policy::Auto,
            username: String::new(),
            password_file: None,
            password_env: None,
            allow_lan: false,
            max_connections: 512,
            idle_timeout: Duration::from_secs(300),
            connect_timeout: Duration::from_secs(8),
            failover_attempts: 2,
            loop_guard_processes: DEFAULT_LOOP_GUARD.iter().map(|s| s.to_string()).collect(),
        }
    }
}

/// Well-known tunnel / VPN clients. Traffic from these processes is never relayed.
pub const DEFAULT_LOOP_GUARD: &[&str] = &[
    "xray", "v2ray", "sing-box", "clash", "clash-meta", "mihomo", "mihomo-party", "hiddify", "nekoray",
    "nekobox", "wireguard-go", "wireguard", "wg-quick", "openvpn", "warp-svc", "warp-cli", "tailscaled",
    "zerotier-one", "tun2socks", "outline-client", "psiphon", "openconnect", "softethervpn", "vpnc",
    "strongswan", "swanctl", "cloudflared", "trojan", "naive", "juicity", "hysteria", "tuic",
];

impl Default for Config {
    fn default() -> Self {
        Self {
            general: General::default(),
            paths: PathsConfig::default(),
            health: HealthConfig::default(),
            download: DownloadConfig::default(),
            proxy: ProxyConfig::default(),
        }
    }
}

/// One validation failure, addressed by its TOML path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigIssue {
    pub field: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct LoadError {
    pub path: PathBuf,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub path: PathBuf,
    pub config: Config,
    pub warnings: Vec<String>,
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "config {} is invalid: {}", self.path.display(), self.message)
    }
}

impl std::error::Error for LoadError {}

/// Duration as `"2s"`, `"500ms"`, `"1h 30m"` (or a bare number of seconds).
mod dur {
    use super::*;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(d: &Duration, s: S) -> Result<S::Ok, S::Error> {
        let ms = d.as_millis();
        let text = if ms % 1000 == 0 { format!("{}s", ms / 1000) } else { format!("{ms}ms") };
        s.serialize_str(&text)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Duration, D::Error> {
        struct V;
        impl serde::de::Visitor<'_> for V {
            type Value = Duration;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a duration such as \"2s\", \"500ms\" or \"1h 30m\"")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Duration, E> {
                parse_duration(v)
                    .ok_or_else(|| E::custom(format!("invalid duration {v:?} (expected e.g. \"2s\" or \"500ms\")")))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Duration, E> {
                if v <= 0 {
                    return Err(E::custom("duration must be positive"));
                }
                Ok(Duration::from_secs(v as u64))
            }
        }
        d.deserialize_any(V)
    }
}

/// Byte count as `"1MiB"`, `"64k"` (or a bare number of bytes).
mod size {
    use super::*;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
        let text = if v % (1 << 20) == 0 { format!("{}MiB", v / (1 << 20)) } else { format!("{v}") };
        s.serialize_str(&text)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        struct V;
        impl serde::de::Visitor<'_> for V {
            type Value = u64;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a size such as \"1MiB\" or \"64k\"")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<u64, E> {
                util::parse_size(v).ok_or_else(|| E::custom(format!("invalid size {v:?} (expected e.g. \"1MiB\")")))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<u64, E> {
                u64::try_from(v).map_err(|_| E::custom("size must be non-negative"))
            }
        }
        d.deserialize_any(V)
    }
}

/// Parse `"2s"`, `"500ms"`, `"1h 30m"`, `"90"`. Returns `None` for anything malformed or negative.
pub fn parse_duration(text: &str) -> Option<Duration> {
    fn flush(num: &mut String, unit: &mut String, total_ns: &mut f64) -> Option<()> {
        if num.is_empty() {
            return if unit.is_empty() { Some(()) } else { None };
        }
        let v: f64 = num.parse().ok()?;
        if !(v.is_finite() && v >= 0.0) {
            return None;
        }
        let mult = match unit.as_str() {
            "" | "s" => 1e9,
            "ms" => 1e6,
            "us" => 1e3,
            "m" => 60e9,
            "h" => 3600e9,
            "d" => 86_400e9,
            _ => return None,
        };
        *total_ns += v * mult;
        num.clear();
        unit.clear();
        Some(())
    }

    let mut num = String::new();
    let mut unit = String::new();
    let mut total_ns = 0.0f64;
    for c in text.trim().chars() {
        if c.is_whitespace() {
            flush(&mut num, &mut unit, &mut total_ns)?;
        } else if c.is_ascii_digit() || c == '.' {
            if !unit.is_empty() {
                flush(&mut num, &mut unit, &mut total_ns)?;
            }
            num.push(c);
        } else {
            unit.push(c);
        }
    }
    flush(&mut num, &mut unit, &mut total_ns)?;
    if total_ns <= 0.0 || total_ns > u64::MAX as f64 {
        return None;
    }
    Some(Duration::from_nanos(total_ns as u64))
}

impl Config {
    /// Directory holding `config.toml`, `secrets/` and (by default) `state/`.
    /// `MULTINET_HOME` overrides everything; handy for tests and sandboxes.
    pub fn home_dir() -> PathBuf {
        if let Some(h) = std::env::var_os("MULTINET_HOME") {
            return PathBuf::from(h);
        }
        let base = dirs::config_dir().unwrap_or_else(|| PathBuf::from(".config"));
        base.join("multinet-local")
    }

    pub fn default_path() -> PathBuf {
        Self::home_dir().join("config.toml")
    }

    pub fn secrets_dir() -> PathBuf {
        Self::home_dir().join("secrets")
    }

    pub fn state_dir() -> PathBuf {
        if let Some(s) = std::env::var_os("MULTINET_STATE_DIR") {
            return PathBuf::from(s);
        }
        dirs::state_dir().unwrap_or_else(Self::home_dir).join("multinet-local")
    }

    pub fn download_dir(&self) -> PathBuf {
        match util::expand_home(&self.download.dir) {
            Some(p) => p,
            None if self.download.dir.is_empty() => PathBuf::from("."),
            None => PathBuf::from(&self.download.dir),
        }
    }

    /// Load from `path` (or the default location). A missing file yields the defaults.
    pub fn load(path: Option<&Path>) -> Result<LoadedConfig, LoadError> {
        let path = path.map(Path::to_path_buf).unwrap_or_else(Self::default_path);
        #[allow(unused_mut)]
        let mut warnings = Vec::new();
        let config = match fs::read(&path) {
            Ok(bytes) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Ok(meta) = fs::metadata(&path) {
                        let mode = meta.permissions().mode() & 0o777;
                        if mode & 0o077 != 0 {
                            warnings.push(format!(
                                "config file is readable by other users (mode {mode:04o}); saving it will tighten permissions"
                            ));
                        }
                    }
                }
                let text = String::from_utf8(bytes).map_err(|e| LoadError {
                    path: path.clone(),
                    message: format!("not valid UTF-8: {e}"),
                })?;
                toml::from_str::<Config>(&text).map_err(|e| LoadError { path: path.clone(), message: e.to_string() })?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Config::default(),
            Err(e) => {
                return Err(LoadError { path: path.clone(), message: e.to_string() });
            }
        };
        let issues = config.validate();
        if !issues.is_empty() {
            let message = issues
                .iter()
                .map(|i| format!("{}: {}", i.field, i.message))
                .collect::<Vec<_>>()
                .join("\n  ");
            return Err(LoadError { path, message });
        }
        Ok(LoadedConfig { path, config, warnings })
    }

    /// Serialize with comments-free, stable key order and owner-only permissions.
    pub fn save(&self, path: Option<&Path>) -> std::io::Result<PathBuf> {
        let path = path.map(Path::to_path_buf).unwrap_or_else(Self::default_path);
        let text = toml::to_string_pretty(self).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        util::atomic_write(&path, text.as_bytes())?;
        Ok(path)
    }

    /// Human-readable TOML for the UI / `config init`.
    pub fn to_toml(&self) -> Result<String, String> {
        toml::to_string_pretty(self).map_err(|e| e.to_string())
    }

    pub fn path_rule(&self, path_id: &str, name: &str) -> Option<&PathRule> {
        self.paths.overrides.iter().find(|r| {
            r.name.as_deref() == Some(name) || r.id.as_deref() == Some(path_id)
        })
    }

    /// Is this path excluded by name or id?
    pub fn is_excluded(&self, path_id: &str, name: &str) -> bool {
        self.paths.exclude.iter().any(|e| e == path_id || e == name)
    }

    pub fn validate(&self) -> Vec<ConfigIssue> {
        let mut v = Vec::new();
        let mut issue = |field: &str, message: String| v.push(ConfigIssue { field: field.into(), message });

        if !matches!(self.general.log_level.as_str(), "trace" | "debug" | "info" | "warn" | "error") {
            issue("general.log_level", format!("unknown level {:?} (use trace, debug, info, warn, error)", self.general.log_level));
        }
        if !matches!(self.general.language.as_str(), "en" | "fa") {
            issue("general.language", format!("unsupported language {:?} (use en or fa)", self.general.language));
        }

        for (i, e) in self.paths.exclude.iter().enumerate() {
            if e.trim().is_empty() {
                issue(&format!("paths.exclude[{i}]"), "must not be empty".into());
            }
        }
        for (i, r) in self.paths.overrides.iter().enumerate() {
            let base = format!("paths.overrides[{i}]");
            if r.name.is_none() && r.id.is_none() {
                issue(&base, "needs `name` or `id` to match an interface".into());
            }
            if let Some(n) = r.max_connections {
                if !(1..=64).contains(&n) {
                    issue(&format!("{base}.max_connections"), "must be between 1 and 64".into());
                }
            }
            for dns in r.dns.iter().flatten() {
                if dns.is_loopback() || dns.is_unspecified() {
                    issue(&format!("{base}.dns"), format!("{dns} is not a usable DNS server"));
                }
            }
        }

        let h = &self.health;
        if h.probe_interval < Duration::from_millis(500) || h.probe_interval > Duration::from_secs(60) {
            issue("health.probe_interval", "must be between 500ms and 60s".into());
        }
        if h.tcp_probe_targets.is_empty() {
            issue("health.tcp_probe_targets", "at least one target is required".into());
        }
        for (i, t) in h.tcp_probe_targets.iter().enumerate() {
            match t.parse::<SocketAddr>() {
                Ok(a) if a.port() != 0 && !a.ip().is_unspecified() && !a.ip().is_loopback() => {}
                _ => issue(&format!("health.tcp_probe_targets[{i}]"), format!("{t:?} must be an IP literal and port, e.g. \"1.1.1.1:443\"")),
            }
        }
        if !(Duration::from_secs(1)..=Duration::from_secs(30)).contains(&h.connect_timeout) {
            issue("health.connect_timeout", "must be between 1s and 30s".into());
        }
        if h.fail_threshold == 0 {
            issue("health.fail_threshold", "must be at least 1".into());
        }
        if h.recover_threshold == 0 {
            issue("health.recover_threshold", "must be at least 1".into());
        }
        if !(h.degraded_latency_ms.is_finite() && h.degraded_latency_ms > 0.0) {
            issue("health.degraded_latency_ms", "must be a positive number of milliseconds".into());
        }
        if !(0.0..=1.0).contains(&h.degraded_loss) {
            issue("health.degraded_loss", "must be between 0.0 and 1.0".into());
        }
        if !h.http_check_url.is_empty() && !(h.http_check_url.starts_with("http://") || h.http_check_url.starts_with("https://")) {
            issue("health.http_check_url", "must be an http:// or https:// URL".into());
        }
        if h.http_check_interval < Duration::from_secs(5) {
            issue("health.http_check_interval", "must be at least 5s".into());
        }

        let d = &self.download;
        if d.dir.trim().is_empty() {
            issue("download.dir", "must not be empty".into());
        }
        if !(1..=64).contains(&d.max_connections_per_path) {
            issue("download.max_connections_per_path", "must be between 1 and 64".into());
        }
        if d.min_chunk < 64 << 10 {
            issue("download.min_chunk", "must be at least 64KiB".into());
        }
        if d.max_chunk < d.min_chunk {
            issue("download.max_chunk", "must be greater than or equal to download.min_chunk".into());
        }
        if d.max_chunk > 1 << 30 {
            issue("download.max_chunk", "must be at most 1GiB".into());
        }
        if d.stall_timeout < Duration::from_secs(2) {
            issue("download.stall_timeout", "must be at least 2s".into());
        }
        if d.state_flush_interval < Duration::from_millis(250) {
            issue("download.state_flush_interval", "must be at least 250ms".into());
        }
        if d.max_retries > 100 {
            issue("download.max_retries", "must be at most 100".into());
        }

        let p = &self.proxy;
        if p.socks_port != 0 && p.http_port != 0 && p.socks_port == p.http_port {
            issue("proxy.http_port", "must differ from proxy.socks_port".into());
        }
        let listen: Option<IpAddr> = p.listen.trim().parse().ok();
        match listen {
            Some(a) if a.is_unspecified() => issue("proxy.listen", "0.0.0.0 exposes the proxy to every network; use a specific address".into()),
            Some(a) if !a.is_loopback() && !p.allow_lan => {
                issue("proxy.allow_lan", format!("proxy.listen {} is not loopback; set allow_lan = true to confirm", a))
            }
            Some(_) => {}
            None => issue("proxy.listen", format!("{:?} must be an IP address", p.listen)),
        }
        if !p.username.trim().is_empty() && p.password_file.is_none() && p.password_env.is_none() {
            issue("proxy.password_file", "authentication needs a password: set proxy.password_file or proxy.password_env".into());
        }
        if p.username.len() > 128 || p.username.chars().any(|c| c.is_control()) {
            issue("proxy.username", "must be at most 128 printable characters".into());
        }
        if let Some(f) = &p.password_file {
            if f.is_empty() || f.contains(['/', '\\']) || f.starts_with('.') {
                issue("proxy.password_file", "must be a plain file name inside the secrets directory".into());
            }
        }
        if let Some(e) = &p.password_env {
            if e.is_empty() || !e.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                issue("proxy.password_env", "must be an environment variable name".into());
            }
        }
        if !(8..=65_535).contains(&p.max_connections) {
            issue("proxy.max_connections", "must be between 8 and 65535".into());
        }
        if p.idle_timeout < Duration::from_secs(10) {
            issue("proxy.idle_timeout", "must be at least 10s".into());
        }
        if !(Duration::from_secs(1)..=Duration::from_secs(30)).contains(&p.connect_timeout) {
            issue("proxy.connect_timeout", "must be between 1s and 30s".into());
        }
        if p.failover_attempts > 8 {
            issue("proxy.failover_attempts", "must be at most 8".into());
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issues(cfg: &Config) -> Vec<String> {
        cfg.validate().iter().map(|i| i.field.clone()).collect()
    }

    #[test]
    fn defaults_are_valid_and_round_trip() {
        let cfg = Config::default();
        assert!(cfg.validate().is_empty(), "{:?}", cfg.validate());
        let text = cfg.to_toml().unwrap();
        assert!(text.contains("socks_port = 1080"), "{text}");
        let back: Config = toml::from_str(&text).unwrap();
        assert_eq!(back, cfg, "defaults must survive a TOML round trip");
    }

    #[test]
    fn durations_and_sizes_accept_human_text_and_numbers() {
        #[derive(Serialize, Deserialize, PartialEq, Debug)]
        struct T {
            #[serde(with = "dur")]
            d: Duration,
            #[serde(with = "size")]
            s: u64,
        }
        let t: T = toml::from_str("d = \"500ms\"\ns = \"1MiB\"").unwrap();
        assert_eq!(t.d, Duration::from_millis(500));
        assert_eq!(t.s, 1 << 20);
        let t: T = toml::from_str("d = 2\ns = 4096").unwrap();
        assert_eq!(t.d, Duration::from_secs(2));
        assert_eq!(t.s, 4096);
        let t: T = toml::from_str("d = \"1h 30m\"\ns = \"64k\"").unwrap();
        assert_eq!(t.d, Duration::from_secs(5400));
        assert_eq!(t.s, 64 << 10);
        assert!(toml::from_str::<T>(r#"d = "soon" s = "1""#).is_err());
        assert!(toml::from_str::<T>(r#"d = "-5s" s = "1""#).is_err());
        assert!(toml::from_str::<T>(r#"d = "1s" s = "-1""#).is_err());
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let err = toml::from_str::<Config>("[proxy]\nsoks_port = 1080\n").unwrap_err();
        assert!(err.to_string().contains("soks_port"), "{err}");
    }

    #[test]
    fn validation_flags_conflicts() {
        let mut cfg = Config::default();
        cfg.download.dir = "/srv/files".into();
        cfg.proxy.http_port = cfg.proxy.socks_port;
        cfg.proxy.listen = "0.0.0.0".into();
        cfg.proxy.username = "alice".into();
        cfg.health.tcp_probe_targets = vec!["example.com:443".into()];
        cfg.download.min_chunk = 1024;
        cfg.download.max_chunk = 512;
        cfg.proxy.allow_lan = true;
        let f = issues(&cfg);
        assert!(f.contains(&"proxy.http_port".to_string()), "{f:?}");
        assert!(f.contains(&"proxy.listen".to_string()), "{f:?}");
        assert!(f.contains(&"proxy.password_file".to_string()), "{f:?}");
        assert!(f.contains(&"health.tcp_probe_targets[0]".to_string()), "{f:?}");
        assert!(f.contains(&"download.min_chunk".to_string()), "{f:?}");
        assert!(f.contains(&"download.max_chunk".to_string()), "{f:?}");
    }

    #[test]
    fn lan_exposure_needs_opt_in() {
        let mut cfg = Config::default();
        cfg.proxy.listen = "192.168.1.10".into();
        assert_eq!(issues(&cfg), vec!["proxy.allow_lan".to_string()]);
        cfg.proxy.allow_lan = true;
        assert!(cfg.validate().is_empty());
    }

    #[test]
    fn missing_file_yields_defaults_and_invalid_file_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("none.toml");
        assert_eq!(Config::load(Some(&missing)).unwrap().config, Config::default());

        let bad = dir.path().join("bad.toml");
        fs::write(&bad, "[proxy]\nsocks_port = 70000\n").unwrap();
        let err = Config::load(Some(&bad)).unwrap_err();
        assert!(err.message.contains("socks_port"), "{}", err.message);

        let good = dir.path().join("good.toml");
        fs::write(&good, "[proxy]\nsocks_port = 2080\n").unwrap();
        assert_eq!(Config::load(Some(&good)).unwrap().config.proxy.socks_port, 2080);
    }

    #[test]
    fn download_dir_expands_home_and_keeps_plain_paths() {
        let mut cfg = Config::default();
        cfg.download.dir = "/srv/files".into();
        assert_eq!(cfg.download_dir(), PathBuf::from("/srv/files"), "plain paths must not be dropped");
        cfg.download.dir = "~/dl".into();
        assert_eq!(cfg.download_dir(), dirs::home_dir().unwrap().join("dl"));
    }

    #[test]
    fn save_writes_owner_only_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("nested").join("config.toml");
        let cfg = Config::default();
        let written = cfg.save(Some(&p)).unwrap();
        assert_eq!(written, p);
        assert_eq!(Config::load(Some(&p)).unwrap().config, cfg);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn excludes_and_rules_match_by_name_or_id() {
        let mut cfg = Config::default();
        cfg.paths.exclude = vec!["tun0".into(), "mac-abcdef012345".into()];
        assert!(cfg.is_excluded("name-tun0", "tun0"));
        assert!(cfg.is_excluded("mac-abcdef012345", "eth1"));
        assert!(!cfg.is_excluded("mac-000000000001", "eth0"));
        cfg.paths.overrides.push(PathRule { id: Some("mac-000000000001".into()), alias: Some("Fibre".into()), ..Default::default() });
        assert_eq!(cfg.path_rule("mac-000000000001", "eth0").unwrap().alias.as_deref(), Some("Fibre"));
        assert!(cfg.path_rule("mac-ffffffffff", "eth0").is_none());
    }
}
