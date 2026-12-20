//! Small helpers shared across crates.

use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use time::format_description::well_known::Rfc3339;

/// Monotonic id source for API objects that outlive a restart.
static ID_COUNTER: AtomicU64 = AtomicU64::new(1);

pub fn new_id(prefix: &str) -> String {
    let n = ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    let rand: u64 = rand::random();
    format!("{prefix}-{rand:08x}{n:04x}")
}

pub fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn rfc3339(unix: u64) -> String {
    match time::OffsetDateTime::from_unix_timestamp(i64::try_from(unix).unwrap_or(i64::MAX)) {
        Ok(t) => t.format(&Rfc3339).unwrap_or_else(|_| unix.to_string()),
        Err(_) => unix.to_string(),
    }
}

pub fn rfc3339_now() -> String {
    rfc3339(now_unix())
}

/// `12.3 MiB`, `820 KiB`, `1.5 GiB` — binary units, as file managers show.
pub fn format_bytes(bytes: u64) -> String {
    format_scaled(bytes as f64, &["B", "KiB", "MiB", "GiB", "TiB"], 0)
}

pub fn format_rate(bytes_per_sec: f64) -> String {
    if !bytes_per_sec.is_finite() || bytes_per_sec < 0.0 {
        return "0 B/s".into();
    }
    let s = format_scaled(bytes_per_sec, &["B/s", "KiB/s", "MiB/s", "GiB/s"], 1);
    // "0 B/s" reads better than "0.0 B/s".
    if s.starts_with("0.0 ") { s.replace("0.0 ", "0 ") } else { s }
}

fn format_scaled(mut v: f64, units: &[&str], _min_decimals: usize) -> String {
    let mut unit = 0usize;
    while v >= 1024.0 && unit + 1 < units.len() {
        v /= 1024.0;
        unit += 1;
    }
    let decimals = if unit == 0 { 0 } else { 1 };
    format!("{v:.decimals$} {}", units[unit])
}

/// `1h 02m`, `03s`, `2d 4h`.
pub fn format_duration(d: Duration) -> String {
    let secs = d.as_secs();
    let (days, hrs, mins, secs) = (secs / 86_400, (secs % 86_400) / 3600, (secs % 3600) / 60, secs % 60);
    match (days, hrs) {
        (d, _) if d > 0 => format!("{d}d {hrs}h"),
        (_, h) if h > 0 => format!("{h}h {mins:02}m"),
        (_, _) if mins > 0 => format!("{mins}m {secs:02}s"),
        _ => format!("{secs}s"),
    }
}

/// Write a file atomically (temp file in the same directory, then rename) with owner-only
/// permissions on Unix. Readers never observe a half-written file.
pub fn atomic_write(path: &Path, data: &[u8]) -> io::Result<()> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir)?;
    let tmp: PathBuf = dir.join(format!(
        ".{}.tmp-{}",
        path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(),
        std::process::id()
    ));
    let result = (|| -> io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Expand a leading `~` or `~/...` to the user's home directory.
pub fn expand_home(input: &str) -> Option<PathBuf> {
    let rest = input.strip_prefix('~')?;
    if !rest.is_empty() && !rest.starts_with(['/', '\\']) {
        return None;
    }
    let home = dirs::home_dir()?;
    Some(match rest.trim_start_matches(['/', '\\']) {
        "" => home,
        tail => home.join(tail),
    })
}

/// Parse a size such as `8MiB`, `64k`, `1.5M`, `1024`.
pub fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim();
    let (num, mul) = if let Some(n) = s.strip_suffix("GiB").or_else(|| s.strip_suffix("GB")) {
        (n, 1u64 << 30)
    } else if let Some(n) = s.strip_suffix("MiB").or_else(|| s.strip_suffix("MB")) {
        (n, 1u64 << 20)
    } else if let Some(n) = s.strip_suffix("KiB").or_else(|| s.strip_suffix("KB")).or_else(|| s.strip_suffix("K")).or_else(|| s.strip_suffix("k")) {
        (n, 1u64 << 10)
    } else if let Some(n) = s.strip_suffix("G") {
        (n, 1u64 << 30)
    } else if let Some(n) = s.strip_suffix("M") {
        (n, 1u64 << 20)
    } else {
        (s, 1)
    };
    let v: f64 = num.trim().parse().ok()?;
    if v < 0.0 || !v.is_finite() {
        return None;
    }
    let total = v * mul as f64;
    if total > u64::MAX as f64 {
        return None;
    }
    Some(total as u64)
}

/// Keep at most `len` characters of a secret's shape: used only for logs.
pub fn mask_secret(s: &str) -> String {
    if s.is_empty() {
        return "(empty)".into();
    }
    format!("{} chars", s.chars().count())
}

/// Interpolate `${VAR}` / `$VAR` from the environment. Unknown variables expand to empty.
pub fn expand_env(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '$' {
            out.push(c);
            continue;
        }
        if chars.peek() == Some(&'{') {
            chars.next();
            let mut name = String::new();
            for c in chars.by_ref() {
                if c == '}' {
                    break;
                }
                name.push(c);
            }
            out.push_str(&std::env::var(&name).unwrap_or_default());
        } else {
            let mut name = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_alphanumeric() || c == '_' {
                    name.push(c);
                    chars.next();
                } else {
                    break;
                }
            }
            if name.is_empty() {
                out.push('$');
            } else {
                out.push_str(&std::env::var(&name).unwrap_or_default());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_bytes_and_rates() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(12 * 1024 * 1024), "12.0 MiB");
        assert_eq!(format_rate(0.0), "0 B/s");
        assert_eq!(format_rate(2.5 * 1024.0 * 1024.0), "2.5 MiB/s");
    }

    #[test]
    fn formats_durations() {
        assert_eq!(format_duration(Duration::from_secs(3)), "3s");
        assert_eq!(format_duration(Duration::from_secs(62)), "1m 02s");
        assert_eq!(format_duration(Duration::from_secs(3661)), "1h 01m");
        assert_eq!(format_duration(Duration::from_secs(90000)), "1d 1h");
    }

    #[test]
    fn parses_sizes() {
        assert_eq!(parse_size("8MiB"), Some(8 << 20));
        assert_eq!(parse_size("64k"), Some(64 << 10));
        assert_eq!(parse_size("1.5M"), Some(1_572_864));
        assert_eq!(parse_size("1024"), Some(1024));
        assert_eq!(parse_size("-1"), None);
        assert_eq!(parse_size("abc"), None);
    }

    #[test]
    fn atomic_write_replaces_content() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("state.json");
        atomic_write(&p, b"one").unwrap();
        atomic_write(&p, b"two").unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"two");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn expands_variables() {
        unsafe { std::env::set_var("MN_TEST_VAR", "hello") };
        assert_eq!(expand_env("x=${MN_TEST_VAR}-y"), "x=hello-y");
        assert_eq!(expand_env("$MN_TEST_VAR/$MN_TEST_UNSET"), "hello/");
        assert_eq!(expand_env("plain $ text"), "plain $ text");
        unsafe { std::env::remove_var("MN_TEST_VAR") };
    }

    #[test]
    fn expands_home_prefix_only() {
        assert_eq!(expand_home("~root"), None);
        let p = expand_home("~").unwrap();
        assert!(p.is_absolute());
    }
}
