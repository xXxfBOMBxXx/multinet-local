//! Local control API: how clients reach the daemon on this machine.
//!
//! The daemon listens on loopback only and requires a random per-run token that it writes to
//! `<state>/daemon.json` with owner-only permissions. The CLI reads that file; the web UI
//! receives the token through the link printed by `multinetctl open`.

use std::{
    io::{BufRead, BufReader, Read, Write},
    net::SocketAddr,
    path::PathBuf,
};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonInfo {
    pub pid: u32,
    pub port: u16,
    pub token: String,
}

/// Where the daemon publishes its endpoint.
pub fn info_path() -> PathBuf {
    multinet_core::config::Config::state_dir().join("daemon.json")
}

pub fn read_info() -> Option<DaemonInfo> {
    let bytes = std::fs::read(info_path()).ok()?;
    let info: DaemonInfo = serde_json::from_slice(&bytes).ok()?;
    if info.token.len() < 16 || info.port == 0 {
        return None;
    }
    // A stale file from a crashed daemon is not a running daemon.
    alive(info.pid).then_some(info)
}

pub fn alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        // SAFETY: kill(2) with signal 0 only performs the permission/existence check.
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        return rc == 0;
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Loopback HTTP client with bearer auth. No proxy environment variables are honoured, so a
/// proxy configured system-wide can never intercept control traffic.
#[derive(Debug, Clone)]
pub struct Client {
    pub addr: SocketAddr,
    pub token: String,
}

impl Client {
    pub fn from_info(info: &DaemonInfo) -> Self {
        Self { addr: SocketAddr::from(([127, 0, 0, 1], info.port)), token: info.token.clone() }
    }

    /// Connect to the daemon described by `<state>/daemon.json`.
    pub fn discover() -> Result<Self, String> {
        let info = read_info().ok_or_else(|| {
            format!("daemon is not running (no live {}); start it with `multinetctl daemon`", info_path().display())
        })?;
        Ok(Self::from_info(&info))
    }

    pub fn web_ui_url(&self) -> String {
        format!("http://{}/?token={}", self.addr, self.token)
    }

    fn connect(&self) -> std::io::Result<std::net::TcpStream> {
        let s = std::net::TcpStream::connect(self.addr)?;
        s.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
        s.set_write_timeout(Some(std::time::Duration::from_secs(10)))?;
        Ok(s)
    }

    fn request(&self, method: &str, path: &str, body: Option<&serde_json::Value>) -> std::io::Result<std::net::TcpStream> {
        let mut s = self.connect()?;
        let body = body.map(|b| b.to_string()).unwrap_or_default();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            self.addr, self.token, body.len()
        );
        s.write_all(req.as_bytes())?;
        Ok(s)
    }

    /// One request/response round trip. Returns (status, parsed JSON or Null).
    pub fn call(&self, method: &str, path: &str, body: Option<&serde_json::Value>) -> Result<(u16, serde_json::Value), String> {
        let mut s = self.request(method, path, body).map_err(|e| format!("cannot reach daemon at {}: {e}", self.addr))?;
        let mut reader = BufReader::new(s.try_clone().map_err(|e| e.to_string())?);
        let mut status_line = String::new();
        reader.read_line(&mut status_line).map_err(|e| e.to_string())?;
        let status: u16 = status_line.split_whitespace().nth(1).and_then(|s| s.parse().ok()).ok_or("malformed HTTP status line")?;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).map_err(|e| e.to_string())?;
            if line == "\r\n" || line.is_empty() {
                break;
            }
        }
        let mut body = String::new();
        reader.read_to_string(&mut body).map_err(|e| e.to_string())?;
        let json = serde_json::from_str(&body).unwrap_or(serde_json::Value::String(body));
        Ok((status, json))
    }

    /// Server-sent events, delivered line by line (`data: {...}` without the prefix).
    pub fn events(&self) -> impl Iterator<Item = Result<String, String>> {
        struct Lines {
            reader: Option<BufReader<std::net::TcpStream>>,
            error: Option<String>,
        }
        impl Iterator for Lines {
            type Item = Result<String, String>;
            fn next(&mut self) -> Option<Self::Item> {
                let reader = self.reader.as_mut()?;
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(0) => None,
                    Ok(_) => Some(Ok(line)),
                    Err(e) => {
                        self.error = Some(e.to_string());
                        self.reader = None;
                        self.error.take().map(Err)
                    }
                }
            }
        }
        let (reader, error) = match self.request("GET", "/api/v1/events", None) {
            Ok(s) => (Some(BufReader::new(s)), None),
            Err(e) => (None, Some(e.to_string())),
        };
        Lines { reader, error }.filter_map(|l| match l {
            Ok(line) => line.strip_prefix("data: ").map(|d| Ok(d.trim().to_string())),
            Err(e) => Some(Err(e)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alive_rejects_zero_and_answers_for_self() {
        assert!(!alive(0));
        assert!(alive(std::process::id()));
    }

    #[test]
    fn info_file_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("daemon.json");
        let info = DaemonInfo { pid: 4242, port: 17999, token: "0123456789abcdef0123456789abcdef".into() };
        std::fs::write(&p, serde_json::to_vec(&info).unwrap()).unwrap();
        let back: DaemonInfo = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        assert_eq!(back.port, 17999);
        assert_eq!(back.token, info.token);
    }
}
