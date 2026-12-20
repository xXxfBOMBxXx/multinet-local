//! `multinetctl` — command line control of the MultiNet Local daemon.

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use multinet_core::model::Policy;

#[derive(Parser)]
#[command(name = "multinetctl", version, about = "Control the MultiNet Local daemon")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Daemon summary: version, paths, proxy, totals.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Discovered internet paths and why others were excluded.
    Paths {
        #[arg(long)]
        json: bool,
    },
    /// Public exit address of every active path (one request per path).
    ExitIp,
    /// Start a download through the link-aware engine.
    Download {
        url: String,
        /// Target file (default: download directory + file name).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Wait until the download finishes and print the per-path share.
        #[arg(long)]
        wait: bool,
    },
    /// List downloads.
    Downloads,
    Pause { id: String },
    Resume { id: String },
    Cancel { id: String },
    /// Proxy status and live connections.
    Proxy {
        #[arg(long)]
        json: bool,
    },
    /// Set the connection policy: auto, balanced, max_throughput, lowest_latency.
    Policy { policy: String },
    ProxyEnable,
    ProxyDisable,
    /// Live stream of the overview, once per second (Ctrl-C to stop).
    Monitor,
    /// Show the effective configuration.
    Config,
    /// Write a default configuration file if none exists.
    ConfigInit,
    /// Store the proxy password in the secrets directory (owner-only file).
    Passwd,
    /// Start the daemon in the background (no-op if already running), or stop it.
    Daemon {
        #[arg(long)]
        stop: bool,
    },
    /// Print (and on Linux open) the web UI address.
    Open,
    /// Show recent daemon log lines.
    Logs {
        #[arg(long, default_value_t = 80)]
        n: usize,
    },
}

fn parse_policy(s: &str) -> Result<Policy, String> {
    serde_json::from_value(serde_json::Value::String(s.to_string())).map_err(|_| {
        format!("unknown policy {s:?}; use auto, balanced, max_throughput or lowest_latency")
    })
}

fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(cli.cmd) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run(cmd: Cmd) -> Result<(), String> {
    match cmd {
        Cmd::Daemon { stop: true } => return stop_daemon(),
        Cmd::Daemon { stop: false } => return start_daemon(),
        Cmd::ConfigInit => return config_init(),
        Cmd::Passwd => return passwd(),
        _ => {}
    }
    let client = multinet_ipc::Client::discover()?;
    match cmd {
        Cmd::Status { json } => {
            let (code, v) = client.call("GET", "/api/v1/overview", None)?;
            check(code, &v)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?);
                return Ok(());
            }
            println!("MultiNet Local daemon v{}", v["version"].as_str().unwrap_or("?"));
            println!("uptime:   {}s", v["uptime_secs"]);
            println!("policy:   {}", policy_label(&v["policy"]));
            println!("speed:    {} total", multinet_core::util::format_rate(v["total_rx_bps"].as_f64().unwrap_or(0.0)));
            println!("paths:");
            for p in v["paths"].as_array().cloned().unwrap_or_default() {
                let ex = match p["exclusion"].as_str() {
                    Some(r) => format!("  [excluded: {r}]"),
                    None if !p["enabled"].as_bool().unwrap_or(false) => "  [disabled]".to_string(),
                    None => String::new(),
                };
                let m = &p["metrics"];
                println!(
                    "  {:<22} {:<10} state={:<8} rtt={:>5}ms loss={:>4.0}% rx={} {}{}",
                    p["label"].as_str().unwrap_or("?"),
                    p["interface"]["name"].as_str().unwrap_or("?"),
                    m["state"].as_str().unwrap_or("?"),
                    m["latency_ms"].as_f64().map(|x| format!("{x:.0}")).unwrap_or_else(|| "-".into()),
                    m["packet_loss"].as_f64().unwrap_or(0.0) * 100.0,
                    multinet_core::util::format_bytes(p["counters"]["rx_bytes"].as_u64().unwrap_or(0)),
                    multinet_core::util::format_rate(p["rx_bps"].as_f64().unwrap_or(0.0)),
                    ex
                );
            }
            match &v["proxy"] {
                serde_json::Value::Null => println!("proxy:    not running"),
                s => println!(
                    "proxy:    socks5://{}:{}  http://{}:{}  active={} refused={}",
                    s["listen"].as_str().unwrap_or("?"),
                    s["socks_port"],
                    s["listen"].as_str().unwrap_or("?"),
                    s["http_port"],
                    s["active_connections"],
                    s["refused"]
                ),
            }
            for d in v["downloads"].as_array().cloned().unwrap_or_default() {
                print_download(&d);
            }
            Ok(())
        }
        Cmd::Paths { json } => {
            let (code, v) = client.call("GET", "/api/v1/paths", None)?;
            check(code, &v)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?);
                return Ok(());
            }
            for p in v.as_array().cloned().unwrap_or_default() {
                let itf = &p["interface"];
                println!(
                    "{}  {}  ({}, if {}, mac {})  {}",
                    p["label"].as_str().unwrap_or("?"),
                    p["id"].as_str().unwrap_or("?"),
                    itf["name"].as_str().unwrap_or("?"),
                    itf["index"],
                    itf["mac"].as_str().unwrap_or("-"),
                    match p["exclusion"].as_str() {
                        Some(r) => format!("EXCLUDED: {r}"),
                        None if p["enabled"].as_bool().unwrap_or(false) => "enabled".to_string(),
                        None => "disabled".to_string(),
                    }
                );
                let list = |v: &serde_json::Value| -> String {
                    v.as_array().map(|a| a.iter().map(|x| x.as_str().map(str::to_string).unwrap_or_else(|| x["addr"].to_string())).collect::<Vec<_>>().join(", ")).unwrap_or_default()
                };
                println!(
                    "    ip {}  gateway {}  dns {}  ({})",
                    list(&itf["addrs"]),
                    list(&itf["gateways"]),
                    list(&itf["dns"]),
                    itf["dns_source"].as_str().unwrap_or("?")
                );
                println!(
                    "    kind={} driver={} bus={} mtu={} independence={} uplink_group={}",
                    itf["kind"].as_str().unwrap_or("?"),
                    itf["driver"].as_str().unwrap_or("-"),
                    itf["bus"].as_str().unwrap_or("-"),
                    itf["mtu"],
                    p["independence"].as_str().unwrap_or("?"),
                    p["uplink_group"].as_str().unwrap_or("?")
                );
            }
            Ok(())
        }
        Cmd::ExitIp => {
            let (code, v) = client.call("POST", "/api/v1/exit-ip", None)?;
            check(code, &v)?;
            for e in v.as_array().cloned().unwrap_or_default() {
                match e["error"].as_str() {
                    Some(err) => println!("{:<24} FAILED: {err}", e["path_id"].as_str().unwrap_or("?")),
                    None => println!("{:<24} {}", e["path_id"].as_str().unwrap_or("?"), e["addresses"]),
                }
            }
            Ok(())
        }
        Cmd::Download { url, out, wait } => {
            let body = serde_json::json!({ "url": url, "target": out.map(|p| p.display().to_string()) });
            let (code, v) = client.call("POST", "/api/v1/downloads", Some(&body))?;
            check(code, &v)?;
            let id = v["id"].as_str().unwrap_or("").to_string();
            println!("started {id}");
            if !wait {
                print_download(&v);
                return Ok(());
            }
            let mut last_state = String::new();
            loop {
                std::thread::sleep(std::time::Duration::from_millis(500));
                let (code, v) = client.call("GET", "/api/v1/downloads", None)?;
                check(code, &v)?;
                let Some(d) = v.as_array().and_then(|a| a.iter().find(|d| d["id"] == id)) else {
                    return Err("download disappeared".into());
                };
                let state = d["state"].as_str().unwrap_or("").to_string();
                let total = d["total_bytes"].as_u64().unwrap_or(0);
                let done = d["downloaded_bytes"].as_u64().unwrap_or(0);
                let pct = if total > 0 { done as f64 / total as f64 * 100.0 } else { 0.0 };
                eprint!(
                    "\r{:<11} {:>6.1}%  {} / {}   {}   ",
                    state,
                    pct,
                    multinet_core::util::format_bytes(done),
                    if total > 0 { multinet_core::util::format_bytes(total) } else { "?".into() },
                    multinet_core::util::format_rate(d["speed_bps"].as_f64().unwrap_or(0.0))
                );
                if d["state"].as_str().is_some_and(|s| matches!(s, "completed" | "failed" | "cancelled")) {
                    eprintln!();
                    print_download(d);
                    return if state == "completed" { Ok(()) } else { Err(d["error"].as_str().unwrap_or(&state).to_string()) };
                }
                let _ = last_state;
                last_state = state;
            }
        }
        Cmd::Downloads => {
            let (code, v) = client.call("GET", "/api/v1/downloads", None)?;
            check(code, &v)?;
            let list = v.as_array().cloned().unwrap_or_default();
            if list.is_empty() {
                println!("no downloads");
            }
            for d in list {
                print_download(&d);
            }
            Ok(())
        }
        Cmd::Pause { id } => control(&client, &id, "pause"),
        Cmd::Resume { id } => control(&client, &id, "resume"),
        Cmd::Cancel { id } => control(&client, &id, "cancel"),
        Cmd::Proxy { json } => {
            let (code, v) = client.call("GET", "/api/v1/proxy", None)?;
            check(code, &v)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?);
                return Ok(());
            }
            println!(
                "socks5://{}:{}   http://{}:{}   policy={}   auth={}   active={}   total={}   refused={}",
                v["listen"].as_str().unwrap_or("?"),
                v["socks_port"],
                v["listen"].as_str().unwrap_or("?"),
                v["http_port"],
                v["policy"].as_str().unwrap_or("?"),
                v["auth_required"],
                v["active_connections"],
                v["total_connections"],
                v["refused"]
            );
            for c in v["conns"].as_array().cloned().unwrap_or_default() {
                println!(
                    "  {:<12} {:<28} -> {:<22} rx={} tx={}",
                    c["proto"].as_str().unwrap_or("?"),
                    c["target"].as_str().unwrap_or("?"),
                    c["label"].as_str().unwrap_or("?"),
                    multinet_core::util::format_bytes(c["rx_bytes"].as_u64().unwrap_or(0)),
                    multinet_core::util::format_bytes(c["tx_bytes"].as_u64().unwrap_or(0))
                );
            }
            Ok(())
        }
        Cmd::Policy { policy } => {
            let p = parse_policy(&policy)?;
            let (code, v) = client.call("PUT", "/api/v1/proxy/policy", Some(&serde_json::json!({ "policy": p })))?;
            check(code, &v)
        }
        Cmd::ProxyEnable => {
            let (code, v) = client.call("POST", "/api/v1/proxy/enable", None)?;
            check(code, &v)
        }
        Cmd::ProxyDisable => {
            let (code, v) = client.call("POST", "/api/v1/proxy/disable", None)?;
            check(code, &v)
        }
        Cmd::Monitor => {
            for line in client.events() {
                let line = line?;
                let v: serde_json::Value = serde_json::from_str(&line).map_err(|e| e.to_string())?;
                println!(
                    "{} total={} | {}",
                    multinet_core::util::rfc3339_now(),
                    multinet_core::util::format_rate(v["total_rx_bps"].as_f64().unwrap_or(0.0)),
                    v["paths"]
                        .as_array()
                        .map(|a| a
                            .iter()
                            .filter(|p| p["exclusion"].is_null())
                            .map(|p| format!(
                                "{}:{}",
                                p["label"].as_str().unwrap_or("?"),
                                multinet_core::util::format_rate(p["rx_bps"].as_f64().unwrap_or(0.0))
                            ))
                            .collect::<Vec<_>>()
                            .join("  "))
                        .unwrap_or_default()
                );
            }
            Ok(())
        }
        Cmd::Config => {
            let (code, v) = client.call("GET", "/api/v1/config", None)?;
            check(code, &v)?;
            let cfg: multinet_core::config::Config = serde_json::from_value(v).map_err(|e| e.to_string())?;
            println!("{}", cfg.to_toml()?);
            Ok(())
        }
        Cmd::Logs { n } => {
            let (code, v) = client.call("GET", &format!("/api/v1/logs?n={n}"), None)?;
            check(code, &v)?;
            for l in v.as_array().cloned().unwrap_or_default() {
                println!("{}", l.as_str().unwrap_or(""));
            }
            Ok(())
        }
        Cmd::Open => {
            let url = client.web_ui_url();
            println!("{url}");
            #[cfg(target_os = "linux")]
            {
                if let Ok(exe) = which_open() {
                    let _ = std::process::Command::new(exe).arg(&url).spawn();
                }
            }
            Ok(())
        }
        Cmd::Daemon { .. } | Cmd::ConfigInit | Cmd::Passwd => unreachable!(),
    }
}

fn which_open() -> Result<PathBuf, String> {
    for c in ["xdg-open", "gio", "x-www-browser"] {
        if let Ok(p) = std::process::Command::new("sh").arg("-c").arg(format!("command -v {c}")).output() {
            if p.status.success() {
                return Ok(PathBuf::from(String::from_utf8_lossy(&p.stdout).trim()));
            }
        }
    }
    Err("no opener".into())
}

fn policy_label(v: &serde_json::Value) -> String {
    v.as_str().unwrap_or("?").to_string()
}

fn check(code: u16, v: &serde_json::Value) -> Result<(), String> {
    if (200..300).contains(&code) {
        Ok(())
    } else {
        Err(match v.get("error").or(v.get("message")) {
            Some(e) => format!("HTTP {code}: {e}"),
            None => format!("HTTP {code}"),
        })
    }
}

fn control(client: &multinet_ipc::Client, id: &str, action: &str) -> Result<(), String> {
    let (code, v) = client.call("POST", &format!("/api/v1/downloads/{id}/{action}"), None)?;
    check(code, &v)
}

fn print_download(d: &serde_json::Value) {
    let total = d["total_bytes"].as_u64().unwrap_or(0);
    let done = d["downloaded_bytes"].as_u64().unwrap_or(0);
    let pct = if total > 0 { done as f64 / total as f64 * 100.0 } else { 0.0 };
    println!(
        "{}  {:<11} {:>6.1}%  {} / {}  {}  range={}  chunks={}{}",
        d["id"].as_str().unwrap_or("?"),
        d["state"].as_str().unwrap_or("?"),
        pct,
        multinet_core::util::format_bytes(done),
        if total > 0 { multinet_core::util::format_bytes(total) } else { "?".into() },
        multinet_core::util::format_rate(d["speed_bps"].as_f64().unwrap_or(0.0)),
        d["range_supported"].as_bool().unwrap_or(false),
        d["completed_chunks"].as_u64().unwrap_or(0),
        d["error"].as_str().map(|e| format!("  ERROR: {e}")).unwrap_or_default()
    );
    println!("    {}", d["target"].as_str().unwrap_or(""));
    let shares = d["per_path"].as_array().cloned().unwrap_or_default();
    if !shares.is_empty() {
        let sum: f64 = shares.iter().map(|s| s["single_stream_speed_bps"].as_f64().unwrap_or(0.0)).sum();
        for s in &shares {
            let bytes = s["rx_bytes"].as_u64().unwrap_or(0);
            let share = if done > 0 { bytes as f64 / done as f64 * 100.0 } else { 0.0 };
            println!(
                "    {:<22} {:>5.1}%  {:>12}  {:>12}  peak-single {:>12}  chunks={} errors={}",
                s["label"].as_str().unwrap_or("?"),
                share,
                multinet_core::util::format_bytes(bytes),
                multinet_core::util::format_rate(s["speed_bps"].as_f64().unwrap_or(0.0)),
                multinet_core::util::format_rate(s["single_stream_speed_bps"].as_f64().unwrap_or(0.0)),
                s["chunks_done"].as_u64().unwrap_or(0),
                s["errors"].as_u64().unwrap_or(0)
            );
        }
        println!(
            "    sum of single-connection speeds: {}   aggregate: {}",
            multinet_core::util::format_rate(sum),
            multinet_core::util::format_rate(d["speed_bps"].as_f64().unwrap_or(0.0))
        );
    }
}

fn start_daemon() -> Result<(), String> {
    if multinet_ipc::read_info().is_some() {
        println!("daemon already running");
        return Ok(());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let bin = exe.with_file_name("multinetd");
    let log_dir = multinet_core::config::Config::state_dir();
    std::fs::create_dir_all(&log_dir).map_err(|e| e.to_string())?;
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_dir.join("daemon.log"))
        .map_err(|e| e.to_string())?;
    let mut cmd = std::process::Command::new(bin);
    cmd.stdin(std::process::Stdio::null()).stdout(log.try_clone().map_err(|e| e.to_string())?).stderr(log);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd.spawn().map_err(|e| format!("cannot start multinetd: {e}"))?;
    for _ in 0..50 {
        std::thread::sleep(std::time::Duration::from_millis(100));
        if let Some(info) = multinet_ipc::read_info() {
            println!("daemon started (pid {}, port {})", info.pid, info.port);
            return Ok(());
        }
        if let Ok(Some(_)) = child.try_wait() {
            break;
        }
    }
    Err("daemon did not come up; check the log in the state directory".into())
}

fn stop_daemon() -> Result<(), String> {
    let client = multinet_ipc::Client::discover()?;
    let (code, _) = client.call("POST", "/api/v1/shutdown", None)?;
    if (200..300).contains(&code) {
        println!("daemon stopped");
        Ok(())
    } else {
        Err(format!("daemon answered HTTP {code}"))
    }
}

fn config_init() -> Result<(), String> {
    let path = multinet_core::config::Config::default_path();
    if path.exists() {
        println!("config already exists: {}", path.display());
        return Ok(());
    }
    let cfg = multinet_core::config::Config::default();
    let written = cfg.save(Some(&path)).map_err(|e| e.to_string())?;
    println!("wrote default configuration to {}", written.display());
    Ok(())
}

fn passwd() -> Result<(), String> {
    let path = multinet_core::config::Config::default_path();
    let mut cfg = multinet_core::config::Config::load(Some(&path)).map_err(|e| e.to_string())?.config;
    if cfg.proxy.username.trim().is_empty() {
        cfg.proxy.username = "multinet".into();
    }
    let file = cfg.proxy.password_file.clone().unwrap_or_else(|| "proxy-password".to_string());
    eprint!("proxy password: ");
    let mut pw = String::new();
    std::io::stdin().read_line(&mut pw).map_err(|e| e.to_string())?;
    let pw = pw.trim_end_matches(['\r', '\n']).to_string();
    if pw.is_empty() {
        return Err("empty password".into());
    }
    let store = multinet_core::secrets::SecretStore::open_default().map_err(|e| e.to_string())?;
    store.write(&file, &pw).map_err(|e| e.to_string())?;
    cfg.proxy.password_file = Some(file);
    cfg.save(Some(&path)).map_err(|e| e.to_string())?;
    println!("password stored (owner-only file); proxy user name is {:?}", cfg.proxy.username);
    Ok(())
}
