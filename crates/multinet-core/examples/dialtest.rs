//! Manual probe of one interface: pin, connect, resolve and fetch through it.
use std::{sync::Arc, time::Duration};

use multinet_core::{config::Config, dial::PathClient, dns::DnsResolver, model::Path};

#[tokio::main]
async fn main() {
    let name = std::env::args().nth(1).expect("interface name");
    let itf = multinet_core::platform::interfaces().unwrap().into_iter().find(|i| i.name == name).expect("interface");
    let path = Path {
        id: "test".into(),
        label: name.clone(),
        interface: itf,
        enabled: true,
        exclusion: None,
        independence: Default::default(),
        uplink_group: String::new(),
    };
    println!("caps: {:?}", multinet_core::platform::capabilities().summary);
    for target in ["8.8.8.8:443", "9.9.9.9:443", "1.1.1.1:443"] {
        let t = std::time::Instant::now();
        let r = multinet_core::dial::connect_tcp(&path, target.parse().unwrap(), Duration::from_secs(4)).await;
        println!("connect_tcp {target}: {} ({:?})", match &r { Ok(_) => "OK".to_string(), Err(e) => format!("ERR {e}") }, t.elapsed());
    }
    let cfg = Arc::new(Config::default());
    let dns = Arc::new(DnsResolver::new(cfg));
    println!("dns: {:?}", dns.resolve(&path, "checkip.amazonaws.com").await);
    let client = PathClient::new(&path, dns, Duration::from_secs(6));
    let t = std::time::Instant::now();
    let r = client.get("http://checkip.amazonaws.com/", &[], 1024).await;
    println!("http: {:?} ({:?})", r.map(|(s, _, b)| (s, String::from_utf8_lossy(&b).to_string())), t.elapsed());
}
