use std::{sync::Arc, time::{Duration, Instant}};
use multinet_core::{config::Config, dial::PathClient, dns::DnsResolver, model::Path};
#[tokio::main]
async fn main() {
    let name = std::env::args().nth(1).unwrap();
    let url = std::env::args().nth(2).unwrap();
    let itf = multinet_core::platform::interfaces().unwrap().into_iter().find(|i| i.name == name).unwrap();
    let path = Path { id: "t".into(), label: name.clone(), interface: itf, enabled: true, exclusion: None, independence: Default::default(), uplink_group: String::new() };
    let dns = Arc::new(DnsResolver::new(Arc::new(Config::default())));
    let t = Instant::now();
    println!("resolve: {:?}", dns.resolve(&path, "ir.archive.ubuntu.com").await.map(|v| v.len()));
    println!("resolve took {:?}", t.elapsed());
    let client = PathClient::new(&path, dns, Duration::from_secs(6));
    let t = Instant::now();
    match client.request_stream(hyper::Method::GET, &url, &[("Range", "bytes=0-0")]).await {
        Ok(r) => println!("status={} content-range={:?} len={:?} ({:?})", r.status(), r.headers().get("content-range").and_then(|v| v.to_str().ok()), r.headers().get("content-length").and_then(|v| v.to_str().ok()), t.elapsed()),
        Err(e) => println!("ERR {e} after {:?}", t.elapsed()),
    }
}
