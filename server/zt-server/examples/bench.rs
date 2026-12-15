//! Loopback benchmark: connection setup, round-trip latency, file throughput.
//!
//! cargo run --release -p zt-node --example bench -- [pings] [file_mib]

use std::time::{Duration, Instant};

use tokio::sync::watch;
use zt_client::client::Client;
use zt_core::config::{ClientConfig, ServerConfig};
use zt_server::server::Server;
use zt_server::setup;
use zt_server::zt_common::enroll::Service;
use zt_server::zt_common::keys;

fn pct(sorted: &[Duration], p: f64) -> f64 {
    let i = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[i].as_secs_f64() * 1000.0
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let pings: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(2000);
    let mib: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(256);
    let frame_kib: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(0);

    let r: [u8; 6] = zt_core::crypto::random()?;
    let root = std::env::temp_dir().join(format!("zt-bench-{}", hex::encode(r)));
    let s = setup::init_server(&root.join("gw"), "gw-bench", "127.0.0.1:0".parse()?, "127.0.0.1:1", true)?;
    let mut cfg = ServerConfig::load(&s.config_path)?;
    cfg.ztop.max_file_size = (mib as u64 + 1) << 20;
    if frame_kib > 0 {
        cfg.limits.max_frame_payload = frame_kib << 10;
    }
    std::fs::write(&s.config_path, cfg.to_toml()?)?;
    let c = zt_client::setup::init_client(&root.join("client"), "bench", true)?;
    let cap = root.join("capsule.json");
    setup::approve(&s.config_path, &c.request_path, &[Service::Ztop], &cap)?;
    zt_client::setup::import_capsule(&c.config_path, &cap)?;

    let cfg = ServerConfig::load(&s.config_path)?;
    let id = keys::load_identity(&cfg.resolve(&cfg.server.identity_file), &cfg.security)?;
    let server = Server::bind(cfg, id)?;
    let addr = server.local_addr()?;
    let (stop, rx) = watch::channel(false);
    let h = tokio::spawn(server.run(rx));

    let mk = || -> anyhow::Result<(ClientConfig, zt_core::identity::IdentityKeyPair)> {
        let mut cc = ClientConfig::load(&c.config_path)?;
        cc.client.server_addr = Some(addr.to_string());
        if frame_kib > 0 {
            cc.limits.max_frame_payload = frame_kib << 10;
        }
        let id = keys::load_identity(&cc.resolve(&cc.client.identity_file), &cc.security)?;
        Ok((cc, id))
    };

    // Connection setup: QUIC + X25519MLKEM768 TLS + SGCP (X25519+ML-KEM-1024, Ed25519+ML-DSA-87).
    let mut setups = Vec::new();
    for _ in 0..20 {
        let (cc, id) = mk()?;
        let t = Instant::now();
        let cl = Client::connect(cc, std::sync::Arc::new(id)).await?;
        setups.push(t.elapsed());
        cl.close().await;
    }
    setups.sort();

    let (cc, id) = mk()?;
    let client = Client::connect(cc, std::sync::Arc::new(id)).await?;
    for _ in 0..50 {
        client.ping().await?; // warm-up
    }
    let mut rtts = Vec::with_capacity(pings);
    for _ in 0..pings {
        rtts.push(client.ping().await?.rtt);
    }
    rtts.sort();

    let file = root.join("payload.bin");
    {
        let block: Vec<u8> = (0..1 << 20).map(|i: u32| (i % 251) as u8).collect();
        let mut data = Vec::with_capacity(mib << 20);
        for _ in 0..mib {
            data.extend_from_slice(&block);
        }
        std::fs::write(&file, data)?;
    }
    let t = Instant::now();
    let receipt = client.send_file(&file, None).await?;
    let secs = t.elapsed().as_secs_f64();
    anyhow::ensure!(receipt.accepted, "transfer rejected: {}", receipt.message);

    client.close().await;
    stop.send(true)?;
    h.await??;
    std::fs::remove_dir_all(&root).ok();

    println!("Connection setup (QUIC + PQ TLS + PQ SGCP), {} runs:", setups.len());
    println!("  p50 {:>8.2} ms   p99 {:>8.2} ms", pct(&setups, 0.5), pct(&setups, 0.99));
    println!("Request round trip (ZTSL frame each way), {} runs:", rtts.len());
    println!(
        "  p50 {:>8.3} ms   p99 {:>8.3} ms   max {:>8.3} ms",
        pct(&rtts, 0.5),
        pct(&rtts, 0.99),
        rtts.last().unwrap().as_secs_f64() * 1000.0
    );
    let frame = if frame_kib > 0 { frame_kib } else { 64 };
    println!("File transfer ({mib} MiB, {frame} KiB frames, Merkle-verified, signed receipt):");
    println!(
        "  {:.2} s   {:.0} MiB/s   {:.2} Gbit/s",
        secs,
        mib as f64 / secs,
        mib as f64 * 8.0 * 1.048576 / 1000.0 / secs
    );
    Ok(())
}
