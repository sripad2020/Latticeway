use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hdrhistogram::Histogram;
use tokio::sync::watch;
use zt_client::queue::{consumer, Bridge, Producer};
use zt_core::config::{ClientConfig, ServerConfig};
use zt_journal::envelope::{unix_ns, Envelope};
use zt_server::queue::{c2s_reader, BackendWriter};
use zt_server::server::Server;
use zt_server::setup;
use zt_server::zt_common::enroll::Service;
use zt_server::zt_common::keys;

fn hist() -> Histogram<u64> {
    Histogram::new_with_bounds(1, 60_000_000_000, 3).unwrap()
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let durability = args.get(1).cloned().unwrap_or_else(|| "memory".into());
    let idle = args.get(2).cloned().unwrap_or_else(|| "balanced".into());
    let rates: Vec<u64> = args
        .get(3)
        .map(|s| s.split(',').filter_map(|r| r.parse().ok()).collect())
        .unwrap_or_else(|| vec![100, 1000, 10_000]);
    let secs: u64 = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(5);
    let bytes: usize = args.get(5).and_then(|s| s.parse().ok()).unwrap_or(400);
    let mut csv = match args.get(6).filter(|s| s.as_str() != "-") {
        Some(p) => Some(std::fs::OpenOptions::new().create(true).append(true).open(p)?),
        None => None,
    };

    let root = std::env::temp_dir().join(format!("lw-qbench-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let r = setup::init_server(&root.join("gateway"), "gw-bench", "127.0.0.1:0".parse()?, "127.0.0.1:1", true)?;
    let mut scfg = ServerConfig::load(&r.config_path)?;
    scfg.queue.enabled = true;
    scfg.queue.durability = durability.clone();
    scfg.queue.idle = idle.clone();
    std::fs::write(&r.config_path, scfg.to_toml()?)?;
    let c = zt_client::setup::init_client(&root.join("client"), "bench-01", true)?;
    let mut ccfg = ClientConfig::load(&c.config_path)?;
    ccfg.queue.durability = durability.clone();
    ccfg.queue.idle = idle.clone();
    std::fs::write(&c.config_path, ccfg.to_toml()?)?;
    let capsule = root.join("capsule.json");
    setup::approve(&r.config_path, &c.request_path, &[Service::Queue], &capsule)?;
    zt_client::setup::import_capsule(&c.config_path, &capsule)?;

    let scfg = ServerConfig::load(&r.config_path)?;
    let id = keys::load_identity(&scfg.resolve(&scfg.server.identity_file), &scfg.security)?;
    let server = Server::bind(scfg.clone(), id)?;
    let addr = server.local_addr()?;
    let (stop_gw, stop_rx) = watch::channel(false);
    let gw = tokio::spawn(server.run(stop_rx));

    // backend: answers each request; records the c2s leg (device send -> backend read)
    let done = Arc::new(AtomicBool::new(false));
    let c2s_leg = Arc::new(parking_lot::Mutex::new(hist()));
    let backend = {
        let (cfg, done, leg) = (scfg.clone(), done.clone(), c2s_leg.clone());
        std::thread::spawn(move || {
            let mut t = c2s_reader(&cfg, "bench").unwrap();
            t.set_verify(false);
            let mut bcfg = cfg.clone();
            if let Ok(d) = std::env::var("LW_BENCH_BACKEND_DURABILITY") {
                bcfg.queue.durability = d;
            }
            let mut w = BackendWriter::open(&bcfg).unwrap();
            let mut reply = Vec::new();
            while !done.load(Ordering::Relaxed) {
                match t.read().unwrap() {
                    Some(e) => {
                        let now = unix_ns();
                        let env = Envelope::decode(e.data).unwrap();
                        leg.lock().saturating_record(now.saturating_sub(env.meta.send_ts_ns).max(1));
                        reply.clear();
                        reply.extend_from_slice(env.payload);
                        let peer = env.peer.to_owned();
                        let corr = env.meta.correlation_id;
                        let ts = Instant::now();
                        w.send(&peer, 2, corr, &reply).unwrap();
                        let d = ts.elapsed();
                        if d > Duration::from_micros(200) && std::env::var_os("LW_BENCH_LEGS").is_some() {
                            eprintln!("        slow backend append: {d:?}");
                        }
                        t.commit();
                    }
                    None => std::hint::spin_loop(),
                }
            }
        })
    };

    let ccfg = ClientConfig::load(&c.config_path)?;
    let bridge = Bridge::open(&ccfg)?;
    let mut cc = ccfg.clone();
    cc.client.server_addr = Some(addr.to_string());
    let cid = keys::load_identity(&cc.resolve(&cc.client.identity_file), &cc.security)?;
    let client = Arc::new(zt_client::client::Client::connect(cc, Arc::new(cid)).await?);
    // heartbeats, as the client supervisor sends: the gateway drops silent devices
    let (hb_stop, hb_rx) = watch::channel(false);
    let _hb = client.spawn_heartbeats(hb_rx);
    let session = {
        let (b, c) = (bridge.clone(), client.clone());
        tokio::spawn(async move { b.session(&c).await })
    };
    let mut producer = Producer::open(&ccfg)?.with_bridge(&bridge);

    // application side: send times by correlation id; a spinning reader of s2c
    let max = 2_000_000usize;
    let sent_at: Arc<Vec<AtomicU64>> = Arc::new((0..max).map(|_| AtomicU64::new(0)).collect());
    let rtt = Arc::new(parking_lot::Mutex::new(hist()));
    let s2c_leg = Arc::new(parking_lot::Mutex::new(hist()));
    // s2c split: backend -> device bridge stored it, and stored -> application read
    let s2c_net = Arc::new(parking_lot::Mutex::new(hist()));
    let s2c_app = Arc::new(parking_lot::Mutex::new(hist()));
    let received = Arc::new(AtomicU64::new(0));
    let app_reader = {
        let (cfg, done, sent_at, rtt, leg, received) = (
            ccfg.clone(),
            done.clone(),
            sent_at.clone(),
            rtt.clone(),
            s2c_leg.clone(),
            received.clone(),
        );
        let (net, appl) = (s2c_net.clone(), s2c_app.clone());
        std::thread::spawn(move || {
            let mut t = consumer(&cfg, "bench").unwrap();
            t.set_verify(false);
            while !done.load(Ordering::Relaxed) {
                match t.read().unwrap() {
                    Some(e) => {
                        let now = unix_ns();
                        let env = Envelope::decode(e.data).unwrap();
                        let s = sent_at[env.meta.correlation_id as usize % max].load(Ordering::Relaxed);
                        rtt.lock().saturating_record(now.saturating_sub(s).max(1));
                        leg.lock().saturating_record(now.saturating_sub(env.meta.send_ts_ns).max(1));
                        net.lock()
                            .saturating_record(env.meta.recv_ts_ns.saturating_sub(env.meta.send_ts_ns).max(1));
                        appl.lock().saturating_record(now.saturating_sub(env.meta.recv_ts_ns).max(1));
                        received.fetch_add(1, Ordering::Relaxed);
                        t.commit();
                    }
                    None => std::hint::spin_loop(),
                }
            }
        })
    };

    let payload = vec![0x42u8; bytes];
    let mut corr = 0u64;
    let send = |producer: &mut Producer, corr: &mut u64| {
        sent_at[*corr as usize % max].store(unix_ns(), Ordering::Relaxed);
        producer.send(1, *corr, &payload).unwrap();
        *corr += 1;
    };
    // warm-up (connection, caches, page tables)
    for _ in 0..3000 {
        send(&mut producer, &mut corr);
        tokio::time::sleep(Duration::from_micros(200)).await;
    }
    let t0 = Instant::now();
    while received.load(Ordering::Relaxed) < corr {
        anyhow::ensure!(t0.elapsed() < Duration::from_secs(30), "warm-up responses missing");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    for h in [&rtt, &c2s_leg, &s2c_leg] {
        h.lock().reset();
    }

    println!("Latticeway queues, round trip device app -> gateway -> backend -> device app, {bytes}-byte messages, durability {durability}, idle {idle}, QUIC loopback");
    println!(
        "{:>7} {:>4} {:>7} {:>9} {:>9} {:>9} {:>9} {:>9} | {:>11} {:>11}",
        "rate/s", "sec", "msgs", "p50 us", "p90 us", "p99 us", "p99.9 us", "max us", "c2s p50 us", "s2c p50 us"
    );
    for &rate in &rates {
        let gap = Duration::from_nanos(1_000_000_000 / rate.max(1));
        for sec in 1..=secs {
            let start = Instant::now();
            let mut n = 0u32;
            while start.elapsed() < Duration::from_secs(1) {
                let due = start + gap * n;
                // pace: sleep for long gaps, spin the last stretch
                let now = Instant::now();
                if due > now + Duration::from_millis(2) {
                    tokio::time::sleep(due - now - Duration::from_millis(2)).await;
                }
                while Instant::now() < due {
                    std::hint::spin_loop();
                }
                send(&mut producer, &mut corr);
                n += 1;
            }
            let (r, a, b) = {
                let mut r = rtt.lock();
                let mut a = c2s_leg.lock();
                let mut b = s2c_leg.lock();
                let out = (r.clone(), a.clone(), b.clone());
                r.reset();
                a.reset();
                b.reset();
                out
            };
            if r.is_empty() {
                continue;
            }
            if std::env::var_os("LW_BENCH_LEGS").is_some() {
                let (mut n, mut ap) = (s2c_net.lock(), s2c_app.lock());
                eprintln!(
                    "        s2c split: backend -> device stored p50 {:.1} us p99 {:.1} | stored -> app p50 {:.1} us p99 {:.1}",
                    n.value_at_quantile(0.5) as f64 / 1000.0,
                    n.value_at_quantile(0.99) as f64 / 1000.0,
                    ap.value_at_quantile(0.5) as f64 / 1000.0,
                    ap.value_at_quantile(0.99) as f64 / 1000.0
                );
                n.reset();
                ap.reset();
            }
            let us = |v: u64| v as f64 / 1000.0;
            println!(
                "{rate:>7} {sec:>4} {:>7} {:>9.1} {:>9.1} {:>9.1} {:>9.1} {:>9.1} | {:>11.1} {:>11.1}",
                r.len(),
                us(r.value_at_quantile(0.5)),
                us(r.value_at_quantile(0.9)),
                us(r.value_at_quantile(0.99)),
                us(r.value_at_quantile(0.999)),
                us(r.max()),
                us(a.value_at_quantile(0.5)),
                us(b.value_at_quantile(0.5)),
            );
            if let Some(f) = csv.as_mut() {
                writeln!(
                    f,
                    "{durability},{idle},{rate},{sec},{},{:.1},{:.1},{:.1},{:.1},{:.1},{:.1},{:.1}",
                    r.len(),
                    us(r.value_at_quantile(0.5)),
                    us(r.value_at_quantile(0.9)),
                    us(r.value_at_quantile(0.99)),
                    us(r.value_at_quantile(0.999)),
                    us(r.max()),
                    us(a.value_at_quantile(0.5)),
                    us(b.value_at_quantile(0.5))
                )?;
            }
        }
    }
    let t0 = Instant::now();
    while received.load(Ordering::Relaxed) < corr && t0.elapsed() < Duration::from_secs(20) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    println!(
        "sent {corr}, received {}, bridge {}",
        received.load(Ordering::Relaxed),
        bridge.snapshot()
    );
    done.store(true, Ordering::Relaxed);
    let _ = backend.join();
    let _ = app_reader.join();
    let _ = hb_stop.send(true);
    client.shutdown().await;
    let _ = session.await;
    let _ = stop_gw.send(true);
    let _ = gw.await;
    let _ = std::fs::remove_dir_all(&root);
    Ok(())
}
