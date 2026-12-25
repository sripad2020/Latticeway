//! Latency of the gateway's Aeron event stream, per one-second interval.
//!
//! Path measured: `AeronOut::publish` (the audit sink) -> bounded queue ->
//! publisher thread -> media driver A -> UDP -> media driver B -> subscriber
//! (two drivers, as when the subscriber is on another host).
//!
//! cargo run --release -p zt-server --features aeron --example aeron_bench -- \
//!     <aeronmd> [balanced|low_latency] [rates=1000,10000,50000] [seconds=5] [bytes=400] [csv|-] [udp2|udp1|ipc]
//!
//! Topologies: udp2 = UDP between two drivers (subscriber on another host),
//! udp1 = UDP through one shared driver, ipc = aeron:ipc on one driver
//! (subscriber on the gateway host).

#[cfg(not(feature = "aeron"))]
fn main() {
    eprintln!("build with --features aeron");
}

#[cfg(feature = "aeron")]
fn main() -> anyhow::Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use zt_server::aeron_out::{frame::Kind, unix_ns, AeronOut, ManagedDriver, SeqTracker, Settings, Subscriber};

    let args: Vec<String> = std::env::args().collect();
    let exe = std::path::PathBuf::from(
        args.get(1)
            .ok_or_else(|| anyhow::anyhow!("usage: aeron_bench <aeronmd> [profile] [rates] [seconds] [bytes] [csv]"))?,
    );
    let profile = args.get(2).cloned().unwrap_or_else(|| "balanced".into());
    let low = profile == "low_latency";
    let rates: Vec<u64> = args
        .get(3)
        .map(|s| s.split(',').filter_map(|r| r.parse().ok()).collect())
        .unwrap_or_else(|| vec![1000, 10_000, 50_000]);
    let secs: u64 = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(5);
    let bytes: usize = args.get(5).and_then(|s| s.parse().ok()).unwrap_or(400);
    let mut csv = match args.get(6).filter(|p| p.as_str() != "-") {
        Some(p) => Some(std::fs::OpenOptions::new().create(true).append(true).open(p)?),
        None => None,
    };
    let topology = args.get(7).cloned().unwrap_or_else(|| "udp2".into());

    let root = std::env::temp_dir().join(format!("lw-bench-{}", std::process::id()));
    let port = std::net::UdpSocket::bind("127.0.0.1:0")?.local_addr()?.port();
    let channel = if topology == "ipc" {
        "aeron:ipc".to_string()
    } else {
        format!("aeron:udp?endpoint=127.0.0.1:{port}")
    };
    let gw_dir = root.join("gw-aeron");
    let settings = Settings {
        channel: channel.clone(),
        stream_id: 1001,
        managed: Some((exe.clone(), gw_dir.clone())),
        external_dir: None,
        low_latency: low,
        pending_capacity: 1_000_000,
        offer_retry: Duration::from_micros(200),
        stats_interval: Duration::from_secs(3600),
        heartbeat: Duration::from_secs(1),
        replay_window: Duration::from_secs(2),
        admin_log: None,
        epoch_ms: zt_core::now_millis(),
    };
    let out = AeronOut::start_with(settings, 1 << 20, false)?;

    // subscriber thread, its own driver
    let done = Arc::new(AtomicBool::new(false));
    let (row_tx, row_rx) = std::sync::mpsc::channel::<(u64, u64, u64, u64, u64, u64, u64)>();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let sub_thread = {
        let (done, exe, dir, channel, topology) = (done.clone(), exe.clone(), root.join("sub-aeron"), channel.clone(), topology.clone());
        std::thread::spawn(move || -> anyhow::Result<()> {
            let mut sub = if topology == "udp2" {
                let d = ManagedDriver::start(&exe, &dir, low)?;
                Subscriber::connect(None, &channel, 1001, Some(d))?
            } else {
                // the gateway's driver (its publisher starts it)
                Subscriber::connect(Some(&gw_dir), &channel, 1001, None)?
            };
            let _ = ready_tx.send(());
            let mut h = hdrhistogram::Histogram::<u64>::new_with_bounds(1, 60_000_000_000, 3)?;
            let mut leg = h.clone();
            let mut t = SeqTracker::default();
            let mut next = Instant::now() + Duration::from_secs(1);
            let mut idle = 0u32;
            while !done.load(Ordering::Relaxed) {
                let n = sub.poll(
                    |hd, _| {
                        if t.observe(hd).is_some() && hd.kind != Kind::Heartbeat {
                            let now = unix_ns();
                            h.saturating_record(now.saturating_sub(hd.enqueue_ns).max(1));
                            leg.saturating_record(now.saturating_sub(hd.publish_ns).max(1));
                        }
                    },
                    256,
                )?;
                if Instant::now() >= next {
                    next += Duration::from_secs(1);
                    if !h.is_empty() {
                        let _ = row_tx.send((
                            h.len(),
                            h.value_at_quantile(0.5),
                            h.value_at_quantile(0.9),
                            h.value_at_quantile(0.99),
                            h.value_at_quantile(0.999),
                            h.max(),
                            t.missing,
                        ));
                        if std::env::var_os("LW_BENCH_LEGS").is_some() {
                            eprintln!(
                                "      legs: queue->offer p50 {:.1} us | offer->subscriber p50 {:.1} us p99 {:.1} us",
                                (h.value_at_quantile(0.5).saturating_sub(leg.value_at_quantile(0.5))) as f64 / 1000.0,
                                leg.value_at_quantile(0.5) as f64 / 1000.0,
                                leg.value_at_quantile(0.99) as f64 / 1000.0
                            );
                        }
                    }
                    h.reset();
                    leg.reset();
                }
                if n == 0 {
                    idle += 1;
                    if low || idle < 200 {
                        std::hint::spin_loop();
                    } else {
                        std::thread::yield_now();
                    }
                } else {
                    idle = 0;
                }
            }
            Ok(())
        })
    };
    if ready_rx.recv_timeout(Duration::from_secs(20)).is_err() {
        return match sub_thread.join() {
            Ok(Err(e)) => Err(e.context("subscriber")),
            _ => Err(anyhow::anyhow!("subscriber did not start")),
        };
    }
    let t0 = Instant::now();
    while !out.stats().subscriber_connected.load(Ordering::Relaxed) {
        anyhow::ensure!(t0.elapsed() < Duration::from_secs(20), "publisher never connected");
        out.publish(Kind::Gateway, b"{\"event\":\"warmup\"}");
        std::thread::sleep(Duration::from_millis(20));
    }
    let payload = {
        let mut p = b"{\"seq\":0,\"time_ms\":0,\"event\":\"session_open\",\"data\":{\"peer_id\":\"".to_vec();
        p.resize(bytes.saturating_sub(2), b'x');
        p.extend_from_slice(b"\"}");
        p
    };
    // warm-up: fill caches, fault in pages
    for _ in 0..20_000 {
        out.publish(Kind::Gateway, &payload);
    }
    std::thread::sleep(Duration::from_millis(1500));
    while row_rx.try_recv().is_ok() {}

    println!(
        "Latticeway Aeron event stream: enqueue -> subscriber, {bytes}-byte events, topology {topology} ({channel}), profile {profile}"
    );
    println!(
        "{:>8} {:>4} {:>8} {:>9} {:>9} {:>9} {:>9} {:>9} {:>8}",
        "rate/s", "sec", "events", "p50 us", "p90 us", "p99 us", "p99.9 us", "max us", "missing"
    );
    for &rate in &rates {
        let start = Instant::now();
        let period = Duration::from_nanos(1_000_000_000 / rate.max(1));
        let mut sent = 0u64;
        let end = start + Duration::from_secs(secs);
        while Instant::now() < end {
            let due = start + period * (sent as u32);
            while Instant::now() < due {
                std::hint::spin_loop();
            }
            out.publish(Kind::Gateway, &payload);
            sent += 1;
        }
        std::thread::sleep(Duration::from_millis(1100));
        let mut i = 0;
        while let Ok((n, p50, p90, p99, p999, max, miss)) = row_rx.try_recv() {
            i += 1;
            let us = |v: u64| v as f64 / 1000.0;
            println!(
                "{rate:>8} {i:>4} {n:>8} {:>9.1} {:>9.1} {:>9.1} {:>9.1} {:>9.1} {miss:>8}",
                us(p50),
                us(p90),
                us(p99),
                us(p999),
                us(max)
            );
            if let Some(f) = csv.as_mut() {
                writeln!(
                    f,
                    "{profile},{topology},{rate},{i},{n},{:.1},{:.1},{:.1},{:.1},{:.1},{miss}",
                    us(p50),
                    us(p90),
                    us(p99),
                    us(p999),
                    us(max)
                )?;
            }
        }
    }
    let s = out.snapshot();
    println!(
        "publisher: published {} dropped_queue_full {} backpressure_retries {} replayed {}",
        s["published"], s["dropped_queue_full"], s["backpressure_retries"], s["replayed"]
    );
    done.store(true, Ordering::Relaxed);
    let _ = sub_thread.join();
    out.shutdown(Duration::from_millis(200));
    std::fs::remove_dir_all(&root).ok();
    Ok(())
}
