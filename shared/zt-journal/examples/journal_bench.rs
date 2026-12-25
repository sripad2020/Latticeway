//! Journal latency: append cost, and append -> tailer (another thread).
//!
//! cargo run --release -p zt-journal --example journal_bench -- [bytes=400] [count=2000000] [dir]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use hdrhistogram::Histogram;
use zt_journal::{Appender, Durability, Options, Tailer};

fn ns_now(t0: Instant) -> u64 {
    t0.elapsed().as_nanos() as u64
}

fn report(name: &str, h: &Histogram<u64>) {
    println!(
        "{name:<44} p50 {:>7} ns  p90 {:>7}  p99 {:>7}  p99.9 {:>8}  max {:>9}",
        h.value_at_quantile(0.5),
        h.value_at_quantile(0.9),
        h.value_at_quantile(0.99),
        h.value_at_quantile(0.999),
        h.max()
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let bytes: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(400);
    let count: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(2_000_000);
    let base = args
        .get(3)
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join(format!("lwj-bench-{}", std::process::id())));
    println!(
        "Latticeway journal, {bytes}-byte records, {count} records per run, {}",
        base.display()
    );

    for durability in [Durability::Memory, Durability::Disk] {
        let dir = base.join(format!("{durability:?}"));
        let _ = std::fs::remove_dir_all(&dir);
        let mut a = Appender::open(
            &dir,
            Options {
                durability,
                ..Options::default()
            },
        )
        .unwrap();
        let payload = vec![0x5au8; bytes];
        // warm-up
        for _ in 0..100_000 {
            a.append(&payload).unwrap();
        }
        let t0 = Instant::now();
        let mut h = Histogram::<u64>::new_with_bounds(1, 10_000_000_000, 3).unwrap();
        // LW_RATE=<records/s> paces the appends (default: as fast as possible)
        let gap = std::env::var("LW_RATE")
            .ok()
            .and_then(|r| r.parse::<u64>().ok())
            .map(|r| 1_000_000_000 / r.max(1));
        let start = Instant::now();
        let mut due = ns_now(t0);
        for _ in 0..count {
            if let Some(g) = gap {
                while ns_now(t0) < due {
                    std::hint::spin_loop();
                }
                due += g;
            }
            let s = ns_now(t0);
            let i = a.append(&payload).unwrap();
            let d = ns_now(t0) - s;
            h.saturating_record(d);
            if d > 5_000_000 && std::env::var_os("LW_SLOW").is_some() {
                eprintln!("  slow append #{i}: {:.1} ms at {:.2} s", d as f64 / 1e6, s as f64 / 1e9);
            }
        }
        let el = start.elapsed();
        report(&format!("append ({durability:?})"), &h);
        println!(
            "{:<44} {:.1} M records/s, {:.0} MB/s",
            "  throughput",
            count as f64 / el.as_secs_f64() / 1e6,
            count as f64 * bytes as f64 / el.as_secs_f64() / 1e6
        );
        if durability == Durability::Disk {
            let t = Instant::now();
            let target = a.next_index();
            while a.durable_index() < target {
                std::hint::spin_loop();
            }
            println!(
                "{:<44} {:?} after the last append",
                "  durable (group commit caught up)",
                t.elapsed()
            );
            // one at a time: append then wait until durable
            let mut hd = Histogram::<u64>::new_with_bounds(1, 10_000_000_000, 3).unwrap();
            for _ in 0..2000 {
                let s = ns_now(t0);
                let i = a.append(&payload).unwrap();
                while a.durable_index() <= i {
                    std::hint::spin_loop();
                }
                hd.saturating_record(ns_now(t0) - s);
            }
            report("  append -> durable on disk (one at a time)", &hd);
        }
        drop(a);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // one-way latency to a spinning tailer in another thread, paced at 1 record / 5 us
    let dir = base.join("pingpong");
    let _ = std::fs::remove_dir_all(&dir);
    let mut a = Appender::open(
        &dir,
        Options {
            durability: Durability::Memory,
            ..Options::default()
        },
    )
    .unwrap();
    a.append(b"start").unwrap();
    let t0 = Instant::now();
    let done = Arc::new(AtomicBool::new(false));
    let reader = {
        let (dir, done) = (dir.clone(), done.clone());
        std::thread::spawn(move || {
            let mut t = Tailer::open(&dir).unwrap();
            t.set_verify(false);
            let mut h = Histogram::<u64>::new_with_bounds(1, 10_000_000_000, 3).unwrap();
            let mut n = 0u64;
            while !done.load(Ordering::Relaxed) {
                if let Some(e) = t.read().unwrap() {
                    if e.data.len() >= 8 {
                        let sent = u64::from_le_bytes(e.data[..8].try_into().unwrap());
                        n += 1;
                        if n > 10_000 {
                            h.saturating_record(ns_now(t0).saturating_sub(sent).max(1));
                        }
                    }
                } else {
                    std::hint::spin_loop();
                }
            }
            h
        })
    };
    let mut payload = vec![0u8; bytes.max(8)];
    let n = 210_000u64;
    let gap = 5_000u64;
    let mut next = ns_now(t0);
    for _ in 0..n {
        while ns_now(t0) < next {
            std::hint::spin_loop();
        }
        next += gap;
        let s = ns_now(t0);
        payload[..8].copy_from_slice(&s.to_le_bytes());
        a.append(&payload).unwrap();
    }
    std::thread::sleep(std::time::Duration::from_millis(50));
    done.store(true, Ordering::Relaxed);
    let h = reader.join().unwrap();
    report("append -> tailer in another thread", &h);
    drop(a);
    let _ = std::fs::remove_dir_all(&base);
}
