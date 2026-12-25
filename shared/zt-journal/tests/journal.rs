use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use zt_journal::{Appender, Durability, Error, Options, Tailer};

fn tmp(tag: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let d = std::env::temp_dir().join(format!("lwj-{tag}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn small() -> Options {
    Options {
        segment_bytes: 64 * 1024,
        durability: Durability::Memory,
        max_bytes: 0,
        max_age: None,
        pretouch: true,
    }
}

fn payload(i: u64) -> Vec<u8> {
    let len = 8 + (i as usize * 37) % 700;
    let mut v = vec![(i % 251) as u8; len];
    v[..8].copy_from_slice(&i.to_le_bytes());
    v
}

fn read_all(t: &mut Tailer) -> Vec<(u64, Vec<u8>)> {
    let mut out = Vec::new();
    while let Some(e) = t.read().unwrap() {
        out.push((e.index, e.data.to_vec()));
    }
    out
}

/// Offsets of the state words of every record in a segment file (test helper).
fn record_offsets(seg: &Path) -> (Vec<usize>, usize, Vec<u8>) {
    let b = std::fs::read(seg).unwrap();
    let mut off = 4096;
    let mut v = Vec::new();
    loop {
        let w = u32::from_le_bytes(b[off..off + 4].try_into().unwrap());
        if w == 0 || w == u32::MAX {
            return (v, off, b);
        }
        v.push(off);
        off += (16 + (w - 1) as usize + 7) & !7;
    }
}

fn segments(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "lwj"))
        .collect();
    v.sort();
    v
}

#[test]
fn append_read_roll_reopen_and_seek() {
    let dir = tmp("basic");
    let n = 5_000u64;
    {
        let mut a = Appender::open(&dir, small()).unwrap();
        assert_eq!(a.next_index(), 0);
        for i in 0..n {
            assert_eq!(a.append(&payload(i)).unwrap(), i);
        }
        assert_eq!(a.last().unwrap().0, n - 1);
    }
    assert!(segments(&dir).len() > 10, "rolled across many segments");
    let mut t = Tailer::open(&dir).unwrap();
    let all = read_all(&mut t);
    assert_eq!(all.len() as u64, n);
    for (i, (idx, data)) in all.iter().enumerate() {
        assert_eq!(*idx, i as u64);
        assert_eq!(*data, payload(i as u64));
    }
    // reopen continues the sequence; the tailer follows into new segments
    {
        let mut a = Appender::open(&dir, small()).unwrap();
        assert_eq!(a.next_index(), n);
        assert_eq!(a.last().unwrap(), (n - 1, payload(n - 1).as_slice()));
        for i in n..n + 500 {
            a.append(&payload(i)).unwrap();
        }
    }
    let more = read_all(&mut t);
    assert_eq!(more.first().unwrap().0, n);
    assert_eq!(more.len(), 500);
    for probe in [0u64, 1, 77, 2_500, 4_999, 5_000, 5_499] {
        let mut s = Tailer::open(&dir).unwrap();
        assert_eq!(s.seek(probe).unwrap(), probe);
        let e = s.read().unwrap().unwrap();
        assert_eq!((e.index, e.data), (probe, payload(probe).as_slice()));
    }
    let mut end = Tailer::open(&dir).unwrap();
    assert_eq!(end.to_end().unwrap(), n + 500);
    assert!(end.read().unwrap().is_none());
    let info = zt_journal::info(&dir).unwrap();
    assert_eq!((info.first_index, info.next_index), (0, n + 500));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn one_writer_and_named_tailers_resume() {
    let dir = tmp("named");
    let mut a = Appender::open(&dir, small()).unwrap();
    assert!(matches!(Appender::open(&dir, small()), Err(Error::Locked(_))));
    for i in 0..100 {
        a.append(&payload(i)).unwrap();
    }
    {
        let mut t = Tailer::named(&dir, "risk-engine").unwrap();
        assert!(matches!(Tailer::named(&dir, "risk-engine"), Err(Error::TailerInUse(_))));
        for _ in 0..40 {
            t.read().unwrap().unwrap();
        }
        t.commit();
        // read further without committing: those are read again after a restart
        for _ in 0..10 {
            t.read().unwrap().unwrap();
        }
    }
    let mut t = Tailer::named(&dir, "risk-engine").unwrap();
    assert_eq!(t.index(), 40);
    assert_eq!(read_all(&mut t).len(), 60);
    assert!(Tailer::named(&dir, "bad/name").is_err());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn torn_record_and_garbage_tail_are_discarded() {
    let dir = tmp("torn");
    {
        let mut a = Appender::open(&dir, small()).unwrap();
        for i in 0..20 {
            a.append(&payload(i)).unwrap();
        }
    }
    let seg = segments(&dir)[0].clone();
    let (offs, end, mut b) = record_offsets(&seg);
    assert_eq!(offs.len(), 20);
    // the last record's checksum is wrong (its payload never reached the disk)...
    let last = *offs.last().unwrap();
    b[last + 4] ^= 0xff;
    // ...and stray data of a later record landed beyond it
    for x in &mut b[end + 64..end + 200] {
        *x = 0xAB;
    }
    std::fs::write(&seg, &b).unwrap();
    {
        let mut a = Appender::open(&dir, small()).unwrap();
        assert_eq!(a.next_index(), 19, "torn record dropped");
        assert_eq!(a.append(b"after").unwrap(), 19);
        assert_eq!(a.append(b"after2").unwrap(), 20);
    }
    let mut t = Tailer::open(&dir).unwrap();
    let all = read_all(&mut t);
    assert_eq!(all.len(), 21);
    assert_eq!(all[19].1, b"after");
    assert_eq!(all[20].1, b"after2");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn crash_between_roll_steps_is_repaired() {
    let dir = tmp("roll");
    {
        let mut a = Appender::open(&dir, small()).unwrap();
        let mut i = 0;
        while segments(&dir).len() < 3 || i < 200 {
            a.append(&payload(i)).unwrap();
            i += 1;
        }
    }
    // remove the end marker of the first segment, as if the writer died
    // after starting segment 2 but before closing segment 1
    let seg1 = segments(&dir)[0].clone();
    let (_, end, mut b) = record_offsets(&seg1);
    assert_eq!(u32::from_le_bytes(b[end..end + 4].try_into().unwrap()), u32::MAX);
    // only meaningful for the segment right before the current one: do it
    // there, at the last started segment's predecessor
    let segs = segments(&dir);
    let started: Vec<&PathBuf> = segs
        .iter()
        .filter(|p| {
            let h = std::fs::read(p).unwrap();
            u64::from_le_bytes(h[24..32].try_into().unwrap()) != u64::MAX
        })
        .collect();
    let prev = started[started.len() - 2];
    let (_, pend, mut pb) = record_offsets(prev);
    pb[pend..pend + 4].copy_from_slice(&[0, 0, 0, 0]);
    std::fs::write(prev, &pb).unwrap();
    b.clear();
    let a = Appender::open(&dir, small()).unwrap();
    let n = a.next_index();
    drop(a);
    let mut t = Tailer::open(&dir).unwrap();
    assert_eq!(read_all(&mut t).len() as u64, n, "reader crosses the repaired boundary");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn concurrent_writer_and_reader_see_every_record_in_order() {
    let dir = tmp("conc");
    let mut a = Appender::open(
        &dir,
        Options {
            segment_bytes: 1 << 20,
            ..small()
        },
    )
    .unwrap();
    a.append(b"first").unwrap();
    let n = 300_000u64;
    let d2 = dir.clone();
    let reader = std::thread::spawn(move || {
        let mut t = Tailer::open(&d2).unwrap();
        let mut seen = 0u64;
        let t0 = Instant::now();
        while seen < n + 1 {
            assert!(t0.elapsed() < Duration::from_secs(60));
            match t.read().unwrap() {
                Some(e) => {
                    assert_eq!(e.index, seen);
                    if seen > 0 {
                        assert_eq!(e.data, payload(seen - 1).as_slice());
                    }
                    seen += 1;
                }
                None => std::hint::spin_loop(),
            }
        }
        seen
    });
    for i in 0..n {
        a.append(&payload(i)).unwrap();
    }
    assert_eq!(reader.join().unwrap(), n + 1);
    drop(a);
    std::fs::remove_dir_all(&dir).ok();
}

/// Disk durability under a steady writer: every record is readable as it
/// is written, becomes durable, and the journal reopens cleanly (the logs
/// are retired).
#[test]
fn disk_mode_under_load_reads_flushes_and_reopens() {
    let dir = tmp("seal");
    let opts = Options {
        durability: Durability::Disk,
        segment_bytes: 1 << 20,
        ..small()
    };
    let mut a = Appender::open(&dir, opts.clone()).unwrap();
    let n = 60_000u64;
    let d2 = dir.clone();
    let reader = std::thread::spawn(move || {
        let mut t = Tailer::open(&d2).unwrap();
        let mut seen = 0u64;
        let t0 = Instant::now();
        while seen < n {
            assert!(t0.elapsed() < Duration::from_secs(120));
            match t.read().unwrap() {
                Some(e) => {
                    assert_eq!((e.index, e.data), (seen, payload(seen).as_slice()));
                    seen += 1;
                }
                None => std::thread::yield_now(),
            }
        }
    });
    // a steady writer, so the flusher has to seal rather than wait for quiet
    for i in 0..n {
        a.append(&payload(i)).unwrap();
        if i % 64 == 0 {
            std::thread::sleep(Duration::from_micros(50));
        }
    }
    reader.join().unwrap();
    let t0 = Instant::now();
    while a.durable_index() < n {
        assert!(t0.elapsed() < Duration::from_secs(60), "durable {} of {n}", a.durable_index());
        std::thread::sleep(Duration::from_millis(1));
    }
    drop(a);
    let mut s = Tailer::open(&dir).unwrap();
    assert_eq!(s.seek(n / 2).unwrap(), n / 2);
    assert_eq!(s.read().unwrap().unwrap().data, payload(n / 2).as_slice());
    let a = Appender::open(&dir, opts).unwrap();
    assert_eq!(a.next_index(), n, "recovery walks over the skips");
    drop(a);
    std::fs::remove_dir_all(&dir).ok();
}

/// Power loss after records were reported durable: the segment lost its
/// last pages, the write-ahead log still has them; opening restores them.
#[test]
fn write_ahead_log_restores_durable_records_lost_from_the_segment() {
    let dir = tmp("wal");
    let opts = Options {
        durability: Durability::Disk,
        ..small()
    };
    let n = 1000u64;
    let backup = dir.with_extension("walcopy");
    {
        let mut a = Appender::open(&dir, opts.clone()).unwrap();
        for i in 0..n {
            a.append(&payload(i)).unwrap();
        }
        let t0 = Instant::now();
        while a.durable_index() < n {
            assert!(t0.elapsed() < Duration::from_secs(60), "durable {} of {n}", a.durable_index());
            std::thread::sleep(Duration::from_millis(1));
        }
        // the log of the segment being written, as it was at that moment
        let wals: Vec<PathBuf> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "wal"))
            .collect();
        assert!(!wals.is_empty(), "a write-ahead log exists while writing");
        std::fs::create_dir_all(&backup).unwrap();
        for w in &wals {
            std::fs::copy(w, backup.join(w.file_name().unwrap())).unwrap();
        }
    }
    // a clean close retires the logs
    assert!(!std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .any(|e| e.path().extension().is_some_and(|x| x == "wal")));
    // now pretend the last records never reached the disk...
    let last_seg = segments(&dir)
        .into_iter()
        .rev()
        .find(|p| {
            let h = std::fs::read(p).unwrap();
            u64::from_le_bytes(h[24..32].try_into().unwrap()) != u64::MAX
        })
        .unwrap();
    let (offs, _, mut b) = record_offsets(&last_seg);
    let cut = offs[offs.len() / 2];
    let lost = offs.len() - offs.len() / 2;
    for x in &mut b[cut..] {
        *x = 0;
    }
    std::fs::write(&last_seg, &b).unwrap();
    // ...but the log did (as it would, being synced before "durable")
    for e in std::fs::read_dir(&backup).unwrap().flatten() {
        std::fs::copy(e.path(), dir.join(e.file_name())).unwrap();
    }
    let a = Appender::open(&dir, opts).unwrap();
    assert_eq!(a.next_index(), n, "{lost} lost records restored from the log");
    drop(a);
    let mut t = Tailer::open(&dir).unwrap();
    let all = read_all(&mut t);
    assert_eq!(all.len() as u64, n);
    for (i, (idx, d)) in all.iter().enumerate() {
        assert_eq!((*idx, d.as_slice()), (i as u64, payload(i as u64).as_slice()));
    }
    std::fs::remove_dir_all(&dir).ok();
    std::fs::remove_dir_all(&backup).ok();
}

#[test]
fn disk_durability_group_commits_and_notifies() {
    let dir = tmp("disk");
    let a = Appender::open(
        &dir,
        Options {
            durability: Durability::Disk,
            ..small()
        },
    )
    .unwrap();
    let seen = Arc::new(AtomicU64::new(0));
    let s2 = seen.clone();
    a.on_durable(Arc::new(move |i| {
        s2.fetch_max(i, Ordering::Relaxed);
    }));
    let mut a = a;
    for i in 0..1000 {
        a.append(&payload(i)).unwrap();
    }
    let t0 = Instant::now();
    while a.durable_index() < 1000 {
        assert!(t0.elapsed() < Duration::from_secs(10), "flusher stalled at {}", a.durable_index());
        std::thread::sleep(Duration::from_millis(1));
    }
    let t0 = Instant::now();
    while seen.load(Ordering::Relaxed) < 1000 {
        assert!(t0.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(a.flush_error().is_none());
    drop(a);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn retention_removes_old_segments_and_readers_start_at_the_first_kept() {
    let dir = tmp("prune");
    let opts = Options {
        max_bytes: 6 * 64 * 1024,
        ..small()
    };
    let mut a = Appender::open(&dir, opts).unwrap();
    for i in 0..20_000 {
        a.append(&payload(i)).unwrap();
    }
    let t0 = Instant::now();
    while segments(&dir).len() > 9 {
        assert!(t0.elapsed() < Duration::from_secs(40), "retention never ran");
        // the background thread prunes every 30 s, or when it prepares a segment
        a.append(&payload(0)).unwrap();
        std::thread::sleep(Duration::from_millis(5));
    }
    // stop the writer (and its background pruning) before inspecting
    drop(a);
    let info = zt_journal::info(&dir).unwrap();
    assert!(info.first_index > 0);
    let mut t = Tailer::open(&dir).unwrap();
    assert_eq!(t.index(), info.first_index);
    assert!(matches!(t.seek(0), Err(Error::Pruned(0, _))));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn oversized_records_are_refused() {
    let dir = tmp("big");
    let mut a = Appender::open(&dir, small()).unwrap();
    let max = a.max_record();
    assert!(matches!(a.append(&vec![0u8; max + 1]), Err(Error::TooLarge(..))));
    assert_eq!(a.append(&vec![1u8; max]).unwrap(), 0);
    assert_eq!(a.append(b"").unwrap(), 1, "empty records are allowed");
    drop(a);
    let mut t = Tailer::open(&dir).unwrap();
    assert_eq!(t.read().unwrap().unwrap().data.len(), max);
    assert_eq!(t.read().unwrap().unwrap().data.len(), 0);
    std::fs::remove_dir_all(&dir).ok();
}

/// A second process writes; this one reads while it does.
#[test]
fn another_process_sees_records_as_they_are_written() {
    if let Ok(dir) = std::env::var("LWJ_CHILD_WRITER") {
        let mut a = Appender::open(&dir, small()).unwrap();
        for i in 0..50_000 {
            a.append(&payload(i)).unwrap();
        }
        return;
    }
    let dir = tmp("xproc");
    // create the journal so the reader can open it before the writer runs
    drop(Appender::open(&dir, small()).unwrap());
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "another_process_sees_records_as_they_are_written", "--nocapture"])
        .env("LWJ_CHILD_WRITER", &dir)
        .spawn()
        .unwrap();
    let mut t = Tailer::open(&dir).unwrap();
    let mut seen = 0u64;
    let t0 = Instant::now();
    while seen < 50_000 {
        assert!(t0.elapsed() < Duration::from_secs(60), "saw {seen}");
        match t.read().unwrap() {
            Some(e) => {
                assert_eq!(e.index, seen);
                assert_eq!(e.data, payload(seen).as_slice());
                seen += 1;
            }
            None => std::thread::yield_now(),
        }
    }
    assert!(child.wait().unwrap().success());
    std::fs::remove_dir_all(&dir).ok();
}

/// A reader sleeping on the doorbell is woken by an append at once, not
/// after its timeout, and uses no CPU meanwhile.
#[test]
fn doorbell_wakes_a_sleeping_reader() {
    let dir = tmp("bell");
    let mut a = Appender::open(&dir, small()).unwrap();
    let d2 = dir.clone();
    let reader = std::thread::spawn(move || {
        let mut t = Tailer::open(&d2).unwrap();
        let mut woke = Vec::new();
        for _ in 0..20 {
            let t0 = Instant::now();
            while t.read().unwrap().is_none() {
                t.wait(Duration::from_secs(5));
            }
            woke.push(t0.elapsed());
        }
        woke
    });
    for i in 0..20 {
        std::thread::sleep(Duration::from_millis(20));
        a.append(&payload(i)).unwrap();
    }
    let woke = reader.join().unwrap();
    let worst = woke.iter().skip(1).max().unwrap();
    assert!(
        *worst < Duration::from_millis(500),
        "woken by the append, not the 5 s timeout: {woke:?}"
    );
    drop(a);
    std::fs::remove_dir_all(&dir).ok();
}

/// Power loss right after a roll: the old segment is closed, the new
/// segment's header never reached the disk. Opening adopts the new segment.
#[test]
fn a_lost_header_after_a_roll_is_rebuilt() {
    let dir = tmp("hdr");
    let n;
    {
        let mut a = Appender::open(&dir, small()).unwrap();
        let mut i = 0;
        while segments(&dir).len() < 3 {
            a.append(&payload(i)).unwrap();
            i += 1;
        }
        // finish exactly at a roll: append until a new segment just started
        n = a.next_index();
    }
    // the newest started segment loses its header's first index
    let started: Vec<PathBuf> = segments(&dir)
        .into_iter()
        .filter(|p| u64::from_le_bytes(std::fs::read(p).unwrap()[24..32].try_into().unwrap()) != u64::MAX)
        .collect();
    let newest = started.last().unwrap().clone();
    // its records reached the disk, its header did not
    assert!(!record_offsets(&newest).0.is_empty());
    let mut b = std::fs::read(&newest).unwrap();
    b[24..32].copy_from_slice(&u64::MAX.to_le_bytes());
    std::fs::write(&newest, &b).unwrap();
    let mut a = Appender::open(&dir, small()).unwrap();
    assert_eq!(a.next_index(), n);
    a.append(b"after").unwrap();
    drop(a);
    let mut t = Tailer::open(&dir).unwrap();
    let all = read_all(&mut t);
    assert_eq!(all.len() as u64, n + 1);
    assert_eq!(all.last().unwrap().1, b"after");
    std::fs::remove_dir_all(&dir).ok();
}
