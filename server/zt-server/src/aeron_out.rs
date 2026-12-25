//! Aeron UDP event stream: the gateway's audit records, published in order to
//! subscribers behind the gateway (SIEM forwarders, fraud engines, risk and
//! monitoring systems) with microsecond hand-off.
//!
//! Design:
//! * The audit log calls a sink with each record exactly as written (one JSON
//!   line). The sink only `try_send`s into a bounded queue: the gateway never
//!   waits for Aeron, and a full queue is counted, never blocking.
//! * One publisher thread owns the Aeron client. It numbers events (`seq`,
//!   contiguous per gateway run, identified by `epoch_ms`), keeps a bounded
//!   pending queue while no subscriber is connected or the link is
//!   back-pressured, and flushes it in order once it can.
//! * The media driver (`aeronmd`) is either supervised by the gateway (a child
//!   process in a Windows job object, so it never outlives the gateway, and
//!   restarted with back-off if it exits) or an existing driver.
//! * Every frame is `LWEV` header + payload. Payloads are the audit lines
//!   themselves, so a subscriber holding the audit key can verify the HMAC
//!   chain; heartbeats every second carry the next sequence number, so a
//!   subscriber detects loss and silence.
//!
//! Aeron is not encrypted: run it on a protected VLAN or under IPsec. The
//! stream carries only what the audit log holds (no keys or file contents).

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use serde_json::{json, Value};
use zt_core::config::ServerConfig;

use crate::audit::AuditLog;

/// The wire format of one event.
pub mod frame {
    pub const MAGIC: [u8; 4] = *b"LWEV";
    pub const VERSION: u16 = 1;
    /// magic 4, version 2, kind 2, epoch_ms 8, seq 8, enqueue_ns 8,
    /// publish_ns 8, len 4, flags 4. All integers little-endian.
    pub const HEADER_LEN: usize = 48;
    /// The event is sent again after a link failure; a subscriber that has
    /// it already (same epoch and seq) drops it.
    pub const FLAG_REPLAY: u32 = 1;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Kind {
        /// A record of the gateway's audit.log.
        Gateway = 1,
        /// A record of admin-audit.log (approvals, revocations, notices...).
        Admin = 2,
        /// Liveness; `seq` is the next event number, `len` is 0.
        Heartbeat = 3,
        /// Queue: a device message stored in the gateway's c2s journal.
        /// Payload: u64 c2s index (little-endian), then the envelope.
        QueueC2s = 4,
        /// Queue: a message for a device, from a backend. Payload: the
        /// envelope (`peer` = device, `origin_journal`/`origin_index` = the
        /// backend's source id and sequence number, for de-duplication).
        QueueS2c = 5,
    }

    impl Kind {
        pub fn from_u16(v: u16) -> Option<Self> {
            match v {
                1 => Some(Self::Gateway),
                2 => Some(Self::Admin),
                3 => Some(Self::Heartbeat),
                4 => Some(Self::QueueC2s),
                5 => Some(Self::QueueS2c),
                _ => None,
            }
        }

        pub fn name(self) -> &'static str {
            match self {
                Self::Gateway => "gateway",
                Self::Admin => "admin",
                Self::Heartbeat => "heartbeat",
                Self::QueueC2s => "queue_c2s",
                Self::QueueS2c => "queue_s2c",
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Header {
        pub kind: Kind,
        /// The publishing gateway run (its start time); `seq` restarts at 0
        /// with each new epoch.
        pub epoch_ms: u64,
        pub seq: u64,
        /// When the event entered the gateway's queue (unix ns).
        pub enqueue_ns: u64,
        /// When it was handed to Aeron (unix ns).
        pub publish_ns: u64,
        pub len: u32,
        pub flags: u32,
    }

    impl Header {
        pub fn encode(&self) -> [u8; HEADER_LEN] {
            let mut b = [0u8; HEADER_LEN];
            b[0..4].copy_from_slice(&MAGIC);
            b[4..6].copy_from_slice(&VERSION.to_le_bytes());
            b[6..8].copy_from_slice(&(self.kind as u16).to_le_bytes());
            b[8..16].copy_from_slice(&self.epoch_ms.to_le_bytes());
            b[16..24].copy_from_slice(&self.seq.to_le_bytes());
            b[24..32].copy_from_slice(&self.enqueue_ns.to_le_bytes());
            b[32..40].copy_from_slice(&self.publish_ns.to_le_bytes());
            b[40..44].copy_from_slice(&self.len.to_le_bytes());
            b[44..48].copy_from_slice(&self.flags.to_le_bytes());
            b
        }

        /// Parses one complete message; `None` if it is not a valid frame.
        pub fn decode(msg: &[u8]) -> Option<(Header, &[u8])> {
            if msg.len() < HEADER_LEN || msg[0..4] != MAGIC {
                return None;
            }
            let u16_at = |i: usize| u16::from_le_bytes([msg[i], msg[i + 1]]);
            let u64_at = |i: usize| {
                let mut a = [0u8; 8];
                a.copy_from_slice(&msg[i..i + 8]);
                u64::from_le_bytes(a)
            };
            if u16_at(4) != VERSION {
                return None;
            }
            let kind = Kind::from_u16(u16_at(6))?;
            let len = u32::from_le_bytes([msg[40], msg[41], msg[42], msg[43]]);
            let body = &msg[HEADER_LEN..];
            if body.len() != len as usize {
                return None;
            }
            Some((
                Header {
                    kind,
                    epoch_ms: u64_at(8),
                    seq: u64_at(16),
                    enqueue_ns: u64_at(24),
                    publish_ns: u64_at(32),
                    len,
                    flags: u32::from_le_bytes([msg[44], msg[45], msg[46], msg[47]]),
                },
                body,
            ))
        }
    }
}

use frame::Kind;

/// Wall-clock nanoseconds since the Unix epoch (precise system time on Windows).
pub fn unix_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// Counters shared by the publisher thread, `/metrics` and the status file.
#[derive(Debug, Default)]
pub struct Stats {
    pub enqueued: AtomicU64,
    pub published: AtomicU64,
    pub heartbeats: AtomicU64,
    pub dropped_queue_full: AtomicU64,
    pub dropped_pending_overflow: AtomicU64,
    pub dropped_too_large: AtomicU64,
    pub backpressure_retries: AtomicU64,
    /// Events sent again after a link failure (at-least-once delivery).
    pub replayed: AtomicU64,
    pub link_starts: AtomicU64,
    pub link_failures: AtomicU64,
    pub driver_starts: AtomicU64,
    /// Process id of the managed media driver (0 = none).
    pub driver_pid: AtomicU64,
    pub pending: AtomicU64,
    /// Client and publication ready.
    pub link_up: AtomicBool,
    /// At least one subscriber is connected.
    pub subscriber_connected: AtomicBool,
    /// Enqueue-to-Aeron latency of the last stats interval (ns).
    pub interval_count: AtomicU64,
    pub lat_p50_ns: AtomicU64,
    pub lat_p90_ns: AtomicU64,
    pub lat_p99_ns: AtomicU64,
    pub lat_p999_ns: AtomicU64,
    pub lat_max_ns: AtomicU64,
}

impl Stats {
    fn add(c: &AtomicU64, n: u64) {
        c.fetch_add(n, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> Value {
        let g = |c: &AtomicU64| c.load(Ordering::Relaxed);
        json!({
            "link_up": self.link_up.load(Ordering::Relaxed),
            "subscriber_connected": self.subscriber_connected.load(Ordering::Relaxed),
            "enqueued": g(&self.enqueued),
            "published": g(&self.published),
            "heartbeats": g(&self.heartbeats),
            "pending": g(&self.pending),
            "dropped_queue_full": g(&self.dropped_queue_full),
            "dropped_pending_overflow": g(&self.dropped_pending_overflow),
            "dropped_too_large": g(&self.dropped_too_large),
            "backpressure_retries": g(&self.backpressure_retries),
            "replayed": g(&self.replayed),
            "link_starts": g(&self.link_starts),
            "link_failures": g(&self.link_failures),
            "driver_starts": g(&self.driver_starts),
            "driver_pid": g(&self.driver_pid),
            "latency_us": {
                "interval_count": g(&self.interval_count),
                "p50": g(&self.lat_p50_ns) as f64 / 1000.0,
                "p90": g(&self.lat_p90_ns) as f64 / 1000.0,
                "p99": g(&self.lat_p99_ns) as f64 / 1000.0,
                "p99_9": g(&self.lat_p999_ns) as f64 / 1000.0,
                "max": g(&self.lat_max_ns) as f64 / 1000.0,
            },
        })
    }
}

#[cfg_attr(not(feature = "aeron"), allow(dead_code))]
struct Event {
    kind: Kind,
    enqueue_ns: u64,
    payload: Vec<u8>,
}

/// Everything the publisher thread needs, resolved from the configuration.
#[derive(Debug, Clone)]
pub struct Settings {
    pub channel: String,
    pub stream_id: i32,
    /// Supervised driver: executable and directory.
    pub managed: Option<(PathBuf, PathBuf)>,
    /// Existing driver's directory (None = Aeron's default).
    pub external_dir: Option<PathBuf>,
    pub low_latency: bool,
    pub pending_capacity: usize,
    pub offer_retry: Duration,
    pub stats_interval: Duration,
    pub heartbeat: Duration,
    /// Published events kept for re-sending if the link fails: an offer only
    /// puts an event in the driver's buffer, so events offered just before a
    /// driver dies may never have left the host.
    pub replay_window: Duration,
    /// admin-audit.log, when "admin" events are published.
    pub admin_log: Option<PathBuf>,
    pub epoch_ms: u64,
}

impl Settings {
    pub fn from_config(cfg: &ServerConfig) -> anyhow::Result<Self> {
        let a = &cfg.aeron;
        let managed = if a.managed_driver {
            let exe = if a.driver_path.as_os_str().is_empty() {
                let me = std::env::current_exe()?;
                me.with_file_name(if cfg!(windows) { "aeronmd.exe" } else { "aeronmd" })
            } else {
                cfg.resolve(&a.driver_path)
            };
            let dir = if a.aeron_dir.as_os_str().is_empty() {
                cfg.resolve(Path::new("aeron"))
            } else {
                cfg.resolve(&a.aeron_dir)
            };
            Some((exe, dir))
        } else {
            None
        };
        let external_dir = (!a.managed_driver && !a.aeron_dir.as_os_str().is_empty()).then(|| cfg.resolve(&a.aeron_dir));
        let log = cfg.resolve(&cfg.server.audit_log);
        Ok(Self {
            channel: a.channel.clone(),
            stream_id: a.stream_id,
            managed,
            external_dir,
            low_latency: a.idle == "low_latency",
            pending_capacity: a.pending_capacity,
            offer_retry: Duration::from_micros(a.offer_retry_us),
            stats_interval: Duration::from_secs(a.stats_interval_secs),
            heartbeat: Duration::from_secs(1),
            // a managed driver's exit is seen at once; an external driver's
            // loss only after the client's driver timeout (10 s)
            replay_window: if a.managed_driver {
                Duration::from_secs(2)
            } else {
                Duration::from_secs(12)
            },
            admin_log: a.events.iter().any(|e| e == "admin").then(|| crate::audit::admin_log_path(&log)),
            epoch_ms: zt_core::now_millis(),
        })
    }
}

impl Settings {
    /// The queue's fan-out stream (`[queue] aeron_publish`): same media
    /// driver as the event stream (shared when that runs, else its own).
    pub fn for_queue(cfg: &ServerConfig) -> anyhow::Result<Self> {
        let base = Self::from_config(cfg)?;
        let shared = cfg.aeron.enabled;
        Ok(Self {
            channel: cfg.queue.aeron_channel.clone(),
            stream_id: cfg.queue.aeron_stream_id,
            managed: if shared { None } else { base.managed.clone() },
            external_dir: if shared {
                base.managed.as_ref().map(|(_, d)| d.clone()).or(base.external_dir.clone())
            } else {
                base.external_dir.clone()
            },
            low_latency: base.low_latency || cfg.queue.idle == "low_latency",
            admin_log: None,
            ..base
        })
    }

    /// Directory of the driver this stream uses (managed or external).
    pub fn driver_dir(&self) -> Option<PathBuf> {
        self.managed.as_ref().map(|(_, d)| d.clone()).or(self.external_dir.clone())
    }
}

/// Checks that the stream can start: built with Aeron, driver present.
pub fn preflight(cfg: &ServerConfig) -> anyhow::Result<()> {
    if !cfg.aeron.enabled {
        return Ok(());
    }
    if !cfg!(feature = "aeron") {
        anyhow::bail!("[aeron] is enabled but this lwgateway was built without Aeron support (cargo feature \"aeron\")");
    }
    let s = Settings::from_config(cfg)?;
    if let Some((exe, _)) = &s.managed {
        if !exe.is_file() {
            anyhow::bail!(
                "Aeron media driver not found at {} (ship aeronmd with lwgateway, or set aeron.driver_path)",
                exe.display()
            );
        }
    }
    Ok(())
}

/// The gateway's Aeron publisher.
pub struct AeronOut {
    tx: SyncSender<Event>,
    stats: Arc<Stats>,
    stop: Arc<AtomicBool>,
    /// Unix ns by which a stopping publisher gives up flushing.
    stop_deadline_ns: Arc<AtomicU64>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    publish_gateway: bool,
}

impl std::fmt::Debug for AeronOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AeronOut").finish_non_exhaustive()
    }
}

impl AeronOut {
    /// Starts the publisher thread. The link to the driver comes up in the
    /// background; events queue until it does.
    pub fn start(cfg: &ServerConfig) -> anyhow::Result<Arc<Self>> {
        preflight(cfg)?;
        let settings = Settings::from_config(cfg)?;
        Self::start_with(settings, cfg.aeron.queue_capacity, cfg.aeron.events.iter().any(|e| e == "gateway"))
    }

    #[cfg(not(feature = "aeron"))]
    pub fn start_with(settings: Settings, queue_capacity: usize, publish_gateway: bool) -> anyhow::Result<Arc<Self>> {
        let _ = (settings, queue_capacity, publish_gateway);
        anyhow::bail!("this lwgateway was built without Aeron support (cargo feature \"aeron\")")
    }

    #[cfg(feature = "aeron")]
    pub fn start_with(settings: Settings, queue_capacity: usize, publish_gateway: bool) -> anyhow::Result<Arc<Self>> {
        let (tx, rx) = std::sync::mpsc::sync_channel(queue_capacity);
        let stats = Arc::new(Stats::default());
        let stop = Arc::new(AtomicBool::new(false));
        let stop_deadline_ns = Arc::new(AtomicU64::new(u64::MAX));
        let thread = {
            let (stats, stop, deadline) = (stats.clone(), stop.clone(), stop_deadline_ns.clone());
            std::thread::Builder::new()
                .name("lw-aeron".into())
                .spawn(move || transport::run(settings, rx, stats, stop, deadline))?
        };
        Ok(Arc::new(Self {
            tx,
            stats,
            stop,
            stop_deadline_ns,
            thread: Mutex::new(Some(thread)),
            publish_gateway,
        }))
    }

    /// Routes the gateway's audit records to the stream (if configured).
    pub fn attach(self: &Arc<Self>, audit: &AuditLog) {
        if !self.publish_gateway {
            return;
        }
        let tx = self.tx.clone();
        let stats = self.stats.clone();
        audit.set_sink(Box::new(move |line| enqueue(&tx, &stats, Kind::Gateway, line)));
    }

    /// Queues one event; never blocks.
    pub fn publish(&self, kind: Kind, payload: &[u8]) {
        enqueue(&self.tx, &self.stats, kind, payload);
    }

    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    pub fn snapshot(&self) -> Value {
        self.stats.snapshot()
    }

    /// Stops the publisher, giving it up to `flush` to deliver what is queued.
    pub fn shutdown(&self, flush: Duration) {
        self.stop_deadline_ns
            .store(unix_ns().saturating_add(flush.as_nanos() as u64), Ordering::Relaxed);
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.lock().take() {
            let _ = t.join();
        }
    }

    /// Prometheus exposition of the stream's counters.
    pub fn prometheus(&self, out: &mut String) {
        let s = &self.stats;
        let g = |c: &AtomicU64| c.load(Ordering::Relaxed);
        let mut m = |name: &str, kind: &str, help: &str, v: u64| {
            out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} {kind}\n{name} {v}\n"));
        };
        m(
            "zt_aeron_link_up",
            "gauge",
            "1 while the Aeron client and publication are ready.",
            s.link_up.load(Ordering::Relaxed) as u64,
        );
        m(
            "zt_aeron_subscriber_connected",
            "gauge",
            "1 while at least one subscriber is connected.",
            s.subscriber_connected.load(Ordering::Relaxed) as u64,
        );
        m("zt_aeron_enqueued_total", "counter", "Events queued for Aeron.", g(&s.enqueued));
        m("zt_aeron_published_total", "counter", "Events handed to Aeron.", g(&s.published));
        m(
            "zt_aeron_pending",
            "gauge",
            "Events waiting for a subscriber or link.",
            g(&s.pending),
        );
        m(
            "zt_aeron_dropped_total",
            "counter",
            "Events dropped (queue full, pending overflow or too large).",
            g(&s.dropped_queue_full) + g(&s.dropped_pending_overflow) + g(&s.dropped_too_large),
        );
        m(
            "zt_aeron_replayed_total",
            "counter",
            "Events re-sent after an Aeron link failure.",
            g(&s.replayed),
        );
        m(
            "zt_aeron_backpressure_retries_total",
            "counter",
            "Offers retried because of back pressure.",
            g(&s.backpressure_retries),
        );
        m(
            "zt_aeron_link_failures_total",
            "counter",
            "Aeron client or publication failures.",
            g(&s.link_failures),
        );
        m(
            "zt_aeron_driver_starts_total",
            "counter",
            "Media driver starts (managed driver).",
            g(&s.driver_starts),
        );
        out.push_str("# HELP zt_aeron_publish_latency_seconds Enqueue-to-Aeron latency over the last stats interval.\n");
        out.push_str("# TYPE zt_aeron_publish_latency_seconds gauge\n");
        for (q, c) in [
            ("0.5", &s.lat_p50_ns),
            ("0.9", &s.lat_p90_ns),
            ("0.99", &s.lat_p99_ns),
            ("0.999", &s.lat_p999_ns),
            ("1", &s.lat_max_ns),
        ] {
            out.push_str(&format!(
                "zt_aeron_publish_latency_seconds{{quantile=\"{q}\"}} {:.9}\n",
                g(c) as f64 / 1e9
            ));
        }
    }
}

impl Drop for AeronOut {
    fn drop(&mut self) {
        self.shutdown(Duration::ZERO);
    }
}

fn enqueue(tx: &SyncSender<Event>, stats: &Stats, kind: Kind, payload: &[u8]) {
    let ev = Event {
        kind,
        enqueue_ns: unix_ns(),
        payload: payload.to_vec(),
    };
    match tx.try_send(ev) {
        Ok(()) => Stats::add(&stats.enqueued, 1),
        Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => Stats::add(&stats.dropped_queue_full, 1),
    }
}

/// Follows a JSON Lines file another process appends to (admin-audit.log),
/// starting at its current end.
#[derive(Debug)]
pub struct LineTail {
    path: PathBuf,
    offset: u64,
    partial: Vec<u8>,
}

impl LineTail {
    pub fn new(path: PathBuf) -> Self {
        let offset = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        Self {
            path,
            offset,
            partial: Vec::new(),
        }
    }

    /// Calls `f` with each complete new line; returns how many.
    pub fn poll(&mut self, mut f: impl FnMut(&[u8])) -> usize {
        let Ok(mut file) = File::open(&self.path) else { return 0 };
        let len = file.metadata().map(|m| m.len()).unwrap_or(0);
        if len < self.offset {
            // replaced or truncated (restore): start over
            self.offset = 0;
            self.partial.clear();
        }
        if len == self.offset || file.seek(SeekFrom::Start(self.offset)).is_err() {
            return 0;
        }
        let mut buf = Vec::new();
        let Ok(read) = file.take(8 << 20).read_to_end(&mut buf) else {
            return 0;
        };
        self.offset += read as u64;
        self.partial.extend_from_slice(&buf);
        let mut n = 0;
        let mut start = 0;
        while let Some(i) = self.partial[start..].iter().position(|b| *b == b'\n') {
            let line = &self.partial[start..start + i];
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if !line.is_empty() {
                f(line);
                n += 1;
            }
            start += i + 1;
        }
        self.partial.drain(..start);
        n
    }
}

/// Subscriber-side ordering check: counts gaps and restarts per epoch.
#[derive(Debug, Default, Clone)]
pub struct SeqTracker {
    pub epoch_ms: u64,
    pub next: u64,
    pub received: u64,
    pub missing: u64,
    pub restarts: u64,
    pub duplicates: u64,
    started: bool,
}

impl SeqTracker {
    /// Feeds one frame header. `None`: a duplicate (a replay of an event
    /// already seen), to be skipped; otherwise the number of events found missing.
    pub fn observe(&mut self, h: &frame::Header) -> Option<u64> {
        if self.started && h.epoch_ms == self.epoch_ms && h.kind != Kind::Heartbeat && h.seq < self.next {
            self.duplicates += 1;
            return None;
        }
        if !self.started || h.epoch_ms != self.epoch_ms {
            if self.started {
                self.restarts += 1;
            }
            self.started = true;
            self.epoch_ms = h.epoch_ms;
            // a late joiner starts where the stream is
            self.next = h.seq;
        }
        let gap = h.seq.saturating_sub(self.next);
        self.missing += gap;
        match h.kind {
            Kind::Heartbeat => self.next = self.next.max(h.seq),
            _ => {
                self.received += 1;
                self.next = self.next.max(h.seq + 1);
            }
        }
        Some(gap)
    }
}

/// Options of `lwgateway aeron-tail`.
#[derive(Debug, Clone)]
pub struct TailOptions {
    pub channel: String,
    pub stream_id: i32,
    /// An existing driver's directory on this host.
    pub aeron_dir: Option<PathBuf>,
    /// Start a private driver from this executable instead.
    pub driver: Option<PathBuf>,
    pub latency: bool,
    pub interval: Duration,
    /// Stop after this many events (0 = never).
    pub count: u64,
    pub csv: Option<PathBuf>,
    /// Busy-poll instead of backing off when idle.
    pub spin: bool,
}

impl TailOptions {
    /// Channel, stream and driver directory as the gateway in `cfg` uses them.
    pub fn from_config(cfg: &ServerConfig) -> anyhow::Result<Self> {
        let s = Settings::from_config(cfg)?;
        Ok(Self {
            channel: cfg.aeron.channel.clone(),
            stream_id: cfg.aeron.stream_id,
            aeron_dir: s.managed.map(|(_, d)| d).or(s.external_dir),
            driver: None,
            latency: false,
            interval: Duration::from_secs(1),
            count: 0,
            csv: None,
            spin: false,
        })
    }
}

#[cfg(not(feature = "aeron"))]
pub fn tail(_o: TailOptions) -> anyhow::Result<()> {
    anyhow::bail!("this lwgateway was built without Aeron support (cargo feature \"aeron\")")
}

/// Subscribes and prints events, or one latency row per interval.
#[cfg(feature = "aeron")]
pub fn tail(o: TailOptions) -> anyhow::Result<()> {
    use std::io::Write;
    use std::time::Instant;
    let driver = match &o.driver {
        Some(exe) => {
            let dir = std::env::temp_dir().join(format!("lw-tail-{}", std::process::id()));
            Some(ManagedDriver::start(exe, &dir, o.spin)?)
        }
        None => None,
    };
    let mut sub = Subscriber::connect(o.aeron_dir.as_deref(), &o.channel, o.stream_id, driver)?;
    eprintln!("subscribed to {} stream {}; waiting for the gateway...", o.channel, o.stream_id);
    let mut csv = match &o.csv {
        Some(p) => {
            let new = !p.exists();
            let mut f = std::fs::OpenOptions::new().create(true).append(true).open(p)?;
            if new {
                writeln!(
                    f,
                    "unix_ms,events,rate_per_s,p50_us,p90_us,p99_us,p99_9_us,max_us,missing,publish_p50_us,publish_p99_us"
                )?;
            }
            Some(f)
        }
        None => None,
    };
    // end to end: gateway queue -> subscriber; and the Aeron leg alone (publish -> subscriber)
    let mut e2e = hdrhistogram::Histogram::<u64>::new_with_bounds(1, 60_000_000_000, 3)?;
    let mut leg = e2e.clone();
    let mut tracker = SeqTracker::default();
    let mut total = 0u64;
    let mut missing_reported = 0u64;
    let mut was_connected = false;
    let mut next = Instant::now() + o.interval;
    let mut idle = 0u32;
    if o.latency {
        println!(
            "{:>8} {:>8} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9} {:>8}   (microseconds, gateway queue -> this subscriber)",
            "time", "events", "rate/s", "p50", "p90", "p99", "p99.9", "max", "missing"
        );
    }
    let t0 = Instant::now();
    loop {
        let mut stop = false;
        let n = sub.poll(
            |h, body| {
                let now = unix_ns();
                if tracker.observe(h).is_none() || h.kind == frame::Kind::Heartbeat {
                    return;
                }
                total += 1;
                e2e.saturating_record(now.saturating_sub(h.enqueue_ns).max(1));
                leg.saturating_record(now.saturating_sub(h.publish_ns).max(1));
                if !o.latency {
                    println!("{} #{} {}", h.kind.name(), h.seq, String::from_utf8_lossy(body));
                }
                if o.count > 0 && total >= o.count {
                    stop = true;
                }
            },
            256,
        )?;
        let connected = sub.is_connected();
        if connected != was_connected {
            was_connected = connected;
            eprintln!(
                "{}",
                if connected {
                    "publisher connected"
                } else {
                    "publisher gone; waiting..."
                }
            );
        }
        if tracker.missing > missing_reported && !o.latency {
            eprintln!("warning: {} event(s) missing (seq gap)", tracker.missing - missing_reported);
            missing_reported = tracker.missing;
        }
        if o.latency && Instant::now() >= next {
            next += o.interval;
            let n = e2e.len();
            let q = |h: &hdrhistogram::Histogram<u64>, v: f64| {
                if h.is_empty() {
                    0.0
                } else {
                    h.value_at_quantile(v) as f64 / 1000.0
                }
            };
            let max = if n == 0 { 0.0 } else { e2e.max() as f64 / 1000.0 };
            let rate = n as f64 / o.interval.as_secs_f64();
            println!(
                "{:>7.0}s {:>8} {:>9.0} {:>9.1} {:>9.1} {:>9.1} {:>9.1} {:>9.1} {:>8}",
                t0.elapsed().as_secs_f64(),
                n,
                rate,
                q(&e2e, 0.5),
                q(&e2e, 0.9),
                q(&e2e, 0.99),
                q(&e2e, 0.999),
                max,
                tracker.missing
            );
            if let Some(f) = csv.as_mut() {
                writeln!(
                    f,
                    "{},{},{:.0},{:.1},{:.1},{:.1},{:.1},{:.1},{},{:.1},{:.1}",
                    zt_core::now_millis(),
                    n,
                    rate,
                    q(&e2e, 0.5),
                    q(&e2e, 0.9),
                    q(&e2e, 0.99),
                    q(&e2e, 0.999),
                    max,
                    tracker.missing,
                    q(&leg, 0.5),
                    q(&leg, 0.99)
                )?;
                f.flush()?;
            }
            e2e.reset();
            leg.reset();
        }
        if stop {
            break;
        }
        if !sub.healthy() {
            anyhow::bail!("lost the Aeron media driver");
        }
        if n == 0 {
            idle = idle.saturating_add(1);
            if o.spin || idle < 100 {
                std::hint::spin_loop();
            } else if idle < 1000 {
                std::thread::yield_now();
            } else {
                std::thread::sleep(Duration::from_millis(1));
            }
        } else {
            idle = 0;
        }
    }
    eprintln!("{total} events, {} missing, {} malformed", tracker.missing, sub.malformed);
    Ok(())
}

#[cfg(feature = "aeron")]
pub use transport::{ManagedDriver, Subscriber};

#[cfg(feature = "aeron")]
mod transport {
    use std::collections::VecDeque;
    use std::ffi::CString;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::mpsc::{Receiver, RecvTimeoutError, TryRecvError};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use anyhow::{anyhow, Context};
    use hdrhistogram::Histogram;
    use rusteron_client::{
        Aeron, AeronContext, AeronFragmentClosureAssembler, AeronOfferError, AeronPublication, AeronSubscription, Handlers,
    };

    use super::frame::{Header, Kind, HEADER_LEN};
    use super::{unix_ns, Event, LineTail, Settings, Stats};

    /// Aeron's media driver as a supervised child process.
    pub struct ManagedDriver {
        child: Child,
        dir: PathBuf,
        #[cfg(windows)]
        _job: Option<job::Job>,
    }

    impl std::fmt::Debug for ManagedDriver {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "ManagedDriver({})", self.dir.display())
        }
    }

    impl ManagedDriver {
        /// Starts `aeronmd` on `dir` and waits until it is ready.
        pub fn start(exe: &Path, dir: &Path, low_latency: bool) -> anyhow::Result<Self> {
            if let Some(parent) = dir.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let log_path = dir.with_extension("driver.log");
            let log = std::fs::OpenOptions::new().create(true).append(true).open(&log_path);
            let (out, err) = match log.and_then(|f| f.try_clone().map(|g| (f, g))) {
                Ok((f, g)) => (Stdio::from(f), Stdio::from(g)),
                Err(_) => (Stdio::null(), Stdio::null()),
            };
            let mut cmd = Command::new(exe);
            cmd.env("AERON_DIR", dir)
                .env("AERON_DIR_DELETE_ON_START", "1")
                .env("AERON_DIR_DELETE_ON_SHUTDOWN", "1")
                // allocate and touch the term buffers up front: no page faults on the hot path
                .env("AERON_TERM_BUFFER_SPARSE_FILE", "0")
                .env("AERON_PRE_TOUCH_MAPPED_MEMORY", "1")
                .stdin(Stdio::null())
                .stdout(out)
                .stderr(err);
            // an AERON_* variable already set in the gateway's environment wins
            for (k, v) in driver_profile(low_latency) {
                if std::env::var_os(k).is_none() {
                    cmd.env(k, v);
                }
            }
            let child = cmd
                .spawn()
                .with_context(|| format!("starting Aeron media driver {}", exe.display()))?;
            #[cfg(windows)]
            let job = match job::Job::kill_on_close(&child) {
                Ok(j) => Some(j),
                Err(e) => {
                    tracing::warn!("media driver is not tied to the gateway's lifetime: {e}");
                    None
                }
            };
            let mut d = Self {
                child,
                dir: dir.to_path_buf(),
                #[cfg(windows)]
                _job: job,
            };
            let t0 = Instant::now();
            let cnc = dir.join("cnc.dat");
            loop {
                if let Some(st) = d.exited() {
                    let log = std::fs::read_to_string(&log_path).unwrap_or_default();
                    let tail: String = log
                        .lines()
                        .rev()
                        .find(|l| l.contains("ERROR") || l.contains(']'))
                        .unwrap_or("")
                        .chars()
                        .take(300)
                        .collect();
                    return Err(anyhow!(
                        "Aeron media driver exited at start ({st}): {tail} (log: {})",
                        log_path.display()
                    ));
                }
                if cnc.is_file() {
                    break;
                }
                if t0.elapsed() > Duration::from_secs(15) {
                    return Err(anyhow!("Aeron media driver did not become ready in 15 s"));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Ok(d)
        }

        pub fn dir(&self) -> &Path {
            &self.dir
        }

        pub fn pid(&self) -> u32 {
            self.child.id()
        }

        pub fn exited(&mut self) -> Option<std::process::ExitStatus> {
            self.child.try_wait().ok().flatten()
        }
    }

    impl Drop for ManagedDriver {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// Driver settings. One shared agent thread in both profiles (fewest
    /// hand-offs). Balanced backs off to parking when idle, but only after a
    /// long yield phase, so bursts stay in microseconds while a quiet gateway
    /// costs no CPU; parking on Windows lasts at least ~1 ms, which is what an
    /// event arriving after a quiet spell pays. Low latency never parks: one
    /// core spins. A 2 MiB receive window and socket buffers keep flow
    /// control from throttling bursts.
    fn driver_profile(low_latency: bool) -> Vec<(&'static str, &'static str)> {
        let mut v = vec![
            ("AERON_THREADING_MODE", "SHARED"),
            ("AERON_SOCKET_SO_SNDBUF", "2097152"),
            ("AERON_SOCKET_SO_RCVBUF", "2097152"),
            ("AERON_RCV_INITIAL_WINDOW_LENGTH", "2097152"),
        ];
        if low_latency {
            v.push(("AERON_SHARED_IDLE_STRATEGY", "noop"));
        } else {
            v.push(("AERON_SHARED_IDLE_STRATEGY", "backoff"));
            // spins, yields, min park, max park
            v.push(("AERON_SHARED_IDLE_STRATEGY_INIT_ARGS", "100-20000-1us-1ms"));
        }
        v
    }

    #[cfg(windows)]
    mod job {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };

        /// A job object that kills its processes when the gateway exits,
        /// however it exits.
        pub struct Job(HANDLE);

        // SAFETY: a job handle is a kernel handle usable from any thread.
        unsafe impl Send for Job {}

        impl Job {
            pub fn kill_on_close(child: &std::process::Child) -> std::io::Result<Self> {
                // SAFETY: plain Win32 calls with valid arguments; the handle is
                // owned by `Job` and closed exactly once in Drop.
                unsafe {
                    let h = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                    if h.is_null() {
                        return Err(std::io::Error::last_os_error());
                    }
                    let job = Job(h);
                    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                    if SetInformationJobObject(
                        h,
                        JobObjectExtendedLimitInformation,
                        &info as *const _ as *const core::ffi::c_void,
                        std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                    ) == 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                    if AssignProcessToJobObject(h, child.as_raw_handle() as HANDLE) == 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(job)
                }
            }
        }

        impl Drop for Job {
            fn drop(&mut self) {
                // SAFETY: the handle came from CreateJobObjectW and is closed once.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    /// An Aeron client connected to a driver. Fields drop in order: the
    /// client before its context.
    struct Client {
        client: Aeron,
        _ctx: AeronContext,
        failed: Arc<AtomicBool>,
    }

    fn connect_client(dir: Option<&Path>, name: &str, timeout: Duration) -> anyhow::Result<Client> {
        let failed = Arc::new(AtomicBool::new(false));
        let t0 = Instant::now();
        loop {
            let attempt = || -> anyhow::Result<Client> {
                let ctx = AeronContext::new().map_err(|e| anyhow!("Aeron context: {e:?}"))?;
                if let Some(d) = dir {
                    let d = CString::new(d.to_string_lossy().as_bytes()).context("Aeron directory")?;
                    ctx.set_dir(&d).map_err(|e| anyhow!("Aeron directory: {e:?}"))?;
                }
                let n = CString::new(name).unwrap_or_default();
                let _ = ctx.set_client_name(&n);
                ctx.set_driver_timeout_ms(10_000).map_err(|e| anyhow!("{e:?}"))?;
                ctx.set_pre_touch_mapped_memory(true).map_err(|e| anyhow!("{e:?}"))?;
                let flag = failed.clone();
                let mut last = Instant::now() - Duration::from_secs(60);
                ctx.set_error_handler(Some(move |code: i32, msg: &str| {
                    if code != 0 {
                        flag.store(true, Ordering::Release);
                    }
                    if last.elapsed() > Duration::from_secs(5) {
                        last = Instant::now();
                        tracing::warn!(code, "Aeron client: {msg}");
                    }
                }))
                .map_err(|e| anyhow!("{e:?}"))?;
                let client = Aeron::new(&ctx).map_err(|e| anyhow!("Aeron client: {e:?}"))?;
                client.start().map_err(|e| anyhow!("Aeron client start: {e:?}"))?;
                Ok(Client {
                    client,
                    _ctx: ctx,
                    failed: failed.clone(),
                })
            };
            match attempt() {
                Ok(c) => return Ok(c),
                Err(e) if t0.elapsed() < timeout => {
                    tracing::debug!("waiting for Aeron driver: {e:#}");
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// The publication plus the client it belongs to (dropped first).
    struct Link {
        publ: AeronPublication,
        max_message: usize,
        client: Client,
    }

    impl Link {
        fn open(s: &Settings, dir: Option<&Path>) -> anyhow::Result<Self> {
            let client = connect_client(dir, "lwgateway", Duration::from_secs(10))?;
            let ch = CString::new(s.channel.as_bytes()).context("aeron.channel")?;
            let publ = client
                .client
                .async_add_publication(&ch, s.stream_id)
                .map_err(|e| anyhow!("add publication: {e:?}"))?
                .poll_blocking(Duration::from_secs(5))
                .map_err(|e| anyhow!("add publication {}: {e:?}", s.channel))?;
            let max_message = publ.max_message_length().unwrap_or(1 << 20);
            Ok(Self { publ, max_message, client })
        }

        fn healthy(&self) -> bool {
            !self.client.failed.load(Ordering::Acquire) && !self.client.client.is_closed() && !self.publ.is_closed()
        }
    }

    enum Flush {
        /// Nothing left, or waiting for a subscriber / back pressure to clear.
        Idle,
        /// The publication or client failed: rebuild the link.
        Broken(String),
    }

    struct Pending {
        seq: u64,
        replay: bool,
        ev: Event,
    }

    struct Publisher {
        s: Settings,
        stats: Arc<Stats>,
        pending: VecDeque<Pending>,
        /// Recently published, oldest first, with when they were offered.
        recent: VecDeque<(Instant, Pending)>,
        next_seq: u64,
        hist: Histogram<u64>,
        /// Since when a subscriber has been connected (unix ns; 0 = none).
        /// Events queued before that waited for a subscriber: they are
        /// delivered but kept out of the latency histogram.
        connected_since_ns: u64,
    }

    impl Publisher {
        fn push(&mut self, ev: Event) {
            if self.pending.len() >= self.s.pending_capacity {
                // keep the newest; subscribers see the gap in `seq`
                self.pending.pop_front();
                Stats::add(&self.stats.dropped_pending_overflow, 1);
            }
            self.pending.push_back(Pending {
                seq: self.next_seq,
                replay: false,
                ev,
            });
            self.next_seq += 1;
        }

        fn header(&self, kind: Kind, seq: u64, enqueue_ns: u64, len: usize, replay: bool) -> Header {
            Header {
                kind,
                epoch_ms: self.s.epoch_ms,
                seq,
                enqueue_ns,
                publish_ns: unix_ns(),
                len: len as u32,
                flags: if replay { super::frame::FLAG_REPLAY } else { 0 },
            }
        }

        /// The link failed: what was offered in the replay window goes out again.
        fn requeue_recent(&mut self) {
            self.connected_since_ns = 0;
            let n = self.recent.len();
            while let Some((_, mut p)) = self.recent.pop_back() {
                p.replay = true;
                self.pending.push_front(p);
            }
            if n > 0 {
                Stats::add(&self.stats.replayed, n as u64);
                tracing::info!(events = n, "Aeron link lost; re-sending recent events");
            }
        }

        fn trim_recent(&mut self) {
            let cutoff = Instant::now().checked_sub(self.s.replay_window);
            let cap = self.s.pending_capacity.clamp(1024, 262_144);
            while let Some((t, _)) = self.recent.front() {
                if self.recent.len() > cap || cutoff.is_some_and(|c| *t < c) {
                    self.recent.pop_front();
                } else {
                    break;
                }
            }
        }

        /// Offers one message, retrying back pressure for `offer_retry`.
        fn offer(&self, link: &Link, parts: &[&[u8]]) -> Result<bool, String> {
            let mut deadline: Option<Instant> = None;
            loop {
                match link.publ.offer_parts(parts) {
                    Ok(_) => return Ok(true),
                    Err(AeronOfferError::NotConnected) => return Ok(false),
                    Err(AeronOfferError::BackPressured) | Err(AeronOfferError::AdminAction) => {
                        Stats::add(&self.stats.backpressure_retries, 1);
                        let d = *deadline.get_or_insert_with(|| Instant::now() + self.s.offer_retry);
                        if Instant::now() >= d {
                            return Ok(false);
                        }
                        std::hint::spin_loop();
                    }
                    Err(e) => return Err(format!("offer failed: {e}")),
                }
            }
        }

        fn flush(&mut self, link: &Link) -> Flush {
            let connected = link.publ.is_connected();
            self.stats.subscriber_connected.store(connected, Ordering::Relaxed);
            if !connected {
                self.connected_since_ns = 0;
                return Flush::Idle;
            }
            if self.connected_since_ns == 0 {
                self.connected_since_ns = unix_ns();
            }
            while let Some(p) = self.pending.front() {
                let total = HEADER_LEN + p.ev.payload.len();
                if total > link.max_message || p.ev.payload.len() > u32::MAX as usize {
                    tracing::warn!(bytes = total, "event too large for Aeron; dropped");
                    Stats::add(&self.stats.dropped_too_large, 1);
                    self.pending.pop_front();
                    continue;
                }
                let h = self.header(p.ev.kind, p.seq, p.ev.enqueue_ns, p.ev.payload.len(), p.replay);
                let hb = h.encode();
                match self.offer(link, &[&hb, &p.ev.payload]) {
                    Ok(true) => {
                        if !p.replay {
                            if h.enqueue_ns >= self.connected_since_ns {
                                self.hist.saturating_record(h.publish_ns.saturating_sub(h.enqueue_ns).max(1));
                            }
                            Stats::add(&self.stats.published, 1);
                        }
                        if let Some(p) = self.pending.pop_front() {
                            self.recent.push_back((Instant::now(), p));
                        }
                    }
                    Ok(false) => break,
                    Err(e) => return Flush::Broken(e),
                }
            }
            Flush::Idle
        }

        fn heartbeat(&self, link: &Link) -> Result<(), String> {
            if !link.publ.is_connected() {
                return Ok(());
            }
            // the next number not yet sent: what is pending, or what comes next
            let next = self.pending.front().map(|p| p.seq).unwrap_or(self.next_seq);
            let hb = self.header(Kind::Heartbeat, next, unix_ns(), 0, false).encode();
            if self.offer(link, &[&hb])? {
                Stats::add(&self.stats.heartbeats, 1);
            }
            Ok(())
        }

        fn report(&mut self, interval: Duration) {
            let h = &self.hist;
            let st = &self.stats;
            let q = |v: f64| h.value_at_quantile(v);
            let n = h.len();
            let (p50, p90, p99, p999, max) = if n == 0 {
                (0, 0, 0, 0, 0)
            } else {
                (q(0.5), q(0.9), q(0.99), q(0.999), h.max())
            };
            st.interval_count.store(n, Ordering::Relaxed);
            st.lat_p50_ns.store(p50, Ordering::Relaxed);
            st.lat_p90_ns.store(p90, Ordering::Relaxed);
            st.lat_p99_ns.store(p99, Ordering::Relaxed);
            st.lat_p999_ns.store(p999, Ordering::Relaxed);
            st.lat_max_ns.store(max, Ordering::Relaxed);
            let us = |v: u64| (v as f64 / 100.0).round() / 10.0;
            tracing::info!(
                target: "zt_server::aeron",
                interval_s = interval.as_secs(),
                events = n,
                rate_per_s = n / interval.as_secs().max(1),
                p50_us = us(p50),
                p90_us = us(p90),
                p99_us = us(p99),
                p99_9_us = us(p999),
                max_us = us(max),
                pending = self.pending.len(),
                subscriber = st.subscriber_connected.load(Ordering::Relaxed),
                "aeron publish latency (enqueue to Aeron)"
            );
            self.hist.reset();
        }
    }

    struct Backoff {
        cur: Duration,
    }

    impl Backoff {
        const MIN: Duration = Duration::from_millis(200);
        const MAX: Duration = Duration::from_secs(10);
        fn next(&mut self) -> Duration {
            let d = self.cur;
            self.cur = (self.cur * 2).min(Self::MAX);
            d
        }
        fn reset(&mut self) {
            self.cur = Self::MIN;
        }
    }

    /// The publisher thread.
    pub(super) fn run(s: Settings, rx: Receiver<Event>, stats: Arc<Stats>, stop: Arc<AtomicBool>, deadline: Arc<AtomicU64>) {
        let hist = match Histogram::new_with_bounds(1, 60_000_000_000, 3) {
            Ok(h) => h,
            Err(e) => {
                tracing::error!("Aeron publisher cannot start: {e}");
                return;
            }
        };
        let mut admin = s.admin_log.clone().map(LineTail::new);
        let mut p = Publisher {
            stats: stats.clone(),
            pending: VecDeque::new(),
            recent: VecDeque::new(),
            next_seq: 0,
            hist,
            connected_since_ns: 0,
            s,
        };
        let mut driver: Option<ManagedDriver> = None;
        let mut link: Option<Link> = None;
        let mut backoff = Backoff { cur: Backoff::MIN };
        let mut next_connect = Instant::now();
        let mut last_warn: Option<Instant> = None;
        let mut next_heartbeat = Instant::now();
        let mut next_stats = Instant::now() + p.s.stats_interval;
        let mut next_admin = Instant::now() + Duration::from_secs(1);
        let mut warn = |msg: String| {
            if last_warn.is_none_or(|t| t.elapsed() > Duration::from_secs(30)) {
                last_warn = Some(Instant::now());
                tracing::warn!("Aeron event stream: {msg}");
            }
        };

        loop {
            let stopping = stop.load(Ordering::Acquire);
            let now = Instant::now();

            // -- supervise the driver and the link
            if let Some(d) = driver.as_mut() {
                if let Some(st) = d.exited() {
                    warn(format!("media driver exited ({st}); restarting"));
                    link = None;
                    p.requeue_recent();
                    stats.driver_pid.store(0, Ordering::Relaxed);
                    driver = None;
                    next_connect = now + backoff.next();
                }
            }
            if link.as_ref().is_some_and(|l| !l.healthy()) {
                warn("Aeron link failed; reconnecting".into());
                Stats::add(&stats.link_failures, 1);
                link = None;
                p.requeue_recent();
                if p.s.managed.is_some() {
                    driver = None;
                }
                next_connect = now + backoff.next();
            }
            if link.is_none() && !stopping && now >= next_connect {
                let res = (|| -> anyhow::Result<Link> {
                    let dir = match &p.s.managed {
                        Some((exe, dir)) => {
                            if driver.is_none() {
                                let d = ManagedDriver::start(exe, dir, p.s.low_latency)?;
                                stats.driver_pid.store(d.pid() as u64, Ordering::Relaxed);
                                driver = Some(d);
                                Stats::add(&stats.driver_starts, 1);
                            }
                            Some(dir.clone())
                        }
                        None => p.s.external_dir.clone(),
                    };
                    Link::open(&p.s, dir.as_deref())
                })();
                match res {
                    Ok(l) => {
                        tracing::info!(channel = %p.s.channel, stream_id = p.s.stream_id, "Aeron event stream up");
                        Stats::add(&stats.link_starts, 1);
                        backoff.reset();
                        link = Some(l);
                    }
                    Err(e) => {
                        warn(format!("cannot connect: {e:#}"));
                        Stats::add(&stats.link_failures, 1);
                        next_connect = Instant::now() + backoff.next();
                    }
                }
            }
            stats.link_up.store(link.is_some(), Ordering::Relaxed);

            // -- take new events
            let can_send = link.as_ref().is_some_and(|l| l.publ.is_connected());
            let mut got = 0usize;
            let first = if p.s.low_latency || (can_send && !p.pending.is_empty()) || stopping {
                match rx.try_recv() {
                    Ok(ev) => Some(ev),
                    Err(TryRecvError::Empty) => None,
                    Err(TryRecvError::Disconnected) => None,
                }
            } else {
                let wait = next_heartbeat
                    .saturating_duration_since(now)
                    .clamp(Duration::from_micros(100), Duration::from_millis(100));
                match rx.recv_timeout(wait) {
                    Ok(ev) => Some(ev),
                    Err(RecvTimeoutError::Timeout) | Err(RecvTimeoutError::Disconnected) => None,
                }
            };
            if let Some(ev) = first {
                p.push(ev);
                got += 1;
                while got < 8192 {
                    match rx.try_recv() {
                        Ok(ev) => {
                            p.push(ev);
                            got += 1;
                        }
                        Err(_) => break,
                    }
                }
            }

            // -- admin-audit.log, written by administrative commands
            if let Some(t) = admin.as_mut() {
                if Instant::now() >= next_admin {
                    next_admin = Instant::now() + Duration::from_secs(1);
                    let mut lines = Vec::new();
                    t.poll(|l| lines.push(l.to_vec()));
                    for l in lines {
                        Stats::add(&stats.enqueued, 1);
                        p.push(Event {
                            kind: Kind::Admin,
                            enqueue_ns: unix_ns(),
                            payload: l,
                        });
                        got += 1;
                    }
                }
            }

            // -- deliver
            let before = p.pending.len();
            if let Some(l) = link.as_ref() {
                if let Flush::Broken(e) = p.flush(l) {
                    warn(e);
                    Stats::add(&stats.link_failures, 1);
                    link = None;
                    p.requeue_recent();
                    next_connect = Instant::now() + backoff.next();
                }
            }
            let sent = before.saturating_sub(p.pending.len());
            p.trim_recent();
            stats.pending.store(p.pending.len() as u64, Ordering::Relaxed);
            if sent > 0 {
                next_heartbeat = Instant::now() + p.s.heartbeat;
            } else if Instant::now() >= next_heartbeat {
                next_heartbeat = Instant::now() + p.s.heartbeat;
                if let Some(l) = link.as_ref() {
                    if let Err(e) = p.heartbeat(l) {
                        warn(e);
                        Stats::add(&stats.link_failures, 1);
                        link = None;
                        p.requeue_recent();
                    }
                }
            }

            if Instant::now() >= next_stats {
                let iv = p.s.stats_interval;
                p.report(iv);
                next_stats = Instant::now() + iv;
            }

            if stopping {
                // an event that arrived meanwhile is kept, not lost to the check
                let drained = p.pending.is_empty()
                    && match rx.try_recv() {
                        Ok(ev) => {
                            p.push(ev);
                            false
                        }
                        Err(_) => true,
                    };
                if drained || unix_ns() >= deadline.load(Ordering::Relaxed) || link.is_none() {
                    if !p.pending.is_empty() {
                        tracing::warn!(pending = p.pending.len(), "Aeron event stream stopped with undelivered events");
                    }
                    break;
                }
                if !can_send {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }

            // -- idle
            if p.s.low_latency {
                if got == 0 && sent == 0 {
                    if can_send {
                        // never yield: on a busy host a yield can cost a whole
                        // scheduler quantum; this profile owns its core
                        std::hint::spin_loop();
                    } else {
                        // nobody to deliver to: no point burning the core
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
            } else if !can_send && !p.pending.is_empty() && got == 0 {
                // waiting for a subscriber: recv_timeout above already paced us,
                // unless events keep arriving
                std::thread::sleep(Duration::from_millis(1));
            } else if can_send && !p.pending.is_empty() && sent == 0 {
                // back-pressured: let the driver run (a sleep here would be ~1 ms on Windows)
                std::thread::yield_now();
            }
        }
        drop(link);
        drop(driver);
        stats.link_up.store(false, Ordering::Relaxed);
        stats.subscriber_connected.store(false, Ordering::Relaxed);
    }

    /// A subscriber to a Latticeway event stream (lwgateway aeron-tail, tests,
    /// benchmarks, and as a reference for integrators).
    ///
    /// Aeron handles belong to the thread that created them: create and poll
    /// a subscriber on the same thread.
    pub struct Subscriber {
        asm: AeronFragmentClosureAssembler,
        sub: AeronSubscription,
        client: Client,
        _driver: Option<ManagedDriver>,
        pub malformed: u64,
    }

    impl std::fmt::Debug for Subscriber {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Subscriber").finish_non_exhaustive()
        }
    }

    impl Subscriber {
        /// Subscribes through the driver in `dir` (or `driver`'s, if given).
        pub fn connect(dir: Option<&Path>, channel: &str, stream_id: i32, driver: Option<ManagedDriver>) -> anyhow::Result<Self> {
            let dir: Option<PathBuf> = driver
                .as_ref()
                .map(|d| d.dir().to_path_buf())
                .or_else(|| dir.map(Path::to_path_buf));
            let client = connect_client(dir.as_deref(), "lw-subscriber", Duration::from_secs(10))?;
            let ch = CString::new(channel).context("channel")?;
            let sub = client
                .client
                .async_add_subscription(&ch, stream_id, Handlers::NONE, Handlers::NONE)
                .map_err(|e| anyhow!("add subscription: {e:?}"))?
                .poll_blocking(Duration::from_secs(5))
                .map_err(|e| anyhow!("add subscription {channel}: {e:?}"))?;
            Ok(Self {
                asm: AeronFragmentClosureAssembler::new().map_err(|e| anyhow!("{e:?}"))?,
                sub,
                client,
                _driver: driver,
                malformed: 0,
            })
        }

        /// True while a publisher's image is connected.
        pub fn is_connected(&self) -> bool {
            self.sub.is_connected()
        }

        pub fn healthy(&self) -> bool {
            !self.client.failed.load(Ordering::Acquire) && !self.client.client.is_closed()
        }

        /// Delivers up to `limit` complete events; returns how many arrived.
        pub fn poll(&mut self, mut f: impl FnMut(&Header, &[u8]), limit: usize) -> anyhow::Result<usize> {
            let mut bad = 0u64;
            let n = self
                .asm
                .poll(
                    &self.sub,
                    |msg, _| match Header::decode(msg) {
                        Some((h, body)) => f(&h, body),
                        None => bad += 1,
                    },
                    limit,
                )
                .map_err(|e| anyhow!("poll: {e:?}"))?;
            self.malformed += bad;
            Ok(n.max(0) as usize)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::frame::{Header, Kind};
    use super::*;

    #[test]
    fn frame_round_trip_and_rejects() {
        let h = Header {
            kind: Kind::Gateway,
            epoch_ms: 1_700_000_000_000,
            seq: 42,
            enqueue_ns: 1,
            publish_ns: 2,
            len: 5,
            flags: frame::FLAG_REPLAY,
        };
        let mut msg = h.encode().to_vec();
        msg.extend_from_slice(b"hello");
        let (d, body) = Header::decode(&msg).unwrap();
        assert_eq!(d, h);
        assert_eq!(body, b"hello");
        assert!(Header::decode(&msg[..msg.len() - 1]).is_none(), "length mismatch");
        let mut bad = msg.clone();
        bad[0] = b'X';
        assert!(Header::decode(&bad).is_none(), "magic");
        let mut bad = msg.clone();
        bad[6] = 9;
        assert!(Header::decode(&bad).is_none(), "kind");
        assert!(Header::decode(&msg[..10]).is_none());
    }

    #[test]
    fn tracker_counts_gaps_heartbeats_and_restarts() {
        let mk = |kind, epoch_ms, seq| Header {
            kind,
            epoch_ms,
            seq,
            enqueue_ns: 0,
            publish_ns: 0,
            len: 0,
            flags: 0,
        };
        let mut t = SeqTracker::default();
        assert_eq!(t.observe(&mk(Kind::Gateway, 1, 10)), Some(0), "late joiner starts mid-stream");
        assert_eq!(t.observe(&mk(Kind::Gateway, 1, 11)), Some(0));
        assert_eq!(t.observe(&mk(Kind::Gateway, 1, 10)), None, "replayed duplicate");
        assert_eq!(t.observe(&mk(Kind::Heartbeat, 1, 12)), Some(0));
        assert_eq!(t.observe(&mk(Kind::Heartbeat, 1, 14)), Some(2), "heartbeat reveals loss");
        assert_eq!(t.observe(&mk(Kind::Admin, 1, 14)), Some(0));
        assert_eq!(t.observe(&mk(Kind::Gateway, 2, 0)), Some(0), "new gateway run");
        assert_eq!((t.received, t.missing, t.restarts, t.duplicates), (4, 2, 1, 1));
    }

    #[test]
    fn line_tail_follows_appends_and_truncation() {
        let dir = std::env::temp_dir().join(format!("zt-tail-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("admin-audit.log");
        std::fs::write(&p, b"old\n").unwrap();
        let mut t = LineTail::new(p.clone());
        let mut got = Vec::new();
        assert_eq!(t.poll(|l| got.push(l.to_vec())), 0, "starts at the end");
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(b"a\nb\r\npart").unwrap();
        assert_eq!(t.poll(|l| got.push(l.to_vec())), 2);
        f.write_all(b"ial\n").unwrap();
        assert_eq!(t.poll(|l| got.push(l.to_vec())), 1);
        drop(f);
        std::fs::write(&p, b"new\n").unwrap();
        assert_eq!(t.poll(|l| got.push(l.to_vec())), 1, "restarts after truncation");
        assert_eq!(got, vec![b"a".to_vec(), b"b".to_vec(), b"partial".to_vec(), b"new".to_vec()]);
        std::fs::remove_dir_all(dir).ok();
    }
}
