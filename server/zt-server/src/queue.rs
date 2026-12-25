//! Gateway side of the persistent application queues (`[queue]`).
//!
//! Two journals under `queue.dir`:
//!
//! * `c2s/`: messages from devices. The gateway is its single writer; backend
//!   applications read it with named tailers (`lwgateway queue tail`, or
//!   [`zt_journal::Tailer`] from Rust), in any process on the host.
//! * `s2c/`: messages to devices. A backend application is its single writer
//!   ([`BackendWriter`], `lwgateway queue send`, `lwgateway queue echo`); each
//!   envelope's `peer` names the device. The gateway delivers them.
//!
//! Guarantees, per device:
//!
//! * **Stored before acknowledged.** A device's message is acknowledged only
//!   after it is in `c2s` (with `durability = "disk"`, flushed to the device).
//!   Backends see it as soon as it is appended: delivery never waits for the flush.
//! * **Exactly once in c2s.** `(device, device journal, device index)` is the
//!   idempotency key; re-sent messages are dropped. The table survives
//!   restarts (snapshot + journal replay).
//! * **Ordered, resumed, re-sent.** s2c messages reach the device in journal
//!   order; after a reconnect the device names the last one it stored and
//!   delivery resumes after it.
//! * **Bounded.** At most `window` messages per direction are in flight without
//!   an acknowledgement; a slow device only falls behind in the journal.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{mpsc, watch, Notify};
use zt_common::queue::{decode_ack, encode_ack, FrameBuilder, Hello, Reassembler, Welcome, PROTOCOL_VERSION};
use zt_core::config::{QueueConfig, ServerConfig};
use zt_core::opcode::Opcode;
use zt_journal::envelope::{self, unix_ns, Envelope, Meta};
use zt_journal::{Appender, Durability, IdleStrategy, Options, Tailer};
use zt_sgcp::Session;
use zt_ztsl::{Received, SecureReceiver, SecureSender};

use crate::server::ServerState;

type Tx = SecureSender<quinn::SendStream>;
type Rx = SecureReceiver<quinn::RecvStream>;

/// Journal settings from `[queue]`.
pub fn journal_options(q: &QueueConfig) -> Options {
    Options {
        segment_bytes: (q.segment_mb as usize) << 20,
        durability: if q.durability == "memory" {
            Durability::Memory
        } else {
            Durability::Disk
        },
        max_bytes: (q.max_gb as u64) << 30,
        max_age: (q.retention_hours > 0).then(|| Duration::from_secs(q.retention_hours as u64 * 3600)),
        pretouch: true,
    }
}

/// `c2s` and `s2c` directories of a gateway.
pub fn dirs(cfg: &ServerConfig) -> (PathBuf, PathBuf) {
    let base = cfg.resolve(&cfg.queue.dir);
    (base.join("c2s"), base.join("s2c"))
}

/// Creates a journal if it does not exist yet (without keeping it open).
fn ensure_journal(dir: &Path, opts: &Options) -> anyhow::Result<()> {
    if zt_journal::info(dir).is_err() {
        match Appender::open(dir, opts.clone()) {
            Ok(a) => drop(a),
            // another process (a backend) created it and writes it: fine
            Err(zt_journal::Error::Locked(_)) => {}
            Err(e) => return Err(e).with_context(|| format!("creating journal {}", dir.display())),
        }
    }
    Ok(())
}

#[derive(Debug, Default)]
pub struct QueueStats {
    pub c2s_stored: AtomicU64,
    pub c2s_duplicates: AtomicU64,
    pub c2s_gaps: AtomicU64,
    pub s2c_sent: AtomicU64,
    pub sessions: AtomicU64,
}

#[derive(Debug, Serialize, Deserialize)]
struct Snapshot {
    journal: u64,
    next_index: u64,
    /// (device, device journal, next device index)
    entries: Vec<(String, u64, u64)>,
}

struct C2s {
    app: Appender,
    /// (device, device journal) -> next device index expected
    hwm: HashMap<(String, u64), u64>,
    dirty: bool,
}

type Waiters = Mutex<HashMap<String, Vec<(u64, Arc<Notify>)>>>;

/// The gateway's queues.
pub struct QueueHub {
    pub cfg: QueueConfig,
    c2s_dir: PathBuf,
    s2c_dir: PathBuf,
    c2s: Mutex<C2s>,
    durable: Arc<watch::Sender<u64>>,
    memory: bool,
    snapshot_path: PathBuf,
    waiters: Arc<Waiters>,
    next_waiter: AtomicU64,
    stop: Arc<AtomicBool>,
    watcher: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// Fan-out of stored device messages over Aeron (`aeron_publish`).
    aeron_out: Option<Arc<crate::aeron_out::AeronOut>>,
    /// Receiver of messages for devices over Aeron (`aeron_receive`).
    inbound: Mutex<Option<std::thread::JoinHandle<()>>>,
    pub stats: QueueStats,
}

impl std::fmt::Debug for QueueHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueueHub").field("c2s", &self.c2s_dir).finish_non_exhaustive()
    }
}

impl QueueHub {
    pub fn open(cfg: &ServerConfig) -> anyhow::Result<Arc<Self>> {
        let q = cfg.queue.clone();
        let opts = journal_options(&q);
        let (c2s_dir, s2c_dir) = dirs(cfg);
        let app = Appender::open(&c2s_dir, opts.clone()).with_context(|| format!("opening {}", c2s_dir.display()))?;
        ensure_journal(&s2c_dir, &opts)?;
        // receiving over Aeron makes the gateway the s2c writer
        let s2c_writer = if q.aeron_receive {
            Some(Appender::open(&s2c_dir, opts.clone()).with_context(|| {
                format!(
                    "opening {} for [queue] aeron_receive (a local backend may be writing it)",
                    s2c_dir.display()
                )
            })?)
        } else {
            None
        };
        let aeron_out = if q.aeron_publish {
            #[cfg(feature = "aeron")]
            {
                crate::aeron_out::preflight(&ServerConfig {
                    aeron: zt_core::config::AeronConfig {
                        enabled: true,
                        ..cfg.aeron.clone()
                    },
                    ..cfg.clone()
                })?;
                let settings = crate::aeron_out::Settings::for_queue(cfg)?;
                Some(crate::aeron_out::AeronOut::start_with(settings, 1 << 16, false)?)
            }
            #[cfg(not(feature = "aeron"))]
            anyhow::bail!("[queue] aeron_publish needs a gateway built with Aeron support (cargo feature \"aeron\")")
        } else {
            None
        };
        #[cfg(not(feature = "aeron"))]
        if q.aeron_receive {
            anyhow::bail!("[queue] aeron_receive needs a gateway built with Aeron support (cargo feature \"aeron\")");
        }
        let snapshot_path = c2s_dir.with_file_name("c2s.hwm.json");
        let hwm = rebuild_hwm(&c2s_dir, &snapshot_path, app.journal_id(), app.next_index())?;
        let durable = Arc::new(watch::channel(app.durable_index()).0);
        {
            let d = durable.clone();
            app.on_durable(Arc::new(move |i| {
                d.send_replace(i);
            }));
        }
        let hub = Arc::new(Self {
            memory: q.durability == "memory",
            cfg: q,
            c2s_dir,
            s2c_dir: s2c_dir.clone(),
            c2s: Mutex::new(C2s { app, hwm, dirty: false }),
            durable,
            snapshot_path,
            waiters: Arc::new(Mutex::new(HashMap::new())),
            next_waiter: AtomicU64::new(1),
            stop: Arc::new(AtomicBool::new(false)),
            watcher: Mutex::new(None),
            aeron_out,
            inbound: Mutex::new(None),
            stats: QueueStats::default(),
        });
        let (waiters, stop) = (hub.waiters.clone(), hub.stop.clone());
        let strategy = if hub.cfg.idle == "low_latency" {
            IdleStrategy::Spin
        } else {
            IdleStrategy::Backoff
        };
        let t = std::thread::Builder::new()
            .name("lw-queue-s2c".into())
            .spawn(move || watch_s2c(s2c_dir, waiters, stop, strategy))?;
        *hub.watcher.lock() = Some(t);
        #[cfg(feature = "aeron")]
        if let Some(w) = s2c_writer {
            let t = adapter::start_inbound(cfg, w, hub.stop.clone())?;
            *hub.inbound.lock() = Some(t);
        }
        #[cfg(not(feature = "aeron"))]
        drop(s2c_writer);
        tracing::info!(c2s = %hub.c2s_dir.display(), s2c = %hub.s2c_dir.display(), durability = %hub.cfg.durability, "queues open");
        Ok(hub)
    }

    fn register(&self, peer: &str, n: Arc<Notify>) -> u64 {
        let id = self.next_waiter.fetch_add(1, Ordering::Relaxed);
        self.waiters.lock().entry(peer.to_owned()).or_default().push((id, n));
        id
    }

    fn unregister(&self, peer: &str, id: u64) {
        let mut w = self.waiters.lock();
        if let Some(v) = w.get_mut(peer) {
            v.retain(|(i, _)| *i != id);
            if v.is_empty() {
                w.remove(peer);
            }
        }
    }

    /// Writes the de-duplication snapshot if it changed (call periodically and at shutdown).
    pub fn housekeeping(&self) {
        let snap = {
            let mut c = self.c2s.lock();
            if !c.dirty {
                return;
            }
            c.dirty = false;
            Snapshot {
                journal: c.app.journal_id(),
                next_index: c.app.next_index(),
                entries: c.hwm.iter().map(|((p, j), n)| (p.clone(), *j, *n)).collect(),
            }
        };
        match serde_json::to_vec(&snap) {
            Ok(b) => {
                if let Err(e) = zt_core::identity::write_private_file(&self.snapshot_path, &b) {
                    tracing::warn!("cannot write {}: {e}", self.snapshot_path.display());
                    self.c2s.lock().dirty = true;
                }
            }
            Err(e) => tracing::warn!("queue snapshot: {e}"),
        }
    }

    pub fn snapshot(&self) -> Value {
        let s = &self.stats;
        let g = |c: &AtomicU64| c.load(Ordering::Relaxed);
        let (next, durable, devices) = {
            let c = self.c2s.lock();
            (c.app.next_index(), c.app.durable_index(), c.hwm.len())
        };
        json!({
            "durability": self.cfg.durability,
            "c2s_next_index": next,
            "c2s_durable_index": durable,
            "c2s_stored": g(&s.c2s_stored),
            "c2s_duplicates": g(&s.c2s_duplicates),
            "c2s_gaps": g(&s.c2s_gaps),
            "s2c_sent": g(&s.s2c_sent),
            "sessions": g(&s.sessions),
            "device_journals": devices,
        })
    }

    pub fn prometheus(&self, out: &mut String) {
        let s = &self.stats;
        let g = |c: &AtomicU64| c.load(Ordering::Relaxed);
        let (next, durable) = {
            let c = self.c2s.lock();
            (c.app.next_index(), c.app.durable_index())
        };
        let mut m = |name: &str, kind: &str, help: &str, v: u64| {
            out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} {kind}\n{name} {v}\n"));
        };
        m(
            "zt_queue_c2s_stored_total",
            "counter",
            "Device messages stored in c2s.",
            g(&s.c2s_stored),
        );
        m(
            "zt_queue_c2s_duplicates_total",
            "counter",
            "Re-sent device messages dropped (already stored).",
            g(&s.c2s_duplicates),
        );
        m(
            "zt_queue_c2s_gaps_total",
            "counter",
            "Device messages missing (pruned on the device before sending).",
            g(&s.c2s_gaps),
        );
        m("zt_queue_c2s_next_index", "gauge", "Next c2s journal index.", next);
        m(
            "zt_queue_c2s_undurable",
            "gauge",
            "c2s records not yet flushed to disk.",
            next.saturating_sub(durable),
        );
        m("zt_queue_s2c_sent_total", "counter", "Messages sent to devices.", g(&s.s2c_sent));
        m("zt_queue_sessions", "gauge", "Devices with an open queue session.", g(&s.sessions));
        if let Some(a) = &self.aeron_out {
            let st = a.stats();
            m(
                "zt_queue_aeron_published_total",
                "counter",
                "Device messages published over Aeron.",
                st.published.load(Ordering::Relaxed),
            );
            m(
                "zt_queue_aeron_dropped_total",
                "counter",
                "Device messages not published over Aeron (queue full or pending overflow).",
                st.dropped_queue_full.load(Ordering::Relaxed) + st.dropped_pending_overflow.load(Ordering::Relaxed),
            );
        }
    }

    pub fn close(&self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.watcher.lock().take() {
            let _ = t.join();
        }
        if let Some(t) = self.inbound.lock().take() {
            let _ = t.join();
        }
        if let Some(a) = &self.aeron_out {
            a.shutdown(Duration::from_secs(1));
        }
        self.housekeeping();
        let c = self.c2s.lock();
        if !self.memory {
            let _ = c.app.flush();
        }
    }
}

/// The de-duplication table: the last snapshot, then every record after it.
fn rebuild_hwm(dir: &Path, snapshot: &Path, journal: u64, next: u64) -> anyhow::Result<HashMap<(String, u64), u64>> {
    let mut hwm = HashMap::new();
    let mut from = 0u64;
    if let Ok(b) = std::fs::read(snapshot) {
        match serde_json::from_slice::<Snapshot>(&b) {
            Ok(s) if s.journal == journal && s.next_index <= next => {
                from = s.next_index;
                for (p, j, n) in s.entries {
                    hwm.insert((p, j), n);
                }
            }
            Ok(_) => tracing::warn!("queue snapshot is for another journal; rebuilding from the journal"),
            Err(e) => tracing::warn!("queue snapshot unreadable ({e}); rebuilding from the journal"),
        }
    }
    if from < next {
        let mut t = Tailer::open(dir)?;
        match t.seek(from) {
            Ok(_) => {}
            Err(zt_journal::Error::Pruned(_, first)) => {
                tracing::warn!("queue snapshot predates retained records; rebuilding from index {first}");
                t.seek(first)?;
            }
            Err(e) => return Err(e.into()),
        }
        let mut n = 0u64;
        while let Some(e) = t.read()? {
            if let Some(env) = Envelope::decode(e.data) {
                let k = (env.peer.to_owned(), env.meta.origin_journal);
                let v = hwm.entry(k).or_insert(0);
                *v = (*v).max(env.meta.origin_index + 1);
            }
            n += 1;
        }
        if n > 0 {
            tracing::info!(records = n, "queue de-duplication table rebuilt from the journal");
        }
    }
    Ok(hwm)
}

/// Follows s2c and wakes the session of each addressed device.
fn watch_s2c(dir: PathBuf, waiters: Arc<Waiters>, stop: Arc<AtomicBool>, strategy: IdleStrategy) {
    let mut quiet = 0u32;
    while !stop.load(Ordering::Acquire) {
        let mut t = match Tailer::open(&dir).and_then(|mut t| t.to_end().map(|_| t)) {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!("queue s2c watcher: {e}");
                std::thread::sleep(Duration::from_secs(1));
                continue;
            }
        };
        t.set_verify(false);
        loop {
            if stop.load(Ordering::Acquire) {
                return;
            }
            match t.read() {
                Ok(Some(e)) => {
                    quiet = 0;
                    if let Some(peer) = envelope::peer_of(e.data) {
                        if let Some(v) = waiters.lock().get(peer) {
                            for (_, n) in v {
                                n.notify_one();
                            }
                        }
                    }
                }
                Ok(None) => {
                    quiet = quiet.saturating_add(1);
                    if strategy == IdleStrategy::Spin || quiet < 200 {
                        std::hint::spin_loop();
                    } else {
                        // asleep in the kernel until a backend appends (any process)
                        t.wait(Duration::from_millis(100));
                    }
                }
                Err(e) => {
                    tracing::warn!("queue s2c watcher: {e}; reopening");
                    // wake everyone: their own tailers will report the problem
                    for v in waiters.lock().values() {
                        for (_, n) in v {
                            n.notify_one();
                        }
                    }
                    std::thread::sleep(Duration::from_millis(200));
                    break;
                }
            }
        }
    }
}

/// One device's queue session.
pub async fn serve(st: Arc<ServerState>, session: Arc<Session>, tx: Tx, mut rx: Rx) -> anyhow::Result<()> {
    let hub = st.queue.clone().context("queues are disabled on this gateway")?;
    let me = session.peer_id().to_string();
    let hello = Hello::decode(&rx.expect(Opcode::QueueHello).await?)?;
    if hello.version != PROTOCOL_VERSION {
        anyhow::bail!("unsupported queue protocol version {}", hello.version);
    }
    let key = (me.clone(), hello.c2s_journal);
    let c2s_next = hub.c2s.lock().hwm.get(&key).copied().unwrap_or(0);

    // where s2c delivery starts: after what the device already has
    let s2c_dir = hub.s2c_dir.clone();
    let (want_journal, want_next) = (hello.s2c_journal, hello.s2c_next);
    let tailer = tokio::task::spawn_blocking(move || -> anyhow::Result<Tailer> {
        let mut t = Tailer::open(&s2c_dir)?;
        if want_journal == t.journal_id() {
            match t.seek(want_next) {
                Ok(_) => {}
                Err(zt_journal::Error::Pruned(_, first)) => {
                    t.seek(first)?;
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(t)
    })
    .await??;
    let s2c_journal = tailer.journal_id();
    let window = hello.window.min(hub.cfg.window).max(1) as usize;
    let max_frame = (hello.max_frame as usize).min(st.cfg.limits.max_frame_payload);
    let welcome = Welcome {
        version: PROTOCOL_VERSION,
        c2s_next,
        s2c_journal,
        s2c_start: tailer.index(),
        window: hub.cfg.window,
        max_message: hub.cfg.max_message_bytes as u32,
    };
    let mut tx = tx;
    tx.send(Opcode::QueueWelcome, &welcome.encode()).await?;
    tx.flush().await?;
    tracing::debug!(peer = %me, c2s_next, s2c_start = welcome.s2c_start, "queue session");
    hub.stats.sessions.fetch_add(1, Ordering::Relaxed);

    let (acked_tx, acked_rx) = watch::channel(welcome.s2c_start);
    let (ack_out_tx, ack_out_rx) = watch::channel(0u64);
    let ack_out_tx = Arc::new(ack_out_tx);
    let notify = Arc::new(Notify::new());
    let waiter = hub.register(&me, notify.clone());

    let sender = tokio::spawn(send_task(SendCtx {
        hub: hub.clone(),
        tx,
        tailer,
        me: me.clone(),
        s2c_journal,
        window,
        max_frame,
        notify,
        acked: acked_rx,
        ack_out: ack_out_rx,
    }));
    let (ack_tx, ack_rx) = mpsc::unbounded_channel::<(u64, u64)>();
    let acker = (!hub.memory).then(|| tokio::spawn(ack_loop(hub.durable.subscribe(), ack_rx, ack_out_tx.clone())));

    let result = async {
        let mut reasm = Reassembler::new(hub.cfg.max_message_bytes + envelope::HEADER + 256);
        loop {
            match rx.recv().await? {
                Received::Frame(Opcode::QueueData, b) => {
                    let now = unix_ns();
                    let mut ack = None;
                    let need;
                    {
                        let mut c = hub.c2s.lock();
                        let c = &mut *c;
                        let next = c.hwm.entry(key.clone()).or_insert(0);
                        let mut stored = 0u64;
                        let mut dups = 0u64;
                        let mut gaps = 0u64;
                        reasm.feed(&b, |m| {
                            let env = Envelope::decode(m).ok_or(zt_core::ZtError::Malformed("queue envelope"))?;
                            if env.meta.origin_journal != hello.c2s_journal {
                                return Err(zt_core::ZtError::Protocol("queue message from another journal".into()));
                            }
                            let idx = env.meta.origin_index;
                            if idx < *next {
                                dups += 1;
                            } else {
                                gaps += idx - *next;
                                let rec = Envelope {
                                    meta: Meta {
                                        recv_ts_ns: now,
                                        ..env.meta
                                    },
                                    peer: &me,
                                    payload: env.payload,
                                };
                                let at = c
                                    .app
                                    .append_with(rec.encoded_len(), |buf| rec.encode_into(buf))
                                    .map_err(|e| zt_core::ZtError::Protocol(format!("c2s journal: {e}")))?;
                                if let Some(a) = &hub.aeron_out {
                                    // hot path to remote backends: index first, for gap replay
                                    let mut m = Vec::with_capacity(8 + rec.encoded_len());
                                    m.extend_from_slice(&at.to_le_bytes());
                                    m.resize(8 + rec.encoded_len(), 0);
                                    rec.encode_into(&mut m[8..]);
                                    a.publish(crate::aeron_out::frame::Kind::QueueC2s, &m);
                                }
                                *next = idx + 1;
                                stored += 1;
                            }
                            ack = Some(*next);
                            Ok(())
                        })?;
                        if stored > 0 {
                            c.dirty = true;
                        }
                        need = c.app.next_index();
                        hub.stats.c2s_stored.fetch_add(stored, Ordering::Relaxed);
                        hub.stats.c2s_duplicates.fetch_add(dups, Ordering::Relaxed);
                        hub.stats.c2s_gaps.fetch_add(gaps, Ordering::Relaxed);
                    }
                    if let Some(a) = ack {
                        if hub.memory {
                            ack_out_tx.send_if_modified(|v| bump(v, a));
                        } else {
                            let _ = ack_tx.send((need, a));
                        }
                    }
                }
                Received::Frame(Opcode::QueueAck, b) => {
                    acked_tx.send_replace(decode_ack(&b)?);
                }
                Received::Closed => return Ok(()),
                Received::Frame(op, _) => anyhow::bail!("unexpected {op:?} on the queue stream"),
            }
        }
    }
    .await;
    hub.unregister(&me, waiter);
    hub.stats.sessions.fetch_sub(1, Ordering::Relaxed);
    sender.abort();
    if let Some(a) = acker {
        a.abort();
    }
    result
}

#[inline]
fn bump(v: &mut u64, t: u64) -> bool {
    if t > *v {
        *v = t;
        true
    } else {
        false
    }
}

/// Moves acknowledgement targets to the sender once the records are flushed.
async fn ack_loop(mut durable: watch::Receiver<u64>, mut rx: mpsc::UnboundedReceiver<(u64, u64)>, out: Arc<watch::Sender<u64>>) {
    let mut pending: VecDeque<(u64, u64)> = VecDeque::new();
    loop {
        tokio::select! {
            p = rx.recv() => match p {
                Some(p) => pending.push_back(p),
                None => return,
            },
            c = durable.changed() => if c.is_err() { return },
        }
        let d = *durable.borrow();
        let mut best = None;
        while let Some(&(need, target)) = pending.front() {
            if need > d {
                break;
            }
            best = Some(target);
            pending.pop_front();
        }
        if let Some(t) = best {
            out.send_if_modified(|v| bump(v, t));
        }
    }
}

struct SendCtx {
    hub: Arc<QueueHub>,
    tx: Tx,
    tailer: Tailer,
    me: String,
    s2c_journal: u64,
    window: usize,
    max_frame: usize,
    notify: Arc<Notify>,
    acked: watch::Receiver<u64>,
    ack_out: watch::Receiver<u64>,
}

/// The one task that writes the stream: messages for this device (read
/// straight from s2c) and acknowledgements of its messages, flushed together.
async fn send_task(mut c: SendCtx) -> anyhow::Result<()> {
    let mut inflight: VecDeque<u64> = VecDeque::new();
    let mut fb = FrameBuilder::new(c.max_frame);
    let mut frames = Vec::new();
    let mut buf = Vec::new();
    let mut ack_sent = 0u64;
    loop {
        let a = *c.acked.borrow_and_update();
        while inflight.front().is_some_and(|i| *i < a) {
            inflight.pop_front();
        }
        let mut sent = 0u64;
        let mut read_any = false;
        while inflight.len() < c.window && frames.len() < 8 {
            let Some(e) = c.tailer.read()? else { break };
            read_any = true;
            if envelope::peer_of(e.data) != Some(c.me.as_str()) {
                continue;
            }
            let Some(env) = Envelope::decode(e.data) else {
                tracing::warn!(index = e.index, "malformed s2c envelope skipped");
                continue;
            };
            let wire = Envelope {
                meta: Meta {
                    origin_journal: c.s2c_journal,
                    origin_index: e.index,
                    ..env.meta
                },
                peer: "",
                payload: env.payload,
            };
            buf.resize(wire.encoded_len(), 0);
            wire.encode_into(&mut buf);
            fb.add(&buf, &mut frames);
            inflight.push_back(e.index);
            sent += 1;
        }
        fb.flush(&mut frames);
        let ack = *c.ack_out.borrow_and_update();
        let wrote = !frames.is_empty() || ack > ack_sent;
        for f in frames.drain(..) {
            c.tx.send(Opcode::QueueData, &f).await?;
        }
        if ack > ack_sent {
            c.tx.send(Opcode::QueueAck, &encode_ack(ack)).await?;
            ack_sent = ack;
        }
        if wrote {
            c.tx.flush().await?;
            c.hub.stats.s2c_sent.fetch_add(sent, Ordering::Relaxed);
        }
        if wrote || read_any {
            continue;
        }
        tokio::select! {
            _ = c.notify.notified() => {}
            r = c.ack_out.changed() => r?,
            r = c.acked.changed() => r?,
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
    }
}

/// Writes messages to devices (the s2c journal's single writer).
pub struct BackendWriter {
    app: Appender,
}

impl std::fmt::Debug for BackendWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackendWriter").finish_non_exhaustive()
    }
}

impl BackendWriter {
    pub fn open(cfg: &ServerConfig) -> anyhow::Result<Self> {
        let (_, s2c) = dirs(cfg);
        let app = Appender::open(&s2c, journal_options(&cfg.queue))
            .with_context(|| format!("opening {} (another backend writer may be running)", s2c.display()))?;
        Ok(Self { app })
    }

    /// Queues one message for `device` (its peer id); returns the s2c index.
    pub fn send(&mut self, device: &str, msg_type: u16, correlation_id: u64, payload: &[u8]) -> anyhow::Result<u64> {
        let env = Envelope {
            meta: Meta {
                msg_type,
                correlation_id,
                send_ts_ns: unix_ns(),
                ..Meta::default()
            },
            peer: device,
            payload,
        };
        Ok(self.app.append_with(env.encoded_len(), |b| env.encode_into(b))?)
    }

    pub fn flush(&self) -> anyhow::Result<()> {
        Ok(self.app.flush()?)
    }
}

/// A backend reader of c2s (named: resumes where it stopped).
pub fn c2s_reader(cfg: &ServerConfig, name: &str) -> anyhow::Result<Tailer> {
    let (c2s, _) = dirs(cfg);
    Ok(Tailer::named(&c2s, name)?)
}

/// Aeron adapter: messages for devices from backends on other hosts.
#[cfg(feature = "aeron")]
mod adapter {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use zt_core::config::ServerConfig;
    use zt_journal::envelope::{unix_ns, Envelope, Meta};
    use zt_journal::{Appender, Tailer};

    use crate::aeron_out::frame::Kind;
    use crate::aeron_out::{ManagedDriver, Settings, Subscriber};

    /// Subscribes to `queue.aeron_receive_channel` and stores each message
    /// in s2c once ((source, sequence) de-duplicates re-sends).
    pub fn start_inbound(cfg: &ServerConfig, mut w: Appender, stop: Arc<AtomicBool>) -> anyhow::Result<std::thread::JoinHandle<()>> {
        let base = Settings::for_queue(cfg)?;
        // whoever else runs the driver (event stream or the fan-out); else our own
        let own_driver = (!cfg.aeron.enabled && !cfg.queue.aeron_publish)
            .then(|| base.managed.clone())
            .flatten();
        let dir = base.driver_dir();
        let channel = cfg.queue.aeron_receive_channel.clone();
        let stream = cfg.queue.aeron_receive_stream_id;
        let spin = cfg.queue.idle == "low_latency";
        // what was already stored, per source
        let mut hwm: HashMap<u64, u64> = HashMap::new();
        if let Ok(mut t) = Tailer::open(w.dir()) {
            t.set_verify(false);
            while let Ok(Some(e)) = t.read() {
                if let Some(env) = Envelope::decode(e.data) {
                    if env.meta.origin_journal != 0 {
                        let v = hwm.entry(env.meta.origin_journal).or_insert(0);
                        *v = (*v).max(env.meta.origin_index + 1);
                    }
                }
            }
        }
        Ok(std::thread::Builder::new().name("lw-queue-aeron-in".into()).spawn(move || {
            let mut backoff = Duration::from_millis(200);
            while !stop.load(Ordering::Acquire) {
                let driver = match &own_driver {
                    Some((exe, d)) => match ManagedDriver::start(exe, d, spin) {
                        Ok(d) => Some(d),
                        Err(e) => {
                            tracing::warn!("queue Aeron receiver: {e:#}");
                            std::thread::sleep(backoff);
                            backoff = (backoff * 2).min(Duration::from_secs(10));
                            continue;
                        }
                    },
                    None => None,
                };
                let mut sub = match Subscriber::connect(dir.as_deref(), &channel, stream, driver) {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!("queue Aeron receiver: {e:#}");
                        std::thread::sleep(backoff);
                        backoff = (backoff * 2).min(Duration::from_secs(10));
                        continue;
                    }
                };
                tracing::info!(%channel, stream, "queue Aeron receiver up");
                backoff = Duration::from_millis(200);
                let mut idle = 0u32;
                let mut last_warn = Instant::now() - Duration::from_secs(60);
                while !stop.load(Ordering::Acquire) {
                    let r = sub.poll(
                        |h, body| {
                            if h.kind != Kind::QueueS2c {
                                return;
                            }
                            let Some(env) = Envelope::decode(body) else { return };
                            if env.peer.is_empty() {
                                return;
                            }
                            let src = env.meta.origin_journal;
                            if src != 0 {
                                let next = hwm.entry(src).or_insert(0);
                                if env.meta.origin_index < *next {
                                    return; // a re-send
                                }
                                *next = env.meta.origin_index + 1;
                            }
                            let rec = Envelope {
                                meta: Meta {
                                    recv_ts_ns: unix_ns(),
                                    ..env.meta
                                },
                                ..env
                            };
                            if let Err(e) = w.append_with(rec.encoded_len(), |b| rec.encode_into(b)) {
                                if last_warn.elapsed() > Duration::from_secs(10) {
                                    last_warn = Instant::now();
                                    tracing::error!("queue Aeron receiver: s2c journal: {e}");
                                }
                            }
                        },
                        256,
                    );
                    match r {
                        Ok(0) => {
                            idle = idle.saturating_add(1);
                            if spin || idle < 1000 {
                                std::hint::spin_loop();
                            } else if idle < 3000 {
                                std::thread::yield_now();
                            } else {
                                std::thread::sleep(Duration::from_micros(200));
                            }
                        }
                        Ok(_) => idle = 0,
                        Err(e) => {
                            tracing::warn!("queue Aeron receiver: {e:#}; reconnecting");
                            break;
                        }
                    }
                    if !sub.healthy() {
                        tracing::warn!("queue Aeron receiver lost its media driver; reconnecting");
                        break;
                    }
                }
            }
        })?)
    }
}
