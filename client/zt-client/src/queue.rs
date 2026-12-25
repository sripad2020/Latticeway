//! Device side of the persistent application queues (`[queue]`).
//!
//! Two journals under `queue.dir` (next to client.toml by default):
//!
//! * `c2s/`: written by the application ([`Producer`], `lwclient queue send`);
//!   the bridge sends it to the gateway.
//! * `s2c/`: written by the bridge with what the gateway delivers; the
//!   application reads it ([`consumer`], `lwclient queue tail`).
//!
//! The bridge ([`run_bridge`], `lwclient queue run`) keeps both in step over
//! the device's post-quantum QUIC session: it resumes after reconnects,
//! re-sends what the gateway has not acknowledged, and acknowledges s2c
//! messages only once they are stored (flushed, with `durability = "disk"`).
//! Applications see messages as soon as they are appended.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use parking_lot::Mutex;
use serde_json::{json, Value};
use tokio::sync::{mpsc, watch};
use zt_common::queue::{decode_ack, encode_ack, FrameBuilder, Hello, Reassembler, Welcome, PROTOCOL_VERSION};
use zt_common::service::ServiceId;
use zt_core::config::{ClientConfig, QueueConfig};
use zt_core::opcode::Opcode;
use zt_journal::envelope::{self, unix_ns, Envelope, Meta};
use zt_journal::{Appender, Durability, IdleStrategy, Options, Tailer};
use zt_ztsl::Received;

use crate::client::{Client, Tx};
use crate::supervisor::Supervisor;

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

/// `c2s` and `s2c` directories of this device.
pub fn dirs(cfg: &ClientConfig) -> (PathBuf, PathBuf) {
    let base = cfg.resolve(&cfg.queue.dir);
    (base.join("c2s"), base.join("s2c"))
}

fn ensure_journal(dir: &Path, opts: &Options) -> anyhow::Result<()> {
    if zt_journal::info(dir).is_err() {
        match Appender::open(dir, opts.clone()) {
            Ok(a) => drop(a),
            Err(zt_journal::Error::Locked(_)) => {}
            Err(e) => return Err(e).with_context(|| format!("creating journal {}", dir.display())),
        }
    }
    Ok(())
}

/// Wakes a bridge's sender as soon as a producer in the same process
/// appends (a poller thread does it for producers in other processes).
#[derive(Debug, Default)]
pub struct Wake {
    notify: tokio::sync::Notify,
}

impl Wake {
    #[inline]
    pub fn wake(&self) {
        self.notify.notify_one();
    }
}

/// Writes application messages to the gateway (the c2s journal's single writer).
pub struct Producer {
    app: Appender,
    wake: Option<Arc<Wake>>,
}

impl std::fmt::Debug for Producer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Producer")
            .field("next", &self.app.next_index())
            .finish_non_exhaustive()
    }
}

impl Producer {
    pub fn open(cfg: &ClientConfig) -> anyhow::Result<Self> {
        let (c2s, _) = dirs(cfg);
        let app = Appender::open(&c2s, journal_options(&cfg.queue))
            .with_context(|| format!("opening {} (another application may be writing it)", c2s.display()))?;
        Ok(Self { app, wake: None })
    }

    /// Wakes `bridge`'s sender at once on every send (same process).
    pub fn with_bridge(mut self, bridge: &Bridge) -> Self {
        self.wake = Some(bridge.wake.clone());
        self
    }

    /// Queues one message; returns its c2s index (its sequence number).
    #[inline]
    pub fn send(&mut self, msg_type: u16, correlation_id: u64, payload: &[u8]) -> anyhow::Result<u64> {
        let env = Envelope {
            meta: Meta {
                msg_type,
                correlation_id,
                send_ts_ns: unix_ns(),
                ..Meta::default()
            },
            peer: "",
            payload,
        };
        let i = self.app.append_with(env.encoded_len(), |b| env.encode_into(b))?;
        if let Some(w) = &self.wake {
            w.wake();
        }
        Ok(i)
    }

    pub fn next_index(&self) -> u64 {
        self.app.next_index()
    }

    pub fn flush(&self) -> anyhow::Result<()> {
        Ok(self.app.flush()?)
    }
}

/// Reads what the gateway delivered (named: resumes where it stopped).
pub fn consumer(cfg: &ClientConfig, name: &str) -> anyhow::Result<Tailer> {
    let (c2s, s2c) = dirs(cfg);
    let opts = journal_options(&cfg.queue);
    ensure_journal(&c2s, &opts)?;
    ensure_journal(&s2c, &opts)?;
    Ok(Tailer::named(&s2c, name)?)
}

#[derive(Debug, Default)]
pub struct BridgeStats {
    pub sent: AtomicU64,
    pub acked: AtomicU64,
    pub received: AtomicU64,
    pub sessions: AtomicU64,
    pub connected: AtomicBool,
}

/// The device's bridge between its journals and the gateway.
pub struct Bridge {
    cfg: QueueConfig,
    c2s_dir: PathBuf,
    s2c: Mutex<Appender>,
    durable: Arc<watch::Sender<u64>>,
    wake: Arc<Wake>,
    pub stats: BridgeStats,
}

impl std::fmt::Debug for Bridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bridge").field("c2s", &self.c2s_dir).finish_non_exhaustive()
    }
}

impl Bridge {
    /// Opens the journals (the bridge is the s2c writer: one per device).
    pub fn open(cfg: &ClientConfig) -> anyhow::Result<Arc<Self>> {
        if !cfg.queue.enabled {
            anyhow::bail!("queues are disabled in this client's configuration ([queue] enabled = false)");
        }
        let opts = journal_options(&cfg.queue);
        let (c2s, s2c) = dirs(cfg);
        ensure_journal(&c2s, &opts)?;
        let app = Appender::open(&s2c, opts).with_context(|| format!("opening {} (is another bridge running?)", s2c.display()))?;
        let durable = Arc::new(watch::channel(app.durable_index()).0);
        {
            let d = durable.clone();
            app.on_durable(Arc::new(move |i| {
                d.send_replace(i);
            }));
        }
        Ok(Arc::new(Self {
            cfg: cfg.queue.clone(),
            c2s_dir: c2s,
            s2c: Mutex::new(app),
            durable,
            wake: Arc::new(Wake::default()),
            stats: BridgeStats::default(),
        }))
    }

    pub fn snapshot(&self) -> Value {
        let s = &self.stats;
        json!({
            "connected": s.connected.load(Ordering::Relaxed),
            "sent": s.sent.load(Ordering::Relaxed),
            "acked": s.acked.load(Ordering::Relaxed),
            "received": s.received.load(Ordering::Relaxed),
            "sessions": s.sessions.load(Ordering::Relaxed),
        })
    }

    /// Runs the queues over one connection until it fails or closes.
    pub async fn session(self: &Arc<Self>, client: &Client) -> anyhow::Result<()> {
        let mut c2s = Tailer::open(&self.c2s_dir)?;
        let c2s_journal = c2s.journal_id();
        // what the last stored s2c message was: delivery resumes after it
        let (s2c_journal, s2c_next) = {
            let a = self.s2c.lock();
            match a.last().and_then(|(_, b)| Envelope::decode(b).map(|e| e.meta)) {
                Some(m) => (m.origin_journal, m.origin_index + 1),
                None => (0, 0),
            }
        };
        let max_frame = client.config().limits.max_frame_payload;
        let (mut tx, mut rx) = client.open_service(ServiceId::Queue).await?;
        let hello = Hello {
            version: PROTOCOL_VERSION,
            c2s_journal,
            s2c_journal,
            s2c_next,
            window: self.cfg.window,
            max_frame: max_frame as u32,
        };
        tx.send(Opcode::QueueHello, &hello.encode()).await?;
        tx.flush().await?;
        let welcome = match rx.recv().await? {
            Received::Frame(Opcode::QueueWelcome, b) => Welcome::decode(&b)?,
            Received::Frame(Opcode::Error, b) => anyhow::bail!("gateway: {}", String::from_utf8_lossy(&b)),
            other => anyhow::bail!("expected the queue welcome, got {other:?}"),
        };
        if welcome.version != PROTOCOL_VERSION {
            anyhow::bail!("gateway speaks queue protocol version {}", welcome.version);
        }
        // send from what the gateway still needs
        let start = match c2s.seek(welcome.c2s_next) {
            Ok(i) => i,
            Err(zt_journal::Error::Pruned(_, first)) => {
                tracing::warn!(wanted = welcome.c2s_next, first, "c2s messages were pruned before they were sent");
                c2s.seek(first)?
            }
            Err(e) => return Err(e.into()),
        };
        let window = welcome.window.min(self.cfg.window).max(1) as usize;
        self.stats.connected.store(true, Ordering::Relaxed);
        self.stats.sessions.fetch_add(1, Ordering::Relaxed);
        tracing::info!(c2s_from = start, s2c_from = s2c_next, "queue bridge connected");

        // producers in other processes: a poller nudges the sender (no data passes)
        let stop = Arc::new(AtomicBool::new(false));
        let strategy = if self.cfg.idle == "low_latency" {
            IdleStrategy::Spin
        } else {
            IdleStrategy::Backoff
        };
        let poller = {
            let (stop, wake, dir) = (stop.clone(), self.wake.clone(), self.c2s_dir.clone());
            std::thread::Builder::new()
                .name("lw-queue-c2s".into())
                .spawn(move || poll_c2s(dir, start, wake, stop, strategy))?
        };
        let (acked_tx, acked_rx) = watch::channel(start);
        let (ack_out_tx, ack_out_rx) = watch::channel(0u64);
        let ack_out_tx = Arc::new(ack_out_tx);
        let sender = tokio::spawn(send_task(SendCtx {
            bridge: self.clone(),
            tx,
            c2s,
            c2s_journal,
            window,
            max_message: welcome.max_message as usize,
            max_frame,
            acked: acked_rx,
            ack_out: ack_out_rx,
        }));
        let (ack_tx, ack_rx) = mpsc::unbounded_channel::<(u64, u64)>();
        let memory = self.cfg.durability == "memory";
        let acker = (!memory).then(|| tokio::spawn(ack_loop(self.durable.subscribe(), ack_rx, ack_out_tx.clone())));

        let result = async {
            let mut reasm = Reassembler::new(self.cfg.max_message_bytes.max(welcome.max_message as usize) + envelope::HEADER + 256);
            // the next gateway s2c index not stored yet
            let mut expect = if s2c_journal == welcome.s2c_journal { s2c_next } else { 0 };
            loop {
                match rx.recv().await? {
                    Received::Frame(Opcode::QueueData, b) => {
                        let now = unix_ns();
                        let mut ack = None;
                        let need;
                        {
                            let mut a = self.s2c.lock();
                            let mut n = 0u64;
                            reasm.feed(&b, |m| {
                                let env = Envelope::decode(m).ok_or(zt_core::ZtError::Malformed("queue envelope"))?;
                                if env.meta.origin_journal != welcome.s2c_journal {
                                    return Err(zt_core::ZtError::Protocol("s2c message from another journal".into()));
                                }
                                // below `expect`: already stored (a re-send)
                                if env.meta.origin_index >= expect {
                                    let rec = Envelope {
                                        meta: Meta {
                                            recv_ts_ns: now,
                                            ..env.meta
                                        },
                                        peer: "",
                                        payload: env.payload,
                                    };
                                    a.append_with(rec.encoded_len(), |buf| rec.encode_into(buf))
                                        .map_err(|e| zt_core::ZtError::Protocol(format!("s2c journal: {e}")))?;
                                    n += 1;
                                }
                                expect = expect.max(env.meta.origin_index + 1);
                                ack = Some(expect);
                                Ok(())
                            })?;
                            need = a.next_index();
                            self.stats.received.fetch_add(n, Ordering::Relaxed);
                        }
                        if let Some(t) = ack {
                            if memory {
                                ack_out_tx.send_if_modified(|v| bump(v, t));
                            } else {
                                let _ = ack_tx.send((need, t));
                            }
                        }
                    }
                    Received::Frame(Opcode::QueueAck, b) => {
                        acked_tx.send_replace(decode_ack(&b)?);
                    }
                    Received::Frame(Opcode::Error, b) => anyhow::bail!("gateway: {}", String::from_utf8_lossy(&b)),
                    Received::Closed => return Ok(()),
                    Received::Frame(op, _) => anyhow::bail!("unexpected {op:?} on the queue stream"),
                }
            }
        }
        .await;
        self.stats.connected.store(false, Ordering::Relaxed);
        stop.store(true, Ordering::Release);
        poller.thread().unpark();
        sender.abort();
        if let Some(a) = acker {
            a.abort();
        }
        let _ = tokio::task::spawn_blocking(move || poller.join()).await;
        result
    }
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

/// Watches c2s for producers in other processes and nudges the sender.
fn poll_c2s(dir: PathBuf, start: u64, wake: Arc<Wake>, stop: Arc<AtomicBool>, strategy: IdleStrategy) {
    let Ok(mut t) = Tailer::open(&dir) else { return };
    if t.seek(start).is_err() && t.to_end().is_err() {
        return;
    }
    t.set_verify(false);
    let mut quiet = 0u32;
    while !stop.load(Ordering::Acquire) {
        match t.read() {
            Ok(Some(_)) => {
                // drain, then nudge once
                while let Ok(Some(_)) = t.read() {}
                wake.wake();
                quiet = 0;
            }
            Ok(None) => {
                quiet = quiet.saturating_add(1);
                if strategy == IdleStrategy::Spin || quiet < 200 {
                    std::hint::spin_loop();
                } else {
                    // asleep until a producer appends (any process on this host)
                    t.wait(Duration::from_millis(100));
                }
            }
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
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
    bridge: Arc<Bridge>,
    tx: Tx,
    c2s: Tailer,
    c2s_journal: u64,
    window: usize,
    max_message: usize,
    max_frame: usize,
    acked: watch::Receiver<u64>,
    ack_out: watch::Receiver<u64>,
}

/// The one task that writes the stream: c2s messages (read straight from
/// the journal) and acknowledgements, flushed together.
async fn send_task(mut c: SendCtx) -> anyhow::Result<()> {
    let mut inflight: VecDeque<u64> = VecDeque::new();
    let mut fb = FrameBuilder::new(c.max_frame);
    let mut frames = Vec::new();
    let mut wire = Vec::new();
    let mut last_acked = *c.acked.borrow();
    let mut ack_sent = 0u64;
    loop {
        let a = *c.acked.borrow_and_update();
        if a > last_acked {
            c.bridge.stats.acked.fetch_add(a - last_acked, Ordering::Relaxed);
            last_acked = a;
        }
        while inflight.front().is_some_and(|i| *i < a) {
            inflight.pop_front();
        }
        let mut sent = 0u64;
        while inflight.len() < c.window && frames.len() < 8 {
            let Some(e) = c.c2s.read()? else { break };
            let Some(env) = Envelope::decode(e.data) else {
                tracing::warn!(index = e.index, "malformed c2s envelope skipped");
                continue;
            };
            if env.payload.len() > c.max_message {
                tracing::warn!(
                    index = e.index,
                    bytes = env.payload.len(),
                    "c2s message larger than the gateway accepts; skipped"
                );
                continue;
            }
            let w = Envelope {
                meta: Meta {
                    origin_journal: c.c2s_journal,
                    origin_index: e.index,
                    ..env.meta
                },
                peer: "",
                payload: env.payload,
            };
            wire.resize(w.encoded_len(), 0);
            w.encode_into(&mut wire);
            fb.add(&wire, &mut frames);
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
            c.bridge.stats.sent.fetch_add(sent, Ordering::Relaxed);
            continue;
        }
        tokio::select! {
            _ = c.bridge.wake.notify.notified() => {}
            r = c.ack_out.changed() => r?,
            r = c.acked.changed() => r?,
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
    }
}

/// Runs the bridge on whatever connection the supervisor holds, until `stop`.
pub async fn run_bridge(bridge: Arc<Bridge>, sup: Arc<Supervisor>, mut stop: watch::Receiver<bool>) -> anyhow::Result<()> {
    let mut backoff = Duration::from_millis(500);
    loop {
        if *stop.borrow() {
            return Ok(());
        }
        let Some(client) = sup.client().await else {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                _ = stop.changed() => {}
            }
            continue;
        };
        tokio::select! {
            r = bridge.session(&client) => match r {
                Ok(()) => backoff = Duration::from_millis(500),
                Err(e) => {
                    tracing::warn!("queue bridge: {e:#}; retrying in {backoff:?}");
                    tokio::select! {
                        _ = tokio::time::sleep(backoff) => {}
                        _ = stop.changed() => {}
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                }
            },
            _ = stop.changed() => return Ok(()),
        }
    }
}
