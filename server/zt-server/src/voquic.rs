//! Gateway side of VoQUIC: binds the relay hub to QUIC connections.
//!
//! Per connection (created when the first VoQUIC stream arrives):
//! * a datagram reader that opens ZTSL-D packets and hands voice to the hub;
//! * a path watcher that tells members when QUIC migrated the connection to
//!   a new network path (same post-quantum session, no reconnect);
//! * up to 256 **slots**, one per open room on that connection, so one
//!   device can be in several rooms at once. Datagrams carry the slot as
//!   their first plaintext byte.
//!
//! Per VoQUIC stream: either a control session (a member's seat in a room)
//! or a file pipe that the gateway forwards, frame by frame, to a stream it
//! opens towards the receiving device.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use anyhow::Context;
use bytes::Bytes;
use parking_lot::Mutex;
use serde_json::{json, Value};
use tokio::sync::{mpsc, watch};
use zt_core::opcode::Opcode;
use zt_core::trust::{TrustEngine, TrustEvent};
use zt_sgcp::Session;
use zt_voquic::dgram::{Opener, Sealer};
use zt_voquic::{control, Hub, Link, SessionId};
use zt_ztsl::{open_channel, ChannelParams, Received, SecureReceiver, SecureSender};

/// Control messages queued for one member before it is considered stuck.
const CONTROL_QUEUE: usize = 4096;
const PATH_POLL: Duration = Duration::from_millis(500);
/// At most one trust penalty per this interval for undecryptable datagrams.
const DG_PENALTY_EVERY: Duration = Duration::from_secs(10);

type Tx = SecureSender<quinn::SendStream>;
type Rx = SecureReceiver<quinn::RecvStream>;

/// One member seat's transport.
pub struct VoqLink {
    conn: quinn::Connection,
    session: Arc<Session>,
    slot: u8,
    ctl: mpsc::Sender<Value>,
    sealer: Arc<Mutex<Sealer>>,
    closing: watch::Sender<Option<String>>,
    path: Arc<Mutex<String>>,
    channel: ChannelParams,
}

impl std::fmt::Debug for VoqLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VoqLink").field("slot", &self.slot).finish()
    }
}

fn path_id(session: &Session, addr: &std::net::SocketAddr) -> String {
    let h = zt_core::crypto::hash(b"zt voquic path id", &[session.session_id(), addr.to_string().as_bytes()]);
    hex::encode(&h[..8])
}

impl Link for VoqLink {
    fn send_control(&self, msg: Value) {
        if self.ctl.try_send(msg).is_err() {
            self.close("control queue overflow");
        }
    }

    fn send_datagram(&self, data: Bytes) {
        let mut plain = Vec::with_capacity(1 + data.len());
        plain.push(self.slot);
        plain.extend_from_slice(&data);
        let sealed = self.sealer.lock().seal(&plain);
        if let Ok(pkt) = sealed {
            // quinn drops the oldest queued datagram when its buffer is full:
            // stale voice is discarded, never sent late.
            let _ = self.conn.send_datagram(Bytes::from(pkt));
        }
    }

    fn close(&self, reason: &str) {
        // The first reason wins: a later "session ended" must not hide "left" or "client revoked".
        self.closing.send_if_modified(|r| {
            if r.is_none() {
                *r = Some(reason.to_string());
                true
            } else {
                false
            }
        });
    }

    fn addr(&self) -> String {
        self.conn.remote_address().to_string()
    }

    fn conn_info(&self) -> Value {
        json!({"session": self.session.session_id_hex(), "path": self.path.lock().clone(), "slot": self.slot,
               "transport": "QUIC + ZTSL (X25519+ML-KEM-1024, Ed25519+ML-DSA-87)"})
    }
}

/// VoQUIC state of one connection.
pub struct VoqConn {
    conn: quinn::Connection,
    session: Arc<Session>,
    sealer: Arc<Mutex<Sealer>>,
    slots: Mutex<HashMap<u8, SessionId>>,
    path: Arc<Mutex<String>>,
}

/// Lazily created per connection.
#[derive(Default)]
pub struct VoqCell(OnceLock<Arc<VoqConn>>);

impl VoqCell {
    pub fn get(&self) -> Option<&Arc<VoqConn>> {
        self.0.get()
    }

    fn get_or_start(&self, ctx: &Ctx) -> anyhow::Result<Arc<VoqConn>> {
        if let Some(v) = self.0.get() {
            return Ok(v.clone());
        }
        let sealer = Sealer::new(&ctx.session, ctx.rekey_after_frames, ctx.rekey_after)?;
        let v = Arc::new(VoqConn {
            conn: ctx.conn.clone(),
            session: ctx.session.clone(),
            sealer: Arc::new(Mutex::new(sealer)),
            slots: Mutex::new(HashMap::new()),
            path: Arc::new(Mutex::new(path_id(&ctx.session, &ctx.conn.remote_address()))),
        });
        if self.0.set(v.clone()).is_ok() {
            tokio::spawn(read_datagrams(ctx.hub.clone(), v.clone(), ctx.trust.clone()));
            tokio::spawn(watch_path(ctx.hub.clone(), v.clone()));
        }
        Ok(self.0.get().expect("set above").clone())
    }
}

/// What a VoQUIC stream handler needs from the connection.
pub struct Ctx {
    pub hub: Arc<Hub<VoqLink>>,
    pub conn: quinn::Connection,
    pub session: Arc<Session>,
    pub trust: Arc<TrustEngine>,
    pub channel: ChannelParams,
    pub rekey_after_frames: u64,
    pub rekey_after: Duration,
    pub max_control_bytes: usize,
    pub audit: Arc<dyn Fn(&'static str, Value) + Send + Sync>,
}

async fn read_datagrams(hub: Arc<Hub<VoqLink>>, v: Arc<VoqConn>, trust: Arc<TrustEngine>) {
    let Ok(mut opener) = Opener::new(v.session.clone()) else { return };
    let mut last_penalty: Option<Instant> = None;
    while let Ok(pkt) = v.conn.read_datagram().await {
        match opener.open(&pkt) {
            Ok(plain) if plain.len() > 1 => {
                let sid = v.slots.lock().get(&plain[0]).copied();
                if let Some(sid) = sid {
                    hub.on_datagram(sid, &plain[1..]);
                }
            }
            Ok(_) => {}
            Err(_) => {
                // QUIC already authenticated this packet, so an inner layer
                // failure means the peer itself sent garbage or replays.
                if last_penalty.is_none_or(|t| t.elapsed() >= DG_PENALTY_EVERY) {
                    last_penalty = Some(Instant::now());
                    trust.record(TrustEvent::AuthFailure);
                }
            }
        }
    }
}

async fn watch_path(hub: Arc<Hub<VoqLink>>, v: Arc<VoqConn>) {
    let mut addr = v.conn.remote_address();
    loop {
        tokio::select! {
            _ = v.conn.closed() => return,
            _ = tokio::time::sleep(PATH_POLL) => {}
        }
        let now = v.conn.remote_address();
        if now != addr {
            *v.path.lock() = path_id(&v.session, &now);
            let sids: Vec<SessionId> = v.slots.lock().values().copied().collect();
            for sid in sids {
                hub.on_path_change(sid, &addr.to_string(), &now.to_string());
            }
            addr = now;
        }
    }
}

/// Serves one VoQUIC stream whose first frame has been read.
pub async fn serve_stream(ctx: Ctx, cell: Arc<VoqCell>, tx: Tx, mut rx: Rx) -> anyhow::Result<()> {
    let (op, first) = match rx.recv().await? {
        Received::Frame(op, body) => (op, body),
        Received::Closed => return Ok(()),
    };
    match op {
        Opcode::VoqControl | Opcode::VoqControlPart => serve_control(ctx, cell, tx, rx, op, first).await,
        Opcode::VoqPipeOpen => serve_pipe(ctx, cell, tx, rx, first).await,
        other => anyhow::bail!("unexpected {other:?} opening a VoQUIC stream"),
    }
}

async fn serve_control(ctx: Ctx, cell: Arc<VoqCell>, mut tx: Tx, mut rx: Rx, op: Opcode, first: Vec<u8>) -> anyhow::Result<()> {
    let v = cell.get_or_start(&ctx)?;
    let slot = {
        let slots = v.slots.lock();
        (0..=u8::MAX).find(|s| !slots.contains_key(s))
    };
    let Some(slot) = slot else {
        control::send(&mut tx, br#"{"t":"error","reason":"too many rooms on one connection"}"#).await?;
        tx.finish().await?;
        return Ok(());
    };
    let (ctl_tx, mut ctl_rx) = mpsc::channel::<Value>(CONTROL_QUEUE);
    let (closing, mut closed_rx) = watch::channel(None::<String>);
    let link = Arc::new(VoqLink {
        conn: ctx.conn.clone(),
        session: ctx.session.clone(),
        slot,
        ctl: ctl_tx,
        sealer: v.sealer.clone(),
        closing,
        path: v.path.clone(),
        channel: ctx.channel.clone(),
    });
    let sid = ctx
        .hub
        .attach(link.clone(), ctx.session.peer_id().as_str(), ctx.session.peer_name());
    v.slots.lock().insert(slot, sid);

    // Writer: drains the member's queue; on close, says why and ends the stream.
    let writer = tokio::spawn(async move {
        loop {
            tokio::select! {
                msg = ctl_rx.recv() => {
                    let Some(msg) = msg else { break };
                    control::send(&mut tx, msg.to_string().as_bytes()).await?;
                    // Coalesce whatever else is already queued into the same flush.
                    while let Ok(m) = ctl_rx.try_recv() {
                        control::send(&mut tx, m.to_string().as_bytes()).await?;
                    }
                    tx.flush().await?;
                }
                changed = closed_rx.changed() => {
                    let reason = closed_rx.borrow().clone();
                    if changed.is_err() || reason.is_some() {
                        while let Ok(m) = ctl_rx.try_recv() {
                            control::send(&mut tx, m.to_string().as_bytes()).await?;
                        }
                        if let Some(r) = reason {
                            control::send(&mut tx, json!({"t": "closed", "reason": r}).to_string().as_bytes()).await?;
                        }
                        break;
                    }
                }
            }
        }
        tx.finish().await?;
        Ok::<(), anyhow::Error>(())
    });

    // Reader: reassembles control messages and feeds the hub.
    let hub = ctx.hub.clone();
    let max = ctx.max_control_bytes;
    let mut closed_rx2 = link.closing.subscribe();
    let reader = async {
        let mut asm = control::Reassembler::new(max);
        let mut next = Some((op, first));
        loop {
            let (op, body) = match next.take() {
                Some(f) => f,
                None => match rx.recv().await? {
                    Received::Frame(op, body) => (op, body),
                    Received::Closed => return Ok::<(), anyhow::Error>(()),
                },
            };
            if let Some(msg) = asm.push(op, body)? {
                // Malformed JSON is ignored, like any other undecodable message.
                if let Ok(val) = serde_json::from_slice::<Value>(&msg) {
                    hub.on_control(sid, &val);
                }
            }
        }
    };
    let result = tokio::select! {
        r = reader => r,
        _ = closed_rx2.wait_for(|r| r.is_some()) => Ok(()),
    };
    ctx.hub.detach(sid);
    v.slots.lock().remove(&slot);
    link.close("session ended");
    let _ = tokio::time::timeout(Duration::from_secs(5), writer).await;
    result
}

async fn serve_pipe(ctx: Ctx, cell: Arc<VoqCell>, mut tx: Tx, mut rx: Rx, header: Vec<u8>) -> anyhow::Result<()> {
    let refuse = |why: &str| json!({"t": "pipe_refused", "reason": why}).to_string();
    let header: Value = serde_json::from_slice(&header).context("pipe header is not JSON")?;
    let slot = header
        .get("slot")
        .and_then(Value::as_u64)
        .and_then(|s| u8::try_from(s).ok())
        .unwrap_or(0);
    let sid = cell.get().and_then(|v| v.slots.lock().get(&slot).copied());
    let route = match sid
        .ok_or("no VoQUIC session for this slot")
        .and_then(|sid| ctx.hub.pipe_route(sid, &header))
    {
        Ok(r) => r,
        Err(why) => {
            tx.send(Opcode::VoqPipeReset, refuse(why).as_bytes()).await?;
            tx.finish().await?;
            return Ok(());
        }
    };
    let target = route.target.clone();
    let mut out_header = route.header.clone();
    out_header["slot"] = json!(target.slot);

    // Open a stream to the receiving device, below control streams in priority.
    let (send, recv) = target.conn.open_bi().await.context("opening a stream to the receiver")?;
    let _ = send.set_priority(zt_voquic::PIPE_PRIORITY);
    let stream_id = u64::from(send.id());
    let (mut ttx, _trx) = open_channel(&target.session, stream_id, recv, send, target.channel.clone())?;
    ttx.send(Opcode::VoqPipeOpen, out_header.to_string().as_bytes()).await?;

    let mut bytes = 0u64;
    let outcome: &str = loop {
        match rx.recv().await {
            Ok(Received::Frame(Opcode::VoqPipeData, body)) => {
                bytes += body.len() as u64;
                if ttx.send(Opcode::VoqPipeData, &body).await.is_err() {
                    break "receiver gone";
                }
            }
            Ok(Received::Frame(Opcode::VoqPipeEnd, _)) => {
                ttx.send(Opcode::VoqPipeEnd, &[]).await.ok();
                break "complete";
            }
            Ok(Received::Frame(Opcode::VoqPipeReset, _)) | Ok(Received::Closed) | Err(_) => {
                ttx.send(Opcode::VoqPipeReset, &[]).await.ok();
                break "interrupted";
            }
            Ok(Received::Frame(op, _)) => {
                ttx.send(Opcode::VoqPipeReset, &[]).await.ok();
                (ctx.audit)(
                    "voquic_pipe_violation",
                    json!({"peer_id": ctx.session.peer_id().to_string(), "opcode": format!("{op:?}")}),
                );
                ctx.trust.record(TrustEvent::PolicyViolation);
                break "protocol violation";
            }
        }
    };
    ttx.finish().await.ok();
    tx.finish().await.ok();
    ctx.hub.add_file_bytes(bytes);
    (ctx.audit)(
        "voquic_pipe",
        json!({"room": route.room, "from_peer": route.from_peer, "to_peer": route.to_peer,
               "file": route.header.get("fileId"), "bytes": bytes, "outcome": outcome}),
    );
    Ok(())
}

/// Counters for the status file.
pub fn snapshot(hub: &Hub<VoqLink>, enabled: bool) -> Value {
    let mut v = hub.snapshot();
    v["enabled"] = json!(enabled);
    v
}
