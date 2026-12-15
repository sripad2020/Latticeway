//! Client side of VoQUIC.
//!
//! [`Endpoint`] belongs to one connection and is shared by every room the
//! device has open on it: it opens incoming voice datagrams (ZTSL-D) and
//! routes them by slot, and it accepts the file pipes the gateway opens
//! towards this device. [`Room`] is one seat: a VoQUIC control stream plus
//! the room's share of datagrams and pipes. The desktop app drives a `Room`
//! from the Pulse Relay engine in its WebView; `lwclient call` drives one
//! from the terminal.
//!
//! [`e2e`] holds the post-quantum end-to-end primitives members use between
//! themselves (the gateway never sees these keys): signatures with the
//! device's enrolled Ed25519 + ML-DSA-87 identity and pairwise keys from a
//! hybrid X25519 + ML-KEM-1024 exchange.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{bail, Context};
use bytes::Bytes;
use parking_lot::Mutex;
use serde_json::{json, Value};
use tokio::sync::{mpsc, Semaphore};
use zt_common::service::ServiceId;
use zt_core::opcode::Opcode;
use zt_sgcp::Session;
use zt_voquic::control;
use zt_voquic::dgram::{self, Opener, Sealer};
use zt_ztsl::{ChannelParams, Received};

use crate::client::{open_service, Client, Tx};

/// Unacknowledged bytes of one incoming file pipe held for the application.
pub const PIPE_WINDOW: usize = 8 << 20;
const EVENT_QUEUE: usize = 1024;
const DATAGRAM_QUEUE: usize = 256;

/// Something that happened in a room, for the application.
#[derive(Debug)]
pub enum Event {
    /// One control message (JSON text).
    Control(Vec<u8>),
    /// One voice datagram: `[0x01][from u16][payload]`.
    Datagram(Bytes),
    /// The gateway opened a file pipe towards us.
    PipeOpen {
        id: u64,
        header: Value,
    },
    PipeData {
        id: u64,
        data: Vec<u8>,
    },
    PipeEnd {
        id: u64,
    },
    PipeReset {
        id: u64,
    },
    /// The control stream ended.
    Closed(String),
}

struct Sink {
    events: mpsc::Sender<Event>,
    dgrams: mpsc::Sender<Bytes>,
}

/// VoQUIC state of one connection.
pub struct Endpoint {
    conn: quinn::Connection,
    session: Arc<Session>,
    channel: ChannelParams,
    sealer: Mutex<Sealer>,
    rooms: Mutex<HashMap<u8, Sink>>,
    credits: Mutex<HashMap<u64, Arc<Semaphore>>>,
    next_pipe: AtomicU64,
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("voquic::Endpoint").finish()
    }
}

impl Endpoint {
    pub(crate) fn start(
        conn: quinn::Connection,
        session: Arc<Session>,
        channel: ChannelParams,
        rekey_after_frames: u64,
        rekey_after_secs: u64,
    ) -> anyhow::Result<Arc<Self>> {
        let e = Arc::new(Self {
            conn,
            sealer: Mutex::new(Sealer::new(
                &session,
                rekey_after_frames,
                std::time::Duration::from_secs(rekey_after_secs),
            )?),
            session,
            channel,
            rooms: Mutex::new(HashMap::new()),
            credits: Mutex::new(HashMap::new()),
            next_pipe: AtomicU64::new(1),
        });
        tokio::spawn(e.clone().read_datagrams());
        Ok(e)
    }

    /// Largest voice datagram (before the slot byte and ZTSL-D overhead) the path carries.
    pub fn max_datagram(&self) -> usize {
        self.conn.max_datagram_size().unwrap_or(1200).saturating_sub(dgram::OVERHEAD + 1)
    }

    async fn read_datagrams(self: Arc<Self>) {
        let Ok(mut opener) = Opener::new(self.session.clone()) else {
            return;
        };
        while let Ok(pkt) = self.conn.read_datagram().await {
            let Ok(plain) = opener.open(&pkt) else { continue };
            if plain.len() < 2 {
                continue;
            }
            let rooms = self.rooms.lock();
            if let Some(s) = rooms.get(&plain[0]) {
                // A full queue means the application is behind: drop stale voice.
                let _ = s.dgrams.try_send(Bytes::copy_from_slice(&plain[1..]));
            }
        }
    }

    /// A file pipe the gateway opened towards us (its first frame already read).
    pub(crate) async fn incoming_pipe(self: Arc<Self>, header: Value, _tx: Tx, mut rx: crate::client::Rx) -> anyhow::Result<()> {
        let slot = header.get("slot").and_then(Value::as_u64).unwrap_or(256);
        let events = {
            let rooms = self.rooms.lock();
            let Some(s) = u8::try_from(slot).ok().and_then(|s| rooms.get(&s)) else {
                bail!("pipe for unknown slot {slot}");
            };
            s.events.clone()
        };
        let id = self.next_pipe.fetch_add(1, Ordering::Relaxed);
        let credit = Arc::new(Semaphore::new(PIPE_WINDOW));
        self.credits.lock().insert(id, credit.clone());
        let r = async {
            events.send(Event::PipeOpen { id, header }).await?;
            loop {
                match rx.recv().await {
                    Ok(Received::Frame(Opcode::VoqPipeData, data)) => {
                        // Wait until the application has consumed enough: memory stays bounded
                        // and the backpressure travels through QUIC to the sender.
                        credit.acquire_many(data.len().min(PIPE_WINDOW) as u32).await?.forget();
                        events.send(Event::PipeData { id, data }).await?;
                    }
                    Ok(Received::Frame(Opcode::VoqPipeEnd, _)) => {
                        events.send(Event::PipeEnd { id }).await?;
                        return Ok::<(), anyhow::Error>(());
                    }
                    _ => {
                        events.send(Event::PipeReset { id }).await?;
                        return Ok(());
                    }
                }
            }
        }
        .await;
        self.credits.lock().remove(&id);
        r
    }

    /// Returns consumed bytes of an incoming pipe to its window.
    pub fn pipe_credit(&self, id: u64, bytes: usize) {
        if let Some(c) = self.credits.lock().get(&id) {
            c.add_permits(bytes.min(PIPE_WINDOW));
        }
    }

    fn send_datagram(&self, slot: u8, dg: &[u8]) -> bool {
        if self.conn.datagram_send_buffer_space() < dg.len() + dgram::OVERHEAD + 1 {
            return false; // never queue stale voice; the caller keeps it for rewind
        }
        let mut plain = Vec::with_capacity(dg.len() + 1);
        plain.push(slot);
        plain.extend_from_slice(dg);
        let sealed = self.sealer.lock().seal(&plain);
        match sealed {
            Ok(pkt) => self.conn.send_datagram(Bytes::from(pkt)).is_ok(),
            Err(_) => false,
        }
    }

    /// Connection statistics for the network panel.
    pub fn stats(&self) -> Value {
        let s = self.conn.stats();
        let rtt = self.conn.rtt().as_secs_f64() * 1000.0;
        json!({
            "smoothedRtt": rtt, "rtt": rtt, "minRtt": s.path.min_rtt.as_secs_f64() * 1000.0,
            "cwnd": s.path.cwnd, "lostPackets": s.path.lost_packets, "sentPackets": s.path.sent_packets,
            "congestionEvents": s.path.congestion_events, "mtu": s.path.current_mtu,
            "datagramsSent": s.frame_tx.datagram, "datagramsReceived": s.frame_rx.datagram,
            "bytesSent": s.udp_tx.bytes, "bytesReceived": s.udp_rx.bytes,
            "addr": self.conn.remote_address().to_string(), "maxDatagram": self.max_datagram(),
            "session": self.session.session_id_hex(),
        })
    }
}

/// One seat in a room.
pub struct Room {
    ep: Arc<Endpoint>,
    slot: Arc<Mutex<Option<u8>>>,
    ctl: mpsc::Sender<Vec<u8>>,
    closed: Arc<AtomicBool>,
}

impl std::fmt::Debug for Room {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("voquic::Room").field("slot", &*self.slot.lock()).finish()
    }
}

fn is_welcome(msg: &[u8]) -> Option<u8> {
    const NEEDLE: &[u8] = b"\"welcome\"";
    if !msg.windows(NEEDLE.len()).any(|w| w == NEEDLE) {
        return None;
    }
    let v: Value = serde_json::from_slice(msg).ok()?;
    if v.get("t")? != "welcome" {
        return None;
    }
    v.get("conn")?.get("slot")?.as_u64().and_then(|s| u8::try_from(s).ok())
}

impl Room {
    /// Opens a VoQUIC control stream. Send `hello` with [`Room::send`] next.
    /// Events (control messages, voice, pipes) arrive on the returned receiver
    /// until `Event::Closed`.
    pub async fn open(client: &Client) -> anyhow::Result<(Self, mpsc::Receiver<Event>)> {
        let ep = client.voquic()?;
        let (mut tx, mut rx) = open_service(&ep.conn, &ep.session, &ep.channel, ServiceId::Voquic).await?;
        let (ev_tx, ev_rx) = mpsc::channel(EVENT_QUEUE);
        let (dg_tx, mut dg_rx) = mpsc::channel::<Bytes>(DATAGRAM_QUEUE);
        let (ctl_tx, mut ctl_rx) = mpsc::channel::<Vec<u8>>(EVENT_QUEUE);
        let slot: Arc<Mutex<Option<u8>>> = Arc::new(Mutex::new(None));
        let closed = Arc::new(AtomicBool::new(false));

        // writer
        let closed_w = closed.clone();
        tokio::spawn(async move {
            while let Some(m) = ctl_rx.recv().await {
                if control::send(&mut tx, &m).await.is_err() {
                    break;
                }
                while let Ok(m) = ctl_rx.try_recv() {
                    if control::send(&mut tx, &m).await.is_err() {
                        break;
                    }
                }
                if tx.flush().await.is_err() {
                    break;
                }
            }
            closed_w.store(true, Ordering::Relaxed);
            let _ = tx.finish().await;
        });

        // voice: forward datagrams for our slot into the event stream
        let ev_dg = ev_tx.clone();
        tokio::spawn(async move {
            while let Some(d) = dg_rx.recv().await {
                if ev_dg.send(Event::Datagram(d)).await.is_err() {
                    break;
                }
            }
        });

        // reader
        let (ep_r, slot_r, closed_r) = (ep.clone(), slot.clone(), closed.clone());
        tokio::spawn(async move {
            let mut asm = control::Reassembler::new(64 << 20);
            let reason = loop {
                match rx.recv().await {
                    Ok(Received::Frame(op, body)) => match asm.push(op, body) {
                        Ok(Some(msg)) => {
                            if let Some(s) = is_welcome(&msg) {
                                let mut cur = slot_r.lock();
                                if let Some(old) = cur.replace(s) {
                                    ep_r.rooms.lock().remove(&old);
                                }
                                ep_r.rooms.lock().insert(
                                    s,
                                    Sink {
                                        events: ev_tx.clone(),
                                        dgrams: dg_tx.clone(),
                                    },
                                );
                            }
                            if ev_tx.send(Event::Control(msg)).await.is_err() {
                                break "application closed the room".to_string();
                            }
                        }
                        Ok(None) => {}
                        Err(e) => break format!("{e}"),
                    },
                    Ok(Received::Closed) => break "the gateway ended the session".to_string(),
                    Err(e) => break format!("{e}"),
                }
            };
            closed_r.store(true, Ordering::Relaxed);
            if let Some(s) = slot_r.lock().take() {
                ep_r.rooms.lock().remove(&s);
            }
            let _ = ev_tx.send(Event::Closed(reason)).await;
        });

        Ok((
            Self {
                ep,
                slot,
                ctl: ctl_tx,
                closed,
            },
            ev_rx,
        ))
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    pub fn slot(&self) -> Option<u8> {
        *self.slot.lock()
    }

    pub fn endpoint(&self) -> &Arc<Endpoint> {
        &self.ep
    }

    /// Sends one control message (JSON text).
    pub async fn send(&self, msg: Vec<u8>) -> anyhow::Result<()> {
        self.ctl.send(msg).await.map_err(|_| anyhow::anyhow!("room closed"))
    }

    /// Queues one control message without waiting (keeps the caller's order).
    pub fn try_send(&self, msg: Vec<u8>) -> anyhow::Result<()> {
        self.ctl.try_send(msg).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => anyhow::anyhow!("too many control messages queued"),
            mpsc::error::TrySendError::Closed(_) => anyhow::anyhow!("room closed"),
        })
    }

    /// Sends one voice datagram `[0x01][to u16][payload]`. Returns false when it
    /// was not sent (offline, or the path is congested and it would be stale).
    pub fn send_datagram(&self, dg: &[u8]) -> bool {
        match self.slot() {
            Some(s) if !self.is_closed() => self.ep.send_datagram(s, dg),
            _ => false,
        }
    }

    /// Opens a file pipe to another member. `header` carries `to`, `fileId`, `chunk`.
    pub async fn open_pipe(&self, mut header: Value) -> anyhow::Result<PipeWriter> {
        let slot = self.slot().context("not in a room yet")?;
        header["slot"] = json!(slot);
        let (mut tx, mut rx) = open_service(&self.ep.conn, &self.ep.session, &self.ep.channel, ServiceId::Voquic).await?;
        tx.send(Opcode::VoqPipeOpen, header.to_string().as_bytes()).await?;
        tx.flush().await?;
        let refused = Arc::new(Mutex::new(None::<String>));
        let r2 = refused.clone();
        tokio::spawn(async move {
            if let Ok(Received::Frame(Opcode::VoqPipeReset, body)) = rx.recv().await {
                let why = serde_json::from_slice::<Value>(&body)
                    .ok()
                    .and_then(|v| v.get("reason").and_then(Value::as_str).map(String::from))
                    .unwrap_or_else(|| "the gateway closed the pipe".into());
                *r2.lock() = Some(why);
            }
        });
        Ok(PipeWriter { tx: Some(tx), refused })
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        if let Some(s) = self.slot.lock().take() {
            self.ep.rooms.lock().remove(&s);
        }
    }
}

/// Sending half of a file pipe.
pub struct PipeWriter {
    tx: Option<Tx>,
    refused: Arc<Mutex<Option<String>>>,
}

impl std::fmt::Debug for PipeWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PipeWriter").finish()
    }
}

impl PipeWriter {
    /// Writes bytes; resolves once QUIC flow control has accepted them.
    pub async fn write(&mut self, data: &[u8]) -> anyhow::Result<()> {
        if let Some(why) = self.refused.lock().clone() {
            bail!("{why}");
        }
        let tx = self.tx.as_mut().context("pipe closed")?;
        for c in data.chunks(tx.max_payload().max(1)) {
            tx.send(Opcode::VoqPipeData, c).await?;
        }
        tx.flush().await?;
        Ok(())
    }

    /// Ends the pipe cleanly.
    pub async fn finish(&mut self) -> anyhow::Result<()> {
        if let Some(mut tx) = self.tx.take() {
            tx.send(Opcode::VoqPipeEnd, &[]).await?;
            tx.finish().await?;
        }
        Ok(())
    }

    /// Aborts the pipe; the receiver keeps what it has and resumes later.
    pub async fn reset(&mut self) {
        if let Some(mut tx) = self.tx.take() {
            let _ = tx.send(Opcode::VoqPipeReset, &[]).await;
            let _ = tx.finish().await;
        }
    }
}

/// Post-quantum end-to-end primitives used between room members.
pub mod e2e {
    use std::collections::HashMap;
    use std::sync::Arc;

    use parking_lot::Mutex;
    use zt_core::codec::{Reader, Writer};
    use zt_core::crypto::{self, kem_respond, KemOffer, KemReply, KemStatic, Secret};
    use zt_core::identity::{HybridSignature, IdentityKeyPair, PeerId, PublicIdentity};
    use zt_core::{Result, ZtError};

    fn domain(purpose: &str) -> Result<String> {
        if purpose.is_empty() || purpose.len() > 32 || !purpose.bytes().all(|b| b.is_ascii_lowercase() || b == b'-') {
            return Err(ZtError::Malformed("signature purpose"));
        }
        Ok(format!("{} {purpose}", zt_voquic::SIGN_DOMAIN))
    }

    /// This device's public identity, encoded for other members.
    pub fn public_identity(id: &IdentityKeyPair) -> Vec<u8> {
        let mut w = Writer::new();
        id.public().encode(&mut w);
        w.finish()
    }

    /// Signs with the enrolled hybrid identity (Ed25519 + ML-DSA-87).
    pub fn sign(id: &IdentityKeyPair, purpose: &str, msg: &[u8]) -> Result<Vec<u8>> {
        Ok(id.sign(&domain(purpose)?, msg)?.to_bytes())
    }

    /// Verifies a member's signature. The identity must hash to the peer id
    /// the gateway attested for that member, so keys cannot be substituted.
    pub fn verify(identity: &[u8], expected_peer: &str, purpose: &str, msg: &[u8], sig: &[u8]) -> Result<()> {
        let mut r = Reader::new(identity);
        let pubid = PublicIdentity::decode(&mut r)?;
        r.finish()?;
        if pubid.peer_id() != PeerId::parse(expected_peer)? {
            return Err(ZtError::Auth("identity does not match the attested peer id"));
        }
        pubid.verify(&domain(purpose)?, msg, &HybridSignature::from_bytes(sig)?)
    }

    fn pair_key(secret: &Secret, ctx: &[u8]) -> Result<[u8; 32]> {
        let mut k = [0u8; 32];
        crypto::hkdf_expand(secret, "zt voquic pair key", ctx, &mut k)?;
        Ok(k)
    }

    /// Answers a member's published KEM offer. Returns the reply to send them
    /// and the 32-byte pairwise key.
    pub fn encapsulate(offer: &[u8], ctx: &[u8]) -> Result<(Vec<u8>, [u8; 32])> {
        let (reply, secret) = kem_respond(&KemOffer::from_bytes(offer)?)?;
        Ok((reply.to_bytes(), pair_key(&secret, ctx)?))
    }

    /// Per-room reusable KEM keys of this device, erased when dropped.
    #[derive(Debug, Default)]
    pub struct Keyring {
        rooms: Mutex<HashMap<String, Arc<KemStatic>>>,
    }

    impl Keyring {
        fn get(&self, room: &str) -> Result<Arc<KemStatic>> {
            let mut g = self.rooms.lock();
            if let Some(k) = g.get(room) {
                return Ok(k.clone());
            }
            let k = Arc::new(KemStatic::generate()?);
            g.insert(room.to_string(), k.clone());
            Ok(k)
        }

        /// Our offer for a room (published in our signed introduction).
        pub fn offer(&self, room: &str) -> Result<Vec<u8>> {
            Ok(self.get(room)?.offer().to_bytes())
        }

        /// Recovers the pairwise key from a member's reply to our offer.
        pub fn decapsulate(&self, room: &str, reply: &[u8], ctx: &[u8]) -> Result<[u8; 32]> {
            let secret = self.get(room)?.decapsulate(&KemReply::from_bytes(reply)?)?;
            pair_key(&secret, ctx)
        }

        pub fn forget(&self, room: &str) {
            self.rooms.lock().remove(room);
        }

        /// Erases every room key (when the client is locked).
        pub fn forget_all(&self) {
            self.rooms.lock().clear();
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn signatures_are_bound_to_the_attested_peer() {
            let a = IdentityKeyPair::generate().unwrap();
            let b = IdentityKeyPair::generate().unwrap();
            let ida = public_identity(&a);
            let sig = sign(&a, "msg", b"hello").unwrap();
            verify(&ida, a.peer_id().as_str(), "msg", b"hello", &sig).unwrap();
            assert!(verify(&ida, a.peer_id().as_str(), "msg", b"hellO", &sig).is_err());
            assert!(
                verify(&ida, a.peer_id().as_str(), "intro", b"hello", &sig).is_err(),
                "purpose is bound"
            );
            assert!(
                verify(&ida, b.peer_id().as_str(), "msg", b"hello", &sig).is_err(),
                "identity must match the peer id"
            );
            assert!(sign(&a, "Bad Purpose", b"x").is_err());
        }

        #[test]
        fn pairwise_kem_agrees() {
            let ring = Keyring::default();
            let offer = ring.offer("room1").unwrap();
            assert_eq!(offer, ring.offer("room1").unwrap(), "one offer per room");
            let (reply, k1) = encapsulate(&offer, b"room1|a|b").unwrap();
            assert_eq!(ring.decapsulate("room1", &reply, b"room1|a|b").unwrap(), k1);
            assert_ne!(ring.decapsulate("room1", &reply, b"room1|a|c").unwrap(), k1, "context is bound");
            ring.forget("room1");
            assert_ne!(ring.offer("room1").unwrap(), offer);
        }
    }
}
