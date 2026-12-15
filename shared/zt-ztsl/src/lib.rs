//! ZTSL secure channel.
//!
//! Every QUIC stream after the handshake carries ZTSL frames. Each direction
//! has its own sender and receiver object with no shared state, so a stream
//! is full-duplex without any lock on the hot path.
//!
//! Per frame the sender does one AES-256-GCM seal and one HMAC over a short
//! fixed-size input, then issues a single write. The receiver checks the
//! header bounds before allocating, enforces strict sequence order, and
//! opens the frame.
//!
//! Security properties:
//! * opcode, epoch, sequence, session and stream are in the AEAD associated
//!   data, so a frame cannot be replayed, reordered, retyped or moved to
//!   another stream or session;
//! * keys ratchet forward after a configurable number of frames or seconds,
//!   and old keys are erased (forward secrecy between epochs);
//! * both ends keep a keyed state chain over every frame and compare heads in
//!   periodic checkpoints.

#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use zt_core::chain::StateChain;
use zt_core::crypto::{AEAD_TAG_LEN, SECRET_LEN};
use zt_core::frame::{self, FrameHeader, HEADER_LEN};
use zt_core::keyschedule::{Direction, TrafficKeys, SESSION_ID_LEN};
use zt_core::opcode::Opcode;
use zt_core::replay::StrictSequence;
use zt_core::{Result, ZtError, PROTOCOL_VERSION};
use zt_sgcp::Session;

/// Tunable channel parameters, all taken from configuration.
#[derive(Debug, Clone)]
pub struct ChannelParams {
    pub max_payload: usize,
    pub rekey_after_frames: u64,
    pub rekey_after: Duration,
    pub checkpoint_every: u64,
}

pub struct SecureSender<W> {
    w: W,
    keys: TrafficKeys,
    seq: u64,
    frames_in_epoch: u64,
    epoch_started: Instant,
    chain: StateChain,
    since_checkpoint: u64,
    session_id: [u8; SESSION_ID_LEN],
    stream_id: u64,
    params: ChannelParams,
    buf: Vec<u8>,
}

impl<W> std::fmt::Debug for SecureSender<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecureSender")
            .field("stream_id", &self.stream_id)
            .field("epoch", &self.keys.epoch())
            .finish()
    }
}

pub struct SecureReceiver<R> {
    r: R,
    keys: TrafficKeys,
    seq: StrictSequence,
    chain: StateChain,
    session_id: [u8; SESSION_ID_LEN],
    stream_id: u64,
    params: ChannelParams,
}

impl<R> std::fmt::Debug for SecureReceiver<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecureReceiver")
            .field("stream_id", &self.stream_id)
            .field("epoch", &self.keys.epoch())
            .finish()
    }
}

/// Wraps the two halves of a QUIC stream into a secure channel.
pub fn open_channel<R, W>(
    session: &Session,
    stream_id: u64,
    r: R,
    w: W,
    params: ChannelParams,
) -> Result<(SecureSender<W>, SecureReceiver<R>)>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    if params.max_payload == 0 || params.rekey_after_frames == 0 || params.checkpoint_every == 0 {
        return Err(ZtError::Config("invalid channel parameters".into()));
    }
    let (send_keys, recv_keys) = session.stream_keys(stream_id)?;
    let send_dir = Direction::sending(session.role());
    let recv_dir = Direction::receiving(session.role());
    let sid = *session.session_id();
    let sender = SecureSender {
        w,
        keys: send_keys,
        seq: 0,
        frames_in_epoch: 0,
        epoch_started: Instant::now(),
        chain: StateChain::new(session.chain_key(send_dir, stream_id)?, &sid),
        since_checkpoint: 0,
        session_id: sid,
        stream_id,
        params: params.clone(),
        buf: Vec::with_capacity(HEADER_LEN + params.max_payload.min(64 * 1024) + AEAD_TAG_LEN),
    };
    let receiver = SecureReceiver {
        r,
        keys: recv_keys,
        seq: StrictSequence::new(),
        chain: StateChain::new(session.chain_key(recv_dir, stream_id)?, &sid),
        session_id: sid,
        stream_id,
        params,
    };
    Ok((sender, receiver))
}

fn chain_input(op: Opcode, epoch: u32, seq: u64, tag: &[u8]) -> [u8; 30] {
    // The GCM tag commits to the ciphertext, so chaining the tag (not the
    // payload) records the full frame content at constant cost.
    let mut d = [0u8; 30];
    d[0..2].copy_from_slice(&op.as_u16().to_be_bytes());
    d[2..6].copy_from_slice(&epoch.to_be_bytes());
    d[6..14].copy_from_slice(&seq.to_be_bytes());
    d[14..30].copy_from_slice(tag);
    d
}

impl<W: AsyncWrite + Unpin> SecureSender<W> {
    pub fn stream_id(&self) -> u64 {
        self.stream_id
    }
    pub fn epoch(&self) -> u32 {
        self.keys.epoch()
    }
    pub fn max_payload(&self) -> usize {
        self.params.max_payload
    }

    /// Lowers the payload limit to what the peer accepts. Never raises it.
    pub fn limit_payload(&mut self, peer_max: usize) {
        self.params.max_payload = self.params.max_payload.min(peer_max).max(1);
    }

    async fn write_frame(&mut self, op: Opcode, payload: &[u8]) -> Result<()> {
        if payload.len() > self.params.max_payload {
            return Err(ZtError::Limit("payload exceeds max_frame_payload"));
        }
        let len = (payload.len() + AEAD_TAG_LEN) as u32;
        let header = FrameHeader {
            version: PROTOCOL_VERSION,
            opcode: op,
            epoch: self.keys.epoch(),
            seq: self.seq,
            len,
        };
        let hb = header.encode();
        let aad = frame::aad(&hb, &self.session_id, self.stream_id);
        self.buf.clear();
        self.buf.extend_from_slice(payload);
        self.keys.aead().seal(self.seq, &aad, &mut self.buf)?;
        let tag_start = self.buf.len() - AEAD_TAG_LEN;
        self.chain
            .append(0, &chain_input(op, header.epoch, header.seq, &self.buf[tag_start..]));
        // Header and body are written back to back without copying them
        // together; QUIC coalesces them into the same packet.
        self.w.write_all(&hb).await?;
        self.w.write_all(&self.buf).await?;
        self.seq += 1;
        self.frames_in_epoch += 1;
        self.since_checkpoint += 1;
        Ok(())
    }

    /// Sends one application frame, inserting checkpoint and key-update
    /// frames when due.
    pub async fn send(&mut self, op: Opcode, payload: &[u8]) -> Result<()> {
        if matches!(op, Opcode::KeyUpdate | Opcode::Checkpoint) {
            return Err(ZtError::Protocol("reserved control opcode".into()));
        }
        self.write_frame(op, payload).await?;
        if self.since_checkpoint >= self.params.checkpoint_every {
            let head: [u8; SECRET_LEN] = self.chain.head();
            self.write_frame(Opcode::Checkpoint, &head).await?;
            self.since_checkpoint = 0;
        }
        if self.frames_in_epoch >= self.params.rekey_after_frames || self.epoch_started.elapsed() >= self.params.rekey_after {
            self.rekey().await?;
        }
        Ok(())
    }

    /// Announces and performs a key update. The announcement is protected by
    /// the old key; everything after it uses the new key.
    pub async fn rekey(&mut self) -> Result<()> {
        self.write_frame(Opcode::KeyUpdate, &[]).await?;
        self.keys.ratchet()?;
        self.seq = 0;
        self.frames_in_epoch = 0;
        self.epoch_started = Instant::now();
        Ok(())
    }

    pub async fn flush(&mut self) -> Result<()> {
        self.w.flush().await?;
        Ok(())
    }

    /// Sends a final checkpoint and closes the write side.
    pub async fn finish(mut self) -> Result<W> {
        let head = self.chain.head();
        self.write_frame(Opcode::Checkpoint, &head).await?;
        self.w.flush().await?;
        self.w.shutdown().await?;
        Ok(self.w)
    }
}

/// Result of a receive.
#[derive(Debug, PartialEq, Eq)]
pub enum Received {
    Frame(Opcode, Vec<u8>),
    /// Peer closed the stream cleanly at a frame boundary.
    Closed,
}

impl<R: AsyncRead + Unpin> SecureReceiver<R> {
    pub fn stream_id(&self) -> u64 {
        self.stream_id
    }
    pub fn epoch(&self) -> u32 {
        self.keys.epoch()
    }

    /// Receives the next application frame. Key updates and checkpoints are
    /// handled internally. A checkpoint mismatch is returned as an error so
    /// the caller can lower the peer's trust score and close the session.
    pub async fn recv(&mut self) -> Result<Received> {
        loop {
            let mut hb = [0u8; HEADER_LEN];
            // Distinguish clean EOF before a header from a truncated frame.
            let n = read_full_or_eof(&mut self.r, &mut hb).await?;
            if n == 0 {
                return Ok(Received::Closed);
            }
            let header = FrameHeader::decode(&hb, self.params.max_payload)?;
            if header.epoch != self.keys.epoch() {
                return Err(ZtError::Auth("frame from wrong key epoch"));
            }
            self.seq.check(header.seq)?;
            let mut body = vec![0u8; header.len as usize];
            self.r.read_exact(&mut body).await?;
            let tag: [u8; AEAD_TAG_LEN] = body[body.len() - AEAD_TAG_LEN..].try_into().expect("len >= tag");
            let aad = frame::aad(&hb, &self.session_id, self.stream_id);
            self.keys.aead().open(header.seq, &aad, &mut body)?;
            match header.opcode {
                Opcode::Checkpoint => {
                    if body.len() != SECRET_LEN || !self.chain.matches(&body) {
                        return Err(ZtError::Auth("state chain checkpoint mismatch"));
                    }
                    self.chain.append(0, &chain_input(header.opcode, header.epoch, header.seq, &tag));
                }
                Opcode::KeyUpdate => {
                    if !body.is_empty() {
                        return Err(ZtError::Malformed("key update carries data"));
                    }
                    self.chain.append(0, &chain_input(header.opcode, header.epoch, header.seq, &tag));
                    self.keys.ratchet()?;
                    self.seq.reset();
                }
                op => {
                    self.chain.append(0, &chain_input(op, header.epoch, header.seq, &tag));
                    return Ok(Received::Frame(op, body));
                }
            }
        }
    }

    /// Receives a frame and requires a specific opcode.
    pub async fn expect(&mut self, want: Opcode) -> Result<Vec<u8>> {
        match self.recv().await? {
            Received::Frame(op, body) if op == want => Ok(body),
            Received::Frame(op, _) => Err(ZtError::Protocol(format!("expected {want:?}, received {op:?}"))),
            Received::Closed => Err(ZtError::Protocol(format!("stream closed while waiting for {want:?}"))),
        }
    }
}

async fn read_full_or_eof<R: AsyncRead + Unpin>(r: &mut R, buf: &mut [u8]) -> Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = r.read(&mut buf[filled..]).await?;
        if n == 0 {
            if filled == 0 {
                return Ok(0);
            }
            return Err(ZtError::Malformed("stream ended inside a frame header"));
        }
        filled += n;
    }
    Ok(filled)
}

/// Runs a handshake over in-memory pipes. Used by tests in this and other crates.
#[doc(hidden)]
pub mod testing {
    use super::*;
    use std::sync::Arc;
    use zt_core::identity::{IdentityKeyPair, PublicIdentity};
    use zt_sgcp::{AuthorizedClient, ClientAuthorizer, HandshakeParams};

    struct AllowAll;
    impl ClientAuthorizer for AllowAll {
        fn authorize(&self, c: &PublicIdentity) -> Result<AuthorizedClient> {
            Ok(AuthorizedClient {
                peer_id: c.peer_id(),
                name: "test".into(),
            })
        }
    }

    /// Returns (client session, server session).
    pub async fn session_pair() -> (Session, Session) {
        let cid = Arc::new(IdentityKeyPair::generate().expect("keygen"));
        let sid = Arc::new(IdentityKeyPair::generate().expect("keygen"));
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (mut cr, mut cw) = tokio::io::split(a);
        let (mut sr, mut sw) = tokio::io::split(b);
        let p = HandshakeParams { clock_skew_ms: 30_000 };
        let sid2 = sid.clone();
        let p2 = p.clone();
        let server = tokio::spawn(async move { zt_sgcp::server_handshake(&mut sr, &mut sw, &sid2, &AllowAll, b"t", &p2).await });
        let c = zt_sgcp::client_handshake(&mut cr, &mut cw, &cid, sid.public(), b"t", &p)
            .await
            .expect("client");
        let s = server.await.expect("join").expect("server");
        (c, s)
    }

    pub fn params() -> ChannelParams {
        ChannelParams {
            max_payload: 64 * 1024,
            rekey_after_frames: 1 << 20,
            rekey_after: Duration::from_secs(600),
            checkpoint_every: 1024,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    #[tokio::test]
    async fn frames_flow_both_ways_with_rekey_and_checkpoints() {
        let (c, s) = session_pair().await;
        let (c_io, s_io) = tokio::io::duplex(1 << 20);
        let (cr, cw) = tokio::io::split(c_io);
        let (sr, sw) = tokio::io::split(s_io);
        let p = ChannelParams {
            rekey_after_frames: 7,
            checkpoint_every: 3,
            ..params()
        };
        let (mut ctx, mut crx) = open_channel(&c, 4, cr, cw, p.clone()).unwrap();
        let (mut stx, mut srx) = open_channel(&s, 4, sr, sw, p).unwrap();

        let writer = tokio::spawn(async move {
            for i in 0u32..50 {
                ctx.send(Opcode::Data, &i.to_be_bytes()).await.unwrap();
            }
            assert!(ctx.epoch() >= 5);
            ctx.finish().await.unwrap();
        });
        for i in 0u32..50 {
            assert_eq!(srx.recv().await.unwrap(), Received::Frame(Opcode::Data, i.to_be_bytes().to_vec()));
        }
        assert_eq!(srx.recv().await.unwrap(), Received::Closed);
        writer.await.unwrap();

        stx.send(Opcode::Data, b"reply").await.unwrap();
        stx.flush().await.unwrap();
        assert_eq!(crx.expect(Opcode::Data).await.unwrap(), b"reply");
    }

    #[tokio::test]
    async fn tampered_frame_rejected() {
        let (c, s) = session_pair().await;
        let mut wire = Vec::new();
        {
            let (mut tx, _) = open_channel(&c, 0, tokio::io::empty(), &mut wire, params()).unwrap();
            tx.send(Opcode::Data, b"amount=100").await.unwrap();
        }
        for pos in [5usize, 13, HEADER_LEN + 2, wire.len() - 1] {
            let mut bad = wire.clone();
            bad[pos] ^= 0x01;
            let (_, mut rx) = open_channel(&s, 0, bad.as_slice(), tokio::io::sink(), params()).unwrap();
            assert!(rx.recv().await.is_err(), "flip at {pos} accepted");
        }
        let (_, mut rx) = open_channel(&s, 0, wire.as_slice(), tokio::io::sink(), params()).unwrap();
        assert_eq!(rx.recv().await.unwrap(), Received::Frame(Opcode::Data, b"amount=100".to_vec()));
    }

    #[tokio::test]
    async fn replay_and_cross_stream_rejected() {
        let (c, s) = session_pair().await;
        let mut wire = Vec::new();
        {
            let (mut tx, _) = open_channel(&c, 0, tokio::io::empty(), &mut wire, params()).unwrap();
            tx.send(Opcode::Data, b"pay").await.unwrap();
        }
        let mut doubled = wire.clone();
        doubled.extend_from_slice(&wire);
        let (_, mut rx) = open_channel(&s, 0, doubled.as_slice(), tokio::io::sink(), params()).unwrap();
        rx.recv().await.unwrap();
        assert!(rx.recv().await.is_err());
        let (_, mut other) = open_channel(&s, 8, wire.as_slice(), tokio::io::sink(), params()).unwrap();
        assert!(other.recv().await.is_err());
    }

    #[tokio::test]
    async fn oversize_and_truncated_rejected() {
        let (c, s) = session_pair().await;
        let mut wire = Vec::new();
        {
            let small = ChannelParams {
                max_payload: 1024,
                ..params()
            };
            let (mut tx, _) = open_channel(&c, 0, tokio::io::empty(), &mut wire, params()).unwrap();
            tx.send(Opcode::Data, &vec![0u8; 4096]).await.unwrap();
            let (_, mut rx) = open_channel(&s, 0, wire.as_slice(), tokio::io::sink(), small).unwrap();
            assert!(rx.recv().await.is_err());
        }
        let cut = &wire[..wire.len() - 3];
        let (_, mut rx) = open_channel(&s, 0, cut, tokio::io::sink(), params()).unwrap();
        assert!(rx.recv().await.is_err());
        let (_, mut rx) = open_channel(&s, 0, &wire[..10], tokio::io::sink(), params()).unwrap();
        assert!(rx.recv().await.is_err());
    }

    #[tokio::test]
    async fn control_opcodes_reserved() {
        let (c, _) = session_pair().await;
        let mut wire = Vec::new();
        let (mut tx, _) = open_channel(&c, 0, tokio::io::empty(), &mut wire, params()).unwrap();
        assert!(tx.send(Opcode::KeyUpdate, b"").await.is_err());
        assert!(tx.send(Opcode::Checkpoint, b"").await.is_err());
    }
}

#[cfg(test)]
mod robustness {
    use super::testing::*;
    use super::*;

    #[tokio::test]
    async fn garbage_and_bitflips_never_panic() {
        let (c, s) = session_pair().await;
        // Pure garbage streams.
        for len in [1usize, 23, 24, 25, 40, 100, 5000] {
            for _ in 0..50 {
                let g = zt_core::crypto::random::<64>().unwrap().repeat(len / 64 + 1)[..len].to_vec();
                let (_, mut rx) = open_channel(&s, 0, g.as_slice(), tokio::io::sink(), params()).unwrap();
                assert!(rx.recv().await.is_err() || len == 0);
            }
        }
        // Every single-bit flip of a valid two-frame stream is rejected.
        let mut wire = Vec::new();
        {
            let (mut tx, _) = open_channel(&c, 0, tokio::io::empty(), &mut wire, params()).unwrap();
            tx.send(Opcode::Data, b"first").await.unwrap();
            tx.send(Opcode::Data, b"second").await.unwrap();
        }
        for bit in 0..wire.len() * 8 {
            let mut bad = wire.clone();
            bad[bit / 8] ^= 1 << (bit % 8);
            let (_, mut rx) = open_channel(&s, 0, bad.as_slice(), tokio::io::sink(), params()).unwrap();
            let a = rx.recv().await;
            let b = rx.recv().await;
            let both_ok =
                matches!(a, Ok(Received::Frame(_, ref p)) if p == b"first") && matches!(b, Ok(Received::Frame(_, ref p)) if p == b"second");
            assert!(!both_ok, "bit flip {bit} went undetected");
        }
    }
}
