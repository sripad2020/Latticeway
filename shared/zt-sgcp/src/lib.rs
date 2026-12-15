//! SGCP handshake (State Graph Cryptographic Protocol, hardened).
//!
//! Runs over the first bidirectional stream of a QUIC connection. The outer
//! QUIC/TLS 1.3 layer already encrypts it; SGCP adds post-quantum mutual
//! authentication and keys that do not depend on the TLS certificate PKI.
//!
//! ```text
//! Client                                             Server
//! ClientHello: random, time, client identity,
//!              X25519 pub, ML-KEM-1024 key  ------>
//!                                                    authorise client identity
//!                                                    encapsulate, derive master
//!              <------  ServerHello: random, session id, server identity,
//!                       X25519 pub, ML-KEM ct, Sig_server(TH1), Finished_server
//! check server identity == pinned identity
//! verify signature and Finished, derive master
//! ClientFinish: Sig_client(TH2), Finished_client --->
//!                                                    verify, session established
//! ```
//!
//! TH1 covers both hello messages and the QUIC channel binding, so a session
//! cannot be relayed across QUIC connections. Fixes relative to the draft:
//! the handshake key is derived (it was undefined), H is SHA-384 with domain
//! separation (it was undefined), the version and suite are inside the signed
//! transcript, and ephemeral keys are consumed so they cannot be reused.

#![forbid(unsafe_code)]

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use zt_core::codec::{Reader, Writer};
use zt_core::crypto::{self, KemInitiator, KemOffer, KemReply, Secret, MLKEM1024_CT_LEN, MLKEM1024_EK_LEN, SECRET_LEN};
use zt_core::identity::{HybridSignature, IdentityKeyPair, PeerId, PublicIdentity};
use zt_core::keyschedule::{self, Direction, Role, TrafficKeys, SESSION_ID_LEN};
use zt_core::opcode::Opcode;
use zt_core::{Result, ZtError, PROTOCOL_VERSION, SUITE_ID};

/// Largest handshake record accepted (largest real message is about 9 KiB).
pub const MAX_HANDSHAKE_RECORD: usize = 16 * 1024;
const RANDOM_LEN: usize = 32;

/// Writes one plaintext handshake record: opcode u16 || len u32 || body.
pub async fn write_record<W: AsyncWrite + Unpin>(w: &mut W, op: Opcode, body: &[u8]) -> Result<()> {
    let len = u32::try_from(body.len()).map_err(|_| ZtError::Limit("record too large"))?;
    let mut buf = Vec::with_capacity(6 + body.len());
    buf.extend_from_slice(&op.as_u16().to_be_bytes());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(body);
    w.write_all(&buf).await?;
    w.flush().await?;
    Ok(())
}

/// Reads one handshake record, refusing anything larger than `max`.
pub async fn read_record<R: AsyncRead + Unpin>(r: &mut R, max: usize) -> Result<(Opcode, Vec<u8>)> {
    let mut hdr = [0u8; 6];
    r.read_exact(&mut hdr).await?;
    let op = Opcode::try_from(u16::from_be_bytes([hdr[0], hdr[1]]))?;
    let len = u32::from_be_bytes([hdr[2], hdr[3], hdr[4], hdr[5]]) as usize;
    if len > max {
        return Err(ZtError::Limit("record too large"));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    Ok((op, body))
}

async fn expect_record<R: AsyncRead + Unpin>(r: &mut R, want: Opcode) -> Result<Vec<u8>> {
    let (op, body) = read_record(r, MAX_HANDSHAKE_RECORD).await?;
    if op != want {
        return Err(ZtError::Protocol(format!("expected {want:?}, received {op:?}")));
    }
    Ok(body)
}

/// Decides whether a client identity may connect. Implemented by the node's
/// client registry; called with the identity the client proved it holds.
pub trait ClientAuthorizer: Send + Sync {
    fn authorize(&self, client: &PublicIdentity) -> Result<AuthorizedClient>;
}

#[derive(Debug, Clone)]
pub struct AuthorizedClient {
    pub peer_id: PeerId,
    pub name: String,
}

/// An established session. The master secret never leaves this type; callers
/// obtain per-stream traffic keys from it.
#[derive(Debug)]
pub struct Session {
    session_id: [u8; SESSION_ID_LEN],
    master: Secret,
    role: Role,
    peer: PublicIdentity,
    peer_id: PeerId,
    peer_name: String,
    transcript: [u8; SECRET_LEN],
    established_at_ms: u64,
}

impl Session {
    pub fn session_id(&self) -> &[u8; SESSION_ID_LEN] {
        &self.session_id
    }
    pub fn session_id_hex(&self) -> String {
        hex_encode(&self.session_id)
    }
    pub fn role(&self) -> Role {
        self.role
    }
    pub fn peer(&self) -> &PublicIdentity {
        &self.peer
    }
    pub fn peer_id(&self) -> &PeerId {
        &self.peer_id
    }
    /// Registry name of the peer (server side) or the server's name (client side).
    pub fn peer_name(&self) -> &str {
        &self.peer_name
    }
    pub fn transcript_hash(&self) -> &[u8; SECRET_LEN] {
        &self.transcript
    }
    pub fn established_at_ms(&self) -> u64 {
        self.established_at_ms
    }

    /// (send, receive) traffic keys for one QUIC stream.
    pub fn stream_keys(&self, stream_id: u64) -> Result<(TrafficKeys, TrafficKeys)> {
        let send = TrafficKeys::derive(&self.master, Direction::sending(self.role), stream_id)?;
        let recv = TrafficKeys::derive(&self.master, Direction::receiving(self.role), stream_id)?;
        Ok((send, recv))
    }

    /// Key for the state chain of one direction of one stream.
    pub fn chain_key(&self, dir: Direction, stream_id: u64) -> Result<Secret> {
        let base = keyschedule::chain_key(&self.master)?;
        let mut ctx = [0u8; 9];
        ctx[0] = dir.as_u8();
        ctx[1..].copy_from_slice(&stream_id.to_be_bytes());
        crypto::expand_secret(&base, "stream chain", &ctx)
    }
}

fn hex_encode(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

#[derive(Debug, Clone)]
pub struct HandshakeParams {
    /// Maximum difference between peer and local clocks.
    pub clock_skew_ms: u64,
}

// --------------------------------------------------------------------------
// Message encoding
// --------------------------------------------------------------------------

struct ClientHello {
    random: [u8; RANDOM_LEN],
    time_ms: u64,
    identity: PublicIdentity,
    kem: KemOffer,
}

impl ClientHello {
    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(4400);
        w.u8(PROTOCOL_VERSION).u16(SUITE_ID).fixed(&self.random).u64(self.time_ms);
        self.identity.encode(&mut w);
        w.fixed(&self.kem.x25519).var(&self.kem.mlkem_ek);
        w.finish()
    }
    fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        if r.u8()? != PROTOCOL_VERSION {
            return Err(ZtError::Protocol("unsupported protocol version".into()));
        }
        if r.u16()? != SUITE_ID {
            return Err(ZtError::Protocol("unsupported cipher suite".into()));
        }
        let random = r.array()?;
        let time_ms = r.u64()?;
        let identity = PublicIdentity::decode(&mut r)?;
        let x25519 = r.array()?;
        let mlkem_ek = r.var(MLKEM1024_EK_LEN)?.to_vec();
        r.finish()?;
        Ok(Self {
            random,
            time_ms,
            identity,
            kem: KemOffer { x25519, mlkem_ek },
        })
    }
}

struct ServerHelloBody {
    random: [u8; RANDOM_LEN],
    session_id: [u8; SESSION_ID_LEN],
    time_ms: u64,
    identity: PublicIdentity,
    kem: KemReply,
}

impl ServerHelloBody {
    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(4400);
        w.u8(PROTOCOL_VERSION)
            .u16(SUITE_ID)
            .fixed(&self.random)
            .fixed(&self.session_id)
            .u64(self.time_ms);
        self.identity.encode(&mut w);
        w.fixed(&self.kem.x25519).var(&self.kem.mlkem_ct);
        w.finish()
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        if r.u8()? != PROTOCOL_VERSION || r.u16()? != SUITE_ID {
            return Err(ZtError::Protocol("server chose an unsupported version or suite".into()));
        }
        let random = r.array()?;
        let session_id = r.array()?;
        let time_ms = r.u64()?;
        let identity = PublicIdentity::decode(r)?;
        let x25519 = r.array()?;
        let mlkem_ct = r.var(MLKEM1024_CT_LEN)?.to_vec();
        Ok(Self {
            random,
            session_id,
            time_ms,
            identity,
            kem: KemReply { x25519, mlkem_ct },
        })
    }
}

fn th1(ch: &[u8], sh_body: &[u8], binding: &[u8]) -> [u8; SECRET_LEN] {
    crypto::hash(b"zt1 sgcp transcript 1", &[ch, sh_body, binding])
}

fn th2(th1: &[u8], server_sig: &[u8], server_fin: &[u8]) -> [u8; SECRET_LEN] {
    crypto::hash(b"zt1 sgcp transcript 2", &[th1, server_sig, server_fin])
}

fn check_clock(peer_ms: u64, params: &HandshakeParams) -> Result<()> {
    let now = zt_core::now_millis();
    if now.abs_diff(peer_ms) > params.clock_skew_ms {
        return Err(ZtError::Auth("clock skew too large"));
    }
    Ok(())
}

// --------------------------------------------------------------------------
// Client
// --------------------------------------------------------------------------

/// Runs the client side. `expected_server` is the identity pinned in the
/// enrollment capsule; any other server identity is rejected.
/// `channel_binding` must be the QUIC/TLS exporter value for this connection.
pub async fn client_handshake<R, W>(
    r: &mut R,
    w: &mut W,
    identity: &IdentityKeyPair,
    expected_server: &PublicIdentity,
    channel_binding: &[u8],
    params: &HandshakeParams,
) -> Result<Session>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let kem = KemInitiator::generate()?;
    let ch = ClientHello {
        random: crypto::random()?,
        time_ms: zt_core::now_millis(),
        identity: identity.public().clone(),
        kem: kem.offer(),
    };
    let ch_bytes = ch.encode();
    write_record(w, Opcode::ClientHello, &ch_bytes).await?;

    let sh = expect_record(r, Opcode::ServerHello).await?;
    let mut rd = Reader::new(&sh);
    let body = ServerHelloBody::decode(&mut rd)?;
    let body_len = sh.len() - rd.remaining();
    let server_sig = HybridSignature::decode(&mut rd)?;
    let server_fin: [u8; SECRET_LEN] = rd.array()?;
    rd.finish()?;

    if body.identity != *expected_server {
        return Err(ZtError::Auth("server identity does not match the pinned identity"));
    }
    check_clock(body.time_ms, params)?;
    let t1 = th1(&ch_bytes, &sh[..body_len], channel_binding);
    body.identity.verify("sgcp server hello", &t1, &server_sig)?;

    let kem_secret = kem.finish(&body.kem)?;
    let master = keyschedule::derive_master(&kem_secret, &t1, channel_binding);
    let fk_server = keyschedule::finished_key(&master, Role::Server)?;
    crypto::mac_verify(fk_server.as_bytes(), b"zt1 sgcp finished", &[&t1], &server_fin)?;

    let sig_bytes = server_sig.to_bytes();
    let t2 = th2(&t1, &sig_bytes, &server_fin);
    let client_sig = identity.sign("sgcp client finish", &t2)?;
    let fk_client = keyschedule::finished_key(&master, Role::Client)?;
    let client_fin = crypto::mac(fk_client.as_bytes(), b"zt1 sgcp finished", &[&t2]);
    let mut wr = Writer::with_capacity(4800);
    client_sig.encode(&mut wr);
    wr.fixed(&client_fin);
    write_record(w, Opcode::ClientFinish, &wr.finish()).await?;

    let peer_id = body.identity.peer_id();
    Ok(Session {
        session_id: body.session_id,
        master,
        role: Role::Client,
        peer: body.identity,
        peer_id,
        peer_name: String::new(),
        transcript: t2,
        established_at_ms: zt_core::now_millis(),
    })
}

// --------------------------------------------------------------------------
// Server
// --------------------------------------------------------------------------

pub async fn server_handshake<R, W>(
    r: &mut R,
    w: &mut W,
    identity: &IdentityKeyPair,
    authorizer: &dyn ClientAuthorizer,
    channel_binding: &[u8],
    params: &HandshakeParams,
) -> Result<Session>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let ch_bytes = expect_record(r, Opcode::ClientHello).await?;
    let ch = ClientHello::decode(&ch_bytes)?;
    check_clock(ch.time_ms, params)?;
    // Authorisation happens before any expensive cryptography on behalf of
    // the client, so unknown clients cost almost nothing.
    let authorized = authorizer.authorize(&ch.identity)?;

    let (reply, kem_secret) = crypto::kem_respond(&ch.kem)?;
    let body = ServerHelloBody {
        random: crypto::random()?,
        session_id: crypto::random()?,
        time_ms: zt_core::now_millis(),
        identity: identity.public().clone(),
        kem: reply,
    };
    let body_bytes = body.encode();
    let t1 = th1(&ch_bytes, &body_bytes, channel_binding);
    let server_sig = identity.sign("sgcp server hello", &t1)?;
    let master = keyschedule::derive_master(&kem_secret, &t1, channel_binding);
    let fk_server = keyschedule::finished_key(&master, Role::Server)?;
    let server_fin = crypto::mac(fk_server.as_bytes(), b"zt1 sgcp finished", &[&t1]);

    let mut wr = Writer::with_capacity(body_bytes.len() + 4800);
    wr.fixed(&body_bytes);
    server_sig.encode(&mut wr);
    wr.fixed(&server_fin);
    write_record(w, Opcode::ServerHello, &wr.finish()).await?;

    let cf = expect_record(r, Opcode::ClientFinish).await?;
    let mut rd = Reader::new(&cf);
    let client_sig = HybridSignature::decode(&mut rd)?;
    let client_fin: [u8; SECRET_LEN] = rd.array()?;
    rd.finish()?;

    let t2 = th2(&t1, &server_sig.to_bytes(), &server_fin);
    ch.identity.verify("sgcp client finish", &t2, &client_sig)?;
    let fk_client = keyschedule::finished_key(&master, Role::Client)?;
    crypto::mac_verify(fk_client.as_bytes(), b"zt1 sgcp finished", &[&t2], &client_fin)?;

    Ok(Session {
        session_id: body.session_id,
        master,
        role: Role::Server,
        peer: ch.identity,
        peer_id: authorized.peer_id,
        peer_name: authorized.name,
        transcript: t2,
        established_at_ms: zt_core::now_millis(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    struct AllowOnly(PublicIdentity);
    impl ClientAuthorizer for AllowOnly {
        fn authorize(&self, c: &PublicIdentity) -> Result<AuthorizedClient> {
            if *c == self.0 {
                Ok(AuthorizedClient {
                    peer_id: c.peer_id(),
                    name: "test-client".into(),
                })
            } else {
                Err(ZtError::Auth("unknown client"))
            }
        }
    }

    fn params() -> HandshakeParams {
        HandshakeParams { clock_skew_ms: 30_000 }
    }

    async fn run(
        client_id: Arc<IdentityKeyPair>,
        server_id: Arc<IdentityKeyPair>,
        pinned: PublicIdentity,
        allowed: PublicIdentity,
        cb_client: &'static [u8],
        cb_server: &'static [u8],
    ) -> (Result<Session>, Result<Session>) {
        let (c_io, s_io) = tokio::io::duplex(64 * 1024);
        let (mut cr, mut cw) = tokio::io::split(c_io);
        let (mut sr, mut sw) = tokio::io::split(s_io);
        let server = tokio::spawn(async move {
            let auth = AllowOnly(allowed);
            let res = server_handshake(&mut sr, &mut sw, &server_id, &auth, cb_server, &params()).await;
            drop(sw);
            res
        });
        let c = client_handshake(&mut cr, &mut cw, &client_id, &pinned, cb_client, &params()).await;
        drop(cw);
        drop(cr);
        let s = server.await.unwrap();
        (c, s)
    }

    #[tokio::test]
    async fn handshake_succeeds_and_keys_match() {
        let cid = Arc::new(IdentityKeyPair::generate().unwrap());
        let sid = Arc::new(IdentityKeyPair::generate().unwrap());
        let (c, s) = run(cid.clone(), sid.clone(), sid.public().clone(), cid.public().clone(), b"cb", b"cb").await;
        let (c, s) = (c.unwrap(), s.unwrap());
        assert_eq!(c.session_id(), s.session_id());
        assert_eq!(c.transcript_hash(), s.transcript_hash());
        assert_eq!(s.peer_id(), &cid.peer_id());
        assert_eq!(s.peer_name(), "test-client");
        let (c_send, _) = c.stream_keys(4).unwrap();
        let (_, s_recv) = s.stream_keys(4).unwrap();
        let mut buf = b"wire transfer".to_vec();
        c_send.aead().seal(0, b"aad", &mut buf).unwrap();
        s_recv.aead().open(0, b"aad", &mut buf).unwrap();
        assert_eq!(buf, b"wire transfer");
    }

    #[tokio::test]
    async fn wrong_server_identity_rejected() {
        let cid = Arc::new(IdentityKeyPair::generate().unwrap());
        let sid = Arc::new(IdentityKeyPair::generate().unwrap());
        let other = IdentityKeyPair::generate().unwrap();
        let (c, _s) = run(cid.clone(), sid, other.public().clone(), cid.public().clone(), b"cb", b"cb").await;
        assert!(c.is_err());
    }

    #[tokio::test]
    async fn unknown_client_rejected() {
        let cid = Arc::new(IdentityKeyPair::generate().unwrap());
        let sid = Arc::new(IdentityKeyPair::generate().unwrap());
        let other = IdentityKeyPair::generate().unwrap();
        let (c, s) = run(cid, sid.clone(), sid.public().clone(), other.public().clone(), b"cb", b"cb").await;
        assert!(s.is_err());
        assert!(c.is_err());
    }

    #[tokio::test]
    async fn channel_binding_mismatch_rejected() {
        let cid = Arc::new(IdentityKeyPair::generate().unwrap());
        let sid = Arc::new(IdentityKeyPair::generate().unwrap());
        let (c, s) = run(
            cid.clone(),
            sid.clone(),
            sid.public().clone(),
            cid.public().clone(),
            b"conn-A",
            b"conn-B",
        )
        .await;
        assert!(c.is_err());
        assert!(s.is_err());
    }

    #[tokio::test]
    async fn oversized_record_rejected() {
        let (a, mut b) = tokio::io::duplex(1024);
        let (mut r, _w) = tokio::io::split(a);
        let mut evil = Vec::new();
        evil.extend_from_slice(&Opcode::ClientHello.as_u16().to_be_bytes());
        evil.extend_from_slice(&u32::MAX.to_be_bytes());
        b.write_all(&evil).await.unwrap();
        assert!(read_record(&mut r, MAX_HANDSHAKE_RECORD).await.is_err());
    }

    #[test]
    fn stale_client_hello_rejected() {
        assert!(check_clock(0, &params()).is_err());
        check_clock(zt_core::now_millis(), &params()).unwrap();
    }
}

#[cfg(test)]
mod robustness {
    use super::*;

    struct Nobody;
    impl ClientAuthorizer for Nobody {
        fn authorize(&self, _: &PublicIdentity) -> Result<AuthorizedClient> {
            Err(ZtError::Auth("no"))
        }
    }

    #[tokio::test]
    async fn malformed_client_hello_is_rejected_without_panic() {
        let server = IdentityKeyPair::generate().unwrap();
        let p = HandshakeParams { clock_skew_ms: 30_000 };
        for len in [0usize, 1, 10, 100, 2000, 4300, 9000] {
            for _ in 0..20 {
                let mut body = vec![0u8; len];
                aws_lc_rs_fill(&mut body);
                let mut rec = Vec::new();
                rec.extend_from_slice(&Opcode::ClientHello.as_u16().to_be_bytes());
                rec.extend_from_slice(&(len as u32).to_be_bytes());
                rec.extend_from_slice(&body);
                let mut r = rec.as_slice();
                let mut w = Vec::new();
                assert!(server_handshake(&mut r, &mut w, &server, &Nobody, b"cb", &p).await.is_err());
            }
        }
    }

    fn aws_lc_rs_fill(b: &mut [u8]) {
        for chunk in b.chunks_mut(32) {
            let r: [u8; 32] = crypto::random().unwrap();
            chunk.copy_from_slice(&r[..chunk.len()]);
        }
    }
}
