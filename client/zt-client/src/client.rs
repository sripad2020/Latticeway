//! Client runtime.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{bail, Context};
use tokio::sync::watch;
use zt_core::config::ClientConfig;
use zt_core::identity::IdentityKeyPair;
use zt_core::opcode::Opcode;
use zt_sgcp::{HandshakeParams, Session};
use zt_ztsl::{open_channel, ChannelParams, Received, SecureReceiver, SecureSender};

use zt_common::device::DeviceSigner;
use zt_common::enroll::Capsule;
use zt_common::service::{Heartbeat, HeartbeatAck, ServiceId};

pub type Tx = SecureSender<quinn::SendStream>;
pub type Rx = SecureReceiver<quinn::RecvStream>;

pub struct Client {
    cfg: ClientConfig,
    identity: Arc<IdentityKeyPair>,
    capsule: Capsule,
    endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    session: Arc<Session>,
    channel: ChannelParams,
    hb_seq: AtomicU64,
    inbound: Arc<Inbound>,
    /// "tpm", "software" or "none": the key that proved this device.
    device_kind: &'static str,
    /// The gateway address this connection was made to.
    dialled: String,
}

/// Streams the gateway opens towards this device: VoQUIC file pipes and
/// ZTOP Direct offers from other devices. One accept loop per connection.
pub(crate) struct Inbound {
    pub(crate) conn: quinn::Connection,
    pub(crate) session: Arc<Session>,
    pub(crate) channel: ChannelParams,
    pub(crate) identity: Arc<IdentityKeyPair>,
    pub(crate) cfg: ClientConfig,
    voq: OnceLock<Arc<crate::voquic::Endpoint>>,
    pub(crate) direct_sink: parking_lot::Mutex<Option<tokio::sync::mpsc::Sender<crate::direct::IncomingOffer>>>,
}

impl Inbound {
    pub(crate) fn voquic(&self) -> anyhow::Result<Arc<crate::voquic::Endpoint>> {
        if let Some(e) = self.voq.get() {
            return Ok(e.clone());
        }
        let e = crate::voquic::Endpoint::start(
            self.conn.clone(),
            self.session.clone(),
            self.channel.clone(),
            self.cfg.security.rekey_after_frames,
            self.cfg.security.rekey_after_secs,
        )?;
        Ok(self.voq.get_or_init(|| e).clone())
    }

    async fn run(self: Arc<Self>) {
        while let Ok((send, recv)) = self.conn.accept_bi().await {
            let me = self.clone();
            tokio::spawn(async move {
                if let Err(e) = me.dispatch(send, recv).await {
                    tracing::debug!("gateway stream ended: {e:#}");
                }
            });
        }
    }

    async fn dispatch(self: Arc<Self>, send: quinn::SendStream, recv: quinn::RecvStream) -> anyhow::Result<()> {
        let stream_id = u64::from(send.id());
        let (tx, mut rx) = open_channel(&self.session, stream_id, recv, send, self.channel.clone())?;
        match rx.recv().await? {
            Received::Frame(Opcode::VoqPipeOpen, body) => {
                let header = serde_json::from_slice(&body)?;
                self.voquic()?.incoming_pipe(header, tx, rx).await
            }
            Received::Frame(Opcode::DirectOffer, body) => crate::direct::incoming(self.clone(), tx, rx, &body).await,
            other => bail!("unexpected first frame on a gateway stream: {other:?}"),
        }
    }
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client").field("server", &self.capsule.server_name).finish()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct PingResult {
    pub rtt: Duration,
    pub trust_score: f64,
}

pub fn load_capsule(cfg: &ClientConfig, identity: &IdentityKeyPair) -> anyhow::Result<Capsule> {
    let path = cfg.resolve(&cfg.client.capsule_file);
    let text = std::fs::read_to_string(&path).with_context(|| {
        format!(
            "reading {}; import the capsule from your administrator with `ztnode client import`",
            path.display()
        )
    })?;
    let cap: Capsule = serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    cap.verify_for(&identity.peer_id())?;
    Ok(cap)
}

async fn resolve(addr: &str) -> anyhow::Result<SocketAddr> {
    tokio::net::lookup_host(addr)
        .await
        .with_context(|| format!("resolving {addr}"))?
        .next()
        .with_context(|| format!("{addr} did not resolve to any address"))
}

/// Gateway addresses to try, in order: `client.server_addr` (comma-separated)
/// when set, otherwise every address in the capsule (LAN first, then internet).
pub fn candidate_addrs(cfg: &ClientConfig, capsule: &Capsule) -> Vec<String> {
    match cfg.client.server_addr.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(list) => list.split(',').map(|a| a.trim().to_string()).filter(|a| !a.is_empty()).collect(),
        None => capsule.addresses(),
    }
}

/// How long each further address waits before it is tried too.
const DIAL_STAGGER: Duration = Duration::from_millis(250);

/// Dials every candidate address, staggered, and keeps the first QUIC/TLS
/// connection that completes ("happy eyeballs"). Inside the office the LAN
/// address wins; outside it times out and the internet address wins.
async fn dial(cfg: &ClientConfig, capsule: &Capsule, require_pq: bool) -> anyhow::Result<(quinn::Endpoint, quinn::Connection, String)> {
    let tls = zt_common::tls::client_config(&capsule.tls_cert_sha256, require_pq)?;
    let qcfg = zt_common::quic::client_config(tls, &cfg.transport, &cfg.limits)?;
    let timeout = Duration::from_millis(cfg.security.handshake_timeout_ms);
    let mut errors: Vec<String> = Vec::new();
    let mut v4: Option<quinn::Endpoint> = None;
    let mut v6: Option<quinn::Endpoint> = None;
    let mut tasks = tokio::task::JoinSet::new();
    for (i, text) in candidate_addrs(cfg, capsule).into_iter().enumerate() {
        let addr = match resolve(&text).await {
            Ok(a) => a,
            Err(e) => {
                errors.push(format!("{text}: {e:#}"));
                continue;
            }
        };
        let slot = if addr.is_ipv6() { &mut v6 } else { &mut v4 };
        if slot.is_none() {
            let bind: SocketAddr = if addr.is_ipv6() { "[::]:0".parse()? } else { "0.0.0.0:0".parse()? };
            let mut e = quinn::Endpoint::client(bind)?;
            e.set_default_client_config(qcfg.clone());
            *slot = Some(e);
        }
        let endpoint = slot.clone().expect("endpoint created above");
        let name = capsule.server_name.clone();
        let delay = DIAL_STAGGER * i as u32;
        tasks.spawn(async move {
            tokio::time::sleep(delay).await;
            let r = async {
                let connecting = endpoint.connect(addr, &name)?;
                let c = tokio::time::timeout(timeout, connecting)
                    .await
                    .context("timed out")?
                    .context("QUIC/TLS handshake failed")?;
                Ok::<_, anyhow::Error>(c)
            }
            .await;
            (text, endpoint, r)
        });
    }
    while let Some(done) = tasks.join_next().await {
        let Ok((text, endpoint, r)) = done else { continue };
        match r {
            Ok(conn) => {
                tasks.abort_all();
                tracing::info!(address = %text, "connected to the gateway");
                return Ok((endpoint, conn, text));
            }
            Err(e) => errors.push(format!("{text}: {e:#}")),
        }
    }
    if errors.is_empty() {
        bail!("the capsule lists no gateway address");
    }
    bail!("could not reach the gateway ({})", errors.join("; "))
}

/// Proves this device holds its hardware key, on the first stream of the connection.
async fn prove_device(
    conn: &quinn::Connection,
    session: &Session,
    channel: &ChannelParams,
    identity: &IdentityKeyPair,
    device: Arc<crate::device::DeviceKey>,
) -> anyhow::Result<()> {
    use zt_common::device::{proof_message, DeviceSigner, PROOF_DOMAIN};
    let (mut tx, mut rx) = open_service(conn, session, channel, ServiceId::Device).await?;
    let challenge = match rx.recv().await? {
        Received::Frame(Opcode::DeviceChallenge, c) => c,
        Received::Frame(Opcode::Error, m) => bail!("gateway refused this device: {}", String::from_utf8_lossy(&m)),
        other => bail!("unexpected reply to the device check: {other:?}"),
    };
    let msg = proof_message(&session.session_id_hex(), identity.peer_id().as_str(), &challenge);
    let sig = tokio::task::spawn_blocking(move || device.sign(PROOF_DOMAIN, &msg)).await??;
    tx.send(Opcode::DeviceProof, &sig).await?;
    tx.flush().await?;
    let answer = rx.recv().await.map_err(|e| {
        anyhow::anyhow!(
            "the gateway refused this device: its hardware key does not match the one enrolled (copied profile or a different computer?) ({e})"
        )
    })?;
    match answer {
        Received::Frame(Opcode::DeviceVerified, _) => {}
        Received::Frame(Opcode::Error, m) => bail!("gateway refused this device: {}", String::from_utf8_lossy(&m)),
        other => bail!("unexpected reply to the device proof: {other:?}"),
    }
    tx.finish().await.ok();
    Ok(())
}

impl Client {
    pub async fn connect(cfg: ClientConfig, identity: Arc<IdentityKeyPair>) -> anyhow::Result<Self> {
        let capsule = load_capsule(&cfg, &identity)?;
        // A profile from before hardware binding has no device key; the
        // gateway decides whether it may still connect.
        let device = if cfg.resolve(&cfg.client.device_file).exists() {
            Some(crate::device::load(&cfg, &identity)?)
        } else {
            None
        };
        let require_pq = cfg.security.require_pq_tls || capsule.require_pq_tls;
        let (endpoint, conn, dialled) = dial(&cfg, &capsule, require_pq).await?;
        let timeout = Duration::from_millis(cfg.security.handshake_timeout_ms);
        let cb = zt_common::quic::channel_binding(&conn)?;
        let params = HandshakeParams {
            clock_skew_ms: cfg.security.clock_skew_secs * 1000,
        };
        let session = tokio::time::timeout(timeout, async {
            let (mut send, mut recv) = conn.open_bi().await?;
            let s = zt_sgcp::client_handshake(&mut recv, &mut send, &identity, &capsule.server_identity, &cb, &params).await?;
            send.finish().ok();
            Ok::<Session, anyhow::Error>(s)
        })
        .await
        .context("SGCP handshake timed out")??;
        let channel = zt_common::channel_params(&cfg.security, &cfg.limits);
        let device_kind = match &device {
            Some(d) if d.info().is_hardware() => "tpm",
            Some(_) => "software",
            None => "none",
        };
        if let Some(device) = device {
            tokio::time::timeout(timeout, prove_device(&conn, &session, &channel, &identity, device))
                .await
                .context("device check timed out")??;
        }
        let session = Arc::new(session);
        let inbound = Arc::new(Inbound {
            conn: conn.clone(),
            session: session.clone(),
            channel: channel.clone(),
            identity: identity.clone(),
            cfg: cfg.clone(),
            voq: OnceLock::new(),
            direct_sink: parking_lot::Mutex::new(None),
        });
        tokio::spawn(inbound.clone().run());
        Ok(Self {
            identity,
            capsule,
            endpoint,
            conn,
            session,
            channel,
            hb_seq: AtomicU64::new(0),
            inbound,
            device_kind,
            dialled,
            cfg,
        })
    }

    /// "tpm", "software" or "none": the key that proved this device on this connection.
    pub fn device_kind(&self) -> &'static str {
        self.device_kind
    }

    /// The gateway address (from the capsule or configuration) this connection used.
    pub fn dialled_address(&self) -> &str {
        &self.dialled
    }

    pub fn session(&self) -> &Session {
        &self.session
    }

    pub fn capsule(&self) -> &Capsule {
        &self.capsule
    }

    pub fn remote_address(&self) -> SocketAddr {
        self.conn.remote_address()
    }

    /// This device's enrolled identity (used to sign end-to-end VoQUIC data).
    pub fn identity(&self) -> &Arc<IdentityKeyPair> {
        &self.identity
    }

    pub(crate) fn channel_params(&self) -> &ChannelParams {
        &self.channel
    }

    /// The VoQUIC endpoint of this connection (started on first use).
    pub fn voquic(&self) -> anyhow::Result<Arc<crate::voquic::Endpoint>> {
        self.inbound.voquic()
    }

    /// Where offers of files from other devices (ZTOP Direct) are delivered.
    /// Without a sink, offers are declined automatically.
    pub fn set_direct_sink(&self, sink: tokio::sync::mpsc::Sender<crate::direct::IncomingOffer>) {
        *self.inbound.direct_sink.lock() = Some(sink);
    }

    /// Opens a stream and selects a service.
    pub async fn open_service(&self, svc: ServiceId) -> anyhow::Result<(Tx, Rx)> {
        open_service(&self.conn, &self.session, &self.channel, svc).await
    }

    /// One heartbeat round trip on a fresh control stream.
    pub async fn ping(&self) -> anyhow::Result<PingResult> {
        let (mut tx, mut rx) = self.open_service(ServiceId::Control).await?;
        let seq = self.hb_seq.fetch_add(1, Ordering::Relaxed);
        let start = Instant::now();
        tx.send(Opcode::Heartbeat, &Heartbeat::current(seq).encode()).await?;
        tx.flush().await?;
        let ack = HeartbeatAck::decode(&rx.expect(Opcode::HeartbeatAck).await?)?;
        let rtt = start.elapsed();
        tx.finish().await?;
        Ok(PingResult {
            rtt,
            trust_score: ack.trust_score,
        })
    }

    /// Sends heartbeats on one long-lived control stream until the
    /// connection ends or `stop` is set.
    pub fn spawn_heartbeats(&self, mut stop: watch::Receiver<bool>) -> tokio::task::JoinHandle<anyhow::Result<()>> {
        let (conn, session, channel) = (self.conn.clone(), self.session.clone(), self.channel.clone());
        let every = Duration::from_secs(self.cfg.security.heartbeat_interval_secs);
        tokio::spawn(async move {
            let (mut tx, mut rx) = open_service(&conn, &session, &channel, ServiceId::Control).await?;
            let mut tick = tokio::time::interval(every);
            let mut seq = 1u64 << 32; // distinct range from ping()
            loop {
                tokio::select! {
                    _ = tick.tick() => {}
                    _ = stop.changed() => { if *stop.borrow() { tx.finish().await.ok(); return Ok(()); } }
                }
                tx.send(Opcode::Heartbeat, &Heartbeat::current(seq).encode()).await?;
                tx.flush().await?;
                let ack = HeartbeatAck::decode(&rx.expect(Opcode::HeartbeatAck).await?)?;
                tracing::debug!(trust = ack.trust_score, "heartbeat acknowledged");
                if ack.decision != 0 {
                    tracing::warn!(trust = ack.trust_score, "gateway reports reduced trust");
                }
                seq += 1;
            }
        })
    }

    pub async fn send_file(&self, path: &Path, progress: Option<&(dyn Fn(u64, u64) + Send + Sync)>) -> anyhow::Result<zt_ztop::Receipt> {
        if !path.is_file() {
            bail!("{} is not a file", path.display());
        }
        let (mut tx, mut rx) = self.open_service(ServiceId::Ztop).await?;
        let receipt = zt_ztop::send_file(
            &mut tx,
            &mut rx,
            &self.identity,
            &self.capsule.server_identity,
            path,
            None,
            progress,
        )
        .await?;
        tx.finish().await.ok();
        Ok(receipt)
    }

    pub async fn close(self) {
        self.shutdown().await;
    }

    /// Closes the connection; usable through a shared reference.
    pub async fn shutdown(&self) {
        self.conn.close(zt_common::service::close::NORMAL.into(), b"bye");
        let _ = tokio::time::timeout(Duration::from_secs(2), self.endpoint.wait_idle()).await;
    }

    /// Resolves when the connection is closed by either side.
    pub async fn closed(&self) -> String {
        self.conn.closed().await.to_string()
    }

    pub fn config(&self) -> &ClientConfig {
        &self.cfg
    }
}

pub(crate) async fn open_service(
    conn: &quinn::Connection,
    session: &Session,
    channel: &ChannelParams,
    svc: ServiceId,
) -> anyhow::Result<(Tx, Rx)> {
    let (send, recv) = conn.open_bi().await.context("opening QUIC stream")?;
    let stream_id = u64::from(send.id());
    let (mut tx, mut rx) = open_channel(session, stream_id, recv, send, channel.clone())?;
    tx.send(Opcode::ServiceOpen, &[svc as u8]).await?;
    tx.flush().await?;
    match rx.recv().await? {
        Received::Frame(Opcode::ServiceAccept, body) => {
            let peer_max: [u8; 4] = body
                .as_slice()
                .try_into()
                .map_err(|_| anyhow::anyhow!("malformed service acceptance"))?;
            let peer_max = u32::from_be_bytes(peer_max) as usize;
            if peer_max < 1024 {
                bail!("gateway announced an unusable frame limit");
            }
            tx.limit_payload(peer_max);
            Ok((tx, rx))
        }
        Received::Frame(Opcode::Error, msg) => bail!("gateway refused: {}", String::from_utf8_lossy(&msg)),
        other => bail!("unexpected reply to service request: {other:?}"),
    }
}
