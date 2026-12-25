//! Gateway server.
//!
//! Concurrency model:
//! * one Tokio task per connection and one per stream (no thread per client);
//! * `Semaphore`s bound concurrent connections, concurrent handshakes (the
//!   CPU-heavy part);
//! * shared state uses `parking_lot` mutexes and read-write locks held only
//!   for map lookups, never across an `.await`;
//! * counters are atomics;
//! * shutdown is a `watch` channel: stop accepting, close connections with a
//!   reason code, wait for the endpoint to drain.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use parking_lot::Mutex;
use serde::Serialize;
use serde_json::json;
use tokio::sync::{watch, Semaphore};
use zt_core::config::ServerConfig;
use zt_core::identity::{IdentityKeyPair, PeerId};
use zt_core::opcode::Opcode;
use zt_core::trust::{TrustDecision, TrustEngine, TrustEvent};
use zt_sgcp::{HandshakeParams, Session};
use zt_ztop::ReceivePolicy;
use zt_ztsl::{open_channel, ChannelParams, Received};

use crate::audit::AuditLog;
use crate::registry::Registry;
use crate::voquic::{self as voq, VoqCell, VoqLink};
use zt_common::channel_params;
use zt_common::enroll::Service;
use zt_common::service::{close, Heartbeat, HeartbeatAck, ServiceId};
use zt_voquic::{Hub, HubConfig};

#[derive(Debug, Default)]
pub struct Metrics {
    pub connections_active: AtomicU64,
    pub connections_total: AtomicU64,
    pub handshakes_failed: AtomicU64,
    pub streams_total: AtomicU64,
    pub files_received: AtomicU64,
    pub refused_busy: AtomicU64,
    /// Device-to-device (ZTOP Direct) transfers relayed.
    pub peer_transfers: AtomicU64,
}

impl Metrics {
    pub fn snapshot(&self) -> serde_json::Value {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        json!({
            "connections_active": g(&self.connections_active),
            "connections_total": g(&self.connections_total),
            "handshakes_failed": g(&self.handshakes_failed),
            "streams_total": g(&self.streams_total),
            "files_received": g(&self.files_received),
            "refused_busy": g(&self.refused_busy),
            "peer_transfers": g(&self.peer_transfers),
        })
    }
}

/// One active session, as shown in the console.
#[derive(Debug, Clone, Serialize)]
pub struct SessionInfo {
    pub session: String,
    pub peer_id: String,
    pub name: String,
    pub remote: String,
    pub since_ms: u64,
    pub trust: f64,
    pub decision: String,
    pub streams: u64,
    /// Hardware binding of this session: "tpm", "software", "pending" or "none".
    pub device: String,
}

/// Snapshot written to the status file for the console.
#[derive(Debug, Clone, Serialize)]
pub struct GatewayStatus {
    pub version: &'static str,
    pub state: &'static str,
    pub name: String,
    pub peer_id: String,
    pub listen: String,
    pub public_addr: String,
    pub pid: u32,
    pub started_ms: u64,
    pub updated_ms: u64,
    pub require_pq_tls: bool,
    pub metrics: serde_json::Value,
    /// VoQUIC rooms, members and relay counters.
    pub voquic: serde_json::Value,
    /// Aeron event stream counters, when the stream is enabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aeron: Option<serde_json::Value>,
    /// Application queue counters, when queues are enabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queue: Option<serde_json::Value>,
    pub sessions: Vec<SessionInfo>,
}

/// One live connection of a device: (QUIC stable id, connection, session).
type PeerConn = (usize, quinn::Connection, Arc<Session>);

pub struct ServerState {
    pub cfg: ServerConfig,
    pub identity: Arc<IdentityKeyPair>,
    pub registry: Arc<Registry>,
    pub audit: Arc<AuditLog>,
    pub metrics: Metrics,
    pub voquic: Arc<Hub<VoqLink>>,
    /// Notices and user messages waiting for devices, and live delivery links.
    pub messaging: crate::messages::Messaging,
    /// Aeron event stream to systems behind the gateway (optional).
    pub aeron: Option<Arc<crate::aeron_out::AeronOut>>,
    /// Persistent application queues (optional).
    pub queue: Option<Arc<crate::queue::QueueHub>>,
    ztop: ReceivePolicy,
    conn_permits: Arc<Semaphore>,
    hs_permits: Arc<Semaphore>,
    channel: ChannelParams,
    hs: HandshakeParams,
    sessions: Mutex<HashMap<String, SessionInfo>>,
    /// Live connections per device, newest last (for device-to-device delivery).
    peers: Mutex<HashMap<PeerId, Vec<PeerConn>>>,
    started_ms: u64,
    listen: SocketAddr,
}

impl ServerState {
    pub fn status(&self, state: &'static str) -> GatewayStatus {
        let mut sessions: Vec<SessionInfo> = self.sessions.lock().values().cloned().collect();
        sessions.sort_by_key(|s| s.since_ms);
        GatewayStatus {
            version: env!("CARGO_PKG_VERSION"),
            state,
            name: self.cfg.server.name.clone(),
            peer_id: self.identity.peer_id().to_string(),
            listen: self.listen.to_string(),
            public_addr: self.cfg.server.public_addr.clone(),
            pid: std::process::id(),
            started_ms: self.started_ms,
            updated_ms: zt_core::now_millis(),
            require_pq_tls: self.cfg.security.require_pq_tls,
            metrics: self.metrics.snapshot(),
            voquic: voq::snapshot(&self.voquic, self.cfg.voquic.enabled),
            aeron: self.aeron.as_ref().map(|a| a.snapshot()),
            queue: self.queue.as_ref().map(|q| q.snapshot()),
            sessions,
        }
    }

    fn write_status(&self, state: &'static str) {
        let path = self.cfg.resolve(&self.cfg.server.status_file);
        match serde_json::to_vec_pretty(&self.status(state)) {
            Ok(bytes) => {
                if let Err(e) = zt_core::identity::write_private_file(&path, &bytes) {
                    tracing::warn!("cannot write status file {}: {e}", path.display());
                }
            }
            Err(e) => tracing::warn!("status serialisation failed: {e}"),
        }
    }

    pub fn is_online(&self, peer: &PeerId) -> bool {
        self.peers.lock().get(peer).is_some_and(|v| !v.is_empty())
    }

    /// The device's most recent live connection.
    pub fn peer_link(&self, peer: &PeerId) -> Option<(quinn::Connection, Arc<Session>)> {
        self.peers
            .lock()
            .get(peer)
            .and_then(|v| v.iter().rev().find(|(_, c, _)| c.close_reason().is_none()))
            .map(|(_, c, s)| (c.clone(), s.clone()))
    }

    pub fn channel_params(&self) -> ChannelParams {
        self.channel.clone()
    }

    fn update_session(&self, id: &str, f: impl FnOnce(&mut SessionInfo)) {
        if let Some(s) = self.sessions.lock().get_mut(id) {
            f(s);
        }
    }
}

fn decision_name(d: TrustDecision) -> &'static str {
    match d {
        TrustDecision::Allow => "allow",
        TrustDecision::Degraded => "degraded",
        TrustDecision::Revoke => "revoke",
    }
}

impl std::fmt::Debug for ServerState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerState").field("name", &self.cfg.server.name).finish()
    }
}

pub struct Server {
    endpoint: quinn::Endpoint,
    state: Arc<ServerState>,
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server").field("state", &self.state).finish()
    }
}

impl Server {
    /// Loads keys, TLS material, registry and audit log, and binds the UDP socket.
    pub fn bind(cfg: ServerConfig, identity: impl Into<Arc<IdentityKeyPair>>) -> anyhow::Result<Self> {
        for r in cfg.retired_settings() {
            tracing::warn!("ignoring retired setting {r}; run `lwgateway migrate-config` to remove it");
        }
        let tls = zt_common::tls::server_config(
            &cfg.resolve(&cfg.server.tls_cert),
            &cfg.resolve(&cfg.server.tls_key),
            cfg.security.require_pq_tls,
        )?;
        let qcfg = zt_common::quic::server_config(tls, &cfg.transport, &cfg.limits)?;
        let endpoint = quinn::Endpoint::server(qcfg, cfg.server.listen).with_context(|| format!("binding UDP {}", cfg.server.listen))?;
        let listen = endpoint.local_addr()?;
        let registry = Arc::new(Registry::open(cfg.resolve(&cfg.server.registry_file))?);
        let audit = Arc::new(AuditLog::open(&cfg.resolve(&cfg.server.audit_log))?);
        let aeron = if cfg.aeron.enabled {
            let a = crate::aeron_out::AeronOut::start(&cfg)?;
            a.attach(&audit);
            Some(a)
        } else {
            None
        };
        let voq_audit = audit.clone();
        let voquic = Hub::new(
            HubConfig::from(&cfg.voquic),
            Arc::new(move |event: &'static str, data: serde_json::Value| voq_audit.record(event, data)),
        );
        let messaging = crate::messages::Messaging::open(&cfg)?;
        let queue = if cfg.queue.enabled {
            Some(crate::queue::QueueHub::open(&cfg)?)
        } else {
            None
        };
        let state = ServerState {
            voquic,
            messaging,
            aeron,
            queue,
            ztop: ReceivePolicy {
                dir: cfg.resolve(&cfg.ztop.incoming_dir),
                max_file_size: cfg.ztop.max_file_size,
                denied_extensions: cfg.ztop.denied_extensions.clone(),
                block_executables: cfg.ztop.block_executables,
                clock_skew_ms: cfg.security.clock_skew_secs * 1000,
                store_lock: Arc::new(Mutex::new(())),
            },
            conn_permits: Arc::new(Semaphore::new(cfg.limits.max_connections)),
            hs_permits: Arc::new(Semaphore::new(cfg.limits.max_concurrent_handshakes)),
            channel: channel_params(&cfg.security, &cfg.limits),
            hs: HandshakeParams {
                clock_skew_ms: cfg.security.clock_skew_secs * 1000,
            },
            sessions: Mutex::new(HashMap::new()),
            peers: Mutex::new(HashMap::new()),
            started_ms: zt_core::now_millis(),
            listen,
            identity: identity.into(),
            registry,
            audit,
            metrics: Metrics::default(),
            cfg,
        };
        Ok(Self {
            endpoint,
            state: Arc::new(state),
        })
    }

    pub fn local_addr(&self) -> anyhow::Result<SocketAddr> {
        Ok(self.endpoint.local_addr()?)
    }

    pub fn state(&self) -> Arc<ServerState> {
        self.state.clone()
    }

    /// Serves until `shutdown` becomes true.
    pub async fn run(self, mut shutdown: watch::Receiver<bool>) -> anyhow::Result<()> {
        let st = self.state.clone();
        st.audit.record(
            "server_start",
            json!({"name": st.cfg.server.name, "listen": st.cfg.server.listen.to_string(), "peer_id": st.identity.peer_id().to_string(),
                   "require_pq_tls": st.cfg.security.require_pq_tls}),
        );
        tracing::info!(listen = %self.local_addr()?, peer_id = %st.identity.peer_id(), "gateway listening");
        let metrics_every = Duration::from_secs(60);
        let mut metrics_tick = tokio::time::interval(metrics_every);
        metrics_tick.tick().await;
        let mut status_tick = tokio::time::interval(Duration::from_secs(2));
        if let Some(addr) = st.cfg.ops.metrics_addr()? {
            tokio::spawn(crate::ops::serve_metrics(st.clone(), addr, shutdown.clone()));
        }
        if st.cfg.portal.enabled {
            tokio::spawn(crate::portal::serve(st.clone(), shutdown.clone()));
        }
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() { break; }
                }
                _ = metrics_tick.tick() => {
                    tracing::info!(metrics = %st.metrics.snapshot(), voquic = %st.voquic.snapshot(), "metrics");
                    if let Some(a) = &st.aeron {
                        tracing::info!(aeron = %a.snapshot(), "aeron metrics");
                    }
                    crate::messages::housekeeping(&st);
                }
                _ = status_tick.tick() => {
                    st.write_status("running");
                    if let Some(q) = &st.queue {
                        q.housekeeping();
                    }
                    st.messaging.import_outbox(&st);
                }
                incoming = self.endpoint.accept() => {
                    let Some(incoming) = incoming else { break };
                    let Ok(permit) = st.conn_permits.clone().try_acquire_owned() else {
                        st.metrics.refused_busy.fetch_add(1, Ordering::Relaxed);
                        incoming.refuse();
                        continue;
                    };
                    let st = st.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let remote = incoming.remote_address();
                        if let Err(e) = handle_connection(st, incoming).await {
                            tracing::debug!(%remote, "connection ended: {e:#}");
                        }
                    });
                }
            }
        }
        tracing::info!("shutting down");
        self.endpoint.close(close::SERVER_SHUTDOWN.into(), b"server shutting down");
        let _ = tokio::time::timeout(Duration::from_secs(5), self.endpoint.wait_idle()).await;
        st.audit.record("server_stop", json!({"metrics": st.metrics.snapshot()}));
        st.audit.sync();
        if let Some(q) = st.queue.clone() {
            let _ = tokio::task::spawn_blocking(move || q.close()).await;
        }
        if let Some(a) = st.aeron.clone() {
            // deliver what is queued (server_stop included), without holding up a stop
            let _ = tokio::task::spawn_blocking(move || a.shutdown(Duration::from_secs(2))).await;
        }
        st.sessions.lock().clear();
        st.write_status("stopped");
        Ok(())
    }
}

async fn handle_connection(st: Arc<ServerState>, incoming: quinn::Incoming) -> anyhow::Result<()> {
    let hs_timeout = Duration::from_millis(st.cfg.security.handshake_timeout_ms);
    let remote = incoming.remote_address();
    let conn = tokio::time::timeout(hs_timeout, incoming)
        .await
        .context("QUIC handshake timed out")??;

    let session = {
        let _hs = tokio::time::timeout(hs_timeout, st.hs_permits.clone().acquire_owned())
            .await
            .context("handshake queue full")??;
        let cb = zt_common::quic::channel_binding(&conn)?;
        let res = tokio::time::timeout(hs_timeout, async {
            let (mut send, mut recv) = conn.accept_bi().await?;
            let s = zt_sgcp::server_handshake(&mut recv, &mut send, &st.identity, st.registry.as_ref(), &cb, &st.hs).await?;
            send.finish().ok();
            Ok::<Session, anyhow::Error>(s)
        })
        .await;
        match res {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                st.metrics.handshakes_failed.fetch_add(1, Ordering::Relaxed);
                st.audit
                    .record("handshake_failed", json!({"remote": remote.to_string(), "reason": e.to_string()}));
                conn.close(close::HANDSHAKE_FAILED.into(), b"handshake failed");
                return Err(e);
            }
            Err(_) => {
                st.metrics.handshakes_failed.fetch_add(1, Ordering::Relaxed);
                st.audit
                    .record("handshake_failed", json!({"remote": remote.to_string(), "reason": "timeout"}));
                conn.close(close::HANDSHAKE_FAILED.into(), b"handshake timeout");
                anyhow::bail!("SGCP handshake timed out");
            }
        }
    };
    let session = Arc::new(session);
    let peer = session.peer_id().clone();
    st.metrics.connections_total.fetch_add(1, Ordering::Relaxed);
    st.metrics.connections_active.fetch_add(1, Ordering::Relaxed);
    st.audit.record(
        "session_open",
        json!({"peer_id": peer.to_string(), "name": session.peer_name(), "remote": remote.to_string(), "session": session.session_id_hex()}),
    );
    tracing::info!(peer = %peer, name = session.peer_name(), %remote, "session established");

    let trust = Arc::new(TrustEngine::new(st.cfg.trust.clone()));
    let last_heartbeat = Arc::new(Mutex::new(Instant::now()));
    let sid = session.session_id_hex();
    st.sessions.lock().insert(
        sid.clone(),
        SessionInfo {
            session: sid.clone(),
            peer_id: peer.to_string(),
            name: session.peer_name().to_owned(),
            remote: remote.to_string(),
            since_ms: zt_core::now_millis(),
            trust: trust.score(),
            decision: decision_name(trust.decision()).into(),
            streams: 0,
            device: "pending".into(),
        },
    );
    let voq = Arc::new(VoqCell::default());
    let device_ok = Arc::new(AtomicBool::new(false));
    if device_required(&st, &peer) {
        // The device proves its hardware key on its first stream; give up on it after the handshake timeout.
        let (st, conn, device_ok, peer, sid) = (st.clone(), conn.clone(), device_ok.clone(), peer.clone(), sid.clone());
        tokio::spawn(async move {
            // End as soon as the connection does, so this task never keeps the
            // endpoint (and its UDP socket) alive after the gateway stops.
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(st.cfg.security.handshake_timeout_ms)) => {}
                _ = conn.closed() => return,
            }
            if !device_ok.load(Ordering::Acquire) && conn.close_reason().is_none() {
                st.audit.record(
                    "session_terminated",
                    json!({"peer_id": peer.to_string(), "session": sid, "reason": "device key not proven"}),
                );
                conn.close(close::DEVICE_UNVERIFIED.into(), b"device key not proven");
            }
        });
    } else {
        st.update_session(&sid, |s| s.device = "none".into());
    }
    st.peers
        .lock()
        .entry(peer.clone())
        .or_default()
        .push((conn.stable_id(), conn.clone(), session.clone()));
    let watchdog = tokio::spawn(watchdog(
        st.clone(),
        conn.clone(),
        session.clone(),
        trust.clone(),
        last_heartbeat.clone(),
    ));

    let result = loop {
        match conn.accept_bi().await {
            Ok((send, recv)) => {
                st.metrics.streams_total.fetch_add(1, Ordering::Relaxed);
                st.update_session(&sid, |s| s.streams += 1);
                let (st, conn, session, trust, hb, voq, dev) = (
                    st.clone(),
                    conn.clone(),
                    session.clone(),
                    trust.clone(),
                    last_heartbeat.clone(),
                    voq.clone(),
                    device_ok.clone(),
                );
                tokio::spawn(async move {
                    if let Err(e) = handle_stream(st, conn, session, trust, hb, voq, dev, send, recv).await {
                        tracing::debug!("stream ended with error: {e:#}");
                    }
                });
            }
            Err(e) => break e,
        }
    };
    watchdog.abort();
    {
        let mut peers = st.peers.lock();
        if let Some(v) = peers.get_mut(&peer) {
            v.retain(|(id, _, _)| *id != conn.stable_id());
            if v.is_empty() {
                peers.remove(&peer);
            }
        }
    }
    st.sessions.lock().remove(&sid);
    st.metrics.connections_active.fetch_sub(1, Ordering::Relaxed);
    st.audit.record(
        "session_close",
        json!({"peer_id": peer.to_string(), "session": session.session_id_hex(), "reason": result.to_string(), "trust": trust.score()}),
    );
    Ok(())
}

/// Closes the connection when heartbeats stop, trust is revoked, the client
/// is revoked in the registry, or the client's network address changes.
async fn watchdog(
    st: Arc<ServerState>,
    conn: quinn::Connection,
    session: Arc<Session>,
    trust: Arc<TrustEngine>,
    last_hb: Arc<Mutex<Instant>>,
) {
    let interval = Duration::from_secs(st.cfg.security.heartbeat_interval_secs);
    let deadline = interval * st.cfg.security.heartbeat_max_missed;
    let mut tick = tokio::time::interval(interval);
    let mut addr = conn.remote_address();
    let sid = session.session_id_hex();
    loop {
        tick.tick().await;
        st.update_session(&sid, |s| {
            s.trust = trust.score();
            s.decision = decision_name(trust.decision()).into();
            s.remote = conn.remote_address().to_string();
        });
        let peer = session.peer_id();
        if let Err(e) = st.registry.refresh() {
            tracing::error!("registry reload failed: {e}");
        }
        let entry_ok = st
            .registry
            .get(peer)
            .map(|e| !e.revoked && e.expires_ms > zt_core::now_millis())
            .unwrap_or(false);
        if !entry_ok {
            st.audit.record(
                "session_terminated",
                json!({"peer_id": peer.to_string(), "reason": "client revoked or expired"}),
            );
            st.voquic.remove_peer(peer.as_str(), "client revoked");
            conn.close(close::CLIENT_REVOKED.into(), b"client revoked");
            return;
        }
        let now_addr = conn.remote_address();
        if now_addr != addr {
            let d = trust.record(TrustEvent::NetworkChanged);
            st.audit.record(
                "network_changed",
                json!({"peer_id": peer.to_string(), "from": addr.to_string(), "to": now_addr.to_string(), "trust": trust.score()}),
            );
            addr = now_addr;
            if d == TrustDecision::Revoke {
                st.voquic.remove_peer(peer.as_str(), "trust revoked");
                conn.close(close::TRUST_REVOKED.into(), b"trust revoked");
                return;
            }
        }
        let since = last_hb.lock().elapsed();
        if since > deadline {
            st.audit.record(
                "session_terminated",
                json!({"peer_id": peer.to_string(), "reason": "heartbeat timeout"}),
            );
            conn.close(close::HEARTBEAT_TIMEOUT.into(), b"heartbeat timeout");
            return;
        }
        if since > interval + interval / 2 && trust.record(TrustEvent::HeartbeatMissed) == TrustDecision::Revoke {
            st.audit.record(
                "session_terminated",
                json!({"peer_id": peer.to_string(), "reason": "trust revoked", "trust": trust.score()}),
            );
            st.voquic.remove_peer(peer.as_str(), "trust revoked");
            conn.close(close::TRUST_REVOKED.into(), b"trust revoked");
            return;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_stream(
    st: Arc<ServerState>,
    conn: quinn::Connection,
    session: Arc<Session>,
    trust: Arc<TrustEngine>,
    last_hb: Arc<Mutex<Instant>>,
    voq: Arc<VoqCell>,
    device_ok: Arc<AtomicBool>,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
) -> anyhow::Result<()> {
    let stream_id = u64::from(send.id());
    let (mut tx, mut rx) = open_channel(&session, stream_id, recv, send, st.channel.clone())?;
    let hs_timeout = Duration::from_millis(st.cfg.security.handshake_timeout_ms);
    let open = tokio::time::timeout(hs_timeout, rx.expect(Opcode::ServiceOpen))
        .await
        .context("service selection timed out")??;
    let svc = ServiceId::from_u8(*open.first().unwrap_or(&0))?;
    let peer = session.peer_id().clone();

    // Re-check enrollment on every stream so revocation is immediate.
    if let Err(e) = st.registry.refresh() {
        tracing::error!("registry reload failed: {e}");
    }
    let enrolled = st
        .registry
        .get(&peer)
        .map(|e| !e.revoked && e.expires_ms > zt_core::now_millis())
        .unwrap_or(false);
    if !enrolled {
        st.audit.record(
            "session_terminated",
            json!({"peer_id": peer.to_string(), "reason": "client revoked or expired"}),
        );
        tx.send(Opcode::Error, b"client revoked").await.ok();
        tx.flush().await.ok();
        st.voquic.remove_peer(peer.as_str(), "client revoked");
        conn.close(close::CLIENT_REVOKED.into(), b"client revoked");
        return Ok(());
    }

    if svc == ServiceId::Device {
        return device_proof(&st, &conn, &session, &trust, &device_ok, tx, rx).await;
    }
    if device_required(&st, &peer) && !device_ok.load(Ordering::Acquire) {
        let why = if st.registry.get(&peer).is_some_and(|e| e.device.is_none()) {
            "this device was enrolled without a hardware device key; this gateway requires one, so enrol the device again with the current Latticeway Client"
        } else {
            "the device has not proven its hardware key on this connection"
        };
        st.audit.record(
            "service_refused",
            json!({"peer_id": peer.to_string(), "service": svc as u8, "reason": why}),
        );
        tx.send(Opcode::Error, why.as_bytes()).await?;
        tx.finish().await?;
        return Ok(());
    }

    let refusal = match (svc, trust.decision()) {
        (_, TrustDecision::Revoke) => Some("trust revoked"),
        (ServiceId::Control, _) => None,
        (_, TrustDecision::Degraded) => Some("trust degraded: only heartbeats are allowed until trust recovers"),
        (ServiceId::Ztop, _) if !st.cfg.ztop.enabled => Some("file transfer is disabled on this gateway"),
        (ServiceId::Ztop, _) if !st.registry.allows(&peer, &Service::Ztop) => Some("client is not authorised for file transfer"),
        (ServiceId::ZtopDirect, _) if !st.cfg.ztop.enabled || !st.cfg.ztop.peer_transfers => {
            Some("device-to-device transfers are disabled on this gateway")
        }
        (ServiceId::ZtopDirect, _) if !st.registry.allows(&peer, &Service::Ztop) => Some("client is not authorised for file transfer"),
        (ServiceId::Voquic, _) if !st.cfg.voquic.enabled => Some("calls are disabled on this gateway"),
        (ServiceId::Voquic, _) if !st.registry.allows(&peer, &Service::Voquic) => Some("client is not authorised for calls"),
        (ServiceId::Messages, _) if !st.cfg.messages.enabled => Some("messaging is disabled on this gateway"),
        (ServiceId::Queue, _) if st.queue.is_none() => Some("queues are disabled on this gateway"),
        (ServiceId::Queue, _) if !st.registry.allows(&peer, &Service::Queue) => Some("client is not authorised for queues"),
        _ => None,
    };
    if let Some(why) = refusal {
        st.audit.record(
            "service_refused",
            json!({"peer_id": peer.to_string(), "service": svc as u8, "reason": why}),
        );
        tx.send(Opcode::Error, why.as_bytes()).await?;
        tx.finish().await?;
        return Ok(());
    }
    // Announce our frame limit so the client never sends larger frames.
    tx.send(Opcode::ServiceAccept, &(st.cfg.limits.max_frame_payload as u32).to_be_bytes())
        .await?;
    tx.flush().await?;

    match svc {
        ServiceId::Control => {
            let skew = st.cfg.security.clock_skew_secs * 1000;
            let mut last_seq: Option<u64> = None;
            loop {
                let body = match rx.recv().await? {
                    Received::Frame(Opcode::Heartbeat, b) => b,
                    Received::Closed => return Ok(()),
                    Received::Frame(op, _) => anyhow::bail!("unexpected {op:?} on control stream"),
                };
                let hb = Heartbeat::decode(&body)?;
                let in_order = last_seq.is_none_or(|s| hb.seq > s);
                let fresh = zt_core::now_millis().abs_diff(hb.time_ms) <= skew;
                let event = if !in_order || !fresh {
                    TrustEvent::PolicyViolation
                } else if !hb.posture_ok {
                    TrustEvent::PostureFailed
                } else {
                    TrustEvent::HeartbeatOk
                };
                last_seq = Some(hb.seq);
                *last_hb.lock() = Instant::now();
                let decision = trust.record(event);
                st.update_session(&session.session_id_hex(), |s| {
                    s.trust = trust.score();
                    s.decision = decision_name(decision).into();
                });
                if event != TrustEvent::HeartbeatOk {
                    st.audit.record(
                        "trust_event",
                        json!({"peer_id": peer.to_string(), "event": format!("{event:?}"), "trust": trust.score()}),
                    );
                }
                let ack = HeartbeatAck {
                    seq: hb.seq,
                    echo_time_ms: hb.time_ms,
                    trust_score: trust.score(),
                    decision: decision as u8,
                };
                tx.send(Opcode::HeartbeatAck, &ack.encode()).await?;
                tx.flush().await?;
                if decision == TrustDecision::Revoke {
                    st.audit.record(
                        "session_terminated",
                        json!({"peer_id": peer.to_string(), "reason": "trust revoked", "trust": trust.score()}),
                    );
                    st.voquic.remove_peer(peer.as_str(), "trust revoked");
                    conn.close(close::TRUST_REVOKED.into(), b"trust revoked");
                    return Ok(());
                }
            }
        }
        ServiceId::Ztop => {
            let r = zt_ztop::receive_file(&mut tx, &mut rx, &st.identity, session.peer(), &st.ztop).await;
            match r {
                Ok(rec) => {
                    if rec.rejected.is_none() {
                        st.metrics.files_received.fetch_add(1, Ordering::Relaxed);
                    }
                    st.audit.record(
                        "file_transfer",
                        json!({"peer_id": peer.to_string(), "transfer": rec.manifest.transfer_id_hex(), "name": rec.manifest.file_name,
                               "size": rec.manifest.size, "stored": rec.stored_path.as_ref().map(|p| p.display().to_string()),
                               "rejected": rec.rejected, "sha384": hex::encode(rec.manifest.file_hash)}),
                    );
                    tx.finish().await?;
                }
                Err(e) => {
                    st.audit.record(
                        "file_transfer_failed",
                        json!({"peer_id": peer.to_string(), "reason": e.to_string()}),
                    );
                    if matches!(e, zt_core::ZtError::Auth(_)) {
                        trust.record(TrustEvent::AuthFailure);
                    }
                    return Err(e.into());
                }
            }
        }
        ServiceId::ZtopDirect => {
            crate::direct::serve(st.clone(), session.clone(), tx, rx).await?;
        }
        ServiceId::Device => unreachable!("handled above"),
        ServiceId::Messages => {
            crate::messages::serve(st.clone(), session.clone(), tx, rx).await?;
        }
        ServiceId::Queue => {
            crate::queue::serve(st.clone(), session.clone(), tx, rx).await?;
        }
        ServiceId::Voquic => {
            let audit = st.audit.clone();
            let ctx = voq::Ctx {
                hub: st.voquic.clone(),
                conn,
                session,
                trust,
                channel: st.channel.clone(),
                rekey_after_frames: st.cfg.security.rekey_after_frames,
                rekey_after: Duration::from_secs(st.cfg.security.rekey_after_secs),
                max_control_bytes: st.cfg.voquic.max_control_bytes,
                audit: Arc::new(move |e: &'static str, v: serde_json::Value| audit.record(e, v)),
            };
            voq::serve_stream(ctx, voq, tx, rx).await?;
        }
    }
    Ok(())
}

/// Whether this device must prove a hardware key before using any service.
fn device_required(st: &ServerState, peer: &PeerId) -> bool {
    st.cfg.security.require_device_key || st.registry.get(peer).is_some_and(|e| e.device.is_some())
}

/// The device-key check: a fresh challenge, signed by the key recorded at
/// enrolment, bound to this session. Until it passes no other service opens.
async fn device_proof(
    st: &Arc<ServerState>,
    conn: &quinn::Connection,
    session: &Session,
    trust: &TrustEngine,
    device_ok: &AtomicBool,
    mut tx: zt_ztsl::SecureSender<quinn::SendStream>,
    mut rx: zt_ztsl::SecureReceiver<quinn::RecvStream>,
) -> anyhow::Result<()> {
    use zt_common::device::{proof_message, PROOF_DOMAIN};
    let peer = session.peer_id().clone();
    let sid = session.session_id_hex();
    let entry = st.registry.get(&peer);
    let refuse_why = match entry.as_ref().and_then(|e| e.device.as_ref()) {
        None => Some("no hardware device key is recorded for this device; enrol it again with the current Latticeway Client"),
        Some(d) if !d.is_hardware() && !st.cfg.security.allow_software_device_keys => {
            Some("this device uses a software device key; this gateway accepts only TPM-held keys")
        }
        Some(_) => None,
    };
    if let Some(why) = refuse_why {
        st.audit.record(
            "device_proof_failed",
            json!({"peer_id": peer.to_string(), "session": sid, "reason": why}),
        );
        tx.send(Opcode::Error, why.as_bytes()).await?;
        tx.finish().await?;
        conn.close(close::DEVICE_UNVERIFIED.into(), b"device not accepted");
        return Ok(());
    }
    let device = entry.and_then(|e| e.device).expect("checked above");
    tx.send(Opcode::ServiceAccept, &(st.cfg.limits.max_frame_payload as u32).to_be_bytes())
        .await?;
    let challenge: [u8; 32] = zt_core::crypto::random()?;
    tx.send(Opcode::DeviceChallenge, &challenge).await?;
    tx.flush().await?;
    let wait = Duration::from_millis(st.cfg.security.handshake_timeout_ms);
    let proof = tokio::time::timeout(wait, rx.expect(Opcode::DeviceProof)).await;
    let verdict = match proof {
        Ok(Ok(sig)) => device
            .verify(PROOF_DOMAIN, &proof_message(&sid, peer.as_str(), &challenge), &sig)
            .map_err(|e| e.to_string()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("timed out".into()),
    };
    match verdict {
        Ok(()) => {
            device_ok.store(true, Ordering::Release);
            st.update_session(&sid, |s| s.device = device.kind.clone());
            st.audit.record(
                "device_verified",
                json!({"peer_id": peer.to_string(), "session": sid, "device_key": device.kind, "device_sha256": device.fingerprint()}),
            );
            tx.send(Opcode::DeviceVerified, &[]).await?;
            tx.finish().await?;
        }
        Err(why) => {
            trust.record(TrustEvent::AuthFailure);
            st.audit.record(
                "device_proof_failed",
                json!({"peer_id": peer.to_string(), "session": sid, "reason": why, "device_sha256": device.fingerprint()}),
            );
            tx.send(Opcode::Error, b"device proof failed").await.ok();
            tx.flush().await.ok();
            conn.close(close::DEVICE_UNVERIFIED.into(), b"device proof failed");
        }
    }
    Ok(())
}
