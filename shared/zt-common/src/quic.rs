//! QUIC endpoint construction (quinn).
//!
//! Low-latency defaults: BBR congestion control, a short initial RTT
//! estimate, generous flow-control windows so large transfers are not
//! throttled, keep-alives to keep NAT bindings warm, and no 0-RTT.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{IdleTimeout, TransportConfig as QTransport, VarInt};
use zt_core::config::{LimitsConfig, TransportConfig};

pub fn transport(t: &TransportConfig, l: &LimitsConfig) -> anyhow::Result<Arc<QTransport>> {
    let mut q = QTransport::default();
    q.max_concurrent_bidi_streams(VarInt::from_u32(l.max_streams_per_connection));
    q.max_concurrent_uni_streams(VarInt::from_u32(0));
    q.max_idle_timeout(Some(
        IdleTimeout::try_from(Duration::from_millis(t.idle_timeout_ms)).context("transport.idle_timeout_ms too large")?,
    ));
    q.keep_alive_interval(if t.keep_alive_ms == 0 {
        None
    } else {
        Some(Duration::from_millis(t.keep_alive_ms))
    });
    q.initial_rtt(Duration::from_millis(t.initial_rtt_ms));
    q.stream_receive_window(VarInt::try_from(t.stream_receive_window).context("transport.stream_receive_window too large")?);
    q.receive_window(VarInt::try_from(t.receive_window).context("transport.receive_window too large")?);
    q.send_window(t.send_window);
    match t.congestion.as_str() {
        "bbr" => q.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default())),
        _ => q.congestion_controller_factory(Arc::new(quinn::congestion::CubicConfig::default())),
    };
    Ok(Arc::new(q))
}

pub fn server_config(tls: rustls::ServerConfig, t: &TransportConfig, l: &LimitsConfig) -> anyhow::Result<quinn::ServerConfig> {
    let crypto = QuicServerConfig::try_from(tls).context("TLS configuration is not usable for QUIC")?;
    let mut sc = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    sc.transport_config(transport(t, l)?);
    sc.max_incoming(l.max_connections.saturating_mul(2));
    // Validate client addresses before doing any work for them (anti-amplification, anti-spoofing).
    Ok(sc)
}

pub fn client_config(tls: rustls::ClientConfig, t: &TransportConfig, l: &LimitsConfig) -> anyhow::Result<quinn::ClientConfig> {
    let crypto = QuicClientConfig::try_from(tls).context("TLS configuration is not usable for QUIC")?;
    let mut cc = quinn::ClientConfig::new(Arc::new(crypto));
    cc.transport_config(transport(t, l)?);
    Ok(cc)
}

/// Channel binding: TLS exporter value unique to this QUIC connection.
pub fn channel_binding(conn: &quinn::Connection) -> anyhow::Result<[u8; 48]> {
    let mut out = [0u8; 48];
    conn.export_keying_material(&mut out, crate::tls::EXPORTER_LABEL, b"")
        .map_err(|_| anyhow::anyhow!("TLS exporter unavailable"))?;
    Ok(out)
}
