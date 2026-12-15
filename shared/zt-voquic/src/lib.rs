//! VoQUIC: low-latency voice, chat and peer-to-peer file transfer for
//! enrolled Latticeway devices.
//!
//! ```text
//!  device ──┐   one QUIC connection, one post-quantum (SGCP) session        ┌── device
//!           │   ├─ VoQUIC control stream (ZTSL)  chat, keys, signaling     │
//!           │   ├─ QUIC datagrams (ZTSL-D)       voice, never retransmitted │
//!           │   └─ one ZTSL stream per file pipe lower priority             │
//!           ▼                                                              ▼
//!                 gateway hub: rooms, seats, calls; routes bytes it cannot read
//! ```
//!
//! Three layers protect voice: QUIC/TLS 1.3 with X25519MLKEM768, ZTSL-D keyed
//! from the hybrid X25519 + ML-KEM-1024 session, and end-to-end AES-256-GCM
//! between members with keys the gateway never sees (pairwise keys come from
//! a second hybrid KEM, and every member's messages are signed with its
//! enrolled Ed25519 + ML-DSA-87 identity).

pub mod control;
pub mod dgram;
pub mod hub;
pub mod lab;

pub use hub::{Hub, HubConfig, Link, PipeRoute, SessionId};

/// Priority of file pipes relative to control streams (QUIC send priority).
pub const PIPE_PRIORITY: i32 = -1;
/// Signature domain for VoQUIC end-to-end signatures (chat, key exchange).
pub const SIGN_DOMAIN: &str = "zt voquic e2e v1";
