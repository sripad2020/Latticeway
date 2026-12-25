//! Code shared by the gateway and the client: the outer QUIC/TLS layer,
//! enrollment documents, identity loading and service messages.

pub mod device;
pub mod enroll;
pub mod keys;
pub mod message;
pub mod queue;
pub mod quic;
pub mod service;
pub mod tls;

pub use zt_core;

use std::time::Duration;
use zt_ztsl::ChannelParams;

/// ZTSL channel parameters from configuration (identical on both ends).
pub fn channel_params(sec: &zt_core::config::SecurityConfig, limits: &zt_core::config::LimitsConfig) -> ChannelParams {
    ChannelParams {
        max_payload: limits.max_frame_payload,
        rekey_after_frames: sec.rekey_after_frames,
        rekey_after: Duration::from_secs(sec.rekey_after_secs),
        checkpoint_every: sec.checkpoint_every_frames,
    }
}
