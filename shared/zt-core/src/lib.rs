//! Shared core of the Latticeway protocol suite.
//!
//! Every protocol in the suite (SGCP, ZTSL, ZTOP, ZTOP Direct, VoQUIC) is built from the
//! primitives in this crate, so each primitive is implemented and tested once.
//!
//! Cryptographic suite (the only suite; there is no negotiation downgrade):
//! * Key exchange: hybrid X25519 + ML-KEM-1024 (FIPS 203)
//! * Signatures:   hybrid Ed25519 + ML-DSA-87 (FIPS 204), both must verify
//! * AEAD:         AES-256-GCM
//! * KDF / hash:   HKDF-SHA-384 / SHA-384, HMAC-SHA-384

#![forbid(unsafe_code)]
#![deny(missing_debug_implementations)]

pub mod chain;
pub mod codec;
pub mod config;
pub mod crypto;
pub mod error;
pub mod frame;
pub mod hostname;
pub mod identity;
pub mod keyschedule;
pub mod opcode;
pub mod replay;
pub mod trust;

pub use error::{Result, ZtError};

/// Protocol version carried in every frame header and handshake.
pub const PROTOCOL_VERSION: u8 = 1;

/// Identifier of the single supported cryptographic suite.
pub const SUITE_ID: u16 = 0x0001;

/// Current wall-clock time in milliseconds since the Unix epoch.
pub fn now_millis() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
