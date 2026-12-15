//! Error type shared by the whole suite.
//!
//! Error messages are deliberately terse. Details that could help an attacker
//! (which check failed, key material, internal state) are never placed in an
//! error that is sent to a peer; they are logged locally instead.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ZtError {
    #[error("cryptographic operation failed")]
    Crypto,
    #[error("malformed message: {0}")]
    Malformed(&'static str),
    #[error("authentication failed: {0}")]
    Auth(&'static str),
    #[error("replayed or out-of-order message")]
    Replay,
    #[error("policy violation: {0}")]
    Policy(String),
    #[error("configuration error: {0}")]
    Config(String),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("trust score below threshold")]
    TrustTooLow,
    #[error("limit exceeded: {0}")]
    Limit(&'static str),
    #[error("timed out: {0}")]
    Timeout(&'static str),
}

impl From<aws_lc_rs::error::Unspecified> for ZtError {
    fn from(_: aws_lc_rs::error::Unspecified) -> Self {
        ZtError::Crypto
    }
}

impl From<aws_lc_rs::error::KeyRejected> for ZtError {
    fn from(_: aws_lc_rs::error::KeyRejected) -> Self {
        ZtError::Crypto
    }
}

pub type Result<T> = std::result::Result<T, ZtError>;
