//! Latticeway client library: used by `lwclient`, the desktop app and the bindings.

pub mod audio;
pub mod call;
pub mod client;
pub mod device;
pub mod direct;
pub mod messages;
pub mod ops;
pub mod portal;
pub mod queue;
pub mod setup;
pub mod supervisor;
pub mod voquic;

pub use zt_common;
pub use zt_core;

use std::path::Path;
use std::sync::Arc;

use zt_core::config::ClientConfig;
use zt_core::identity::IdentityKeyPair;

/// Loads a client configuration and unlocks its identity.
/// `passphrase` overrides the environment variable and terminal prompt.
pub fn load(config: &Path, passphrase: Option<&[u8]>) -> anyhow::Result<(ClientConfig, Arc<IdentityKeyPair>)> {
    let cfg = ClientConfig::load(config)?;
    let id = zt_common::keys::load_identity_with(&cfg.resolve(&cfg.client.identity_file), &cfg.security, passphrase)?;
    Ok((cfg, Arc::new(id)))
}
