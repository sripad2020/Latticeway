//! Key schedule.
//!
//! ```text
//! kem_secret (hybrid X25519 + ML-KEM-1024)
//!   -> master = HKDF-Extract(salt = transcript_hash || quic_channel_binding, kem_secret)
//!      -> finished keys (client, server)
//!      -> per QUIC stream: c2s_0, s2c_0 = Expand(master, dir, stream_id)
//!         -> epoch n+1 = Expand(epoch n, "ratchet"); epoch n is erased
//!            -> AES-256-GCM key + IV per epoch
//! ```
//!
//! Erasing each epoch secret after ratcheting gives forward secrecy between
//! epochs: compromising the current epoch reveals nothing about earlier
//! ones. (The SGCP draft re-derived every epoch from one long-lived root
//! secret, so a root compromise exposed every epoch.)

use crate::crypto::{self, AeadKey, Secret};
use crate::error::Result;

pub const SESSION_ID_LEN: usize = 16;

/// Derives the session master secret. Binding the QUIC/TLS exporter value
/// ties the inner handshake to the outer connection, so an attacker cannot
/// relay an SGCP handshake between two different QUIC connections.
pub fn derive_master(kem_secret: &Secret, transcript_hash: &[u8], channel_binding: &[u8]) -> Secret {
    let salt = crypto::hash(b"zt1 master salt", &[transcript_hash, channel_binding]);
    crypto::hkdf_extract(&salt, kem_secret.as_bytes())
}

/// Key used to authenticate the handshake "finished" MAC of one role.
pub fn finished_key(master: &Secret, role: Role) -> Result<Secret> {
    crypto::expand_secret(master, "finished", role.label().as_bytes())
}

/// Secret used to key the per-session state chain.
pub fn chain_key(master: &Secret) -> Result<Secret> {
    crypto::expand_secret(master, "state chain", b"")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

impl Role {
    pub fn label(self) -> &'static str {
        match self {
            Role::Client => "client",
            Role::Server => "server",
        }
    }
    pub fn peer(self) -> Role {
        match self {
            Role::Client => Role::Server,
            Role::Server => Role::Client,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    ClientToServer,
    ServerToClient,
}

impl Direction {
    pub fn sending(role: Role) -> Self {
        match role {
            Role::Client => Direction::ClientToServer,
            Role::Server => Direction::ServerToClient,
        }
    }
    pub fn receiving(role: Role) -> Self {
        Self::sending(role.peer())
    }
    pub fn label(self) -> &'static str {
        match self {
            Direction::ClientToServer => "c2s",
            Direction::ServerToClient => "s2c",
        }
    }
    pub fn as_u8(self) -> u8 {
        match self {
            Direction::ClientToServer => 0,
            Direction::ServerToClient => 1,
        }
    }
}

/// Traffic keys for one direction of one stream. Ratchets forward per epoch.
#[derive(Debug)]
pub struct TrafficKeys {
    secret: Secret,
    epoch: u32,
    aead: AeadKey,
}

impl TrafficKeys {
    pub fn derive(master: &Secret, dir: Direction, stream_id: u64) -> Result<Self> {
        let mut ctx = [0u8; 9];
        ctx[0] = dir.as_u8();
        ctx[1..].copy_from_slice(&stream_id.to_be_bytes());
        let secret = crypto::expand_secret(master, dir.label(), &ctx)?;
        let aead = AeadKey::derive(&secret)?;
        Ok(Self { secret, epoch: 0, aead })
    }

    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    pub fn aead(&self) -> &AeadKey {
        &self.aead
    }

    /// Moves to the next epoch. The previous secret is overwritten (and the
    /// old AEAD key dropped), so it cannot be recovered afterwards.
    pub fn ratchet(&mut self) -> Result<()> {
        let next_epoch = self.epoch.checked_add(1).ok_or(crate::ZtError::Limit("epoch counter exhausted"))?;
        let next = crypto::expand_secret(&self.secret, "ratchet", &next_epoch.to_be_bytes())?;
        self.aead = AeadKey::derive(&next)?;
        self.secret = next; // old Secret is zeroized on drop
        self.epoch = next_epoch;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn master() -> Secret {
        derive_master(&Secret::from_bytes([1u8; 48]), b"th", b"cb")
    }

    #[test]
    fn directions_and_streams_get_distinct_keys() {
        let m = master();
        let a = TrafficKeys::derive(&m, Direction::ClientToServer, 0).unwrap();
        let b = TrafficKeys::derive(&m, Direction::ServerToClient, 0).unwrap();
        let c = TrafficKeys::derive(&m, Direction::ClientToServer, 4).unwrap();
        let mut buf = b"x".to_vec();
        a.aead().seal(0, b"", &mut buf).unwrap();
        let mut t1 = buf.clone();
        let mut t2 = buf.clone();
        assert!(b.aead().open(0, b"", &mut t1).is_err());
        assert!(c.aead().open(0, b"", &mut t2).is_err());
    }

    #[test]
    fn ratchet_is_deterministic_and_changes_keys() {
        let m = master();
        let mut s = TrafficKeys::derive(&m, Direction::ClientToServer, 0).unwrap();
        let mut r = TrafficKeys::derive(&m, Direction::ClientToServer, 0).unwrap();
        let mut buf = b"epoch0".to_vec();
        s.aead().seal(1, b"", &mut buf).unwrap();
        s.ratchet().unwrap();
        let mut stale = buf.clone();
        assert!(s.aead().open(1, b"", &mut stale).is_err());
        r.ratchet().unwrap();
        let mut b2 = b"epoch1".to_vec();
        s.aead().seal(1, b"", &mut b2).unwrap();
        r.aead().open(1, b"", &mut b2).unwrap();
        assert_eq!(b2, b"epoch1");
        assert_eq!(s.epoch(), 1);
    }

    #[test]
    fn channel_binding_changes_master() {
        let k = Secret::from_bytes([1u8; 48]);
        assert_ne!(derive_master(&k, b"th", b"a").as_bytes(), derive_master(&k, b"th", b"b").as_bytes());
    }
}
