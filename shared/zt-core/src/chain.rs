//! Keyed state chain ("Zession" chain).
//!
//! Each event extends `head = HMAC(key, head || seq || event || data)`.
//! The drafts used unkeyed hashes, which anyone with write access could
//! recompute. With a key derived from the session master, only the two
//! session endpoints can extend or verify the chain. Both sides keep a chain
//! and exchange heads in checkpoints; a mismatch means the endpoints saw
//! different histories.

use crate::crypto::{self, Secret, SECRET_LEN};

#[derive(Debug)]
pub struct StateChain {
    key: Secret,
    head: [u8; SECRET_LEN],
    count: u64,
}

impl StateChain {
    pub fn new(key: Secret, session_id: &[u8]) -> Self {
        let head = crypto::mac(key.as_bytes(), b"zt1 chain genesis", &[session_id]);
        Self { key, head, count: 0 }
    }

    pub fn append(&mut self, event: u16, data: &[u8]) -> [u8; SECRET_LEN] {
        self.head = crypto::mac(
            self.key.as_bytes(),
            b"zt1 chain link",
            &[&self.head, &self.count.to_be_bytes(), &event.to_be_bytes(), data],
        );
        self.count += 1;
        self.head
    }

    pub fn head(&self) -> [u8; SECRET_LEN] {
        self.head
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    /// Constant-time comparison with a head reported by the peer.
    pub fn matches(&self, other: &[u8]) -> bool {
        subtle::ConstantTimeEq::ct_eq(&self.head[..], other).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chains_agree_and_detect_divergence() {
        let k = Secret::from_bytes([9u8; 48]);
        let mut a = StateChain::new(k.clone(), b"sid");
        let mut b = StateChain::new(k.clone(), b"sid");
        a.append(1, b"x");
        b.append(1, b"x");
        assert!(a.matches(&b.head()));
        a.append(2, b"y");
        b.append(2, b"z");
        assert!(!a.matches(&b.head()));
        let mut c = StateChain::new(Secret::from_bytes([8u8; 48]), b"sid");
        c.append(1, b"x");
        let mut d = StateChain::new(k, b"sid");
        d.append(1, b"x");
        assert!(!c.matches(&d.head()));
        assert_eq!(d.count(), 1);
    }
}
