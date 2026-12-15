//! Hardware-bound device keys.
//!
//! Besides its post-quantum identity (a file protected by the user's
//! passphrase), every device holds an ECDSA P-256 key generated inside its
//! TPM 2.0 chip. The TPM never releases the private key, so the key cannot be
//! copied to another computer: a stolen identity file, or a cloned disk, is
//! useless without the original machine.
//!
//! * At enrolment the request carries the device public key and a signature
//!   made with it; the identity signature covers it too, so neither can be
//!   swapped. The gateway records the key with the device.
//! * On every connection, right after the SGCP handshake, the gateway sends
//!   a random challenge and the device signs it, bound to that session. No
//!   other service opens until the proof verifies.
//!
//! P-256 is used because it is what TPM 2.0 chips implement; the post-quantum
//! protection of the session comes from SGCP. This key adds possession of
//! the physical machine, it does not replace the identity.
//!
//! The gateway trusts the device's statement that the key was created in a
//! TPM ("kind"). Verifying that statement with TPM key attestation
//! (endorsement key certificate chain) is listed in docs/SECURITY.md.

use aws_lc_rs::signature::{self, EcdsaKeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use zt_core::codec::Writer;
use zt_core::{Result, ZtError};

/// Uncompressed SEC1 P-256 point: 0x04 || X || Y.
pub const P256_PUBLIC_LEN: usize = 65;
/// Fixed-size ECDSA signature: r || s.
pub const P256_SIG_LEN: usize = 64;

pub const KIND_TPM: &str = "tpm";
pub const KIND_SOFTWARE: &str = "software";

/// Public description of a device key, as stored by the gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceKeyInfo {
    /// "tpm" or "software".
    pub kind: String,
    /// Hex of the uncompressed SEC1 public key.
    pub public_key: String,
}

impl DeviceKeyInfo {
    pub fn public_bytes(&self) -> Result<Vec<u8>> {
        let b = hex::decode(&self.public_key).map_err(|_| ZtError::Malformed("device key hex"))?;
        if b.len() != P256_PUBLIC_LEN || b[0] != 0x04 {
            return Err(ZtError::Malformed("device key is not an uncompressed P-256 point"));
        }
        Ok(b)
    }

    pub fn is_hardware(&self) -> bool {
        self.kind == KIND_TPM
    }

    /// SHA-256 of the public key, hex (shown to administrators and written in capsules).
    pub fn fingerprint(&self) -> String {
        let b = hex::decode(&self.public_key).unwrap_or_default();
        hex::encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &b))
    }

    pub fn validate(&self) -> Result<()> {
        if !matches!(self.kind.as_str(), KIND_TPM | KIND_SOFTWARE) {
            return Err(ZtError::Malformed("unknown device key kind"));
        }
        self.public_bytes().map(|_| ())
    }

    /// Verifies a signature made by this device key over `msg` in `domain`.
    pub fn verify(&self, domain: &str, msg: &[u8], sig: &[u8]) -> Result<()> {
        if sig.len() != P256_SIG_LEN {
            return Err(ZtError::Auth("device signature length"));
        }
        let key = UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, self.public_bytes()?);
        key.verify(&signing_input(domain, msg), sig)
            .map_err(|_| ZtError::Auth("device signature invalid"))
    }
}

/// Domain-separated input for device signatures. The device signs the
/// SHA-256 of these bytes (a TPM signs digests).
pub fn signing_input(domain: &str, msg: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.str("zt1 device key").str(domain).var(msg);
    w.finish()
}

/// What the device signs to prove possession on a connection.
pub fn proof_message(session_id: &str, peer_id: &str, challenge: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.str(session_id).str(peer_id).var(challenge);
    w.finish()
}

pub const PROOF_DOMAIN: &str = "connection proof";
pub const ENROL_DOMAIN: &str = "enrolment";

/// A key that can sign for this device (TPM on real devices).
pub trait DeviceSigner: Send + Sync {
    fn info(&self) -> DeviceKeyInfo;
    /// Signs `signing_input(domain, msg)` (ECDSA P-256 with SHA-256), returning r || s.
    fn sign(&self, domain: &str, msg: &[u8]) -> Result<Vec<u8>>;
}

/// A device key held in memory. For automated tests and labs only: it can be
/// copied, which is exactly what hardware keys prevent.
pub struct SoftwareDeviceKey {
    pair: EcdsaKeyPair,
    pkcs8: zeroize::Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for SoftwareDeviceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SoftwareDeviceKey(<private key>)")
    }
}

impl SoftwareDeviceKey {
    pub fn generate() -> Result<Self> {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng).map_err(|_| ZtError::Crypto)?;
        Self::from_pkcs8(doc.as_ref())
    }

    pub fn from_pkcs8(der: &[u8]) -> Result<Self> {
        let pair = EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, der).map_err(|_| ZtError::Crypto)?;
        Ok(Self {
            pair,
            pkcs8: zeroize::Zeroizing::new(der.to_vec()),
        })
    }

    pub fn pkcs8(&self) -> &[u8] {
        &self.pkcs8
    }
}

impl DeviceSigner for SoftwareDeviceKey {
    fn info(&self) -> DeviceKeyInfo {
        DeviceKeyInfo {
            kind: KIND_SOFTWARE.into(),
            public_key: hex::encode(self.pair.public_key().as_ref()),
        }
    }

    fn sign(&self, domain: &str, msg: &[u8]) -> Result<Vec<u8>> {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let sig = self.pair.sign(&rng, &signing_input(domain, msg)).map_err(|_| ZtError::Crypto)?;
        Ok(sig.as_ref().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof_verifies_and_is_bound() {
        let k = SoftwareDeviceKey::generate().unwrap();
        let info = k.info();
        info.validate().unwrap();
        assert_eq!(info.public_bytes().unwrap().len(), P256_PUBLIC_LEN);
        let m = proof_message("s1", "zt1abc", b"challenge");
        let sig = k.sign(PROOF_DOMAIN, &m).unwrap();
        info.verify(PROOF_DOMAIN, &m, &sig).unwrap();
        // another session, another domain, another key: all refused
        assert!(info
            .verify(PROOF_DOMAIN, &proof_message("s2", "zt1abc", b"challenge"), &sig)
            .is_err());
        assert!(info.verify(ENROL_DOMAIN, &m, &sig).is_err());
        let other = SoftwareDeviceKey::generate().unwrap().info();
        assert!(other.verify(PROOF_DOMAIN, &m, &sig).is_err());
        // survives storage
        let back = SoftwareDeviceKey::from_pkcs8(k.pkcs8()).unwrap();
        assert_eq!(back.info(), info);
        assert_eq!(info.fingerprint().len(), 64);
    }
}
