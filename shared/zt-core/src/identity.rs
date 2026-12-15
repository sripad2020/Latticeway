//! Long-term node identities.
//!
//! An identity is a pair of signing keys: Ed25519 and ML-DSA-87. Every
//! signature contains both, and verification requires both to pass, so the
//! identity stays secure unless BOTH algorithms are broken.
//!
//! The Peer ID is a hash of the two public keys, so it is stable for the life
//! of the key pair (fixing the ZTOP draft, whose Peer ID changed on every
//! derivation and with the network address).

use std::num::NonZeroU32;
use std::path::Path;

use aws_lc_rs::signature::{self, KeyPair};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::codec::{Reader, Writer};
use crate::crypto::{self, AEAD_NONCE_LEN};
use crate::error::{Result, ZtError};

pub const ED25519_PUB_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const MLDSA87_PUB_LEN: usize = 2592;
pub const MLDSA87_SIG_LEN: usize = 4627;
const SEED_LEN: usize = 32;

/// Public half of an identity. Safe to share.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicIdentity {
    #[serde(with = "hex_array32")]
    pub ed25519: [u8; ED25519_PUB_LEN],
    #[serde(with = "hex_vec")]
    pub mldsa87: Vec<u8>,
}

impl std::fmt::Debug for PublicIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PublicIdentity({})", self.peer_id())
    }
}

/// Stable identifier: "zt1" followed by 40 hex characters (160 bits of SHA-384).
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PeerId(String);

impl PeerId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
    pub fn parse(s: &str) -> Result<Self> {
        let ok = s.len() == 43 && s.starts_with("zt1") && s[3..].bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
        if ok {
            Ok(PeerId(s.to_owned()))
        } else {
            Err(ZtError::Malformed("invalid peer id"))
        }
    }
}

impl std::fmt::Display for PeerId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::fmt::Debug for PeerId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl PublicIdentity {
    pub fn peer_id(&self) -> PeerId {
        let h = crypto::hash(b"zt1 peer id", &[&self.ed25519, &self.mldsa87]);
        PeerId(format!("zt1{}", hex::encode(&h[..20])))
    }

    pub fn encode(&self, w: &mut Writer) {
        w.fixed(&self.ed25519).var(&self.mldsa87);
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let ed25519 = r.array::<ED25519_PUB_LEN>()?;
        let mldsa87 = r.var(MLDSA87_PUB_LEN)?.to_vec();
        if mldsa87.len() != MLDSA87_PUB_LEN {
            return Err(ZtError::Malformed("ml-dsa public key length"));
        }
        Ok(Self { ed25519, mldsa87 })
    }

    /// Verifies a hybrid signature. Both component signatures must be valid.
    pub fn verify(&self, domain: &str, msg: &[u8], sig: &HybridSignature) -> Result<()> {
        let m = signing_input(domain, msg);
        let ed_ok = signature::UnparsedPublicKey::new(&signature::ED25519, &self.ed25519)
            .verify(&m, &sig.ed25519)
            .is_ok();
        let ml_ok = signature::UnparsedPublicKey::new(&signature::ML_DSA_87, &self.mldsa87)
            .verify(&m, &sig.mldsa87)
            .is_ok();
        // Evaluate both before deciding, so timing does not reveal which failed.
        if ed_ok & ml_ok {
            Ok(())
        } else {
            Err(ZtError::Auth("signature invalid"))
        }
    }
}

fn signing_input(domain: &str, msg: &[u8]) -> Vec<u8> {
    let mut w = Writer::with_capacity(msg.len() + domain.len() + 32);
    w.str("zt1 hybrid signature").str(domain).var(msg);
    w.finish()
}

#[derive(Clone, PartialEq, Eq)]
pub struct HybridSignature {
    pub ed25519: [u8; ED25519_SIG_LEN],
    pub mldsa87: Vec<u8>,
}

impl std::fmt::Debug for HybridSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HybridSignature(..)")
    }
}

impl HybridSignature {
    pub fn encode(&self, w: &mut Writer) {
        w.fixed(&self.ed25519).var(&self.mldsa87);
    }
    pub fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let ed25519 = r.array::<ED25519_SIG_LEN>()?;
        let mldsa87 = r.var(MLDSA87_SIG_LEN)?.to_vec();
        if mldsa87.len() != MLDSA87_SIG_LEN {
            return Err(ZtError::Malformed("ml-dsa signature length"));
        }
        Ok(Self { ed25519, mldsa87 })
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.encode(&mut w);
        w.finish()
    }
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let s = Self::decode(&mut r)?;
        r.finish()?;
        Ok(s)
    }
}

/// Private identity. Seeds are wiped from memory on drop.
pub struct IdentityKeyPair {
    ed: signature::Ed25519KeyPair,
    ml: signature::PqdsaKeyPair,
    ed_seed: Zeroizing<[u8; SEED_LEN]>,
    ml_seed: Zeroizing<[u8; SEED_LEN]>,
    public: PublicIdentity,
}

impl std::fmt::Debug for IdentityKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "IdentityKeyPair({})", self.public.peer_id())
    }
}

impl IdentityKeyPair {
    pub fn generate() -> Result<Self> {
        let ed_seed = Zeroizing::new(crypto::random::<SEED_LEN>()?);
        let ml_seed = Zeroizing::new(crypto::random::<SEED_LEN>()?);
        Self::from_seeds(ed_seed, ml_seed)
    }

    fn from_seeds(ed_seed: Zeroizing<[u8; SEED_LEN]>, ml_seed: Zeroizing<[u8; SEED_LEN]>) -> Result<Self> {
        let ed = signature::Ed25519KeyPair::from_seed_unchecked(ed_seed.as_ref())?;
        let ml = signature::PqdsaKeyPair::from_seed(&signature::ML_DSA_87_SIGNING, ml_seed.as_ref())?;
        let public = PublicIdentity {
            ed25519: ed.public_key().as_ref().try_into().map_err(|_| ZtError::Crypto)?,
            mldsa87: ml.public_key().as_ref().to_vec(),
        };
        if public.mldsa87.len() != MLDSA87_PUB_LEN {
            return Err(ZtError::Crypto);
        }
        Ok(Self {
            ed,
            ml,
            ed_seed,
            ml_seed,
            public,
        })
    }

    pub fn public(&self) -> &PublicIdentity {
        &self.public
    }

    pub fn peer_id(&self) -> PeerId {
        self.public.peer_id()
    }

    pub fn sign(&self, domain: &str, msg: &[u8]) -> Result<HybridSignature> {
        let m = signing_input(domain, msg);
        let ed25519: [u8; ED25519_SIG_LEN] = self.ed.try_sign(&m)?.as_ref().try_into().map_err(|_| ZtError::Crypto)?;
        let mut mldsa87 = vec![0u8; MLDSA87_SIG_LEN];
        let n = self.ml.sign(&m, &mut mldsa87)?;
        mldsa87.truncate(n);
        Ok(HybridSignature { ed25519, mldsa87 })
    }

    /// A secret derived from the private seeds for one purpose (`label`), for
    /// example to seal other keys of this device at rest. Different labels
    /// give independent secrets; the seeds themselves are never exposed.
    pub fn derive_secret(&self, label: &str) -> Result<crypto::Secret> {
        let mut ikm = Zeroizing::new(Vec::with_capacity(2 * SEED_LEN));
        ikm.extend_from_slice(self.ed_seed.as_ref());
        ikm.extend_from_slice(self.ml_seed.as_ref());
        let prk = crypto::hkdf_extract(b"zt1 identity-derived secret", &ikm);
        crypto::expand_secret(&prk, label, self.peer_id().as_str().as_bytes())
    }

    /// Serialises the private seeds, encrypted under a passphrase when given.
    /// Passphrases are stretched with PBKDF2-HMAC-SHA-384 and the seeds are
    /// sealed with AES-256-GCM.
    pub fn to_key_file(&self, passphrase: Option<&[u8]>, iterations: u32) -> Result<KeyFile> {
        let mut plain = Zeroizing::new(Vec::with_capacity(2 * SEED_LEN));
        plain.extend_from_slice(self.ed_seed.as_ref());
        plain.extend_from_slice(self.ml_seed.as_ref());
        let peer_id = self.peer_id().to_string();
        match passphrase {
            None => Ok(KeyFile {
                version: 1,
                peer_id,
                protection: "none".into(),
                iterations: 0,
                salt: String::new(),
                data: hex::encode(plain.as_slice()),
            }),
            Some(pw) => {
                if iterations < MIN_PBKDF2_ITERATIONS {
                    return Err(ZtError::Config(format!(
                        "key file iterations must be at least {MIN_PBKDF2_ITERATIONS}"
                    )));
                }
                let salt = crypto::random::<32>()?;
                let key = derive_file_key(pw, &salt, iterations)?;
                let aead = crypto::AeadKey::derive(&key)?;
                let mut buf = plain.to_vec();
                aead.seal(0, peer_id.as_bytes(), &mut buf)?;
                let out = KeyFile {
                    version: 1,
                    peer_id,
                    protection: "pbkdf2-sha384+aes-256-gcm".into(),
                    iterations,
                    salt: hex::encode(salt),
                    data: hex::encode(&buf),
                };
                buf.zeroize();
                Ok(out)
            }
        }
    }

    pub fn from_key_file(kf: &KeyFile, passphrase: Option<&[u8]>) -> Result<Self> {
        if kf.version != 1 {
            return Err(ZtError::Config("unsupported key file version".into()));
        }
        let mut raw = Zeroizing::new(hex::decode(&kf.data).map_err(|_| ZtError::Config("key file data is not hex".into()))?);
        match kf.protection.as_str() {
            "none" => {}
            "pbkdf2-sha384+aes-256-gcm" => {
                let pw = passphrase.ok_or_else(|| ZtError::Config("key file is encrypted; a passphrase is required".into()))?;
                if kf.iterations < MIN_PBKDF2_ITERATIONS {
                    return Err(ZtError::Config("key file iteration count too low".into()));
                }
                let salt = hex::decode(&kf.salt).map_err(|_| ZtError::Config("key file salt is not hex".into()))?;
                let key = derive_file_key(pw, &salt, kf.iterations)?;
                let aead = crypto::AeadKey::derive(&key)?;
                let mut buf = raw.to_vec();
                aead.open(0, kf.peer_id.as_bytes(), &mut buf)
                    .map_err(|_| ZtError::Config("wrong passphrase or corrupted key file".into()))?;
                raw = Zeroizing::new(buf);
            }
            other => return Err(ZtError::Config(format!("unknown key protection {other}"))),
        }
        if raw.len() != 2 * SEED_LEN {
            return Err(ZtError::Config("key file has wrong length".into()));
        }
        let mut ed_seed = Zeroizing::new([0u8; SEED_LEN]);
        let mut ml_seed = Zeroizing::new([0u8; SEED_LEN]);
        ed_seed.copy_from_slice(&raw[..SEED_LEN]);
        ml_seed.copy_from_slice(&raw[SEED_LEN..]);
        let id = Self::from_seeds(ed_seed, ml_seed)?;
        if id.peer_id().as_str() != kf.peer_id {
            return Err(ZtError::Config("key file peer id does not match its keys".into()));
        }
        Ok(id)
    }

    pub fn load(path: &Path, passphrase: Option<&[u8]>) -> Result<Self> {
        let text = std::fs::read_to_string(path)?;
        let kf: KeyFile = serde_json::from_str(&text).map_err(|e| ZtError::Config(format!("key file: {e}")))?;
        Self::from_key_file(&kf, passphrase)
    }

    pub fn save(&self, path: &Path, passphrase: Option<&[u8]>, iterations: u32) -> Result<()> {
        let kf = self.to_key_file(passphrase, iterations)?;
        let text = serde_json::to_string_pretty(&kf).map_err(|e| ZtError::Config(e.to_string()))?;
        write_private_file(path, text.as_bytes())
    }
}

/// OWASP 2023 guidance for PBKDF2-HMAC-SHA-384 is in this range; callers may raise it.
pub const MIN_PBKDF2_ITERATIONS: u32 = 210_000;

fn derive_file_key(pw: &[u8], salt: &[u8], iterations: u32) -> Result<crypto::Secret> {
    let mut out = [0u8; crypto::SECRET_LEN];
    let iters = NonZeroU32::new(iterations).ok_or(ZtError::Crypto)?;
    aws_lc_rs::pbkdf2::derive(aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA384, iters, salt, pw, &mut out);
    let s = crypto::Secret::from_bytes(out);
    out.zeroize();
    Ok(s)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyFile {
    pub version: u32,
    pub peer_id: String,
    pub protection: String,
    pub iterations: u32,
    pub salt: String,
    pub data: String,
}

/// Writes a file that only the current user should read. On Unix the mode is
/// set to 0600. On Windows the file inherits the ACL of its directory; place
/// key directories under a profile folder or apply an ACL at deployment.
pub fn write_private_file(path: &Path, data: &[u8]) -> Result<()> {
    write_file_atomically(path, data, true)
}

/// Writes a file so that a crash or power loss leaves either the old or the
/// new content, never a torn file: write a sibling temporary file, flush it
/// to disk, then rename it over the target.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    write_file_atomically(path, data, false)
}

fn write_file_atomically(path: &Path, data: &[u8], private: bool) -> Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let mut name = path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(".tmp");
    let tmp = path.with_file_name(name);
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        #[cfg(not(unix))]
        let _ = private;
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

mod hex_array32 {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let s = String::deserialize(d)?;
        let v = hex::decode(s).map_err(serde::de::Error::custom)?;
        v.try_into().map_err(|_| serde::de::Error::custom("expected 32 bytes"))
    }
}

mod hex_vec {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        hex::decode(s).map_err(serde::de::Error::custom)
    }
}

#[allow(dead_code)]
const _: () = assert!(AEAD_NONCE_LEN == 12);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_and_reject() {
        let id = IdentityKeyPair::generate().unwrap();
        let sig = id.sign("test", b"msg").unwrap();
        assert_eq!(sig.mldsa87.len(), MLDSA87_SIG_LEN);
        id.public().verify("test", b"msg", &sig).unwrap();
        assert!(id.public().verify("other-domain", b"msg", &sig).is_err());
        assert!(id.public().verify("test", b"msX", &sig).is_err());
        // Breaking either half must fail verification.
        let mut s1 = sig.clone();
        s1.ed25519[0] ^= 1;
        assert!(id.public().verify("test", b"msg", &s1).is_err());
        let mut s2 = sig.clone();
        s2.mldsa87[0] ^= 1;
        assert!(id.public().verify("test", b"msg", &s2).is_err());
        let roundtrip = HybridSignature::from_bytes(&sig.to_bytes()).unwrap();
        assert_eq!(roundtrip, sig);
    }

    #[test]
    fn peer_id_is_stable_and_parses() {
        let id = IdentityKeyPair::generate().unwrap();
        assert_eq!(id.peer_id(), id.public().peer_id());
        let p = PeerId::parse(id.peer_id().as_str()).unwrap();
        assert_eq!(p, id.peer_id());
        assert!(PeerId::parse("zt1xyz").is_err());
        assert!(PeerId::parse(&format!("zt1{}", "G".repeat(40))).is_err());
    }

    #[test]
    fn key_file_roundtrip_encrypted_and_plain() {
        let id = IdentityKeyPair::generate().unwrap();
        let kf = id.to_key_file(Some(b"correct horse"), MIN_PBKDF2_ITERATIONS).unwrap();
        let back = IdentityKeyPair::from_key_file(&kf, Some(b"correct horse")).unwrap();
        assert_eq!(back.peer_id(), id.peer_id());
        assert!(IdentityKeyPair::from_key_file(&kf, Some(b"wrong")).is_err());
        assert!(IdentityKeyPair::from_key_file(&kf, None).is_err());
        let plain = id.to_key_file(None, 0).unwrap();
        assert_eq!(IdentityKeyPair::from_key_file(&plain, None).unwrap().peer_id(), id.peer_id());
        assert!(id.to_key_file(Some(b"x"), 1000).is_err());
    }

    #[test]
    fn public_identity_codec() {
        let id = IdentityKeyPair::generate().unwrap();
        let mut w = Writer::new();
        id.public().encode(&mut w);
        let b = w.finish();
        let mut r = Reader::new(&b);
        assert_eq!(&PublicIdentity::decode(&mut r).unwrap(), id.public());
        r.finish().unwrap();
        let json = serde_json::to_string(id.public()).unwrap();
        let back: PublicIdentity = serde_json::from_str(&json).unwrap();
        assert_eq!(&back, id.public());
    }
}
