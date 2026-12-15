//! Cryptographic primitives. All algorithms come from AWS-LC (aws-lc-rs),
//! a FIPS 140-3 validated library. Nothing here is home-grown cryptography;
//! this module only composes standard primitives.

use aws_lc_rs::{aead, agreement, digest, hkdf, hmac, kem, rand};
use zeroize::{Zeroize, Zeroizing};

use crate::codec::Writer;
use crate::error::{Result, ZtError};

/// Length of every derived secret (SHA-384 output).
pub const SECRET_LEN: usize = 48;
pub const AEAD_KEY_LEN: usize = 32;
pub const AEAD_NONCE_LEN: usize = 12;
pub const AEAD_TAG_LEN: usize = 16;
pub const X25519_PUB_LEN: usize = 32;
pub const MLKEM1024_EK_LEN: usize = 1568;
pub const MLKEM1024_CT_LEN: usize = 1568;

/// A 48-byte secret that is wiped from memory when dropped.
#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct Secret(pub(crate) [u8; SECRET_LEN]);

impl Secret {
    pub fn from_bytes(b: [u8; SECRET_LEN]) -> Self {
        Secret(b)
    }
    pub fn as_bytes(&self) -> &[u8; SECRET_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// Fill an array from the system CSPRNG (AWS-LC DRBG).
pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    rand::fill(&mut out)?;
    Ok(out)
}

/// Unambiguous encoding of several byte strings: each part is length-prefixed,
/// so ("ab","c") and ("a","bc") never collide.
fn encode_parts(label: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut w = Writer::with_capacity(label.len() + parts.iter().map(|p| p.len() + 4).sum::<usize>() + 4);
    w.var(label);
    for p in parts {
        w.var(p);
    }
    w.finish()
}

/// Domain-separated SHA-384.
pub fn hash(label: &[u8], parts: &[&[u8]]) -> [u8; SECRET_LEN] {
    let d = digest::digest(&digest::SHA384, &encode_parts(label, parts));
    d.as_ref().try_into().expect("SHA-384 is 48 bytes")
}

/// Domain-separated HMAC-SHA-384.
pub fn mac(key: &[u8], label: &[u8], parts: &[&[u8]]) -> [u8; SECRET_LEN] {
    let k = hmac::Key::new(hmac::HMAC_SHA384, key);
    let tag = hmac::sign(&k, &encode_parts(label, parts));
    tag.as_ref().try_into().expect("HMAC-SHA-384 is 48 bytes")
}

/// Constant-time MAC verification.
pub fn mac_verify(key: &[u8], label: &[u8], parts: &[&[u8]], tag: &[u8]) -> Result<()> {
    let k = hmac::Key::new(hmac::HMAC_SHA384, key);
    hmac::verify(&k, &encode_parts(label, parts), tag).map_err(|_| ZtError::Auth("mac mismatch"))
}

/// HKDF-Extract (RFC 5869) with SHA-384. Extract is HMAC(salt, ikm).
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Secret {
    let k = hmac::Key::new(hmac::HMAC_SHA384, salt);
    let tag = hmac::sign(&k, ikm);
    Secret(tag.as_ref().try_into().expect("48 bytes"))
}

struct OutLen(usize);
impl hkdf::KeyType for OutLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-Expand with a structured label: "zt1 " || label || context || length.
pub fn hkdf_expand(prk: &Secret, label: &str, context: &[u8], out: &mut [u8]) -> Result<()> {
    let prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA384, &prk.0);
    let len = u16::try_from(out.len()).map_err(|_| ZtError::Crypto)?.to_be_bytes();
    let full_label = format!("zt1 {label}");
    let llen = [full_label.len() as u8];
    let clen = (context.len() as u32).to_be_bytes();
    let info: [&[u8]; 6] = [&len, &llen, full_label.as_bytes(), &clen, context, b"\x00"];
    prk.expand(&info, OutLen(out.len()))?.fill(out)?;
    Ok(())
}

pub fn expand_secret(prk: &Secret, label: &str, context: &[u8]) -> Result<Secret> {
    let mut s = Secret([0u8; SECRET_LEN]);
    hkdf_expand(prk, label, context, &mut s.0)?;
    Ok(s)
}

/// AES-256-GCM key with a static IV. The per-message nonce is IV XOR seq
/// (RFC 8446 section 5.3 construction), so a 64-bit sequence number always
/// fits in the 96-bit nonce and nonces never repeat under one key.
pub struct AeadKey {
    key: aead::LessSafeKey,
    iv: [u8; AEAD_NONCE_LEN],
}

impl std::fmt::Debug for AeadKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AeadKey(<redacted>)")
    }
}

impl Drop for AeadKey {
    fn drop(&mut self) {
        self.iv.zeroize();
    }
}

impl AeadKey {
    pub fn derive(secret: &Secret) -> Result<Self> {
        let mut key = Zeroizing::new([0u8; AEAD_KEY_LEN]);
        let mut iv = [0u8; AEAD_NONCE_LEN];
        hkdf_expand(secret, "aead key", b"", key.as_mut())?;
        hkdf_expand(secret, "aead iv", b"", &mut iv)?;
        let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, key.as_ref())?;
        Ok(Self {
            key: aead::LessSafeKey::new(unbound),
            iv,
        })
    }

    fn nonce(&self, seq: u64) -> aead::Nonce {
        let mut n = self.iv;
        for (i, b) in seq.to_be_bytes().iter().enumerate() {
            n[AEAD_NONCE_LEN - 8 + i] ^= b;
        }
        aead::Nonce::assume_unique_for_key(n)
    }

    /// Encrypts `buf` in place and appends the 16-byte tag.
    pub fn seal(&self, seq: u64, aad: &[u8], buf: &mut Vec<u8>) -> Result<()> {
        self.key
            .seal_in_place_append_tag(self.nonce(seq), aead::Aad::from(aad), buf)
            .map_err(|_| ZtError::Crypto)
    }

    /// Decrypts in place; on success `buf` is truncated to the plaintext.
    pub fn open(&self, seq: u64, aad: &[u8], buf: &mut Vec<u8>) -> Result<()> {
        let plain_len = self
            .key
            .open_in_place(self.nonce(seq), aead::Aad::from(aad), buf.as_mut_slice())
            .map_err(|_| ZtError::Auth("aead tag mismatch"))?
            .len();
        buf.truncate(plain_len);
        Ok(())
    }
}

/// Seals data at rest under a long-term `secret`. Each call draws a fresh
/// random salt and derives a one-time AES-256-GCM key from it, so one secret
/// can seal any number of files (and rewrites of the same file) without ever
/// reusing a key and nonce. Output: salt (32 bytes) || ciphertext || tag.
pub fn seal_at_rest(secret: &Secret, aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    let salt = random::<32>()?;
    let key = AeadKey::derive(&expand_secret(secret, "zt1 sealed at rest", &salt)?)?;
    let mut buf = plain.to_vec();
    key.seal(0, aad, &mut buf)?;
    let mut out = Vec::with_capacity(32 + buf.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&buf);
    buf.zeroize();
    Ok(out)
}

/// Opens what [`seal_at_rest`] produced.
pub fn open_at_rest(secret: &Secret, aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if sealed.len() < 32 + AEAD_TAG_LEN {
        return Err(ZtError::Malformed("sealed data too short"));
    }
    let key = AeadKey::derive(&expand_secret(secret, "zt1 sealed at rest", &sealed[..32])?)?;
    let mut buf = Zeroizing::new(sealed[32..].to_vec());
    key.open(0, aad, &mut buf)?;
    Ok(buf)
}

// ---------------------------------------------------------------------------
// Hybrid key encapsulation: X25519 + ML-KEM-1024.
// The combined secret is safe as long as EITHER component is unbroken.
// ---------------------------------------------------------------------------

/// Initiator side of the hybrid KEM. Holds ephemeral private keys only.
pub struct KemInitiator {
    x_priv: agreement::EphemeralPrivateKey,
    x_pub: [u8; X25519_PUB_LEN],
    ml_dk: kem::DecapsulationKey<kem::AlgorithmId>,
    ml_ek: Vec<u8>,
}

impl std::fmt::Debug for KemInitiator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KemInitiator(<ephemeral keys>)")
    }
}

/// Public values the initiator sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KemOffer {
    pub x25519: [u8; X25519_PUB_LEN],
    pub mlkem_ek: Vec<u8>,
}

/// Public values the responder sends back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KemReply {
    pub x25519: [u8; X25519_PUB_LEN],
    pub mlkem_ct: Vec<u8>,
}

fn x25519_agree(priv_key: agreement::EphemeralPrivateKey, peer: &[u8; X25519_PUB_LEN]) -> Result<Zeroizing<[u8; 32]>> {
    let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, peer);
    agreement::agree_ephemeral(priv_key, peer, ZtError::Crypto, |ss: &[u8]| {
        let out: [u8; 32] = ss.try_into().map_err(|_| ZtError::Crypto)?;
        // Reject the all-zero output produced by low-order points.
        if subtle::ConstantTimeEq::ct_eq(&out[..], &[0u8; 32][..]).into() {
            return Err(ZtError::Auth("x25519 low-order point"));
        }
        Ok(Zeroizing::new(out))
    })
}

fn combine(ml_ss: &[u8], x_ss: &[u8], offer: &KemOffer, reply: &KemReply) -> Secret {
    // X-Wing style combiner: both shared secrets plus all public values.
    let mut ikm = Zeroizing::new(encode_parts(
        b"zt1 hybrid kem combiner",
        &[ml_ss, x_ss, &offer.x25519, &reply.x25519, &offer.mlkem_ek, &reply.mlkem_ct],
    ));
    let s = hkdf_extract(b"zt1 X25519+ML-KEM-1024", &ikm);
    ikm.zeroize();
    s
}

impl KemInitiator {
    pub fn generate() -> Result<Self> {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let x_priv = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng)?;
        let x_pub: [u8; 32] = x_priv.compute_public_key()?.as_ref().try_into().map_err(|_| ZtError::Crypto)?;
        let ml_dk = kem::DecapsulationKey::generate(&kem::ML_KEM_1024)?;
        let ml_ek = ml_dk.encapsulation_key()?.key_bytes()?.as_ref().to_vec();
        Ok(Self {
            x_priv,
            x_pub,
            ml_dk,
            ml_ek,
        })
    }

    pub fn offer(&self) -> KemOffer {
        KemOffer {
            x25519: self.x_pub,
            mlkem_ek: self.ml_ek.clone(),
        }
    }

    /// Consumes the ephemeral keys (forward secrecy) and returns the shared secret.
    pub fn finish(self, reply: &KemReply) -> Result<Secret> {
        if reply.mlkem_ct.len() != MLKEM1024_CT_LEN {
            return Err(ZtError::Malformed("ml-kem ciphertext length"));
        }
        let offer = self.offer();
        let ml_ss = self.ml_dk.decapsulate(kem::Ciphertext::from(reply.mlkem_ct.as_slice()))?;
        let x_ss = x25519_agree(self.x_priv, &reply.x25519)?;
        Ok(combine(ml_ss.as_ref(), x_ss.as_ref(), &offer, reply))
    }
}

/// Reusable hybrid KEM key pair. Unlike [`KemInitiator`] it decapsulates any
/// number of replies to one published offer. VoQUIC uses one per room
/// session: each member publishes its offer once and every peer answers it,
/// giving each pair its own post-quantum key with a single message. The
/// private keys are erased when the room session ends.
pub struct KemStatic {
    x_priv: agreement::PrivateKey,
    x_pub: [u8; X25519_PUB_LEN],
    ml_dk: kem::DecapsulationKey<kem::AlgorithmId>,
    ml_ek: Vec<u8>,
}

impl std::fmt::Debug for KemStatic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KemStatic(<private keys>)")
    }
}

impl KemStatic {
    pub fn generate() -> Result<Self> {
        let x_priv = agreement::PrivateKey::generate(&agreement::X25519)?;
        let x_pub: [u8; 32] = x_priv.compute_public_key()?.as_ref().try_into().map_err(|_| ZtError::Crypto)?;
        let ml_dk = kem::DecapsulationKey::generate(&kem::ML_KEM_1024)?;
        let ml_ek = ml_dk.encapsulation_key()?.key_bytes()?.as_ref().to_vec();
        Ok(Self {
            x_priv,
            x_pub,
            ml_dk,
            ml_ek,
        })
    }

    pub fn offer(&self) -> KemOffer {
        KemOffer {
            x25519: self.x_pub,
            mlkem_ek: self.ml_ek.clone(),
        }
    }

    /// Keys for storage: X25519 seed, ML-KEM-1024 encapsulation key, then the
    /// decapsulation key (which cannot rebuild its public half on its own).
    /// Seal them before writing them anywhere.
    pub fn to_secret_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        use aws_lc_rs::encoding::{AsBigEndian, Curve25519SeedBin};
        let seed: Curve25519SeedBin<'static> = self.x_priv.as_be_bytes()?;
        let dk = self.ml_dk.key_bytes()?;
        let mut v = Zeroizing::new(Vec::with_capacity(32 + MLKEM1024_EK_LEN + dk.as_ref().len()));
        v.extend_from_slice(seed.as_ref());
        v.extend_from_slice(&self.ml_ek);
        v.extend_from_slice(dk.as_ref());
        Ok(v)
    }

    pub fn from_secret_bytes(b: &[u8]) -> Result<Self> {
        if b.len() <= 32 + MLKEM1024_EK_LEN {
            return Err(ZtError::Malformed("kem key length"));
        }
        let x_priv = agreement::PrivateKey::from_private_key(&agreement::X25519, &b[..32]).map_err(|_| ZtError::Crypto)?;
        let x_pub: [u8; 32] = x_priv.compute_public_key()?.as_ref().try_into().map_err(|_| ZtError::Crypto)?;
        let ml_ek = b[32..32 + MLKEM1024_EK_LEN].to_vec();
        let ml_dk =
            kem::DecapsulationKey::new(&kem::ML_KEM_1024, &b[32 + MLKEM1024_EK_LEN..]).map_err(|_| ZtError::Malformed("ml-kem key"))?;
        Ok(Self {
            x_priv,
            x_pub,
            ml_dk,
            ml_ek,
        })
    }

    /// Recovers the secret a responder derived with [`kem_respond`] for our offer.
    pub fn decapsulate(&self, reply: &KemReply) -> Result<Secret> {
        if reply.mlkem_ct.len() != MLKEM1024_CT_LEN {
            return Err(ZtError::Malformed("ml-kem ciphertext length"));
        }
        let ml_ss = self.ml_dk.decapsulate(kem::Ciphertext::from(reply.mlkem_ct.as_slice()))?;
        let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, &reply.x25519);
        let x_ss = agreement::agree(&self.x_priv, peer, ZtError::Crypto, |ss: &[u8]| {
            let out: [u8; 32] = ss.try_into().map_err(|_| ZtError::Crypto)?;
            if subtle::ConstantTimeEq::ct_eq(&out[..], &[0u8; 32][..]).into() {
                return Err(ZtError::Auth("x25519 low-order point"));
            }
            Ok(Zeroizing::new(out))
        })?;
        Ok(combine(ml_ss.as_ref(), x_ss.as_ref(), &self.offer(), reply))
    }
}

impl KemOffer {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(X25519_PUB_LEN + self.mlkem_ek.len());
        v.extend_from_slice(&self.x25519);
        v.extend_from_slice(&self.mlkem_ek);
        v
    }
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        if b.len() != X25519_PUB_LEN + MLKEM1024_EK_LEN {
            return Err(ZtError::Malformed("kem offer length"));
        }
        Ok(Self {
            x25519: b[..X25519_PUB_LEN].try_into().expect("length checked"),
            mlkem_ek: b[X25519_PUB_LEN..].to_vec(),
        })
    }
}

impl KemReply {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(X25519_PUB_LEN + self.mlkem_ct.len());
        v.extend_from_slice(&self.x25519);
        v.extend_from_slice(&self.mlkem_ct);
        v
    }
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        if b.len() != X25519_PUB_LEN + MLKEM1024_CT_LEN {
            return Err(ZtError::Malformed("kem reply length"));
        }
        Ok(Self {
            x25519: b[..X25519_PUB_LEN].try_into().expect("length checked"),
            mlkem_ct: b[X25519_PUB_LEN..].to_vec(),
        })
    }
}

/// Responder side: encapsulate to the offer. Ephemeral keys never leave this function.
pub fn kem_respond(offer: &KemOffer) -> Result<(KemReply, Secret)> {
    if offer.mlkem_ek.len() != MLKEM1024_EK_LEN {
        return Err(ZtError::Malformed("ml-kem key length"));
    }
    let ek = kem::EncapsulationKey::new(&kem::ML_KEM_1024, &offer.mlkem_ek).map_err(|_| ZtError::Malformed("invalid ml-kem key"))?;
    let (ct, ml_ss) = ek.encapsulate()?;
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let x_priv = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng)?;
    let x_pub: [u8; 32] = x_priv.compute_public_key()?.as_ref().try_into().map_err(|_| ZtError::Crypto)?;
    let x_ss = x25519_agree(x_priv, &offer.x25519)?;
    let reply = KemReply {
        x25519: x_pub,
        mlkem_ct: ct.as_ref().to_vec(),
    };
    let secret = combine(ml_ss.as_ref(), x_ss.as_ref(), offer, &reply);
    Ok((reply, secret))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealing_at_rest_never_repeats_a_key() {
        let secret = Secret::from_bytes([7u8; SECRET_LEN]);
        let a = seal_at_rest(&secret, b"aad", b"same text").unwrap();
        let b = seal_at_rest(&secret, b"aad", b"same text").unwrap();
        assert_ne!(a, b, "fresh salt and key per call");
        assert_eq!(open_at_rest(&secret, b"aad", &a).unwrap().as_slice(), b"same text");
        assert!(open_at_rest(&secret, b"other", &a).is_err());
        assert!(open_at_rest(&Secret::from_bytes([8u8; SECRET_LEN]), b"aad", &a).is_err());
    }

    #[test]
    fn static_kem_survives_storage() {
        let k = KemStatic::generate().unwrap();
        let (reply, s1) = kem_respond(&k.offer()).unwrap();
        let back = KemStatic::from_secret_bytes(&k.to_secret_bytes().unwrap()).unwrap();
        assert_eq!(back.offer(), k.offer());
        assert_eq!(back.decapsulate(&reply).unwrap().as_bytes(), s1.as_bytes());
    }

    #[test]
    fn hybrid_kem_agrees() {
        let init = KemInitiator::generate().unwrap();
        let offer = init.offer();
        assert_eq!(offer.mlkem_ek.len(), MLKEM1024_EK_LEN);
        let (reply, s_resp) = kem_respond(&offer).unwrap();
        assert_eq!(reply.mlkem_ct.len(), MLKEM1024_CT_LEN);
        let s_init = init.finish(&reply).unwrap();
        assert_eq!(s_init.as_bytes(), s_resp.as_bytes());
    }

    #[test]
    fn static_kem_answers_many_peers() {
        let me = KemStatic::generate().unwrap();
        let offer = KemOffer::from_bytes(&me.offer().to_bytes()).unwrap();
        for _ in 0..3 {
            let (reply, s_peer) = kem_respond(&offer).unwrap();
            let reply = KemReply::from_bytes(&reply.to_bytes()).unwrap();
            assert_eq!(me.decapsulate(&reply).unwrap().as_bytes(), s_peer.as_bytes());
        }
        let (mut bad, s_peer) = kem_respond(&offer).unwrap();
        bad.x25519[3] ^= 1;
        assert!(me.decapsulate(&bad).map(|s| s.as_bytes() != s_peer.as_bytes()).unwrap_or(true));
        assert!(KemOffer::from_bytes(&[0u8; 10]).is_err());
    }

    #[test]
    fn hybrid_kem_rejects_tampering() {
        let init = KemInitiator::generate().unwrap();
        let (mut reply, s_resp) = kem_respond(&init.offer()).unwrap();
        reply.mlkem_ct[10] ^= 1; // ML-KEM implicit rejection yields a different secret
        let s_init = init.finish(&reply).unwrap();
        assert_ne!(s_init.as_bytes(), s_resp.as_bytes());
    }

    #[test]
    fn x25519_low_order_point_rejected() {
        let init = KemInitiator::generate().unwrap();
        let (mut reply, _) = kem_respond(&init.offer()).unwrap();
        reply.x25519 = [0u8; 32];
        assert!(init.finish(&reply).is_err());
    }

    #[test]
    fn kem_rejects_bad_lengths() {
        let init = KemInitiator::generate().unwrap();
        let mut offer = init.offer();
        offer.mlkem_ek.truncate(100);
        assert!(kem_respond(&offer).is_err());
    }

    #[test]
    fn aead_roundtrip_and_tamper() {
        let s = Secret([7u8; SECRET_LEN]);
        let k = AeadKey::derive(&s).unwrap();
        let mut buf = b"hello bank".to_vec();
        k.seal(5, b"hdr", &mut buf).unwrap();
        assert_eq!(buf.len(), 10 + AEAD_TAG_LEN);
        let mut good = buf.clone();
        k.open(5, b"hdr", &mut good).unwrap();
        assert_eq!(good, b"hello bank");
        let mut wrong_seq = buf.clone();
        assert!(k.open(6, b"hdr", &mut wrong_seq).is_err());
        let mut wrong_aad = buf.clone();
        assert!(k.open(5, b"hdX", &mut wrong_aad).is_err());
        buf[0] ^= 1;
        assert!(k.open(5, b"hdr", &mut buf).is_err());
    }

    #[test]
    fn hash_is_domain_separated_and_unambiguous() {
        assert_ne!(hash(b"a", &[b"x"]), hash(b"b", &[b"x"]));
        assert_ne!(hash(b"a", &[b"ab", b"c"]), hash(b"a", &[b"a", b"bc"]));
    }

    #[test]
    fn mac_verify_works() {
        let t = mac(b"k", b"l", &[b"m"]);
        mac_verify(b"k", b"l", &[b"m"], &t).unwrap();
        assert!(mac_verify(b"k", b"l", &[b"n"], &t).is_err());
    }

    #[test]
    fn hkdf_labels_separate() {
        let prk = hkdf_extract(b"salt", b"ikm");
        let a = expand_secret(&prk, "a", b"").unwrap();
        let b = expand_secret(&prk, "b", b"").unwrap();
        assert_ne!(a.as_bytes(), b.as_bytes());
    }
}
