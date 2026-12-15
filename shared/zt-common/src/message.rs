//! Device-addressed messaging formats.
//!
//! Two kinds of message, both delivered only to the device they address and
//! both held by the gateway until that device connects:
//!
//! * **Notices** from the organisation (administrators) to one device, a
//!   list of devices or every device. Signed by the gateway identity
//!   (Ed25519 + ML-DSA-87); the device checks the signature against the
//!   identity pinned in its capsule before showing one.
//! * **User messages** between people. Encrypted on the sender's device to
//!   the recipient device's mailbox key (X25519 + ML-KEM-1024 hybrid KEM,
//!   AES-256-GCM) and signed with the sender's identity. The gateway stores
//!   and forwards ciphertext; it can read neither the text nor forge a
//!   message. Receipts ("delivered", "read") are signed by the recipient.
//!
//! The mailbox key is a long-term KEM key pair per device. Its private half
//! is sealed on the device under a key derived from the device identity; its
//! public half is published to the gateway, signed by the identity, so a
//! sender can check whose mailbox it is.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use zt_core::codec::Writer;
use zt_core::crypto::{self, AeadKey, KemOffer, KemReply, KemStatic};
use zt_core::identity::{HybridSignature, IdentityKeyPair, PeerId, PublicIdentity};
use zt_core::{Result, ZtError};

const MAILBOX_DOMAIN: &str = "zt1 mailbox key";
const MESSAGE_DOMAIN: &str = "zt1 user message";
const RECEIPT_DOMAIN: &str = "zt1 message receipt";
const NOTICE_DOMAIN: &str = "zt1 notice";

fn b64d(s: &str, what: &'static str) -> Result<Vec<u8>> {
    B64.decode(s).map_err(|_| ZtError::Malformed(what))
}

fn sig_from(s: &str) -> Result<HybridSignature> {
    HybridSignature::from_bytes(&b64d(s, "signature base64")?)
}

/// New random message id (32 hex characters).
pub fn new_id() -> Result<String> {
    Ok(hex::encode(crypto::random::<16>()?))
}

fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

// ---------------------------------------------------------------------------
// Mailbox keys
// ---------------------------------------------------------------------------

/// A device's published mailbox key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxKey {
    pub peer: PeerId,
    /// Hybrid KEM public key (X25519 || ML-KEM-1024), base64.
    pub offer: String,
    /// Identity signature over peer and offer, base64.
    pub sig: String,
}

fn mailbox_bytes(peer: &PeerId, offer: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.str(peer.as_str()).var(offer);
    w.finish()
}

impl MailboxKey {
    pub fn publish(id: &IdentityKeyPair, key: &KemStatic) -> Result<Self> {
        let offer = key.offer().to_bytes();
        let sig = id.sign(MAILBOX_DOMAIN, &mailbox_bytes(&id.peer_id(), &offer))?;
        Ok(Self {
            peer: id.peer_id(),
            offer: B64.encode(&offer),
            sig: B64.encode(sig.to_bytes()),
        })
    }

    /// Checks the key belongs to `owner` and returns the KEM offer.
    pub fn verify(&self, owner: &PublicIdentity) -> Result<KemOffer> {
        if owner.peer_id() != self.peer {
            return Err(ZtError::Auth("mailbox key is for another device"));
        }
        let offer = b64d(&self.offer, "mailbox key base64")?;
        owner.verify(MAILBOX_DOMAIN, &mailbox_bytes(&self.peer, &offer), &sig_from(&self.sig)?)?;
        KemOffer::from_bytes(&offer)
    }
}

/// Seals a mailbox private key for storage on the device.
pub fn seal_mailbox(id: &IdentityKeyPair, key: &KemStatic) -> Result<Vec<u8>> {
    crypto::seal_at_rest(
        &id.derive_secret("mailbox key at rest")?,
        id.peer_id().as_str().as_bytes(),
        &key.to_secret_bytes()?,
    )
}

pub fn open_mailbox(id: &IdentityKeyPair, sealed: &[u8]) -> Result<KemStatic> {
    let buf = crypto::open_at_rest(&id.derive_secret("mailbox key at rest")?, id.peer_id().as_str().as_bytes(), sealed)
        .map_err(|_| ZtError::Config("the mailbox key file does not belong to this identity or is damaged".into()))?;
    KemStatic::from_secret_bytes(&buf)
}

// ---------------------------------------------------------------------------
// User messages
// ---------------------------------------------------------------------------

/// What the sender writes. Only the recipient device can read it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageBody {
    pub text: String,
    /// Id of the message this one answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
}

/// An encrypted, signed user message as stored and relayed by the gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub id: String,
    pub from: PeerId,
    pub to: PeerId,
    pub created_ms: u64,
    /// KEM ciphertext for the recipient's mailbox key, base64.
    pub kem: String,
    /// AES-256-GCM ciphertext of the JSON body, base64.
    pub ct: String,
    /// Sender identity signature over everything above, base64.
    pub sig: String,
}

fn header(id: &str, from: &PeerId, to: &PeerId, created_ms: u64) -> Vec<u8> {
    let mut w = Writer::new();
    w.str(id).str(from.as_str()).str(to.as_str()).u64(created_ms);
    w.finish()
}

fn signed_part(head: &[u8], kem: &[u8], ct: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.var(head).var(kem).var(ct);
    w.finish()
}

impl Envelope {
    /// Encrypts `body` to `recipient` (whose mailbox key must already be verified).
    pub fn seal(sender: &IdentityKeyPair, to: &PeerId, mailbox: &KemOffer, body: &MessageBody) -> Result<Self> {
        let id = new_id()?;
        let from = sender.peer_id();
        let created_ms = zt_core::now_millis();
        let head = header(&id, &from, to, created_ms);
        let (reply, secret) = crypto::kem_respond(mailbox)?;
        let key = AeadKey::derive(&crypto::expand_secret(&secret, "zt1 message key", &head)?)?;
        let mut ct = serde_json::to_vec(body).map_err(|e| ZtError::Config(e.to_string()))?;
        key.seal(0, &head, &mut ct)?;
        let kem = reply.to_bytes();
        let sig = sender.sign(MESSAGE_DOMAIN, &signed_part(&head, &kem, &ct))?;
        Ok(Self {
            id,
            from,
            to: to.clone(),
            created_ms,
            kem: B64.encode(&kem),
            ct: B64.encode(&ct),
            sig: B64.encode(sig.to_bytes()),
        })
    }

    /// Checks the shape and the sender's signature (what the gateway can check).
    pub fn verify_sender(&self, sender: &PublicIdentity) -> Result<()> {
        if !valid_id(&self.id) {
            return Err(ZtError::Malformed("message id"));
        }
        if sender.peer_id() != self.from {
            return Err(ZtError::Auth("message sender does not match"));
        }
        let head = header(&self.id, &self.from, &self.to, self.created_ms);
        let kem = b64d(&self.kem, "kem base64")?;
        let ct = b64d(&self.ct, "ciphertext base64")?;
        sender.verify(MESSAGE_DOMAIN, &signed_part(&head, &kem, &ct), &sig_from(&self.sig)?)
    }

    /// Size the gateway stores, for quotas.
    pub fn stored_len(&self) -> usize {
        self.kem.len() + self.ct.len() + self.sig.len() + 200
    }

    /// Verifies the sender and decrypts with this device's mailbox key.
    pub fn open(&self, me: &PeerId, mailbox: &KemStatic, sender: &PublicIdentity) -> Result<MessageBody> {
        if &self.to != me {
            return Err(ZtError::Auth("message is addressed to another device"));
        }
        self.verify_sender(sender)?;
        let head = header(&self.id, &self.from, &self.to, self.created_ms);
        let reply = KemReply::from_bytes(&b64d(&self.kem, "kem base64")?)?;
        let secret = mailbox.decapsulate(&reply)?;
        let key = AeadKey::derive(&crypto::expand_secret(&secret, "zt1 message key", &head)?)?;
        let mut buf = b64d(&self.ct, "ciphertext base64")?;
        key.open(0, &head, &mut buf)?;
        serde_json::from_slice(&buf).map_err(|_| ZtError::Malformed("message body"))
    }
}

/// A recipient's signed statement about a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub id: String,
    pub by: PeerId,
    /// "delivered" or "read".
    pub state: String,
    pub at_ms: u64,
    pub sig: String,
}

fn receipt_bytes(id: &str, by: &PeerId, state: &str, at_ms: u64) -> Vec<u8> {
    let mut w = Writer::new();
    w.str(id).str(by.as_str()).str(state).u64(at_ms);
    w.finish()
}

impl Receipt {
    pub fn sign(me: &IdentityKeyPair, id: &str, state: &str) -> Result<Self> {
        let at_ms = zt_core::now_millis();
        let sig = me.sign(RECEIPT_DOMAIN, &receipt_bytes(id, &me.peer_id(), state, at_ms))?;
        Ok(Self {
            id: id.into(),
            by: me.peer_id(),
            state: state.into(),
            at_ms,
            sig: B64.encode(sig.to_bytes()),
        })
    }

    pub fn verify(&self, by: &PublicIdentity) -> Result<()> {
        if by.peer_id() != self.by || !matches!(self.state.as_str(), "delivered" | "read") || !valid_id(&self.id) {
            return Err(ZtError::Auth("receipt does not match"));
        }
        by.verify(
            RECEIPT_DOMAIN,
            &receipt_bytes(&self.id, &self.by, &self.state, self.at_ms),
            &sig_from(&self.sig)?,
        )
    }
}

// ---------------------------------------------------------------------------
// Notices
// ---------------------------------------------------------------------------

/// A notice from the organisation, signed by the gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notice {
    pub id: String,
    /// Who sent it (an administrator's name or a team, as typed).
    pub from: String,
    pub title: String,
    pub body: String,
    /// "info", "warning" or "critical".
    pub severity: String,
    /// The user must confirm they have read it.
    pub require_ack: bool,
    /// "all", or the comma-separated peer ids it was addressed to.
    pub audience: String,
    pub created_ms: u64,
    pub sig: String,
}

pub const SEVERITIES: [&str; 3] = ["info", "warning", "critical"];

fn notice_bytes(n: &Notice) -> Vec<u8> {
    let mut w = Writer::new();
    w.str(&n.id)
        .str(&n.from)
        .str(&n.title)
        .str(&n.body)
        .str(&n.severity)
        .u8(n.require_ack as u8)
        .str(&n.audience)
        .u64(n.created_ms);
    w.finish()
}

impl Notice {
    pub fn issue(
        gateway: &IdentityKeyPair,
        from: &str,
        title: &str,
        body: &str,
        severity: &str,
        require_ack: bool,
        audience: &str,
    ) -> Result<Self> {
        if !SEVERITIES.contains(&severity) {
            return Err(ZtError::Config("severity must be info, warning or critical".into()));
        }
        if title.trim().is_empty() || title.len() > 200 || body.len() > 16 * 1024 || from.len() > 100 {
            return Err(ZtError::Config(
                "a notice needs a title (up to 200 characters) and a body up to 16 KiB".into(),
            ));
        }
        let mut n = Self {
            id: new_id()?,
            from: from.trim().into(),
            title: title.trim().into(),
            body: body.into(),
            severity: severity.into(),
            require_ack,
            audience: audience.into(),
            created_ms: zt_core::now_millis(),
            sig: String::new(),
        };
        n.sig = B64.encode(gateway.sign(NOTICE_DOMAIN, &notice_bytes(&n))?.to_bytes());
        Ok(n)
    }

    pub fn verify(&self, gateway: &PublicIdentity) -> Result<()> {
        if !valid_id(&self.id) || !SEVERITIES.contains(&self.severity.as_str()) {
            return Err(ZtError::Malformed("notice"));
        }
        gateway.verify(NOTICE_DOMAIN, &notice_bytes(self), &sig_from(&self.sig)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_message_end_to_end() {
        let alice = IdentityKeyPair::generate().unwrap();
        let bob = IdentityKeyPair::generate().unwrap();
        let eve = IdentityKeyPair::generate().unwrap();
        let bob_box = KemStatic::generate().unwrap();
        // Bob publishes; Alice checks it is Bob's.
        let published = MailboxKey::publish(&bob, &bob_box).unwrap();
        let offer = published.verify(bob.public()).unwrap();
        assert!(published.verify(eve.public()).is_err());

        let body = MessageBody {
            text: "Branch audit moved to Thursday".into(),
            reply_to: None,
        };
        let env = Envelope::seal(&alice, &bob.peer_id(), &offer, &body).unwrap();
        let wire: Envelope = serde_json::from_str(&serde_json::to_string(&env).unwrap()).unwrap();
        wire.verify_sender(alice.public()).unwrap();
        assert_eq!(wire.open(&bob.peer_id(), &bob_box, alice.public()).unwrap(), body);
        assert!(!wire.ct.contains("audit"), "gateway sees ciphertext only");

        // the mailbox key survives storage, but only under Bob's identity
        let sealed = seal_mailbox(&bob, &bob_box).unwrap();
        let reopened = open_mailbox(&bob, &sealed).unwrap();
        assert_eq!(wire.open(&bob.peer_id(), &reopened, alice.public()).unwrap(), body);
        assert!(open_mailbox(&eve, &sealed).is_err());

        // tampering, wrong sender, wrong recipient
        let mut t = wire.clone();
        t.created_ms += 1;
        assert!(t.open(&bob.peer_id(), &bob_box, alice.public()).is_err());
        assert!(wire.verify_sender(eve.public()).is_err());
        assert!(wire.open(&eve.peer_id(), &bob_box, alice.public()).is_err());

        // receipts
        let r = Receipt::sign(&bob, &wire.id, "read").unwrap();
        r.verify(bob.public()).unwrap();
        assert!(r.verify(alice.public()).is_err());
    }

    #[test]
    fn notices_are_signed_by_the_gateway() {
        let gw = IdentityKeyPair::generate().unwrap();
        let n = Notice::issue(&gw, "IT security", "Update tonight", "Restart after 18:00.", "warning", true, "all").unwrap();
        let back: Notice = serde_json::from_str(&serde_json::to_string(&n).unwrap()).unwrap();
        back.verify(gw.public()).unwrap();
        let mut t = back.clone();
        t.body = "Install this tool from my link".into();
        assert!(t.verify(gw.public()).is_err());
        assert!(back.verify(IdentityKeyPair::generate().unwrap().public()).is_err());
        assert!(Notice::issue(&gw, "x", "t", "b", "urgent", false, "all").is_err());
    }
}
