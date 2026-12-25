//! Enrollment.
//!
//! 1. The client generates its own key pair (private keys never leave the
//!    client; the ZTSL draft had the server generate and ship them) and
//!    writes an enrollment request signed with those keys.
//! 2. An administrator approves the request on the server, which records the
//!    client in the registry and issues a capsule signed by the server.
//! 3. The client imports the capsule. It contains everything needed to
//!    connect: addresses, pinned TLS certificate, pinned server identity.
//!
//! Version 2 requests also carry the device's hardware key (TPM), signed by
//! both the identity and the device key; version 2 capsules list every
//! gateway address (LAN and internet) and the fingerprint of that device key.
//! Version 1 documents are still read.
//!
//! Both files contain only public information and can travel by email or
//! ticket; their signatures detect tampering. The administrator should still
//! confirm the fingerprints shown by both commands over a second channel.

use serde::{Deserialize, Serialize};
use zt_core::codec::Writer;
use zt_core::identity::{HybridSignature, IdentityKeyPair, PeerId, PublicIdentity};
use zt_core::{Result, ZtError};

use crate::device::{DeviceKeyInfo, DeviceSigner, ENROL_DOMAIN};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Service {
    Ztop,
    /// VoQUIC: voice calls, chat and peer-to-peer file transfer relayed by the gateway.
    Voquic,
    /// End-to-end encrypted messages between users, delivered to their devices.
    /// (Notices from the organisation reach every device without it.)
    Messages,
    /// Persistent application queues between the device and backend
    /// systems behind the gateway (journaled on both ends, acknowledged,
    /// de-duplicated, replayed after reconnects).
    Queue,
    /// The tunnel service of earlier versions. It grants nothing and can no
    /// longer be issued; it is kept only so capsules and registries written
    /// by older versions (whose signatures cover the name) still load.
    #[serde(rename = "zeropath")]
    Retired,
}

impl Service {
    /// Services that can be granted today.
    pub const GRANTABLE: [Service; 4] = [Service::Ztop, Service::Voquic, Service::Messages, Service::Queue];

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ztop" | "files" => Ok(Service::Ztop),
            "voquic" | "voice" | "calls" => Ok(Service::Voquic),
            "messages" | "messaging" => Ok(Service::Messages),
            "queue" | "queues" => Ok(Service::Queue),
            "zeropath" | "vpn" | "tunnel" => Err(ZtError::Config(
                "the tunnel service was removed in this version; grant ztop and/or voquic".into(),
            )),
            other => Err(ZtError::Config(format!(
                "unknown service {other} (use ztop, voquic, messages or queue)"
            ))),
        }
    }

    /// Canonical name, as written in capsules, registries and the CLI.
    pub fn as_str(&self) -> &'static str {
        match self {
            Service::Ztop => "ztop",
            Service::Voquic => "voquic",
            Service::Messages => "messages",
            Service::Queue => "queue",
            Service::Retired => "zeropath",
        }
    }

    pub fn is_retired(&self) -> bool {
        matches!(self, Service::Retired)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollmentRequest {
    pub version: u32,
    pub name: String,
    pub identity: PublicIdentity,
    pub created_ms: u64,
    /// Hardware-bound device key (version 2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<DeviceKeyInfo>,
    /// Signature by the device key over the request (version 2), hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_signature: Option<String>,
    pub signature: String,
}

fn request_bytes(version: u32, name: &str, identity: &PublicIdentity, created_ms: u64, device: Option<&DeviceKeyInfo>) -> Vec<u8> {
    let mut w = Writer::new();
    w.str(name);
    identity.encode(&mut w);
    w.u64(created_ms);
    if version >= 2 {
        let (kind, key) = device.map(|d| (d.kind.as_str(), d.public_key.as_str())).unwrap_or(("", ""));
        w.u32(version).str(kind).str(key);
    }
    w.finish()
}

impl EnrollmentRequest {
    /// A request without a device key (version 1). Gateways that require
    /// hardware-bound devices refuse it.
    pub fn create(name: &str, id: &IdentityKeyPair) -> Result<Self> {
        let created_ms = zt_core::now_millis();
        let sig = id.sign("enrollment request", &request_bytes(1, name, id.public(), created_ms, None))?;
        Ok(Self {
            version: 1,
            name: name.to_owned(),
            identity: id.public().clone(),
            created_ms,
            device: None,
            device_signature: None,
            signature: hex::encode(sig.to_bytes()),
        })
    }

    /// A request bound to this device's hardware key (version 2).
    pub fn create_with_device(name: &str, id: &IdentityKeyPair, device: &dyn DeviceSigner) -> Result<Self> {
        let created_ms = zt_core::now_millis();
        let info = device.info();
        let bytes = request_bytes(2, name, id.public(), created_ms, Some(&info));
        let device_sig = device.sign(ENROL_DOMAIN, &bytes)?;
        let sig = id.sign("enrollment request", &bytes)?;
        Ok(Self {
            version: 2,
            name: name.to_owned(),
            identity: id.public().clone(),
            created_ms,
            device: Some(info),
            device_signature: Some(hex::encode(device_sig)),
            signature: hex::encode(sig.to_bytes()),
        })
    }

    /// Checks the request is self-consistent and proves possession of the
    /// identity keys and, for version 2, of the device key.
    pub fn verify(&self) -> Result<PeerId> {
        if !matches!(self.version, 1 | 2) {
            return Err(ZtError::Config("unsupported enrollment request version".into()));
        }
        if self.name.trim().is_empty() || self.name.len() > 128 || self.name.chars().any(char::is_control) {
            return Err(ZtError::Config("invalid client name in enrollment request".into()));
        }
        let bytes = request_bytes(self.version, &self.name, &self.identity, self.created_ms, self.device.as_ref());
        let sig = HybridSignature::from_bytes(&hex::decode(&self.signature).map_err(|_| ZtError::Malformed("signature hex"))?)?;
        self.identity.verify("enrollment request", &bytes, &sig)?;
        if self.version == 2 {
            let (Some(dev), Some(dsig)) = (&self.device, &self.device_signature) else {
                return Err(ZtError::Config("enrollment request has no device key".into()));
            };
            dev.validate()?;
            let dsig = hex::decode(dsig).map_err(|_| ZtError::Malformed("device signature hex"))?;
            dev.verify(ENROL_DOMAIN, &bytes, &dsig)?;
        } else if self.device.is_some() || self.device_signature.is_some() {
            return Err(ZtError::Config("version 1 enrollment requests carry no device key".into()));
        }
        Ok(self.identity.peer_id())
    }
}

/// The gateway's own details written into a capsule.
#[derive(Debug, Clone)]
pub struct GatewayInfo {
    pub name: String,
    /// The public address (also every older client's only address).
    pub public_addr: String,
    /// Every address to try, local ones first (includes `public_addr`).
    pub addrs: Vec<String>,
    pub tls_cert_sha256: String,
    pub require_pq_tls: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Capsule {
    pub version: u32,
    pub server_name: String,
    pub server_addr: String,
    pub server_identity: PublicIdentity,
    pub tls_cert_sha256: String,
    pub require_pq_tls: bool,
    pub client_peer_id: PeerId,
    pub services: Vec<Service>,
    pub issued_ms: u64,
    pub expires_ms: u64,
    /// Every gateway address, local ones first (version 2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addrs: Vec<String>,
    /// SHA-256 of the device key this capsule is bound to (version 2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_sha256: Option<String>,
    pub signature: String,
}

impl Capsule {
    /// Addresses to try, in order.
    pub fn addresses(&self) -> Vec<String> {
        if self.addrs.is_empty() {
            vec![self.server_addr.clone()]
        } else {
            self.addrs.clone()
        }
    }

    fn signed_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(self.version).str(&self.server_name).str(&self.server_addr);
        self.server_identity.encode(&mut w);
        w.str(&self.tls_cert_sha256)
            .u8(self.require_pq_tls as u8)
            .str(self.client_peer_id.as_str());
        w.u32(self.services.len() as u32);
        for s in &self.services {
            w.str(s.as_str());
        }
        w.u64(self.issued_ms).u64(self.expires_ms);
        if self.version >= 2 {
            w.u32(self.addrs.len() as u32);
            for a in &self.addrs {
                w.str(a);
            }
            w.str(self.device_sha256.as_deref().unwrap_or(""));
        }
        w.finish()
    }

    /// Issues a version 2 capsule.
    pub fn issue(
        server: &IdentityKeyPair,
        gw: &GatewayInfo,
        client: PeerId,
        services: Vec<Service>,
        validity_ms: u64,
        device: Option<&DeviceKeyInfo>,
    ) -> Result<Self> {
        let issued_ms = zt_core::now_millis();
        let mut addrs = gw.addrs.clone();
        if !addrs.contains(&gw.public_addr) {
            addrs.push(gw.public_addr.clone());
        }
        let mut c = Capsule {
            version: 2,
            server_name: gw.name.clone(),
            server_addr: gw.public_addr.clone(),
            server_identity: server.public().clone(),
            tls_cert_sha256: gw.tls_cert_sha256.clone(),
            require_pq_tls: gw.require_pq_tls,
            client_peer_id: client,
            services,
            issued_ms,
            expires_ms: issued_ms.saturating_add(validity_ms),
            addrs,
            device_sha256: device.map(DeviceKeyInfo::fingerprint),
            signature: String::new(),
        };
        c.signature = hex::encode(server.sign("enrollment capsule", &c.signed_bytes())?.to_bytes());
        Ok(c)
    }

    /// Verifies the server signature, that the capsule is for `me`, and that it is current.
    pub fn verify_for(&self, me: &PeerId) -> Result<()> {
        if !matches!(self.version, 1 | 2) {
            return Err(ZtError::Config("unsupported capsule version".into()));
        }
        if self.version == 1 && (!self.addrs.is_empty() || self.device_sha256.is_some()) {
            return Err(ZtError::Config("version 1 capsules carry no address list or device key".into()));
        }
        let sig = HybridSignature::from_bytes(&hex::decode(&self.signature).map_err(|_| ZtError::Malformed("signature hex"))?)?;
        self.server_identity.verify("enrollment capsule", &self.signed_bytes(), &sig)?;
        if &self.client_peer_id != me {
            return Err(ZtError::Config("this capsule was issued for a different client identity".into()));
        }
        if self.expires_ms <= zt_core::now_millis() {
            return Err(ZtError::Config("capsule has expired; ask the administrator to re-approve".into()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_and_capsule_roundtrip() {
        let client = IdentityKeyPair::generate().unwrap();
        let server = IdentityKeyPair::generate().unwrap();
        let req = EnrollmentRequest::create("teller-01", &client).unwrap();
        let json = serde_json::to_string(&req).unwrap();
        let req2: EnrollmentRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(req2.verify().unwrap(), client.peer_id());

        let gw = GatewayInfo {
            name: "gw".into(),
            public_addr: "gw.example:7443".into(),
            addrs: vec!["10.0.0.5:7443".into()],
            tls_cert_sha256: "ab".repeat(32),
            require_pq_tls: true,
        };
        let cap = Capsule::issue(&server, &gw, client.peer_id(), vec![Service::Ztop], 86_400_000, None).unwrap();
        let cap2: Capsule = serde_json::from_str(&serde_json::to_string(&cap).unwrap()).unwrap();
        cap2.verify_for(&client.peer_id()).unwrap();
        assert!(cap2.verify_for(&server.peer_id()).is_err());
        assert_eq!(cap2.addresses(), vec!["10.0.0.5:7443".to_string(), "gw.example:7443".to_string()]);
        let mut moved = cap2.clone();
        moved.addrs.reverse();
        assert!(moved.verify_for(&client.peer_id()).is_err(), "the address list is signed");
    }

    fn gw_info() -> GatewayInfo {
        GatewayInfo {
            name: "gw".into(),
            public_addr: "gw:1".into(),
            addrs: vec![],
            tls_cert_sha256: "ab".repeat(32),
            require_pq_tls: true,
        }
    }

    #[test]
    fn device_bound_request_and_capsule() {
        let client = IdentityKeyPair::generate().unwrap();
        let server = IdentityKeyPair::generate().unwrap();
        let dev = crate::device::SoftwareDeviceKey::generate().unwrap();
        let req = EnrollmentRequest::create_with_device("pc-7", &client, &dev).unwrap();
        let back: EnrollmentRequest = serde_json::from_str(&serde_json::to_string(&req).unwrap()).unwrap();
        assert_eq!(back.verify().unwrap(), client.peer_id());
        // swapping in another device key breaks both signatures
        let mut swapped = back.clone();
        swapped.device = Some(crate::device::SoftwareDeviceKey::generate().unwrap().info());
        assert!(swapped.verify().is_err());
        let mut stripped = back.clone();
        stripped.device_signature = None;
        assert!(stripped.verify().is_err());
        let cap = Capsule::issue(
            &server,
            &gw_info(),
            client.peer_id(),
            vec![Service::Messages],
            1000,
            back.device.as_ref(),
        )
        .unwrap();
        cap.verify_for(&client.peer_id()).unwrap();
        assert_eq!(cap.device_sha256.as_deref(), Some(dev.info().fingerprint().as_str()));
        assert_eq!(cap.addresses(), vec!["gw:1".to_string()]);
    }

    /// Capsules issued by earlier versions list the retired tunnel service
    /// inside their signed bytes; they must still parse and verify.
    #[test]
    fn capsules_from_earlier_versions_still_verify() {
        let client = IdentityKeyPair::generate().unwrap();
        let server = IdentityKeyPair::generate().unwrap();
        let cap = Capsule::issue(
            &server,
            &gw_info(),
            client.peer_id(),
            vec![Service::Ztop, Service::Retired],
            1000,
            None,
        )
        .unwrap();
        let json = serde_json::to_string(&cap).unwrap();
        assert!(json.contains("\"zeropath\""), "written with the original name");
        let back: Capsule = serde_json::from_str(&json).unwrap();
        back.verify_for(&client.peer_id()).unwrap();
        assert!(back.services.contains(&Service::Retired));
        assert!(Service::parse("zeropath").is_err(), "it cannot be granted any more");
        assert_eq!(Service::parse("calls").unwrap(), Service::Voquic);
    }

    #[test]
    fn tampering_detected() {
        let client = IdentityKeyPair::generate().unwrap();
        let server = IdentityKeyPair::generate().unwrap();
        let mut req = EnrollmentRequest::create("a", &client).unwrap();
        req.name = "b".into();
        assert!(req.verify().is_err());
        let mut cap = Capsule::issue(&server, &gw_info(), client.peer_id(), vec![], 1000, None).unwrap();
        cap.server_addr = "evil:1".into();
        assert!(cap.verify_for(&client.peer_id()).is_err());
    }
}
