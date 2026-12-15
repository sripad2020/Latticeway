//! Enrolment with a one-time key from the organisation's enrolment portal.
//!
//! The key (`ztenrol1:…`) carries the portal address, the one-time token and
//! the SHA-256 of the portal's TLS certificate. The client sends this
//! profile's enrolment request (signed by the identity and the TPM key) to
//! the portal over HTTPS with that certificate pinned, and installs the
//! capsule it gets back after checking it is for this identity and device.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use serde::Deserialize;
use serde_json::{json, Value};
use zt_common::enroll::{Capsule, EnrollmentRequest};
use zt_core::config::ClientConfig;

use crate::setup::{install_capsule, key_file_peer_id, ENROLLMENT_REQUEST_FILE};

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct EnrolKey {
    /// Portal host:port.
    #[serde(rename = "u")]
    pub host: String,
    /// One-time token.
    #[serde(rename = "k")]
    pub token: String,
    /// SHA-256 of the portal certificate, hex.
    #[serde(rename = "f")]
    pub cert_sha256: String,
}

impl EnrolKey {
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let t: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        let body = t
            .strip_prefix("ztenrol1:")
            .ok_or_else(|| anyhow!("this is not a Latticeway enrolment key (it starts with ztenrol1:)"))?;
        let raw = B64URL.decode(body).context("the enrolment key is damaged; copy it again")?;
        let k: EnrolKey = serde_json::from_slice(&raw).context("the enrolment key is damaged; copy it again")?;
        if k.host.is_empty() || k.host.len() > 255 || k.host.contains(['/', '@', ' ']) {
            bail!("the enrolment key names an invalid portal address");
        }
        if k.cert_sha256.len() != 64 || hex::decode(&k.cert_sha256).is_err() {
            bail!("the enrolment key is damaged; copy it again");
        }
        Ok(k)
    }

    fn host_name(&self) -> &str {
        let h = self.host.as_str();
        if let Some(rest) = h.strip_prefix('[') {
            return rest.split(']').next().unwrap_or(rest);
        }
        h.rsplit_once(':').map(|(a, _)| a).unwrap_or(h)
    }

    fn addr(&self) -> String {
        if (self.host.starts_with('[') || self.host.matches(':').count() == 1)
            && self.host.rsplit_once(':').is_some_and(|(_, p)| p.parse::<u16>().is_ok())
        {
            return self.host.clone();
        }
        format!("{}:443", self.host)
    }
}

/// POSTs JSON to the portal with its certificate pinned; returns the HTTP
/// status and the JSON answer.
pub async fn post_json(key: &EnrolKey, path: &str, body: &Value) -> anyhow::Result<(u16, Value)> {
    let tls = zt_common::tls::web_client_config(&key.cert_sha256)?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls));
    let tcp = tokio::time::timeout(Duration::from_secs(15), tokio::net::TcpStream::connect(key.addr()))
        .await
        .context("the enrolment portal did not answer")?
        .with_context(|| format!("cannot reach the enrolment portal at {}", key.host))?;
    let name = rustls::pki_types::ServerName::try_from(key.host_name().to_string()).context("portal name")?;
    let stream = connector
        .connect(name, tcp)
        .await
        .context("secure connection to the enrolment portal failed (the portal certificate does not match the key)")?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = hyper::Request::builder()
        .method("POST")
        .uri(path)
        .header("host", key.host.as_str())
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))?;
    let resp = tokio::time::timeout(Duration::from_secs(60), sender.send_request(req))
        .await
        .context("the enrolment portal did not answer")??;
    let status = resp.status().as_u16();
    let bytes = http_body_util::Limited::new(resp.into_body(), 1 << 20)
        .collect()
        .await
        .map_err(|e| anyhow!("reading the portal's answer: {e}"))?
        .to_bytes();
    let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Ok((status, v))
}

/// Enrols this profile with a key from the portal and installs the capsule.
pub async fn enrol_with_key(client_cfg: &Path, key_text: &str) -> anyhow::Result<Capsule> {
    let key = EnrolKey::parse(key_text)?;
    let cfg = ClientConfig::load(client_cfg)?;
    let me = key_file_peer_id(&cfg.resolve(&cfg.client.identity_file))?;
    let req_path = cfg.base_dir.join(ENROLLMENT_REQUEST_FILE);
    let text = std::fs::read_to_string(&req_path).with_context(|| format!("reading {}", req_path.display()))?;
    let req: EnrollmentRequest = serde_json::from_str(&text)?;
    if req.verify()? != me {
        bail!("{} does not belong to this profile", req_path.display());
    }
    let (status, v) = post_json(&key, "/api/enrol", &json!({"key": key.token, "request": req})).await?;
    if status != 200 {
        bail!("{}", v["error"].as_str().unwrap_or("the enrolment portal refused the key"));
    }
    let cap: Capsule = serde_json::from_value(v["capsule"].clone()).context("the portal returned no capsule")?;
    install_capsule(&cfg, &me, &cap)?;
    Ok(cap)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make(u: &str) -> String {
        let j = json!({"u": u, "k": format!("{}.{}", "a".repeat(32), "b".repeat(32)), "f": "c".repeat(64)});
        format!("ztenrol1:{}", B64URL.encode(j.to_string()))
    }

    #[test]
    fn keys_parse_and_reject_garbage() {
        let k = EnrolKey::parse(&make("enrol.example.com:8443")).unwrap();
        assert_eq!(k.addr(), "enrol.example.com:8443");
        assert_eq!(k.host_name(), "enrol.example.com");
        let k = EnrolKey::parse(&format!(" {} \n", make("10.0.0.5"))).unwrap();
        assert_eq!(k.addr(), "10.0.0.5:443");
        let k = EnrolKey::parse(&make("[::1]:8443")).unwrap();
        assert_eq!(k.host_name(), "::1");
        assert_eq!(k.addr(), "[::1]:8443");
        assert!(EnrolKey::parse("hello").is_err());
        assert!(EnrolKey::parse("ztenrol1:!!!").is_err());
        assert!(EnrolKey::parse(&make("evil.example/x")).is_err());
    }
}
