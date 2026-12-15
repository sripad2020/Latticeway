//! Outer QUIC/TLS 1.3 layer.
//!
//! * TLS 1.3 only (QUIC requires it).
//! * Key exchange: X25519MLKEM768 (hybrid post-quantum). When
//!   `security.require_pq_tls` is set it is the only group offered or
//!   accepted, so a downgrade to classical key exchange is impossible.
//! * Server authentication: the client pins the SHA-256 of the server's
//!   certificate, delivered in the signed enrollment capsule. No public CA is
//!   trusted, so a mis-issued certificate cannot impersonate the gateway.
//!   Inner SGCP authentication (ML-DSA-87 + Ed25519) is checked as well.

use std::path::Path;
use std::sync::Arc;

use anyhow::{anyhow, bail, Context};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

/// ALPN protocol identifier of the suite.
pub const ALPN: &[u8] = b"zt/1";
/// Exporter label for the SGCP channel binding.
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-zt1-sgcp-channel-binding";

pub fn provider(require_pq: bool) -> Arc<CryptoProvider> {
    let mut p = aws_lc_rs::default_provider();
    p.kx_groups = if require_pq {
        vec![aws_lc_rs::kx_group::X25519MLKEM768]
    } else {
        vec![
            aws_lc_rs::kx_group::X25519MLKEM768,
            aws_lc_rs::kx_group::SECP384R1,
            aws_lc_rs::kx_group::X25519,
        ]
    };
    Arc::new(p)
}

/// Generates a self-signed ECDSA P-384 certificate for `names`.
/// Returns (certificate PEM, private key PEM).
pub fn generate_self_signed(names: &[String]) -> anyhow::Result<(String, String)> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?;
    let mut params = rcgen::CertificateParams::new(names.to_vec())?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, names.first().cloned().unwrap_or_default());
    let cert = params.self_signed(&key)?;
    Ok((cert.pem(), key.serialize_pem()))
}

pub fn load_cert_chain(path: &Path) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    let data = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let certs: Vec<_> = rustls_pemfile::certs(&mut data.as_slice()).collect::<Result<_, _>>()?;
    if certs.is_empty() {
        bail!("no certificate found in {}", path.display());
    }
    Ok(certs)
}

pub fn load_key(path: &Path) -> anyhow::Result<PrivateKeyDer<'static>> {
    let data = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    rustls_pemfile::private_key(&mut data.as_slice())?.ok_or_else(|| anyhow!("no private key found in {}", path.display()))
}

/// SHA-256 of a DER certificate, lowercase hex.
pub fn cert_fingerprint(cert: &CertificateDer<'_>) -> String {
    hex::encode(::aws_lc_rs::digest::digest(&::aws_lc_rs::digest::SHA256, cert.as_ref()))
}

pub fn server_config(cert_path: &Path, key_path: &Path, require_pq: bool) -> anyhow::Result<rustls::ServerConfig> {
    let certs = load_cert_chain(cert_path)?;
    let key = load_key(key_path)?;
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider(require_pq))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    cfg.max_early_data_size = 0; // no 0-RTT: replayable early data is not acceptable here
    Ok(cfg)
}

pub fn client_config(pinned_sha256: &str, require_pq: bool) -> anyhow::Result<rustls::ClientConfig> {
    let pin = hex::decode(pinned_sha256).context("certificate pin is not hex")?;
    if pin.len() != 32 {
        bail!("certificate pin must be a SHA-256 value");
    }
    let provider = provider(require_pq);
    let verifier = Arc::new(PinnedVerifier {
        pin,
        provider: provider.clone(),
    });
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    cfg.enable_early_data = false;
    Ok(cfg)
}

/// HTTPS for the enrolment portal: TLS 1.3 and 1.2 for browsers, with the
/// hybrid X25519MLKEM768 group preferred and classical groups as fallback.
pub fn web_server_config(cert_path: &Path, key_path: &Path) -> anyhow::Result<rustls::ServerConfig> {
    let certs = load_cert_chain(cert_path)?;
    let key = load_key(key_path)?;
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider(false))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

/// HTTPS client for the Latticeway Client talking to the enrolment portal:
/// the portal certificate is pinned by the fingerprint in the enrolment key.
pub fn web_client_config(pinned_sha256: &str) -> anyhow::Result<rustls::ClientConfig> {
    let mut cfg = client_config(pinned_sha256, false)?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

/// Accepts exactly one certificate (by SHA-256) and still verifies the TLS
/// handshake signature with it, so possession of the private key is proven.
#[derive(Debug)]
struct PinnedVerifier {
    pin: Vec<u8>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let got = ::aws_lc_rs::digest::digest(&::aws_lc_rs::digest::SHA256, end_entity.as_ref());
        if ::aws_lc_rs::constant_time::verify_slices_are_equal(got.as_ref(), &self.pin).is_ok() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "server certificate does not match the pinned fingerprint".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not permitted".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}
