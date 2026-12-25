//! Administrative operations: initialise nodes, approve and revoke clients,
//! import capsules. Used by the CLI and by the C and Python bindings.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context};
use serde_json::json;
use zt_core::config::ServerConfig;
use zt_core::hostname::validate_hostname;
use zt_core::identity::{write_atomic, write_private_file, IdentityKeyPair, PeerId};

use zt_common::enroll::{Capsule, EnrollmentRequest, GatewayInfo, Service};

use crate::registry::{ClientEntry, Registry};

pub const SERVER_CONFIG_FILE: &str = "server.toml";

#[derive(Debug, Clone)]
pub struct InitReport {
    pub config_path: PathBuf,
    pub peer_id: PeerId,
    pub tls_fingerprint: Option<String>,
    pub request_path: Option<PathBuf>,
}

pub fn ensure_fresh_dir(dir: &Path, cfg_name: &str) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    if dir.join(cfg_name).exists() {
        bail!(
            "{} already contains {cfg_name}; refusing to overwrite an existing node",
            dir.display()
        );
    }
    Ok(())
}

pub fn init_server(dir: &Path, name: &str, listen: SocketAddr, public_addr: &str, insecure_plain_keys: bool) -> anyhow::Result<InitReport> {
    init_server_with(dir, name, listen, public_addr, insecure_plain_keys, None)
}

/// Like `init_server`, with an explicit passphrase (used by the console).
pub fn init_server_with(
    dir: &Path,
    name: &str,
    listen: SocketAddr,
    public_addr: &str,
    insecure_plain_keys: bool,
    passphrase: Option<&[u8]>,
) -> anyhow::Result<InitReport> {
    validate_hostname(name).context("the server name must be a DNS-style name such as gateway-1 or gw.example.internal")?;
    if public_addr.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok()).is_none() {
        bail!("public address must be host:port, for example gw.example.internal:7443");
    }
    ensure_fresh_dir(dir, SERVER_CONFIG_FILE)?;
    let mut cfg = ServerConfig::template(name, listen, public_addr);
    cfg.base_dir = dir.to_path_buf();
    if insecure_plain_keys {
        // Lab mode: keys without a passphrase, and devices may use software keys.
        cfg.security.allow_unencrypted_keys = true;
        cfg.security.allow_software_device_keys = true;
    }
    cfg.validate()?;

    let id = zt_common::keys::create_identity_with(
        &cfg.resolve(&cfg.server.identity_file),
        &cfg.security,
        insecure_plain_keys,
        passphrase,
    )?;
    let (cert_pem, key_pem) = zt_common::tls::generate_self_signed(&[name.to_owned()])?;
    let cert_path = cfg.resolve(&cfg.server.tls_cert);
    if let Some(p) = cert_path.parent() {
        std::fs::create_dir_all(p)?;
    }
    write_atomic(&cert_path, cert_pem.as_bytes())?;
    write_private_file(&cfg.resolve(&cfg.server.tls_key), key_pem.as_bytes())?;
    crate::audit::ensure_key(&cfg.resolve(&cfg.server.audit_log))?;
    let reg = cfg.resolve(&cfg.server.registry_file);
    if !reg.exists() {
        write_private_file(&reg, br#"{"version":1,"clients":{}}"#)?;
    }
    std::fs::create_dir_all(cfg.resolve(&cfg.ztop.incoming_dir))?;
    let path = dir.join(SERVER_CONFIG_FILE);
    write_atomic(&path, cfg.to_toml()?.as_bytes())?;
    let fp = tls_fingerprint(&cfg)?;
    Ok(InitReport {
        config_path: path,
        peer_id: id.peer_id(),
        tls_fingerprint: Some(fp),
        request_path: None,
    })
}

/// Changes the LAN and/or public addresses in server.toml (validated, atomic).
pub fn set_addresses(config: &Path, local: Option<&[String]>, public: Option<&str>) -> anyhow::Result<()> {
    let mut cfg = ServerConfig::load(config)?;
    if let Some(l) = local {
        cfg.server.local_addrs = l.iter().map(|a| a.trim().to_string()).filter(|a| !a.is_empty()).collect();
    }
    if let Some(p) = public {
        cfg.server.public_addr = p.trim().to_string();
    }
    cfg.validate()?;
    write_atomic(config, cfg.to_toml()?.as_bytes())?;
    Ok(())
}

pub fn tls_fingerprint(cfg: &ServerConfig) -> anyhow::Result<String> {
    let certs = zt_common::tls::load_cert_chain(&cfg.resolve(&cfg.server.tls_cert))?;
    Ok(zt_common::tls::cert_fingerprint(&certs[0]))
}

/// Approves an enrollment request and writes the capsule to `out`. The
/// gateway identity is unlocked from the environment or the sealed file.
pub fn approve(server_cfg: &Path, request: &Path, services: &[Service], out: &Path) -> anyhow::Result<PeerId> {
    let cfg = ServerConfig::load(server_cfg)?;
    let id = crate::secrets::load_gateway_identity(&cfg)?;
    approve_with(&cfg, &id, request, services, out)
}

/// Approves with an already unlocked gateway identity (used by the console).
pub fn approve_with(
    cfg: &ServerConfig,
    server_id: &IdentityKeyPair,
    request: &Path,
    services: &[Service],
    out: &Path,
) -> anyhow::Result<PeerId> {
    let req = read_request(request)?;
    let (peer, cap) = approve_request(cfg, server_id, &req, services, "administrator")?;
    write_atomic(out, serde_json::to_string_pretty(&cap)?.as_bytes())?;
    Ok(peer)
}

/// The gateway's details as written into capsules.
pub fn gateway_info(cfg: &ServerConfig) -> anyhow::Result<GatewayInfo> {
    Ok(GatewayInfo {
        name: cfg.server.name.clone(),
        public_addr: cfg.server.public_addr.clone(),
        addrs: cfg.all_addrs(),
        tls_cert_sha256: tls_fingerprint(cfg)?,
        require_pq_tls: cfg.security.require_pq_tls,
    })
}

/// Checks the device-key policy for a request.
pub fn check_device_policy(cfg: &ServerConfig, req: &EnrollmentRequest) -> anyhow::Result<()> {
    match &req.device {
        None if cfg.security.require_device_key => bail!(
            "this request has no hardware device key, and this gateway requires one; \
             create the request with the current Latticeway Client on a computer with TPM 2.0"
        ),
        Some(d) if !d.is_hardware() && !cfg.security.allow_software_device_keys => {
            bail!("this request uses a software device key (lab mode); this gateway accepts only TPM-held keys")
        }
        _ => Ok(()),
    }
}

/// Approves a verified request: records the device and issues its capsule.
/// `by` names who approved it (administrator or portal), for the audit log.
pub fn approve_request(
    cfg: &ServerConfig,
    server_id: &IdentityKeyPair,
    req: &EnrollmentRequest,
    services: &[Service],
    by: &str,
) -> anyhow::Result<(PeerId, Capsule)> {
    if services.is_empty() {
        bail!("grant at least one service (ztop, voquic, messages)");
    }
    if services.iter().any(Service::is_retired) {
        bail!("the tunnel service was removed in this version; grant ztop, voquic and/or messages");
    }
    let peer = req.verify().context("enrollment request signature is invalid")?;
    check_device_policy(cfg, req)?;
    let validity_ms = u64::from(cfg.server.capsule_validity_days) * 86_400_000;
    let now = zt_core::now_millis();
    let registry = Registry::open(cfg.resolve(&cfg.server.registry_file))?;
    registry.upsert(ClientEntry {
        name: req.name.clone(),
        identity: req.identity.clone(),
        services: services.to_vec(),
        enrolled_ms: now,
        expires_ms: now + validity_ms,
        revoked: false,
        revoked_reason: None,
        device: req.device.clone(),
    })?;
    let cap = Capsule::issue(
        server_id,
        &gateway_info(cfg)?,
        peer.clone(),
        services.to_vec(),
        validity_ms,
        req.device.as_ref(),
    )?;
    let audit = crate::audit::AuditLog::open_wait(&crate::audit::admin_log_path(&cfg.resolve(&cfg.server.audit_log)))?;
    audit.record(
        "client_approved",
        json!({"peer_id": peer.to_string(), "name": req.name, "services": services, "expires_ms": now + validity_ms,
               "device_key": req.device.as_ref().map(|d| d.kind.as_str()).unwrap_or("none"),
               "device_sha256": req.device.as_ref().map(|d| d.fingerprint()), "approved_by": by}),
    );
    Ok((peer, cap))
}

/// Reads and verifies an enrollment request without approving it.
pub fn read_request(request: &Path) -> anyhow::Result<EnrollmentRequest> {
    let text = std::fs::read_to_string(request).with_context(|| format!("reading {}", request.display()))?;
    let req: EnrollmentRequest = serde_json::from_str(&text).context("the file is not an enrollment request")?;
    req.verify().context("enrollment request signature is invalid")?;
    Ok(req)
}

pub fn revoke(server_cfg: &Path, peer: &str, reason: &str) -> anyhow::Result<()> {
    let cfg = ServerConfig::load(server_cfg)?;
    let id = PeerId::parse(peer)?;
    let registry = Registry::open(cfg.resolve(&cfg.server.registry_file))?;
    registry.revoke(&id, reason)?;
    let audit = crate::audit::AuditLog::open_wait(&crate::audit::admin_log_path(&cfg.resolve(&cfg.server.audit_log)))?;
    audit.record("client_revoked", json!({"peer_id": id.to_string(), "reason": reason}));
    Ok(())
}
