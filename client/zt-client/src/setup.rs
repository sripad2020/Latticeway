//! Client-side setup: create an identity and enrollment request, install a capsule.

use std::path::Path;

use anyhow::{bail, Context};
use zt_common::enroll::{Capsule, EnrollmentRequest};
use zt_core::config::ClientConfig;
use zt_core::identity::{KeyFile, PeerId};

pub const CLIENT_CONFIG_FILE: &str = "client.toml";
pub const ENROLLMENT_REQUEST_FILE: &str = "enrollment-request.json";

#[derive(Debug, Clone)]
pub struct ClientInit {
    pub config_path: std::path::PathBuf,
    pub peer_id: PeerId,
    pub request_path: std::path::PathBuf,
}

fn ensure_fresh_dir(dir: &Path) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    if dir.join(CLIENT_CONFIG_FILE).exists() {
        bail!(
            "{} already contains {CLIENT_CONFIG_FILE}; refusing to overwrite an existing client",
            dir.display()
        );
    }
    Ok(())
}

/// Creates a client profile. Lab mode (`insecure_plain_keys`) stores the
/// identity without a passphrase and uses a software device key; otherwise
/// the device key is created in the TPM.
pub fn init_client(dir: &Path, name: &str, insecure_plain_keys: bool) -> anyhow::Result<ClientInit> {
    let kind = if insecure_plain_keys { "software" } else { "tpm" };
    init_client_opts(dir, name, insecure_plain_keys, None, kind)
}

/// Like `init_client`, with an explicit passphrase and a TPM device key (the desktop app).
pub fn init_client_with(dir: &Path, name: &str, insecure_plain_keys: bool, passphrase: Option<&[u8]>) -> anyhow::Result<ClientInit> {
    init_client_opts(dir, name, insecure_plain_keys, passphrase, "tpm")
}

/// Creates a client profile with every choice explicit. `device_key` is
/// "tpm" or "software" (labs and tests only).
pub fn init_client_opts(
    dir: &Path,
    name: &str,
    insecure_plain_keys: bool,
    passphrase: Option<&[u8]>,
    device_key: &str,
) -> anyhow::Result<ClientInit> {
    if name.trim().is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
        bail!("client name must be 1 to 128 printable characters");
    }
    if device_key == "tpm" {
        crate::device::tpm_status().map_err(|e| anyhow::anyhow!("this computer cannot hold a hardware device key: {e}"))?;
    }
    ensure_fresh_dir(dir)?;
    let mut cfg = ClientConfig::template(name);
    cfg.base_dir = dir.to_path_buf();
    if insecure_plain_keys {
        cfg.security.allow_unencrypted_keys = true;
    }
    cfg.security.device_key = device_key.into();
    cfg.validate()?;
    let id_path = cfg.resolve(&cfg.client.identity_file);
    let id = zt_common::keys::create_identity_with(&id_path, &cfg.security, insecure_plain_keys, passphrase)?;
    let device = match crate::device::create(&cfg, &id) {
        Ok(d) => d,
        Err(e) => {
            // Leave no half-created profile behind.
            let _ = std::fs::remove_file(&id_path);
            return Err(e);
        }
    };
    let req = EnrollmentRequest::create_with_device(name, &id, &device)?;
    let req_path = dir.join(ENROLLMENT_REQUEST_FILE);
    zt_core::identity::write_atomic(&req_path, serde_json::to_string_pretty(&req)?.as_bytes())?;
    let path = dir.join(CLIENT_CONFIG_FILE);
    zt_core::identity::write_atomic(&path, cfg.to_toml()?.as_bytes())?;
    Ok(ClientInit {
        config_path: path,
        peer_id: id.peer_id(),
        request_path: req_path,
    })
}

/// Peer ID recorded in a key file; does not need the passphrase.
pub fn key_file_peer_id(path: &Path) -> anyhow::Result<PeerId> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let kf: KeyFile = serde_json::from_str(&text)?;
    Ok(PeerId::parse(&kf.peer_id)?)
}

/// Verifies a capsule against the client's identity and installs it.
pub fn import_capsule(client_cfg: &Path, capsule: &Path) -> anyhow::Result<Capsule> {
    let cfg = ClientConfig::load(client_cfg)?;
    let me = key_file_peer_id(&cfg.resolve(&cfg.client.identity_file))?;
    let text = std::fs::read_to_string(capsule).with_context(|| format!("reading {}", capsule.display()))?;
    let cap: Capsule = serde_json::from_str(&text).context("parsing capsule")?;
    install_capsule(&cfg, &me, &cap)?;
    Ok(cap)
}

/// Checks a capsule is for this identity and this device's hardware key, then saves it.
pub fn install_capsule(cfg: &ClientConfig, me: &PeerId, cap: &Capsule) -> anyhow::Result<()> {
    cap.verify_for(me)?;
    if let Some(fp) = &cap.device_sha256 {
        let local = crate::device::recorded(cfg).map(|d| d.fingerprint());
        if local.as_deref() != Some(fp.as_str()) {
            bail!("this capsule was issued for another device's hardware key; it cannot be used on this computer");
        }
    }
    zt_core::identity::write_atomic(
        &cfg.resolve(&cfg.client.capsule_file),
        serde_json::to_string_pretty(&cap)?.as_bytes(),
    )?;
    Ok(())
}
