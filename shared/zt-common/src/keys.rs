//! Loading identities with passphrases from the environment or a prompt.

use std::path::Path;

use anyhow::{bail, Context};
use zeroize::Zeroizing;
use zt_core::config::SecurityConfig;
use zt_core::identity::{IdentityKeyPair, KeyFile};

/// Passphrase from `security.key_passphrase_env`, or an interactive prompt
/// when `prompt` is set and a terminal is attached.
pub fn passphrase(sec: &SecurityConfig, prompt: Option<&str>) -> anyhow::Result<Option<Zeroizing<Vec<u8>>>> {
    if let Some(p) = sec.passphrase() {
        return Ok(Some(p));
    }
    if let Some(msg) = prompt {
        if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
            let pw = rpassword::prompt_password(msg).context("reading passphrase")?;
            if !pw.is_empty() {
                return Ok(Some(Zeroizing::new(pw.into_bytes())));
            }
        }
    }
    Ok(None)
}

pub fn load_identity(path: &Path, sec: &SecurityConfig) -> anyhow::Result<IdentityKeyPair> {
    load_identity_with(path, sec, None)
}

/// Loads an identity. The passphrase is taken from `passphrase` when given,
/// otherwise from the configured environment variable, otherwise from a
/// terminal prompt.
pub fn load_identity_with(path: &Path, sec: &SecurityConfig, passphrase_in: Option<&[u8]>) -> anyhow::Result<IdentityKeyPair> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading identity {}", path.display()))?;
    let kf: KeyFile = serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    if kf.protection == "none" {
        if !sec.allow_unencrypted_keys {
            bail!(
                "{} is not passphrase-protected and security.allow_unencrypted_keys is false",
                path.display()
            );
        }
        return Ok(IdentityKeyPair::from_key_file(&kf, None)?);
    }
    let pw = match passphrase_in {
        Some(p) => Zeroizing::new(p.to_vec()),
        None => passphrase(sec, Some("Identity key passphrase: "))?
            .with_context(|| format!("identity key is encrypted; set the {} environment variable", sec.key_passphrase_env))?,
    };
    IdentityKeyPair::from_key_file(&kf, Some(&pw)).map_err(|e| match e {
        zt_core::ZtError::Config(m) if m.contains("wrong passphrase") => anyhow::anyhow!("incorrect passphrase"),
        other => other.into(),
    })
}

/// True if the identity file is passphrase-protected.
pub fn is_encrypted(path: &Path) -> anyhow::Result<bool> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading identity {}", path.display()))?;
    let kf: KeyFile = serde_json::from_str(&text)?;
    Ok(kf.protection != "none")
}

/// Minimum passphrase length enforced for new identities.
pub const MIN_PASSPHRASE_LEN: usize = 12;

/// Creates a new identity file. Requires a passphrase unless `insecure_plain`.
pub fn create_identity(path: &Path, sec: &SecurityConfig, insecure_plain: bool) -> anyhow::Result<IdentityKeyPair> {
    create_identity_with(path, sec, insecure_plain, None)
}

/// Like `create_identity`, with an explicit passphrase.
pub fn create_identity_with(
    path: &Path,
    sec: &SecurityConfig,
    insecure_plain: bool,
    passphrase_in: Option<&[u8]>,
) -> anyhow::Result<IdentityKeyPair> {
    if path.exists() {
        bail!("{} already exists; refusing to overwrite an identity", path.display());
    }
    let id = IdentityKeyPair::generate()?;
    if insecure_plain {
        id.save(path, None, 0)?;
        return Ok(id);
    }
    let pw = match passphrase_in {
        Some(p) => Zeroizing::new(p.to_vec()),
        None => match passphrase(sec, None)? {
            Some(p) => p,
            None => {
                if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                    bail!("no passphrase: set {} or run in a terminal", sec.key_passphrase_env);
                }
                let a = Zeroizing::new(rpassword::prompt_password("New identity passphrase: ")?);
                let b = Zeroizing::new(rpassword::prompt_password("Repeat passphrase: ")?);
                if *a != *b {
                    bail!("passphrases do not match");
                }
                Zeroizing::new(a.as_bytes().to_vec())
            }
        },
    };
    if pw.len() < MIN_PASSPHRASE_LEN {
        bail!("passphrase must be at least {MIN_PASSPHRASE_LEN} characters");
    }
    id.save(path, Some(&pw), sec.kdf_iterations)?;
    Ok(id)
}
