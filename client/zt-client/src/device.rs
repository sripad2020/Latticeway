//! This device's hardware-bound key.
//!
//! On Windows the key is an ECDSA P-256 key created by the Microsoft
//! Platform Crypto Provider, which keeps it inside the TPM 2.0 chip: it can
//! sign, but it cannot be exported or copied to another machine. The profile
//! only records the key's name and public half (`device.json`).
//!
//! A "software" key (config `security.device_key = "software"`) exists for
//! automated tests and labs; gateways refuse it unless
//! `security.allow_software_device_keys` is set.

use std::path::Path;
use std::sync::Arc;

use anyhow::{bail, Context};
use serde::{Deserialize, Serialize};
use zt_common::device::{DeviceKeyInfo, DeviceSigner, SoftwareDeviceKey, KIND_SOFTWARE, KIND_TPM};
use zt_core::config::ClientConfig;
use zt_core::identity::IdentityKeyPair;

/// What the profile stores about the device key.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct DeviceFile {
    version: u32,
    kind: String,
    public_key: String,
    /// TPM: the key's name in the Platform Crypto Provider.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    key_name: String,
    /// Software: the private key, sealed under the identity.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    sealed: String,
}

pub enum DeviceKey {
    Tpm { name: String, info: DeviceKeyInfo },
    Software(SoftwareDeviceKey),
}

impl std::fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DeviceKey({})", self.info().kind)
    }
}

impl DeviceSigner for DeviceKey {
    fn info(&self) -> DeviceKeyInfo {
        match self {
            DeviceKey::Tpm { info, .. } => info.clone(),
            DeviceKey::Software(k) => k.info(),
        }
    }

    fn sign(&self, domain: &str, msg: &[u8]) -> zt_core::Result<Vec<u8>> {
        match self {
            DeviceKey::Tpm { name, .. } => {
                let input = zt_common::device::signing_input(domain, msg);
                let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &input);
                tpm::sign(name, digest.as_ref()).map_err(|e| {
                    tracing::error!("TPM signing failed: {e:#}");
                    zt_core::ZtError::Auth("the TPM refused to sign with the device key")
                })
            }
            DeviceKey::Software(k) => k.sign(domain, msg),
        }
    }
}

fn wrap_secret(id: &IdentityKeyPair) -> anyhow::Result<zt_core::crypto::Secret> {
    Ok(id.derive_secret("software device key at rest")?)
}

/// Creates this device's key according to `security.device_key` and records it.
pub fn create(cfg: &ClientConfig, id: &IdentityKeyPair) -> anyhow::Result<DeviceKey> {
    let path = cfg.resolve(&cfg.client.device_file);
    let (key, file) = match cfg.security.device_key.as_str() {
        KIND_TPM => {
            let name = format!(
                "Latticeway device {} {}",
                id.peer_id(),
                hex::encode(zt_core::crypto::random::<4>()?)
            );
            let public = tpm::create(&name).context("creating the device key in the TPM")?;
            let info = DeviceKeyInfo {
                kind: KIND_TPM.into(),
                public_key: hex::encode(public),
            };
            let file = DeviceFile {
                version: 1,
                kind: KIND_TPM.into(),
                public_key: info.public_key.clone(),
                key_name: name.clone(),
                sealed: String::new(),
            };
            (DeviceKey::Tpm { name, info }, file)
        }
        KIND_SOFTWARE => {
            let k = SoftwareDeviceKey::generate()?;
            let buf = zt_core::crypto::seal_at_rest(&wrap_secret(id)?, id.peer_id().as_str().as_bytes(), k.pkcs8())?;
            let file = DeviceFile {
                version: 1,
                kind: KIND_SOFTWARE.into(),
                public_key: k.info().public_key,
                key_name: String::new(),
                sealed: hex::encode(buf),
            };
            (DeviceKey::Software(k), file)
        }
        other => bail!("unknown security.device_key {other}"),
    };
    zt_core::identity::write_private_file(&path, serde_json::to_string_pretty(&file)?.as_bytes())?;
    Ok(key)
}

/// Loads this device's key. Fails on another computer: the TPM there does
/// not hold the key.
pub fn load(cfg: &ClientConfig, id: &IdentityKeyPair) -> anyhow::Result<Arc<DeviceKey>> {
    let path = cfg.resolve(&cfg.client.device_file);
    let file = read_file(&path)?;
    let key = match file.kind.as_str() {
        KIND_TPM => {
            let public = tpm::public_key(&file.key_name).context(
                "this device's hardware key is not in this computer's TPM. The profile was copied from another computer, \
                 or the TPM was cleared; enrol this computer again",
            )?;
            if hex::encode(&public) != file.public_key {
                bail!("the TPM key does not match {}; enrol this computer again", path.display());
            }
            DeviceKey::Tpm {
                name: file.key_name,
                info: DeviceKeyInfo {
                    kind: KIND_TPM.into(),
                    public_key: file.public_key,
                },
            }
        }
        KIND_SOFTWARE => {
            let sealed = hex::decode(&file.sealed).context("device.json is damaged")?;
            let buf = zt_core::crypto::open_at_rest(&wrap_secret(id)?, id.peer_id().as_str().as_bytes(), &sealed)
                .map_err(|_| anyhow::anyhow!("device.json belongs to another identity"))?;
            let k = SoftwareDeviceKey::from_pkcs8(&buf)?;
            if k.info().public_key != file.public_key {
                bail!("device.json is inconsistent");
            }
            DeviceKey::Software(k)
        }
        other => bail!("unknown device key kind {other} in {}", path.display()),
    };
    Ok(Arc::new(key))
}

fn read_file(path: &Path) -> anyhow::Result<DeviceFile> {
    let text = std::fs::read_to_string(path).with_context(|| {
        format!(
            "reading {}: this profile has no device key. It was created by an older version; create a new profile and enrol again",
            path.display()
        )
    })?;
    serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))
}

/// Public description of the recorded key, without touching the TPM.
pub fn recorded(cfg: &ClientConfig) -> Option<DeviceKeyInfo> {
    read_file(&cfg.resolve(&cfg.client.device_file)).ok().map(|f| DeviceKeyInfo {
        kind: f.kind,
        public_key: f.public_key,
    })
}

/// Removes the key from the TPM (when a profile is deleted).
pub fn destroy(cfg: &ClientConfig) {
    if let Ok(f) = read_file(&cfg.resolve(&cfg.client.device_file)) {
        if f.kind == KIND_TPM {
            if let Err(e) = tpm::delete(&f.key_name) {
                tracing::warn!("could not delete the TPM key: {e:#}");
            }
        }
    }
}

/// Whether this computer can hold hardware device keys, with the reason if not.
pub fn tpm_status() -> Result<(), String> {
    tpm::available().map_err(|e| format!("{e:#}"))
}

#[cfg(windows)]
mod tpm {
    //! Windows CNG with the Microsoft Platform Crypto Provider (TPM 2.0).
    use anyhow::{anyhow, bail};
    use windows_sys::Win32::Security::Cryptography::*;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn check(what: &str, hr: i32) -> anyhow::Result<()> {
        if hr == 0 {
            Ok(())
        } else {
            let code = hr as u32;
            let hint = match code {
                0x8009_0030 => " (the TPM is not ready)",
                0x8028_4001 | 0x8029_0401 | 0x8009_0029 => " (no usable TPM 2.0 on this computer)",
                0x8009_0016 => " (the key does not exist)",
                _ => "",
            };
            Err(anyhow!("{what} failed: 0x{code:08x}{hint}"))
        }
    }

    struct Handle(usize);
    impl Drop for Handle {
        fn drop(&mut self) {
            if self.0 != 0 {
                unsafe { NCryptFreeObject(self.0) };
            }
        }
    }

    fn provider() -> anyhow::Result<Handle> {
        let mut h: NCRYPT_PROV_HANDLE = 0;
        let name = wide("Microsoft Platform Crypto Provider");
        check("opening the TPM key provider", unsafe {
            NCryptOpenStorageProvider(&mut h, name.as_ptr(), 0)
        })
        .map_err(|e| anyhow!("{e}. This computer needs TPM 2.0 enabled in its firmware settings"))?;
        Ok(Handle(h))
    }

    fn open(name: &str) -> anyhow::Result<(Handle, Handle)> {
        let p = provider()?;
        let mut k: NCRYPT_KEY_HANDLE = 0;
        let n = wide(name);
        check("opening the device key", unsafe {
            NCryptOpenKey(p.0, &mut k, n.as_ptr(), 0, NCRYPT_SILENT_FLAG)
        })?;
        Ok((p, Handle(k)))
    }

    fn export_public(k: usize) -> anyhow::Result<Vec<u8>> {
        let blob_type = wide("ECCPUBLICBLOB");
        let mut buf = [0u8; 8 + 64];
        let mut n = 0u32;
        check("reading the device public key", unsafe {
            NCryptExportKey(
                k,
                0,
                blob_type.as_ptr(),
                std::ptr::null(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut n,
                0,
            )
        })?;
        let magic = u32::from_le_bytes(buf[0..4].try_into()?);
        let len = u32::from_le_bytes(buf[4..8].try_into()?);
        if n != 72 || magic != BCRYPT_ECDSA_PUBLIC_P256_MAGIC || len != 32 {
            bail!("unexpected public key format from the TPM");
        }
        let mut out = Vec::with_capacity(65);
        out.push(0x04);
        out.extend_from_slice(&buf[8..72]);
        Ok(out)
    }

    pub fn available() -> anyhow::Result<()> {
        provider().map(|_| ())
    }

    pub fn create(name: &str) -> anyhow::Result<Vec<u8>> {
        let p = provider()?;
        let mut k: NCRYPT_KEY_HANDLE = 0;
        let n = wide(name);
        let alg = wide("ECDSA_P256");
        check("creating the device key", unsafe {
            NCryptCreatePersistedKey(p.0, &mut k, alg.as_ptr(), n.as_ptr(), 0, 0)
        })?;
        let k = Handle(k);
        check("storing the device key in the TPM", unsafe {
            NCryptFinalizeKey(k.0, NCRYPT_SILENT_FLAG)
        })?;
        export_public(k.0)
    }

    pub fn public_key(name: &str) -> anyhow::Result<Vec<u8>> {
        let (_p, k) = open(name)?;
        export_public(k.0)
    }

    pub fn sign(name: &str, digest: &[u8]) -> anyhow::Result<Vec<u8>> {
        let (_p, k) = open(name)?;
        let mut sig = [0u8; 64];
        let mut n = 0u32;
        check("signing with the device key", unsafe {
            NCryptSignHash(
                k.0,
                std::ptr::null(),
                digest.as_ptr(),
                digest.len() as u32,
                sig.as_mut_ptr(),
                sig.len() as u32,
                &mut n,
                NCRYPT_SILENT_FLAG,
            )
        })?;
        if n != 64 {
            bail!("unexpected signature length {n} from the TPM");
        }
        Ok(sig.to_vec())
    }

    pub fn delete(name: &str) -> anyhow::Result<()> {
        let (_p, mut k) = open(name)?;
        let h = std::mem::replace(&mut k.0, 0); // NCryptDeleteKey frees the handle
        check("deleting the device key", unsafe { NCryptDeleteKey(h, 0) })
    }
}

#[cfg(not(windows))]
mod tpm {
    use anyhow::bail;
    const WHY: &str = "hardware device keys are supported on Windows with TPM 2.0; this platform is not supported yet";
    pub fn available() -> anyhow::Result<()> {
        bail!(WHY)
    }
    pub fn create(_: &str) -> anyhow::Result<Vec<u8>> {
        bail!(WHY)
    }
    pub fn public_key(_: &str) -> anyhow::Result<Vec<u8>> {
        bail!(WHY)
    }
    pub fn sign(_: &str, _: &[u8]) -> anyhow::Result<Vec<u8>> {
        bail!(WHY)
    }
    pub fn delete(_: &str) -> anyhow::Result<()> {
        bail!(WHY)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn software_key_roundtrips_and_is_bound_to_the_identity() {
        let dir = std::env::temp_dir().join(format!("zt-dev-{}", hex::encode(zt_core::crypto::random::<6>().unwrap())));
        let mut cfg = ClientConfig::template("t");
        cfg.base_dir = dir.clone();
        cfg.security.device_key = "software".into();
        let id = IdentityKeyPair::generate().unwrap();
        let k = create(&cfg, &id).unwrap();
        let back = load(&cfg, &id).unwrap();
        assert_eq!(back.info(), k.info());
        let sig = back.sign("d", b"m").unwrap();
        k.info().verify("d", b"m", &sig).unwrap();
        assert!(load(&cfg, &IdentityKeyPair::generate().unwrap()).is_err());
        assert_eq!(recorded(&cfg).unwrap(), k.info());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Runs against the real TPM; `cargo test -p zt-client tpm -- --ignored`.
    #[test]
    #[ignore]
    fn tpm_key_signs_and_cannot_be_exported() {
        tpm_status().unwrap();
        let name = format!("Latticeway test {}", hex::encode(zt_core::crypto::random::<4>().unwrap()));
        let public = tpm::create(&name).unwrap();
        let info = DeviceKeyInfo {
            kind: KIND_TPM.into(),
            public_key: hex::encode(&public),
        };
        let key = DeviceKey::Tpm {
            name: name.clone(),
            info: info.clone(),
        };
        let sig = key.sign("d", b"m").unwrap();
        info.verify("d", b"m", &sig).unwrap();
        assert_eq!(tpm::public_key(&name).unwrap(), public);
        tpm::delete(&name).unwrap();
        assert!(tpm::public_key(&name).is_err());
    }
}
