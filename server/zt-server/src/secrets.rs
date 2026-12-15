//! Passphrase sealing for unattended start.
//!
//! A Windows service has no terminal and should not keep secrets in its
//! environment block (readable in the registry). `lwgateway service install`
//! seals the identity passphrase with DPAPI in machine scope, bound to this
//! computer, with application-specific entropy; the service unseals it at
//! start. Restrict the file to Administrators and the service account.
//!
//! On other platforms use the environment variable from a secrets manager
//! (for example systemd credentials).

use std::path::Path;

#[cfg(not(windows))]
use anyhow::bail;
use anyhow::Context;
use zeroize::Zeroizing;
use zt_core::config::ServerConfig;
use zt_core::identity::write_private_file;

const ENTROPY: &[u8] = b"zt1 gateway identity passphrase";

#[cfg(windows)]
mod dpapi {
    use super::ENTROPY;
    use anyhow::bail;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    use zeroize::Zeroizing;

    fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr() as *mut u8,
        }
    }

    /// Copies a DPAPI output blob and frees it.
    unsafe fn take(out: CRYPT_INTEGER_BLOB) -> Zeroizing<Vec<u8>> {
        // SAFETY: on success DPAPI returns a LocalAlloc'd buffer of cbData bytes.
        let v = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize) }.to_vec();
        unsafe {
            std::ptr::write_bytes(out.pbData, 0, out.cbData as usize);
            LocalFree(out.pbData as _);
        }
        Zeroizing::new(v)
    }

    pub fn protect(secret: &[u8]) -> anyhow::Result<Vec<u8>> {
        let input = blob(secret);
        let entropy = blob(ENTROPY);
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        // SAFETY: all pointers are valid for the duration of the call.
        let ok = unsafe {
            CryptProtectData(
                &input,
                std::ptr::null(),
                &entropy,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            bail!("DPAPI CryptProtectData failed: {}", std::io::Error::last_os_error());
        }
        Ok(unsafe { take(out) }.to_vec())
    }

    pub fn unprotect(sealed: &[u8]) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        let input = blob(sealed);
        let entropy = blob(ENTROPY);
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        // SAFETY: all pointers are valid for the duration of the call.
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                &entropy,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            bail!("DPAPI CryptUnprotectData failed: {}", std::io::Error::last_os_error());
        }
        Ok(unsafe { take(out) })
    }
}

/// Seals `passphrase` into `path`.
pub fn seal_passphrase(path: &Path, passphrase: &[u8]) -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        let sealed = dpapi::protect(passphrase)?;
        write_private_file(path, sealed.as_slice())?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (path, passphrase, write_private_file as fn(&Path, &[u8]) -> _);
        bail!("passphrase sealing uses Windows DPAPI; on this platform provide the passphrase through the environment")
    }
}

/// Reads and unseals a passphrase file.
pub fn unseal_passphrase(path: &Path) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    #[cfg(windows)]
    {
        let sealed = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        dpapi::unprotect(&sealed)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        bail!("passphrase sealing is only available on Windows")
    }
}

/// Passphrase for the gateway identity: environment variable first, then the
/// DPAPI-sealed file, otherwise `None` (caller may prompt).
pub fn gateway_passphrase(cfg: &ServerConfig) -> anyhow::Result<Option<Zeroizing<Vec<u8>>>> {
    if let Some(p) = cfg.security.passphrase() {
        return Ok(Some(p));
    }
    let sealed = cfg.resolve(&cfg.server.passphrase_file);
    if sealed.exists() {
        return unseal_passphrase(&sealed).map(Some).context("unsealing the stored passphrase");
    }
    Ok(None)
}

/// Loads the gateway identity using `gateway_passphrase`, falling back to a prompt.
pub fn load_gateway_identity(cfg: &ServerConfig) -> anyhow::Result<zt_core::identity::IdentityKeyPair> {
    let path = cfg.resolve(&cfg.server.identity_file);
    let pw = gateway_passphrase(cfg)?;
    zt_common::keys::load_identity_with(&path, &cfg.security, pw.as_ref().map(|p| p.as_slice()))
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip() {
        let dir = std::env::temp_dir().join(format!("zt-dpapi-{}", std::process::id()));
        let p = dir.join("pass.dpapi");
        seal_passphrase(&p, b"correct horse battery staple").unwrap();
        let raw = std::fs::read(&p).unwrap();
        assert!(!raw.windows(7).any(|w| w == b"correct"), "plaintext visible in sealed file");
        assert_eq!(unseal_passphrase(&p).unwrap().as_slice(), b"correct horse battery staple");
        let mut bad = raw.clone();
        let n = bad.len();
        bad[n - 5] ^= 0xFF;
        std::fs::write(&p, bad).unwrap();
        assert!(unseal_passphrase(&p).is_err());
        std::fs::remove_dir_all(dir).ok();
    }
}
