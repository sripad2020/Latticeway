//! Client registry: which identities may connect, for which services, until when.
//!
//! Stored as JSON. The server re-reads the file when its modification time
//! changes, so `ztnode server revoke` takes effect on the next handshake
//! without a restart. Reads take a shared lock; reloads take the exclusive
//! lock only while swapping the parsed table in.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use zt_common::enroll::Service;
use zt_core::identity::{write_private_file, PeerId, PublicIdentity};
use zt_core::{Result, ZtError};
use zt_sgcp::{AuthorizedClient, ClientAuthorizer};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientEntry {
    pub name: String,
    pub identity: PublicIdentity,
    pub services: Vec<Service>,
    pub enrolled_ms: u64,
    pub expires_ms: u64,
    pub revoked: bool,
    #[serde(default)]
    pub revoked_reason: Option<String>,
    /// Hardware-bound device key recorded at enrolment (none for devices
    /// enrolled by versions before hardware binding).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<zt_common::device::DeviceKeyInfo>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct RegistryFile {
    pub version: u32,
    pub clients: BTreeMap<PeerId, ClientEntry>,
}

#[derive(Debug)]
pub struct Registry {
    path: PathBuf,
    table: RwLock<RegistryFile>,
    loaded_mtime: Mutex<Option<SystemTime>>,
    /// Serialises writers (approve, revoke) across threads.
    write_lock: Mutex<()>,
}

/// `clients.json` -> `clients.json.prev`
pub fn previous_path(p: &Path) -> PathBuf {
    let mut n = p.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    n.push(".prev");
    p.with_file_name(n)
}

fn mtime(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

impl Registry {
    pub fn open(path: PathBuf) -> Result<Self> {
        let table = if path.exists() {
            Self::read(&path)?
        } else {
            RegistryFile {
                version: 1,
                clients: BTreeMap::new(),
            }
        };
        let m = mtime(&path);
        Ok(Self {
            path,
            table: RwLock::new(table),
            loaded_mtime: Mutex::new(m),
            write_lock: Mutex::new(()),
        })
    }

    fn read(path: &Path) -> Result<RegistryFile> {
        let text = std::fs::read_to_string(path)?;
        serde_json::from_str(&text).map_err(|e| {
            ZtError::Config(format!(
                "{}: {e}. The previous version is kept in {}; restore it or a backup (`lwgateway restore`).",
                path.display(),
                previous_path(path).display()
            ))
        })
    }

    /// Reloads if the file changed on disk.
    pub fn refresh(&self) -> Result<()> {
        let now = mtime(&self.path);
        let mut last = self.loaded_mtime.lock();
        if now != *last {
            if self.path.exists() {
                let t = Self::read(&self.path)?;
                *self.table.write() = t;
            }
            *last = now;
        }
        Ok(())
    }

    pub fn get(&self, id: &PeerId) -> Option<ClientEntry> {
        self.table.read().clients.get(id).cloned()
    }

    pub fn list(&self) -> Vec<(PeerId, ClientEntry)> {
        self.table.read().clients.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    }

    fn update<F: FnOnce(&mut RegistryFile) -> Result<()>>(&self, f: F) -> Result<()> {
        let _w = self.write_lock.lock();
        self.refresh()?;
        let mut copy = self.table.read().clone();
        f(&mut copy)?;
        copy.version = 1;
        let text = serde_json::to_string_pretty(&copy).map_err(|e| ZtError::Config(e.to_string()))?;
        // Keep the last good version next to it, so a damaged registry can be recovered.
        if self.path.exists() {
            let _ = std::fs::copy(&self.path, previous_path(&self.path));
        }
        write_private_file(&self.path, text.as_bytes())?;
        *self.table.write() = copy;
        *self.loaded_mtime.lock() = mtime(&self.path);
        Ok(())
    }

    pub fn upsert(&self, entry: ClientEntry) -> Result<PeerId> {
        let id = entry.identity.peer_id();
        self.update(|t| {
            t.clients.insert(id.clone(), entry);
            Ok(())
        })?;
        Ok(id)
    }

    pub fn revoke(&self, id: &PeerId, reason: &str) -> Result<()> {
        self.update(|t| {
            let e = t
                .clients
                .get_mut(id)
                .ok_or_else(|| ZtError::Config(format!("no client with peer id {id}")))?;
            e.revoked = true;
            e.revoked_reason = Some(reason.to_owned());
            Ok(())
        })
    }

    pub fn allows(&self, id: &PeerId, svc: &Service) -> bool {
        self.get(id)
            .map(|e| !e.revoked && e.expires_ms > zt_core::now_millis() && e.services.contains(svc))
            .unwrap_or(false)
    }
}

impl ClientAuthorizer for Registry {
    fn authorize(&self, client: &PublicIdentity) -> Result<AuthorizedClient> {
        if let Err(e) = self.refresh() {
            tracing::error!("client registry reload failed, keeping previous table: {e}");
        }
        let id = client.peer_id();
        let entry = self.get(&id).ok_or(ZtError::Auth("client is not enrolled"))?;
        // The ID is a hash of the keys; compare the keys too, so a hash
        // collision alone could never authorise a different key pair.
        if entry.identity != *client {
            return Err(ZtError::Auth("client identity mismatch"));
        }
        if entry.revoked {
            return Err(ZtError::Auth("client has been revoked"));
        }
        if entry.expires_ms <= zt_core::now_millis() {
            return Err(ZtError::Auth("client enrollment has expired"));
        }
        Ok(AuthorizedClient {
            peer_id: id,
            name: entry.name,
        })
    }
}
