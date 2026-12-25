//! Tamper-evident audit log.
//!
//! JSON Lines. Each record carries `mac = HMAC-SHA-384(audit_key, prev_mac ||
//! record)`, so deleting, editing or reordering any line breaks every later
//! MAC. The key lives in its own file, readable only by the service account;
//! anyone holding it can verify the log with `ztnode server verify-audit`.
//! For regulatory retention, ship the log to a write-once store as well.
//!
//! Exactly one process may append to a given log: an exclusive OS lock on a
//! sidecar `.lock` file is held for the writer's lifetime. The gateway writes
//! `audit.log`; administrative commands write `admin-audit.log`, taking the
//! lock only for the duration of the command (waiting if another admin
//! command holds it). Readers (`verify`) need no lock.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zt_core::crypto::{self, SECRET_LEN};
use zt_core::identity::write_private_file;
use zt_core::{Result, ZtError};

#[derive(Debug, Serialize, Deserialize)]
struct Record {
    seq: u64,
    time_ms: u64,
    event: String,
    data: Value,
    mac: String,
}

struct Inner {
    _lock: File,
    file: File,
    prev: [u8; SECRET_LEN],
    seq: u64,
}

/// Receives every record exactly as written (one JSON line, no newline),
/// in chain order. It runs under the log's lock, so it must not block: the
/// Aeron publisher only hands the line to a bounded queue.
pub type AuditSink = Box<dyn Fn(&[u8]) + Send + Sync>;

pub struct AuditLog {
    path: PathBuf,
    key: zeroize::Zeroizing<Vec<u8>>,
    inner: Mutex<Inner>,
    sink: std::sync::OnceLock<AuditSink>,
}

impl std::fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AuditLog({})", self.path.display())
    }
}

fn record_mac(key: &[u8], prev: &[u8], seq: u64, time_ms: u64, event: &str, data: &Value) -> [u8; SECRET_LEN] {
    let data = serde_json::to_vec(data).unwrap_or_default();
    crypto::mac(
        key,
        b"zt1 audit",
        &[prev, &seq.to_be_bytes(), &time_ms.to_be_bytes(), event.as_bytes(), &data],
    )
}

pub fn key_path_for(log: &Path) -> PathBuf {
    log.with_extension("key")
}

fn lock_path_for(log: &Path) -> PathBuf {
    log.with_extension("lock")
}

/// The administrative log that sits next to the gateway log.
pub fn admin_log_path(log: &Path) -> PathBuf {
    let name = log
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "audit.log".into());
    log.with_file_name(format!("admin-{name}"))
}

/// Creates the audit key if it does not exist.
pub fn ensure_key(log: &Path) -> Result<()> {
    let kp = key_path_for(log);
    if !kp.exists() {
        let k = crypto::random::<SECRET_LEN>()?;
        write_private_file(&kp, hex::encode(k).as_bytes())?;
    }
    Ok(())
}

fn load_key(log: &Path) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let kp = key_path_for(log);
    let text = std::fs::read_to_string(&kp).map_err(|e| ZtError::Config(format!("audit key {}: {e}", kp.display())))?;
    let k = hex::decode(text.trim()).map_err(|_| ZtError::Config("audit key is not hex".into()))?;
    if k.len() != SECRET_LEN {
        return Err(ZtError::Config("audit key has the wrong length".into()));
    }
    Ok(zeroize::Zeroizing::new(k))
}

impl AuditLog {
    /// Opens the log for appending, failing at once if another process
    /// already writes it. The existing chain is verified first, so the
    /// service refuses to start on a tampered log.
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_inner(path, false)
    }

    /// Like `open`, but waits for the lock instead of failing.
    pub fn open_wait(path: &Path) -> Result<Self> {
        Self::open_inner(path, true)
    }

    fn open_inner(path: &Path, wait: bool) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(lock_path_for(path))?;
        if wait {
            lock.lock()?;
        } else {
            lock.try_lock().map_err(|_| {
                ZtError::Config(format!(
                    "audit log {} is in use by another process (is the gateway already running?)",
                    path.display()
                ))
            })?;
        }
        ensure_key(path)?;
        let key = load_key(path)?;
        let (prev, seq) = if path.exists() {
            verify_with_key(path, &key)?
        } else {
            ([0u8; SECRET_LEN], 0)
        };
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            key,
            inner: Mutex::new(Inner {
                _lock: lock,
                file,
                prev,
                seq,
            }),
            sink: std::sync::OnceLock::new(),
        })
    }

    /// Installs the record sink (once). Returns false if one is already set.
    pub fn set_sink(&self, sink: AuditSink) -> bool {
        self.sink.set(sink).is_ok()
    }

    pub fn record(&self, event: &str, data: Value) {
        let mut g = self.inner.lock();
        let time_ms = zt_core::now_millis();
        let seq = g.seq;
        let mac = record_mac(&self.key, &g.prev, seq, time_ms, event, &data);
        let rec = Record {
            seq,
            time_ms,
            event: event.to_owned(),
            data,
            mac: hex::encode(mac),
        };
        let mut line = match serde_json::to_vec(&rec) {
            Ok(l) => l,
            Err(e) => {
                tracing::error!("audit serialisation failed: {e}");
                return;
            }
        };
        line.push(b'\n');
        if let Err(e) = g.file.write_all(&line).and_then(|_| g.file.flush()) {
            // Never silently continue without audit: this is logged loudly
            // and surfaced through the error log for alerting.
            tracing::error!("AUDIT WRITE FAILED: {e}");
            return;
        }
        g.prev = mac;
        g.seq += 1;
        if let Some(sink) = self.sink.get() {
            sink(&line[..line.len() - 1]);
        }
    }

    pub fn sync(&self) {
        let g = self.inner.lock();
        if let Err(e) = g.file.sync_data() {
            tracing::error!("audit sync failed: {e}");
        }
    }
}

/// Verifies a log file; returns the number of valid records.
pub fn verify(path: &Path) -> Result<u64> {
    let key = load_key(path)?;
    Ok(verify_with_key(path, &key)?.1)
}

fn verify_with_key(path: &Path, key: &[u8]) -> Result<([u8; SECRET_LEN], u64)> {
    let f = File::open(path)?;
    let mut prev = [0u8; SECRET_LEN];
    let mut expect = 0u64;
    for (n, line) in BufReader::new(f).lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let rec: Record = serde_json::from_str(&line).map_err(|_| ZtError::Auth("audit log line is not valid JSON"))?;
        if rec.seq != expect {
            return Err(ZtError::Config(format!("audit log broken at line {}: sequence gap", n + 1)));
        }
        let mac = record_mac(key, &prev, rec.seq, rec.time_ms, &rec.event, &rec.data);
        if hex::encode(mac) != rec.mac {
            return Err(ZtError::Config(format!("audit log broken at line {}: MAC mismatch", n + 1)));
        }
        prev = mac;
        expect += 1;
    }
    Ok((prev, expect))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_verifies_and_detects_edits() {
        let dir = std::env::temp_dir().join(format!("zt-audit-{}", hex::encode(crypto::random::<6>().unwrap())));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("audit.log");
        {
            let log = AuditLog::open(&p).unwrap();
            log.record("start", serde_json::json!({"a": 1}));
            log.record("login", serde_json::json!({"peer": "zt1..."}));
        }
        {
            let log = AuditLog::open(&p).unwrap(); // reopen continues the chain
            log.record("stop", serde_json::json!({}));
        }
        assert_eq!(verify(&p).unwrap(), 3);
        let text = std::fs::read_to_string(&p).unwrap().replace("login", "logout");
        std::fs::write(&p, text).unwrap();
        assert!(verify(&p).is_err());
        assert!(AuditLog::open(&p).is_err());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn sink_sees_each_line_in_order() {
        let dir = std::env::temp_dir().join(format!("zt-audit-sink-{}", hex::encode(crypto::random::<6>().unwrap())));
        let p = dir.join("audit.log");
        let log = AuditLog::open(&p).unwrap();
        let seen = std::sync::Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let s2 = seen.clone();
        assert!(log.set_sink(Box::new(move |l| s2.lock().push(l.to_vec()))));
        assert!(!log.set_sink(Box::new(|_| {})));
        log.record("a", serde_json::json!({}));
        log.record("b", serde_json::json!({"x": 1}));
        drop(log);
        let file: Vec<Vec<u8>> = std::fs::read(&p)
            .unwrap()
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .map(<[u8]>::to_vec)
            .collect();
        assert_eq!(*seen.lock(), file);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn second_writer_is_refused() {
        let dir = std::env::temp_dir().join(format!("zt-audit-lock-{}", hex::encode(crypto::random::<6>().unwrap())));
        let p = dir.join("audit.log");
        let first = AuditLog::open(&p).unwrap();
        assert!(AuditLog::open(&p).is_err());
        first.record("x", serde_json::json!({}));
        drop(first);
        let again = AuditLog::open(&p).unwrap();
        again.record("y", serde_json::json!({}));
        drop(again);
        assert_eq!(verify(&p).unwrap(), 2);
        std::fs::remove_dir_all(dir).ok();
    }
}
