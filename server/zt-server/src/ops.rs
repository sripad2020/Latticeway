//! Operations: rotating logs, health checks, Prometheus metrics, encrypted
//! backup and restore, configuration migration and support bundles.
//!
//! Everything here works on the files of one gateway directory and never
//! needs network access. The metrics endpoint is opt-in and loopback-only by
//! default because it has no authentication.

use std::io::{Read, Write};
use std::num::NonZeroU32;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context};
use aws_lc_rs::{aead, digest, pbkdf2};
use parking_lot::Mutex;
use serde::Serialize;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use zt_core::config::ServerConfig;

use crate::audit;
use crate::registry::Registry;
use crate::server::ServerState;

pub const PRODUCT: &str = "Latticeway Gateway";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

// ---------------------------------------------------------------------------
// Rotating log file
// ---------------------------------------------------------------------------

struct LogInner {
    path: PathBuf,
    file: Option<std::fs::File>,
    size: u64,
    max: u64,
    keep: u32,
}

impl LogInner {
    fn open(&mut self) -> std::io::Result<()> {
        if let Some(p) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(p)?;
        }
        let f = std::fs::OpenOptions::new().create(true).append(true).open(&self.path)?;
        self.size = f.metadata().map(|m| m.len()).unwrap_or(0);
        self.file = Some(f);
        Ok(())
    }

    fn numbered(&self, n: u32) -> PathBuf {
        let mut name = self.path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
        name.push(format!(".{n}"));
        self.path.with_file_name(name)
    }

    /// gateway.log -> gateway.log.1 -> … -> gateway.log.N (oldest dropped).
    fn rotate(&mut self) -> std::io::Result<()> {
        self.file = None;
        if self.keep == 0 {
            let _ = std::fs::remove_file(&self.path);
        } else {
            let _ = std::fs::remove_file(self.numbered(self.keep));
            for n in (1..self.keep).rev() {
                let _ = std::fs::rename(self.numbered(n), self.numbered(n + 1));
            }
            let _ = std::fs::rename(&self.path, self.numbered(1));
        }
        self.open()
    }
}

/// A size-rotated log file, safe to share between threads.
#[derive(Clone)]
pub struct RotatingLog(Arc<Mutex<LogInner>>);

impl RotatingLog {
    pub fn open(path: PathBuf, max_bytes: u64, keep: u32) -> std::io::Result<Self> {
        let mut inner = LogInner {
            path,
            file: None,
            size: 0,
            max: max_bytes.max(64 * 1024),
            keep,
        };
        inner.open()?;
        Ok(Self(Arc::new(Mutex::new(inner))))
    }
}

impl Write for RotatingLog {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut g = self.0.lock();
        if g.size + buf.len() as u64 > g.max && g.size > 0 {
            g.rotate()?;
        }
        let n = match g.file.as_mut() {
            Some(f) => f.write(buf)?,
            None => buf.len(),
        };
        g.size += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self.0.lock().file.as_mut() {
            Some(f) => f.flush(),
            None => Ok(()),
        }
    }
}

/// Writes every line to the log file and to stderr.
#[derive(Clone)]
struct Tee(RotatingLog);

impl Write for Tee {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let _ = std::io::stderr().write_all(buf);
        self.0.write_all(buf)?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

/// Sets up logging to the rotating `ops.log_file` (and to stderr when
/// `also_stderr`). Returns the log path.
pub fn init_logging(cfg: &ServerConfig, filter: &str, json: bool, also_stderr: bool) -> anyhow::Result<PathBuf> {
    let path = cfg.resolve(&cfg.ops.log_file);
    let log = RotatingLog::open(path.clone(), cfg.ops.log_max_mb * 1024 * 1024, cfg.ops.log_keep)
        .with_context(|| format!("opening log file {}", path.display()))?;
    let filter = tracing_subscriber::EnvFilter::try_new(filter).unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let b = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_ansi(false);
    let r = match (json, also_stderr) {
        (false, false) => b.with_writer(move || log.clone()).try_init(),
        (true, false) => b.json().with_writer(move || log.clone()).try_init(),
        (false, true) => b.with_writer(move || Tee(log.clone())).try_init(),
        (true, true) => b.json().with_writer(move || Tee(log.clone())).try_init(),
    };
    r.map_err(|e| anyhow::anyhow!("logging already initialised: {e}"))?;
    Ok(path)
}

// ---------------------------------------------------------------------------
// Metrics and health endpoint
// ---------------------------------------------------------------------------

/// Prometheus text exposition of the gateway's counters.
pub fn prometheus(st: &ServerState) -> String {
    let status = st.status("running");
    let m = &status.metrics;
    let q = &status.voquic;
    let n = |v: &Value| v.as_u64().unwrap_or(0);
    let mut out = String::with_capacity(2048);
    let mut metric = |name: &str, kind: &str, help: &str, value: u64| {
        out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} {kind}\n{name} {value}\n"));
    };
    metric("zt_up", "gauge", "1 while the gateway is serving.", 1);
    metric(
        "zt_uptime_seconds",
        "gauge",
        "Seconds since the gateway started.",
        zt_core::now_millis().saturating_sub(status.started_ms) / 1000,
    );
    metric(
        "zt_connections_active",
        "gauge",
        "Devices connected now.",
        n(&m["connections_active"]),
    );
    metric(
        "zt_connections_total",
        "counter",
        "Connections accepted since start.",
        n(&m["connections_total"]),
    );
    metric(
        "zt_handshakes_failed_total",
        "counter",
        "Rejected handshakes (unknown, revoked or failed devices).",
        n(&m["handshakes_failed"]),
    );
    metric(
        "zt_refused_busy_total",
        "counter",
        "Connections refused because the gateway was at capacity.",
        n(&m["refused_busy"]),
    );
    metric("zt_streams_total", "counter", "Service streams opened.", n(&m["streams_total"]));
    metric(
        "zt_files_received_total",
        "counter",
        "Files stored on the gateway (ZTOP).",
        n(&m["files_received"]),
    );
    metric(
        "zt_peer_transfers_total",
        "counter",
        "Device-to-device transfers relayed (ZTOP Direct).",
        n(&m["peer_transfers"]),
    );
    metric("zt_voquic_rooms", "gauge", "VoQUIC rooms open.", n(&q["rooms"]));
    metric(
        "zt_voquic_members",
        "gauge",
        "VoQUIC members (online or holding a seat).",
        n(&q["members"]),
    );
    metric("zt_voquic_in_call", "gauge", "VoQUIC members in a call.", n(&q["in_call"]));
    metric(
        "zt_voquic_voice_datagrams_total",
        "counter",
        "Voice packets relayed.",
        n(&q["voice_datagrams"]),
    );
    metric(
        "zt_voquic_voice_dropped_total",
        "counter",
        "Voice packets dropped by rate limiting.",
        n(&q["voice_dropped"]),
    );
    metric(
        "zt_voquic_file_bytes_total",
        "counter",
        "Bytes relayed in VoQUIC file pipes.",
        n(&q["file_bytes"]),
    );
    if let Some(a) = &st.aeron {
        a.prometheus(&mut out);
    }
    if let Some(q) = &st.queue {
        q.prometheus(&mut out);
    }
    out.push_str(&format!(
        "# HELP zt_build_info Build information.\n# TYPE zt_build_info gauge\nzt_build_info{{version=\"{VERSION}\",gateway=\"{}\"}} 1\n",
        status.name.replace('"', "")
    ));
    out
}

/// Serves `GET /healthz` and `GET /metrics` on a local port until shutdown.
pub async fn serve_metrics(st: Arc<ServerState>, listen: std::net::SocketAddr, mut shutdown: watch::Receiver<bool>) {
    let listener = match tokio::net::TcpListener::bind(listen).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(%listen, "metrics endpoint not started: {e}");
            return;
        }
    };
    tracing::info!(%listen, "health and metrics endpoint ready (/healthz, /metrics)");
    loop {
        let accepted = tokio::select! {
            a = listener.accept() => a,
            _ = shutdown.changed() => return,
        };
        let Ok((mut sock, _)) = accepted else { continue };
        let st = st.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let n = match tokio::time::timeout(Duration::from_secs(5), sock.read(&mut buf)).await {
                Ok(Ok(n)) => n,
                _ => return,
            };
            let req = String::from_utf8_lossy(&buf[..n]);
            let first = req.lines().next().unwrap_or("");
            let (code, ctype, body) = match first.split_whitespace().take(2).collect::<Vec<_>>().as_slice() {
                ["GET", "/metrics"] => ("200 OK", "text/plain; version=0.0.4", prometheus(&st)),
                ["GET", "/healthz"] | ["GET", "/health"] => {
                    let s = st.status("running");
                    let body = json!({"status": "ok", "product": PRODUCT, "version": VERSION, "gateway": s.name,
                                      "uptime_s": zt_core::now_millis().saturating_sub(s.started_ms) / 1000,
                                      "connections": s.metrics["connections_active"]});
                    ("200 OK", "application/json", body.to_string())
                }
                ["GET", _] => ("404 Not Found", "text/plain", "not found\n".into()),
                _ => ("405 Method Not Allowed", "text/plain", "only GET is supported\n".into()),
            };
            let head = format!(
                "HTTP/1.1 {code}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(head.as_bytes()).await;
            let _ = sock.write_all(body.as_bytes()).await;
            let _ = sock.shutdown().await;
        });
    }
}

// ---------------------------------------------------------------------------
// Health check (offline, from the gateway's files)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Ok,
    Warning,
    Critical,
}

#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub level: Level,
    pub name: String,
    pub detail: String,
}

fn check(level: Level, name: &str, detail: impl Into<String>) -> Check {
    Check {
        level,
        name: name.into(),
        detail: detail.into(),
    }
}

/// Checks a gateway from its files: running and fresh, certificate, registry,
/// audit chains, configuration and disk. The worst level decides the exit code.
pub fn health(cfg: &ServerConfig) -> Vec<Check> {
    let mut out = Vec::new();

    // Running and reporting?
    let status_path = cfg.resolve(&cfg.server.status_file);
    match std::fs::read_to_string(&status_path)
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
    {
        Some(v) => {
            let age = zt_core::now_millis().saturating_sub(v["updated_ms"].as_u64().unwrap_or(0));
            if v["state"] == "running" && age < 10_000 {
                out.push(check(
                    Level::Ok,
                    "gateway",
                    format!("running, {} device(s) connected", v["metrics"]["connections_active"]),
                ));
            } else if v["state"] == "running" {
                out.push(check(
                    Level::Critical,
                    "gateway",
                    format!("status is {} s old: the process is hung or was killed", age / 1000),
                ));
            } else {
                out.push(check(
                    Level::Critical,
                    "gateway",
                    format!("not running (last state: {})", v["state"].as_str().unwrap_or("?")),
                ));
            }
        }
        None => out.push(check(Level::Critical, "gateway", "no status file: the gateway has not run here")),
    }

    // TLS certificate.
    match crate::ops::cert_not_after(&cfg.resolve(&cfg.server.tls_cert)) {
        Ok(secs) => {
            let days = (secs - zt_core::now_millis() as i64 / 1000) / 86_400;
            let level = if days < 0 {
                Level::Critical
            } else if days < 30 {
                Level::Warning
            } else {
                Level::Ok
            };
            out.push(check(
                level,
                "tls certificate",
                format!("valid for {days} more day(s); pinned by fingerprint in every capsule"),
            ));
        }
        Err(e) => out.push(check(Level::Critical, "tls certificate", format!("{e:#}"))),
    }

    // Registry.
    match Registry::open(cfg.resolve(&cfg.server.registry_file)) {
        Ok(r) => {
            let now = zt_core::now_millis();
            let list = r.list();
            let active = list.iter().filter(|(_, e)| !e.revoked && e.expires_ms > now).count();
            let soon = list
                .iter()
                .filter(|(_, e)| !e.revoked && e.expires_ms > now && e.expires_ms - now < 7 * 86_400_000)
                .count();
            let level = if soon > 0 { Level::Warning } else { Level::Ok };
            out.push(check(
                level,
                "device registry",
                format!("{} device(s), {active} active, {soon} expiring within 7 days", list.len()),
            ));
        }
        Err(e) => out.push(check(Level::Critical, "device registry", e.to_string())),
    }

    // Audit chains.
    let log = cfg.resolve(&cfg.server.audit_log);
    for (name, p) in [("audit log", log.clone()), ("admin audit log", audit::admin_log_path(&log))] {
        if !p.exists() {
            out.push(check(Level::Ok, name, "empty"));
            continue;
        }
        match audit::verify(&p) {
            Ok(n) => out.push(check(Level::Ok, name, format!("chain intact, {n} records"))),
            Err(e) => out.push(check(Level::Critical, name, format!("CHAIN BROKEN: {e}"))),
        }
    }

    // Configuration.
    let retired = cfg.retired_settings();
    if retired.is_empty() {
        out.push(check(Level::Ok, "configuration", "valid"));
    } else {
        out.push(check(
            Level::Warning,
            "configuration",
            format!("retired settings ignored: {}; run `lwgateway migrate-config`", retired.join(", ")),
        ));
    }
    if cfg.voquic.lab {
        out.push(check(
            Level::Warning,
            "voquic lab",
            "the network-impairment lab is enabled; turn it off in production",
        ));
    }
    if cfg.security.allow_unencrypted_keys {
        out.push(check(
            Level::Warning,
            "key protection",
            "unencrypted keys are allowed (development setting)",
        ));
    }

    // Log size.
    let lp = cfg.resolve(&cfg.ops.log_file);
    if let Ok(m) = std::fs::metadata(&lp) {
        out.push(check(
            Level::Ok,
            "log",
            format!("{} ({} KiB, rotates at {} MiB)", lp.display(), m.len() / 1024, cfg.ops.log_max_mb),
        ));
    }
    out
}

/// Seconds since the epoch when the PEM certificate expires.
pub fn cert_not_after(path: &Path) -> anyhow::Result<i64> {
    let certs = zt_common::tls::load_cert_chain(path)?;
    let (_, cert) = x509_parser::parse_x509_certificate(certs[0].as_ref()).map_err(|e| anyhow::anyhow!("parsing certificate: {e}"))?;
    Ok(cert.validity().not_after.timestamp())
}

// ---------------------------------------------------------------------------
// Encrypted backup and restore
// ---------------------------------------------------------------------------

const BACKUP_MAGIC: &[u8; 8] = b"ZTBACKUP";
const BACKUP_VERSION: u8 = 1;
const CHUNK: usize = 1 << 20;
const MIN_PASSPHRASE: usize = 12;

fn backup_key(passphrase: &[u8], salt: &[u8], iterations: u32) -> anyhow::Result<aead::LessSafeKey> {
    let mut k = zeroize::Zeroizing::new([0u8; 32]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA384,
        NonZeroU32::new(iterations).context("iterations")?,
        salt,
        passphrase,
        k.as_mut(),
    );
    Ok(aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, k.as_ref())?))
}

fn chunk_nonce(base: &[u8; 12], index: u64) -> aead::Nonce {
    let mut n = *base;
    for (i, b) in index.to_be_bytes().iter().enumerate() {
        n[4 + i] ^= b;
    }
    aead::Nonce::assume_unique_for_key(n)
}

fn chunk_aad(header: &[u8], index: u64, last: bool) -> Vec<u8> {
    let mut a = header.to_vec();
    a.extend_from_slice(&index.to_be_bytes());
    a.push(last as u8);
    a
}

/// Streams plaintext into authenticated, numbered 1 MiB chunks. The last
/// chunk is flagged, so truncation and reordering are both detected.
struct SealWriter<W: Write> {
    out: W,
    key: aead::LessSafeKey,
    header: Vec<u8>,
    base: [u8; 12],
    buf: Vec<u8>,
    index: u64,
}

impl<W: Write> SealWriter<W> {
    fn emit(&mut self, last: bool) -> anyhow::Result<()> {
        let mut data = std::mem::take(&mut self.buf);
        self.key
            .seal_in_place_append_tag(
                chunk_nonce(&self.base, self.index),
                aead::Aad::from(chunk_aad(&self.header, self.index, last)),
                &mut data,
            )
            .map_err(|_| anyhow::anyhow!("encryption failed"))?;
        self.out.write_all(&(data.len() as u32).to_be_bytes())?;
        self.out.write_all(&data)?;
        self.index += 1;
        self.buf = Vec::with_capacity(CHUNK);
        Ok(())
    }
    fn put(&mut self, mut data: &[u8]) -> anyhow::Result<()> {
        while !data.is_empty() {
            let room = CHUNK - self.buf.len();
            let take = room.min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() == CHUNK {
                self.emit(false)?;
            }
        }
        Ok(())
    }
    fn finish(mut self) -> anyhow::Result<W> {
        self.emit(true)?;
        self.out.flush()?;
        Ok(self.out)
    }
}

struct OpenReader<R: Read> {
    inp: R,
    key: aead::LessSafeKey,
    header: Vec<u8>,
    base: [u8; 12],
    buf: Vec<u8>,
    pos: usize,
    index: u64,
    done: bool,
}

impl<R: Read> OpenReader<R> {
    fn next_chunk(&mut self) -> anyhow::Result<bool> {
        if self.done {
            return Ok(false);
        }
        let mut len = [0u8; 4];
        self.inp.read_exact(&mut len).context("the backup is truncated (no final chunk)")?;
        let len = u32::from_be_bytes(len) as usize;
        if len > CHUNK + 16 {
            bail!("the backup is damaged (chunk too large)");
        }
        let mut data = vec![0u8; len];
        self.inp.read_exact(&mut data).context("the backup is truncated")?;
        for last in [false, true] {
            let mut attempt = data.clone();
            let opened = self.key.open_in_place(
                chunk_nonce(&self.base, self.index),
                aead::Aad::from(chunk_aad(&self.header, self.index, last)),
                &mut attempt,
            );
            if let Ok(plain) = opened {
                self.buf = plain.to_vec();
                self.pos = 0;
                self.index += 1;
                self.done = last;
                return Ok(true);
            }
        }
        bail!("wrong backup passphrase, or the backup was modified")
    }
    fn take(&mut self, mut n: usize, out: &mut dyn Write) -> anyhow::Result<()> {
        while n > 0 {
            if self.pos == self.buf.len() && !self.next_chunk()? {
                bail!("the backup ended early");
            }
            let k = n.min(self.buf.len() - self.pos);
            out.write_all(&self.buf[self.pos..self.pos + k])?;
            self.pos += k;
            n -= k;
        }
        Ok(())
    }
    fn read_vec(&mut self, n: usize) -> anyhow::Result<Vec<u8>> {
        let mut v = Vec::with_capacity(n);
        self.take(n, &mut v)?;
        Ok(v)
    }
}

/// Files that make up a gateway, relative to its directory.
fn gateway_files(cfg: &ServerConfig, config_path: &Path, include_incoming: bool) -> anyhow::Result<Vec<(String, PathBuf)>> {
    let base = cfg.base_dir.clone();
    let rel = |p: &Path| -> anyhow::Result<String> {
        let full = cfg.resolve(p);
        let r = full.strip_prefix(&base).with_context(|| {
            format!(
                "{} is outside the gateway folder; keep gateway files under {}",
                full.display(),
                base.display()
            )
        })?;
        Ok(r.to_string_lossy().replace('\\', "/"))
    };
    let log = cfg.resolve(&cfg.server.audit_log);
    let mut files = vec![
        (
            config_path.file_name().unwrap_or_default().to_string_lossy().into_owned(),
            config_path.to_path_buf(),
        ),
        (rel(&cfg.server.identity_file)?, cfg.resolve(&cfg.server.identity_file)),
        (rel(&cfg.server.tls_cert)?, cfg.resolve(&cfg.server.tls_cert)),
        (rel(&cfg.server.tls_key)?, cfg.resolve(&cfg.server.tls_key)),
        (rel(&cfg.server.registry_file)?, cfg.resolve(&cfg.server.registry_file)),
        (rel(&audit::key_path_for(&log))?, audit::key_path_for(&log)),
        (rel(&log)?, log.clone()),
        (rel(&audit::admin_log_path(&log))?, audit::admin_log_path(&log)),
    ];
    if include_incoming {
        let dir = cfg.resolve(&cfg.ztop.incoming_dir);
        let mut stack = vec![dir];
        while let Some(d) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&d) else { continue };
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.is_file() {
                    files.push((rel(&p)?, p));
                }
            }
        }
    }
    files.retain(|(_, p)| p.exists());
    Ok(files)
}

#[derive(Debug, Serialize)]
pub struct BackupReport {
    pub path: PathBuf,
    pub files: usize,
    pub bytes: u64,
}

/// Writes an encrypted backup of a gateway. Keys inside are already
/// passphrase-protected; the whole archive is additionally encrypted with
/// AES-256-GCM under a key derived from `passphrase` (PBKDF2-HMAC-SHA-384).
/// The DPAPI-sealed service passphrase is not included: it only works on the
/// machine that sealed it.
pub fn backup(config_path: &Path, out: &Path, passphrase: &[u8], include_incoming: bool) -> anyhow::Result<BackupReport> {
    if passphrase.len() < MIN_PASSPHRASE {
        bail!("the backup passphrase must be at least {MIN_PASSPHRASE} characters");
    }
    let cfg = ServerConfig::load(config_path)?;
    let files = gateway_files(&cfg, config_path, include_incoming)?;
    let salt: [u8; 16] = zt_core::crypto::random()?;
    let base: [u8; 12] = zt_core::crypto::random()?;
    let iterations = cfg.security.kdf_iterations;
    let mut header = BACKUP_MAGIC.to_vec();
    header.push(BACKUP_VERSION);
    header.extend_from_slice(&iterations.to_be_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&base);

    if let Some(d) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(d)?;
    }
    let tmp = out.with_extension("partial");
    let mut f = std::io::BufWriter::new(std::fs::File::create(&tmp).with_context(|| format!("creating {}", tmp.display()))?);
    f.write_all(&header)?;
    let mut w = SealWriter {
        out: f,
        key: backup_key(passphrase, &salt, iterations)?,
        header: header.clone(),
        base,
        buf: Vec::with_capacity(CHUNK),
        index: 0,
    };
    let mut manifest = Vec::new();
    let mut total = 0u64;
    for (name, path) in &files {
        let mut src = std::fs::File::open(path).with_context(|| format!("reading {}", path.display()))?;
        let size = src.metadata()?.len();
        w.put(&(name.len() as u16).to_be_bytes())?;
        w.put(name.as_bytes())?;
        w.put(&size.to_be_bytes())?;
        let mut h = digest::Context::new(&digest::SHA384);
        let mut buf = vec![0u8; 256 * 1024];
        let mut left = size;
        while left > 0 {
            let want = left.min(buf.len() as u64) as usize;
            let n = src.read(&mut buf[..want])?;
            if n == 0 {
                bail!("{} changed while it was being backed up", path.display());
            }
            h.update(&buf[..n]);
            w.put(&buf[..n])?;
            left -= n as u64;
        }
        total += size;
        manifest.push(json!({"path": name, "size": size, "sha384": hex::encode(h.finish())}));
    }
    let id = crate::secrets::load_gateway_identity(&cfg).ok().map(|i| i.peer_id().to_string());
    let m = json!({"product": PRODUCT, "version": VERSION, "created_ms": zt_core::now_millis(),
                   "gateway": cfg.server.name, "peer_id": id, "files": manifest})
    .to_string();
    let name = "MANIFEST.json";
    w.put(&(name.len() as u16).to_be_bytes())?;
    w.put(name.as_bytes())?;
    w.put(&(m.len() as u64).to_be_bytes())?;
    w.put(m.as_bytes())?;
    w.put(&0u16.to_be_bytes())?; // end of archive
    let f = w.finish()?;
    f.into_inner().map_err(|e| e.into_error())?.sync_all()?;
    std::fs::rename(&tmp, out)?;
    Ok(BackupReport {
        path: out.to_path_buf(),
        files: files.len(),
        bytes: total,
    })
}

fn safe_relative(name: &str) -> anyhow::Result<PathBuf> {
    let p = Path::new(name);
    if name.is_empty() || p.is_absolute() || p.components().any(|c| !matches!(c, Component::Normal(_))) {
        bail!("the backup contains an unsafe path: {name}");
    }
    Ok(p.to_path_buf())
}

#[derive(Debug, Serialize)]
pub struct RestoreReport {
    pub dir: PathBuf,
    pub files: usize,
    pub gateway: String,
    pub peer_id: Option<String>,
    pub created_ms: u64,
}

/// Restores a backup into `dir` (which must be empty or not exist), checking
/// every file's SHA-384 against the manifest.
pub fn restore(backup_file: &Path, dir: &Path, passphrase: &[u8]) -> anyhow::Result<RestoreReport> {
    if dir.exists() && std::fs::read_dir(dir)?.next().is_some() {
        bail!("{} is not empty; restore into a new folder", dir.display());
    }
    let mut f = std::io::BufReader::new(std::fs::File::open(backup_file).with_context(|| format!("opening {}", backup_file.display()))?);
    let mut header = vec![0u8; 8 + 1 + 4 + 16 + 12];
    f.read_exact(&mut header).context("not a Latticeway backup")?;
    if &header[..8] != BACKUP_MAGIC {
        bail!("not a Latticeway backup");
    }
    if header[8] != BACKUP_VERSION {
        bail!("backup format {} is not supported by this version", header[8]);
    }
    let iterations = u32::from_be_bytes(header[9..13].try_into().expect("4"));
    if !(210_000..=10_000_000).contains(&iterations) {
        bail!("the backup header is damaged");
    }
    let salt = header[13..29].to_vec();
    let base: [u8; 12] = header[29..41].try_into().expect("12");
    let mut r = OpenReader {
        inp: f,
        key: backup_key(passphrase, &salt, iterations)?,
        header: header.clone(),
        base,
        buf: Vec::new(),
        pos: 0,
        index: 0,
        done: false,
    };
    std::fs::create_dir_all(dir)?;
    let mut written: Vec<(String, u64, String)> = Vec::new();
    let mut manifest: Option<Value> = None;
    loop {
        let nlen = u16::from_be_bytes(r.read_vec(2)?.try_into().expect("2")) as usize;
        if nlen == 0 {
            break;
        }
        let name = String::from_utf8(r.read_vec(nlen)?).context("bad file name in backup")?;
        let size = u64::from_be_bytes(r.read_vec(8)?.try_into().expect("8"));
        if name == "MANIFEST.json" {
            manifest = Some(serde_json::from_slice(&r.read_vec(size as usize)?)?);
            continue;
        }
        let target = dir.join(safe_relative(&name)?);
        if let Some(p) = target.parent() {
            std::fs::create_dir_all(p)?;
        }
        struct Hashing<'a>(std::fs::File, &'a mut digest::Context);
        impl Write for Hashing<'_> {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.1.update(b);
                self.0.write_all(b)?;
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.0.flush()
            }
        }
        let mut h = digest::Context::new(&digest::SHA384);
        let mut out = Hashing(std::fs::File::create(&target)?, &mut h);
        r.take(size as usize, &mut out)?;
        out.0.sync_all()?;
        drop(out);
        written.push((name, size, hex::encode(h.finish())));
    }
    let m = manifest.context("the backup has no manifest")?;
    let listed = m["files"].as_array().cloned().unwrap_or_default();
    if listed.len() != written.len() {
        bail!("the backup is incomplete: {} of {} files", written.len(), listed.len());
    }
    for (name, size, hash) in &written {
        let ok = listed
            .iter()
            .any(|e| e["path"] == name.as_str() && e["size"].as_u64() == Some(*size) && e["sha384"] == hash.as_str());
        if !ok {
            bail!("{name} does not match the backup manifest");
        }
    }
    Ok(RestoreReport {
        dir: dir.to_path_buf(),
        files: written.len(),
        gateway: m["gateway"].as_str().unwrap_or("").into(),
        peer_id: m["peer_id"].as_str().map(String::from),
        created_ms: m["created_ms"].as_u64().unwrap_or(0),
    })
}

// ---------------------------------------------------------------------------
// Configuration migration
// ---------------------------------------------------------------------------

/// Rewrites a server.toml in the current format (retired settings dropped,
/// new sections with defaults added). The original is kept as
/// `server.toml.<timestamp>.bak`. Comments are not preserved.
pub fn migrate_config(path: &Path) -> anyhow::Result<(Vec<&'static str>, PathBuf)> {
    let cfg = ServerConfig::load(path)?;
    let retired = cfg.retired_settings();
    let mut bak = path.as_os_str().to_os_string();
    bak.push(format!(".{}.bak", zt_core::now_millis() / 1000));
    let bak = PathBuf::from(bak);
    std::fs::copy(path, &bak).with_context(|| format!("keeping a copy as {}", bak.display()))?;
    zt_core::identity::write_atomic(path, cfg.to_toml()?.as_bytes())?;
    ServerConfig::load(path).context("the migrated configuration does not load; the original is kept")?;
    Ok((retired, bak))
}

// ---------------------------------------------------------------------------
// Support bundle
// ---------------------------------------------------------------------------

fn tail(path: &Path, max: u64) -> Option<Vec<u8>> {
    use std::io::Seek;
    let mut f = std::fs::File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    f.seek(std::io::SeekFrom::Start(len.saturating_sub(max))).ok()?;
    let mut v = Vec::new();
    f.read_to_end(&mut v).ok()?;
    Some(v)
}

/// Collects what support needs to diagnose a gateway into one zip file. It
/// contains no keys, no device identities and no audit contents: only the
/// configuration (which holds no secrets), health, status, counts and the
/// most recent operational log.
pub fn support_bundle(config_path: &Path, out: &Path) -> anyhow::Result<Vec<String>> {
    let cfg = ServerConfig::load(config_path)?;
    let f = std::fs::File::create(out).with_context(|| format!("creating {}", out.display()))?;
    let mut z = zip::ZipWriter::new(f);
    let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    let mut names = Vec::new();
    let mut add = |z: &mut zip::ZipWriter<std::fs::File>, name: &str, data: &[u8]| -> anyhow::Result<()> {
        z.start_file(name, opts)?;
        z.write_all(data)?;
        names.push(name.to_string());
        Ok(())
    };
    add(
        &mut z,
        "README.txt",
        b"Latticeway Gateway support bundle.\r\nContains: configuration (no secrets), health checks, status and counters, \
device counts by state and service, audit chain verification and event counts, and the end of the gateway log.\r\n\
Does NOT contain: private keys, passphrases, device identities, audit record contents or any transferred files.\r\n",
    )?;
    add(
        &mut z,
        "system.json",
        serde_json::to_string_pretty(&json!({
            "product": PRODUCT, "version": VERSION, "os": std::env::consts::OS, "arch": std::env::consts::ARCH,
            "created_ms": zt_core::now_millis(), "config": config_path.display().to_string(),
            "host": std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_default(),
        }))?
        .as_bytes(),
    )?;
    add(&mut z, "config/server.toml", cfg.to_toml()?.as_bytes())?;
    let checks = health(&cfg);
    add(&mut z, "health.json", serde_json::to_string_pretty(&checks)?.as_bytes())?;
    if let Ok(s) = std::fs::read(cfg.resolve(&cfg.server.status_file)) {
        add(&mut z, "status.json", &s)?;
    }
    if let Ok(r) = Registry::open(cfg.resolve(&cfg.server.registry_file)) {
        let now = zt_core::now_millis();
        let list = r.list();
        let mut by_service = std::collections::BTreeMap::<&str, usize>::new();
        for (_, e) in &list {
            for s in &e.services {
                *by_service.entry(s.as_str()).or_default() += 1;
            }
        }
        let summary = json!({
            "devices": list.len(),
            "active": list.iter().filter(|(_, e)| !e.revoked && e.expires_ms > now).count(),
            "revoked": list.iter().filter(|(_, e)| e.revoked).count(),
            "expired": list.iter().filter(|(_, e)| !e.revoked && e.expires_ms <= now).count(),
            "by_service": by_service,
        });
        add(&mut z, "registry-summary.json", serde_json::to_string_pretty(&summary)?.as_bytes())?;
    }
    let log = cfg.resolve(&cfg.server.audit_log);
    let mut audit_summary = serde_json::Map::new();
    for (name, p) in [("audit", log.clone()), ("admin", audit::admin_log_path(&log))] {
        let mut counts = std::collections::BTreeMap::<String, usize>::new();
        if let Ok(text) = std::fs::read_to_string(&p) {
            for line in text.lines() {
                if let Ok(v) = serde_json::from_str::<Value>(line) {
                    *counts.entry(v["event"].as_str().unwrap_or("?").to_string()).or_default() += 1;
                }
            }
        }
        let verified = if p.exists() {
            audit::verify(&p)
                .map(|n| json!(n))
                .unwrap_or_else(|e| json!(format!("BROKEN: {e}")))
        } else {
            json!(0)
        };
        audit_summary.insert(name.into(), json!({"verified_records": verified, "events": counts}));
    }
    add(
        &mut z,
        "audit-summary.json",
        serde_json::to_string_pretty(&audit_summary)?.as_bytes(),
    )?;
    let lp = cfg.resolve(&cfg.ops.log_file);
    if let Some(t) = tail(&lp, 4 << 20) {
        add(&mut z, "logs/gateway.log", &t)?;
    }
    let mut one = lp.as_os_str().to_os_string();
    one.push(".1");
    if let Some(t) = tail(Path::new(&one), 2 << 20) {
        add(&mut z, "logs/gateway.log.1", &t)?;
    }
    z.finish()?;
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gateway() -> (PathBuf, PathBuf) {
        let r: [u8; 6] = zt_core::crypto::random().unwrap();
        let root = std::env::temp_dir().join(format!("zt-ops-{}", hex::encode(r)));
        let rep = crate::setup::init_server(
            &root.join("gw"),
            "gw-ops.example",
            "127.0.0.1:0".parse().unwrap(),
            "gw-ops.example:7443",
            true,
        )
        .unwrap();
        (root, rep.config_path)
    }

    #[test]
    fn log_rotation_keeps_n_files() {
        let (root, _) = gateway();
        let p = root.join("logs").join("gw.log");
        let mut log = RotatingLog::open(p.clone(), 64 * 1024, 2).unwrap();
        let line = vec![b'x'; 1000];
        for _ in 0..300 {
            log.write_all(&line).unwrap();
        }
        log.flush().unwrap();
        assert!(p.exists());
        assert!(root.join("logs").join("gw.log.1").exists());
        assert!(root.join("logs").join("gw.log.2").exists());
        assert!(!root.join("logs").join("gw.log.3").exists(), "only log_keep files are kept");
        assert!(std::fs::metadata(&p).unwrap().len() <= 64 * 1024);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn backup_restore_roundtrip_and_tamper_detection() {
        let (root, cfg_path) = gateway();
        let cfg = ServerConfig::load(&cfg_path).unwrap();
        // some state to carry over
        let reg = Registry::open(cfg.resolve(&cfg.server.registry_file)).unwrap();
        let id = zt_core::identity::IdentityKeyPair::generate().unwrap();
        reg.upsert(crate::registry::ClientEntry {
            name: "teller-01".into(),
            identity: id.public().clone(),
            services: vec![zt_common::enroll::Service::Ztop],
            enrolled_ms: 1,
            expires_ms: u64::MAX,
            revoked: false,
            revoked_reason: None,
            device: None,
        })
        .unwrap();
        std::fs::create_dir_all(cfg.resolve(&cfg.ztop.incoming_dir).join("zt1abc")).unwrap();
        let big: Vec<u8> = (0..3_000_000u32).map(|i| (i % 253) as u8).collect();
        std::fs::write(cfg.resolve(&cfg.ztop.incoming_dir).join("zt1abc").join("big.bin"), &big).unwrap();

        let bk = root.join("gw.lwbackup");
        let pass = b"correct horse battery staple";
        let rep = backup(&cfg_path, &bk, pass, true).unwrap();
        assert!(rep.files >= 6);
        let raw = std::fs::read(&bk).unwrap();
        assert!(!raw.windows(9).any(|w| w == b"teller-01"), "contents are encrypted");

        assert!(restore(&bk, &root.join("wrong"), b"not the passphrase!!").is_err());
        let out = root.join("restored");
        let r = restore(&bk, &out, pass).unwrap();
        assert_eq!(r.gateway, "gw-ops.example");
        let restored = ServerConfig::load(&out.join("server.toml")).unwrap();
        let reg2 = Registry::open(restored.resolve(&restored.server.registry_file)).unwrap();
        assert_eq!(reg2.list().len(), 1);
        assert_eq!(
            std::fs::read(restored.resolve(&restored.ztop.incoming_dir).join("zt1abc").join("big.bin")).unwrap(),
            big
        );
        assert!(restore(&bk, &out, pass).is_err(), "never restores over existing files");

        let mut t = raw.clone();
        let n = t.len();
        t[n / 2] ^= 1;
        std::fs::write(root.join("tampered.lwbackup"), &t).unwrap();
        assert!(restore(&root.join("tampered.lwbackup"), &root.join("t1"), pass).is_err());
        std::fs::write(root.join("short.lwbackup"), &raw[..raw.len() - 100]).unwrap();
        assert!(restore(&root.join("short.lwbackup"), &root.join("t2"), pass).is_err());
        assert!(backup(&cfg_path, &root.join("x"), b"short", false).is_err());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn health_and_support_bundle_have_no_secrets() {
        let (root, cfg_path) = gateway();
        let cfg = ServerConfig::load(&cfg_path).unwrap();
        let checks = health(&cfg);
        assert_eq!(
            checks.iter().find(|c| c.name == "gateway").unwrap().level,
            Level::Critical,
            "not running yet"
        );
        assert_eq!(checks.iter().find(|c| c.name == "tls certificate").unwrap().level, Level::Ok);
        let zipf = root.join("support.zip");
        let names = support_bundle(&cfg_path, &zipf).unwrap();
        assert!(names.contains(&"config/server.toml".to_string()));
        let raw = std::fs::read(&zipf).unwrap();
        let key = std::fs::read_to_string(cfg.resolve(&cfg.server.tls_key)).unwrap();
        let k = key.lines().nth(1).unwrap();
        assert!(!raw.windows(k.len()).any(|w| w == k.as_bytes()), "no TLS key in the bundle");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn migrate_drops_retired_settings() {
        let (root, cfg_path) = gateway();
        let mut text = std::fs::read_to_string(&cfg_path).unwrap();
        text.push_str("\n[zeropath]\nenabled = true\n");
        std::fs::write(&cfg_path, text).unwrap();
        let (retired, bak) = migrate_config(&cfg_path).unwrap();
        assert_eq!(retired.len(), 1);
        assert!(bak.exists());
        assert!(!std::fs::read_to_string(&cfg_path).unwrap().contains("zeropath"));
        let _ = std::fs::remove_dir_all(root);
    }
}
