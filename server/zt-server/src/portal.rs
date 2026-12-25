//! Enrolment portal: the organisation's sign-up website.
//!
//! ```text
//! person (browser)                 gateway portal                     administrator
//! sign up: name, work email  --->  domain allowed? rate limit
//!                                  email a 6-digit code
//! enter code                 --->  verified -> "awaiting approval"
//!                                                                <--- approve (services) / reject
//! status page                <---  approved: client download + one-time enrolment key
//! Latticeway Client: paste key ---> device request (TPM key, signed) checked,
//!                                  capsule issued, key used up
//! ```
//!
//! Nothing is downloadable and no device can enrol before an administrator
//! approves the person. The status token, enrolment key and download
//! tickets are HMAC-SHA-384 tags under a secret only the gateway holds, so
//! the state file stores no usable credential. Codes are stored as tags too.
//! The client pins the portal's certificate by the fingerprint carried in the
//! enrolment key, so enrolment is safe even with a lab certificate.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::{header, Method, Request, Response, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::watch;
use zt_common::enroll::{EnrollmentRequest, Service};
use zt_core::config::{PortalMailConfig, ServerConfig};
use zt_core::identity::{write_private_file, IdentityKeyPair};

use crate::server::ServerState;

// ---------------------------------------------------------------------------
// State (shared by the running portal, the CLI and the console)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Signup {
    pub id: String,
    pub name: String,
    pub email: String,
    #[serde(default)]
    pub department: String,
    pub ip: String,
    pub created_ms: u64,
    /// "verifying", "pending", "approved", "rejected" or "enrolled".
    pub state: String,
    #[serde(default)]
    pub code_tag: String,
    #[serde(default)]
    pub code_expires_ms: u64,
    #[serde(default)]
    pub attempts: u32,
    #[serde(default)]
    pub resends: u32,
    #[serde(default)]
    pub verified_ms: Option<u64>,
    #[serde(default)]
    pub services: Vec<String>,
    #[serde(default)]
    pub decided_by: String,
    #[serde(default)]
    pub decided_ms: Option<u64>,
    #[serde(default)]
    pub reject_reason: String,
    #[serde(default)]
    pub link_expires_ms: u64,
    #[serde(default)]
    pub downloads: u32,
    #[serde(default)]
    pub peer_id: String,
    #[serde(default)]
    pub enrolled_ms: Option<u64>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct PortalState {
    pub version: u32,
    pub signups: Vec<Signup>,
}

fn state_path(cfg: &ServerConfig) -> PathBuf {
    cfg.resolve(&cfg.portal.state_file)
}

fn secret_path(cfg: &ServerConfig) -> PathBuf {
    state_path(cfg).with_file_name("portal.secret")
}

/// A lock file shared by every process that changes the sign-up state.
struct FileLock(PathBuf);

impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn lock(path: &Path) -> anyhow::Result<FileLock> {
    let lp = path.with_extension("lock");
    if let Some(p) = lp.parent() {
        std::fs::create_dir_all(p)?;
    }
    for _ in 0..200 {
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&lp) {
            Ok(_) => return Ok(FileLock(lp)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let stale = std::fs::metadata(&lp)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|age| age > Duration::from_secs(30));
                if stale {
                    let _ = std::fs::remove_file(&lp);
                } else {
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
            Err(e) => return Err(e.into()),
        }
    }
    bail!("the sign-up list is locked by another process ({})", lp.display())
}

pub fn read_state(cfg: &ServerConfig) -> anyhow::Result<PortalState> {
    let p = state_path(cfg);
    match std::fs::read_to_string(&p) {
        Ok(t) => serde_json::from_str(&t).with_context(|| format!("parsing {}", p.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(PortalState::default()),
        Err(e) => Err(e.into()),
    }
}

/// Loads, changes and saves the state under the lock.
pub fn with_state<R>(cfg: &ServerConfig, f: impl FnOnce(&mut PortalState) -> anyhow::Result<R>) -> anyhow::Result<R> {
    let p = state_path(cfg);
    let _l = lock(&p)?;
    let mut s = read_state(cfg)?;
    let r = f(&mut s)?;
    s.version = 1;
    write_private_file(&p, &serde_json::to_vec_pretty(&s)?)?;
    Ok(r)
}

/// The portal's HMAC secret, created on first use.
pub fn secret(cfg: &ServerConfig) -> anyhow::Result<zeroize::Zeroizing<Vec<u8>>> {
    let p = secret_path(cfg);
    if let Ok(b) = std::fs::read(&p) {
        if b.len() == 32 {
            return Ok(zeroize::Zeroizing::new(b));
        }
        bail!("{} is damaged", p.display());
    }
    let s = zt_core::crypto::random::<32>()?;
    write_private_file(&p, &s)?;
    Ok(zeroize::Zeroizing::new(s.to_vec()))
}

fn tag(key: &[u8], parts: &[&str]) -> String {
    let k = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA384, key);
    let mut ctx = aws_lc_rs::hmac::Context::with_key(&k);
    for p in parts {
        ctx.update(&(p.len() as u32).to_be_bytes());
        ctx.update(p.as_bytes());
    }
    hex::encode(&ctx.sign().as_ref()[..16])
}

fn tag_eq(a: &str, b: &str) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(a.as_bytes(), b.as_bytes()).is_ok()
}

/// Status token for the person's browser: `<signup id>.<tag>`.
pub fn status_token(key: &[u8], s: &Signup) -> String {
    format!("{}.{}", s.id, tag(key, &["status", &s.id, &s.email]))
}

/// One-time enrolment key token, rotated by every approval.
pub fn enrol_token(key: &[u8], s: &Signup) -> String {
    let decided = s.decided_ms.unwrap_or(0).to_string();
    format!("{}.{}", s.id, tag(key, &["enrol", &s.id, &decided]))
}

fn split_token(t: &str) -> Option<(&str, &str)> {
    let (id, tg) = t.trim().split_once('.')?;
    (id.len() == 32 && tg.len() == 32).then_some((id, tg))
}

fn find<'a>(st: &'a mut PortalState, id: &str) -> anyhow::Result<&'a mut Signup> {
    st.signups.iter_mut().find(|s| s.id == id).ok_or_else(|| anyhow!("no such sign-up"))
}

// ---------------------------------------------------------------------------
// Administration (CLI and console)
// ---------------------------------------------------------------------------

/// Sign-ups for administrators, newest first.
pub fn list(cfg: &ServerConfig) -> anyhow::Result<Vec<Value>> {
    let st = read_state(cfg)?;
    let now = zt_core::now_millis();
    let mut v: Vec<Value> = st
        .signups
        .iter()
        .map(|s| {
            let state = if s.state == "approved" && s.link_expires_ms <= now {
                "link expired"
            } else if s.state == "verifying" && s.code_expires_ms <= now {
                "unverified"
            } else {
                s.state.as_str()
            };
            json!({"id": s.id, "name": s.name, "email": s.email, "department": s.department, "ip": s.ip,
                   "created_ms": s.created_ms, "verified_ms": s.verified_ms, "state": state, "services": s.services,
                   "decided_by": s.decided_by, "decided_ms": s.decided_ms, "reject_reason": s.reject_reason,
                   "link_expires_ms": s.link_expires_ms, "downloads": s.downloads, "peer_id": s.peer_id,
                   "enrolled_ms": s.enrolled_ms})
        })
        .collect();
    v.sort_by(|a, b| b["created_ms"].as_u64().cmp(&a["created_ms"].as_u64()));
    Ok(v)
}

fn admin_audit(cfg: &ServerConfig, event: &str, data: Value) {
    match crate::audit::AuditLog::open_wait(&crate::audit::admin_log_path(&cfg.resolve(&cfg.server.audit_log))) {
        Ok(a) => a.record(event, data),
        Err(e) => tracing::error!("audit log unavailable: {e:#}"),
    }
}

fn find_by_prefix<'a>(st: &'a mut PortalState, id: &str) -> anyhow::Result<&'a mut Signup> {
    let id = id.trim();
    let n = st
        .signups
        .iter()
        .filter(|s| s.id.starts_with(id) || s.email.eq_ignore_ascii_case(id))
        .count();
    if id.is_empty() || n == 0 {
        bail!("no sign-up matches {id}");
    }
    if n > 1 {
        bail!("{id} matches several sign-ups; give more of the id");
    }
    Ok(st
        .signups
        .iter_mut()
        .find(|s| s.id.starts_with(id) || s.email.eq_ignore_ascii_case(id))
        .expect("counted"))
}

/// Approves a verified sign-up: the person can now download the client and
/// enrol one device. Returns (name, email). Emails the person when mail is set up.
pub async fn approve(cfg: &ServerConfig, id: &str, services: &[Service], by: &str) -> anyhow::Result<(String, String)> {
    if services.is_empty() || services.iter().any(Service::is_retired) {
        bail!("grant at least one of ztop, voquic, messages");
    }
    let svcs: Vec<String> = services.iter().map(|s| s.as_str().to_string()).collect();
    let hours = u64::from(cfg.portal.link_validity_hours);
    let (s, link) = with_state(cfg, |st| {
        let s = find_by_prefix(st, id)?;
        match s.state.as_str() {
            "pending" | "approved" | "rejected" => {}
            "verifying" => bail!("{} has not confirmed their email address yet", s.email),
            "enrolled" => bail!("{} has already enrolled a device; revoke it first to enrol another", s.email),
            other => bail!("cannot approve a sign-up in state {other}"),
        }
        let now = zt_core::now_millis();
        s.state = "approved".into();
        s.services = svcs.clone();
        s.decided_by = by.into();
        s.decided_ms = Some(now);
        s.reject_reason.clear();
        s.link_expires_ms = now + hours * 3_600_000;
        Ok((s.clone(), s.link_expires_ms))
    })?;
    admin_audit(
        cfg,
        "portal_approved",
        json!({"signup": s.id, "name": s.name, "email": s.email, "services": svcs, "by": by, "link_expires_ms": link}),
    );
    let key = secret(cfg)?;
    let url = status_url(cfg, &status_token(&key, &s));
    let body = format!(
        "Hello {},\n\nYour request for Latticeway access at {} was approved.\n\nOpen your sign-up page to download the Latticeway Client and get your one-time enrolment key:\n{}\n\nThe link and key are valid for {} hours and can enrol one computer.\n",
        s.name,
        org(cfg),
        url,
        hours
    );
    if let Err(e) = send_mail(cfg, &s.email, "Your Latticeway access was approved", &body).await {
        tracing::warn!("approval email to {} not sent: {e:#}", s.email);
    }
    Ok((s.name, s.email))
}

pub async fn reject(cfg: &ServerConfig, id: &str, reason: &str, by: &str) -> anyhow::Result<(String, String)> {
    let s = with_state(cfg, |st| {
        let s = find_by_prefix(st, id)?;
        if s.state == "enrolled" {
            bail!("{} has already enrolled; revoke the device instead", s.email);
        }
        s.state = "rejected".into();
        s.decided_by = by.into();
        s.decided_ms = Some(zt_core::now_millis());
        s.reject_reason = reason.trim().chars().take(300).collect();
        s.link_expires_ms = 0;
        Ok(s.clone())
    })?;
    admin_audit(
        cfg,
        "portal_rejected",
        json!({"signup": s.id, "email": s.email, "reason": s.reject_reason, "by": by}),
    );
    let body = format!(
        "Hello {},\n\nYour request for Latticeway access at {} was not approved.{}\n\nContact your IT department if you think this is a mistake.\n",
        s.name,
        org(cfg),
        if s.reject_reason.is_empty() { String::new() } else { format!("\nReason: {}", s.reject_reason) }
    );
    if let Err(e) = send_mail(cfg, &s.email, "Your Latticeway access request", &body).await {
        tracing::warn!("rejection email to {} not sent: {e:#}", s.email);
    }
    Ok((s.name, s.email))
}

/// Removes sign-ups that never confirmed their email or were rejected, after a week.
pub fn prune(cfg: &ServerConfig) -> anyhow::Result<usize> {
    let cutoff = zt_core::now_millis().saturating_sub(7 * 86_400_000);
    with_state(cfg, |st| {
        let before = st.signups.len();
        st.signups
            .retain(|s| !(matches!(s.state.as_str(), "verifying" | "rejected") && s.created_ms < cutoff));
        Ok(before - st.signups.len())
    })
}

fn org(cfg: &ServerConfig) -> String {
    if cfg.portal.organisation.trim().is_empty() {
        cfg.server.name.clone()
    } else {
        cfg.portal.organisation.clone()
    }
}

fn status_url(cfg: &ServerConfig, token: &str) -> String {
    let base = if cfg.portal.public_url.trim().is_empty() {
        format!("https://{}", cfg.portal.listen)
    } else {
        cfg.portal.public_url.trim().trim_end_matches('/').to_string()
    };
    format!("{base}/#s={token}")
}

/// Creates a self-signed certificate for the portal (labs; use a CA certificate in production).
pub fn init_cert(cfg: &ServerConfig, names: &[String]) -> anyhow::Result<String> {
    let (cert, key) = zt_common::tls::generate_self_signed(names)?;
    let cp = cfg.resolve(&cfg.portal.tls_cert);
    if let Some(p) = cp.parent() {
        std::fs::create_dir_all(p)?;
    }
    zt_core::identity::write_atomic(&cp, cert.as_bytes())?;
    write_private_file(&cfg.resolve(&cfg.portal.tls_key), key.as_bytes())?;
    cert_fingerprint(cfg)
}

pub fn cert_fingerprint(cfg: &ServerConfig) -> anyhow::Result<String> {
    let certs = zt_common::tls::load_cert_chain(&cfg.resolve(&cfg.portal.tls_cert))?;
    Ok(zt_common::tls::cert_fingerprint(&certs[0]))
}

// ---------------------------------------------------------------------------
// Email
// ---------------------------------------------------------------------------

fn clean_header(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

/// Sends a plain-text email, or writes it to the outbox in "log" mode.
pub async fn send_mail(cfg: &ServerConfig, to: &str, subject: &str, body: &str) -> anyhow::Result<()> {
    let m = &cfg.portal.mail;
    let to = clean_header(to);
    let subject = clean_header(subject);
    let from = if m.from.trim().is_empty() {
        format!("Latticeway <no-reply@{}>", cfg.server.name)
    } else {
        clean_header(&m.from)
    };
    let date = httpdate::fmt_http_date(std::time::SystemTime::now());
    let msg_id = format!("<{}@{}>", hex::encode(zt_core::crypto::random::<12>()?), cfg.server.name);
    let text = format!(
        "From: {from}\r\nTo: {to}\r\nSubject: {subject}\r\nDate: {date}\r\nMessage-ID: {msg_id}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n{}",
        body.replace("\r\n", "\n").replace('\n', "\r\n")
    );
    match m.mode.as_str() {
        "smtp" => smtp_send(m, &from, &to, &text).await,
        _ => {
            let dir = cfg.resolve(&m.outbox_dir);
            std::fs::create_dir_all(&dir)?;
            let file = dir.join(format!(
                "{}-{}.eml",
                zt_core::now_millis(),
                hex::encode(zt_core::crypto::random::<4>()?)
            ));
            write_private_file(&file, text.as_bytes())?;
            tracing::info!(to = %to, file = %file.display(), "email written to the portal outbox (portal.mail.mode = \"log\")");
            Ok(())
        }
    }
}

fn address_of(from: &str) -> String {
    match (from.find('<'), from.rfind('>')) {
        (Some(a), Some(b)) if a < b => from[a + 1..b].trim().to_string(),
        _ => from.trim().to_string(),
    }
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

async fn reply(r: &mut BufReader<Box<dyn Stream>>) -> anyhow::Result<(u16, String)> {
    let mut text = String::new();
    loop {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(30), r.read_line(&mut line))
            .await
            .context("the mail server did not answer")??;
        if n == 0 || line.len() < 4 {
            bail!("the mail server closed the connection");
        }
        text.push_str(line.trim_end());
        text.push(' ');
        if line.as_bytes()[3] == b' ' {
            let code = line[..3].parse::<u16>().context("malformed mail server reply")?;
            return Ok((code, text));
        }
    }
}

async fn cmd(r: &mut BufReader<Box<dyn Stream>>, line: &str, ok: &[u16]) -> anyhow::Result<String> {
    r.get_mut().write_all(format!("{line}\r\n").as_bytes()).await?;
    r.get_mut().flush().await?;
    let (code, text) = reply(r).await?;
    if !ok.contains(&code) {
        let shown = if line.starts_with("AUTH") { "AUTH" } else { line };
        bail!("mail server refused {shown}: {text}");
    }
    Ok(text)
}

async fn tls_wrap(host: &str, s: Box<dyn Stream>) -> anyhow::Result<Box<dyn Stream>> {
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(c);
    }
    let cfg = rustls::ClientConfig::builder_with_provider(zt_common::tls::provider(false))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.to_string()).context("mail server name")?;
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, s).await?;
    Ok(Box::new(tls))
}

async fn smtp_send(m: &PortalMailConfig, from: &str, to: &str, text: &str) -> anyhow::Result<()> {
    let host = m.smtp_host.trim();
    let tcp = tokio::time::timeout(Duration::from_secs(20), tokio::net::TcpStream::connect((host, m.smtp_port)))
        .await
        .context("connecting to the mail server timed out")??;
    let mut s: Box<dyn Stream> = Box::new(tcp);
    if m.smtp_security == "tls" {
        s = tls_wrap(host, s).await?;
    }
    let mut r = BufReader::new(s);
    let (code, text0) = reply(&mut r).await?;
    if code != 220 {
        bail!("mail server greeting: {text0}");
    }
    let me = "latticeway-gateway";
    cmd(&mut r, &format!("EHLO {me}"), &[250]).await?;
    if m.smtp_security == "starttls" {
        cmd(&mut r, "STARTTLS", &[220]).await?;
        let inner = r.into_inner();
        r = BufReader::new(tls_wrap(host, inner).await?);
        cmd(&mut r, &format!("EHLO {me}"), &[250]).await?;
    }
    if !m.smtp_user.trim().is_empty() {
        if m.smtp_security == "none" {
            bail!("refusing to send the SMTP password without TLS");
        }
        let pw = std::env::var(&m.smtp_password_env)
            .with_context(|| format!("the SMTP password variable {} is not set", m.smtp_password_env))?;
        use base64::Engine;
        let creds = base64::engine::general_purpose::STANDARD.encode(format!("\0{}\0{}", m.smtp_user.trim(), pw));
        cmd(&mut r, &format!("AUTH PLAIN {creds}"), &[235]).await?;
    }
    cmd(&mut r, &format!("MAIL FROM:<{}>", address_of(from)), &[250]).await?;
    cmd(&mut r, &format!("RCPT TO:<{}>", address_of(to)), &[250, 251]).await?;
    cmd(&mut r, "DATA", &[354]).await?;
    let mut data = String::with_capacity(text.len() + 16);
    for line in text.split("\r\n") {
        if line.starts_with('.') {
            data.push('.');
        }
        data.push_str(line);
        data.push_str("\r\n");
    }
    data.push_str(".\r\n");
    r.get_mut().write_all(data.as_bytes()).await?;
    r.get_mut().flush().await?;
    let (code, t) = reply(&mut r).await?;
    if code != 250 {
        bail!("mail server refused the message: {t}");
    }
    let _ = cmd(&mut r, "QUIT", &[221]).await;
    Ok(())
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

fn valid_name(n: &str) -> bool {
    let n = n.trim();
    (2..=100).contains(&n.chars().count()) && !n.chars().any(|c| c.is_control() || "<>\"\\".contains(c))
}

/// Accepts `local@domain` at one of the allowed domains (".example.com" also allows subdomains).
pub fn email_allowed(email: &str, allowed: &[String]) -> bool {
    let email = email.trim();
    let Some((local, domain)) = email.rsplit_once('@') else {
        return false;
    };
    if local.is_empty()
        || local.len() > 64
        || email.len() > 254
        || !local.chars().all(|c| c.is_ascii_alphanumeric() || "._%+-'".contains(c))
        || zt_core::hostname::validate_hostname(domain).is_err()
    {
        return false;
    }
    let domain = domain.to_ascii_lowercase();
    allowed.iter().map(|a| a.trim().to_ascii_lowercase()).any(|a| {
        if let Some(sfx) = a.strip_prefix('.') {
            domain == sfx || domain.ends_with(&format!(".{sfx}"))
        } else {
            !a.is_empty() && domain == a
        }
    })
}

fn six_digits() -> anyhow::Result<String> {
    loop {
        let r = u32::from_be_bytes(zt_core::crypto::random::<4>()?);
        if r < 4_294_000_000 {
            return Ok(format!("{:06}", r % 1_000_000));
        }
    }
}

// ---------------------------------------------------------------------------
// Web server
// ---------------------------------------------------------------------------

const INDEX: &str = include_str!("../portal/index.html");
const APP_JS: &str = include_str!("../portal/app.js");
const APP_CSS: &str = include_str!("../portal/app.css");

struct Portal {
    st: Arc<ServerState>,
    key: zeroize::Zeroizing<Vec<u8>>,
    fingerprint: String,
    /// Recent requests per source address and purpose, for rate limits.
    hits: parking_lot::Mutex<HashMap<(IpAddr, &'static str), Vec<u64>>>,
}

impl Portal {
    fn cfg(&self) -> &ServerConfig {
        &self.st.cfg
    }

    /// Allows `max` events per `window_ms` per address and purpose.
    fn allow(&self, ip: IpAddr, what: &'static str, max: usize, window_ms: u64) -> bool {
        let now = zt_core::now_millis();
        let mut h = self.hits.lock();
        if h.len() > 50_000 {
            h.retain(|_, v| v.last().is_some_and(|t| t + 3_600_000 > now));
        }
        let v = h.entry((ip, what)).or_default();
        v.retain(|t| t + window_ms > now);
        if v.len() >= max {
            return false;
        }
        v.push(now);
        true
    }
}

type Resp = Response<Full<Bytes>>;

fn respond(code: StatusCode, ctype: &str, body: impl Into<Bytes>) -> Resp {
    let mut r = Response::new(Full::new(body.into()));
    *r.status_mut() = code;
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_str(ctype).unwrap_or(header::HeaderValue::from_static("text/plain")),
    );
    h.insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
    h.insert("x-content-type-options", header::HeaderValue::from_static("nosniff"));
    h.insert("referrer-policy", header::HeaderValue::from_static("no-referrer"));
    h.insert("x-frame-options", header::HeaderValue::from_static("DENY"));
    h.insert(
        "content-security-policy",
        header::HeaderValue::from_static(
            "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        ),
    );
    h.insert("strict-transport-security", header::HeaderValue::from_static("max-age=31536000"));
    r
}

fn api_ok(v: Value) -> Resp {
    respond(StatusCode::OK, "application/json", v.to_string())
}

fn api_err(code: StatusCode, msg: &str) -> Resp {
    respond(code, "application/json", json!({"error": msg}).to_string())
}

/// Runs the portal until shutdown.
pub async fn serve(st: Arc<ServerState>, mut shutdown: watch::Receiver<bool>) {
    let cfg = &st.cfg;
    let run = async {
        let addr = cfg.portal.listen_addr()?;
        let tls = zt_common::tls::web_server_config(&cfg.resolve(&cfg.portal.tls_cert), &cfg.resolve(&cfg.portal.tls_key))
            .context("loading the portal certificate (create a lab one with `lwgateway portal init-cert`)")?;
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding TCP {addr}"))?;
        let portal = Arc::new(Portal {
            st: st.clone(),
            key: secret(cfg)?,
            fingerprint: cert_fingerprint(cfg)?,
            hits: parking_lot::Mutex::new(HashMap::new()),
        });
        Ok::<_, anyhow::Error>((listener, tokio_rustls::TlsAcceptor::from(Arc::new(tls)), portal))
    };
    let (listener, acceptor, portal) = match run.await {
        Ok(x) => x,
        Err(e) => {
            tracing::error!("enrolment portal not started: {e:#}");
            return;
        }
    };
    tracing::info!(listen = %cfg.portal.listen, fingerprint = %portal.fingerprint, "enrolment portal ready");
    let permits = Arc::new(tokio::sync::Semaphore::new(256));
    loop {
        let accepted = tokio::select! {
            a = listener.accept() => a,
            _ = shutdown.changed() => return,
        };
        let Ok((tcp, remote)) = accepted else { continue };
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            continue;
        };
        let (acceptor, portal) = (acceptor.clone(), portal.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(tls)) = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await else {
                return;
            };
            let svc = hyper::service::service_fn(move |req| {
                let portal = portal.clone();
                async move { Ok::<_, Infallible>(route(&portal, remote, req).await) }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10))
                .serve_connection(hyper_util::rt::TokioIo::new(tls), svc)
                .await;
        });
    }
}

async fn body_json(req: Request<Incoming>) -> Result<Value, Resp> {
    let ctype_ok = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/json"));
    if !ctype_ok {
        return Err(api_err(StatusCode::UNSUPPORTED_MEDIA_TYPE, "send JSON"));
    }
    let bytes = Limited::new(req.into_body(), 64 * 1024)
        .collect()
        .await
        .map_err(|_| api_err(StatusCode::PAYLOAD_TOO_LARGE, "request too large"))?
        .to_bytes();
    serde_json::from_slice(&bytes).map_err(|_| api_err(StatusCode::BAD_REQUEST, "malformed JSON"))
}

async fn route(p: &Arc<Portal>, remote: SocketAddr, req: Request<Incoming>) -> Resp {
    let ip = remote.ip();
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    match (method, path.as_str()) {
        (Method::GET, "/") | (Method::GET, "/index.html") => respond(StatusCode::OK, "text/html; charset=utf-8", INDEX),
        (Method::GET, "/app.js") => respond(StatusCode::OK, "text/javascript; charset=utf-8", APP_JS),
        (Method::GET, "/app.css") => respond(StatusCode::OK, "text/css; charset=utf-8", APP_CSS),
        (Method::GET, "/api/info") => api_ok(json!({
            "organisation": org(p.cfg()),
            "domains": p.cfg().portal.allowed_email_domains,
            "installer": p.cfg().resolve(&p.cfg().portal.installer).is_file(),
        })),
        (Method::GET, d) if d.starts_with("/download/") => download(p, ip, &d["/download/".len()..]).await,
        (Method::POST, api) => {
            let body = match body_json(req).await {
                Ok(b) => b,
                Err(r) => return r,
            };
            let r = match api {
                "/api/signup" => signup(p, ip, &body).await,
                "/api/verify" => verify(p, ip, &body).await,
                "/api/resend" => resend(p, ip, &body).await,
                "/api/status" => status(p, ip, &body).await,
                "/api/download-ticket" => ticket(p, ip, &body).await,
                "/api/enrol" => enrol(p, ip, &body).await,
                _ => Err((StatusCode::NOT_FOUND, "not found".into())),
            };
            match r {
                Ok(v) => api_ok(v),
                Err((code, msg)) => api_err(code, &msg),
            }
        }
        (Method::GET, _) => respond(StatusCode::NOT_FOUND, "text/plain", "not found\n"),
        _ => respond(StatusCode::METHOD_NOT_ALLOWED, "text/plain", "method not allowed\n"),
    }
}

type ApiResult = Result<Value, (StatusCode, String)>;

fn bad(msg: &str) -> (StatusCode, String) {
    (StatusCode::BAD_REQUEST, msg.into())
}

fn busy() -> (StatusCode, String) {
    (StatusCode::TOO_MANY_REQUESTS, "too many attempts; try again later".into())
}

fn internal(e: anyhow::Error) -> (StatusCode, String) {
    tracing::error!("portal: {e:#}");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "the portal could not complete this request".into(),
    )
}

/// Runs a state change on a blocking thread (the state file is locked across processes).
async fn state_op<R: Send + 'static>(
    cfg: &ServerConfig,
    f: impl FnOnce(&mut PortalState) -> anyhow::Result<R> + Send + 'static,
) -> anyhow::Result<R> {
    let cfg = cfg.clone();
    tokio::task::spawn_blocking(move || with_state(&cfg, f)).await?
}

/// A failure the person should see, as opposed to an internal error.
#[derive(Debug)]
struct Shown(StatusCode, String);
impl std::fmt::Display for Shown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.1)
    }
}
impl std::error::Error for Shown {}

fn shown(code: StatusCode, msg: &str) -> anyhow::Error {
    Shown(code, msg.into()).into()
}

fn map_err(e: anyhow::Error) -> (StatusCode, String) {
    match e.downcast::<Shown>() {
        Ok(Shown(c, m)) => (c, m),
        Err(e) => internal(e),
    }
}

async fn signup(p: &Arc<Portal>, ip: IpAddr, b: &Value) -> ApiResult {
    let cfg = p.cfg();
    let name = b["name"].as_str().unwrap_or("").trim().to_string();
    let email = b["email"].as_str().unwrap_or("").trim().to_ascii_lowercase();
    let department: String = b["department"].as_str().unwrap_or("").trim().chars().take(100).collect();
    if !valid_name(&name) {
        return Err(bad("enter your full name"));
    }
    if !email_allowed(&email, &cfg.portal.allowed_email_domains) {
        return Err(bad("use your work email address"));
    }
    if department.chars().any(char::is_control) {
        return Err(bad("invalid department"));
    }
    if !p.allow(ip, "signup", cfg.portal.max_signups_per_hour_per_ip as usize, 3_600_000) {
        return Err(busy());
    }
    let code = six_digits().map_err(internal)?;
    let id = hex::encode(zt_core::crypto::random::<16>().map_err(|e| internal(e.into()))?);
    let key = p.key.clone();
    let ttl = u64::from(cfg.portal.code_ttl_mins) * 60_000;
    let (id2, email2, code2) = (id.clone(), email.clone(), code.clone());
    let s = state_op(cfg, move |st| {
        let open = st
            .signups
            .iter()
            .filter(|s| matches!(s.state.as_str(), "verifying" | "pending"))
            .count();
        if open >= 2000 {
            return Err(shown(StatusCode::SERVICE_UNAVAILABLE, "too many open requests; contact IT"));
        }
        if st
            .signups
            .iter()
            .any(|s| s.email == email2 && matches!(s.state.as_str(), "pending" | "approved"))
        {
            return Err(shown(
                StatusCode::CONFLICT,
                "a request for this email address is already open; use the link from your email or contact IT",
            ));
        }
        // An unconfirmed earlier attempt is replaced.
        st.signups.retain(|s| !(s.email == email2 && s.state == "verifying"));
        let now = zt_core::now_millis();
        let s = Signup {
            id: id2.clone(),
            name,
            email: email2,
            department,
            ip: ip.to_string(),
            created_ms: now,
            state: "verifying".into(),
            code_tag: tag(&key, &["code", &id2, &code2]),
            code_expires_ms: now + ttl,
            attempts: 0,
            resends: 0,
            verified_ms: None,
            services: Vec::new(),
            decided_by: String::new(),
            decided_ms: None,
            reject_reason: String::new(),
            link_expires_ms: 0,
            downloads: 0,
            peer_id: String::new(),
            enrolled_ms: None,
        };
        st.signups.push(s.clone());
        Ok(s)
    })
    .await
    .map_err(map_err)?;
    p.st.audit.record(
        "portal_signup",
        json!({"signup": s.id, "name": s.name, "email": s.email, "department": s.department, "remote": ip.to_string()}),
    );
    mail_code(p, &s, &code).await;
    Ok(json!({"token": status_token(&p.key, &s), "email": s.email, "code_minutes": cfg.portal.code_ttl_mins}))
}

async fn mail_code(p: &Portal, s: &Signup, code: &str) {
    let body = format!(
        "Hello {},\n\nYour verification code for Latticeway access at {} is:\n\n    {code}\n\nIt is valid for {} minutes. If you did not request access, ignore this email.\n",
        s.name,
        org(p.cfg()),
        p.cfg().portal.code_ttl_mins
    );
    if let Err(e) = send_mail(p.cfg(), &s.email, "Your Latticeway verification code", &body).await {
        tracing::error!("verification email to {} failed: {e:#}", s.email);
    }
}

/// Resolves a status token to its sign-up id.
fn token_id(p: &Portal, b: &Value) -> Result<String, (StatusCode, String)> {
    let t = b["token"].as_str().unwrap_or("");
    let (id, _) = split_token(t).ok_or_else(|| bad("invalid link"))?;
    let st = read_state(p.cfg()).map_err(internal)?;
    let s = st
        .signups
        .iter()
        .find(|s| s.id == id)
        .ok_or_else(|| bad("this request no longer exists"))?;
    if !tag_eq(&status_token(&p.key, s), t.trim()) {
        return Err(bad("invalid link"));
    }
    Ok(id.to_string())
}

async fn verify(p: &Arc<Portal>, ip: IpAddr, b: &Value) -> ApiResult {
    if !p.allow(ip, "verify", 30, 600_000) {
        return Err(busy());
    }
    let id = token_id(p, b)?;
    let code = b["code"].as_str().unwrap_or("").trim().to_string();
    let key = p.key.clone();
    let max = p.cfg().portal.max_code_attempts;
    let res = state_op(p.cfg(), move |st| {
        let s = find(st, &id)?;
        if s.state != "verifying" {
            return Ok((s.clone(), true));
        }
        if s.code_expires_ms <= zt_core::now_millis() {
            return Err(shown(StatusCode::GONE, "the code has expired; ask for a new one"));
        }
        if s.attempts >= max {
            return Err(shown(StatusCode::TOO_MANY_REQUESTS, "too many wrong codes; ask for a new one"));
        }
        if code.len() == 6 && tag_eq(&tag(&key, &["code", &s.id, &code]), &s.code_tag) {
            s.state = "pending".into();
            s.verified_ms = Some(zt_core::now_millis());
            s.code_tag.clear();
            Ok((s.clone(), true))
        } else {
            s.attempts += 1;
            Ok((s.clone(), false))
        }
    })
    .await
    .map_err(map_err)?;
    let (s, ok) = res;
    if !ok {
        p.st.audit.record(
            "portal_code_failed",
            json!({"signup": s.id, "email": s.email, "remote": ip.to_string(), "attempts": s.attempts}),
        );
        return Err(bad("that code is not right"));
    }
    if s.verified_ms.is_some_and(|t| t + 5_000 > zt_core::now_millis()) {
        p.st.audit
            .record("portal_verified", json!({"signup": s.id, "name": s.name, "email": s.email}));
    }
    Ok(json!({"state": s.state}))
}

async fn resend(p: &Arc<Portal>, ip: IpAddr, b: &Value) -> ApiResult {
    if !p.allow(ip, "resend", 5, 3_600_000) {
        return Err(busy());
    }
    let id = token_id(p, b)?;
    let code = six_digits().map_err(internal)?;
    let key = p.key.clone();
    let ttl = u64::from(p.cfg().portal.code_ttl_mins) * 60_000;
    let c2 = code.clone();
    let s = state_op(p.cfg(), move |st| {
        let s = find(st, &id)?;
        if s.state != "verifying" {
            return Err(shown(StatusCode::CONFLICT, "your email address is already confirmed"));
        }
        if s.resends >= 3 {
            return Err(shown(StatusCode::TOO_MANY_REQUESTS, "too many codes sent; start again later"));
        }
        s.resends += 1;
        s.attempts = 0;
        s.code_tag = tag(&key, &["code", &s.id, &c2]);
        s.code_expires_ms = zt_core::now_millis() + ttl;
        Ok(s.clone())
    })
    .await
    .map_err(map_err)?;
    mail_code(p, &s, &code).await;
    Ok(json!({"sent": true}))
}

fn mask(email: &str) -> String {
    match email.split_once('@') {
        Some((l, d)) => format!("{}***@{d}", l.chars().next().unwrap_or('*')),
        None => "***".into(),
    }
}

async fn status(p: &Arc<Portal>, ip: IpAddr, b: &Value) -> ApiResult {
    if !p.allow(ip, "status", 120, 600_000) {
        return Err(busy());
    }
    let id = token_id(p, b)?;
    let st = read_state(p.cfg()).map_err(internal)?;
    let s = st
        .signups
        .iter()
        .find(|s| s.id == id)
        .ok_or_else(|| bad("this request no longer exists"))?;
    let now = zt_core::now_millis();
    let mut v = json!({"state": s.state, "name": s.name, "email": mask(&s.email), "organisation": org(p.cfg())});
    match s.state.as_str() {
        "verifying" if s.code_expires_ms <= now => v["state"] = json!("code expired"),
        "approved" if s.link_expires_ms <= now => v["state"] = json!("link expired"),
        "approved" => {
            v["services"] = json!(s.services);
            v["link_expires_ms"] = json!(s.link_expires_ms);
            v["enrol_token"] = json!(enrol_token(&p.key, s));
            v["portal_cert_sha256"] = json!(p.fingerprint);
            v["installer"] = json!(p.cfg().resolve(&p.cfg().portal.installer).is_file());
        }
        "rejected" => v["reason"] = json!(s.reject_reason),
        "enrolled" => v["enrolled_ms"] = json!(s.enrolled_ms),
        _ => {}
    }
    Ok(v)
}

async fn ticket(p: &Arc<Portal>, ip: IpAddr, b: &Value) -> ApiResult {
    if !p.allow(ip, "ticket", 20, 3_600_000) {
        return Err(busy());
    }
    let id = token_id(p, b)?;
    let st = read_state(p.cfg()).map_err(internal)?;
    let s = st
        .signups
        .iter()
        .find(|s| s.id == id)
        .ok_or_else(|| bad("this request no longer exists"))?;
    if s.state != "approved" || s.link_expires_ms <= zt_core::now_millis() {
        return Err((
            StatusCode::FORBIDDEN,
            "the download is available once your request is approved".into(),
        ));
    }
    let exp = (zt_core::now_millis() + 300_000).to_string();
    let t = format!("{}.{exp}.{}", s.id, tag(&p.key, &["download", &s.id, &exp]));
    Ok(json!({"url": format!("/download/{t}")}))
}

async fn download(p: &Arc<Portal>, ip: IpAddr, t: &str) -> Resp {
    let parts: Vec<&str> = t.split('.').collect();
    let [id, exp, tg] = parts.as_slice() else {
        return respond(StatusCode::NOT_FOUND, "text/plain", "not found\n");
    };
    let fresh = exp.parse::<u64>().is_ok_and(|e| e > zt_core::now_millis());
    if !fresh || !tag_eq(&tag(&p.key, &["download", id, exp]), tg) {
        return respond(
            StatusCode::FORBIDDEN,
            "text/plain",
            "this download link has expired; open your sign-up page again\n",
        );
    }
    let id2 = id.to_string();
    let counted = state_op(p.cfg(), move |st| {
        let s = find(st, &id2)?;
        if s.state != "approved" {
            bail!("not approved");
        }
        s.downloads += 1;
        Ok(s.clone())
    })
    .await;
    let Ok(s) = counted else {
        return respond(StatusCode::FORBIDDEN, "text/plain", "not available\n");
    };
    let path = p.cfg().resolve(&p.cfg().portal.installer);
    match tokio::fs::read(&path).await {
        Ok(bytes) => {
            p.st.audit.record(
                "portal_download",
                json!({"signup": s.id, "email": s.email, "remote": ip.to_string(), "bytes": bytes.len()}),
            );
            let mut r = respond(StatusCode::OK, "application/octet-stream", bytes);
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("Latticeway-Client-setup.exe");
            if let Ok(v) = header::HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
                r.headers_mut().insert(header::CONTENT_DISPOSITION, v);
            }
            r
        }
        Err(e) => {
            tracing::error!("portal installer {} unavailable: {e}", path.display());
            respond(StatusCode::NOT_FOUND, "text/plain", "the installer is not available; contact IT\n")
        }
    }
}

async fn enrol(p: &Arc<Portal>, ip: IpAddr, b: &Value) -> ApiResult {
    if !p.allow(ip, "enrol", 20, 3_600_000) {
        return Err(busy());
    }
    let t = b["key"].as_str().unwrap_or("").trim().to_string();
    let (id, _) = split_token(&t).ok_or_else(|| bad("invalid enrolment key"))?;
    let id = id.to_string();
    let req: EnrollmentRequest = serde_json::from_value(b["request"].clone()).map_err(|_| bad("malformed enrolment request"))?;
    let peer = req.verify().map_err(|e| bad(&format!("enrolment request invalid: {e}")))?;
    let cfg = p.cfg().clone();
    crate::setup::check_device_policy(&cfg, &req).map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;

    // Claim the key first, so it can be used only once even under concurrent requests.
    let key = p.key.clone();
    let peer_s = peer.to_string();
    let claimed = state_op(&cfg, move |st| {
        let s = find(st, &id)?;
        if !tag_eq(&enrol_token(&key, s), &t) {
            return Err(shown(StatusCode::FORBIDDEN, "invalid enrolment key"));
        }
        match s.state.as_str() {
            "approved" if s.link_expires_ms > zt_core::now_millis() => {}
            "approved" => {
                return Err(shown(
                    StatusCode::GONE,
                    "this enrolment key has expired; ask IT to approve you again",
                ))
            }
            "enrolled" => return Err(shown(StatusCode::GONE, "this enrolment key has already been used")),
            _ => return Err(shown(StatusCode::FORBIDDEN, "this request is not approved")),
        }
        s.state = "enrolled".into();
        s.peer_id = peer_s;
        s.enrolled_ms = Some(zt_core::now_millis());
        Ok(s.clone())
    })
    .await
    .map_err(map_err)?;
    let services: Vec<Service> = claimed.services.iter().filter_map(|x| Service::parse(x).ok()).collect();
    let issued = {
        let (cfg, id, req) = (cfg.clone(), p.st.identity.clone(), req.clone());
        match tokio::task::spawn_blocking(move || issue(&cfg, &id, &req, &services)).await {
            Ok(r) => r,
            Err(e) => Err(anyhow!(e)),
        }
    };
    match issued {
        Ok(cap) => {
            p.st.audit.record(
                "portal_enrolled",
                json!({"signup": claimed.id, "email": claimed.email, "peer_id": peer.to_string(), "remote": ip.to_string(),
                       "device_key": req.device.as_ref().map(|d| d.kind.as_str()).unwrap_or("none"),
                       "device_sha256": req.device.as_ref().map(|d| d.fingerprint())}),
            );
            Ok(json!({"capsule": cap, "name": claimed.name}))
        }
        Err(e) => {
            // Give the key back so the person can try again.
            let id = claimed.id.clone();
            let _ = state_op(&cfg, move |st| {
                let s = find(st, &id)?;
                s.state = "approved".into();
                s.peer_id.clear();
                s.enrolled_ms = None;
                Ok(())
            })
            .await;
            p.st.audit.record(
                "portal_enrol_refused",
                json!({"signup": claimed.id, "email": claimed.email, "reason": e.to_string()}),
            );
            Err((StatusCode::FORBIDDEN, e.to_string()))
        }
    }
}

/// Approves the device request under the sign-up's identity and services.
fn issue(
    cfg: &ServerConfig,
    gw: &IdentityKeyPair,
    req: &EnrollmentRequest,
    services: &[Service],
) -> anyhow::Result<zt_common::enroll::Capsule> {
    let (_, cap) = crate::setup::approve_request(cfg, gw, req, services, "enrolment portal")?;
    Ok(cap)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn work_email_domains() {
        let allowed = vec!["example.com".to_string(), ".dept.example".to_string()];
        assert!(email_allowed("a.b@example.com", &allowed));
        assert!(email_allowed("A@EXAMPLE.COM", &allowed));
        assert!(!email_allowed("a@sub.example.com", &allowed));
        assert!(email_allowed("x@team.dept.example", &allowed));
        assert!(email_allowed("x@dept.example", &allowed));
        assert!(!email_allowed("x@evilgov.example", &allowed));
        assert!(!email_allowed("x@example.com.evil", &allowed));
        assert!(!email_allowed("a b@example.com", &allowed));
        assert!(!email_allowed("@example.com", &allowed));
        assert!(!email_allowed("a@example.com\r\nBcc: x@y", &allowed));
    }

    #[test]
    fn tokens_are_bound_to_the_secret_and_approval() {
        let mut s = Signup {
            id: "ab".repeat(16),
            name: "A".into(),
            email: "a@example.com".into(),
            department: String::new(),
            ip: String::new(),
            created_ms: 0,
            state: "approved".into(),
            code_tag: String::new(),
            code_expires_ms: 0,
            attempts: 0,
            resends: 0,
            verified_ms: None,
            services: vec![],
            decided_by: String::new(),
            decided_ms: Some(1),
            reject_reason: String::new(),
            link_expires_ms: 0,
            downloads: 0,
            peer_id: String::new(),
            enrolled_ms: None,
        };
        let k1 = [1u8; 32];
        let t = enrol_token(&k1, &s);
        assert!(split_token(&t).is_some());
        assert_ne!(t, enrol_token(&[2u8; 32], &s));
        s.decided_ms = Some(2);
        assert_ne!(t, enrol_token(&k1, &s), "a new approval rotates the key");
        assert_ne!(status_token(&k1, &s), enrol_token(&k1, &s));
        let c = six_digits().unwrap();
        assert!(c.len() == 6 && c.bytes().all(|b| b.is_ascii_digit()));
        assert_eq!(mask("alice@example.com"), "a***@example.com");
    }
}
