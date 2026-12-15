//! Device-addressed messaging on the gateway.
//!
//! ```text
//! device                                   gateway
//! ServiceOpen(Messages) ------------------>
//! hello {mailbox key}  ------------------->  verify (identity signature), store
//!                      <-------------------  hello_ok, then everything waiting:
//!                      <-------------------  notice {signed by the gateway}
//!                      <-------------------  message {envelope, sender identity}
//!                      <-------------------  receipt {signed by the recipient}
//! got {id}             ------------------->  delivered: drop from the queue
//! send {envelope}      ------------------->  policy, sender signature, quota
//!                      <-------------------  sent {online}; pushed to the recipient now or on connect
//! receipt {read}       ------------------->  forwarded to the sender
//! ack_notice {id}      ------------------->  recorded (the user confirmed reading it)
//! keys / dir           <------------------>  recipient identity + mailbox key / people list
//! ```
//!
//! The gateway stores user messages only as ciphertext and checks only who
//! sent them to whom; it cannot read or alter them. Everything waits in
//! `messages/store.json` until the addressed device has acknowledged it.
//! Administrators create notices with `lwgateway notify` or the Gateway
//! Console; those tools sign the notice with the gateway identity and drop
//! it into `messages/outbox/`, which the running gateway imports.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::mpsc;
use zt_common::enroll::Service;
use zt_common::message::{Envelope, MailboxKey, Notice, Receipt};
use zt_core::codec::Writer;
use zt_core::config::ServerConfig;
use zt_core::identity::{write_private_file, IdentityKeyPair, PeerId, PublicIdentity};
use zt_core::opcode::Opcode;
use zt_sgcp::Session;
use zt_ztsl::{Received, SecureReceiver, SecureSender};

use crate::server::ServerState;

type Tx = SecureSender<quinn::SendStream>;
type Rx = SecureReceiver<quinn::RecvStream>;

pub fn encode_identity(id: &PublicIdentity) -> String {
    let mut w = Writer::new();
    id.encode(&mut w);
    B64.encode(w.finish())
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Delivery {
    #[serde(default)]
    pub delivered_ms: Option<u64>,
    #[serde(default)]
    pub acknowledged_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoticeRecord {
    pub notice: Notice,
    /// Every addressed device and how far delivery got.
    pub targets: BTreeMap<PeerId, Delivery>,
}

/// Metadata of a user message (never its content), for receipts and status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SentRecord {
    pub from: PeerId,
    pub to: PeerId,
    pub created_ms: u64,
    pub queued_ms: u64,
    #[serde(default)]
    pub delivered_ms: Option<u64>,
    #[serde(default)]
    pub read_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Queued {
    Message { env: Envelope },
    Receipt { receipt: Receipt, to: PeerId },
}

impl Queued {
    fn to(&self) -> &PeerId {
        match self {
            Queued::Message { env } => &env.to,
            Queued::Receipt { to, .. } => to,
        }
    }
    fn id(&self) -> String {
        match self {
            Queued::Message { env } => env.id.clone(),
            Queued::Receipt { receipt, .. } => format!("{}:{}", receipt.id, receipt.state),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueEntry {
    pub queued_ms: u64,
    pub item: Queued,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct StoreFile {
    pub version: u32,
    #[serde(default)]
    pub mailboxes: BTreeMap<PeerId, MailboxKey>,
    #[serde(default)]
    pub notices: Vec<NoticeRecord>,
    #[serde(default)]
    pub queue: Vec<QueueEntry>,
    #[serde(default)]
    pub sent: BTreeMap<String, SentRecord>,
}

pub fn store_path(cfg: &ServerConfig) -> PathBuf {
    cfg.resolve(&cfg.messages.store_dir).join("store.json")
}

pub fn outbox_dir(cfg: &ServerConfig) -> PathBuf {
    cfg.resolve(&cfg.messages.store_dir).join("outbox")
}

/// Reads the store as last written by the gateway (for the CLI and console).
pub fn read_store(cfg: &ServerConfig) -> anyhow::Result<StoreFile> {
    let p = store_path(cfg);
    if !p.exists() {
        return Ok(StoreFile::default());
    }
    let text = std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
    serde_json::from_str(&text).with_context(|| format!("parsing {}", p.display()))
}

#[derive(Debug)]
pub struct Store {
    path: PathBuf,
    data: Mutex<StoreFile>,
}

impl Store {
    pub fn open(cfg: &ServerConfig) -> anyhow::Result<Self> {
        let path = store_path(cfg);
        let data = read_store(cfg)?;
        let s = Self {
            path,
            data: Mutex::new(data),
        };
        s.expire(cfg.messages.retention_days);
        Ok(s)
    }

    fn save(&self, d: &StoreFile) {
        match serde_json::to_vec_pretty(d) {
            Ok(b) => {
                if let Err(e) = write_private_file(&self.path, &b) {
                    tracing::error!("cannot write the message store {}: {e}", self.path.display());
                }
            }
            Err(e) => tracing::error!("message store serialisation failed: {e}"),
        }
    }

    fn update<R>(&self, f: impl FnOnce(&mut StoreFile) -> R) -> R {
        let mut d = self.data.lock();
        let r = f(&mut d);
        d.version = 1;
        self.save(&d);
        r
    }

    /// Drops what is older than the retention period.
    pub fn expire(&self, retention_days: u32) {
        let cutoff = zt_core::now_millis().saturating_sub(u64::from(retention_days) * 86_400_000);
        let mut d = self.data.lock();
        let before = (d.queue.len(), d.notices.len(), d.sent.len());
        d.queue.retain(|q| q.queued_ms >= cutoff);
        d.notices.retain(|n| n.notice.created_ms >= cutoff);
        d.sent.retain(|_, r| r.queued_ms >= cutoff);
        if before != (d.queue.len(), d.notices.len(), d.sent.len()) {
            self.save(&d);
        }
    }

    pub fn snapshot(&self) -> StoreFile {
        self.data.lock().clone()
    }
}

// ---------------------------------------------------------------------------
// Notices: created by administrators, imported by the running gateway
// ---------------------------------------------------------------------------

/// A signed notice and who it is for, as dropped into the outbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboxNotice {
    pub notice: Notice,
    pub targets: Vec<PeerId>,
}

/// Signs a notice and queues it for delivery. `to` is empty for every
/// active device, or a list of peer ids or device names.
#[allow(clippy::too_many_arguments)]
pub fn create_notice(
    cfg: &ServerConfig,
    gateway: &IdentityKeyPair,
    from: &str,
    title: &str,
    body: &str,
    severity: &str,
    require_ack: bool,
    to: &[String],
) -> anyhow::Result<(Notice, usize)> {
    let registry = crate::registry::Registry::open(cfg.resolve(&cfg.server.registry_file))?;
    let now = zt_core::now_millis();
    let active: Vec<(PeerId, String)> = registry
        .list()
        .into_iter()
        .filter(|(_, e)| !e.revoked && e.expires_ms > now)
        .map(|(id, e)| (id, e.name))
        .collect();
    let targets: Vec<PeerId> = if to.is_empty() {
        active.iter().map(|(id, _)| id.clone()).collect()
    } else {
        let mut v = Vec::new();
        for want in to {
            let want = want.trim();
            let hit = active
                .iter()
                .find(|(id, name)| id.as_str() == want || name.eq_ignore_ascii_case(want))
                .with_context(|| format!("no active device named or with peer id {want}"))?;
            if !v.contains(&hit.0) {
                v.push(hit.0.clone());
            }
        }
        v
    };
    if targets.is_empty() {
        anyhow::bail!("there are no active devices to send the notice to");
    }
    let audience = if to.is_empty() {
        "all".to_string()
    } else {
        targets.iter().map(|p| p.as_str()).collect::<Vec<_>>().join(",")
    };
    let notice = Notice::issue(gateway, from, title, body, severity, require_ack, &audience)?;
    let out = OutboxNotice {
        notice: notice.clone(),
        targets: targets.clone(),
    };
    let dir = outbox_dir(cfg);
    std::fs::create_dir_all(&dir)?;
    write_private_file(&dir.join(format!("{}.json", notice.id)), &serde_json::to_vec_pretty(&out)?)?;
    let audit = crate::audit::AuditLog::open_wait(&crate::audit::admin_log_path(&cfg.resolve(&cfg.server.audit_log)))?;
    audit.record(
        "notice_created",
        json!({"notice": notice.id, "from": notice.from, "title": notice.title, "severity": notice.severity,
               "require_ack": require_ack, "devices": targets.len(), "audience": audience}),
    );
    Ok((notice, targets.len()))
}

/// Delivery state for the CLI and console.
pub fn status(cfg: &ServerConfig) -> anyhow::Result<Value> {
    let store = read_store(cfg)?;
    let registry = crate::registry::Registry::open(cfg.resolve(&cfg.server.registry_file))?;
    let name = |p: &PeerId| registry.get(p).map(|e| e.name).unwrap_or_else(|| p.to_string());
    let mut pending: Vec<Value> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(outbox_dir(cfg)) {
        for e in rd.flatten() {
            if let Ok(o) = std::fs::read(e.path())
                .map_err(anyhow::Error::from)
                .and_then(|b| Ok(serde_json::from_slice::<OutboxNotice>(&b)?))
            {
                pending.push(json!({"id": o.notice.id, "title": o.notice.title, "severity": o.notice.severity,
                                    "created_ms": o.notice.created_ms, "devices": o.targets.len()}));
            }
        }
    }
    let mut notices: Vec<Value> = store
        .notices
        .iter()
        .map(|r| {
            let delivered = r.targets.values().filter(|d| d.delivered_ms.is_some()).count();
            let acked = r.targets.values().filter(|d| d.acknowledged_ms.is_some()).count();
            json!({"id": r.notice.id, "title": r.notice.title, "body": r.notice.body, "from": r.notice.from,
                   "severity": r.notice.severity, "require_ack": r.notice.require_ack, "created_ms": r.notice.created_ms,
                   "devices": r.targets.len(), "delivered": delivered, "acknowledged": acked,
                   "targets": r.targets.iter().map(|(p, d)| json!({"peer": p, "name": name(p),
                       "delivered_ms": d.delivered_ms, "acknowledged_ms": d.acknowledged_ms})).collect::<Vec<_>>()})
        })
        .collect();
    notices.sort_by(|a, b| b["created_ms"].as_u64().cmp(&a["created_ms"].as_u64()));
    let waiting = store.queue.iter().filter(|q| matches!(q.item, Queued::Message { .. })).count();
    let sent_24h = store
        .sent
        .values()
        .filter(|r| r.queued_ms + 86_400_000 > zt_core::now_millis())
        .count();
    Ok(
        json!({"notices": notices, "pending_import": pending, "user_messages_waiting": waiting,
              "user_messages_24h": sent_24h, "mailboxes": store.mailboxes.len(),
              "enabled": cfg.messages.enabled, "user_messages": cfg.messages.user_messages}),
    )
}

// ---------------------------------------------------------------------------
// Live delivery
// ---------------------------------------------------------------------------

/// One messaging stream of a device: (link id, sender of frames to push).
type Link = (u64, mpsc::Sender<Value>);

/// Messaging links of connected devices.
#[derive(Debug, Default)]
pub struct Links {
    links: Mutex<HashMap<PeerId, Vec<Link>>>,
    next: std::sync::atomic::AtomicU64,
}

impl Links {
    fn add(&self, peer: &PeerId, tx: mpsc::Sender<Value>) -> u64 {
        let id = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.links.lock().entry(peer.clone()).or_default().push((id, tx));
        id
    }
    fn remove(&self, peer: &PeerId, id: u64) {
        let mut l = self.links.lock();
        if let Some(v) = l.get_mut(peer) {
            v.retain(|(i, _)| *i != id);
            if v.is_empty() {
                l.remove(peer);
            }
        }
    }
    fn push(&self, peer: &PeerId, v: &Value) -> bool {
        let senders: Vec<mpsc::Sender<Value>> = self
            .links
            .lock()
            .get(peer)
            .map(|v| v.iter().map(|(_, t)| t.clone()).collect())
            .unwrap_or_default();
        let mut any = false;
        for t in senders {
            any |= t.try_send(v.clone()).is_ok();
        }
        any
    }
}

/// Gateway-side messaging state.
#[derive(Debug)]
pub struct Messaging {
    pub store: Store,
    pub links: Links,
}

impl Messaging {
    pub fn open(cfg: &ServerConfig) -> anyhow::Result<Self> {
        Ok(Self {
            store: Store::open(cfg)?,
            links: Links::default(),
        })
    }

    /// Imports notices dropped into the outbox and pushes them to connected devices.
    pub fn import_outbox(&self, st: &ServerState) {
        let dir = outbox_dir(&st.cfg);
        let Ok(rd) = std::fs::read_dir(&dir) else { return };
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some("json") {
                continue;
            }
            let parsed = std::fs::read(&p)
                .map_err(anyhow::Error::from)
                .and_then(|b| Ok(serde_json::from_slice::<OutboxNotice>(&b)?));
            match parsed {
                Ok(o) if o.notice.verify(st.identity.public()).is_ok() => {
                    let rec = NoticeRecord {
                        notice: o.notice.clone(),
                        targets: o.targets.iter().map(|t| (t.clone(), Delivery::default())).collect(),
                    };
                    self.store.update(|d| {
                        if !d.notices.iter().any(|n| n.notice.id == rec.notice.id) {
                            d.notices.push(rec);
                        }
                    });
                    let _ = std::fs::remove_file(&p);
                    let frame = notice_frame(&o.notice);
                    let online = o.targets.iter().filter(|t| self.links.push(t, &frame)).count();
                    tracing::info!(notice = %o.notice.id, devices = o.targets.len(), online, "notice queued for delivery");
                }
                _ => {
                    tracing::warn!("ignoring {}: not a notice signed by this gateway", p.display());
                    let _ = std::fs::rename(&p, p.with_extension("rejected"));
                }
            }
        }
    }
}

fn notice_frame(n: &Notice) -> Value {
    json!({"t": "notice", "notice": n})
}

fn identity_of(st: &ServerState, p: &PeerId) -> Option<(String, PublicIdentity)> {
    st.registry.get(p).map(|e| (e.name, e.identity))
}

fn message_frame(st: &ServerState, env: &Envelope) -> Value {
    let (name, id) = identity_of(st, &env.from)
        .map(|(n, i)| (n, encode_identity(&i)))
        .unwrap_or_default();
    json!({"t": "message", "env": env, "from_name": name, "from_identity": id})
}

fn receipt_frame(st: &ServerState, r: &Receipt) -> Value {
    let (name, id) = identity_of(st, &r.by).map(|(n, i)| (n, encode_identity(&i))).unwrap_or_default();
    json!({"t": "receipt", "receipt": r, "by_name": name, "by_identity": id})
}

fn frame_for(st: &ServerState, q: &Queued) -> Value {
    match q {
        Queued::Message { env } => message_frame(st, env),
        Queued::Receipt { receipt, .. } => receipt_frame(st, receipt),
    }
}

async fn send(tx: &mut Tx, v: &Value) -> anyhow::Result<()> {
    tx.send(Opcode::MsgFrame, v.to_string().as_bytes()).await?;
    tx.flush().await?;
    Ok(())
}

/// Serves one device's messaging stream until it closes.
pub async fn serve(st: Arc<ServerState>, session: Arc<Session>, mut tx: Tx, mut rx: Rx) -> anyhow::Result<()> {
    let me = session.peer_id().clone();
    let m = &st.messaging;
    let can_message = st.cfg.messages.user_messages && st.registry.allows(&me, &Service::Messages);

    // hello: the device publishes its mailbox key
    let hello: Value = match rx.recv().await? {
        Received::Frame(Opcode::MsgFrame, b) => serde_json::from_slice(&b).context("messaging hello is not JSON")?,
        _ => return Ok(()),
    };
    if hello["t"] != "hello" {
        anyhow::bail!("expected hello on the messaging stream");
    }
    if let Some(mb) = hello.get("mailbox").filter(|v| !v.is_null()) {
        let mb: MailboxKey = serde_json::from_value(mb.clone()).context("mailbox key")?;
        mb.verify(session.peer()).context("mailbox key is not signed by this device")?;
        m.store.update(|d| {
            d.mailboxes.insert(me.clone(), mb);
        });
    }
    send(
        &mut tx,
        &json!({"t": "hello_ok", "user_messages": can_message, "max_message_bytes": st.cfg.messages.max_message_bytes}),
    )
    .await?;

    // everything waiting for this device
    let snap = m.store.snapshot();
    for n in snap
        .notices
        .iter()
        .filter(|n| n.targets.get(&me).is_some_and(|d| d.delivered_ms.is_none()))
    {
        send(&mut tx, &notice_frame(&n.notice)).await?;
    }
    for q in snap.queue.iter().filter(|q| q.item.to() == &me) {
        send(&mut tx, &frame_for(&st, &q.item)).await?;
    }

    let (push_tx, mut push_rx) = mpsc::channel::<Value>(256);
    let link = m.links.add(&me, push_tx);
    let result = async {
        loop {
            tokio::select! {
                pushed = push_rx.recv() => {
                    let Some(v) = pushed else { break };
                    send(&mut tx, &v).await?;
                }
                got = rx.recv() => {
                    let body = match got? {
                        Received::Frame(Opcode::MsgFrame, b) => b,
                        Received::Closed => break,
                        Received::Frame(op, _) => anyhow::bail!("unexpected {op:?} on the messaging stream"),
                    };
                    let req: Value = serde_json::from_slice(&body).context("messaging request is not JSON")?;
                    if let Some(reply) = handle(&st, &session, can_message, &req) {
                        send(&mut tx, &reply).await?;
                    }
                }
            }
        }
        Ok::<(), anyhow::Error>(())
    }
    .await;
    m.links.remove(&me, link);
    tx.finish().await.ok();
    result
}

fn err(rid: &Value, why: &str) -> Value {
    json!({"t": "error", "rid": rid, "error": why})
}

fn handle(st: &ServerState, session: &Session, can_message: bool, req: &Value) -> Option<Value> {
    let me = session.peer_id().clone();
    let m = &st.messaging;
    let rid = req.get("rid").cloned().unwrap_or(Value::Null);
    let now = zt_core::now_millis();
    match req["t"].as_str().unwrap_or("") {
        "got" => {
            let id = req["id"].as_str().unwrap_or("").to_string();
            match req["kind"].as_str().unwrap_or("") {
                "notice" => {
                    let delivered = m.store.update(|d| {
                        d.notices
                            .iter_mut()
                            .find(|n| n.notice.id == id)
                            .and_then(|n| n.targets.get_mut(&me))
                            .filter(|t| t.delivered_ms.is_none())
                            .map(|t| t.delivered_ms = Some(now))
                            .is_some()
                    });
                    if delivered {
                        st.audit
                            .record("notice_delivered", json!({"notice": id, "peer_id": me.to_string()}));
                    }
                }
                _ => {
                    let removed = m.store.update(|d| {
                        let before = d.queue.len();
                        d.queue.retain(|q| !(q.item.to() == &me && q.item.id() == id));
                        if let Some(r) = d.sent.get_mut(&id).filter(|r| r.to == me && r.delivered_ms.is_none()) {
                            r.delivered_ms = Some(now);
                        }
                        before != d.queue.len()
                    });
                    if removed && req["kind"] == "message" {
                        st.audit
                            .record("message_delivered", json!({"message": id, "to_peer": me.to_string()}));
                    }
                }
            }
            None
        }
        "ack_notice" => {
            let id = req["id"].as_str().unwrap_or("").to_string();
            let ok = m.store.update(|d| {
                d.notices
                    .iter_mut()
                    .find(|n| n.notice.id == id)
                    .and_then(|n| n.targets.get_mut(&me))
                    .map(|t| {
                        t.delivered_ms.get_or_insert(now);
                        t.acknowledged_ms.get_or_insert(now);
                    })
                    .is_some()
            });
            if ok {
                st.audit.record(
                    "notice_acknowledged",
                    json!({"notice": id, "peer_id": me.to_string(), "name": session.peer_name()}),
                );
            }
            None
        }
        "receipt" => {
            let r: Receipt = serde_json::from_value(req["receipt"].clone()).ok()?;
            if r.verify(session.peer()).is_err() {
                return Some(err(&rid, "receipt signature invalid"));
            }
            let sender = m.store.update(|d| {
                let rec = d.sent.get_mut(&r.id).filter(|x| x.to == me)?;
                match r.state.as_str() {
                    "read" => rec.read_ms = rec.read_ms.or(Some(r.at_ms)),
                    _ => rec.delivered_ms = rec.delivered_ms.or(Some(r.at_ms)),
                }
                let to = rec.from.clone();
                d.queue.push(QueueEntry {
                    queued_ms: now,
                    item: Queued::Receipt {
                        receipt: r.clone(),
                        to: to.clone(),
                    },
                });
                Some(to)
            })?;
            if r.state == "read" {
                st.audit.record("message_read", json!({"message": r.id, "by_peer": me.to_string()}));
            }
            m.links.push(&sender, &receipt_frame(st, &r));
            None
        }
        "send" => Some(accept_message(st, session, can_message, &rid, &req["env"])),
        "keys" => {
            if !can_message {
                return Some(err(&rid, "this device is not authorised to send messages"));
            }
            let Ok(peer) = PeerId::parse(req["peer"].as_str().unwrap_or("")) else {
                return Some(err(&rid, "unknown recipient"));
            };
            let Some(e) = st.registry.get(&peer).filter(|_| st.registry.allows(&peer, &Service::Messages)) else {
                return Some(err(&rid, "the recipient is not enrolled for messages"));
            };
            let mailbox = m.store.snapshot().mailboxes.get(&peer).cloned();
            Some(
                json!({"t": "keys", "rid": rid, "peer": peer, "name": e.name, "identity": encode_identity(&e.identity), "mailbox": mailbox}),
            )
        }
        "dir" => {
            if !can_message {
                return Some(json!({"t": "dir", "rid": rid, "people": []}));
            }
            let mailboxes = m.store.snapshot().mailboxes;
            let mut people: Vec<Value> = st
                .registry
                .list()
                .into_iter()
                .filter(|(id, e)| *id != me && !e.revoked && e.expires_ms > now && e.services.contains(&Service::Messages))
                .map(|(id, e)| json!({"peer": id, "name": e.name, "online": st.is_online(&id), "reachable": mailboxes.contains_key(&id)}))
                .collect();
            people.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
            Some(json!({"t": "dir", "rid": rid, "people": people}))
        }
        other => Some(err(&rid, &format!("unknown request {other}"))),
    }
}

fn accept_message(st: &ServerState, session: &Session, can_message: bool, rid: &Value, env: &Value) -> Value {
    let me = session.peer_id().clone();
    let refuse = |why: &str, to: &str| {
        st.audit.record(
            "message_refused",
            json!({"from_peer": me.to_string(), "to_peer": to, "reason": why}),
        );
        err(rid, why)
    };
    if !can_message {
        return refuse("this device is not authorised to send messages", "");
    }
    let Ok(env) = serde_json::from_value::<Envelope>(env.clone()) else {
        return refuse("malformed message", "");
    };
    let to = env.to.to_string();
    if env.from != me {
        return refuse("a device can only send messages as itself", &to);
    }
    if env.to == me {
        return refuse("you cannot message your own device", &to);
    }
    if !st.registry.allows(&env.to, &Service::Messages) {
        return refuse("the recipient is not enrolled for messages", &to);
    }
    // base64 grows the ciphertext by a third; allow for KEM and signature overhead
    if env.ct.len() > st.cfg.messages.max_message_bytes * 4 / 3 + 1024 {
        return refuse("the message is too long", &to);
    }
    if env.created_ms.abs_diff(zt_core::now_millis()) > st.cfg.security.clock_skew_secs * 1000 + 300_000 {
        return refuse("the message timestamp is not current", &to);
    }
    if let Err(e) = env.verify_sender(session.peer()) {
        return refuse(&format!("message signature invalid: {e}"), &to);
    }
    let max_q = st.cfg.messages.max_queue_per_device;
    let queued = st.messaging.store.update(|d| {
        if d.sent.contains_key(&env.id) {
            return Err("duplicate message id");
        }
        if d.queue.iter().filter(|q| q.item.to() == &env.to).count() >= max_q {
            return Err("the recipient's queue is full");
        }
        let now = zt_core::now_millis();
        d.sent.insert(
            env.id.clone(),
            SentRecord {
                from: me.clone(),
                to: env.to.clone(),
                created_ms: env.created_ms,
                queued_ms: now,
                delivered_ms: None,
                read_ms: None,
            },
        );
        d.queue.push(QueueEntry {
            queued_ms: now,
            item: Queued::Message { env: env.clone() },
        });
        Ok(())
    });
    if let Err(why) = queued {
        return refuse(why, &to);
    }
    let online = st.messaging.links.push(&env.to, &message_frame(st, &env));
    st.audit.record(
        "message_sent",
        json!({"message": env.id, "from_peer": me.to_string(), "from_name": session.peer_name(), "to_peer": to,
               "bytes": env.ct.len(), "recipient_online": online, "encryption": "end-to-end (X25519 + ML-KEM-1024, AES-256-GCM)"}),
    );
    json!({"t": "sent", "rid": rid, "id": env.id, "online": online})
}

/// Drops messages, receipts and notices older than the retention period.
pub fn housekeeping(st: &ServerState) {
    st.messaging.store.expire(st.cfg.messages.retention_days);
}
