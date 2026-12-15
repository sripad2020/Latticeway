//! Device-addressed messaging on the client.
//!
//! * [`Inbox`]: this device's message history (notices, received and sent
//!   messages), encrypted at rest under a key derived from the identity.
//! * [`Messenger`]: the live messaging stream of one connection. It
//!   publishes this device's mailbox key, receives what the gateway holds
//!   for it, verifies and decrypts it, and sends end-to-end encrypted
//!   messages to colleagues.
//!
//! Notices are accepted only with a valid signature of the gateway pinned in
//! the capsule; user messages only with a valid signature of their sender.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{broadcast, mpsc, oneshot};
use zt_common::message::{open_mailbox, seal_mailbox, Envelope, MailboxKey, MessageBody, Notice, Receipt};
use zt_common::service::ServiceId;
use zt_core::codec::Reader;
use zt_core::config::ClientConfig;
use zt_core::crypto::{open_at_rest, seal_at_rest, KemStatic, Secret};
use zt_core::identity::{IdentityKeyPair, PeerId, PublicIdentity};
use zt_core::opcode::Opcode;
use zt_ztsl::Received;

use crate::client::Client;

pub const HISTORY_FILE: &str = "messages.sealed";
const MAX_HISTORY: usize = 2000;

/// One entry of the history, as shown to the user.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InboxItem {
    pub id: String,
    /// "notice", "in" (received) or "out" (sent).
    pub kind: String,
    /// The other device (sender or recipient); empty for notices.
    pub peer: String,
    /// Sender or recipient name; for notices who sent it.
    pub name: String,
    #[serde(default)]
    pub title: String,
    pub text: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub require_ack: bool,
    pub at_ms: u64,
    /// Received items: opened by the user.
    pub read: bool,
    /// Notices: confirmed by the user.
    pub acknowledged: bool,
    /// Sent messages: "sent", "delivered" or "read".
    #[serde(default)]
    pub status: String,
}

/// What the application is told about.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", content = "item", rename_all = "snake_case")]
pub enum MsgEvent {
    Notice(InboxItem),
    Message(InboxItem),
    Updated(InboxItem),
}

// ---------------------------------------------------------------------------
// History, sealed at rest
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct Inbox {
    path: PathBuf,
    secret: Secret,
    aad: String,
    items: parking_lot::Mutex<Vec<InboxItem>>,
}

impl Inbox {
    pub fn open(cfg: &ClientConfig, identity: &IdentityKeyPair) -> anyhow::Result<Self> {
        let path = cfg.resolve(std::path::Path::new(HISTORY_FILE));
        let secret = identity.derive_secret("message history at rest")?;
        let aad = identity.peer_id().to_string();
        let items = match std::fs::read(&path) {
            Ok(b) => {
                let plain = open_at_rest(&secret, aad.as_bytes(), &b)
                    .map_err(|_| anyhow!("{} does not belong to this identity or is damaged", path.display()))?;
                serde_json::from_slice(&plain).unwrap_or_default()
            }
            Err(_) => Vec::new(),
        };
        Ok(Self {
            path,
            secret,
            aad,
            items: parking_lot::Mutex::new(items),
        })
    }

    fn save(&self, items: &[InboxItem]) {
        let res = (|| -> anyhow::Result<()> {
            let plain = zeroize::Zeroizing::new(serde_json::to_vec(items)?);
            // A fresh salt, and so a fresh key, on every write.
            let sealed = seal_at_rest(&self.secret, self.aad.as_bytes(), &plain)?;
            zt_core::identity::write_private_file(&self.path, &sealed)?;
            Ok(())
        })();
        if let Err(e) = res {
            tracing::error!("cannot save the message history: {e:#}");
        }
    }

    pub fn list(&self) -> Vec<InboxItem> {
        let mut v = self.items.lock().clone();
        v.sort_by_key(|a| std::cmp::Reverse(a.at_ms));
        v
    }

    pub fn unread(&self) -> usize {
        self.items
            .lock()
            .iter()
            .filter(|i| i.kind != "out" && (!i.read || (i.require_ack && !i.acknowledged)))
            .count()
    }

    /// Adds an item unless one with the same id and kind exists. Returns whether it was new.
    fn add(&self, item: InboxItem) -> bool {
        let mut items = self.items.lock();
        if items.iter().any(|i| i.id == item.id && i.kind == item.kind) {
            return false;
        }
        items.push(item);
        if items.len() > MAX_HISTORY {
            items.sort_by_key(|a| a.at_ms);
            let extra = items.len() - MAX_HISTORY;
            items.drain(..extra);
        }
        self.save(&items);
        true
    }

    fn modify(&self, id: &str, kind: &str, f: impl FnOnce(&mut InboxItem)) -> Option<InboxItem> {
        let mut items = self.items.lock();
        let it = items.iter_mut().find(|i| i.id == id && i.kind == kind)?;
        f(it);
        let out = it.clone();
        self.save(&items);
        Some(out)
    }

    pub fn get(&self, id: &str) -> Option<InboxItem> {
        self.items.lock().iter().find(|i| i.id == id).cloned()
    }
}

// ---------------------------------------------------------------------------
// Mailbox key
// ---------------------------------------------------------------------------

/// Loads this device's mailbox key, creating it on first use.
pub fn mailbox_key(cfg: &ClientConfig, identity: &IdentityKeyPair) -> anyhow::Result<KemStatic> {
    let path = cfg.resolve(&cfg.client.mailbox_file);
    if let Ok(b) = std::fs::read(&path) {
        return Ok(open_mailbox(identity, &b)?);
    }
    let k = KemStatic::generate()?;
    zt_core::identity::write_private_file(&path, &seal_mailbox(identity, &k)?)?;
    Ok(k)
}

fn decode_identity(b64: &str) -> anyhow::Result<PublicIdentity> {
    let raw = B64.decode(b64).context("identity base64")?;
    let mut r = Reader::new(&raw);
    let id = PublicIdentity::decode(&mut r)?;
    r.finish()?;
    Ok(id)
}

// ---------------------------------------------------------------------------
// Live messaging stream
// ---------------------------------------------------------------------------

/// A colleague who can receive messages.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Person {
    pub peer: String,
    pub name: String,
    pub online: bool,
    /// Has connected at least once since enrolling (published a mailbox key).
    pub reachable: bool,
}

pub struct Messenger {
    out: mpsc::Sender<Value>,
    pending: parking_lot::Mutex<HashMap<u64, oneshot::Sender<Value>>>,
    rid: AtomicU64,
    inbox: Arc<Inbox>,
    identity: Arc<IdentityKeyPair>,
    gateway: PublicIdentity,
    /// Identities learnt from the gateway, to verify receipts.
    known: parking_lot::Mutex<HashMap<PeerId, (String, PublicIdentity)>>,
    user_messages: AtomicBool,
    events: broadcast::Sender<MsgEvent>,
    closed: AtomicBool,
}

impl std::fmt::Debug for Messenger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Messenger").field("me", &self.identity.peer_id()).finish()
    }
}

const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

impl Messenger {
    /// Opens the messaging stream on `client` and starts receiving.
    pub async fn start(
        client: &Client,
        cfg: &ClientConfig,
        inbox: Arc<Inbox>,
        events: broadcast::Sender<MsgEvent>,
    ) -> anyhow::Result<Arc<Self>> {
        let identity = client.identity().clone();
        let mailbox = {
            let (cfg, id) = (cfg.clone(), identity.clone());
            tokio::task::spawn_blocking(move || mailbox_key(&cfg, &id)).await??
        };
        let (mut tx, mut rx) = client.open_service(ServiceId::Messages).await?;
        let hello = json!({"t": "hello", "mailbox": MailboxKey::publish(&identity, &mailbox)?});
        tx.send(Opcode::MsgFrame, hello.to_string().as_bytes()).await?;
        tx.flush().await?;
        let ok: Value = match rx.recv().await? {
            Received::Frame(Opcode::MsgFrame, b) => serde_json::from_slice(&b)?,
            Received::Frame(Opcode::Error, m) => bail!("gateway refused messaging: {}", String::from_utf8_lossy(&m)),
            other => bail!("unexpected reply to the messaging hello: {other:?}"),
        };
        if ok["t"] != "hello_ok" {
            bail!("unexpected reply to the messaging hello");
        }
        let (out, mut out_rx) = mpsc::channel::<Value>(64);
        let me = Arc::new(Self {
            out,
            pending: parking_lot::Mutex::new(HashMap::new()),
            rid: AtomicU64::new(1),
            inbox,
            identity,
            gateway: client.capsule().server_identity.clone(),
            known: parking_lot::Mutex::new(HashMap::new()),
            user_messages: AtomicBool::new(ok["user_messages"].as_bool().unwrap_or(false)),
            events,
            closed: AtomicBool::new(false),
        });
        let mailbox = Arc::new(mailbox);
        let m = me.clone();
        tokio::spawn(async move {
            let res = async {
                loop {
                    tokio::select! {
                        o = out_rx.recv() => {
                            let Some(v) = o else { break };
                            tx.send(Opcode::MsgFrame, v.to_string().as_bytes()).await?;
                            tx.flush().await?;
                        }
                        r = rx.recv() => {
                            match r? {
                                Received::Frame(Opcode::MsgFrame, b) => {
                                    let v: Value = serde_json::from_slice(&b)?;
                                    m.dispatch(v, &mailbox).await;
                                }
                                Received::Closed => break,
                                Received::Frame(op, _) => bail!("unexpected {op:?} on the messaging stream"),
                            }
                        }
                    }
                }
                Ok::<(), anyhow::Error>(())
            }
            .await;
            if let Err(e) = res {
                tracing::debug!("messaging stream ended: {e:#}");
            }
            m.closed.store(true, Ordering::Release);
            m.pending.lock().clear();
        });
        Ok(me)
    }

    pub fn can_message(&self) -> bool {
        self.user_messages.load(Ordering::Acquire)
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn emit(&self, e: MsgEvent) {
        let _ = self.events.send(e);
    }

    async fn post(&self, v: Value) {
        let _ = self.out.send(v).await;
    }

    async fn request(&self, mut v: Value) -> anyhow::Result<Value> {
        if self.is_closed() {
            bail!("not connected to the gateway");
        }
        let rid = self.rid.fetch_add(1, Ordering::Relaxed);
        v["rid"] = json!(rid);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().insert(rid, tx);
        self.out.send(v).await.map_err(|_| anyhow!("not connected to the gateway"))?;
        let reply = tokio::time::timeout(REQUEST_TIMEOUT, rx)
            .await
            .map_err(|_| anyhow!("the gateway did not answer"))?
            .map_err(|_| anyhow!("the connection to the gateway ended"))?;
        if reply["t"] == "error" {
            bail!("{}", reply["error"].as_str().unwrap_or("refused by the gateway"));
        }
        Ok(reply)
    }

    async fn dispatch(&self, v: Value, mailbox: &KemStatic) {
        if let Some(rid) = v.get("rid").and_then(Value::as_u64) {
            if let Some(w) = self.pending.lock().remove(&rid) {
                let _ = w.send(v);
                return;
            }
        }
        let r = match v["t"].as_str().unwrap_or("") {
            "notice" => self.on_notice(&v).await,
            "message" => self.on_message(&v, mailbox).await,
            "receipt" => self.on_receipt(&v).await,
            _ => Ok(()),
        };
        if let Err(e) = r {
            tracing::warn!("discarded a message from the gateway: {e:#}");
        }
    }

    async fn on_notice(&self, v: &Value) -> anyhow::Result<()> {
        let n: Notice = serde_json::from_value(v["notice"].clone())?;
        n.verify(&self.gateway).context("notice not signed by this device's gateway")?;
        let item = InboxItem {
            id: n.id.clone(),
            kind: "notice".into(),
            peer: String::new(),
            name: n.from.clone(),
            title: n.title.clone(),
            text: n.body.clone(),
            severity: n.severity.clone(),
            require_ack: n.require_ack,
            at_ms: n.created_ms,
            read: false,
            acknowledged: false,
            status: String::new(),
        };
        if self.inbox.add(item.clone()) {
            self.emit(MsgEvent::Notice(item));
        }
        self.post(json!({"t": "got", "kind": "notice", "id": n.id})).await;
        Ok(())
    }

    async fn on_message(&self, v: &Value, mailbox: &KemStatic) -> anyhow::Result<()> {
        let env: Envelope = serde_json::from_value(v["env"].clone())?;
        let sender = decode_identity(v["from_identity"].as_str().unwrap_or(""))?;
        let name = v["from_name"].as_str().unwrap_or("").to_string();
        let body = env
            .open(&self.identity.peer_id(), mailbox, &sender)
            .context("message failed verification")?;
        self.known.lock().insert(env.from.clone(), (name.clone(), sender));
        let item = InboxItem {
            id: env.id.clone(),
            kind: "in".into(),
            peer: env.from.to_string(),
            name,
            title: String::new(),
            text: body.text,
            severity: String::new(),
            require_ack: false,
            at_ms: env.created_ms,
            read: false,
            acknowledged: false,
            status: "received".into(),
        };
        let new = self.inbox.add(item.clone());
        self.post(json!({"t": "got", "kind": "message", "id": env.id})).await;
        if new {
            let r = Receipt::sign(&self.identity, &env.id, "delivered")?;
            self.post(json!({"t": "receipt", "receipt": r})).await;
            self.emit(MsgEvent::Message(item));
        }
        Ok(())
    }

    async fn on_receipt(&self, v: &Value) -> anyhow::Result<()> {
        let r: Receipt = serde_json::from_value(v["receipt"].clone())?;
        let by = decode_identity(v["by_identity"].as_str().unwrap_or(""))?;
        r.verify(&by).context("receipt signature invalid")?;
        self.post(json!({"t": "got", "kind": "receipt", "id": format!("{}:{}", r.id, r.state)}))
            .await;
        // Only the device we sent the message to may confirm it.
        let item = self.inbox.get(&r.id).filter(|i| i.kind == "out" && i.peer == r.by.as_str());
        if item.is_none() {
            return Ok(());
        }
        let rank = |s: &str| match s {
            "read" => 2,
            "delivered" => 1,
            _ => 0,
        };
        if let Some(updated) = self.inbox.modify(&r.id, "out", |i| {
            if rank(&r.state) > rank(&i.status) {
                i.status = r.state.clone();
            }
        }) {
            self.emit(MsgEvent::Updated(updated));
        }
        Ok(())
    }

    /// People this device can message.
    pub async fn directory(&self) -> anyhow::Result<Vec<Person>> {
        let r = self.request(json!({"t": "dir"})).await?;
        Ok(serde_json::from_value(r["people"].clone())?)
    }

    /// Encrypts `text` on this device for `to` and hands it to the gateway.
    pub async fn send(&self, to: &PeerId, text: &str) -> anyhow::Result<InboxItem> {
        if text.trim().is_empty() {
            bail!("the message is empty");
        }
        let keys = self.request(json!({"t": "keys", "peer": to})).await?;
        let identity = decode_identity(keys["identity"].as_str().unwrap_or(""))?;
        if &identity.peer_id() != to {
            bail!("the gateway returned another device's identity");
        }
        let name = keys["name"].as_str().unwrap_or("").to_string();
        let mailbox: Option<MailboxKey> = serde_json::from_value(keys["mailbox"].clone()).ok().flatten();
        let Some(mailbox) = mailbox else {
            bail!("{name} has not opened the Latticeway Client since enrolling; messages can be sent once they connect");
        };
        let offer = mailbox
            .verify(&identity)
            .context("the recipient's mailbox key is not signed by the recipient")?;
        let body = MessageBody {
            text: text.to_string(),
            reply_to: None,
        };
        let env = Envelope::seal(&self.identity, to, &offer, &body)?;
        self.known.lock().insert(to.clone(), (name.clone(), identity));
        self.request(json!({"t": "send", "env": env})).await?;
        let item = InboxItem {
            id: env.id.clone(),
            kind: "out".into(),
            peer: to.to_string(),
            name,
            title: String::new(),
            text: text.to_string(),
            severity: String::new(),
            require_ack: false,
            at_ms: env.created_ms,
            read: true,
            acknowledged: false,
            status: "sent".into(),
        };
        self.inbox.add(item.clone());
        Ok(item)
    }

    /// Marks a received message as read (and tells its sender, signed).
    pub async fn mark_read(&self, id: &str) -> anyhow::Result<()> {
        let Some(item) = self.inbox.get(id) else { bail!("no such message") };
        match item.kind.as_str() {
            "in" if !item.read => {
                self.inbox.modify(id, "in", |i| i.read = true);
                let r = Receipt::sign(&self.identity, id, "read")?;
                self.post(json!({"t": "receipt", "receipt": r})).await;
            }
            "notice" => {
                self.inbox.modify(id, "notice", |i| i.read = true);
            }
            _ => {}
        }
        Ok(())
    }

    /// Confirms a notice (recorded by the gateway for the administrators).
    pub async fn acknowledge(&self, id: &str) -> anyhow::Result<()> {
        let updated = self
            .inbox
            .modify(id, "notice", |i| {
                i.read = true;
                i.acknowledged = true;
            })
            .context("no such notice")?;
        self.post(json!({"t": "ack_notice", "id": id})).await;
        self.emit(MsgEvent::Updated(updated));
        Ok(())
    }
}

/// Marks an item read locally when offline (the receipt is not sent).
pub fn mark_read_offline(inbox: &Inbox, id: &str) {
    for k in ["in", "notice"] {
        inbox.modify(id, k, |i| i.read = true);
    }
}
