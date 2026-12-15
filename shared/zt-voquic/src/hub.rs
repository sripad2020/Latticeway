//! The VoQUIC relay hub: rooms, seats, calls and routing.
//!
//! The hub is zero-knowledge about content. Chat, keys, voice and files are
//! end-to-end encrypted by the members; the hub routes opaque bytes between
//! members of a room and keeps everything in memory.
//!
//! What it adds over a plain relay, because every member arrives over an
//! authenticated post-quantum session:
//! * each member carries the gateway-attested **peer id and device name** of
//!   its enrolled identity, so members can bind end-to-end keys to identities
//!   and names cannot be spoofed;
//! * a **seat resume token only works for the same device** (same peer id),
//!   so a leaked token is useless to anyone else;
//! * a device that is revoked is **removed at once**, and everyone deletes its
//!   keys and messages (crypto-shredding);
//! * voice from each member is **rate limited**, and room joins, leaves,
//!   calls and file pipes are written to the audit log (metadata only).
//!
//! Transport is abstracted by [`Link`], so the same hub runs inside the
//! gateway and inside tests.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use bytes::Bytes;
use parking_lot::Mutex;
use serde_json::{json, Value};
use zt_core::config::VoquicConfig;

use crate::lab::{Fate, Impairment, LabState};

/// First byte of a voice datagram: `[0x01][member id u16][E2E payload]`.
pub const DG_VOICE: u8 = 0x01;
/// Protocol revision announced in `welcome`.
pub const PROTO: u32 = 1;
/// Delayed packets one receiver may have pending in the lab simulator.
const MAX_LAB_PENDING: usize = 4096;

/// One member's transport, implemented by the gateway (and by tests).
///
/// The hub calls these methods while holding its lock: implementations must
/// not block and must not call back into the hub.
pub trait Link: Send + Sync + 'static {
    /// Queues one control message.
    fn send_control(&self, msg: Value);
    /// Sends one voice datagram, best effort.
    fn send_datagram(&self, data: Bytes);
    /// Ends this VoQUIC session.
    fn close(&self, reason: &str);
    /// Network address as seen by the gateway.
    fn addr(&self) -> String;
    /// Connection details shown in the client's network panel.
    fn conn_info(&self) -> Value;
}

#[derive(Debug, Clone)]
pub struct HubConfig {
    pub max_rooms: usize,
    pub max_members: usize,
    pub grace: Duration,
    pub lab: bool,
    pub max_datagram: usize,
    pub max_datagrams_per_sec: u32,
}

impl From<&VoquicConfig> for HubConfig {
    fn from(c: &VoquicConfig) -> Self {
        Self {
            max_rooms: c.max_rooms,
            max_members: c.max_members,
            grace: Duration::from_secs(c.seat_grace_secs),
            lab: c.lab,
            max_datagram: c.max_datagram,
            max_datagrams_per_sec: c.max_datagrams_per_sec,
        }
    }
}

impl Default for HubConfig {
    fn default() -> Self {
        (&VoquicConfig::default()).into()
    }
}

/// Audit sink: event name and metadata.
pub type AuditFn = Arc<dyn Fn(&'static str, Value) + Send + Sync>;

#[derive(Debug, Default)]
pub struct HubStats {
    pub datagrams: AtomicU64,
    pub bytes: AtomicU64,
    pub file_bytes: AtomicU64,
    pub pipes: AtomicU64,
    pub dropped: AtomicU64,
    pub joins: AtomicU64,
}

pub type SessionId = u64;

struct Member {
    id: u16,
    uid: String,
    name: String,
    peer: String,
    device: String,
    token: String,
    session: Option<SessionId>,
    /// "" = not in a call, "room" = the group call, "p:<hex>" = a private call.
    call: String,
    grace_gen: u64,
}

impl Member {
    fn info(&self) -> Value {
        json!({"id": self.id, "uid": self.uid, "name": self.name, "peer": self.peer, "device": self.device,
               "state": if self.session.is_some() { "online" } else { "reconnecting" }})
    }
}

struct Room {
    verifier: [u8; 32],
    members: BTreeMap<u16, Member>,
    next: u16,
}

impl Room {
    fn new_id(&mut self) -> u16 {
        while self.next == 0 || self.members.contains_key(&self.next) {
            self.next = self.next.wrapping_add(1);
        }
        let id = self.next;
        self.next = self.next.wrapping_add(1);
        id
    }
}

struct Bucket {
    tokens: f64,
    last: Instant,
}

struct Sess<L> {
    link: Arc<L>,
    peer: String,
    device: String,
    seat: Option<(String, u16)>,
    lab: Option<LabState>,
    lab_pending: Arc<AtomicUsize>,
    bucket: Bucket,
}

struct Inner<L> {
    rooms: HashMap<String, Room>,
    tokens: HashMap<String, (String, u16)>,
    sessions: HashMap<SessionId, Sess<L>>,
    next_sid: SessionId,
}

pub struct Hub<L: Link> {
    inner: Mutex<Inner<L>>,
    cfg: HubConfig,
    audit: AuditFn,
    pub stats: HubStats,
    me: Weak<Hub<L>>,
}

impl<L: Link> std::fmt::Debug for Hub<L> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hub").field("cfg", &self.cfg).finish()
    }
}

/// Where a file pipe goes.
pub struct PipeRoute<L> {
    pub target: Arc<L>,
    /// Header for the receiver: `{"from": id, "fileId": ..., "chunk": n}`.
    pub header: Value,
    pub room: String,
    pub from_peer: String,
    pub to_peer: String,
}

fn valid_room(r: &str) -> bool {
    (6..=64).contains(&r.len()) && r.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn parse_auth(a: &str) -> Option<[u8; 32]> {
    if a.len() != 64 || !a.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&a[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn valid_call(ch: &str) -> bool {
    ch == "room"
        || ch
            .strip_prefix("p:")
            .is_some_and(|h| (16..=32).contains(&h.len()) && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

fn clean_name(v: Option<&Value>, fallback: &str) -> String {
    let raw = v.and_then(Value::as_str).unwrap_or("");
    let s: String = raw.chars().filter(|c| !c.is_control()).collect();
    let s: String = s.trim().chars().take(32).collect();
    if s.is_empty() {
        let f: String = fallback.chars().filter(|c| !c.is_control()).take(32).collect();
        if f.is_empty() {
            "guest".into()
        } else {
            f
        }
    } else {
        s
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn b64url(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..=c.len() {
            s.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    s
}

fn random<const N: usize>() -> [u8; N] {
    zt_core::crypto::random::<N>().expect("system random number generator")
}

impl<L: Link> Hub<L> {
    pub fn new(cfg: HubConfig, audit: AuditFn) -> Arc<Self> {
        Arc::new_cyclic(|me| Self {
            inner: Mutex::new(Inner {
                rooms: HashMap::new(),
                tokens: HashMap::new(),
                sessions: HashMap::new(),
                next_sid: 1,
            }),
            cfg,
            audit,
            stats: HubStats::default(),
            me: me.clone(),
        })
    }

    pub fn config(&self) -> &HubConfig {
        &self.cfg
    }

    /// Registers a new VoQUIC session from an authenticated device.
    pub fn attach(&self, link: Arc<L>, peer: &str, device: &str) -> SessionId {
        let mut g = self.inner.lock();
        let sid = g.next_sid;
        g.next_sid += 1;
        g.sessions.insert(
            sid,
            Sess {
                link,
                peer: peer.into(),
                device: device.into(),
                seat: None,
                lab: None,
                lab_pending: Arc::new(AtomicUsize::new(0)),
                bucket: Bucket {
                    tokens: self.cfg.max_datagrams_per_sec as f64,
                    last: Instant::now(),
                },
            },
        );
        sid
    }

    /// The session ended (stream closed or connection lost). The member keeps
    /// its seat for the grace period so it can resume.
    pub fn detach(&self, sid: SessionId) {
        let mut g = self.inner.lock();
        let Some(sess) = g.sessions.remove(&sid) else { return };
        let Some((rid, id)) = sess.seat else { return };
        let Some(room) = g.rooms.get_mut(&rid) else { return };
        let Some(m) = room.members.get_mut(&id) else { return };
        if m.session != Some(sid) {
            return;
        }
        m.session = None;
        m.grace_gen += 1;
        let gen = m.grace_gen;
        Self::broadcast(&g, &rid, &json!({"t": "member_state", "id": id, "state": "reconnecting"}), None);
        if self.cfg.grace.is_zero() {
            self.remove_locked(&mut g, &rid, id, "timed out");
            return;
        }
        let hub = self.me.clone();
        let grace = self.cfg.grace;
        tokio::spawn(async move {
            tokio::time::sleep(grace).await;
            if let Some(h) = hub.upgrade() {
                h.expire(&rid, id, gen);
            }
        });
    }

    fn expire(&self, rid: &str, id: u16, gen: u64) {
        let mut g = self.inner.lock();
        let stale = g
            .rooms
            .get(rid)
            .and_then(|r| r.members.get(&id))
            .is_some_and(|m| m.session.is_none() && m.grace_gen == gen);
        if stale {
            self.remove_locked(&mut g, rid, id, "timed out");
        }
    }

    /// Removes every seat held by a device at once (revocation, trust loss).
    pub fn remove_peer(&self, peer: &str, reason: &str) -> usize {
        let mut g = self.inner.lock();
        let seats: Vec<(String, u16)> = g
            .rooms
            .iter()
            .flat_map(|(rid, r)| r.members.values().filter(|m| m.peer == peer).map(move |m| (rid.clone(), m.id)))
            .collect();
        for (rid, id) in &seats {
            if let Some(sid) = g.rooms.get(rid).and_then(|r| r.members.get(id)).and_then(|m| m.session) {
                if let Some(s) = g.sessions.get_mut(&sid) {
                    s.seat = None;
                    s.link.close(reason);
                }
            }
            self.remove_locked(&mut g, rid, *id, reason);
        }
        seats.len()
    }

    fn remove_locked(&self, g: &mut Inner<L>, rid: &str, id: u16, reason: &str) {
        let Some(room) = g.rooms.get_mut(rid) else { return };
        let Some(m) = room.members.remove(&id) else { return };
        let empty = room.members.is_empty();
        g.tokens.remove(&m.token);
        // Everyone erases this member's keys and messages (crypto-shredding).
        Self::broadcast(
            g,
            rid,
            &json!({"t": "member_leave", "id": id, "uid": m.uid, "reason": reason}),
            None,
        );
        (self.audit)(
            "voquic_leave",
            json!({"peer_id": m.peer, "device": m.device, "room": rid, "member": id, "reason": reason}),
        );
        if empty {
            g.rooms.remove(rid);
        }
    }

    fn broadcast(g: &Inner<L>, rid: &str, msg: &Value, skip: Option<u16>) {
        let Some(room) = g.rooms.get(rid) else { return };
        for m in room.members.values() {
            if Some(m.id) == skip {
                continue;
            }
            if let Some(s) = m.session.and_then(|sid| g.sessions.get(&sid)) {
                s.link.send_control(msg.clone());
            }
        }
    }

    fn reply(g: &Inner<L>, sid: SessionId, msg: Value) {
        if let Some(s) = g.sessions.get(&sid) {
            s.link.send_control(msg);
        }
    }

    /// Handles one control message from a session.
    pub fn on_control(&self, sid: SessionId, msg: &Value) {
        let mut g = self.inner.lock();
        if !g.sessions.contains_key(&sid) {
            return;
        }
        let t = msg.get("t").and_then(Value::as_str).unwrap_or("");
        if t == "ping" {
            Self::reply(&g, sid, json!({"t": "pong", "c": msg.get("c").cloned().unwrap_or(Value::Null)}));
            return;
        }
        if t == "hello" {
            self.hello(&mut g, sid, msg);
            return;
        }
        let Some((rid, id)) = g.sessions[&sid].seat.clone() else {
            Self::reply(&g, sid, json!({"t": "error", "reason": "say hello first"}));
            return;
        };
        match t {
            "relay" => {
                let out = json!({"t": "relay", "from": id, "data": msg.get("data").cloned().unwrap_or(Value::Null)});
                match msg.get("to") {
                    None | Some(Value::Null) => Self::broadcast(&g, &rid, &out, Some(id)),
                    Some(to) => {
                        let target = to
                            .as_u64()
                            .and_then(|t| u16::try_from(t).ok())
                            .and_then(|t| g.rooms.get(&rid)?.members.get(&t))
                            .and_then(|m| m.session)
                            .and_then(|s| g.sessions.get(&s));
                        match target {
                            Some(s) => s.link.send_control(out),
                            None => Self::reply(
                                &g,
                                sid,
                                json!({"t": "undeliverable", "to": to, "ref": msg.get("ref").cloned().unwrap_or(Value::Null)}),
                            ),
                        }
                    }
                }
            }
            "impair" => {
                let imp = if self.cfg.lab {
                    Impairment::from_msg(msg)
                } else {
                    Impairment::default()
                };
                let seed = u64::from_le_bytes(random::<8>());
                let s = g.sessions.get_mut(&sid).expect("checked");
                s.lab = imp.is_active().then(|| LabState::new(imp, seed));
                let mut ok = imp.to_json();
                ok["t"] = json!("impair_ok");
                ok["enabled"] = json!(self.cfg.lab);
                s.link.send_control(ok);
            }
            "call" => {
                let ch = msg.get("ch").and_then(Value::as_str).unwrap_or("room");
                let on = msg.get("on").and_then(Value::as_bool).unwrap_or(false) && valid_call(ch);
                let Some(m) = g.rooms.get_mut(&rid).and_then(|r| r.members.get_mut(&id)) else {
                    return;
                };
                let new = if on { ch.to_string() } else { String::new() };
                if m.call != new {
                    (self.audit)(
                        "voquic_call",
                        json!({"peer_id": m.peer, "room": rid, "member": id, "on": on,
                               "kind": if !on { "none" } else if new == "room" { "group" } else { "private" }}),
                    );
                    m.call = new;
                }
            }
            "leave" => {
                self.remove_locked(&mut g, &rid, id, "left");
                if let Some(s) = g.sessions.get_mut(&sid) {
                    s.seat = None;
                    s.link.close("left");
                }
            }
            other => Self::reply(&g, sid, json!({"t": "error", "reason": format!("unknown {other:?}")})),
        }
    }

    fn deny(&self, g: &Inner<L>, sid: SessionId, rid: &str, reason: &str) {
        let s = &g.sessions[&sid];
        (self.audit)("voquic_denied", json!({"peer_id": s.peer, "room": rid, "reason": reason}));
        s.link.send_control(json!({"t": "error", "reason": reason}));
    }

    fn hello(&self, g: &mut Inner<L>, sid: SessionId, msg: &Value) {
        if g.sessions[&sid].seat.is_some() {
            return;
        }
        let rid = msg.get("room").and_then(Value::as_str).unwrap_or("");
        let auth = msg.get("auth").and_then(Value::as_str).and_then(parse_auth);
        let (peer, device) = {
            let s = &g.sessions[&sid];
            (s.peer.clone(), s.device.clone())
        };
        let name = clean_name(msg.get("name"), &device);
        let (Some(auth), true) = (auth, valid_room(rid)) else {
            Self::reply(g, sid, json!({"t": "error", "reason": "bad room link"}));
            return;
        };

        // Resume: same seat, same member id. Only the device that owns the
        // seat may resume it.
        if let Some((trid, tid)) = msg.get("token").and_then(Value::as_str).and_then(|t| g.tokens.get(t)).cloned() {
            let owner_ok = trid == rid && g.rooms.get(&trid).and_then(|r| r.members.get(&tid)).is_some_and(|m| m.peer == peer);
            if owner_ok {
                let room = g.rooms.get_mut(&trid).expect("checked");
                let m = room.members.get_mut(&tid).expect("checked");
                m.grace_gen += 1; // cancels the pending grace timer
                let old = m.session.replace(sid);
                if let Some(old_sid) = old.filter(|o| *o != sid) {
                    if let Some(o) = g.sessions.get_mut(&old_sid) {
                        o.seat = None;
                        o.link.close("resumed elsewhere");
                    }
                }
                g.sessions.get_mut(&sid).expect("checked").seat = Some((trid.clone(), tid));
                let welcome = self.welcome(g, &trid, tid, sid, true);
                Self::reply(g, sid, welcome);
                Self::broadcast(g, &trid, &json!({"t": "member_state", "id": tid, "state": "online"}), Some(tid));
                (self.audit)(
                    "voquic_join",
                    json!({"peer_id": peer, "device": device, "room": trid, "member": tid, "resumed": true}),
                );
                return;
            }
        }

        if !g.rooms.contains_key(rid) {
            if g.rooms.len() >= self.cfg.max_rooms {
                self.deny(g, sid, rid, "server busy");
                return;
            }
            g.rooms.insert(
                rid.to_string(),
                Room {
                    verifier: auth,
                    members: BTreeMap::new(),
                    next: 1,
                },
            );
        }
        let room = g.rooms.get_mut(rid).expect("present");
        if !bool::from(subtle::ConstantTimeEq::ct_eq(&room.verifier[..], &auth[..])) {
            if room.members.is_empty() {
                g.rooms.remove(rid);
            }
            self.deny(g, sid, rid, "wrong room key");
            return;
        }
        if room.members.len() >= self.cfg.max_members {
            self.deny(g, sid, rid, "room is full");
            return;
        }
        let id = room.new_id();
        let token = b64url(&random::<18>());
        room.members.insert(
            id,
            Member {
                id,
                uid: hex(&random::<6>()),
                name,
                peer: peer.clone(),
                device: device.clone(),
                token: token.clone(),
                session: Some(sid),
                call: String::new(),
                grace_gen: 0,
            },
        );
        g.tokens.insert(token, (rid.to_string(), id));
        g.sessions.get_mut(&sid).expect("checked").seat = Some((rid.to_string(), id));
        self.stats.joins.fetch_add(1, Ordering::Relaxed);
        let welcome = self.welcome(g, rid, id, sid, false);
        Self::reply(g, sid, welcome);
        let info = g.rooms[rid].members[&id].info();
        Self::broadcast(g, rid, &json!({"t": "member_join", "member": info}), Some(id));
        (self.audit)(
            "voquic_join",
            json!({"peer_id": peer, "device": device, "room": rid, "member": id, "resumed": false,
                   "members": g.rooms[rid].members.len()}),
        );
    }

    fn welcome(&self, g: &Inner<L>, rid: &str, id: u16, sid: SessionId, resumed: bool) -> Value {
        let room = &g.rooms[rid];
        let me = &room.members[&id];
        let mut you = me.info();
        you["token"] = json!(me.token);
        let link = &g.sessions[&sid].link;
        let mut conn = link.conn_info();
        conn["addr"] = json!(link.addr());
        json!({
            "t": "welcome",
            "proto": PROTO,
            "resumed": resumed,
            "you": you,
            "members": room.members.values().filter(|o| o.id != id).map(Member::info).collect::<Vec<_>>(),
            "conn": conn,
            "features": {"lab": self.cfg.lab, "maxMembers": self.cfg.max_members, "maxDatagram": self.cfg.max_datagram},
        })
    }

    /// Notifies the session's member that its network path changed while the
    /// post-quantum session (and the QUIC connection) stayed the same.
    pub fn on_path_change(&self, sid: SessionId, from: &str, to: &str) {
        let g = self.inner.lock();
        if let Some(s) = g.sessions.get(&sid) {
            let mut m = s.link.conn_info();
            m["t"] = json!("path");
            m["from"] = json!(from);
            m["to"] = json!(to);
            s.link.send_control(m);
        }
    }

    /// Relays one voice datagram to the members in the sender's call.
    pub fn on_datagram(&self, sid: SessionId, data: &[u8]) {
        if data.len() < 4 || data.len() > self.cfg.max_datagram || data[0] != DG_VOICE {
            return;
        }
        let mut g = self.inner.lock();
        let rate = self.cfg.max_datagrams_per_sec as f64;
        let Some(s) = g.sessions.get_mut(&sid) else { return };
        let now = Instant::now();
        s.bucket.tokens = (s.bucket.tokens + now.duration_since(s.bucket.last).as_secs_f64() * rate).min(rate);
        s.bucket.last = now;
        if s.bucket.tokens < 1.0 {
            self.stats.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        s.bucket.tokens -= 1.0;
        let Some((rid, id)) = s.seat.clone() else { return };
        let Some(room) = g.rooms.get(&rid) else { return };
        let Some(me) = room.members.get(&id) else { return };
        if me.call.is_empty() {
            return;
        }
        let to = u16::from_be_bytes([data[1], data[2]]);
        let mut out = Vec::with_capacity(data.len());
        out.push(DG_VOICE);
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&data[3..]);
        let out = Bytes::from(out);
        let call = me.call.clone();
        let targets: Vec<SessionId> = room
            .members
            .values()
            .filter(|o| o.id != id && (to == 0 || o.id == to) && o.call == call)
            .filter_map(|o| o.session)
            .collect();
        for t in targets {
            let Some(ts) = g.sessions.get_mut(&t) else { continue };
            self.stats.datagrams.fetch_add(1, Ordering::Relaxed);
            self.stats.bytes.fetch_add(out.len() as u64, Ordering::Relaxed);
            match ts.lab.as_mut().map(|l| l.fate(out.len(), now)) {
                None => ts.link.send_datagram(out.clone()),
                Some(Fate::Drop) => {}
                Some(Fate::Deliver(d)) if d < Duration::from_millis(1) => ts.link.send_datagram(out.clone()),
                Some(Fate::Deliver(d)) => {
                    let pending = ts.lab_pending.clone();
                    if pending.fetch_add(1, Ordering::Relaxed) >= MAX_LAB_PENDING {
                        pending.fetch_sub(1, Ordering::Relaxed);
                        continue;
                    }
                    let (link, pkt) = (ts.link.clone(), out.clone());
                    tokio::spawn(async move {
                        tokio::time::sleep(d).await;
                        link.send_datagram(pkt);
                        pending.fetch_sub(1, Ordering::Relaxed);
                    });
                }
            }
        }
    }

    /// Validates a file pipe from `sid` and returns where it goes.
    pub fn pipe_route(&self, sid: SessionId, header: &Value) -> Result<PipeRoute<L>, &'static str> {
        let g = self.inner.lock();
        let s = g.sessions.get(&sid).ok_or("no VoQUIC session on this connection")?;
        let (rid, id) = s.seat.clone().ok_or("not in a room")?;
        let to = header
            .get("to")
            .and_then(Value::as_u64)
            .and_then(|t| u16::try_from(t).ok())
            .ok_or("pipe header has no receiver")?;
        let room = g.rooms.get(&rid).ok_or("room is gone")?;
        let target = room.members.get(&to).filter(|m| m.id != id).ok_or("no such member")?;
        let tsess = target.session.and_then(|t| g.sessions.get(&t)).ok_or("member is offline")?;
        let file_id: String = header
            .get("fileId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .chars()
            .take(64)
            .collect();
        let chunk = header.get("chunk").and_then(Value::as_u64).unwrap_or(0);
        self.stats.pipes.fetch_add(1, Ordering::Relaxed);
        Ok(PipeRoute {
            target: tsess.link.clone(),
            header: json!({"from": id, "fileId": file_id, "chunk": chunk}),
            room: rid.clone(),
            from_peer: room.members[&id].peer.clone(),
            to_peer: target.peer.clone(),
        })
    }

    pub fn add_file_bytes(&self, n: u64) {
        self.stats.file_bytes.fetch_add(n, Ordering::Relaxed);
    }

    /// Counters for the status file and metrics.
    pub fn snapshot(&self) -> Value {
        let (rooms, members, online, in_call) = {
            let g = self.inner.lock();
            let members: Vec<&Member> = g.rooms.values().flat_map(|r| r.members.values()).collect();
            (
                g.rooms.len(),
                members.len(),
                members.iter().filter(|m| m.session.is_some()).count(),
                members.iter().filter(|m| !m.call.is_empty()).count(),
            )
        };
        let l = |a: &AtomicU64| a.load(Ordering::Relaxed);
        json!({"rooms": rooms, "members": members, "online": online, "in_call": in_call,
               "voice_datagrams": l(&self.stats.datagrams), "voice_bytes": l(&self.stats.bytes),
               "voice_dropped": l(&self.stats.dropped), "file_pipes": l(&self.stats.pipes),
               "file_bytes": l(&self.stats.file_bytes), "joins": l(&self.stats.joins)})
    }
}

#[cfg(test)]
mod tests;
