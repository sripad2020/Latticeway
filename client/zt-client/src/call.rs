//! `lwclient call`: VoQUIC rooms from the terminal.
//!
//! Speaks exactly the protocol of the desktop app's room engine, so terminal
//! and desktop users share rooms: signed introductions bound to the enrolled
//! identity, post-quantum pairwise keys, end-to-end encrypted and signed chat
//! with hash chains, private messages, group and private 1:1 calls, whisper,
//! and voice (Opus, redundancy, jitter buffer) when built with the `audio`
//! feature.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context};
use aws_lc_rs::{aead, digest, hkdf};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use serde_json::{json, Value};
use tokio::io::AsyncBufReadExt;
use tokio::sync::mpsc;
use zt_core::identity::IdentityKeyPair;

use zt_core::config::ClientConfig;

use crate::client::Client;
use crate::voquic::{e2e, Event, Room};

// ---------------------------------------------------------------------------
// Room crypto: the same constructions as the room engine's crypto.js
// ---------------------------------------------------------------------------

const B32: &[u8] = b"abcdefghijkmnpqrstuvwxyz23456789";

/// A fresh room code: 10-character room id and a 256-bit secret.
pub fn new_room_code() -> String {
    let r: [u8; 10] = zt_core::crypto::random().expect("rng");
    let id: String = r.iter().map(|x| B32[*x as usize % B32.len()] as char).collect();
    let secret: [u8; 32] = zt_core::crypto::random().expect("rng");
    format!("{id}.{}", B64.encode(secret))
}

pub fn parse_room_code(code: &str) -> anyhow::Result<(String, String)> {
    let code = code.trim().rsplit('#').next().unwrap_or("");
    let (id, secret) = code.split_once('.').context("a room code looks like abcd1234.SECRET")?;
    let ok_id = (6..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let ok_secret = (16..=64).contains(&secret.len()) && secret.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !ok_id || !ok_secret {
        bail!("that is not a valid room code");
    }
    Ok((id.to_string(), secret.to_string()))
}

struct Len32;
impl hkdf::KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

fn hkdf32(ikm: &[u8], salt: &[u8], info: &[u8]) -> anyhow::Result<[u8; 32]> {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(ikm);
    let mut out = [0u8; 32];
    prk.expand(&[info], Len32)
        .map_err(|_| anyhow::anyhow!("hkdf"))?
        .fill(&mut out)
        .map_err(|_| anyhow::anyhow!("hkdf"))?;
    Ok(out)
}

/// (room key, join proof) from the room secret.
pub fn derive_room(room_id: &str, secret: &str) -> anyhow::Result<([u8; 32], String)> {
    let ikm = B64.decode(secret).context("room secret")?;
    let salt = format!("zt-voquic:{room_id}");
    let key = hkdf32(&ikm, salt.as_bytes(), b"room-key")?;
    let auth = hkdf32(&ikm, salt.as_bytes(), b"join-proof")?;
    Ok((key, hex(&auth)))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn sha256_hex(b: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, b).as_ref())
}

/// AES-256-GCM: `iv(12) || ciphertext || tag`, as WebCrypto produces it.
pub fn seal(key: &[u8; 32], plain: &[u8]) -> Vec<u8> {
    let iv: [u8; 12] = zt_core::crypto::random().expect("rng");
    let k = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, key).expect("key"));
    let mut buf = plain.to_vec();
    k.seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(iv), aead::Aad::empty(), &mut buf)
        .expect("seal");
    let mut out = iv.to_vec();
    out.extend_from_slice(&buf);
    out
}

pub fn open(key: &[u8; 32], packed: &[u8]) -> Option<Vec<u8>> {
    if packed.len() < 12 + 16 {
        return None;
    }
    let k = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, key).ok()?);
    let nonce = aead::Nonce::try_assume_unique_for_key(&packed[..12]).ok()?;
    let mut buf = packed[12..].to_vec();
    let n = k.open_in_place(nonce, aead::Aad::empty(), &mut buf).ok()?.len();
    buf.truncate(n);
    Some(buf)
}

fn seal_json(key: &[u8; 32], v: &Value) -> String {
    B64.encode(seal(key, v.to_string().as_bytes()))
}

fn open_json(key: &[u8; 32], s: &str) -> Option<Value> {
    serde_json::from_slice(&open(key, &B64.decode(s).ok()?)?).ok()
}

fn key32(b64: &str) -> Option<[u8; 32]> {
    B64.decode(b64).ok()?.try_into().ok()
}

fn pair_context(room: &str, a: &str, b: &str) -> String {
    let (x, y) = if a <= b { (a, b) } else { (b, a) };
    format!("{room}|{x}|{y}")
}

// ---------------------------------------------------------------------------
// Session state
// ---------------------------------------------------------------------------

#[derive(Default, Clone)]
struct Member {
    id: u16,
    uid: String,
    name: String,
    peer: String,
    device: String,
    online: bool,
    ident: Option<String>,
    msg_key: Option<[u8; 32]>,
    pair_key: Option<[u8; 32]>,
    pending_kem: Option<Value>,
    in_call: Option<&'static str>,
    verified: bool,
}

/// An active call: channel ("room" or "p:<hex>"), voice key and, for a private call, the peer.
#[derive(Clone)]
pub struct CallInfo {
    pub ch: String,
    pub key: [u8; 32],
    pub peer: Option<u16>,
}

struct Ring {
    peer: u16,
    ch: String,
    key: [u8; 32],
    incoming: bool,
    at: Instant,
}

struct Session {
    room_id: String,
    room_key: [u8; 32],
    identity: Arc<IdentityKeyPair>,
    ident_b64: String,
    peer: String,
    keyring: e2e::Keyring,
    msg_key: [u8; 32],
    me: Option<Member>,
    members: HashMap<u16, Member>,
    seq: u64,
    prev: String,
    call: Option<CallInfo>,
    ring: Option<Ring>,
    whisper: u16,
    muted: bool,
    /// Seat resume token from the last welcome.
    token: Option<String>,
}

fn say(line: impl AsRef<str>) {
    println!("{}", line.as_ref());
}

impl Session {
    fn name_of(&self, id: u16) -> String {
        self.members.get(&id).map(|m| m.name.clone()).unwrap_or_else(|| format!("#{id}"))
    }

    fn find(&self, who: &str) -> Option<u16> {
        let w = who.trim_start_matches('@').to_lowercase();
        self.members
            .values()
            .find(|m| m.name.to_lowercase() == w || m.device.to_lowercase() == w || m.id.to_string() == w)
            .map(|m| m.id)
    }

    fn room_relay(&self, inner: &Value, to: Option<u16>) -> Value {
        let mut m = json!({"t": "relay", "data": {"r": seal_json(&self.room_key, inner)}});
        if let Some(t) = to {
            m["to"] = json!(t);
        }
        m
    }

    fn pair_relay(&self, to: u16, inner: &Value) -> anyhow::Result<Value> {
        let key = self
            .members
            .get(&to)
            .and_then(|m| m.pair_key)
            .context("no private key with that member yet")?;
        Ok(json!({"t": "relay", "to": to, "data": {"p": seal_json(&key, inner)}}))
    }

    fn intro_bytes(&self, uid: &str, name: &str, peer: &str, ident: &str, kem: &str, msg_key: &str) -> Vec<u8> {
        json!(["intro", self.room_id, uid, name, peer, ident, kem, msg_key])
            .to_string()
            .into_bytes()
    }

    fn intro(&self) -> anyhow::Result<Value> {
        let me = self.me.as_ref().context("not joined")?;
        let kem = B64.encode(self.keyring.offer(&self.room_id)?);
        let mk = B64.encode(self.msg_key);
        let sig = e2e::sign(
            &self.identity,
            "intro",
            &self.intro_bytes(&me.uid, &me.name, &self.peer, &self.ident_b64, &kem, &mk),
        )?;
        Ok(
            json!({"k": "intro", "uid": me.uid, "name": me.name, "peer": self.peer, "ident": self.ident_b64,
                  "kem": kem, "msgKey": mk, "sig": B64.encode(sig)}),
        )
    }

    fn kem_bytes(&self, from: &str, to: &str, offer_hash: &str, reply: &str) -> Vec<u8> {
        json!(["kem", self.room_id, from, to, offer_hash, reply]).to_string().into_bytes()
    }

    fn verify(ident: &str, peer: &str, purpose: &str, data: &[u8], sig: &str) -> bool {
        match (B64.decode(ident), B64.decode(sig)) {
            (Ok(i), Ok(s)) => e2e::verify(&i, peer, purpose, data, &s).is_ok(),
            _ => false,
        }
    }

    /// Handles an introduction; returns messages to send (our KEM answer).
    fn on_intro(&mut self, from: u16, d: &Value) -> anyhow::Result<Vec<Value>> {
        let s = |k: &str| d.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let (uid, name, peer, ident, kem, mk, sig) = (s("uid"), s("name"), s("peer"), s("ident"), s("kem"), s("msgKey"), s("sig"));
        let bytes = self.intro_bytes(&uid, &name, &peer, &ident, &kem, &mk);
        let Some(m) = self.members.get(&from) else { return Ok(vec![]) };
        if m.uid != uid {
            return Ok(vec![]);
        }
        if peer != m.peer || !Self::verify(&ident, &m.peer, "intro", &bytes, &sig) {
            say(format!("  ⚠ {}: identity check failed, ignoring their messages", m.name));
            return Ok(vec![]);
        }
        let first = !m.verified;
        let my_uid = self.me.as_ref().map(|m| m.uid.clone()).unwrap_or_default();
        let m = self.members.get_mut(&from).expect("present");
        m.ident = Some(ident);
        m.msg_key = key32(&mk);
        m.name = name;
        m.verified = true;
        if first {
            say(format!("  ✓ {} is device {} (identity verified)", m.name, m.device));
        }
        let mut out = vec![];
        if m.pair_key.is_none() && my_uid < uid {
            let ctx = pair_context(&self.room_id, &my_uid, &uid);
            let (reply, key) = e2e::encapsulate(&B64.decode(&kem)?, ctx.as_bytes())?;
            m.pair_key = Some(key);
            let reply = B64.encode(reply);
            let offer_hash = sha256_hex(&B64.decode(&kem)?);
            let sig = e2e::sign(&self.identity, "kem", &self.kem_bytes(&my_uid, &uid, &offer_hash, &reply))?;
            out.push(self.room_relay(
                &json!({"k": "kem", "uid": my_uid, "to": uid, "reply": reply, "sig": B64.encode(sig)}),
                Some(from),
            ));
        }
        if let Some(p) = self.members.get_mut(&from).and_then(|m| m.pending_kem.take()) {
            out.extend(self.on_kem(from, &p)?);
        }
        Ok(out)
    }

    fn on_kem(&mut self, from: u16, d: &Value) -> anyhow::Result<Vec<Value>> {
        let my_uid = self.me.as_ref().map(|m| m.uid.clone()).unwrap_or_default();
        let s = |k: &str| d.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let (uid, to, reply, sig) = (s("uid"), s("to"), s("reply"), s("sig"));
        let Some(m) = self.members.get_mut(&from) else { return Ok(vec![]) };
        if m.uid != uid || to != my_uid {
            return Ok(vec![]);
        }
        let Some(ident) = m.ident.clone() else {
            m.pending_kem = Some(d.clone());
            return Ok(vec![]);
        };
        let peer = m.peer.clone();
        let offer_hash = sha256_hex(&self.keyring.offer(&self.room_id)?);
        if !Self::verify(&ident, &peer, "kem", &self.kem_bytes(&uid, &to, &offer_hash, &reply), &sig) {
            return Ok(vec![]);
        }
        let ctx = pair_context(&self.room_id, &my_uid, &uid);
        let key = self.keyring.decapsulate(&self.room_id, &B64.decode(&reply)?, ctx.as_bytes())?;
        if let Some(m) = self.members.get_mut(&from) {
            m.pair_key = Some(key);
        }
        Ok(vec![])
    }

    /// A signed, encrypted chat message (group, or private when `to` is set).
    fn chat(&mut self, text: &str, to: Option<u16>) -> anyhow::Result<Value> {
        let me = self.me.clone().context("not joined")?;
        let id = B64.encode(zt_core::crypto::random::<12>()?);
        let ts = zt_core::now_millis();
        let mut body = json!({"id": id, "uid": me.uid, "name": me.name, "ts": ts, "text": text.chars().take(4000).collect::<String>()});
        let target = match to {
            Some(t) => Some(self.members.get(&t).cloned().context("no such member")?),
            None => None,
        };
        if let Some(t) = &target {
            body["to"] = json!(t.uid);
        } else {
            self.seq += 1;
            body["seq"] = json!(self.seq);
            body["prev"] = json!(self.prev);
        }
        let bytes = body.to_string().into_bytes();
        if target.is_none() {
            self.prev = sha256_hex(&bytes);
        }
        let key = match &target {
            Some(t) => t.pair_key.context("waiting for their keys")?,
            None => self.msg_key,
        };
        let mut env = json!({"id": id, "from": me.uid, "ts": ts, "ct": B64.encode(seal(&key, &bytes)),
                             "sig": B64.encode(e2e::sign(&self.identity, "msg", &bytes)?)});
        match target {
            Some(t) => {
                env["to"] = json!(t.uid);
                env["peer"] = json!(t.uid);
                env["dm"] = json!(true);
                self.pair_relay(t.id, &json!({"k": "dm", "env": env}))
            }
            None => Ok(self.room_relay(&json!({"k": "msg", "env": env}), None)),
        }
    }

    fn on_envelope(&self, from: u16, env: &Value, dm: bool) {
        let Some(m) = self.members.get(&from) else { return };
        if env.get("from").and_then(Value::as_str) != Some(m.uid.as_str()) {
            return;
        }
        let key = if dm { m.pair_key } else { m.msg_key };
        let (Some(key), Some(ident)) = (key, m.ident.as_ref()) else {
            return;
        };
        let Some(bytes) = env
            .get("ct")
            .and_then(Value::as_str)
            .and_then(|c| B64.decode(c).ok())
            .and_then(|c| open(&key, &c))
        else {
            return;
        };
        let Ok(body) = serde_json::from_slice::<Value>(&bytes) else {
            return;
        };
        let ok = Self::verify(ident, &m.peer, "msg", &bytes, env.get("sig").and_then(Value::as_str).unwrap_or(""));
        let text = body.get("text").and_then(Value::as_str).unwrap_or("");
        let badge = if ok { "✓" } else { "⚠ bad signature" };
        if dm {
            say(format!("🔒 {} → you: {text}   {badge}", m.name));
        } else {
            say(format!("{}: {text}   {badge}", m.name));
        }
    }
}

// ---------------------------------------------------------------------------
// The interactive session
// ---------------------------------------------------------------------------

const HELP: &str = "\
commands:
  <text>                 message the room (signed, end-to-end encrypted)
  /msg <name> <text>     private message
  /who                   members, devices and call state
  /call                  join or leave the group call
  /ring <name>           private 1:1 call       /accept  /decline  /hang
  /whisper [<name>]      speak only to one member in the group call (no name: stop)
  /mute                  toggle microphone
  /stats                 voice statistics (packets, loss, concealment, bitrate)
  /code                  show the room code again
  /quit                  leave the room (your messages are shredded everywhere)";

pub struct Options {
    pub code: String,
    pub name: Option<String>,
    pub join_call: bool,
    pub tone: bool,
}

/// Runs one room from the terminal until /quit. If the connection drops, it
/// reconnects and resumes the same seat (within the gateway's grace period).
pub async fn run(cfg: ClientConfig, identity: Arc<IdentityKeyPair>, opts: Options) -> anyhow::Result<()> {
    let (room_id, secret) = parse_room_code(&opts.code)?;
    let (room_key, auth) = derive_room(&room_id, &secret)?;
    let peer = identity.peer_id().to_string();
    let name = opts.name.clone().unwrap_or_else(|| cfg.client.name.clone());
    let mut s = Session {
        room_id: room_id.clone(),
        room_key,
        ident_b64: B64.encode(e2e::public_identity(&identity)),
        identity: identity.clone(),
        peer,
        keyring: e2e::Keyring::default(),
        msg_key: zt_core::crypto::random()?,
        me: None,
        members: HashMap::new(),
        seq: 0,
        prev: "0".into(),
        call: None,
        ring: None,
        whisper: 0,
        muted: false,
        token: None,
    };
    let (line_tx, mut lines) = mpsc::channel::<String>(64);
    tokio::spawn(async move {
        let mut r = tokio::io::BufReader::new(tokio::io::stdin()).lines();
        loop {
            match r.next_line().await {
                Ok(Some(l)) => {
                    if line_tx.send(l).await.is_err() {
                        break;
                    }
                }
                Ok(None) => {
                    tracing::debug!("stdin closed");
                    break;
                }
                Err(e) => {
                    tracing::debug!("stdin error: {e}");
                    break;
                }
            }
        }
    });
    let mut voice: Option<crate::audio::VoiceHandle> = None;
    let mut lost_at: Option<Instant> = None;
    loop {
        let client = match Client::connect(cfg.clone(), identity.clone()).await {
            Ok(c) => Arc::new(c),
            Err(e) if lost_at.is_some_and(|t| t.elapsed() < SEAT_GRACE) => {
                say(format!("  reconnecting… ({e:#})"));
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
            Err(e) => return Err(e),
        };
        let (_hb, hb_rx) = tokio::sync::watch::channel(false);
        client.spawn_heartbeats(hb_rx);
        let (room, events) = Room::open(&client).await?;
        let room = Arc::new(room);
        room.try_send(
            json!({"t": "hello", "room": room_id, "auth": auth, "name": name, "token": s.token})
                .to_string()
                .into_bytes(),
        )?;
        match session_loop(&mut s, &room, events, &mut lines, &mut voice, &opts).await? {
            Outcome::Quit => {
                // Stops the audio before the connection closes.
                let _ = voice.take();
                client.shutdown().await;
                return Ok(());
            }
            Outcome::Final(why) => {
                // Stops the audio before the connection closes.
                let _ = voice.take();
                bail!("{why}");
            }
            Outcome::Lost(why) => {
                say(format!("— connection lost ({why}); resuming your seat…"));
                voice = None;
                lost_at = Some(Instant::now());
            }
        }
    }
}

const SEAT_GRACE: Duration = Duration::from_secs(30);

enum Outcome {
    Quit,
    Lost(String),
    Final(String),
}

async fn session_loop(
    s: &mut Session,
    room: &Arc<Room>,
    mut events: mpsc::Receiver<Event>,
    lines: &mut mpsc::Receiver<String>,
    voice: &mut Option<crate::audio::VoiceHandle>,
    opts: &Options,
) -> anyhow::Result<Outcome> {
    let send = |v: Value| room.try_send(v.to_string().into_bytes());
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut final_reason: Option<String> = None;
    loop {
        tokio::select! {
            ev = events.recv() => {
                let Some(ev) = ev else { return Ok(Outcome::Lost("room closed".into())) };
                match ev {
                    Event::Control(raw) => {
                        let Ok(m) = serde_json::from_slice::<Value>(&raw) else { continue };
                        if m["t"] == "closed" {
                            let r = m["reason"].as_str().unwrap_or("").to_string();
                            if ["left", "resumed elsewhere", "client revoked", "trust revoked"].iter().any(|x| r.contains(x)) {
                                final_reason = Some(r);
                            }
                        }
                        if m["t"] == "error" && s.me.is_none() {
                            return Ok(Outcome::Final(format!("the gateway refused: {}", m["reason"].as_str().unwrap_or(""))));
                        }
                        for out in on_control(s, &m, opts, room, voice)? {
                            send(out)?;
                        }
                    }
                    Event::Datagram(d) => {
                        if let Some(v) = voice.as_ref() {
                            v.incoming(&d);
                        }
                    }
                    Event::PipeOpen { .. } | Event::PipeData { .. } | Event::PipeEnd { .. } | Event::PipeReset { .. } => {}
                    Event::Closed(why) => {
                        return Ok(match final_reason.take() {
                            Some(r) => Outcome::Final(format!("the gateway ended this seat: {r}")),
                            None => Outcome::Lost(why),
                        });
                    }
                }
            }
            line = lines.recv() => {
                let Some(line) = line else { return Ok(Outcome::Quit) };
                match on_line(s, line.trim(), room, voice, opts) {
                    Ok(Action::Quit) => {
                        send(json!({"t": "leave"}))?;
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        return Ok(Outcome::Quit);
                    }
                    Ok(Action::Send(out)) => for m in out { send(m)?; },
                    Err(e) => say(format!("  ! {e:#}")),
                }
            }
            _ = tick.tick() => {
                send(json!({"t": "ping", "c": zt_core::now_millis()}))?;
                if let Some(r) = &s.ring {
                    if r.at.elapsed() > Duration::from_secs(30) {
                        let r = s.ring.take().expect("present");
                        if !r.incoming {
                            if let Ok(m) = s.pair_relay(r.peer, &json!({"k": "pcall", "a": "cancel", "ch": r.ch})) { send(m)?; }
                            say(format!("  {} didn't answer", s.name_of(r.peer)));
                        } else {
                            say(format!("  missed private call from {}", s.name_of(r.peer)));
                        }
                    }
                }
                if let Some(v) = voice.as_ref() {
                    for (to, rep) in v.reports() {
                        let mut r = rep;
                        r["k"] = json!("fec");
                        send(s.room_relay(&r, Some(to)))?;
                    }
                }
            }
        }
    }
}

fn start_voice(
    s: &mut Session,
    room: &Arc<Room>,
    call: CallInfo,
    tone: bool,
    voice: &mut Option<crate::audio::VoiceHandle>,
) -> anyhow::Result<Vec<Value>> {
    *voice = None;
    let v = crate::audio::VoiceHandle::start(room.clone(), call.key, tone)?;
    v.set_whisper(0);
    v.set_muted(s.muted);
    *voice = Some(v);
    let private = call.peer.is_some();
    let out = vec![
        json!({"t": "call", "on": true, "ch": call.ch}),
        s.room_relay(&json!({"k": "call", "on": true, "priv": private, "muted": s.muted}), None),
    ];
    say(match call.peer {
        Some(p) => format!("  🔒 private call with {} · Opus over QUIC datagrams", s.name_of(p)),
        None => "  🎙 joined the group call · Opus over QUIC datagrams".to_string(),
    });
    s.call = Some(call);
    s.whisper = 0;
    Ok(out)
}

fn stop_voice(s: &mut Session, voice: &mut Option<crate::audio::VoiceHandle>) -> Vec<Value> {
    if s.call.take().is_none() {
        return vec![];
    }
    *voice = None;
    say("  left the call");
    vec![
        json!({"t": "call", "on": false}),
        s.room_relay(&json!({"k": "call", "on": false, "priv": false, "muted": false}), None),
    ]
}

fn on_control(
    s: &mut Session,
    m: &Value,
    opts: &Options,
    room: &Arc<Room>,
    voice: &mut Option<crate::audio::VoiceHandle>,
) -> anyhow::Result<Vec<Value>> {
    let mut out = vec![];
    let member_from = |v: &Value| Member {
        id: v["id"].as_u64().unwrap_or(0) as u16,
        uid: v["uid"].as_str().unwrap_or("").into(),
        name: v["name"].as_str().unwrap_or("").into(),
        peer: v["peer"].as_str().unwrap_or("").into(),
        device: v["device"].as_str().unwrap_or("").into(),
        online: v["state"] == "online",
        ..Default::default()
    };
    match m["t"].as_str().unwrap_or("") {
        "welcome" => {
            let me = member_from(&m["you"]);
            say(format!(
                "— joined room {} as {} (device {}) · {} other member(s) · post-quantum session {}",
                s.room_id,
                me.name,
                me.device,
                m["members"].as_array().map(|a| a.len()).unwrap_or(0),
                &m["conn"]["session"].as_str().unwrap_or("")[..8.min(m["conn"]["session"].as_str().unwrap_or("").len())]
            ));
            if m["resumed"] == false {
                s.seq = 0;
                s.prev = "0".into();
                s.members.clear();
            } else {
                say("  ✓ same seat resumed, nothing lost");
            }
            s.token = m["you"]["token"].as_str().map(String::from);
            s.me = Some(me);
            for v in m["members"].as_array().cloned().unwrap_or_default() {
                let mm = member_from(&v);
                say(format!(
                    "  · {} ({}){}",
                    mm.name,
                    mm.device,
                    if mm.online { "" } else { " reconnecting" }
                ));
                s.members.entry(mm.id).or_insert(mm);
            }
            out.push(s.room_relay(&s.intro()?, None));
            if let Some(c) = s.call.clone() {
                // back after a reconnect: rejoin the same call on the new connection
                *voice = Some(crate::audio::VoiceHandle::start(room.clone(), c.key, opts.tone)?);
                if let Some(v) = voice.as_ref() {
                    v.set_muted(s.muted);
                    v.set_whisper(s.whisper);
                }
                out.push(json!({"t": "call", "on": true, "ch": c.ch}));
            } else if opts.join_call {
                out.extend(start_voice(
                    s,
                    room,
                    CallInfo {
                        ch: "room".into(),
                        key: s.room_key,
                        peer: None,
                    },
                    opts.tone,
                    voice,
                )?);
            }
            say("  type /help for commands");
        }
        "member_join" => {
            let mm = member_from(&m["member"]);
            say(format!("— {} joined (device {})", mm.name, mm.device));
            let id = mm.id;
            s.members.insert(id, mm);
            out.push(s.room_relay(&s.intro()?, Some(id)));
            if s.call.is_some() {
                out.push(s.room_relay(
                    &json!({"k": "call", "on": true, "priv": s.call.as_ref().is_some_and(|c| c.peer.is_some()), "muted": s.muted}),
                    Some(id),
                ));
            }
        }
        "member_leave" => {
            let id = m["id"].as_u64().unwrap_or(0) as u16;
            if let Some(gone) = s.members.remove(&id) {
                say(format!(
                    "— {} left ({}); their keys and messages are shredded",
                    gone.name,
                    m["reason"].as_str().unwrap_or("")
                ));
            }
            if s.call.as_ref().and_then(|c| c.peer) == Some(id) {
                out.extend(stop_voice(s, voice));
            }
            if s.ring.as_ref().map(|r| r.peer) == Some(id) {
                s.ring = None;
            }
        }
        "member_state" => {
            let id = m["id"].as_u64().unwrap_or(0) as u16;
            let online = m["state"] == "online";
            if let Some(mm) = s.members.get_mut(&id) {
                mm.online = online;
                say(format!("— {} {}", mm.name, if online { "is back" } else { "is reconnecting…" }));
            }
        }
        "path" => say(format!(
            "— network switched {} → {} · same post-quantum session, call kept",
            m["from"].as_str().unwrap_or("?"),
            m["to"].as_str().unwrap_or("?")
        )),
        "relay" => {
            let from = m["from"].as_u64().unwrap_or(0) as u16;
            let data = &m["data"];
            let (d, private) = if let Some(r) = data["r"].as_str() {
                (open_json(&s.room_key, r), false)
            } else if let (Some(p), Some(k)) = (data["p"].as_str(), s.members.get(&from).and_then(|m| m.pair_key)) {
                (open_json(&k, p), true)
            } else {
                (None, false)
            };
            let Some(d) = d else { return Ok(out) };
            match d["k"].as_str().unwrap_or("") {
                "intro" => out.extend(s.on_intro(from, &d)?),
                "kem" => out.extend(s.on_kem(from, &d)?),
                "msg" => s.on_envelope(from, &d["env"], false),
                "dm" if private => s.on_envelope(from, &d["env"], true),
                "call" => {
                    if let Some(mm) = s.members.get_mut(&from) {
                        let now = if d["on"] == true {
                            Some(if d["priv"] == true { "private" } else { "group" })
                        } else {
                            None
                        };
                        if now != mm.in_call {
                            match now {
                                Some("group") => say(format!("  {} joined the group call", mm.name)),
                                Some(_) => say(format!("  {} is on a private call", mm.name)),
                                None => say(format!("  {} left the call", mm.name)),
                            }
                        }
                        mm.in_call = now;
                    }
                }
                "fec" => {
                    if let Some(v) = voice.as_ref() {
                        v.on_report(&d);
                    }
                }
                "pcall" if private => out.extend(on_pcall(s, from, &d, room, opts, voice)?),
                "sync_req" => {
                    // This terminal keeps no history, so it has nothing to offer.
                    out.push(s.room_relay(&json!({"k": "sync_res", "envs": []}), Some(from)));
                }
                _ => {}
            }
        }
        "impair_ok" => {}
        "error" => say(format!("  ! gateway: {}", m["reason"].as_str().unwrap_or(""))),
        "closed" => say(format!("— the gateway ended this seat: {}", m["reason"].as_str().unwrap_or(""))),
        _ => {}
    }
    Ok(out)
}

fn on_pcall(
    s: &mut Session,
    from: u16,
    d: &Value,
    room: &Arc<Room>,
    opts: &Options,
    voice: &mut Option<crate::audio::VoiceHandle>,
) -> anyhow::Result<Vec<Value>> {
    let who = s.name_of(from);
    let ch = d["ch"].as_str().unwrap_or("").to_string();
    let mut out = vec![];
    match d["a"].as_str().unwrap_or("") {
        "ring" => {
            let ok_ch = ch.len() == 26 && ch.starts_with("p:") && ch[2..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
            let key = d["key"].as_str().and_then(key32);
            let (true, Some(key)) = (ok_ch, key) else { return Ok(out) };
            if s.ring.is_some() || s.call.as_ref().is_some_and(|c| c.peer.is_some()) {
                out.push(s.pair_relay(from, &json!({"k": "pcall", "a": "busy", "ch": ch}))?);
                say(format!("  missed a private call from {who} (you were busy)"));
            } else {
                s.ring = Some(Ring {
                    peer: from,
                    ch,
                    key,
                    incoming: true,
                    at: Instant::now(),
                });
                say(format!("📞 {who} is calling you privately · /accept or /decline"));
                print!("\x07");
            }
        }
        "cancel" if s.ring.as_ref().is_some_and(|r| r.incoming && r.peer == from && r.ch == ch) => {
            s.ring = None;
            say(format!("  missed private call from {who}"));
        }
        "decline" | "busy" if s.ring.as_ref().is_some_and(|r| !r.incoming && r.peer == from && r.ch == ch) => {
            s.ring = None;
            say(if d["a"] == "busy" {
                format!("  {who} is on another call")
            } else {
                format!("  {who} declined the call")
            });
        }
        "accept" => {
            if let Some(r) = s.ring.take().filter(|r| !r.incoming && r.peer == from && r.ch == ch) {
                out.extend(stop_voice(s, voice));
                out.extend(start_voice(
                    s,
                    room,
                    CallInfo {
                        ch: r.ch,
                        key: r.key,
                        peer: Some(from),
                    },
                    opts.tone,
                    voice,
                )?);
            }
        }
        "end" if s.call.as_ref().is_some_and(|c| c.peer == Some(from) && c.ch == ch) => {
            say(format!("  {who} ended the call"));
            out.extend(stop_voice(s, voice));
        }
        _ => {}
    }
    Ok(out)
}

/// What a line of input asks for.
enum Action {
    /// Control messages to send (possibly none).
    Send(Vec<Value>),
    /// Leave the room and exit.
    Quit,
}

fn on_line(
    s: &mut Session,
    line: &str,
    room: &Arc<Room>,
    voice: &mut Option<crate::audio::VoiceHandle>,
    opts: &Options,
) -> anyhow::Result<Action> {
    if line.is_empty() {
        return Ok(Action::Send(vec![]));
    }
    if !line.starts_with('/') {
        return Ok(Action::Send(vec![s.chat(line, None)?]));
    }
    let (cmd, rest) = line.split_once(' ').map(|(a, b)| (a, b.trim())).unwrap_or((line, ""));
    let out = match cmd {
        "/help" | "/?" => {
            say(HELP);
            vec![]
        }
        "/quit" | "/leave" | "/exit" => {
            let mut out = vec![];
            if let Some(c) = s.call.as_ref() {
                if let Some(p) = c.peer {
                    out.push(s.pair_relay(p, &json!({"k": "pcall", "a": "end", "ch": c.ch}))?);
                }
            }
            out.extend(stop_voice(s, voice));
            for m in out {
                room.try_send(m.to_string().into_bytes())?;
            }
            return Ok(Action::Quit);
        }
        "/who" => {
            if let Some(me) = &s.me {
                say(format!(
                    "  you: {} · device {} · {}",
                    me.name,
                    me.device,
                    if s.call.is_some() { "in a call" } else { "online" }
                ));
            }
            let mut ms: Vec<&Member> = s.members.values().collect();
            ms.sort_by_key(|m| m.id);
            for m in ms {
                let keys = if !m.verified {
                    "exchanging keys…"
                } else if m.pair_key.is_none() {
                    "agreeing private key…"
                } else {
                    "✓ verified"
                };
                say(format!(
                    "  {:<16} device {:<14} {:<13} {}{}",
                    m.name,
                    m.device,
                    if m.online { "online" } else { "reconnecting" },
                    keys,
                    m.in_call.map(|c| format!(" · {c} call")).unwrap_or_default()
                ));
            }
            vec![]
        }
        "/stats" => {
            match voice.as_ref() {
                Some(v) => {
                    let mut text = v.stats();
                    for m in s.members.values() {
                        text = text.replace(&format!("#{}:", m.id), &format!("{}:", m.name));
                    }
                    say(text);
                }
                None => say("  not in a call"),
            }
            vec![]
        }
        "/code" => {
            say(format!("  room code: {}", opts.code.trim()));
            vec![]
        }
        "/msg" | "/dm" => {
            let (who, text) = rest.split_once(' ').context("usage: /msg <name> <text>")?;
            let id = s.find(who).context("no member with that name")?;
            vec![s.chat(text, Some(id))?]
        }
        "/call" => {
            if s.call.is_some() {
                stop_voice(s, voice)
            } else {
                start_voice(
                    s,
                    room,
                    CallInfo {
                        ch: "room".into(),
                        key: s.room_key,
                        peer: None,
                    },
                    opts.tone,
                    voice,
                )?
            }
        }
        "/ring" => {
            let id = s.find(rest).context("usage: /ring <name>")?;
            if s.ring.is_some() || s.call.as_ref().is_some_and(|c| c.peer.is_some()) {
                bail!("you are already ringing or on a private call");
            }
            let r: [u8; 12] = zt_core::crypto::random()?;
            let ch = format!("p:{}", hex(&r));
            let key: [u8; 32] = zt_core::crypto::random()?;
            let msg = s.pair_relay(id, &json!({"k": "pcall", "a": "ring", "ch": ch, "key": B64.encode(key)}))?;
            s.ring = Some(Ring {
                peer: id,
                ch,
                key,
                incoming: false,
                at: Instant::now(),
            });
            say(format!("  calling {} privately…", s.name_of(id)));
            vec![msg]
        }
        "/accept" => {
            let r = s.ring.take().filter(|r| r.incoming).context("nobody is calling you")?;
            let mut out = vec![s.pair_relay(r.peer, &json!({"k": "pcall", "a": "accept", "ch": r.ch}))?];
            out.extend(stop_voice(s, voice));
            out.extend(start_voice(
                s,
                room,
                CallInfo {
                    ch: r.ch,
                    key: r.key,
                    peer: Some(r.peer),
                },
                opts.tone,
                voice,
            )?);
            out
        }
        "/decline" => {
            let r = s.ring.take().filter(|r| r.incoming).context("nobody is calling you")?;
            vec![s.pair_relay(r.peer, &json!({"k": "pcall", "a": "decline", "ch": r.ch}))?]
        }
        "/hang" | "/end" => {
            let mut out = vec![];
            if let Some(r) = s.ring.take() {
                if !r.incoming {
                    out.push(s.pair_relay(r.peer, &json!({"k": "pcall", "a": "cancel", "ch": r.ch}))?);
                }
            }
            if let Some(c) = s.call.clone() {
                if let Some(p) = c.peer {
                    out.push(s.pair_relay(p, &json!({"k": "pcall", "a": "end", "ch": c.ch}))?);
                }
                out.extend(stop_voice(s, voice));
            }
            out
        }
        "/whisper" => {
            if s.call.as_ref().map(|c| c.ch.as_str()) != Some("room") {
                bail!("join the group call first");
            }
            s.whisper = if rest.is_empty() {
                0
            } else {
                s.find(rest).context("no member with that name")?
            };
            if let Some(v) = voice.as_ref() {
                v.set_whisper(s.whisper);
            }
            say(if s.whisper == 0 {
                "  whisper off".into()
            } else {
                format!("  🤫 whispering only to {}", s.name_of(s.whisper))
            });
            vec![]
        }
        "/mute" => {
            s.muted = !s.muted;
            if let Some(v) = voice.as_ref() {
                v.set_muted(s.muted);
            }
            say(if s.muted { "  muted" } else { "  unmuted" });
            if s.call.is_some() {
                vec![s.room_relay(
                    &json!({"k": "call", "on": true, "priv": s.call.as_ref().is_some_and(|c| c.peer.is_some()), "muted": s.muted}),
                    None,
                )]
            } else {
                vec![]
            }
        }
        other => bail!("unknown command {other}; /help lists them"),
    };
    Ok(Action::Send(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn room_codes_and_crypto() {
        let code = new_room_code();
        let (id, secret) = parse_room_code(&code).unwrap();
        assert_eq!(id.len(), 10);
        assert_eq!(B64.decode(&secret).unwrap().len(), 32);
        assert!(parse_room_code("nope").is_err());
        assert_eq!(parse_room_code(&format!("https://x/room.html#{code}")).unwrap().0, id);
        let (k1, a1) = derive_room(&id, &secret).unwrap();
        let (k2, a2) = derive_room(&id, &secret).unwrap();
        assert_eq!((k1, a1.clone()), (k2, a2));
        assert_eq!(a1.len(), 64);
        let ct = seal(&k1, b"hello");
        assert_eq!(open(&k1, &ct).unwrap(), b"hello");
        assert!(open(&[0u8; 32], &ct).is_none());
        assert_eq!(open_json(&k1, &seal_json(&k1, &json!({"a": 1}))).unwrap()["a"], 1);
    }

    /// Known-answer vectors produced by WebCrypto (the room engine's crypto.js
    /// constructions, run in Node): terminal and desktop derive the same keys
    /// and read each other's ciphertext.
    #[test]
    fn matches_webcrypto() {
        let secret = B64.encode([1u8; 32]);
        let (key, auth) = derive_room("abcdef", &secret).unwrap();
        assert_eq!(auth, "e7b7435e007122166458cfb85eaa185a72e58a527d22e3689310085e4e8e0b15");
        assert_eq!(hex(&key), "6411580442db7a0d0de83681957d4f2dfcd1c9cf4098a69ea1e2fd97835572ec");
        let packed: Vec<u8> = (0..39)
            .map(|i| {
                u8::from_str_radix(
                    &"07070707070707070707070735453522b4eae74a7f12ca77002c02073db709a508810dfaa02cf3"[2 * i..2 * i + 2],
                    16,
                )
                .unwrap()
            })
            .collect();
        assert_eq!(open(&key, &packed).unwrap(), br#"{"k":"msg"}"#);
        assert_eq!(pair_context("r", "b", "a"), "r|a|b");
    }
}
