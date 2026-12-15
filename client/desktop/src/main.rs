//! Latticeway Client desktop application.
//!
//! Guides a staff member through device enrollment, then keeps a supervised
//! post-quantum connection to the gateway: live status, automatic reconnect,
//! file transfer with signed receipts (to the gateway and between devices), and VoQUIC
//! calls, chat and file sharing between enrolled devices.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::Serialize;
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager, Runtime};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;
use zt_client::setup::{self, CLIENT_CONFIG_FILE, ENROLLMENT_REQUEST_FILE};
use zt_client::supervisor::{Status, Supervisor};
use zt_common::enroll::{Capsule, Service};
use zt_core::config::ClientConfig;
use zt_core::identity::IdentityKeyPair;

mod voquic;
use voquic::VoqState;

type CmdResult<T> = Result<T, String>;

fn err<E: std::fmt::Display>(e: E) -> String {
    format!("{e:#}")
}

const MAX_ACTIVITY: usize = 300;
const PARALLEL_TRANSFERS: usize = 3;

#[derive(Debug, Clone, Serialize)]
struct Transfer {
    id: u64,
    name: String,
    path: String,
    size: u64,
    done: u64,
    /// out: queued, waiting (for the recipient), sending, stored, rejected, failed
    /// in:  offered, receiving, received, refused, declined, failed
    state: &'static str,
    /// "out" or "in".
    direction: &'static str,
    /// "gateway" (ZTOP to the organisation) or "device" (ZTOP Direct, end to end).
    kind: &'static str,
    /// The other party: gateway name or device name.
    peer: String,
    peer_id: String,
    message: String,
    stored_name: String,
    started_ms: u64,
    finished_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
struct Activity {
    time_ms: u64,
    tone: &'static str,
    icon: &'static str,
    title: String,
    detail: String,
}

struct Inner {
    profile: PathBuf,
    supervisor: Option<Arc<Supervisor>>,
    forwarder: Option<tauri::async_runtime::JoinHandle<()>>,
    transfers: Vec<Transfer>,
    next_id: u64,
    activity: VecDeque<Activity>,
    /// Unlocked device identity, used to sign end-to-end VoQUIC data.
    identity: Option<Arc<IdentityKeyPair>>,
    device_name: String,
    /// Where files from other devices are saved by default.
    receive_dir: PathBuf,
}

struct AppState {
    inner: Mutex<Inner>,
    transfer_slots: Arc<Semaphore>,
    /// Offers of files from other devices waiting for the user's answer.
    offers: Mutex<std::collections::HashMap<u64, zt_client::direct::IncomingOffer>>,
}

fn default_receive_dir() -> PathBuf {
    std::env::var_os("USERPROFILE")
        .map(|h| PathBuf::from(h).join("Downloads").join("Latticeway"))
        .unwrap_or_else(|| PathBuf::from("Latticeway received"))
}

fn default_profile() -> PathBuf {
    if let Some(p) = std::env::var_os("ZT_CLIENT_PROFILE") {
        return PathBuf::from(p);
    }
    let Some(appdata) = std::env::var_os("APPDATA").map(PathBuf::from) else {
        return PathBuf::from("LatticewayClient");
    };
    let current = appdata.join("Latticeway").join("Client");
    // Profiles created before the product was renamed live under "ZeroTrust".
    let earlier = appdata.join("ZeroTrust").join("Client");
    if !current.exists() && earlier.join("client.toml").exists() {
        return earlier;
    }
    current
}

impl AppState {
    fn profile(&self) -> PathBuf {
        self.inner.lock().profile.clone()
    }

    fn config_path(&self) -> PathBuf {
        self.profile().join(CLIENT_CONFIG_FILE)
    }

    fn supervisor(&self) -> CmdResult<Arc<Supervisor>> {
        self.inner
            .lock()
            .supervisor
            .clone()
            .ok_or_else(|| "The client is locked.".to_string())
    }

    fn log<R: Runtime>(
        &self,
        app: &AppHandle<R>,
        tone: &'static str,
        icon: &'static str,
        title: impl Into<String>,
        detail: impl Into<String>,
    ) {
        let a = Activity {
            time_ms: zt_core::now_millis(),
            tone,
            icon,
            title: title.into(),
            detail: detail.into(),
        };
        {
            let mut g = self.inner.lock();
            g.activity.push_front(a.clone());
            g.activity.truncate(MAX_ACTIVITY);
        }
        let _ = app.emit("activity", a);
    }

    fn update_transfer<R: Runtime>(&self, app: &AppHandle<R>, id: u64, f: impl FnOnce(&mut Transfer)) {
        let snapshot = {
            let mut g = self.inner.lock();
            let Some(t) = g.transfers.iter_mut().find(|t| t.id == id) else {
                return;
            };
            f(t);
            t.clone()
        };
        let _ = app.emit("transfer", snapshot);
    }
}

fn svc_names(v: &[Service]) -> Vec<&'static str> {
    v.iter().map(Service::as_str).collect()
}

fn capsule_json(c: &Capsule) -> Value {
    json!({
        "gateway": c.server_name,
        "address": c.server_addr,
        "gateway_peer_id": c.server_identity.peer_id().to_string(),
        "services": svc_names(&c.services),
        "issued_ms": c.issued_ms,
        "expires_ms": c.expires_ms,
        "require_pq_tls": c.require_pq_tls,
        "addresses": c.addresses(),
        "device_sha256": c.device_sha256,
    })
}

// ---------------------------------------------------------------------------
// State and enrollment
// ---------------------------------------------------------------------------

#[tauri::command]
fn app_state(state: tauri::State<'_, AppState>) -> CmdResult<Value> {
    let profile = state.profile();
    let cfg_path = profile.join(CLIENT_CONFIG_FILE);
    let unlocked = state.inner.lock().supervisor.is_some();
    if !cfg_path.exists() {
        return Ok(json!({"stage": "setup", "profile": profile.display().to_string()}));
    }
    let cfg = ClientConfig::load(&cfg_path).map_err(err)?;
    let peer = setup::key_file_peer_id(&cfg.resolve(&cfg.client.identity_file)).map_err(err)?;
    let cap_path = cfg.resolve(&cfg.client.capsule_file);
    let capsule = std::fs::read_to_string(&cap_path)
        .ok()
        .and_then(|t| serde_json::from_str::<Capsule>(&t).ok());
    let stage = match (&capsule, unlocked) {
        (None, _) => "enroll",
        (Some(_), false) => "locked",
        (Some(_), true) => "unlocked",
    };
    Ok(json!({
        "stage": stage,
        "profile": profile.display().to_string(),
        "name": cfg.client.name,
        "peer_id": peer.to_string(),
        "capsule": capsule.as_ref().map(capsule_json),
        "receive_dir": state.inner.lock().receive_dir.display().to_string(),
    }))
}

#[tauri::command]
async fn create_identity(state: tauri::State<'_, AppState>, name: String, passphrase: String) -> CmdResult<Value> {
    let profile = state.profile();
    let pw = Zeroizing::new(passphrase.into_bytes());
    let name = name.trim().to_string();
    // Real installations always keep the device key in the TPM; the automated
    // tests use a software key so they run on any machine and leave nothing behind.
    let kind = if cfg!(test) { "software" } else { "tpm" };
    let r = tauri::async_runtime::spawn_blocking(move || setup::init_client_opts(&profile, &name, false, Some(&pw), kind))
        .await
        .map_err(err)?
        .map_err(err)?;
    Ok(json!({"peer_id": r.peer_id.to_string(), "request": r.request_path.display().to_string()}))
}

#[tauri::command]
fn export_request(state: tauri::State<'_, AppState>, dest: String) -> CmdResult<()> {
    let src = state.profile().join(ENROLLMENT_REQUEST_FILE);
    std::fs::copy(&src, &dest).map_err(|e| format!("Could not save the request: {e}"))?;
    Ok(())
}

#[tauri::command]
fn inspect_capsule(state: tauri::State<'_, AppState>, path: String) -> CmdResult<Value> {
    let cfg = ClientConfig::load(&state.config_path()).map_err(err)?;
    let me = setup::key_file_peer_id(&cfg.resolve(&cfg.client.identity_file)).map_err(err)?;
    let text = std::fs::read_to_string(&path).map_err(err)?;
    let cap: Capsule = serde_json::from_str(&text).map_err(|_| "This file is not a Latticeway capsule.".to_string())?;
    cap.verify_for(&me).map_err(err)?;
    Ok(capsule_json(&cap))
}

/// Enrols with the one-time key from the organisation's enrolment website.
#[tauri::command]
async fn enrol_with_key<R: Runtime>(state: tauri::State<'_, AppState>, app: AppHandle<R>, key: String) -> CmdResult<Value> {
    let cap = zt_client::portal::enrol_with_key(&state.config_path(), &key).await.map_err(err)?;
    state.log(
        &app,
        "success",
        "shieldCheck",
        "Device enrolled",
        format!("Gateway {} (enrolment website)", cap.server_name),
    );
    Ok(capsule_json(&cap))
}

/// This device's hardware key and whether the computer has a usable TPM.
#[tauri::command]
fn device_info(state: tauri::State<'_, AppState>) -> CmdResult<Value> {
    let tpm = zt_client::device::tpm_status();
    let cfg_path = state.config_path();
    let key = if cfg_path.exists() {
        ClientConfig::load(&cfg_path).ok().and_then(|c| zt_client::device::recorded(&c))
    } else {
        None
    };
    Ok(json!({
        "tpm_ok": tpm.is_ok(), "tpm_error": tpm.err(),
        "kind": key.as_ref().map(|k| k.kind.clone()), "fingerprint": key.as_ref().map(|k| k.fingerprint()),
    }))
}

// ---------------------------------------------------------------------------
// Messages and notices
// ---------------------------------------------------------------------------

#[tauri::command]
fn messages_list(state: tauri::State<'_, AppState>) -> CmdResult<Value> {
    let sup = state.supervisor()?;
    let inbox = sup.inbox().ok_or("Message history is not available on this device.")?;
    let m = sup.messenger();
    Ok(json!({"items": inbox.list(), "unread": inbox.unread(), "online": m.is_some(),
              "can_message": m.as_ref().is_some_and(|m| m.can_message())}))
}

fn messenger(state: &AppState) -> CmdResult<Arc<zt_client::messages::Messenger>> {
    state
        .supervisor()?
        .messenger()
        .ok_or_else(|| "Not connected to the gateway; messages are sent once the connection is back.".to_string())
}

#[tauri::command]
async fn message_people(state: tauri::State<'_, AppState>) -> CmdResult<Vec<zt_client::messages::Person>> {
    messenger(&state)?.directory().await.map_err(err)
}

#[tauri::command]
async fn message_send<R: Runtime>(state: tauri::State<'_, AppState>, app: AppHandle<R>, to: String, text: String) -> CmdResult<Value> {
    let m = messenger(&state)?;
    let peer = zt_core::identity::PeerId::parse(&to).map_err(err)?;
    let item = m.send(&peer, &text).await.map_err(err)?;
    state.log(
        &app,
        "info",
        "message",
        format!("Message sent to {}", item.name),
        "Encrypted on this device for the recipient only",
    );
    serde_json::to_value(item).map_err(err)
}

#[tauri::command]
async fn message_read(state: tauri::State<'_, AppState>, id: String) -> CmdResult<()> {
    let sup = state.supervisor()?;
    match sup.messenger() {
        Some(m) => m.mark_read(&id).await.map_err(err),
        None => {
            if let Some(inbox) = sup.inbox() {
                zt_client::messages::mark_read_offline(&inbox, &id);
            }
            Ok(())
        }
    }
}

#[tauri::command]
async fn notice_ack(state: tauri::State<'_, AppState>, id: String) -> CmdResult<()> {
    messenger(&state)?.acknowledge(&id).await.map_err(err)
}

/// Forwards notices, messages and receipts to the window.
fn spawn_message_events<R: Runtime>(app: AppHandle<R>, mut rx: tokio::sync::broadcast::Receiver<zt_client::messages::MsgEvent>) {
    use zt_client::messages::MsgEvent;
    tauri::async_runtime::spawn(async move {
        loop {
            let ev = match rx.recv().await {
                Ok(e) => e,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => break,
            };
            let st = app.state::<AppState>();
            match &ev {
                MsgEvent::Notice(i) => st.log(
                    &app,
                    if i.severity == "critical" { "danger" } else { "warning" },
                    "bell",
                    format!("Notice: {}", i.title),
                    format!("From {}", i.name),
                ),
                MsgEvent::Message(i) => st.log(&app, "info", "message", format!("Message from {}", i.name), "End-to-end encrypted"),
                MsgEvent::Updated(_) => {}
            }
            let _ = app.emit("message", &ev);
        }
    });
}

#[tauri::command]
fn import_capsule<R: Runtime>(state: tauri::State<'_, AppState>, app: AppHandle<R>, path: String) -> CmdResult<Value> {
    let cap = setup::import_capsule(&state.config_path(), Path::new(&path)).map_err(err)?;
    state.log(
        &app,
        "success",
        "shieldCheck",
        "Device enrolled",
        format!("Gateway {}", cap.server_name),
    );
    Ok(capsule_json(&cap))
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

#[tauri::command]
async fn unlock<R: Runtime>(state: tauri::State<'_, AppState>, app: AppHandle<R>, passphrase: String) -> CmdResult<Status> {
    if state.inner.lock().supervisor.is_some() {
        return state.supervisor().map(|s| s.status());
    }
    let cfg_path = state.config_path();
    let pw = Zeroizing::new(passphrase.into_bytes());
    let (cfg, id) = tauri::async_runtime::spawn_blocking(move || zt_client::load(&cfg_path, Some(&pw)))
        .await
        .map_err(err)?
        .map_err(err)?;
    let device_name = cfg.client.name.clone();
    let sup = Supervisor::start(cfg, id.clone());
    let (sink, offers) = tokio::sync::mpsc::channel(32);
    sup.set_direct_sink(sink).await;
    spawn_offer_inbox(app.clone(), offers);
    spawn_message_events(app.clone(), sup.subscribe_messages());
    let mut rx = sup.subscribe();
    let app2 = app.clone();
    let forwarder = tauri::async_runtime::spawn(async move {
        let mut last_state = "";
        loop {
            let s = rx.borrow_and_update().clone();
            if s.state != last_state {
                let st = app2.state::<AppState>();
                match s.state {
                    "connected" => st.log(
                        &app2,
                        "success",
                        "link",
                        format!("Connected to {}", s.gateway),
                        format!("Post-quantum session {}", &s.session[..s.session.len().min(12)]),
                    ),
                    "reconnecting" if last_state == "connected" => {
                        st.log(&app2, "warning", "wifiOff", "Connection lost", s.error.clone().unwrap_or_default())
                    }
                    "stopped" => st.log(&app2, "", "lock", "Disconnected", "The client was locked"),
                    _ => {}
                }
                last_state = s.state;
            }
            let _ = app2.emit("status", &s);
            if s.state == "stopped" || rx.changed().await.is_err() {
                break;
            }
        }
    });
    let status = sup.status();
    let mut g = state.inner.lock();
    g.supervisor = Some(sup);
    g.forwarder = Some(forwarder);
    g.identity = Some(id);
    g.device_name = device_name;
    Ok(status)
}

#[tauri::command]
fn lock<R: Runtime>(state: tauri::State<'_, AppState>, voq: tauri::State<'_, VoqState>, app: AppHandle<R>) {
    let (sup, fwd) = {
        let mut g = state.inner.lock();
        g.identity = None;
        (g.supervisor.take(), g.forwarder.take())
    };
    // Calls, chats and transfers end with the session; room keys are erased.
    voq.clear();
    let rooms: Vec<_> = app
        .webview_windows()
        .into_iter()
        .filter(|(l, _)| l.starts_with("room-"))
        .map(|(_, w)| w)
        .collect();
    tauri::async_runtime::spawn(async move {
        for w in rooms {
            let _ = w.close();
        }
    });
    if let Some(s) = sup {
        s.stop();
    }
    // Let the forwarder deliver the final "stopped" status, then end.
    if let Some(f) = fwd {
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_secs(3)).await;
            f.abort();
        });
    }
}

#[tauri::command]
fn status(state: tauri::State<'_, AppState>) -> Option<Status> {
    state.inner.lock().supervisor.as_ref().map(|s| s.status())
}

// ---------------------------------------------------------------------------
// File transfer
// ---------------------------------------------------------------------------

#[tauri::command]
fn send_files<R: Runtime>(state: tauri::State<'_, AppState>, app: AppHandle<R>, paths: Vec<String>) -> CmdResult<Vec<u64>> {
    queue_sends(&state, &app, paths, None)
}

/// Sends files to another enrolled device (ZTOP Direct).
#[tauri::command]
fn send_to_device<R: Runtime>(
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
    peer: String,
    name: String,
    paths: Vec<String>,
) -> CmdResult<Vec<u64>> {
    queue_sends(&state, &app, paths, Some((peer, name)))
}

fn new_transfer(g: &mut Inner, t: impl FnOnce(u64) -> Transfer) -> u64 {
    g.next_id += 1;
    let id = g.next_id;
    g.transfers.insert(0, t(id));
    g.transfers.truncate(500);
    id
}

fn queue_sends<R: Runtime>(state: &AppState, app: &AppHandle<R>, paths: Vec<String>, to: Option<(String, String)>) -> CmdResult<Vec<u64>> {
    let sup = state.supervisor()?;
    let gateway = sup.status().gateway;
    let mut ids = Vec::new();
    for p in paths {
        let path = PathBuf::from(&p);
        let meta = match std::fs::metadata(&path) {
            Ok(m) if m.is_file() => m,
            _ => continue, // folders and missing paths are skipped
        };
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| p.clone());
        let id = new_transfer(&mut state.inner.lock(), |id| Transfer {
            id,
            name: name.clone(),
            path: p.clone(),
            size: meta.len(),
            done: 0,
            state: "queued",
            direction: "out",
            kind: if to.is_some() { "device" } else { "gateway" },
            peer: to.as_ref().map(|t| t.1.clone()).unwrap_or_else(|| gateway.clone()),
            peer_id: to.as_ref().map(|t| t.0.clone()).unwrap_or_default(),
            message: "Waiting".into(),
            stored_name: String::new(),
            started_ms: zt_core::now_millis(),
            finished_ms: None,
        });
        ids.push(id);
        let _ = app.emit("transfer", state.inner.lock().transfers.iter().find(|t| t.id == id).cloned());
        let (app, sup, slots, to) = (app.clone(), sup.clone(), state.transfer_slots.clone(), to.clone());
        tauri::async_runtime::spawn(async move {
            let _slot = slots.acquire_owned().await;
            let st = app.state::<AppState>();
            let Some(client) = sup.client().await else {
                st.update_transfer(&app, id, |t| {
                    t.state = "failed";
                    t.message = "Not connected to the gateway".into();
                    t.finished_ms = Some(zt_core::now_millis());
                });
                return;
            };
            st.update_transfer(&app, id, |t| {
                if to.is_some() {
                    t.state = "waiting";
                    t.message = format!("Waiting for {} to accept", t.peer);
                } else {
                    t.state = "sending";
                    t.message = "Encrypting and sending".into();
                }
            });
            let last = Mutex::new((Instant::now(), 0u64));
            let app_p = app.clone();
            let progress = move |done: u64, total: u64| {
                let mut l = last.lock();
                let step = (total / 100).max(1);
                if done == total || done.saturating_sub(l.1) >= step && l.0.elapsed() >= Duration::from_millis(120) {
                    *l = (Instant::now(), done);
                    drop(l);
                    app_p.state::<AppState>().update_transfer(&app_p, id, |t| {
                        t.done = done;
                        if t.state == "waiting" {
                            t.state = "sending";
                            t.message = "Sending end-to-end encrypted".into();
                        }
                    });
                }
            };
            let res: anyhow::Result<(bool, String, String)> = match &to {
                None => client
                    .send_file(&path, Some(&progress))
                    .await
                    .map(|r| (r.accepted, r.stored_name, r.message)),
                Some((peer, _)) => zt_client::direct::send(&client, peer, &path, Some(Arc::new(progress)))
                    .await
                    .map(|r| (r.accepted, r.stored_name, r.message)),
            };
            let who = st
                .inner
                .lock()
                .transfers
                .iter()
                .find(|t| t.id == id)
                .map(|t| t.peer.clone())
                .unwrap_or_default();
            match res {
                Ok((true, stored, _)) => {
                    st.update_transfer(&app, id, |t| {
                        t.state = "stored";
                        t.done = t.size;
                        t.stored_name = stored.clone();
                        t.message = if to.is_some() {
                            format!("Delivered to {who}; receipt signed by their device")
                        } else {
                            "Delivered, receipt verified".into()
                        };
                        t.finished_ms = Some(zt_core::now_millis());
                    });
                    st.log(
                        &app,
                        "success",
                        "fileCheck",
                        format!("{name} delivered to {who}"),
                        format!("Stored as {stored}; signed receipt verified"),
                    );
                }
                Ok((false, _, why)) => {
                    st.update_transfer(&app, id, |t| {
                        t.state = "rejected";
                        t.message = why.clone();
                        t.finished_ms = Some(zt_core::now_millis());
                    });
                    st.log(&app, "danger", "fileX", format!("{name} rejected by {who}"), why);
                }
                Err(e) => {
                    let m = format!("{e:#}");
                    st.update_transfer(&app, id, |t| {
                        t.state = "failed";
                        t.message = m.clone();
                        t.finished_ms = Some(zt_core::now_millis());
                    });
                    st.log(&app, "danger", "fileX", format!("{name} not sent to {who}"), m);
                }
            }
        });
    }
    if ids.is_empty() {
        return Err("No files to send. Folders cannot be sent; choose individual files.".into());
    }
    Ok(ids)
}

// ---------------------------------------------------------------------------
// Files from other devices (ZTOP Direct)
// ---------------------------------------------------------------------------

/// Devices this device may send files to.
#[tauri::command]
async fn direct_peers(state: tauri::State<'_, AppState>) -> CmdResult<Vec<zt_client::direct::PeerDevice>> {
    let sup = state.supervisor()?;
    let client = sup.client().await.ok_or("Not connected to the gateway.")?;
    zt_client::direct::directory(&client).await.map_err(err)
}

/// Receives offers from the supervisor and shows them to the user.
fn spawn_offer_inbox<R: Runtime>(app: AppHandle<R>, mut offers: tokio::sync::mpsc::Receiver<zt_client::direct::IncomingOffer>) {
    tauri::async_runtime::spawn(async move {
        while let Some(o) = offers.recv().await {
            let st = app.state::<AppState>();
            let id = new_transfer(&mut st.inner.lock(), |id| Transfer {
                id,
                name: o.name.clone(),
                path: String::new(),
                size: o.size,
                done: 0,
                state: "offered",
                direction: "in",
                kind: "device",
                peer: o.from_name.clone(),
                peer_id: o.from_peer.clone(),
                message: "Waiting for your answer".into(),
                stored_name: String::new(),
                started_ms: zt_core::now_millis(),
                finished_ms: None,
            });
            let info = json!({"id": id, "from_name": o.from_name, "from_peer": o.from_peer, "name": o.name, "size": o.size});
            st.log(
                &app,
                "info",
                "download",
                format!("{} wants to send you {}", o.from_name, o.name),
                "Accept or decline it in Send files",
            );
            st.offers.lock().insert(id, o);
            let _ = app.emit("transfer", st.inner.lock().transfers.iter().find(|t| t.id == id).cloned());
            let _ = app.emit("direct_offer", info);
        }
    });
}

/// Accepts or declines a file another device offered. `dir` overrides the default folder.
#[tauri::command]
fn answer_offer<R: Runtime>(
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
    id: u64,
    accept: bool,
    dir: Option<String>,
) -> CmdResult<()> {
    let o = state.offers.lock().remove(&id).ok_or("This offer is no longer available.")?;
    if !accept {
        o.decline("declined by the recipient");
        state.update_transfer(&app, id, |t| {
            t.state = "declined";
            t.message = "You declined this file".into();
            t.finished_ms = Some(zt_core::now_millis());
        });
        return Ok(());
    }
    let dir = dir.map(PathBuf::from).unwrap_or_else(|| state.inner.lock().receive_dir.clone());
    std::fs::create_dir_all(&dir).map_err(err)?;
    state.update_transfer(&app, id, |t| {
        t.state = "receiving";
        t.message = "Receiving end-to-end encrypted".into();
    });
    let last = Mutex::new(Instant::now());
    let app_p = app.clone();
    let progress: zt_client::direct::Progress = Arc::new(move |done: u64, total: u64| {
        let mut l = last.lock();
        if done == total || l.elapsed() >= Duration::from_millis(150) {
            *l = Instant::now();
            drop(l);
            app_p.state::<AppState>().update_transfer(&app_p, id, |t| t.done = done);
        }
    });
    let wait = o.accept(dir, Some(progress));
    tauri::async_runtime::spawn(async move {
        let st = app.state::<AppState>();
        match wait.await {
            Ok(Ok(r)) => match (r.stored_path, r.rejected) {
                (Some(p), _) => {
                    let path = p.display().to_string();
                    st.update_transfer(&app, id, |t| {
                        t.state = "received";
                        t.done = t.size;
                        t.path = path.clone();
                        t.stored_name = r.file_name.clone();
                        t.message = if r.announced_mismatch {
                            "Received, but it differs from what the sender announced".into()
                        } else {
                            "Received; signature and integrity verified".into()
                        };
                        t.finished_ms = Some(zt_core::now_millis());
                    });
                    st.log(
                        &app,
                        "success",
                        "fileCheck",
                        format!("{} received from {}", r.file_name, r.from_name),
                        path,
                    );
                }
                (None, why) => {
                    let why = why.unwrap_or_default();
                    st.update_transfer(&app, id, |t| {
                        t.state = "refused";
                        t.message = why.clone();
                        t.finished_ms = Some(zt_core::now_millis());
                    });
                    st.log(&app, "danger", "fileX", format!("{} refused", r.file_name), why);
                }
            },
            Ok(Err(e)) => {
                let m = format!("{e:#}");
                st.update_transfer(&app, id, |t| {
                    t.state = "failed";
                    t.message = m.clone();
                    t.finished_ms = Some(zt_core::now_millis());
                });
            }
            Err(_) => st.update_transfer(&app, id, |t| {
                t.state = "failed";
                t.message = "The transfer was abandoned".into();
                t.finished_ms = Some(zt_core::now_millis());
            }),
        }
    });
    Ok(())
}

/// Changes the default folder for files from other devices.
#[tauri::command]
fn set_receive_dir(state: tauri::State<'_, AppState>, dir: String) -> CmdResult<String> {
    let p = PathBuf::from(dir);
    std::fs::create_dir_all(&p).map_err(err)?;
    state.inner.lock().receive_dir = p.clone();
    Ok(p.display().to_string())
}

#[tauri::command]
fn transfers(state: tauri::State<'_, AppState>) -> Vec<Transfer> {
    state.inner.lock().transfers.clone()
}

#[tauri::command]
fn clear_transfers(state: tauri::State<'_, AppState>) {
    state.inner.lock().transfers.retain(|t| matches!(t.state, "queued" | "sending"));
}

#[tauri::command]
fn activity(state: tauri::State<'_, AppState>) -> Vec<Activity> {
    state.inner.lock().activity.iter().cloned().collect()
}

#[tauri::command]
fn reveal(path: String) -> CmdResult<()> {
    let p = PathBuf::from(&path);
    #[cfg(windows)]
    {
        let arg = if p.is_dir() {
            p.display().to_string()
        } else {
            format!("/select,{}", p.display())
        };
        std::process::Command::new("explorer.exe").arg(arg).spawn().map_err(err)?;
    }
    #[cfg(not(windows))]
    {
        let _ = p;
    }
    Ok(())
}

fn new_state(profile: PathBuf) -> AppState {
    AppState {
        inner: Mutex::new(Inner {
            profile,
            supervisor: None,
            forwarder: None,
            transfers: Vec::new(),
            next_id: 0,
            activity: VecDeque::new(),
            identity: None,
            device_name: String::new(),
            receive_dir: default_receive_dir(),
        }),
        transfer_slots: Arc::new(Semaphore::new(PARALLEL_TRANSFERS)),
        offers: Mutex::new(std::collections::HashMap::new()),
    }
}

/// Builds the application; generic over the runtime so tests can drive the
/// real command handlers through Tauri's mock runtime.
fn builder<R: Runtime>(base: tauri::Builder<R>, profile: PathBuf) -> tauri::Builder<R> {
    base.plugin(tauri_plugin_dialog::init())
        .manage(new_state(profile))
        .manage(VoqState::default())
        .invoke_handler(tauri::generate_handler![
            app_state,
            create_identity,
            export_request,
            inspect_capsule,
            import_capsule,
            enrol_with_key,
            device_info,
            messages_list,
            message_people,
            message_send,
            message_read,
            notice_ack,
            unlock,
            lock,
            status,
            send_files,
            send_to_device,
            direct_peers,
            answer_offer,
            set_receive_dir,
            transfers,
            clear_transfers,
            activity,
            reveal,
            voquic::voq_open_window,
            voquic::voq_window_link,
            voquic::voq_close_window,
            voquic::voq_connect,
            voquic::voq_send,
            voquic::voq_dgram,
            voquic::voq_pipe_open,
            voquic::voq_pipe_write,
            voquic::voq_pipe_end,
            voquic::voq_pipe_reset,
            voquic::voq_pipe_credit,
            voquic::voq_close,
            voquic::voq_stats,
            voquic::voq_identity,
            voquic::voq_sign,
            voquic::voq_verify,
            voquic::voq_kem_offer,
            voquic::voq_kem_encap,
            voquic::voq_kem_decap,
        ])
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::Destroyed = event {
                if window.label() == "main" {
                    let state = window.state::<AppState>();
                    let sup = state.inner.lock().supervisor.take();
                    if let Some(s) = sup {
                        s.stop();
                    }
                    // Room windows cannot outlive the main window.
                    for (label, w) in window.app_handle().webview_windows() {
                        if label.starts_with("room-") {
                            let _ = w.close();
                        }
                    }
                } else {
                    // A room window closed: its seats end (members see it reconnect, then leave).
                    window.state::<VoqState>().close_window_rooms(window.label());
                }
            }
        })
}

fn main() {
    builder(tauri::Builder::default(), default_profile())
        .run(tauri::generate_context!())
        .expect("error while running the Latticeway Client");
}

#[cfg(test)]
mod ipc_tests;
