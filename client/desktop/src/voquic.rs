//! VoQUIC in the desktop client: calls, chat and file transfer between
//! enrolled devices.
//!
//! Each room opens in its own window running the VoQUIC room engine (Opus,
//! FEC, congestion control, jitter buffer, signed chat, resumable transfers).
//! The engine talks to these commands instead of a browser transport:
//!
//! * one binary IPC channel per room carries everything from the gateway:
//!   `[kind u8][...]` frames for control messages, voice datagrams and file
//!   pipe data, in order;
//! * voice is sent with a raw-body command (no JSON or base64 on the hot path);
//! * incoming file data is flow-controlled: the engine returns credit as it
//!   writes to disk, and the backpressure reaches the sender through QUIC;
//! * end-to-end signatures and pairwise post-quantum keys come from the
//!   device's enrolled identity, which never leaves this process.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use parking_lot::Mutex;
use serde_json::{json, Value};
use tauri::ipc::{Channel, InvokeBody, InvokeResponseBody, Request};
use tauri::{AppHandle, Manager, Runtime, State, Webview, WebviewUrl, WebviewWindowBuilder};
use zt_client::voquic::{e2e, Event, PipeWriter, Room};
use zt_core::identity::IdentityKeyPair;

use crate::{err, AppState, CmdResult};

const CONNECT_WAIT: Duration = Duration::from_secs(15);

/// Frame kinds on a room's IPC channel.
mod kind {
    pub const CONTROL: u8 = 0;
    pub const DATAGRAM: u8 = 1;
    pub const PIPE_OPEN: u8 = 2;
    pub const PIPE_DATA: u8 = 3;
    pub const PIPE_END: u8 = 4;
    pub const PIPE_RESET: u8 = 5;
    pub const CLOSED: u8 = 6;
}

struct RoomEntry {
    room: Arc<Room>,
    window: String,
}

#[derive(Clone)]
struct WindowLink {
    link: String,
    mode: String,
}

#[derive(Default)]
pub struct VoqState {
    rooms: Mutex<HashMap<u32, RoomEntry>>,
    pipes: Mutex<HashMap<u32, Arc<tokio::sync::Mutex<PipeWriter>>>>,
    windows: Mutex<HashMap<String, WindowLink>>,
    keyring: e2e::Keyring,
    next: AtomicU32,
}

impl VoqState {
    fn room(&self, handle: u32) -> CmdResult<Arc<Room>> {
        self.rooms
            .lock()
            .get(&handle)
            .map(|e| e.room.clone())
            .ok_or_else(|| "This room session has ended.".to_string())
    }

    fn id(&self) -> u32 {
        self.next.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Ends every room session of one window.
    pub fn close_window_rooms(&self, label: &str) {
        self.rooms.lock().retain(|_, e| e.window != label);
        self.windows.lock().remove(label);
    }

    /// Ends all room sessions and forgets every room key (on lock).
    pub fn clear(&self) {
        self.rooms.lock().clear();
        self.pipes.lock().clear();
        self.windows.lock().clear();
        self.keyring.forget_all();
    }
}

fn identity(state: &AppState) -> CmdResult<Arc<IdentityKeyPair>> {
    state
        .inner
        .lock()
        .identity
        .clone()
        .ok_or_else(|| "The client is locked.".to_string())
}

fn b64d(s: &str) -> CmdResult<Vec<u8>> {
    B64.decode(s.trim_end_matches('=')).map_err(|_| "invalid base64".to_string())
}

fn valid_link(link: &str) -> bool {
    let Some((room, secret)) = link.split_once('.') else { return false };
    (6..=64).contains(&room.len())
        && room.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && (16..=64).contains(&secret.len())
        && secret.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn header_u32(req: &Request<'_>, name: &str) -> CmdResult<u32> {
    req.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| format!("missing {name} header"))
}

fn raw_body<'a>(req: &'a Request<'_>) -> CmdResult<&'a [u8]> {
    match req.body() {
        InvokeBody::Raw(b) => Ok(b),
        InvokeBody::Json(_) => Err("expected a binary body".into()),
    }
}

// ---------------------------------------------------------------------------
// Windows
// ---------------------------------------------------------------------------

/// Opens (or focuses) the window for a room. `mode` is "room" or "call".
/// Async on purpose: creating a window from a synchronous command deadlocks
/// the main thread on Windows.
#[tauri::command]
pub async fn voq_open_window<R: Runtime>(app: AppHandle<R>, voq: State<'_, VoqState>, link: String, mode: String) -> CmdResult<String> {
    let link = link.trim().to_string();
    if !valid_link(&link) {
        return Err("That is not a valid room code.".into());
    }
    let mode = if mode == "call" { "call" } else { "room" }.to_string();
    let room_id = link.split_once('.').map(|(r, _)| r).unwrap_or_default();
    let label = format!("room-{room_id}");
    if let Some(w) = app.get_webview_window(&label) {
        let _ = w.unminimize();
        let _ = w.set_focus();
        return Ok(label);
    }
    voq.windows.lock().insert(label.clone(), WindowLink { link, mode: mode.clone() });
    WebviewWindowBuilder::new(&app, &label, WebviewUrl::App("voquic/room.html".into()))
        .title(if mode == "call" { "Latticeway Call" } else { "Latticeway Room" })
        .inner_size(1280.0, 820.0)
        .min_inner_size(900.0, 600.0)
        .center()
        .build()
        .map_err(err)?;
    Ok(label)
}

/// The room code and mode of the calling window, plus who we are.
#[tauri::command]
pub fn voq_window_link<R: Runtime>(webview: Webview<R>, voq: State<'_, VoqState>, state: State<'_, AppState>) -> CmdResult<Value> {
    let w = voq
        .windows
        .lock()
        .get(webview.label())
        .cloned()
        .ok_or_else(|| "This window has no room.".to_string())?;
    let id = identity(&state)?;
    Ok(json!({"link": w.link, "mode": w.mode, "peer": id.peer_id().to_string(), "device": state.inner.lock().device_name.clone()}))
}

#[tauri::command]
pub async fn voq_close_window<R: Runtime>(webview: Webview<R>) -> CmdResult<()> {
    webview.window().close().map_err(err)
}

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

fn frame(kind: u8, id: Option<u32>, body: &[u8]) -> InvokeResponseBody {
    let mut v = Vec::with_capacity(5 + body.len());
    v.push(kind);
    if let Some(id) = id {
        v.extend_from_slice(&id.to_be_bytes());
    }
    v.extend_from_slice(body);
    InvokeResponseBody::Raw(v)
}

/// Opens a seat's control stream on the current gateway connection. The
/// engine then sends `hello` itself. Waits for the connection while the
/// client is reconnecting.
#[tauri::command]
pub async fn voq_connect<R: Runtime>(
    webview: Webview<R>,
    state: State<'_, AppState>,
    voq: State<'_, VoqState>,
    channel: Channel<InvokeResponseBody>,
) -> CmdResult<Value> {
    let sup = state.supervisor()?;
    let deadline = Instant::now() + CONNECT_WAIT;
    let client = loop {
        if let Some(c) = sup.client().await {
            break c;
        }
        if Instant::now() >= deadline {
            return Err("Not connected to the gateway.".into());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let (room, mut events) = Room::open(&client).await.map_err(err)?;
    let room = Arc::new(room);
    let handle = voq.id();
    let max_datagram = room.endpoint().max_datagram();
    voq.rooms.lock().insert(
        handle,
        RoomEntry {
            room: room.clone(),
            window: webview.label().to_string(),
        },
    );
    tauri::async_runtime::spawn(async move {
        // Pipe ids on the wire are u64; the engine sees compact u32 ids.
        while let Some(ev) = events.recv().await {
            let f = match ev {
                Event::Control(m) => frame(kind::CONTROL, None, &m),
                Event::Datagram(d) => frame(kind::DATAGRAM, None, &d),
                Event::PipeOpen { id, header } => frame(kind::PIPE_OPEN, Some(id as u32), header.to_string().as_bytes()),
                Event::PipeData { id, data } => frame(kind::PIPE_DATA, Some(id as u32), &data),
                Event::PipeEnd { id } => frame(kind::PIPE_END, Some(id as u32), &[]),
                Event::PipeReset { id } => frame(kind::PIPE_RESET, Some(id as u32), &[]),
                Event::Closed(why) => {
                    let _ = channel.send(frame(kind::CLOSED, None, why.as_bytes()));
                    break;
                }
            };
            if channel.send(f).is_err() {
                break;
            }
        }
    });
    Ok(json!({"handle": handle, "maxDatagram": max_datagram, "gateway": sup.status().gateway}))
}

/// Sends one control message (JSON text). Synchronous so order is preserved.
#[tauri::command]
pub fn voq_send(voq: State<'_, VoqState>, handle: u32, msg: String) -> CmdResult<()> {
    voq.room(handle)?.try_send(msg.into_bytes()).map_err(err)
}

/// Sends one voice datagram (raw body, header `x-h` = room handle).
#[tauri::command]
pub fn voq_dgram(voq: State<'_, VoqState>, request: Request<'_>) -> CmdResult<bool> {
    let room = voq.room(header_u32(&request, "x-h")?)?;
    Ok(room.send_datagram(raw_body(&request)?))
}

#[tauri::command]
pub async fn voq_pipe_open(voq: State<'_, VoqState>, handle: u32, header: Value) -> CmdResult<u32> {
    let room = voq.room(handle)?;
    let w = room.open_pipe(header).await.map_err(err)?;
    let id = voq.id();
    voq.pipes.lock().insert(id, Arc::new(tokio::sync::Mutex::new(w)));
    Ok(id)
}

fn pipe(voq: &VoqState, id: u32) -> CmdResult<Arc<tokio::sync::Mutex<PipeWriter>>> {
    voq.pipes.lock().get(&id).cloned().ok_or_else(|| "pipe closed".to_string())
}

/// Writes to an outgoing pipe (raw body, header `x-p` = pipe id). Resolves
/// when QUIC flow control has accepted the data.
#[tauri::command]
pub async fn voq_pipe_write(voq: State<'_, VoqState>, request: Request<'_>) -> CmdResult<()> {
    let p = pipe(&voq, header_u32(&request, "x-p")?)?;
    let data = raw_body(&request)?.to_vec();
    let mut w = p.lock().await;
    w.write(&data).await.map_err(err)
}

#[tauri::command]
pub async fn voq_pipe_end(voq: State<'_, VoqState>, id: u32) -> CmdResult<()> {
    let p = pipe(&voq, id)?;
    voq.pipes.lock().remove(&id);
    let mut w = p.lock().await;
    w.finish().await.map_err(err)
}

#[tauri::command]
pub async fn voq_pipe_reset(voq: State<'_, VoqState>, id: u32) -> CmdResult<()> {
    let Some(p) = voq.pipes.lock().remove(&id) else { return Ok(()) };
    p.lock().await.reset().await;
    Ok(())
}

/// Returns consumed bytes of an incoming pipe to its flow-control window.
#[tauri::command]
pub fn voq_pipe_credit(voq: State<'_, VoqState>, handle: u32, id: u32, bytes: usize) -> CmdResult<()> {
    voq.room(handle)?.endpoint().pipe_credit(id as u64, bytes);
    Ok(())
}

#[tauri::command]
pub fn voq_close(voq: State<'_, VoqState>, handle: u32) {
    voq.rooms.lock().remove(&handle);
}

#[tauri::command]
pub fn voq_stats(voq: State<'_, VoqState>, handle: u32) -> CmdResult<Value> {
    Ok(voq.room(handle)?.endpoint().stats())
}

// ---------------------------------------------------------------------------
// End-to-end post-quantum crypto
// ---------------------------------------------------------------------------

/// This device's public identity for other members (`ident`), with its peer id.
#[tauri::command]
pub fn voq_identity(state: State<'_, AppState>) -> CmdResult<Value> {
    let id = identity(&state)?;
    Ok(
        json!({"peer": id.peer_id().to_string(), "ident": B64.encode(e2e::public_identity(&id)),
              "device": state.inner.lock().device_name.clone()}),
    )
}

/// Signs with the enrolled Ed25519 + ML-DSA-87 identity.
#[tauri::command]
pub async fn voq_sign(state: State<'_, AppState>, purpose: String, data: String) -> CmdResult<String> {
    let id = identity(&state)?;
    let data = b64d(&data)?;
    let sig = tauri::async_runtime::spawn_blocking(move || e2e::sign(&id, &purpose, &data))
        .await
        .map_err(err)?
        .map_err(err)?;
    Ok(B64.encode(sig))
}

/// Verifies a member's signature against the identity the gateway attested.
#[tauri::command]
pub async fn voq_verify(ident: String, peer: String, purpose: String, data: String, sig: String) -> CmdResult<bool> {
    let (ident, data, sig) = (b64d(&ident)?, b64d(&data)?, b64d(&sig)?);
    tauri::async_runtime::spawn_blocking(move || e2e::verify(&ident, &peer, &purpose, &data, &sig).is_ok())
        .await
        .map_err(err)
}

/// Our hybrid X25519 + ML-KEM-1024 offer for a room.
#[tauri::command]
pub fn voq_kem_offer(voq: State<'_, VoqState>, room: String) -> CmdResult<String> {
    Ok(B64.encode(voq.keyring.offer(&room).map_err(err)?))
}

/// Answers a member's offer: returns the reply to send and the pairwise key.
#[tauri::command]
pub fn voq_kem_encap(offer: String, ctx: String) -> CmdResult<Value> {
    let (reply, key) = e2e::encapsulate(&b64d(&offer)?, ctx.as_bytes()).map_err(err)?;
    Ok(json!({"reply": B64.encode(reply), "key": B64.encode(key)}))
}

/// Recovers the pairwise key from a member's reply to our offer.
#[tauri::command]
pub fn voq_kem_decap(voq: State<'_, VoqState>, room: String, reply: String, ctx: String) -> CmdResult<String> {
    let key = voq.keyring.decapsulate(&room, &b64d(&reply)?, ctx.as_bytes()).map_err(err)?;
    Ok(B64.encode(key))
}

#[cfg(test)]
mod tests {
    use super::valid_link;

    #[test]
    fn room_codes() {
        assert!(valid_link("abcdef23.abcdefghijklmnopqrstuvwxyzABCDEF-_0123"));
        assert!(!valid_link("ABCDEF.abcdefghijklmnop"));
        assert!(!valid_link("abcdef"));
        assert!(!valid_link("abc.abcdefghijklmnop"));
        assert!(!valid_link("abcdef.short"));
        assert!(!valid_link("abcdef.has space in it here"));
    }
}
