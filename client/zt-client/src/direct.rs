//! ZTOP Direct: send a file to another enrolled device.
//!
//! The gateway checks policy, asks the recipient, and then relays opaque
//! bytes. Inside them the two devices run the full Latticeway stack end to end:
//!
//! ```text
//! device A  ── SGCP handshake (X25519+ML-KEM-1024, Ed25519+ML-DSA-87, mutual) ──  device B
//!           ── ZTSL channel (AES-256-GCM, ratcheting keys, state chain) ────────
//!           ── ZTOP transfer (Merkle-verified chunks, manifest signed by A,
//!              receipt signed by B) ─────────────────────────────────────────
//! ```
//!
//! Each side pins the other's enrolled identity: A gets B's identity from the
//! gateway's registry and B only accepts the sender the gateway announced, so
//! the SGCP handshake fails unless both devices are who they claim to be. The
//! inner session is bound to the transfer id and both peer ids.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, Context};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use serde::Serialize;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::oneshot;
use zt_common::service::ServiceId;
use zt_core::codec::Reader;
use zt_core::identity::{PeerId, PublicIdentity};
use zt_core::opcode::Opcode;
use zt_sgcp::{AuthorizedClient, ClientAuthorizer, HandshakeParams};
use zt_ztsl::{open_channel, Received};

use crate::client::{Client, Inbound, Rx, Tx};

/// Progress callback: (bytes done, total).
pub type Progress = Arc<dyn Fn(u64, u64) + Send + Sync>;

/// A device that can receive files.
#[derive(Debug, Clone, Serialize)]
pub struct PeerDevice {
    pub peer: String,
    pub name: String,
    pub online: bool,
}

/// Result of sending a file to another device.
#[derive(Debug, Clone, Serialize)]
pub struct DirectReceipt {
    pub transfer: String,
    pub to_peer: String,
    pub to_name: String,
    /// The recipient device stored the file (signed by its identity).
    pub accepted: bool,
    pub stored_name: String,
    pub message: String,
    pub bytes: u64,
}

/// Result of receiving a file from another device.
#[derive(Debug, Clone, Serialize)]
pub struct DirectReceived {
    pub transfer: String,
    pub from_peer: String,
    pub from_name: String,
    pub file_name: String,
    pub size: u64,
    pub sha384: String,
    pub stored_path: Option<PathBuf>,
    pub rejected: Option<String>,
    /// The signed manifest differs from what the sender announced to the gateway.
    pub announced_mismatch: bool,
}

fn decode_identity(b64: &str) -> anyhow::Result<PublicIdentity> {
    let bytes = B64.decode(b64).context("identity encoding")?;
    let mut r = Reader::new(&bytes);
    let id = PublicIdentity::decode(&mut r)?;
    r.finish()?;
    Ok(id)
}

/// Binds the inner session to this transfer and both devices.
fn binding(transfer: &str, sender: &str, recipient: &str) -> [u8; 48] {
    zt_core::crypto::hash(
        b"zt ztop direct binding",
        &[transfer.as_bytes(), sender.as_bytes(), recipient.as_bytes()],
    )
}

/// Carries a byte stream over the gateway hop as DirectData frames.
fn tunnel(mut tx: Tx, mut rx: Rx) -> DuplexStream {
    let (inner, outer) = tokio::io::duplex(256 * 1024);
    let (mut or, mut ow) = tokio::io::split(outer);
    let max = tx.max_payload();
    tokio::spawn(async move {
        let mut buf = vec![0u8; max];
        loop {
            match or.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send(Opcode::DirectData, &buf[..n]).await.is_err() || tx.flush().await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = tx.send(Opcode::DirectEnd, &[]).await;
        let _ = tx.finish().await;
    });
    tokio::spawn(async move {
        while let Ok(Received::Frame(Opcode::DirectData, d)) = rx.recv().await {
            if ow.write_all(&d).await.is_err() {
                break;
            }
        }
        let _ = ow.shutdown().await;
    });
    inner
}

fn handshake_params(client_cfg: &zt_core::config::ClientConfig) -> HandshakeParams {
    HandshakeParams {
        clock_skew_ms: client_cfg.security.clock_skew_secs * 1000,
    }
}

/// Devices this device may send files to.
pub async fn directory(client: &Client) -> anyhow::Result<Vec<PeerDevice>> {
    let (mut tx, mut rx) = client.open_service(ServiceId::ZtopDirect).await?;
    tx.send(Opcode::DirectList, &[]).await?;
    tx.flush().await?;
    let body = match rx.recv().await? {
        Received::Frame(Opcode::DirectList, b) => b,
        Received::Frame(Opcode::DirectReject, why) => bail!("{}", String::from_utf8_lossy(&why)),
        other => bail!("unexpected reply: {other:?}"),
    };
    let v: Value = serde_json::from_slice(&body)?;
    Ok(v["devices"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|d| PeerDevice {
            peer: d["peer"].as_str().unwrap_or("").into(),
            name: d["name"].as_str().unwrap_or("").into(),
            online: d["online"].as_bool().unwrap_or(false),
        })
        .collect())
}

/// Resolves a device name or peer id to a peer id.
pub async fn resolve(client: &Client, to: &str) -> anyhow::Result<String> {
    if PeerId::parse(to).is_ok() {
        return Ok(to.to_string());
    }
    let list = directory(client).await?;
    let hits: Vec<&PeerDevice> = list.iter().filter(|d| d.name.eq_ignore_ascii_case(to)).collect();
    match hits.as_slice() {
        [one] => Ok(one.peer.clone()),
        [] => bail!("no device named {to}; `lwclient peers` lists them"),
        _ => bail!("several devices are named {to}; use the peer id"),
    }
}

/// Sends a file to another enrolled device. The recipient must accept it.
pub async fn send(client: &Client, to: &str, path: &Path, progress: Option<Progress>) -> anyhow::Result<DirectReceipt> {
    if !path.is_file() {
        bail!("{} is not a file", path.display());
    }
    let to = resolve(client, to).await?;
    let name = path.file_name().and_then(|n| n.to_str()).context("file name is not valid UTF-8")?;
    let size = std::fs::metadata(path)?.len();
    let (mut tx, mut rx) = client.open_service(ServiceId::ZtopDirect).await?;
    tx.send(
        Opcode::DirectOpen,
        json!({"to": to, "name": name, "size": size}).to_string().as_bytes(),
    )
    .await?;
    tx.flush().await?;
    let accept: Value = match rx.recv().await? {
        Received::Frame(Opcode::DirectAccept, b) => serde_json::from_slice(&b)?,
        Received::Frame(Opcode::DirectReject, why) => bail!("{}", String::from_utf8_lossy(&why)),
        other => bail!("unexpected reply: {other:?}"),
    };
    let transfer = accept["transfer"].as_str().unwrap_or("").to_string();
    let to_name = accept["to_name"].as_str().unwrap_or("").to_string();
    let recipient = decode_identity(accept["to_identity"].as_str().unwrap_or(""))?;
    if recipient.peer_id().as_str() != to {
        bail!("the gateway returned an identity that does not match {to}");
    }

    // End-to-end session with the recipient, inside the relayed bytes.
    let me = client.identity().clone();
    let inner = tunnel(tx, rx);
    let (mut ir, mut iw) = tokio::io::split(inner);
    let b = binding(&transfer, me.peer_id().as_str(), &to);
    let session = zt_sgcp::client_handshake(&mut ir, &mut iw, &me, &recipient, &b, &handshake_params(client.config()))
        .await
        .context("end-to-end handshake with the recipient")?;
    let (mut etx, mut erx) = open_channel(&session, 0, ir, iw, client.channel_params().clone())?;
    let p = progress.clone();
    let cb = move |d: u64, t: u64| {
        if let Some(p) = &p {
            p(d, t)
        }
    };
    let receipt = zt_ztop::send_file(&mut etx, &mut erx, &me, &recipient, path, None, Some(&cb)).await?;
    let _ = etx.finish().await;
    Ok(DirectReceipt {
        transfer,
        to_peer: to,
        to_name,
        accepted: receipt.accepted,
        stored_name: receipt.stored_name,
        message: receipt.message,
        bytes: receipt.bytes,
    })
}

// ---------------------------------------------------------------------------
// Receiving
// ---------------------------------------------------------------------------

enum Decision {
    Accept {
        dir: PathBuf,
        progress: Option<Progress>,
        done: oneshot::Sender<anyhow::Result<DirectReceived>>,
    },
    Decline(String),
}

/// A file another device wants to send. Accept or decline it; dropping it declines.
pub struct IncomingOffer {
    pub transfer: String,
    pub from_peer: String,
    pub from_name: String,
    pub name: String,
    pub size: u64,
    decide: oneshot::Sender<Decision>,
}

impl std::fmt::Debug for IncomingOffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IncomingOffer")
            .field("from", &self.from_name)
            .field("name", &self.name)
            .field("size", &self.size)
            .finish()
    }
}

impl IncomingOffer {
    /// Accepts; the file is stored under `dir/<sender peer id>/`. The returned
    /// receiver resolves when the transfer has finished.
    pub fn accept(self, dir: PathBuf, progress: Option<Progress>) -> oneshot::Receiver<anyhow::Result<DirectReceived>> {
        let (done, rx) = oneshot::channel();
        if let Err(Decision::Accept { done, .. }) = self.decide.send(Decision::Accept { dir, progress, done }) {
            let _ = done.send(Err(anyhow::anyhow!("the offer has expired")));
        }
        rx
    }

    pub fn decline(self, reason: &str) {
        let _ = self.decide.send(Decision::Decline(reason.to_string()));
    }
}

/// Only the sender the gateway announced may complete the inner handshake.
struct OnlySender(PublicIdentity, String);

impl ClientAuthorizer for OnlySender {
    fn authorize(&self, c: &PublicIdentity) -> zt_core::Result<AuthorizedClient> {
        if *c != self.0 {
            return Err(zt_core::ZtError::Auth("not the announced sender"));
        }
        Ok(AuthorizedClient {
            peer_id: c.peer_id(),
            name: self.1.clone(),
        })
    }
}

/// Handles a DirectOffer stream opened by the gateway.
pub(crate) async fn incoming(inb: Arc<Inbound>, mut tx: Tx, mut rx: Rx, body: &[u8]) -> anyhow::Result<()> {
    let offer: Value = serde_json::from_slice(body)?;
    let s = |k: &str| offer[k].as_str().unwrap_or("").to_string();
    let (transfer, from_peer, from_name, name) = (s("transfer"), s("from_peer"), s("from_name"), s("name"));
    let size = offer["size"].as_u64().unwrap_or(0);
    let sender = decode_identity(&s("from_identity"))?;
    if sender.peer_id().as_str() != from_peer {
        tx.send(Opcode::DirectReject, b"sender identity mismatch").await?;
        tx.finish().await?;
        return Ok(());
    }
    let sink = inb.direct_sink.lock().clone();
    let Some(sink) = sink else {
        tx.send(Opcode::DirectReject, b"this device is not accepting files right now")
            .await?;
        tx.finish().await?;
        return Ok(());
    };
    let (decide, decision) = oneshot::channel();
    let o = IncomingOffer {
        transfer: transfer.clone(),
        from_peer: from_peer.clone(),
        from_name: from_name.clone(),
        name: name.clone(),
        size,
        decide,
    };
    if sink.send(o).await.is_err() {
        tx.send(Opcode::DirectReject, b"this device is not accepting files right now")
            .await?;
        tx.finish().await?;
        return Ok(());
    }
    // The gateway ends the stream if the offer times out before we answer.
    let decision = tokio::select! {
        d = decision => d.unwrap_or(Decision::Decline("declined".into())),
        _ = rx.recv() => return Ok(()),
    };
    let (dir, progress, done) = match decision {
        Decision::Decline(why) => {
            tx.send(Opcode::DirectReject, why.as_bytes()).await?;
            tx.finish().await?;
            return Ok(());
        }
        Decision::Accept { dir, progress, done } => (dir, progress, done),
    };
    tx.send(Opcode::DirectAccept, &[]).await?;
    tx.flush().await?;

    let result = async {
        let me = inb.identity.clone();
        let inner = tunnel(tx, rx);
        let (mut ir, mut iw) = tokio::io::split(inner);
        let b = binding(&transfer, &from_peer, me.peer_id().as_str());
        let auth = OnlySender(sender.clone(), from_name.clone());
        let session = zt_sgcp::server_handshake(&mut ir, &mut iw, &me, &auth, &b, &handshake_params(&inb.cfg))
            .await
            .context("end-to-end handshake with the sender")?;
        let (mut etx, mut erx) = open_channel(&session, 0, ir, iw, inb.channel.clone())?;
        let defaults = zt_core::config::ZtopConfig::default();
        let policy = zt_ztop::ReceivePolicy {
            dir,
            max_file_size: u64::MAX,
            denied_extensions: defaults.denied_extensions,
            block_executables: true,
            clock_skew_ms: inb.cfg.security.clock_skew_secs * 1000,
            store_lock: Arc::new(parking_lot::Mutex::new(())),
        };
        let p = progress.clone();
        let cb = move |d: u64, t: u64| {
            if let Some(p) = &p {
                p(d, t)
            }
        };
        let got = zt_ztop::receive_file_with_progress(&mut etx, &mut erx, &me, &sender, &policy, Some(&cb)).await?;
        let _ = etx.finish().await;
        Ok::<DirectReceived, anyhow::Error>(DirectReceived {
            transfer: transfer.clone(),
            from_peer: from_peer.clone(),
            from_name: from_name.clone(),
            announced_mismatch: got.manifest.file_name != name || got.manifest.size != size,
            file_name: got.manifest.file_name.clone(),
            size: got.manifest.size,
            sha384: got.manifest.file_hash.iter().map(|b| format!("{b:02x}")).collect(),
            stored_path: got.stored_path,
            rejected: got.rejected,
        })
    }
    .await;
    let _ = done.send(result);
    Ok(())
}
