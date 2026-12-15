//! ZTOP Direct on the gateway: device-to-device file transfer.
//!
//! ```text
//! sender                      gateway                         recipient
//! DirectOpen{to,name,size} -> policy: both enrolled with ztop,
//!                             name/type/size allowed, online
//!                             DirectOffer{from, identity,..} -> user accepts
//!                          <- DirectAccept{recipient identity} <- DirectAccept
//! DirectData ............... relayed as opaque bytes ........... DirectData
//!   (inside: the two devices' own SGCP handshake, ZTSL channel and ZTOP
//!    transfer with a signed manifest and a signed receipt)
//! DirectEnd  -------------------------------------------------->
//! ```
//!
//! The gateway decides *whether* two devices may exchange a file and records
//! who sent what name and size to whom, but the content is end-to-end
//! encrypted between the devices: it never sees the bytes in clear.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use serde_json::{json, Value};
use zt_common::enroll::Service;
use zt_core::codec::Writer;
use zt_core::identity::{PeerId, PublicIdentity};
use zt_core::opcode::Opcode;
use zt_sgcp::Session;
use zt_ztsl::{open_channel, Received, SecureReceiver, SecureSender};

use crate::server::ServerState;

type Tx = SecureSender<quinn::SendStream>;
type Rx = SecureReceiver<quinn::RecvStream>;

fn encode_identity(id: &PublicIdentity) -> String {
    let mut w = Writer::new();
    id.encode(&mut w);
    B64.encode(w.finish())
}

async fn refuse(mut tx: Tx, why: &str) -> anyhow::Result<()> {
    tx.send(Opcode::DirectReject, why.as_bytes()).await?;
    tx.finish().await?;
    Ok(())
}

/// Serves one ZTOP Direct stream from a device.
pub async fn serve(st: Arc<ServerState>, session: Arc<Session>, tx: Tx, mut rx: Rx) -> anyhow::Result<()> {
    let (op, body) = match rx.recv().await? {
        Received::Frame(op, body) => (op, body),
        Received::Closed => return Ok(()),
    };
    match op {
        Opcode::DirectList => directory(&st, &session, tx).await,
        Opcode::DirectOpen => relay(st, session, tx, rx, &body).await,
        other => {
            refuse(tx, &format!("unexpected {other:?}")).await?;
            Ok(())
        }
    }
}

async fn directory(st: &ServerState, session: &Session, mut tx: Tx) -> anyhow::Result<()> {
    if !st.cfg.ztop.peer_directory {
        return refuse(tx, "the device directory is disabled on this gateway").await;
    }
    let me = session.peer_id().clone();
    let now = zt_core::now_millis();
    let mut list: Vec<Value> = st
        .registry
        .list()
        .into_iter()
        .filter(|(id, e)| *id != me && !e.revoked && e.expires_ms > now && e.services.contains(&Service::Ztop))
        .map(|(id, e)| json!({"peer": id.to_string(), "name": e.name, "online": st.is_online(&id)}))
        .collect();
    list.sort_by(|a, b| {
        b["online"]
            .as_bool()
            .cmp(&a["online"].as_bool())
            .then(a["name"].as_str().cmp(&b["name"].as_str()))
    });
    tx.send(Opcode::DirectList, json!({"devices": list}).to_string().as_bytes()).await?;
    tx.finish().await?;
    Ok(())
}

async fn relay(st: Arc<ServerState>, session: Arc<Session>, mut tx: Tx, mut rx: Rx, body: &[u8]) -> anyhow::Result<()> {
    let req: Value = serde_json::from_slice(body).context("transfer request is not JSON")?;
    let from = session.peer_id().clone();
    let name = req["name"].as_str().unwrap_or("").to_string();
    let size = req["size"].as_u64().unwrap_or(u64::MAX);
    let to_text = req["to"].as_str().unwrap_or("").to_string();
    let audit_refused = |why: &str| {
        st.audit.record(
            "peer_transfer_refused",
            json!({"from_peer": from.to_string(), "to_peer": to_text, "name": name, "size": size, "reason": why}),
        );
    };

    // Policy: who may send what to whom.
    let Ok(to) = PeerId::parse(&to_text) else {
        audit_refused("unknown recipient");
        return refuse(tx, "unknown recipient").await;
    };
    if to == from {
        audit_refused("cannot send to yourself");
        return refuse(tx, "you cannot send a file to your own device").await;
    }
    let Some(entry) = st.registry.get(&to).filter(|_| st.registry.allows(&to, &Service::Ztop)) else {
        audit_refused("recipient not allowed");
        return refuse(tx, "the recipient is not enrolled for file transfer").await;
    };
    let clean = match zt_ztop::sanitize_file_name(&name, &st.cfg.ztop.denied_extensions) {
        Ok(n) => n,
        Err(e) => {
            audit_refused(&e.to_string());
            return refuse(tx, &e.to_string()).await;
        }
    };
    if size > st.cfg.ztop.max_file_size {
        audit_refused("file too large");
        return refuse(tx, "the file exceeds the maximum size").await;
    }
    let Some((rconn, rsession)) = st.peer_link(&to) else {
        audit_refused("recipient offline");
        return refuse(tx, "the recipient is not connected right now").await;
    };

    // Offer the transfer to the recipient on a stream we open towards it.
    let transfer: [u8; 16] = zt_core::crypto::random()?;
    let transfer_hex = hex::encode(transfer);
    let (send, recv) = rconn.open_bi().await.context("opening a stream to the recipient")?;
    let _ = send.set_priority(-1);
    let stream_id = u64::from(send.id());
    let (mut btx, mut brx) = open_channel(&rsession, stream_id, recv, send, st.channel_params())?;
    let offer = json!({"transfer": transfer_hex, "from_peer": from.to_string(), "from_name": session.peer_name(),
                       "from_identity": encode_identity(session.peer()), "name": clean, "size": size});
    btx.send(Opcode::DirectOffer, offer.to_string().as_bytes()).await?;
    btx.flush().await?;
    let wait = Duration::from_secs(st.cfg.ztop.offer_timeout_secs);
    let answer = tokio::time::timeout(wait, brx.recv()).await;
    match answer {
        Ok(Ok(Received::Frame(Opcode::DirectAccept, _))) => {}
        Ok(Ok(Received::Frame(Opcode::DirectReject, why))) => {
            let why = String::from_utf8_lossy(&why).into_owned();
            st.audit.record(
                "peer_transfer_declined",
                json!({"from_peer": from.to_string(), "to_peer": to.to_string(), "name": clean, "size": size, "transfer": transfer_hex, "reason": why}),
            );
            btx.finish().await.ok();
            return refuse(tx, &format!("the recipient declined: {why}")).await;
        }
        Err(_) => {
            btx.send(Opcode::DirectEnd, b"timed out").await.ok();
            btx.finish().await.ok();
            audit_refused("no answer");
            return refuse(tx, "the recipient did not answer").await;
        }
        _ => {
            audit_refused("recipient went away");
            return refuse(tx, "the recipient is not available").await;
        }
    }
    let accept = json!({"transfer": transfer_hex, "to_peer": to.to_string(), "to_name": entry.name, "to_identity": encode_identity(&entry.identity)});
    tx.send(Opcode::DirectAccept, accept.to_string().as_bytes()).await?;
    tx.flush().await?;

    // Relay opaque end-to-end bytes both ways until either side ends.
    let up = tokio::spawn(async move {
        let mut n = 0u64;
        while let Ok(Received::Frame(Opcode::DirectData, d)) = rx.recv().await {
            n += d.len() as u64;
            if btx.send(Opcode::DirectData, &d).await.is_err() {
                break;
            }
        }
        btx.send(Opcode::DirectEnd, &[]).await.ok();
        btx.finish().await.ok();
        n
    });
    let mut down_bytes = 0u64;
    while let Ok(Received::Frame(Opcode::DirectData, d)) = brx.recv().await {
        down_bytes += d.len() as u64;
        if tx.send(Opcode::DirectData, &d).await.is_err() {
            break;
        }
    }
    tx.send(Opcode::DirectEnd, &[]).await.ok();
    tx.finish().await.ok();
    let up_bytes = tokio::time::timeout(Duration::from_secs(30), up)
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or(0);
    st.metrics.peer_transfers.fetch_add(1, Ordering::Relaxed);
    st.audit.record(
        "peer_transfer",
        json!({"from_peer": from.to_string(), "from_name": session.peer_name(), "to_peer": to.to_string(), "to_name": entry.name,
               "name": clean, "size": size, "transfer": transfer_hex, "bytes_relayed": up_bytes + down_bytes,
               "encryption": "end-to-end (SGCP + ZTSL between the devices)"}),
    );
    Ok(())
}
