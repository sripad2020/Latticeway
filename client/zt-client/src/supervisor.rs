//! Connection supervisor.
//!
//! Keeps one connection to the gateway alive: connects, sends heartbeats,
//! publishes status, reconnects with exponential backoff (1 s doubling to
//! 30 s) when the connection drops, and hands offers of files from other
//! devices to the application on whichever connection is current. Status is published on a `watch` channel, so any
//! number of observers (CLI, GUI) see the latest state without polling locks.

use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use tokio::sync::{broadcast, watch, RwLock};
use zt_core::config::ClientConfig;
use zt_core::identity::IdentityKeyPair;

use crate::client::Client;
use crate::messages::{Inbox, Messenger, MsgEvent};

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Status {
    /// "connecting", "connected", "reconnecting" or "stopped".
    pub state: &'static str,
    pub gateway: String,
    pub gateway_peer_id: String,
    pub address: String,
    pub session: String,
    pub connected_since_ms: Option<u64>,
    pub rtt_ms: Option<f64>,
    pub trust: Option<f64>,
    pub attempt: u32,
    pub retry_in_secs: Option<u64>,
    pub error: Option<String>,
    /// Hardware key that proved this device on the connection ("tpm", "software" or "none").
    pub device_key: String,
    /// Messaging stream: "ready", "unavailable" or "" when not connected.
    pub messaging: String,
}

impl Status {
    fn initial() -> Self {
        Self {
            state: "connecting",
            gateway: String::new(),
            gateway_peer_id: String::new(),
            address: String::new(),
            session: String::new(),
            connected_since_ms: None,
            rtt_ms: None,
            trust: None,
            attempt: 0,
            retry_in_secs: None,
            error: None,
            device_key: String::new(),
            messaging: String::new(),
        }
    }
}

#[derive(Debug)]
pub struct Supervisor {
    current: RwLock<Option<Arc<Client>>>,
    status: watch::Sender<Status>,
    stop: watch::Sender<bool>,
    /// Receives files offered by other devices on every connection.
    direct_sink: parking_lot::Mutex<Option<tokio::sync::mpsc::Sender<crate::direct::IncomingOffer>>>,
    /// Message history of this device (None if it could not be opened).
    inbox: Option<Arc<Inbox>>,
    messenger: parking_lot::Mutex<Option<Arc<Messenger>>>,
    msg_events: broadcast::Sender<MsgEvent>,
}

const MAX_BACKOFF: Duration = Duration::from_secs(30);

impl Supervisor {
    /// Starts supervising. Returns immediately; the connection is made in the background.
    pub fn start(cfg: ClientConfig, identity: Arc<IdentityKeyPair>) -> Arc<Self> {
        let (status, _) = watch::channel(Status { ..Status::initial() });
        let (stop, _) = watch::channel(false);
        let inbox = match Inbox::open(&cfg, &identity) {
            Ok(i) => Some(Arc::new(i)),
            Err(e) => {
                tracing::error!("message history unavailable: {e:#}");
                None
            }
        };
        let (msg_events, _) = broadcast::channel(256);
        let sup = Arc::new(Self {
            current: RwLock::new(None),
            status,
            stop,
            direct_sink: parking_lot::Mutex::new(None),
            inbox,
            messenger: parking_lot::Mutex::new(None),
            msg_events,
        });
        tokio::spawn(sup.clone().run(cfg, identity));
        sup
    }

    pub fn subscribe(&self) -> watch::Receiver<Status> {
        self.status.subscribe()
    }

    pub fn status(&self) -> Status {
        self.status.borrow().clone()
    }

    /// The current connection, if connected.
    pub async fn client(&self) -> Option<Arc<Client>> {
        self.current.read().await.clone()
    }

    /// Delivers offers of files from other devices (ZTOP Direct) to `sink`,
    /// on the current connection and every reconnect.
    pub async fn set_direct_sink(&self, sink: tokio::sync::mpsc::Sender<crate::direct::IncomingOffer>) {
        *self.direct_sink.lock() = Some(sink.clone());
        if let Some(c) = self.client().await {
            c.set_direct_sink(sink);
        }
    }

    /// This device's message history.
    pub fn inbox(&self) -> Option<Arc<Inbox>> {
        self.inbox.clone()
    }

    /// The messaging stream of the current connection.
    pub fn messenger(&self) -> Option<Arc<Messenger>> {
        self.messenger.lock().clone().filter(|m| !m.is_closed())
    }

    /// Notices, messages and receipts as they arrive.
    pub fn subscribe_messages(&self) -> broadcast::Receiver<MsgEvent> {
        self.msg_events.subscribe()
    }

    /// Stops supervising and closes the connection.
    pub fn stop(&self) {
        self.stop.send_replace(true);
    }

    async fn run(self: Arc<Self>, cfg: ClientConfig, identity: Arc<IdentityKeyPair>) {
        let mut stop = self.stop.subscribe();
        let mut backoff = Duration::from_secs(1);
        let mut attempt = 0u32;
        let heartbeat = Duration::from_secs(cfg.security.heartbeat_interval_secs.clamp(1, 60));
        loop {
            if *stop.borrow() {
                break;
            }
            attempt += 1;
            self.status.send_modify(|s| {
                s.state = if attempt == 1 { "connecting" } else { "reconnecting" };
                s.attempt = attempt;
                s.retry_in_secs = None;
            });
            let connected = tokio::select! {
                r = Client::connect(cfg.clone(), identity.clone()) => r,
                _ = stop.changed() => break,
            };
            match connected {
                Ok(client) => {
                    if let Some(sink) = self.direct_sink.lock().clone() {
                        client.set_direct_sink(sink);
                    }
                    let client = Arc::new(client);
                    let messaging = match &self.inbox {
                        Some(inbox) => match Messenger::start(&client, &cfg, inbox.clone(), self.msg_events.clone()).await {
                            Ok(m) => {
                                *self.messenger.lock() = Some(m);
                                "ready"
                            }
                            Err(e) => {
                                tracing::warn!("messaging unavailable on this connection: {e:#}");
                                "unavailable"
                            }
                        },
                        None => "unavailable",
                    };
                    *self.current.write().await = Some(client.clone());
                    backoff = Duration::from_secs(1);
                    attempt = 0;
                    self.status.send_modify(|s| {
                        s.state = "connected";
                        s.gateway = client.capsule().server_name.clone();
                        s.gateway_peer_id = client.capsule().server_identity.peer_id().to_string();
                        s.address = client.remote_address().to_string();
                        s.session = client.session().session_id_hex();
                        s.connected_since_ms = Some(zt_core::now_millis());
                        s.error = None;
                        s.attempt = 0;
                        s.device_key = client.device_kind().to_string();
                        s.messaging = messaging.into();
                    });
                    let reason = self.serve(client.clone(), heartbeat, &mut stop).await;
                    *self.current.write().await = None;
                    *self.messenger.lock() = None;
                    client.shutdown().await;
                    self.status.send_modify(|s| {
                        s.connected_since_ms = None;
                        s.rtt_ms = None;
                        s.error = reason.clone();
                        s.messaging = String::new();
                    });
                    if *stop.borrow() {
                        break;
                    }
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    tracing::warn!("connection failed: {msg}");
                    self.status.send_modify(|s| {
                        s.state = "reconnecting";
                        s.error = Some(msg);
                        s.retry_in_secs = Some(backoff.as_secs());
                    });
                    tokio::select! {
                        _ = tokio::time::sleep(backoff) => {}
                        _ = stop.changed() => break,
                    }
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                }
            }
        }
        if let Some(c) = self.current.write().await.take() {
            c.shutdown().await;
        }
        self.status.send_modify(|s| {
            s.state = "stopped";
            s.rtt_ms = None;
        });
    }

    /// Runs heartbeats on one connection. Returns why it ended.
    async fn serve(&self, client: Arc<Client>, every: Duration, stop: &mut watch::Receiver<bool>) -> Option<String> {
        let mut tick = tokio::time::interval(every);
        loop {
            tokio::select! {
                _ = stop.changed() => return None,
                why = client.closed() => return Some(format!("connection closed: {why}")),
                _ = tick.tick() => {
                    match tokio::time::timeout(every.max(Duration::from_secs(5)), client.ping()).await {
                        Ok(Ok(p)) => self.status.send_modify(|s| {
                            s.rtt_ms = Some(p.rtt.as_secs_f64() * 1000.0);
                            s.trust = Some(p.trust_score);
                        }),
                        Ok(Err(e)) => return Some(format!("heartbeat failed: {e:#}")),
                        Err(_) => return Some("heartbeat timed out".into()),
                    }
                }
            }
        }
    }
}
