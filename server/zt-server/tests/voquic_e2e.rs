//! VoQUIC end to end over real QUIC on loopback: three enrolled devices and
//! the gateway. Covers authorisation, attested identities, relay, voice over
//! ZTSL-D datagrams, call isolation, fragmented control messages, file pipes
//! with flow control, seat resume after a dropped connection, revocation and
//! the audit trail.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::sync::{mpsc, watch};
use zt_client::client::Client;
use zt_client::voquic::{Event, Room};
use zt_core::config::{ClientConfig, ServerConfig};
use zt_server::server::Server;
use zt_server::zt_common::enroll::Service;
use zt_server::zt_common::keys;
use zt_server::{audit, setup};

const T: Duration = Duration::from_secs(10);
const ROOM: &str = "e2eroom42";

fn tmp() -> PathBuf {
    let r: [u8; 6] = zt_core::crypto::random().unwrap();
    let d = std::env::temp_dir().join(format!("zt-voq-{}", hex::encode(r)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

struct Gw {
    root: PathBuf,
    cfg: PathBuf,
    addr: std::net::SocketAddr,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

struct Dev {
    cfg: PathBuf,
    peer: String,
}

fn enroll(gw: &Gw, name: &str, services: &[Service]) -> Dev {
    let c = zt_client::setup::init_client(&gw.root.join(name), name, true).unwrap();
    let capsule = gw.root.join(format!("{name}.capsule.json"));
    let peer = setup::approve(&gw.cfg, &c.request_path, services, &capsule).unwrap();
    zt_client::setup::import_capsule(&c.config_path, &capsule).unwrap();
    Dev {
        cfg: c.config_path,
        peer: peer.to_string(),
    }
}

async fn gateway() -> Gw {
    let root = tmp();
    let r = setup::init_server(&root.join("gw"), "gw-voq", "127.0.0.1:0".parse().unwrap(), "127.0.0.1:1", true).unwrap();
    let mut cfg = ServerConfig::load(&r.config_path).unwrap();
    cfg.security.heartbeat_interval_secs = 1;
    cfg.voquic.seat_grace_secs = 20;
    std::fs::write(&r.config_path, cfg.to_toml().unwrap()).unwrap();
    let cfg = ServerConfig::load(&r.config_path).unwrap();
    let id = keys::load_identity(&cfg.resolve(&cfg.server.identity_file), &cfg.security).unwrap();
    let server = Server::bind(cfg, id).unwrap();
    let addr = server.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    Gw {
        root,
        cfg: r.config_path,
        addr,
        stop,
        task: tokio::spawn(server.run(rx)),
    }
}

/// A connected device with heartbeats running (as the supervisor would).
struct Conn {
    client: Arc<Client>,
    _hb: watch::Sender<bool>,
}

async fn connect(gw: &Gw, d: &Dev) -> Conn {
    let mut cfg = ClientConfig::load(&d.cfg).unwrap();
    cfg.client.server_addr = Some(gw.addr.to_string());
    let id = keys::load_identity(&cfg.resolve(&cfg.client.identity_file), &cfg.security).unwrap();
    let client = Arc::new(Client::connect(cfg, Arc::new(id)).await.unwrap());
    let (hb, rx) = watch::channel(false);
    client.spawn_heartbeats(rx);
    Conn { client, _hb: hb }
}

struct Seat {
    room: Room,
    ev: mpsc::Receiver<Event>,
    welcome: Value,
}

impl Seat {
    fn id(&self) -> u64 {
        self.welcome["you"]["id"].as_u64().unwrap()
    }
    async fn send(&self, v: Value) {
        self.room.send(v.to_string().into_bytes()).await.unwrap();
    }
    /// Next event that is a control message of type `t` (others are skipped).
    async fn expect(&mut self, t: &str) -> Value {
        tokio::time::timeout(T, async {
            loop {
                match self.ev.recv().await.expect("room events ended") {
                    Event::Control(m) => {
                        let v: Value = serde_json::from_slice(&m).unwrap();
                        if v["t"] == t {
                            return v;
                        }
                    }
                    Event::Closed(why) => panic!("room closed while waiting for {t}: {why}"),
                    _ => {}
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {t}"))
    }
    async fn datagram(&mut self) -> Vec<u8> {
        tokio::time::timeout(T, async {
            loop {
                if let Event::Datagram(d) = self.ev.recv().await.expect("events ended") {
                    return d.to_vec();
                }
            }
        })
        .await
        .expect("timed out waiting for voice")
    }
    /// No datagram arrives within `ms` (other events are drained).
    async fn no_datagram(&mut self, ms: u64) -> bool {
        let r = tokio::time::timeout(Duration::from_millis(ms), async {
            loop {
                match self.ev.recv().await {
                    Some(Event::Datagram(_)) => return,
                    Some(_) => {}
                    None => std::future::pending::<()>().await,
                }
            }
        })
        .await;
        r.is_err()
    }
}

async fn join(c: &Conn, name: &str, token: Option<&str>) -> Seat {
    let (room, ev) = Room::open(&c.client).await.unwrap();
    let mut s = Seat {
        room,
        ev,
        welcome: Value::Null,
    };
    s.send(json!({"t": "hello", "room": ROOM, "auth": "ab".repeat(32), "name": name, "token": token}))
        .await;
    s.welcome = s.expect("welcome").await;
    s
}

fn voice(to: u16, payload: &[u8]) -> Vec<u8> {
    let mut d = vec![1u8];
    d.extend_from_slice(&to.to_be_bytes());
    d.extend_from_slice(payload);
    d
}

/// Sends voice until it is not refused by local congestion control (the path is new).
async fn send_voice(s: &Seat, dg: &[u8]) {
    for _ in 0..50 {
        if s.room.send_datagram(dg) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("datagram never accepted for sending");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn voquic_end_to_end() {
    let gw = gateway().await;
    let all = [Service::Ztop, Service::Voquic];
    let alice_d = enroll(&gw, "alice", &all);
    let bob_d = enroll(&gw, "bob", &all);
    let carol_d = enroll(&gw, "carol", &all);
    let dave_d = enroll(&gw, "dave", &[Service::Ztop]);

    // A device without the voquic service is refused by policy.
    let dave = connect(&gw, &dave_d).await;
    let err = Room::open(&dave.client).await.unwrap_err().to_string();
    assert!(err.contains("not authorised for calls"), "{err}");

    let alice = connect(&gw, &alice_d).await;
    let bob = connect(&gw, &bob_d).await;
    let carol = connect(&gw, &carol_d).await;
    let mut a = join(&alice, "Alice", None).await;
    let mut b = join(&bob, "Bob", None).await;
    let mut c = join(&carol, "Carol", None).await;

    // identities are attested by the gateway, not claimed by the client
    assert_eq!(a.welcome["you"]["peer"], alice_d.peer.as_str());
    assert_eq!(a.welcome["you"]["device"], "alice");
    assert_eq!(b.welcome["members"][0]["peer"], alice_d.peer.as_str());
    assert!(a.welcome["conn"]["session"].as_str().unwrap().len() == 32);
    let joined = a.expect("member_join").await;
    assert_eq!(joined["member"]["device"], "bob");

    // relay, including a message far larger than one frame (fragmented)
    let big = "x".repeat(700_000);
    a.send(json!({"t": "relay", "data": {"r": big}})).await;
    assert_eq!(b.expect("relay").await["data"]["r"].as_str().unwrap().len(), 700_000);
    assert_eq!(c.expect("relay").await["from"], a.id());

    // voice: only members in the same call receive it, through ZTSL-D on real QUIC
    for s in [&a, &b] {
        s.send(json!({"t": "call", "on": true, "ch": "room"})).await;
    }
    a.send(json!({"t": "ping", "c": 1})).await;
    a.expect("pong").await;
    b.send(json!({"t": "ping", "c": 1})).await;
    b.expect("pong").await;
    send_voice(&a, &voice(0, b"opus-frame")).await;
    let got = b.datagram().await;
    assert_eq!(got[0], 1);
    assert_eq!(
        u16::from_be_bytes([got[1], got[2]]) as u64,
        a.id(),
        "sender id stamped by the gateway"
    );
    assert_eq!(&got[3..], b"opus-frame");
    assert!(c.no_datagram(400).await, "carol is not in the call");

    // file pipe alice -> bob with flow-control credits
    let payload: Vec<u8> = (0..900_000u32).map(|i| (i * 7 % 251) as u8).collect();
    let mut w = a
        .room
        .open_pipe(json!({"to": b.id(), "fileId": "file-1", "chunk": 3}))
        .await
        .unwrap();
    let send_payload = payload.clone();
    let writer = tokio::spawn(async move {
        for part in send_payload.chunks(256 * 1024) {
            w.write(part).await.unwrap();
        }
        w.finish().await.unwrap();
    });
    let mut received = Vec::new();
    let mut header = Value::Null;
    tokio::time::timeout(T, async {
        loop {
            match b.ev.recv().await.unwrap() {
                Event::PipeOpen { header: h, .. } => header = h,
                Event::PipeData { id, data } => {
                    b.room.endpoint().pipe_credit(id, data.len());
                    received.extend_from_slice(&data);
                }
                Event::PipeEnd { .. } => break,
                Event::PipeReset { .. } => panic!("pipe reset"),
                _ => {}
            }
        }
    })
    .await
    .expect("pipe timed out");
    writer.await.unwrap();
    assert_eq!(header["from"].as_u64(), Some(a.id()));
    assert_eq!(header["fileId"], "file-1");
    assert_eq!(header["chunk"], 3);
    assert_eq!(received, payload);

    // a pipe to a member that does not exist is refused by the gateway
    let mut bad = a.room.open_pipe(json!({"to": 999, "fileId": "f"})).await.unwrap();
    let mut refused = false;
    for _ in 0..50 {
        if bad.write(b"data").await.is_err() {
            refused = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(refused, "pipe to an unknown member must be refused");

    // bob's connection drops; his seat is held, then resumed on a new connection
    let token = b.welcome["you"]["token"].as_str().unwrap().to_string();
    let bob_id = b.id();
    bob.client.shutdown().await;
    let st = a.expect("member_state").await;
    assert_eq!(st["state"], "reconnecting");
    let bob2 = connect(&gw, &bob_d).await;
    let mut b2 = join(&bob2, "Bob", Some(&token)).await;
    assert_eq!(b2.welcome["resumed"], true);
    assert_eq!(b2.id(), bob_id, "same seat after reconnecting");
    assert_eq!(a.expect("member_state").await["state"], "online");
    b2.send(json!({"t": "call", "on": true, "ch": "room"})).await;
    b2.send(json!({"t": "ping", "c": 2})).await;
    b2.expect("pong").await;
    send_voice(&a, &voice(0, b"after-resume")).await;
    assert_eq!(&b2.datagram().await[3..], b"after-resume");

    // carol's token is useless on alice's device
    let ctoken = c.welcome["you"]["token"].as_str().unwrap().to_string();
    let mut stolen = join(&alice, "Carol?", Some(&ctoken)).await;
    assert_eq!(stolen.welcome["resumed"], false);
    let stolen_id = stolen.id();
    stolen.send(json!({"t": "leave"})).await;
    assert_eq!(stolen.expect("closed").await["reason"], "left");
    assert_eq!(a.expect("member_leave").await["id"].as_u64(), Some(stolen_id));

    // revoking carol removes her from the room at once
    setup::revoke(&gw.cfg, &carol_d.peer, "lost laptop").unwrap();
    let leave = a.expect("member_leave").await;
    assert_eq!(leave["id"].as_u64(), Some(c.id()));
    assert_eq!(leave["reason"], "client revoked");
    drop(c);

    // the audit trail records metadata only
    gw.stop.send(true).unwrap();
    gw.task.await.unwrap().unwrap();
    let log = std::fs::read_to_string(gw.root.join("gw").join("audit.log")).unwrap();
    assert!(log.contains("\"voquic_join\""));
    assert!(log.contains("\"voquic_call\""));
    assert!(log.contains("\"voquic_pipe\""));
    assert!(log.contains("\"client revoked\""));
    assert!(!log.contains("opus-frame"), "content never reaches the audit log");
    assert!(
        audit::verify(&gw.root.join("gw").join("audit.log")).unwrap() > 10,
        "audit chain intact"
    );
}
