//! Persistent queues end to end over real post-quantum QUIC: device c2s ->
//! gateway c2s -> backend -> gateway s2c -> device s2c, with disconnects,
//! a gateway restart and a backend restart in the middle.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::watch;
use zt_client::client::Client;
use zt_client::queue::{consumer, Bridge, Producer};
use zt_core::config::{ClientConfig, ServerConfig};
use zt_journal::envelope::Envelope;
use zt_journal::Tailer;
use zt_server::queue::{c2s_reader, BackendWriter};
use zt_server::server::Server;
use zt_server::setup;
use zt_server::zt_common::enroll::Service;
use zt_server::zt_common::keys;

fn tmp(tag: &str) -> PathBuf {
    let r: [u8; 6] = zt_core::crypto::random().unwrap();
    let d = std::env::temp_dir().join(format!("lw-queue-{tag}-{}", hex::encode(r)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

struct Gw {
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
    addr: std::net::SocketAddr,
}

struct Env {
    root: PathBuf,
    server_cfg: PathBuf,
    client_cfg: PathBuf,
}

fn setup_env(tag: &str, durability: &str, services: &[Service]) -> Env {
    let root = tmp(tag);
    let r = setup::init_server(&root.join("gateway"), "gw-q", "127.0.0.1:0".parse().unwrap(), "127.0.0.1:1", true).unwrap();
    let mut cfg = ServerConfig::load(&r.config_path).unwrap();
    cfg.queue.enabled = true;
    cfg.queue.durability = durability.into();
    cfg.queue.segment_mb = 4; // many segment rolls
    std::fs::write(&r.config_path, cfg.to_toml().unwrap()).unwrap();
    let c = zt_client::setup::init_client(&root.join("client"), "teller-01", true).unwrap();
    let mut ccfg = ClientConfig::load(&c.config_path).unwrap();
    ccfg.queue.durability = durability.into();
    ccfg.queue.segment_mb = 4;
    ccfg.queue.window = 64; // exercise flow control
    std::fs::write(&c.config_path, ccfg.to_toml().unwrap()).unwrap();
    let capsule = root.join("capsule.json");
    setup::approve(&r.config_path, &c.request_path, services, &capsule).unwrap();
    zt_client::setup::import_capsule(&c.config_path, &capsule).unwrap();
    Env {
        root,
        server_cfg: r.config_path,
        client_cfg: c.config_path,
    }
}

fn start_gateway(env: &Env, port: u16) -> Gw {
    let mut cfg = ServerConfig::load(&env.server_cfg).unwrap();
    cfg.server.listen = format!("127.0.0.1:{port}").parse().unwrap();
    let id = keys::load_identity(&cfg.resolve(&cfg.server.identity_file), &cfg.security).unwrap();
    let server = Server::bind(cfg, id).unwrap();
    let addr = server.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(server.run(rx));
    Gw { stop, task, addr }
}

async fn stop_gateway(gw: Gw) {
    gw.stop.send(true).unwrap();
    gw.task.await.unwrap().unwrap();
}

async fn connect(env: &Env, addr: std::net::SocketAddr) -> anyhow::Result<Client> {
    let mut cfg = ClientConfig::load(&env.client_cfg)?;
    cfg.client.server_addr = Some(addr.to_string());
    let id = keys::load_identity(&cfg.resolve(&cfg.client.identity_file), &cfg.security)?;
    Client::connect(cfg, Arc::new(id)).await
}

fn device_peer(env: &Env) -> String {
    zt_client::setup::key_file_peer_id(&env.root.join("client").join("identity.key"))
        .unwrap()
        .to_string()
}

/// A backend: answers every c2s message with an s2c message to the same
/// device, same correlation id, payload "re:" + request. Stops when `stop`.
fn spawn_echo(cfg: ServerConfig, name: &'static str, stop: Arc<AtomicBool>) -> std::thread::JoinHandle<u64> {
    std::thread::spawn(move || {
        let mut t = c2s_reader(&cfg, name).unwrap();
        let mut w = BackendWriter::open(&cfg).unwrap();
        let mut n = 0u64;
        while !stop.load(Ordering::Relaxed) {
            match t.read().unwrap() {
                Some(e) => {
                    let env = Envelope::decode(e.data).unwrap();
                    let mut reply = b"re:".to_vec();
                    reply.extend_from_slice(env.payload);
                    let peer = env.peer.to_owned();
                    let corr = env.meta.correlation_id;
                    w.send(&peer, 2, corr, &reply).unwrap();
                    t.commit();
                    n += 1;
                }
                None => std::thread::yield_now(),
            }
        }
        n
    })
}

/// Reads the device's s2c journal from the start: (correlation -> payload, gateway indexes).
fn device_inbox(cfg: &ClientConfig) -> (HashMap<u64, Vec<u8>>, Vec<u64>) {
    let (_, s2c) = zt_client::queue::dirs(cfg);
    let mut t = Tailer::open(&s2c).unwrap();
    let mut m = HashMap::new();
    let mut idx = Vec::new();
    while let Some(e) = t.read().unwrap() {
        let env = Envelope::decode(e.data).unwrap();
        assert!(
            m.insert(env.meta.correlation_id, env.payload.to_vec()).is_none(),
            "duplicate response {}",
            env.meta.correlation_id
        );
        idx.push(env.meta.origin_index);
    }
    (m, idx)
}

/// The gateway's c2s journal: device indexes stored (must be 0..n, once each).
fn gateway_c2s(cfg: &ServerConfig) -> Vec<u64> {
    let (c2s, _) = zt_server::queue::dirs(cfg);
    let mut t = Tailer::open(&c2s).unwrap();
    let mut v = Vec::new();
    while let Some(e) = t.read().unwrap() {
        v.push(Envelope::decode(e.data).unwrap().meta.origin_index);
    }
    v
}

async fn wait_for(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let t0 = Instant::now();
    while !f() {
        assert!(t0.elapsed() < Duration::from_secs(secs), "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_and_responses_flow_in_order_exactly_once() {
    let env = setup_env("rr", "disk", &[Service::Queue]);
    let gw = start_gateway(&env, 0);
    let scfg = ServerConfig::load(&env.server_cfg).unwrap();
    let ccfg = ClientConfig::load(&env.client_cfg).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let echo = spawn_echo(scfg.clone(), "echo", stop.clone());

    let bridge = Bridge::open(&ccfg).unwrap();
    let client = Arc::new(connect(&env, gw.addr).await.unwrap());
    let session = {
        let (b, c) = (bridge.clone(), client.clone());
        tokio::spawn(async move { b.session(&c).await })
    };
    let mut p = Producer::open(&ccfg).unwrap().with_bridge(&bridge);
    let n = 2000u64;
    for i in 0..n {
        let body = format!("payment {i} {}", "x".repeat((i % 300) as usize));
        assert_eq!(p.send(1, 10_000 + i, body.as_bytes()).unwrap(), i);
    }
    // a large message (fragmented across frames)
    let big = vec![7u8; 300_000];
    p.send(1, 99_999, &big).unwrap();

    let mut inbox = consumer(&ccfg, "app").unwrap();
    let mut got = Vec::new();
    let t0 = Instant::now();
    while got.len() < n as usize + 1 {
        assert!(t0.elapsed() < Duration::from_secs(60), "received {} of {}", got.len(), n + 1);
        match inbox.read().unwrap() {
            Some(e) => {
                let env = Envelope::decode(e.data).unwrap();
                got.push((env.meta.correlation_id, env.payload.to_vec()));
            }
            None => tokio::time::sleep(Duration::from_millis(1)).await,
        }
    }
    inbox.commit();
    for (i, (corr, payload)) in got.iter().take(n as usize).enumerate() {
        assert_eq!(*corr, 10_000 + i as u64, "responses in request order");
        assert!(payload.starts_with(format!("re:payment {i} ").as_bytes()));
    }
    assert_eq!(got[n as usize].0, 99_999);
    assert_eq!(got[n as usize].1.len(), 300_003);

    // acknowledged after the flush: the device's in-flight count drains to zero
    wait_for("all acknowledged", 30, || bridge.stats.acked.load(Ordering::Relaxed) == n + 1).await;
    let c2s = gateway_c2s(&scfg);
    assert_eq!(c2s, (0..=n).collect::<Vec<_>>(), "each device message stored once, in order");
    // the gateway journal names the authenticated device
    let (dir, _) = zt_server::queue::dirs(&scfg);
    let mut t = Tailer::open(&dir).unwrap();
    assert_eq!(Envelope::decode(t.read().unwrap().unwrap().data).unwrap().peer, device_peer(&env));

    stop.store(true, Ordering::Relaxed);
    assert_eq!(echo.join().unwrap(), n + 1);
    client.shutdown().await;
    let _ = session.await;
    stop_gateway(gw).await;
    std::fs::remove_dir_all(&env.root).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disconnects_and_restarts_lose_and_duplicate_nothing() {
    let env = setup_env("chaos", "memory", &[Service::Queue]);
    let port = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let mut gw = start_gateway(&env, port);
    let scfg = ServerConfig::load(&env.server_cfg).unwrap();
    let ccfg = ClientConfig::load(&env.client_cfg).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let mut echo = spawn_echo(scfg.clone(), "echo", stop.clone());
    let bridge = Bridge::open(&ccfg).unwrap();
    let mut p = Producer::open(&ccfg).unwrap().with_bridge(&bridge);
    let total = 6000u64;
    let mut sent = 0u64;

    for round in 0..3 {
        let client = Arc::new(connect(&env, gw.addr).await.unwrap());
        let session = {
            let (b, c) = (bridge.clone(), client.clone());
            tokio::spawn(async move { b.session(&c).await })
        };
        // send a third, then cut the connection while messages are in flight
        let upto = total * (round + 1) / 3;
        while sent < upto {
            p.send(1, sent, format!("m{sent}").as_bytes()).unwrap();
            sent += 1;
            if sent.is_multiple_of(500) {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
        client.shutdown().await;
        let _ = tokio::time::timeout(Duration::from_secs(5), session).await;
        match round {
            0 => {
                // restart the gateway: the de-duplication table must survive
                stop_gateway(gw).await;
                gw = start_gateway(&env, port);
            }
            1 => {
                // restart the backend: its named tailer resumes
                stop.store(true, Ordering::Relaxed);
                echo.join().unwrap();
                stop.store(false, Ordering::Relaxed);
                echo = spawn_echo(scfg.clone(), "echo", stop.clone());
            }
            _ => {}
        }
    }
    // a final, undisturbed session delivers whatever is still outstanding
    let client = Arc::new(connect(&env, gw.addr).await.unwrap());
    let session = {
        let (b, c) = (bridge.clone(), client.clone());
        tokio::spawn(async move { b.session(&c).await })
    };
    wait_for("every request stored once", 60, || gateway_c2s(&scfg).len() as u64 >= total).await;
    wait_for("every response delivered", 60, || device_inbox(&ccfg).0.len() as u64 >= total).await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    let c2s = gateway_c2s(&scfg);
    assert_eq!(
        c2s,
        (0..total).collect::<Vec<_>>(),
        "gateway c2s: every device index exactly once, in order"
    );
    let (inbox, idx) = device_inbox(&ccfg);
    assert_eq!(inbox.len() as u64, total);
    for i in 0..total {
        assert_eq!(inbox[&i], format!("re:m{i}").into_bytes());
    }
    assert!(
        idx.windows(2).all(|w| w[1] == w[0] + 1),
        "device s2c: gateway indexes contiguous, no duplicates"
    );

    stop.store(true, Ordering::Relaxed);
    echo.join().unwrap();
    client.shutdown().await;
    let _ = session.await;
    stop_gateway(gw).await;
    std::fs::remove_dir_all(&env.root).ok();
}

/// A device that re-sends (as after a lost acknowledgement): the gateway
/// stores each message once and acknowledges the re-sends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resent_messages_are_stored_once() {
    use zt_journal::envelope::Meta;
    use zt_server::zt_common::queue::{decode_ack, FrameBuilder, Hello, Welcome, PROTOCOL_VERSION};
    use zt_server::zt_common::service::ServiceId;
    use zt_server::zt_core::opcode::Opcode;

    let env = setup_env("dup", "memory", &[Service::Queue]);
    let gw = start_gateway(&env, 0);
    let scfg = ServerConfig::load(&env.server_cfg).unwrap();
    let journal = 0x5eed_u64;
    let msg = |i: u64| {
        Envelope {
            meta: Meta {
                correlation_id: i,
                origin_journal: journal,
                origin_index: i,
                ..Meta::default()
            },
            peer: "",
            payload: b"x",
        }
        .to_vec()
    };
    for attempt in 0..2 {
        let client = connect(&env, gw.addr).await.unwrap();
        let (mut tx, mut rx) = client.open_service(ServiceId::Queue).await.unwrap();
        let hello = Hello {
            version: PROTOCOL_VERSION,
            c2s_journal: journal,
            s2c_journal: 0,
            s2c_next: 0,
            window: 64,
            max_frame: 65536,
        };
        tx.send(Opcode::QueueHello, &hello.encode()).await.unwrap();
        tx.flush().await.unwrap();
        let w = Welcome::decode(&rx.expect(Opcode::QueueWelcome).await.unwrap()).unwrap();
        assert_eq!(
            w.c2s_next,
            if attempt == 0 { 0 } else { 10 },
            "the gateway says what it already has"
        );
        // ignore the Welcome: send 0..10 again, twice, plus 10..12 on the second attempt
        let upto = if attempt == 0 { 10 } else { 12 };
        let mut fb = FrameBuilder::new(65536);
        let mut frames = Vec::new();
        for _ in 0..2 {
            for i in 0..upto {
                fb.add(&msg(i), &mut frames);
            }
        }
        fb.flush(&mut frames);
        for f in frames {
            tx.send(Opcode::QueueData, &f).await.unwrap();
        }
        tx.flush().await.unwrap();
        let ack = loop {
            let b = rx.expect(Opcode::QueueAck).await.unwrap();
            let a = decode_ack(&b).unwrap();
            if a >= upto {
                break a;
            }
        };
        assert_eq!(ack, upto);
        client.shutdown().await;
    }
    assert_eq!(gateway_c2s(&scfg), (0..12).collect::<Vec<_>>());
    stop_gateway(gw).await;
    std::fs::remove_dir_all(&env.root).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn devices_without_the_grant_are_refused() {
    let env = setup_env("nogrant", "memory", &[Service::Ztop]);
    let gw = start_gateway(&env, 0);
    let ccfg = ClientConfig::load(&env.client_cfg).unwrap();
    let bridge = Bridge::open(&ccfg).unwrap();
    let client = connect(&env, gw.addr).await.unwrap();
    let err = bridge.session(&client).await.unwrap_err();
    assert!(format!("{err:#}").contains("not authorised for queues"), "{err:#}");
    client.shutdown().await;
    stop_gateway(gw).await;
    std::fs::remove_dir_all(&env.root).ok();
}
