//! Aeron event stream, end to end: a real gateway with a managed media driver
//! publishing over UDP to a subscriber.
//!
//! Needs the `aeron` feature and the media driver: set LW_AERONMD to the
//! path of aeronmd(.exe). Without it the tests say so and return.

#![cfg(feature = "aeron")]

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use zt_journal::envelope::Envelope;

use tokio::sync::watch;
use zt_client::client::Client;
use zt_core::config::{ClientConfig, ServerConfig};
use zt_server::aeron_out::frame::Kind;
use zt_server::aeron_out::{ManagedDriver, SeqTracker, Subscriber};
use zt_server::server::Server;
use zt_server::zt_common::enroll::Service;
use zt_server::zt_common::keys;
use zt_server::{audit, setup};

fn driver_exe() -> Option<PathBuf> {
    let p = PathBuf::from(std::env::var_os("LW_AERONMD")?);
    p.is_file().then_some(p)
}

macro_rules! need_driver {
    () => {
        match driver_exe() {
            Some(p) => p,
            None => {
                eprintln!("SKIPPED: set LW_AERONMD to the aeronmd executable to run the Aeron tests");
                return;
            }
        }
    };
}

fn tmp(tag: &str) -> PathBuf {
    let r: [u8; 6] = zt_core::crypto::random().unwrap();
    let d = std::env::temp_dir().join(format!("lw-aeron-{tag}-{}", hex::encode(r)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn free_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

struct Env {
    root: PathBuf,
    server_cfg: PathBuf,
    client_cfg: PathBuf,
    channel: String,
    stream_id: i32,
    aeron_dir: PathBuf,
    state: std::sync::Arc<zt_server::server::ServerState>,
    stop: watch::Sender<bool>,
    server: tokio::task::JoinHandle<anyhow::Result<()>>,
    addr: std::net::SocketAddr,
}

async fn gateway(driver: &std::path::Path, tag: &str) -> Env {
    let root = tmp(tag);
    let r = setup::init_server(
        &root.join("gateway"),
        "gw-aeron",
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:1",
        true,
    )
    .unwrap();
    let mut cfg = ServerConfig::load(&r.config_path).unwrap();
    let channel = format!("aeron:udp?endpoint=127.0.0.1:{}", free_udp_port());
    let stream_id = 2000 + (std::process::id() % 1000) as i32;
    cfg.aeron.enabled = true;
    cfg.aeron.channel = channel.clone();
    cfg.aeron.stream_id = stream_id;
    cfg.aeron.driver_path = driver.to_path_buf();
    cfg.aeron.stats_interval_secs = 1;
    std::fs::write(&r.config_path, cfg.to_toml().unwrap()).unwrap();

    let c = zt_client::setup::init_client(&root.join("client"), "teller-01", true).unwrap();
    let capsule = root.join("capsule.json");
    setup::approve(&r.config_path, &c.request_path, &[Service::Ztop], &capsule).unwrap();
    zt_client::setup::import_capsule(&c.config_path, &capsule).unwrap();

    let cfg = ServerConfig::load(&r.config_path).unwrap();
    let aeron_dir = cfg.resolve(std::path::Path::new("aeron"));
    let id = keys::load_identity(&cfg.resolve(&cfg.server.identity_file), &cfg.security).unwrap();
    let server = Server::bind(cfg, id).unwrap();
    let addr = server.local_addr().unwrap();
    let state = server.state();
    let (stop, rx) = watch::channel(false);
    let server = tokio::spawn(server.run(rx));
    Env {
        root,
        server_cfg: r.config_path,
        client_cfg: c.config_path,
        channel,
        stream_id,
        aeron_dir,
        state,
        stop,
        server,
        addr,
    }
}

async fn connect(env: &Env) -> Client {
    let mut cfg = ClientConfig::load(&env.client_cfg).unwrap();
    cfg.client.server_addr = Some(env.addr.to_string());
    let id = keys::load_identity(&cfg.resolve(&cfg.client.identity_file), &cfg.security).unwrap();
    Client::connect(cfg, std::sync::Arc::new(id)).await.unwrap()
}

#[derive(Debug, Clone)]
struct Got {
    kind: Kind,
    seq: u64,
    body: Vec<u8>,
}

/// Subscribes on a thread of its own (Aeron handles stay on the thread that
/// made them) and polls until `done` says so or the time runs out. Returns
/// once the subscription exists.
async fn collect(
    make: impl FnOnce() -> Subscriber + Send + 'static,
    limit: Duration,
    done: impl Fn(&[Got]) -> bool + Send + 'static,
) -> std::thread::JoinHandle<(Vec<Got>, SeqTracker)> {
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let h = std::thread::spawn(move || {
        let mut sub = make();
        let _ = ready_tx.send(());
        let mut got = Vec::new();
        let mut t = SeqTracker::default();
        let t0 = Instant::now();
        while t0.elapsed() < limit && !done(&got) {
            let n = sub
                .poll(
                    |h, body| {
                        if t.observe(h).is_some() && h.kind != Kind::Heartbeat {
                            got.push(Got {
                                kind: h.kind,
                                seq: h.seq,
                                body: body.to_vec(),
                            });
                        }
                    },
                    64,
                )
                .unwrap();
            if n == 0 {
                std::thread::sleep(Duration::from_micros(200));
            }
        }
        (got, t)
    });
    ready_rx.await.expect("subscriber thread failed");
    h
}

fn event_name(body: &[u8]) -> String {
    let v: serde_json::Value = serde_json::from_slice(body).unwrap();
    v["event"].as_str().unwrap_or_default().to_owned()
}

fn has_event(got: &[Got], name: &str) -> bool {
    got.iter().any(|g| event_name(&g.body) == name)
}

/// The stream is the audit log: same lines, same order, contiguous numbers,
/// late subscribers get what was queued, admin commands appear too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_records_stream_in_order_and_match_the_log() {
    let exe = need_driver!();
    let env = gateway(&exe, "order").await;
    // Generate events before anyone subscribes: they wait in the pending queue.
    let client = connect(&env).await;
    client.ping().await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    let (dir, ch, id) = (env.aeron_dir.clone(), env.channel.clone(), env.stream_id);
    let rx = collect(
        move || Subscriber::connect(Some(&dir), &ch, id, None).unwrap(),
        Duration::from_secs(30),
        |g| has_event(g, "server_stop"),
    )
    .await;

    // An administrative command in another "process" (admin-audit.log).
    let peer = zt_client::setup::key_file_peer_id(&env.root.join("client").join("identity.key")).unwrap();
    drop(client);
    setup::revoke(&env.server_cfg, peer.as_str(), "aeron test").unwrap();
    // let the tailer (1 s) pick it up
    let t0 = Instant::now();
    while env.state.aeron.as_ref().unwrap().stats().enqueued.load(Ordering::Relaxed) == 0 || t0.elapsed() < Duration::from_secs(2) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    env.stop.send(true).unwrap();
    env.server.await.unwrap().unwrap();
    let (got, tracker) = rx.join().unwrap();

    let gateway_events: Vec<&Got> = got.iter().filter(|g| g.kind == Kind::Gateway).collect();
    let log = std::fs::read(env.root.join("gateway").join("audit.log")).unwrap();
    let lines: Vec<&[u8]> = log.split(|b| *b == b'\n').filter(|l| !l.is_empty()).collect();
    assert!(lines.len() >= 3, "start, session, stop");
    let bodies: Vec<&[u8]> = gateway_events.iter().map(|g| g.body.as_slice()).collect();
    assert_eq!(bodies, lines, "stream carries the audit log byte for byte, in order");
    assert_eq!(event_name(bodies[0]), "server_start", "late subscriber got the queued events");
    for (i, g) in got.iter().enumerate() {
        assert_eq!(g.seq, i as u64, "contiguous sequence");
    }
    assert_eq!(tracker.missing, 0);
    let admin: Vec<&Got> = got.iter().filter(|g| g.kind == Kind::Admin).collect();
    assert!(
        admin.iter().any(|g| event_name(&g.body) == "client_revoked"),
        "admin event streamed: {:?}",
        admin.iter().map(|g| event_name(&g.body)).collect::<Vec<_>>()
    );
    // and the streamed lines still verify as an HMAC chain
    assert_eq!(
        audit::verify(&env.root.join("gateway").join("audit.log")).unwrap(),
        lines.len() as u64
    );
    std::fs::remove_dir_all(&env.root).ok();
}

/// A subscriber on its own media driver (as on another host) keeps receiving
/// after the gateway's driver is killed: the gateway restarts it, reconnects
/// and delivers what was queued meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_recovers_from_driver_crash() {
    let exe = need_driver!();
    let env = gateway(&exe, "crash").await;
    let sub_dir = env.root.join("subscriber-aeron");
    let (exe2, ch, id) = (exe.clone(), env.channel.clone(), env.stream_id);
    let rx = collect(
        move || {
            let d = ManagedDriver::start(&exe2, &sub_dir, false).unwrap();
            Subscriber::connect(None, &ch, id, Some(d)).unwrap()
        },
        Duration::from_secs(40),
        |g| has_event(g, "server_stop"),
    )
    .await;
    let a = env.state.aeron.clone().unwrap();
    let wait = |what: &'static str, f: Box<dyn Fn() -> bool + Send>| async move {
        let t0 = Instant::now();
        while !f() {
            assert!(t0.elapsed() < Duration::from_secs(20), "timed out waiting for {what}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    {
        let a = a.clone();
        wait("first delivery", Box::new(move || a.stats().published.load(Ordering::Relaxed) >= 1)).await;
    }
    let pid = a.stats().driver_pid.load(Ordering::Relaxed);
    assert!(pid > 0);
    let killed = std::process::Command::new(if cfg!(windows) { "taskkill" } else { "kill" })
        .args(if cfg!(windows) {
            vec!["/F".to_string(), "/PID".into(), pid.to_string()]
        } else {
            vec!["-9".into(), pid.to_string()]
        })
        .output()
        .unwrap();
    assert!(killed.status.success(), "{}", String::from_utf8_lossy(&killed.stderr));

    // The gateway keeps serving while Aeron is down.
    let client = connect(&env).await;
    client.ping().await.unwrap();
    drop(client);
    {
        let a = a.clone();
        wait(
            "driver restart",
            Box::new(move || {
                a.stats().driver_starts.load(Ordering::Relaxed) >= 2 && a.stats().subscriber_connected.load(Ordering::Relaxed)
            }),
        )
        .await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    env.stop.send(true).unwrap();
    env.server.await.unwrap().unwrap();
    let (got, _) = rx.join().unwrap();
    let names: Vec<String> = got.iter().map(|g| event_name(&g.body)).collect();
    assert!(names.contains(&"server_start".to_string()), "{names:?}");
    assert!(
        names.contains(&"session_open".to_string()),
        "events during the outage were delivered: {names:?}"
    );
    assert!(names.contains(&"server_stop".to_string()), "{names:?}");
    let seqs: Vec<u64> = got.iter().map(|g| g.seq).collect();
    assert!(seqs.windows(2).all(|w| w[1] > w[0]), "in order: {seqs:?}");
    std::fs::remove_dir_all(&env.root).ok();
}

/// No subscriber, ever: the gateway works normally and stops promptly.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_is_unaffected_without_subscribers() {
    let exe = need_driver!();
    let env = gateway(&exe, "nosub").await;
    let client = connect(&env).await;
    for _ in 0..5 {
        client.ping().await.unwrap();
    }
    drop(client);
    let a = env.state.aeron.clone().unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(a.stats().pending.load(Ordering::Relaxed) >= 1, "events wait for a subscriber");
    assert_eq!(a.stats().published.load(Ordering::Relaxed), 0);
    let t0 = Instant::now();
    env.stop.send(true).unwrap();
    env.server.await.unwrap().unwrap();
    assert!(
        t0.elapsed() < Duration::from_secs(8),
        "stop is not held up by Aeron: {:?}",
        t0.elapsed()
    );
    std::fs::remove_dir_all(&env.root).ok();
}

/// Queues over Aeron: a backend on "another host" (its own media driver)
/// receives device messages from the gateway's fan-out stream and answers on
/// the gateway's receive stream; every answer reaches the device once, even
/// though the backend sends each one twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queue_messages_reach_a_remote_backend_and_back_over_aeron() {
    use zt_journal::envelope::Meta;
    let exe = need_driver!();
    let root = tmp("qaeron");
    let r = setup::init_server(&root.join("gateway"), "gw-qa", "127.0.0.1:0".parse().unwrap(), "127.0.0.1:1", true).unwrap();
    let mut cfg = ServerConfig::load(&r.config_path).unwrap();
    let (p_out, p_in) = (free_udp_port(), free_udp_port());
    cfg.queue.enabled = true;
    cfg.queue.durability = "memory".into();
    cfg.queue.aeron_publish = true;
    cfg.queue.aeron_channel = format!("aeron:udp?endpoint=127.0.0.1:{p_out}");
    cfg.queue.aeron_receive = true;
    cfg.queue.aeron_receive_channel = format!("aeron:udp?endpoint=127.0.0.1:{p_in}");
    cfg.aeron.driver_path = exe.clone();
    std::fs::write(&r.config_path, cfg.to_toml().unwrap()).unwrap();
    let c = zt_client::setup::init_client(&root.join("client"), "teller-01", true).unwrap();
    let mut ccfg = ClientConfig::load(&c.config_path).unwrap();
    ccfg.queue.durability = "memory".into();
    std::fs::write(&c.config_path, ccfg.to_toml().unwrap()).unwrap();
    let capsule = root.join("capsule.json");
    setup::approve(&r.config_path, &c.request_path, &[Service::Queue], &capsule).unwrap();
    zt_client::setup::import_capsule(&c.config_path, &capsule).unwrap();
    let cfg = ServerConfig::load(&r.config_path).unwrap();
    let id = keys::load_identity(&cfg.resolve(&cfg.server.identity_file), &cfg.security).unwrap();
    let server = Server::bind(cfg.clone(), id).unwrap();
    let addr = server.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let gw = tokio::spawn(server.run(rx));

    // the remote backend
    let n = 300u64;
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let backend = {
        let (exe, dir, done) = (exe.clone(), root.join("backend-aeron"), done.clone());
        let (ch_in, ch_out) = (cfg.queue.aeron_channel.clone(), cfg.queue.aeron_receive_channel.clone());
        std::thread::spawn(move || {
            let d = ManagedDriver::start(&exe, &dir, false).unwrap();
            let mut sub = Subscriber::connect(None, &ch_in, 1002, Some(d)).unwrap();
            let out = zt_server::aeron_out::AeronOut::start_with(
                zt_server::aeron_out::Settings {
                    channel: ch_out,
                    stream_id: 1003,
                    managed: None,
                    external_dir: Some(dir.clone()),
                    low_latency: false,
                    pending_capacity: 100_000,
                    offer_retry: Duration::from_micros(200),
                    stats_interval: Duration::from_secs(3600),
                    heartbeat: Duration::from_secs(1),
                    replay_window: Duration::from_secs(2),
                    admin_log: None,
                    epoch_ms: zt_core::now_millis(),
                },
                1 << 16,
                false,
            )
            .unwrap();
            let mut seen = 0u64;
            let mut indexes = Vec::new();
            while !done.load(Ordering::Relaxed) {
                sub.poll(
                    |h, body| {
                        if h.kind != Kind::QueueC2s {
                            return;
                        }
                        let idx = u64::from_le_bytes(body[..8].try_into().unwrap());
                        let env = Envelope::decode(&body[8..]).unwrap();
                        indexes.push(idx);
                        let reply = Envelope {
                            meta: Meta {
                                msg_type: 2,
                                correlation_id: env.meta.correlation_id,
                                send_ts_ns: zt_journal::envelope::unix_ns(),
                                origin_journal: 0xBAC0,
                                origin_index: seen,
                                ..Meta::default()
                            },
                            peer: env.peer,
                            payload: b"accepted",
                        }
                        .to_vec();
                        // a careless backend: every answer twice
                        out.publish(Kind::QueueS2c, &reply);
                        out.publish(Kind::QueueS2c, &reply);
                        seen += 1;
                    },
                    64,
                )
                .unwrap();
                std::thread::sleep(Duration::from_micros(100));
            }
            out.shutdown(Duration::from_millis(500));
            indexes
        })
    };

    let bridge = zt_client::queue::Bridge::open(&ccfg).unwrap();
    let mut cc = ccfg.clone();
    cc.client.server_addr = Some(addr.to_string());
    let cid = keys::load_identity(&cc.resolve(&cc.client.identity_file), &cc.security).unwrap();
    let client = Arc::new(Client::connect(cc, Arc::new(cid)).await.unwrap());
    let session = {
        let (b, c) = (bridge.clone(), client.clone());
        tokio::spawn(async move { b.session(&c).await })
    };
    // the fan-out has no subscriber until the backend's driver is up: messages wait, then flow
    let mut p = zt_client::queue::Producer::open(&ccfg).unwrap().with_bridge(&bridge);
    for i in 0..n {
        p.send(1, 5000 + i, format!("transfer {i}").as_bytes()).unwrap();
    }
    let mut inbox = zt_client::queue::consumer(&ccfg, "app").unwrap();
    let mut got = Vec::new();
    let t0 = Instant::now();
    while (got.len() as u64) < n {
        assert!(t0.elapsed() < Duration::from_secs(60), "received {} of {n}", got.len());
        match inbox.read().unwrap() {
            Some(e) => got.push(Envelope::decode(e.data).unwrap().meta.correlation_id),
            None => tokio::time::sleep(Duration::from_millis(2)).await,
        }
    }
    // duplicates would arrive right behind: give them the chance
    tokio::time::sleep(Duration::from_millis(500)).await;
    while let Some(e) = inbox.read().unwrap() {
        got.push(Envelope::decode(e.data).unwrap().meta.correlation_id);
    }
    assert_eq!(got, (5000..5000 + n).collect::<Vec<_>>(), "every answer once, in order");
    done.store(true, Ordering::Relaxed);
    let indexes = backend.join().unwrap();
    assert_eq!(
        indexes,
        (0..n).collect::<Vec<_>>(),
        "the backend saw every stored message with its c2s index"
    );
    client.shutdown().await;
    let _ = session.await;
    stop.send(true).unwrap();
    gw.await.unwrap().unwrap();
    std::fs::remove_dir_all(&root).ok();
}
