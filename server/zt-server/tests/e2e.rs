//! End-to-end test over real QUIC on loopback: enrollment, post-quantum
//! handshake, heartbeat, file transfer, service policy, revocation
//! and audit-log integrity.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::sync::watch;
use zt_client::client::Client;
use zt_core::config::{ClientConfig, ServerConfig};
use zt_server::server::Server;
use zt_server::zt_common::enroll::Service;
use zt_server::zt_common::keys;
use zt_server::zt_common::service::ServiceId;
use zt_server::{audit, setup};

fn tmp(tag: &str) -> PathBuf {
    let r: [u8; 6] = zt_core::crypto::random().unwrap();
    let d = std::env::temp_dir().join(format!("zt-e2e-{tag}-{}", hex::encode(r)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

struct Env {
    root: PathBuf,
    server_cfg: PathBuf,
    client_cfg: PathBuf,
    stop: watch::Sender<bool>,
    server: tokio::task::JoinHandle<anyhow::Result<()>>,
    addr: std::net::SocketAddr,
}

async fn setup_env(services: &[Service]) -> Env {
    let root = tmp("env");
    let sdir = root.join("gateway");
    let cdir = root.join("client");
    let r = setup::init_server(&sdir, "gw-test", "127.0.0.1:0".parse().unwrap(), "127.0.0.1:1", true).unwrap();
    let mut cfg = ServerConfig::load(&r.config_path).unwrap();
    cfg.security.heartbeat_interval_secs = 1;
    std::fs::write(&r.config_path, cfg.to_toml().unwrap()).unwrap();

    let c = zt_client::setup::init_client(&cdir, "teller-01", true).unwrap();
    let capsule = root.join("capsule.json");
    setup::approve(&r.config_path, &c.request_path, services, &capsule).unwrap();
    zt_client::setup::import_capsule(&c.config_path, &capsule).unwrap();

    let cfg = ServerConfig::load(&r.config_path).unwrap();
    let id = keys::load_identity(&cfg.resolve(&cfg.server.identity_file), &cfg.security).unwrap();
    let server = Server::bind(cfg, id).unwrap();
    let addr = server.local_addr().unwrap();
    let (stop, stop_rx) = watch::channel(false);
    let server = tokio::spawn(server.run(stop_rx));
    Env {
        root,
        server_cfg: r.config_path,
        client_cfg: c.config_path,
        stop,
        server,
        addr,
    }
}

async fn connect(env: &Env) -> anyhow::Result<Client> {
    let mut cfg = ClientConfig::load(&env.client_cfg)?;
    cfg.client.server_addr = Some(env.addr.to_string());
    let id = keys::load_identity(&cfg.resolve(&cfg.client.identity_file), &cfg.security)?;
    Client::connect(cfg, std::sync::Arc::new(id)).await
}

async fn shutdown(env: Env) -> PathBuf {
    env.stop.send(true).unwrap();
    env.server.await.unwrap().unwrap();
    env.root
}

fn stored_files(root: &Path) -> Vec<PathBuf> {
    let inc = root.join("gateway").join("incoming");
    let mut out = Vec::new();
    for d in std::fs::read_dir(inc).unwrap() {
        for f in std::fs::read_dir(d.unwrap().path()).unwrap() {
            out.push(f.unwrap().path());
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_flow() {
    let env = setup_env(&[Service::Ztop, Service::Voquic]).await;
    let client = connect(&env).await.expect("connect");

    // Heartbeat round trip.
    let p = client.ping().await.unwrap();
    assert!(p.trust_score > 0.0);

    // File transfer with signed receipt.
    let src = env.root.join("ledger.csv");
    let content: Vec<u8> = (0..1_500_000u32).map(|i| (i % 241) as u8).collect();
    std::fs::write(&src, &content).unwrap();
    let receipt = client.send_file(&src, None).await.unwrap();
    assert!(receipt.accepted, "{}", receipt.message);
    let stored = stored_files(&env.root);
    assert_eq!(stored.len(), 1);
    assert_eq!(std::fs::read(&stored[0]).unwrap(), content);

    // Blocked file type is refused, nothing stored.
    let bad = env.root.join("payload.exe");
    std::fs::write(&bad, b"MZ").unwrap();
    assert!(!client.send_file(&bad, None).await.unwrap().accepted);
    assert_eq!(stored_files(&env.root).len(), 1);

    // A granted service is accepted on a new stream.
    let (tx, _rx) = client.open_service(ServiceId::Voquic).await.unwrap();
    tx.finish().await.unwrap();

    // Revocation: new streams are refused and new connections fail.
    let peer = client.session().session_id_hex();
    assert_eq!(peer.len(), 32);
    let client_peer = zt_client::setup::key_file_peer_id(&env.root.join("client").join("identity.key")).unwrap();
    setup::revoke(&env.server_cfg, client_peer.as_str(), "test").unwrap();
    assert!(client.ping().await.is_err());
    assert!(connect(&env).await.is_err());
    client.close().await;

    let root = shutdown(env).await;
    let gw_log = root.join("gateway").join("audit.log");
    let admin_log = audit::admin_log_path(&gw_log);
    assert!(audit::verify(&gw_log).unwrap() >= 6);
    assert_eq!(audit::verify(&admin_log).unwrap(), 2);
    let log = std::fs::read_to_string(&gw_log).unwrap();
    for ev in [
        "server_start",
        "session_open",
        "file_transfer",
        "session_terminated",
        "handshake_failed",
        "server_stop",
    ] {
        assert!(log.contains(&format!("\"event\":\"{ev}\"")), "missing audit event {ev}");
    }
    let admin = std::fs::read_to_string(&admin_log).unwrap();
    for ev in ["client_approved", "client_revoked"] {
        assert!(admin.contains(&format!("\"event\":\"{ev}\"")), "missing admin event {ev}");
    }
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_not_granted_is_refused() {
    let env = setup_env(&[Service::Ztop]).await;
    let client = connect(&env).await.unwrap();
    let err = client.open_service(ServiceId::Voquic).await.unwrap_err();
    assert!(err.to_string().contains("not authorised for calls"), "{err}");
    // The retired tunnel service can no longer be granted.
    let req = env.root.join("client").join("enrollment-request.json");
    let out = env.root.join("retired.capsule.json");
    let e = setup::approve(&env.server_cfg, &req, &[Service::Retired], &out).unwrap_err();
    assert!(e.to_string().contains("removed"), "{e}");
    client.close().await;
    let root = shutdown(env).await;
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_clients_streams() {
    let env = setup_env(&[Service::Ztop]).await;
    let client = Arc::new(connect(&env).await.unwrap());
    let mut tasks = Vec::new();
    for i in 0..16u32 {
        let c = client.clone();
        let root = env.root.clone();
        tasks.push(tokio::spawn(async move {
            let f = root.join(format!("doc-{i}.txt"));
            std::fs::write(&f, format!("document {i}").repeat(1000)).unwrap();
            assert!(c.send_file(&f, None).await.unwrap().accepted);
            c.ping().await.unwrap();
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    assert_eq!(stored_files(&env.root).len(), 16);
    Arc::try_unwrap(client).unwrap().close().await;
    let root = shutdown(env).await;
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_pinned_certificate_rejected() {
    let env = setup_env(&[Service::Ztop]).await;
    // A second gateway with a different certificate and identity on another port.
    let other_root = tmp("other");
    let r = setup::init_server(
        &other_root.join("gw"),
        "gw-test",
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:1",
        true,
    )
    .unwrap();
    let cfg = ServerConfig::load(&r.config_path).unwrap();
    let id = keys::load_identity(&cfg.resolve(&cfg.server.identity_file), &cfg.security).unwrap();
    let impostor = Server::bind(cfg, id).unwrap();
    let iaddr = impostor.local_addr().unwrap();
    let (istop, irx) = watch::channel(false);
    let ih = tokio::spawn(impostor.run(irx));

    let mut cfg = ClientConfig::load(&env.client_cfg).unwrap();
    cfg.client.server_addr = Some(iaddr.to_string());
    let idk = keys::load_identity(&cfg.resolve(&cfg.client.identity_file), &cfg.security).unwrap();
    assert!(Client::connect(cfg, std::sync::Arc::new(idk)).await.is_err());

    istop.send(true).unwrap();
    ih.await.unwrap().unwrap();
    let root = shutdown(env).await;
    std::fs::remove_dir_all(root).ok();
    std::fs::remove_dir_all(other_root).ok();
}

async fn wait_for(
    rx: &mut tokio::sync::watch::Receiver<zt_client::supervisor::Status>,
    state: &str,
    secs: u64,
) -> zt_client::supervisor::Status {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(secs);
    loop {
        let s = rx.borrow_and_update().clone();
        if s.state == state {
            return s;
        }
        if tokio::time::timeout_at(deadline, rx.changed()).await.is_err() {
            panic!("timed out waiting for state {state}; last status {s:?}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn status_file_and_supervisor_reconnect() {
    let env = setup_env(&[Service::Ztop]).await;
    let mut cfg = ClientConfig::load(&env.client_cfg).unwrap();
    cfg.client.server_addr = Some(env.addr.to_string());
    cfg.security.heartbeat_interval_secs = 1;
    let id = keys::load_identity(&cfg.resolve(&cfg.client.identity_file), &cfg.security).unwrap();
    let sup = zt_client::supervisor::Supervisor::start(cfg, Arc::new(id));
    let mut rx = sup.subscribe();
    let first = wait_for(&mut rx, "connected", 10).await;
    assert_eq!(first.gateway, "gw-test");

    // Heartbeats report round-trip time and trust.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while sup.status().trust.is_none() {
        assert!(tokio::time::timeout_at(deadline, rx.changed()).await.is_ok(), "no heartbeat status");
    }

    // The gateway's status file lists the session.
    let status_path = env.root.join("gateway").join("status.json");
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(6);
    loop {
        let text = std::fs::read_to_string(&status_path).unwrap_or_default();
        if text.contains("\"teller-01\"") && text.contains("\"running\"") {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "status file never listed the session: {text}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }

    // Stop the gateway: the client notices and starts reconnecting.
    let Env {
        root,
        server_cfg,
        stop,
        server,
        addr,
        ..
    } = env;
    stop.send(true).unwrap();
    server.await.unwrap().unwrap();
    let text = std::fs::read_to_string(&status_path).unwrap();
    assert!(text.contains("\"stopped\""), "{text}");
    wait_for(&mut rx, "reconnecting", 15).await;

    // Restart on the same address: the client reconnects by itself.
    let mut scfg = ServerConfig::load(&server_cfg).unwrap();
    scfg.server.listen = addr;
    let sid = keys::load_identity(&scfg.resolve(&scfg.server.identity_file), &scfg.security).unwrap();
    let server2 = Server::bind(scfg, sid).unwrap();
    let (stop2, rx2) = watch::channel(false);
    let h2 = tokio::spawn(server2.run(rx2));
    let again = wait_for(&mut rx, "connected", 40).await;
    assert_ne!(again.session, first.session, "a new session must be negotiated");
    let client = sup.client().await.expect("connected client");
    client.ping().await.unwrap();

    sup.stop();
    wait_for(&mut rx, "stopped", 10).await;
    stop2.send(true).unwrap();
    h2.await.unwrap().unwrap();
    std::fs::remove_dir_all(root).ok();
}
