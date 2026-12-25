//! End to end over real QUIC and HTTPS: hardware-bound devices, LAN and
//! internet addresses, device-addressed messaging, and the enrolment portal.
//! Devices use software device keys here (lab mode) so the tests run on any
//! machine; the TPM path is covered by `cargo test -p zt-client tpm -- --ignored`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use serde_json::json;
use tokio::sync::{broadcast, watch};
use zt_client::client::Client;
use zt_client::messages::{Inbox, Messenger, MsgEvent};
use zt_core::config::{ClientConfig, ServerConfig};
use zt_server::server::Server;
use zt_server::zt_common::enroll::{EnrollmentRequest, Service};
use zt_server::zt_common::keys;
use zt_server::{audit, messages, portal, setup};

fn tmp(tag: &str) -> PathBuf {
    let r: [u8; 6] = zt_core::crypto::random().unwrap();
    let d = std::env::temp_dir().join(format!("zt-{tag}-{}", hex::encode(r)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn gateway(root: &Path, tweak: impl FnOnce(&mut ServerConfig)) -> PathBuf {
    let r = setup::init_server(&root.join("gw"), "gw-trust", "127.0.0.1:0".parse().unwrap(), "127.0.0.1:1", true).unwrap();
    let mut cfg = ServerConfig::load(&r.config_path).unwrap();
    cfg.security.heartbeat_interval_secs = 1;
    cfg.security.handshake_timeout_ms = 4000;
    tweak(&mut cfg);
    std::fs::write(&r.config_path, cfg.to_toml().unwrap()).unwrap();
    r.config_path
}

struct Running {
    addr: std::net::SocketAddr,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

fn start(cfg_path: &Path) -> Running {
    let cfg = ServerConfig::load(cfg_path).unwrap();
    let id = keys::load_identity(&cfg.resolve(&cfg.server.identity_file), &cfg.security).unwrap();
    let server = Server::bind(cfg, id).unwrap();
    let addr = server.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    Running {
        addr,
        stop,
        task: tokio::spawn(server.run(rx)),
    }
}

impl Running {
    async fn shutdown(self) {
        self.stop.send(true).unwrap();
        self.task.await.unwrap().unwrap();
    }
}

struct Dev {
    cfg: PathBuf,
    peer: String,
}

fn enroll(root: &Path, gw_cfg: &Path, name: &str, services: &[Service]) -> Dev {
    let c = zt_client::setup::init_client(&root.join(name), name, true).unwrap();
    let capsule = root.join(format!("{name}.capsule.json"));
    let peer = setup::approve(gw_cfg, &c.request_path, services, &capsule).unwrap();
    zt_client::setup::import_capsule(&c.config_path, &capsule).unwrap();
    Dev {
        cfg: c.config_path,
        peer: peer.to_string(),
    }
}

async fn connect_via(cfg_path: &Path, addr: Option<std::net::SocketAddr>) -> anyhow::Result<Client> {
    let mut cfg = ClientConfig::load(cfg_path)?;
    if let Some(a) = addr {
        cfg.client.server_addr = Some(a.to_string());
    }
    let id = keys::load_identity(&cfg.resolve(&cfg.client.identity_file), &cfg.security)?;
    Client::connect(cfg, Arc::new(id)).await
}

async fn wait_for<F: FnMut() -> bool>(what: &str, secs: u64, mut f: F) {
    for _ in 0..secs * 20 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

fn audit_events(gw_cfg: &Path) -> Vec<String> {
    let cfg = ServerConfig::load(gw_cfg).unwrap();
    let text = std::fs::read_to_string(cfg.resolve(&cfg.server.audit_log)).unwrap();
    text.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter_map(|v| v["event"].as_str().map(String::from))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hardware_bound_devices() {
    let root = tmp("device");
    let gw_cfg = gateway(&root, |_| {});
    let alice = enroll(&root, &gw_cfg, "alice", &[Service::Ztop]);
    let gw = start(&gw_cfg);

    // The enrolled device proves its key and works.
    let c = connect_via(&alice.cfg, Some(gw.addr)).await.unwrap();
    assert_eq!(c.device_kind(), "software");
    c.ping().await.unwrap();
    c.close().await;

    // A copy of the profile on "another computer": the identity file and
    // passphrase are there, but the device key is a different one.
    let thief = root.join("thief");
    copy_dir(alice.cfg.parent().unwrap(), &thief);
    let tcfg = ClientConfig::load(&thief.join("client.toml")).unwrap();
    let id = keys::load_identity(&tcfg.resolve(&tcfg.client.identity_file), &tcfg.security).unwrap();
    std::fs::remove_file(thief.join("device.json")).unwrap();
    zt_client::device::create(&tcfg, &id).unwrap();
    let e = connect_via(&thief.join("client.toml"), Some(gw.addr)).await.unwrap_err();
    assert!(format!("{e:#}").contains("refused this device"), "{e:#}");

    // Without any device key the session is useless and soon closed.
    std::fs::remove_file(thief.join("device.json")).unwrap();
    let c = connect_via(&thief.join("client.toml"), Some(gw.addr)).await.unwrap();
    let e = c.ping().await.unwrap_err();
    assert!(format!("{e:#}").contains("not proven"), "{e:#}");
    c.close().await;

    // Policy at approval time: version 1 requests (no device key) and, on a
    // strict gateway, software keys are refused.
    let old = zt_core::identity::IdentityKeyPair::generate().unwrap();
    let req = root.join("old-request.json");
    std::fs::write(
        &req,
        serde_json::to_string(&EnrollmentRequest::create("old-pc", &old).unwrap()).unwrap(),
    )
    .unwrap();
    let e = setup::approve(&gw_cfg, &req, &[Service::Ztop], &root.join("x.json")).unwrap_err();
    assert!(e.to_string().contains("no hardware device key"), "{e:#}");
    let mut strict = ServerConfig::load(&gw_cfg).unwrap();
    strict.security.allow_software_device_keys = false;
    std::fs::write(&gw_cfg, strict.to_toml().unwrap()).unwrap();
    let lab = zt_client::setup::init_client(&root.join("lab"), "lab", true).unwrap();
    let e = setup::approve(&gw_cfg, &lab.request_path, &[Service::Ztop], &root.join("y.json")).unwrap_err();
    assert!(e.to_string().contains("software device key"), "{e:#}");

    gw.shutdown().await;
    let ev = audit_events(&gw_cfg);
    assert!(ev.iter().any(|e| e == "device_verified"));
    assert!(ev.iter().any(|e| e == "device_proof_failed"));
    let _ = std::fs::remove_dir_all(root);
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        if e.path().is_file() {
            std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_and_internet_addresses() {
    let root = tmp("addrs");
    let gw_cfg = gateway(&root, |_| {});
    let gw = start(&gw_cfg);
    // The "LAN" address is unreachable from here; the "internet" one is the gateway.
    setup::set_addresses(&gw_cfg, Some(&["127.0.0.1:9".to_string()]), Some(&gw.addr.to_string())).unwrap();
    let dev = enroll(&root, &gw_cfg, "roamer", &[Service::Ztop]);
    let cap: zt_server::zt_common::enroll::Capsule =
        serde_json::from_str(&std::fs::read_to_string(dev.cfg.with_file_name("capsule.json")).unwrap()).unwrap();
    assert_eq!(cap.addresses(), vec!["127.0.0.1:9".to_string(), gw.addr.to_string()]);
    let c = connect_via(&dev.cfg, None).await.unwrap();
    assert_eq!(c.dialled_address(), gw.addr.to_string());
    c.ping().await.unwrap();
    c.close().await;
    gw.shutdown().await;
    let _ = std::fs::remove_dir_all(root);
}

async fn messenger(cfg_path: &Path, addr: std::net::SocketAddr) -> (Client, Arc<Messenger>, Arc<Inbox>, broadcast::Receiver<MsgEvent>) {
    let mut cfg = ClientConfig::load(cfg_path).unwrap();
    cfg.client.server_addr = Some(addr.to_string());
    let id = Arc::new(keys::load_identity(&cfg.resolve(&cfg.client.identity_file), &cfg.security).unwrap());
    let inbox = Arc::new(Inbox::open(&cfg, &id).unwrap());
    let c = Client::connect(cfg.clone(), id).await.unwrap();
    let (tx, rx) = broadcast::channel(64);
    let m = Messenger::start(&c, &cfg, inbox.clone(), tx).await.unwrap();
    (c, m, inbox, rx)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn notices_and_user_messages() {
    let root = tmp("msg");
    let gw_cfg = gateway(&root, |_| {});
    let alice = enroll(&root, &gw_cfg, "alice", &[Service::Ztop, Service::Messages]);
    let bob = enroll(&root, &gw_cfg, "bob", &[Service::Ztop, Service::Messages]);
    let carol = enroll(&root, &gw_cfg, "carol", &[Service::Ztop]);
    let gw = start(&gw_cfg);
    let bob_peer = zt_core::identity::PeerId::parse(&bob.peer).unwrap();

    // Bob connects once (publishing his mailbox key), then goes offline.
    let (bc, _bm, _, _) = messenger(&bob.cfg, gw.addr).await;
    bc.close().await;

    let (ac, am, ainbox, mut aev) = messenger(&alice.cfg, gw.addr).await;
    assert!(am.can_message());
    let people = am.directory().await.unwrap();
    assert_eq!(people.len(), 1, "carol has no messages service");
    assert_eq!(people[0].name, "bob");
    assert!(people[0].reachable && !people[0].online);
    let sent = am.send(&bob_peer, "Branch audit moved to Thursday 10:00").await.unwrap();
    assert_eq!(sent.status, "sent");
    let carol_peer = zt_core::identity::PeerId::parse(&carol.peer).unwrap();
    let e = am.send(&carol_peer, "hi").await.unwrap_err();
    assert!(e.to_string().contains("not enrolled for messages"), "{e:#}");

    // The gateway holds only ciphertext.
    let cfg = ServerConfig::load(&gw_cfg).unwrap();
    let store = std::fs::read_to_string(messages::store_path(&cfg)).unwrap();
    assert!(!store.contains("Branch audit"));

    // A notice to every device, requiring confirmation.
    let gid = keys::load_identity(&cfg.resolve(&cfg.server.identity_file), &cfg.security).unwrap();
    let (notice, n) = messages::create_notice(
        &cfg,
        &gid,
        "IT security",
        "Patch tonight",
        "Restart after 18:00.",
        "warning",
        true,
        &[],
    )
    .unwrap();
    assert_eq!(n, 3);
    let got = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(MsgEvent::Notice(i)) = aev.recv().await {
                return i;
            }
        }
    })
    .await
    .expect("alice receives the notice while online");
    assert_eq!(got.title, "Patch tonight");

    // Carol cannot message anyone, but gets notices.
    let (cc, cm, cinbox, _) = messenger(&carol.cfg, gw.addr).await;
    assert!(!cm.can_message());
    wait_for("carol's notice", 10, || cinbox.list().iter().any(|i| i.id == notice.id)).await;
    cc.close().await;

    // Bob comes back: the message and the notice are waiting for him.
    let (bc, bm, binbox, _) = messenger(&bob.cfg, gw.addr).await;
    wait_for("bob's message and notice", 10, || binbox.list().len() == 2).await;
    let msg = binbox.list().into_iter().find(|i| i.kind == "in").unwrap();
    assert_eq!(msg.text, "Branch audit moved to Thursday 10:00");
    assert_eq!(msg.name, "alice");
    bm.mark_read(&msg.id).await.unwrap();
    bm.acknowledge(&notice.id).await.unwrap();

    // Alice sees the signed receipts.
    wait_for("read receipt", 10, || ainbox.get(&sent.id).is_some_and(|i| i.status == "read")).await;

    // Administrators see delivery and confirmation.
    wait_for("notice confirmation", 10, || {
        let s = messages::status(&cfg).unwrap();
        s["notices"][0]["acknowledged"] == 1 && s["notices"][0]["delivered"] == 3
    })
    .await;

    // History survives on the device, encrypted.
    let raw = std::fs::read(bob.cfg.with_file_name(zt_client::messages::HISTORY_FILE)).unwrap();
    assert!(!String::from_utf8_lossy(&raw).contains("Branch audit"));

    ac.close().await;
    bc.close().await;
    gw.shutdown().await;
    let ev = audit_events(&gw_cfg);
    for want in [
        "message_sent",
        "message_delivered",
        "message_read",
        "notice_delivered",
        "notice_acknowledged",
    ] {
        assert!(ev.iter().any(|e| e == want), "missing {want} in {ev:?}");
    }
    assert!(
        audit::verify(&cfg.resolve(&cfg.server.audit_log)).unwrap() > 10,
        "audit chain intact"
    );
    let _ = std::fs::remove_dir_all(root);
}

fn free_tcp_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn latest_code(outbox: &Path) -> String {
    let mut files: Vec<PathBuf> = std::fs::read_dir(outbox).unwrap().flatten().map(|e| e.path()).collect();
    files.sort();
    let text = std::fs::read_to_string(files.last().unwrap()).unwrap();
    text.split_whitespace()
        .find(|w| w.len() == 6 && w.bytes().all(|b| b.is_ascii_digit()))
        .unwrap()
        .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enrolment_portal() {
    let root = tmp("portal");
    let port = free_tcp_port();
    let gw_cfg = gateway(&root, |c| {
        c.portal.enabled = true;
        c.portal.listen = format!("127.0.0.1:{port}");
        c.portal.organisation = "Example Org".into();
        c.portal.allowed_email_domains = vec!["example.com".into()];
        c.portal.link_validity_hours = 2;
    });
    let cfg = ServerConfig::load(&gw_cfg).unwrap();
    let fp = portal::init_cert(&cfg, &["localhost".into(), "127.0.0.1".into()]).unwrap();
    std::fs::write(cfg.resolve(&cfg.portal.installer), b"installer bytes").unwrap();
    let gw = start(&gw_cfg);
    let host = format!("127.0.0.1:{port}");
    wait_for("portal", 10, || std::net::TcpStream::connect(&host).is_ok()).await;

    let site = zt_client::portal::EnrolKey {
        host: host.clone(),
        token: String::new(),
        cert_sha256: fp.clone(),
    };
    let post = |path: &'static str, body: serde_json::Value| {
        let site = site.clone();
        async move { zt_client::portal::post_json(&site, path, &body).await.unwrap() }
    };

    // Sign-up: only work addresses.
    let (code, v) = post("/api/signup", json!({"name": "Dana Reyes", "email": "dana@gmail.com"})).await;
    assert_eq!(code, 400, "{v}");
    let (code, v) = post(
        "/api/signup",
        json!({"name": "Dana Reyes", "email": "Dana.Reyes@example.com", "department": "Operations"}),
    )
    .await;
    assert_eq!(code, 200, "{v}");
    let token = v["token"].as_str().unwrap().to_string();

    // Wrong then right code; nothing downloadable before approval.
    let (code, _) = post("/api/verify", json!({"token": token, "code": "000000x"})).await;
    assert_eq!(code, 400);
    let otp = latest_code(&cfg.resolve(&cfg.portal.mail.outbox_dir));
    let (code, v) = post("/api/verify", json!({"token": token, "code": otp})).await;
    assert_eq!((code, v["state"].as_str()), (200, Some("pending")), "{v}");
    let (code, _) = post("/api/download-ticket", json!({"token": token})).await;
    assert_eq!(code, 403);
    let (_, v) = post("/api/status", json!({"token": token})).await;
    assert_eq!(v["state"], "pending");
    assert!(v.get("enrol_token").is_none());

    // The administrator approves.
    let (name, _) = portal::approve(&cfg, "dana.reyes@example.com", &[Service::Ztop, Service::Messages], "test admin")
        .await
        .unwrap();
    assert_eq!(name, "Dana Reyes");
    let (_, v) = post("/api/status", json!({"token": token})).await;
    assert_eq!(v["state"], "approved", "{v}");
    assert_eq!(v["portal_cert_sha256"], fp);
    let (code, t) = post("/api/download-ticket", json!({"token": token})).await;
    assert_eq!(code, 200);
    assert!(t["url"].as_str().unwrap().starts_with("/download/"));

    // The client enrols with the key the page shows.
    let key = format!(
        "ztenrol1:{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json!({"u": host, "k": v["enrol_token"], "f": fp}).to_string())
    );
    let dev = zt_client::setup::init_client(&root.join("dana-pc"), "dana-pc", true).unwrap();
    let cap = zt_client::portal::enrol_with_key(&dev.config_path, &key).await.unwrap();
    assert_eq!(cap.services, vec![Service::Ztop, Service::Messages]);
    assert!(cap.device_sha256.is_some());
    let c = connect_via(&dev.config_path, Some(gw.addr)).await.unwrap();
    c.ping().await.unwrap();
    c.close().await;

    // The key works once.
    let other = zt_client::setup::init_client(&root.join("other-pc"), "other-pc", true).unwrap();
    let e = zt_client::portal::enrol_with_key(&other.config_path, &key).await.unwrap_err();
    assert!(e.to_string().contains("already been used"), "{e:#}");
    // A key for another portal certificate is refused before anything is sent.
    let forged = key.replace(&fp, &"0".repeat(64));
    assert!(zt_client::portal::enrol_with_key(&other.config_path, &forged).await.is_err());

    let list = portal::list(&cfg).unwrap();
    assert_eq!(list[0]["state"], "enrolled");
    assert_eq!(list[0]["peer_id"], dev.peer_id.to_string());

    gw.shutdown().await;
    let ev = audit_events(&gw_cfg);
    for want in [
        "portal_signup",
        "portal_code_failed",
        "portal_verified",
        "portal_enrolled",
        "device_verified",
    ] {
        assert!(ev.iter().any(|e| e == want), "missing {want} in {ev:?}");
    }
    let _ = std::fs::remove_dir_all(root);
}
