//! ZTOP Direct end to end over real QUIC: device-to-device file transfer
//! through the gateway with the devices' own SGCP + ZTSL + ZTOP inside.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use zt_client::client::Client;
use zt_client::direct::{self, IncomingOffer};
use zt_core::config::{ClientConfig, ServerConfig};
use zt_server::server::Server;
use zt_server::zt_common::enroll::Service;
use zt_server::zt_common::keys;
use zt_server::{audit, setup};

fn tmp() -> PathBuf {
    let r: [u8; 6] = zt_core::crypto::random().unwrap();
    let d = std::env::temp_dir().join(format!("zt-direct-{}", hex::encode(r)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

struct Dev {
    cfg: PathBuf,
    peer: String,
}

fn enroll(root: &std::path::Path, gw_cfg: &std::path::Path, name: &str, services: &[Service]) -> Dev {
    let c = zt_client::setup::init_client(&root.join(name), name, true).unwrap();
    let capsule = root.join(format!("{name}.capsule.json"));
    let peer = setup::approve(gw_cfg, &c.request_path, services, &capsule).unwrap();
    zt_client::setup::import_capsule(&c.config_path, &capsule).unwrap();
    Dev {
        cfg: c.config_path,
        peer: peer.to_string(),
    }
}

async fn connect(addr: std::net::SocketAddr, d: &Dev) -> (Arc<Client>, watch::Sender<bool>) {
    let mut cfg = ClientConfig::load(&d.cfg).unwrap();
    cfg.client.server_addr = Some(addr.to_string());
    let id = keys::load_identity(&cfg.resolve(&cfg.client.identity_file), &cfg.security).unwrap();
    let c = Arc::new(Client::connect(cfg, Arc::new(id)).await.unwrap());
    let (hb, rx) = watch::channel(false);
    c.spawn_heartbeats(rx);
    (c, hb)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn device_to_device_transfer() {
    let root = tmp();
    let r = setup::init_server(&root.join("gw"), "gw-direct", "127.0.0.1:0".parse().unwrap(), "127.0.0.1:1", true).unwrap();
    let mut cfg = ServerConfig::load(&r.config_path).unwrap();
    cfg.security.heartbeat_interval_secs = 1;
    cfg.ztop.offer_timeout_secs = 5;
    std::fs::write(&r.config_path, cfg.to_toml().unwrap()).unwrap();
    let alice_d = enroll(&root, &r.config_path, "alice", &[Service::Ztop]);
    let bob_d = enroll(&root, &r.config_path, "bob", &[Service::Ztop]);
    let carol_d = enroll(&root, &r.config_path, "carol", &[Service::Voquic]);
    let dave_d = enroll(&root, &r.config_path, "dave", &[Service::Ztop]);

    let cfg = ServerConfig::load(&r.config_path).unwrap();
    let id = keys::load_identity(&cfg.resolve(&cfg.server.identity_file), &cfg.security).unwrap();
    let server = Server::bind(cfg, id).unwrap();
    let addr = server.local_addr().unwrap();
    let (stop, stop_rx) = watch::channel(false);
    let task = tokio::spawn(server.run(stop_rx));

    let (alice, _a) = connect(addr, &alice_d).await;
    let (bob, _b) = connect(addr, &bob_d).await;
    let (carol, _c) = connect(addr, &carol_d).await;

    // The directory lists ztop devices only, online first, never yourself.
    let dir = direct::directory(&alice).await.unwrap();
    let names: Vec<(&str, bool)> = dir.iter().map(|d| (d.name.as_str(), d.online)).collect();
    assert_eq!(names, vec![("bob", true), ("dave", false)]);
    assert_eq!(dir[1].peer, dave_d.peer);

    // Bob receives offers; a task answers them like a user would.
    let inbox = root.join("bob-inbox");
    let (sink, mut offers) = mpsc::channel::<IncomingOffer>(8);
    bob.set_direct_sink(sink);
    let inbox2 = inbox.clone();
    let answers = tokio::spawn(async move {
        let mut results = Vec::new();
        while let Some(o) = offers.recv().await {
            if o.name.starts_with("decline") {
                o.decline("not expected");
                continue;
            }
            assert_eq!(o.from_name, "alice");
            let done = o.accept(inbox2.clone(), None);
            results.push(tokio::time::timeout(Duration::from_secs(20), done).await.unwrap().unwrap().unwrap());
            if results.len() == 2 {
                break;
            }
        }
        results
    });

    // 1. A normal transfer: stored byte for byte, receipt signed by bob's device.
    let doc = root.join("statement.pdf");
    let body: Vec<u8> = (0..1_500_000u32).map(|i| (i * 31 % 251) as u8).collect();
    std::fs::write(&doc, &body).unwrap();
    let progress = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let p2 = progress.clone();
    let receipt = direct::send(
        &alice,
        "bob",
        &doc,
        Some(Arc::new(move |d, _| p2.store(d, std::sync::atomic::Ordering::Relaxed))),
    )
    .await
    .unwrap();
    assert!(receipt.accepted, "{receipt:?}");
    assert_eq!(receipt.to_name, "bob");
    assert_eq!(receipt.bytes, body.len() as u64);
    assert_eq!(progress.load(std::sync::atomic::Ordering::Relaxed), body.len() as u64);
    let stored = inbox.join(&alice_d.peer).join("statement.pdf");
    assert_eq!(std::fs::read(&stored).unwrap(), body);

    // 2. Declined by the recipient.
    let decl = root.join("decline-me.txt");
    std::fs::write(&decl, b"x").unwrap();
    let err = direct::send(&alice, &bob_d.peer, &decl, None).await.unwrap_err().to_string();
    assert!(err.contains("declined"), "{err}");

    // 3. Gateway policy: blocked file type, recipient offline, yourself, no ztop service.
    let exe = root.join("tool.exe");
    std::fs::write(&exe, b"MZ....").unwrap();
    let err = direct::send(&alice, "bob", &exe, None).await.unwrap_err().to_string();
    assert!(err.contains("not allowed"), "{err}");
    let err = direct::send(&alice, "dave", &doc, None).await.unwrap_err().to_string();
    assert!(err.contains("not connected"), "{err}");
    let err = direct::send(&alice, &alice_d.peer, &doc, None).await.unwrap_err().to_string();
    assert!(err.contains("your own device"), "{err}");
    let err = direct::send(&carol, "bob", &doc, None).await.unwrap_err().to_string();
    assert!(err.contains("not authorised"), "{err}");
    let err = direct::send(&alice, &carol_d.peer, &doc, None).await.unwrap_err().to_string();
    assert!(err.contains("not enrolled for file transfer"), "{err}");

    // 4. The receiving device inspects content itself: an executable disguised as a PDF is refused.
    let fake = root.join("invoice.pdf");
    std::fs::write(&fake, b"MZ\x90\x00 this is really a program").unwrap();
    let receipt = direct::send(&alice, "bob", &fake, None).await.unwrap();
    assert!(!receipt.accepted);
    assert!(receipt.message.contains("executable"), "{receipt:?}");

    let results = answers.await.unwrap();
    assert_eq!(results.len(), 2);
    assert!(results[0].stored_path.is_some() && !results[0].announced_mismatch);
    assert_eq!(results[0].from_peer, alice_d.peer);
    assert!(results[1].rejected.is_some());

    // The audit trail has who/what/when, never the content.
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
    let log = std::fs::read_to_string(root.join("gw").join("audit.log")).unwrap();
    assert!(log.contains("\"peer_transfer\""));
    assert!(log.contains("\"peer_transfer_declined\""));
    assert!(log.contains("\"peer_transfer_refused\""));
    assert!(log.contains("statement.pdf"));
    assert!(audit::verify(&root.join("gw").join("audit.log")).unwrap() > 5);
    drop((alice, bob, carol));
    let _ = std::fs::remove_dir_all(&root);
}
