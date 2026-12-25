//! Drives the client app's real command handlers through Tauri's IPC layer
//! (mock runtime: no window is shown) against a real gateway on loopback.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tauri::ipc::{CallbackFn, InvokeBody};
use tauri::test::{get_ipc_response, mock_builder, mock_context, noop_assets, MockRuntime, INVOKE_KEY};
use tauri::webview::InvokeRequest;
use tauri::{WebviewWindow, WebviewWindowBuilder};
use zt_common::enroll::Service;
use zt_core::config::{ClientConfig, ServerConfig};

struct Ui {
    _app: tauri::App<MockRuntime>,
    w: WebviewWindow<MockRuntime>,
}

impl Ui {
    fn new(profile: PathBuf) -> Self {
        let app = super::builder(mock_builder(), profile)
            .build(mock_context(noop_assets()))
            .expect("build app");
        let w = WebviewWindowBuilder::new(&app, "main", Default::default()).build().expect("window");
        Self { _app: app, w }
    }

    fn call(&self, cmd: &str, args: Value) -> Result<Value, Value> {
        let req = InvokeRequest {
            cmd: cmd.into(),
            callback: CallbackFn(0),
            error: CallbackFn(1),
            url: "http://tauri.localhost".parse().expect("url"),
            body: InvokeBody::Json(args),
            headers: Default::default(),
            invoke_key: INVOKE_KEY.to_string(),
        };
        get_ipc_response(&self.w, req).map(|b| b.deserialize::<Value>().expect("json"))
    }

    fn ok(&self, cmd: &str, args: Value) -> Value {
        self.call(cmd, args).unwrap_or_else(|e| panic!("{cmd} failed: {e}"))
    }

    fn wait(&self, what: &str, secs: u64, mut f: impl FnMut(&Ui) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(secs);
        while !f(self) {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

const PASS: &str = "Teller-Test-Passphrase-1";

/// A real gateway on its own runtime thread.
struct Gateway {
    stop: tokio::sync::watch::Sender<bool>,
    thread: Option<std::thread::JoinHandle<()>>,
    addr: std::net::SocketAddr,
    cfg_path: PathBuf,
    dir: PathBuf,
}

impl Gateway {
    fn start(dir: PathBuf) -> Self {
        let r = zt_server::setup::init_server(
            &dir,
            "gw-desktop.example.internal",
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:1",
            true,
        )
        .expect("init gateway");
        let cfg_path = r.config_path.clone();
        let (stop, rx) = tokio::sync::watch::channel(false);
        let (tx_addr, rx_addr) = std::sync::mpsc::channel();
        let p = cfg_path.clone();
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
            rt.block_on(async move {
                let cfg = ServerConfig::load(&p).unwrap();
                let id = zt_server::secrets::load_gateway_identity(&cfg).unwrap();
                let server = zt_server::server::Server::bind(cfg, id).unwrap();
                tx_addr.send(server.local_addr().unwrap()).unwrap();
                server.run(rx).await.unwrap();
            });
        });
        let addr = rx_addr.recv_timeout(Duration::from_secs(20)).expect("gateway address");
        Self {
            stop,
            thread: Some(thread),
            addr,
            cfg_path,
            dir,
        }
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        self.stop.send_replace(true);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[test]
fn staff_workflow_through_ipc() {
    let root = std::env::temp_dir().join(format!("zt-desktop-ipc-{}-{}", std::process::id(), zt_core::now_millis()));
    let profile = root.join("profile");
    let ui = Ui::new(profile.clone());
    assert_eq!(ui.ok("app_state", json!({}))["stage"], "setup");

    // Step 1: identity. Weak passphrases are refused.
    let weak = ui.call("create_identity", json!({"name": "teller-ui", "passphrase": "short"}));
    assert!(weak.unwrap_err().as_str().unwrap().contains("at least 12"));
    // The failed attempt leaves nothing behind, so the user can simply retry.
    assert!(!profile.join("identity.key").exists() && !profile.join("client.toml").exists());
    ui.ok("create_identity", json!({"name": "teller-ui", "passphrase": PASS}));
    let st = ui.ok("app_state", json!({}));
    assert_eq!(st["stage"], "enroll");
    let peer = st["peer_id"].as_str().unwrap().to_string();

    // Step 2: the request is exported and approved on a real gateway.
    let req = root.join("request.json");
    ui.ok("export_request", json!({"dest": req}));
    let gw = Gateway::start(root.join("gateway"));
    let capsule = root.join("capsule.json");
    zt_server::setup::approve(&gw.cfg_path, &req, &[Service::Ztop, Service::Voquic], &capsule).expect("approve");

    // Step 3: inspect and import the capsule.
    let info = ui.ok("inspect_capsule", json!({"path": capsule}));
    assert_eq!(info["gateway"], "gw-desktop.example.internal");
    assert_eq!(info["services"], json!(["ztop", "voquic"]));
    ui.ok("import_capsule", json!({"path": capsule}));
    assert_eq!(ui.ok("app_state", json!({}))["stage"], "locked");

    // Point the device at the loopback gateway.
    let cfg_path = profile.join("client.toml");
    let mut cc = ClientConfig::load(&cfg_path).unwrap();
    cc.client.server_addr = Some(gw.addr.to_string());
    cc.security.heartbeat_interval_secs = 1;
    std::fs::write(&cfg_path, cc.to_toml().unwrap()).unwrap();

    // Unlock: wrong passphrase refused, right one connects.
    let wrong = ui.call("unlock", json!({"passphrase": "definitely-not-it"}));
    assert!(wrong.unwrap_err().as_str().unwrap().contains("incorrect passphrase"));
    ui.ok("unlock", json!({"passphrase": PASS}));
    assert_eq!(ui.ok("app_state", json!({}))["stage"], "unlocked");
    ui.wait("connected", 20, |u| u.ok("status", json!({}))["state"] == "connected");
    ui.wait("heartbeat", 10, |u| !u.ok("status", json!({}))["rtt_ms"].is_null());

    // Send files: folders are skipped, a document is delivered, a program is refused.
    let doc = root.join("statement.pdf");
    std::fs::write(&doc, b"%PDF-1.7 statement body ".repeat(4000)).unwrap();
    let ids = ui.ok("send_files", json!({"paths": [doc, root.join("gateway")]}));
    assert_eq!(ids.as_array().unwrap().len(), 1);
    let exe = root.join("tool.exe");
    std::fs::write(&exe, b"MZ").unwrap();
    ui.ok("send_files", json!({"paths": [exe]}));
    ui.wait("transfers finished", 30, |u| {
        u.ok("transfers", json!({}))
            .as_array()
            .unwrap()
            .iter()
            .all(|t| !matches!(t["state"].as_str(), Some("queued" | "sending")))
    });
    let transfers = ui.ok("transfers", json!({}));
    let by_name = |n: &str| transfers.as_array().unwrap().iter().find(|t| t["name"] == n).cloned().unwrap();
    assert_eq!(by_name("statement.pdf")["state"], "stored");
    assert_eq!(by_name("tool.exe")["state"], "rejected");
    let stored = gw.dir.join("incoming").join(&peer).join("statement.pdf");
    assert_eq!(std::fs::read(stored).unwrap(), std::fs::read(&doc).unwrap());
    assert!(
        ui.call("send_files", json!({"paths": [root.join("gateway")]})).is_err(),
        "folders alone are refused"
    );

    let act = ui.ok("activity", json!({}));
    let titles: Vec<String> = act
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["title"].as_str().unwrap().to_string())
        .collect();
    assert!(titles.iter().any(|t| t.starts_with("statement.pdf delivered to")), "{titles:?}");
    assert!(titles.iter().any(|t| t.starts_with("Connected to")), "{titles:?}");

    // ZTOP Direct through IPC: a colleague's device sends a file to this app
    // (the user accepts it), and the app sends one back (they accept it).
    let bob_dir = root.join("bob");
    let bob = zt_client::setup::init_client(&bob_dir, "bob-pc", true).expect("init bob");
    let bob_cap = root.join("bob-capsule.json");
    zt_server::setup::approve(&gw.cfg_path, &bob.request_path, &[Service::Ztop], &bob_cap).expect("approve bob");
    zt_client::setup::import_capsule(&bob.config_path, &bob_cap).expect("import bob");
    let mut bc = ClientConfig::load(&bob.config_path).unwrap();
    bc.client.server_addr = Some(gw.addr.to_string());
    let bob_rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let bob_client = bob_rt.block_on(async {
        let id = zt_common::keys::load_identity(&bc.resolve(&bc.client.identity_file), &bc.security).unwrap();
        let c = std::sync::Arc::new(zt_client::client::Client::connect(bc, std::sync::Arc::new(id)).await.unwrap());
        let (hb, rx) = tokio::sync::watch::channel(false);
        c.spawn_heartbeats(rx);
        std::mem::forget(hb);
        c
    });
    let mut bob_peer = String::new();
    ui.wait("bob online in the directory", 10, |u| {
        let peers = u.ok("direct_peers", json!({}));
        match peers.as_array().unwrap().iter().find(|p| p["name"] == "bob-pc") {
            Some(p) if p["online"] == true => {
                bob_peer = p["peer"].as_str().unwrap().to_string();
                true
            }
            _ => false,
        }
    });

    let report = root.join("report.xlsx");
    std::fs::write(&report, b"PK\x03\x04 quarterly figures ".repeat(5000)).unwrap();
    let inbox = root.join("ui-inbox");
    ui.ok("set_receive_dir", json!({"dir": inbox}));
    let (rep2, bc2) = (report.clone(), bob_client.clone());
    let sending = bob_rt.spawn(async move { zt_client::direct::send(&bc2, "teller-ui", &rep2, None).await });
    let mut offer_id = 0;
    ui.wait("offer shown in the app", 20, |u| {
        let list = u.ok("transfers", json!({}));
        if let Some(t) = list.as_array().unwrap().iter().find(|t| t["state"] == "offered") {
            assert_eq!(t["peer"], "bob-pc");
            assert_eq!(t["direction"], "in");
            offer_id = t["id"].as_u64().unwrap();
            true
        } else {
            false
        }
    });
    ui.ok("answer_offer", json!({"id": offer_id, "accept": true}));
    let receipt = bob_rt.block_on(sending).unwrap().expect("bob's send");
    assert!(receipt.accepted, "{receipt:?}");
    ui.wait("file received", 20, |u| {
        u.ok("transfers", json!({}))
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["state"] == "received")
    });
    let bob_peer_dir = inbox.join(bob_client.identity().peer_id().as_str());
    assert_eq!(
        std::fs::read(bob_peer_dir.join("report.xlsx")).unwrap(),
        std::fs::read(&report).unwrap()
    );

    // The app sends to bob, who accepts automatically.
    let (sink, mut offers) = tokio::sync::mpsc::channel::<zt_client::direct::IncomingOffer>(4);
    bob_client.set_direct_sink(sink);
    let bob_inbox = root.join("bob-inbox");
    let bi = bob_inbox.clone();
    bob_rt.spawn(async move {
        while let Some(o) = offers.recv().await {
            let _ = o.accept(bi.clone(), None).await;
        }
    });
    ui.ok("send_to_device", json!({"peer": bob_peer, "name": "bob-pc", "paths": [doc]}));
    ui.wait("delivered to bob", 30, |u| {
        u.ok("transfers", json!({}))
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["kind"] == "device" && t["direction"] == "out" && t["state"] == "stored")
    });
    assert_eq!(
        std::fs::read(bob_inbox.join(&peer).join("statement.pdf")).unwrap(),
        std::fs::read(&doc).unwrap()
    );
    drop(bob_client);
    bob_rt.shutdown_background();

    // VoQUIC end-to-end crypto through IPC: signatures from the enrolled identity
    // and a post-quantum pairwise key, all without the keys leaving the app.
    use base64::Engine;
    let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    let me = ui.ok("voq_identity", json!({}));
    assert_eq!(me["peer"], peer.as_str());
    assert_eq!(me["device"], "teller-ui");
    let data = b64(b"[\"msg\",\"hello\"]");
    let sig = ui.ok("voq_sign", json!({"purpose": "msg", "data": data}));
    let verify = |purpose: &str, d: &str, p: &str| {
        ui.ok(
            "voq_verify",
            json!({"ident": me["ident"], "peer": p, "purpose": purpose, "data": d, "sig": sig}),
        )
    };
    assert_eq!(verify("msg", &data, &peer), true);
    assert_eq!(verify("msg", &b64(b"tampered"), &peer), false);
    assert_eq!(verify("intro", &data, &peer), false, "purpose is bound");
    assert_eq!(
        verify("msg", &data, "zt1000000000000000000000000000000000000000"),
        false,
        "identity must match the peer"
    );
    let offer = ui.ok("voq_kem_offer", json!({"room": "room123abc"}));
    let enc = ui.ok("voq_kem_encap", json!({"offer": offer, "ctx": "room123abc|a|b"}));
    let key = ui.ok(
        "voq_kem_decap",
        json!({"room": "room123abc", "reply": enc["reply"], "ctx": "room123abc|a|b"}),
    );
    assert_eq!(key, enc["key"]);
    assert!(ui.call("voq_open_window", json!({"link": "not a code", "mode": "room"})).is_err());
    assert!(ui.call("voq_send", json!({"handle": 99, "msg": "{}"})).is_err());

    // Lock: the session ends.
    ui.ok("lock", json!({}));
    assert!(ui.call("voq_identity", json!({})).is_err(), "identity is gone once locked");
    assert!(ui.ok("status", json!({})).is_null());
    assert_eq!(ui.ok("app_state", json!({}))["stage"], "locked");

    drop(ui);
    drop(gw);
    let _ = std::fs::remove_dir_all(&root);
}
