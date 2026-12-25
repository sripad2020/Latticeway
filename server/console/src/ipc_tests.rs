//! Drives the console's real command handlers through Tauri's IPC layer
//! (mock runtime: no window is shown). Arguments are passed exactly as the
//! front end passes them, so a renamed parameter fails here.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tauri::ipc::{CallbackFn, InvokeBody};
use tauri::test::{get_ipc_response, mock_context, noop_assets, MockRuntime, INVOKE_KEY};
use tauri::webview::InvokeRequest;
use tauri::{WebviewWindow, WebviewWindowBuilder};

struct Ui {
    _app: tauri::App<MockRuntime>,
    w: WebviewWindow<MockRuntime>,
}

impl Ui {
    fn new() -> Self {
        let app = super::builder(tauri::test::mock_builder())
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

fn tmp() -> PathBuf {
    let d = std::env::temp_dir().join(format!("zt-console-ipc-{}-{}", std::process::id(), zt_core::now_millis()));
    std::fs::create_dir_all(&d).expect("tmp");
    d
}

const PASS: &str = "Console-Test-Passphrase-1";

#[test]
fn administrator_workflow_through_ipc() {
    // Keep the console's preferences file out of the real profile.
    let root = tmp();
    std::env::set_var("APPDATA", root.join("appdata"));
    let ui = Ui::new();

    let ctx = ui.ok("get_context", json!({}));
    assert!(ctx["config_path"].is_null());

    // Validation errors reach the UI as readable messages.
    let bad = ui.call(
        "create_gateway",
        json!({"dir": root.join("x"), "name": "gw", "listen": "not-an-address", "publicAddr": "gw:1", "passphrase": PASS}),
    );
    assert!(bad.unwrap_err().as_str().unwrap().contains("Listen address"));

    let gw_dir = root.join("gateway");
    let ctx = ui.ok(
        "create_gateway",
        json!({"dir": gw_dir, "name": "gw-ipc.example.internal", "listen": "127.0.0.1:0", "publicAddr": "127.0.0.1:1", "passphrase": PASS}),
    );
    assert_eq!(ctx["unlocked"], true);
    assert_eq!(ctx["gateway"]["name"], "gw-ipc.example.internal");
    assert_eq!(ctx["gateway"]["fingerprint"].as_str().unwrap().len(), 64);

    // Lab setting for this test: devices use software keys instead of a TPM.
    {
        let path = gw_dir.join("server.toml");
        let mut cfg = zt_core::config::ServerConfig::load(&path).expect("config");
        cfg.security.allow_software_device_keys = true;
        zt_core::identity::write_atomic(&path, cfg.to_toml().unwrap().as_bytes()).unwrap();
        ui.ok("open_gateway", json!({"path": path}));
    }

    // Locking blocks administrative actions; a wrong passphrase is refused.
    ui.ok("lock", json!({}));
    assert!(ui.call("start_local", json!({})).unwrap_err().as_str().unwrap().contains("locked"));
    let wrong = ui.call("unlock", json!({"passphrase": "definitely-wrong-passphrase"}));
    assert!(wrong.unwrap_err().as_str().unwrap().contains("incorrect passphrase"));
    assert_eq!(ui.ok("unlock", json!({"passphrase": PASS}))["unlocked"], true);

    // Start the gateway inside the console and wait for its status file.
    ui.ok("start_local", json!({}));
    ui.wait("gateway online", 15, |u| u.ok("gateway_status", json!({}))["live"] == true);
    let st = ui.ok("gateway_status", json!({}));
    assert_eq!(st["local_running"], true);
    assert_eq!(st["status"]["state"], "running");

    // A device enrolls: inspect, approve, list.
    let client_dir = root.join("client");
    let c = zt_client::setup::init_client_opts(&client_dir, "teller-ipc", false, Some(PASS.as_bytes()), "software").expect("client init");
    let req = c.request_path.display().to_string();
    let info = ui.ok("inspect_request", json!({"path": req}));
    assert_eq!(info["name"], "teller-ipc");
    assert!(info["existing"].is_null());
    let capsule = root.join("capsule.json");
    let peer = ui.ok("approve", json!({"request": req, "services": ["ztop", "voquic"], "out": capsule}));
    assert_eq!(peer.as_str().unwrap(), c.peer_id.as_str());
    assert!(capsule.exists());
    let clients = ui.ok("list_clients", json!({}));
    assert_eq!(clients[0]["status"], "active");
    assert_eq!(clients[0]["services"], json!(["ztop", "voquic"]));

    // The capsule installs on the device.
    zt_client::setup::import_capsule(&c.config_path, &capsule).expect("import");

    // Revoke through the UI path, then check the registry and audit trail.
    assert!(ui.call("revoke", json!({"peerId": "not-a-peer", "reason": ""})).is_err());
    ui.ok("revoke", json!({"peerId": peer, "reason": "IPC test"}));
    assert_eq!(ui.ok("list_clients", json!({}))[0]["status"], "revoked");
    let admin = ui.ok("read_audit", json!({"which": "admin", "limit": 10}));
    let events: Vec<&str> = admin.as_array().unwrap().iter().map(|e| e["event"].as_str().unwrap()).collect();
    assert_eq!(events, ["client_revoked", "client_approved"]);
    assert!(admin[0].get("mac").is_none(), "MACs are not sent to the UI");
    let v = ui.ok("verify_audit", json!({}));
    assert_eq!(v["admin"]["ok"], true);
    assert_eq!(v["gateway"]["ok"], true);

    // Maintenance: health while running, support bundle, encrypted backup and restore.
    let h = ui.ok("ops_health", json!({}));
    let gw = h["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "gateway")
        .unwrap()
        .clone();
    assert_eq!(gw["level"], "ok", "{h}");
    assert!(h["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["name"] == "audit log" && c["level"] == "ok"));
    let bundle = root.join("support.zip");
    assert!(ui.ok("ops_support_bundle", json!({"out": bundle})).as_u64().unwrap() >= 6);
    assert!(bundle.exists());
    let bk = root.join("gw.lwbackup");
    assert!(ui
        .call("ops_backup", json!({"out": bk, "passphrase": "short", "includeIncoming": false}))
        .is_err());
    let b = ui.ok(
        "ops_backup",
        json!({"out": bk, "passphrase": "backup-passphrase-1", "includeIncoming": false}),
    );
    assert!(b["files"].as_u64().unwrap() >= 6);
    let r = ui.ok(
        "ops_restore",
        json!({"from": bk, "dir": root.join("restored"), "passphrase": "backup-passphrase-1"}),
    );
    assert_eq!(r["gateway"], "gw-ipc.example.internal");
    assert!(root.join("restored").join("clients.json").exists());

    let cfg = ui.ok("config_view", json!({}));
    assert_eq!(cfg["server"]["name"], "gw-ipc.example.internal");
    assert_eq!(cfg["security"]["require_pq_tls"], true);

    // Stop cleanly; the status file reports it.
    ui.ok("stop_local", json!({}));
    let st = ui.ok("gateway_status", json!({}));
    assert_eq!(st["local_running"], false);
    assert_eq!(st["live"], false);
    assert_eq!(st["status"]["state"], "stopped");
    let gw_log = ui.ok("read_audit", json!({"which": "gateway", "limit": 50}));
    let gw_events: Vec<&str> = gw_log.as_array().unwrap().iter().map(|e| e["event"].as_str().unwrap()).collect();
    assert_eq!(gw_events.first(), Some(&"server_stop"));
    assert_eq!(gw_events.last(), Some(&"server_start"));

    drop(ui);
    let _ = std::fs::remove_dir_all(Path::new(&root));
}
