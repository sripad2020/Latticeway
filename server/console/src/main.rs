//! Latticeway Gateway Console.
//!
//! Desktop administration for a gateway directory. The console never opens a
//! network port of its own: it reads the gateway's status file, registry and
//! audit logs, and performs administrative changes through the same library
//! functions as `lwgateway`. Every change requires the console to be unlocked
//! with the gateway identity passphrase.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::watch;
use zeroize::Zeroizing;
use zt_common::enroll::Service;
use zt_core::config::ServerConfig;
use zt_core::identity::{IdentityKeyPair, PeerId};
use zt_server::registry::Registry;
use zt_server::{audit, setup};

type CmdResult<T> = Result<T, String>;

fn err<E: std::fmt::Display>(e: E) -> String {
    format!("{e:#}")
}

fn anyerr(e: anyhow::Error) -> String {
    format!("{e:#}")
}

struct LocalGateway {
    stop: watch::Sender<bool>,
    task: tauri::async_runtime::JoinHandle<anyhow::Result<()>>,
}

#[derive(Default)]
struct Inner {
    config_path: Option<PathBuf>,
    cfg: Option<ServerConfig>,
    identity: Option<Arc<IdentityKeyPair>>,
    local: Option<LocalGateway>,
    local_error: Option<String>,
    closing: bool,
}

#[derive(Default)]
struct AppState(Mutex<Inner>);

impl AppState {
    fn cfg(&self) -> CmdResult<(PathBuf, ServerConfig)> {
        let g = self.0.lock();
        match (&g.config_path, &g.cfg) {
            (Some(p), Some(c)) => Ok((p.clone(), c.clone())),
            _ => Err("No gateway is open.".into()),
        }
    }

    fn identity(&self) -> CmdResult<Arc<IdentityKeyPair>> {
        self.0
            .lock()
            .identity
            .clone()
            .ok_or_else(|| "The console is locked. Unlock it with the gateway passphrase.".to_string())
    }
}

// ---------------------------------------------------------------------------
// Preferences (last opened gateway)
// ---------------------------------------------------------------------------

#[derive(Default, Serialize, Deserialize)]
struct Prefs {
    last_config: Option<PathBuf>,
}

fn prefs_path() -> Option<PathBuf> {
    std::env::var_os("APPDATA").map(|d| PathBuf::from(d).join("Latticeway").join("console.json"))
}

fn load_prefs() -> Prefs {
    prefs_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn save_prefs(p: &Prefs) {
    if let Some(path) = prefs_path() {
        if let Some(d) = path.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        let _ = zt_core::identity::write_atomic(&path, &serde_json::to_vec_pretty(p).unwrap_or_default());
    }
}

// ---------------------------------------------------------------------------
// Context
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct Context {
    config_path: Option<String>,
    gateway: Option<Value>,
    unlocked: bool,
    last_config: Option<String>,
    platform_service: bool,
}

fn context(state: &AppState) -> Context {
    let g = state.0.lock();
    let gateway = g.cfg.as_ref().map(|c| {
        let peer = setup_peer_id(c);
        json!({
            "name": c.server.name,
            "listen": c.server.listen.to_string(),
            "public_addr": c.server.public_addr,
            "peer_id": peer,
            "fingerprint": setup::tls_fingerprint(c).unwrap_or_default(),
            "require_pq_tls": c.security.require_pq_tls,
            "dir": c.base_dir.display().to_string(),
        })
    });
    Context {
        config_path: g.config_path.as_ref().map(|p| p.display().to_string()),
        gateway,
        unlocked: g.identity.is_some(),
        last_config: load_prefs().last_config.map(|p| p.display().to_string()),
        platform_service: cfg!(windows),
    }
}

fn setup_peer_id(c: &ServerConfig) -> String {
    let p = c.resolve(&c.server.identity_file);
    std::fs::read_to_string(p)
        .ok()
        .and_then(|t| serde_json::from_str::<zt_core::identity::KeyFile>(&t).ok())
        .map(|k| k.peer_id)
        .unwrap_or_default()
}

#[tauri::command]
fn get_context(state: tauri::State<'_, AppState>) -> Context {
    context(&state)
}

#[tauri::command]
fn open_gateway(state: tauri::State<'_, AppState>, path: String) -> CmdResult<Context> {
    let path = PathBuf::from(path);
    let cfg = ServerConfig::load(&path).map_err(err)?;
    {
        let mut g = state.0.lock();
        if g.local.is_some() {
            return Err("Stop the gateway running in this console before opening another one.".into());
        }
        g.config_path = Some(path.clone());
        g.cfg = Some(cfg);
        g.identity = None;
    }
    save_prefs(&Prefs { last_config: Some(path) });
    Ok(context(&state))
}

#[tauri::command]
fn create_gateway(
    state: tauri::State<'_, AppState>,
    dir: String,
    name: String,
    listen: String,
    public_addr: String,
    passphrase: String,
) -> CmdResult<Context> {
    let pw = Zeroizing::new(passphrase.into_bytes());
    let listen = listen
        .parse()
        .map_err(|_| "Listen address must look like 0.0.0.0:7443.".to_string())?;
    let r = setup::init_server_with(Path::new(&dir), name.trim(), listen, public_addr.trim(), false, Some(&pw)).map_err(anyerr)?;
    let cfg = ServerConfig::load(&r.config_path).map_err(err)?;
    let id = zt_common::keys::load_identity_with(&cfg.resolve(&cfg.server.identity_file), &cfg.security, Some(&pw)).map_err(anyerr)?;
    {
        let mut g = state.0.lock();
        g.config_path = Some(r.config_path.clone());
        g.cfg = Some(cfg);
        g.identity = Some(Arc::new(id));
    }
    save_prefs(&Prefs {
        last_config: Some(r.config_path),
    });
    Ok(context(&state))
}

#[tauri::command]
async fn unlock(state: tauri::State<'_, AppState>, passphrase: String) -> CmdResult<Context> {
    let (_, cfg) = state.cfg()?;
    let pw = Zeroizing::new(passphrase.into_bytes());
    // Key derivation is deliberately slow; keep it off the UI thread.
    let id = tauri::async_runtime::spawn_blocking(move || {
        zt_common::keys::load_identity_with(&cfg.resolve(&cfg.server.identity_file), &cfg.security, Some(&pw))
    })
    .await
    .map_err(err)?
    .map_err(anyerr)?;
    state.0.lock().identity = Some(Arc::new(id));
    Ok(context(&state))
}

#[tauri::command]
fn lock(state: tauri::State<'_, AppState>) -> Context {
    state.0.lock().identity = None;
    context(&state)
}

// ---------------------------------------------------------------------------
// Gateway status and control
// ---------------------------------------------------------------------------

#[tauri::command]
fn gateway_status(state: tauri::State<'_, AppState>) -> CmdResult<Value> {
    let (_, cfg) = state.cfg()?;
    let path = cfg.resolve(&cfg.server.status_file);
    let status: Option<Value> = std::fs::read_to_string(&path).ok().and_then(|t| serde_json::from_str(&t).ok());
    let now = zt_core::now_millis();
    let live = status
        .as_ref()
        .map(|s| s["state"] == "running" && now.saturating_sub(s["updated_ms"].as_u64().unwrap_or(0)) < 10_000)
        .unwrap_or(false);
    let mut g = state.0.lock();
    if let Some(l) = &g.local {
        if l.task.inner().is_finished() {
            let l = g.local.take().expect("present");
            g.local_error = Some("The gateway stopped unexpectedly. Check the status and audit log.".into());
            drop(l);
        }
    }
    #[cfg(windows)]
    let service = zt_server::winsvc::state();
    #[cfg(not(windows))]
    let service = "unavailable".to_string();
    Ok(json!({
        "status": status,
        "live": live,
        "now_ms": now,
        "service": service,
        "local_running": g.local.is_some(),
        "local_error": g.local_error,
    }))
}

#[tauri::command]
async fn start_local(state: tauri::State<'_, AppState>) -> CmdResult<()> {
    let (_, cfg) = state.cfg()?;
    let id = state.identity()?;
    if state.0.lock().local.is_some() {
        return Err("The gateway is already running in this console.".into());
    }
    let server = zt_server::server::Server::bind(cfg, id).map_err(anyerr)?;
    let (stop, rx) = watch::channel(false);
    let task = tauri::async_runtime::spawn(server.run(rx));
    let mut g = state.0.lock();
    g.local = Some(LocalGateway { stop, task });
    g.local_error = None;
    Ok(())
}

#[tauri::command]
async fn stop_local(state: tauri::State<'_, AppState>) -> CmdResult<()> {
    let local = state.0.lock().local.take();
    if let Some(l) = local {
        l.stop.send_replace(true);
        match l.task.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(anyerr(e)),
            Err(e) => return Err(err(e)),
        }
    }
    Ok(())
}

#[tauri::command]
async fn service_action(state: tauri::State<'_, AppState>, action: String, passphrase: Option<String>) -> CmdResult<String> {
    let (path, cfg) = state.cfg()?;
    state.identity()?;
    #[cfg(windows)]
    {
        use zt_server::winsvc;
        let r: anyhow::Result<()> = match action.as_str() {
            "install" => (|| {
                winsvc::ensure_can_install()?;
                let pw = Zeroizing::new(passphrase.ok_or_else(|| anyhow::anyhow!("passphrase required"))?.into_bytes());
                zt_common::keys::load_identity_with(&cfg.resolve(&cfg.server.identity_file), &cfg.security, Some(&pw))?;
                zt_server::secrets::seal_passphrase(&cfg.resolve(&cfg.server.passphrase_file), &pw)?;
                winsvc::install(&path, None)
            })(),
            "start" => winsvc::start(),
            "stop" => winsvc::stop(),
            "uninstall" => winsvc::uninstall(),
            other => Err(anyhow::anyhow!("unknown action {other}")),
        };
        r.map_err(|e| {
            let m = format!("{e:#}");
            if m.contains("Access is denied") || m.contains("os error 5") {
                "Windows denied the request. Run the console as Administrator to manage the service.".to_string()
            } else {
                m
            }
        })?;
        Ok(winsvc::state())
    }
    #[cfg(not(windows))]
    {
        let _ = (path, cfg, action, passphrase);
        Err("Service management is available on Windows only.".into())
    }
}

// ---------------------------------------------------------------------------
// Clients and enrollment
// ---------------------------------------------------------------------------

fn svc_names(v: &[Service]) -> Vec<&'static str> {
    v.iter().map(Service::as_str).collect()
}

#[tauri::command]
fn list_clients(state: tauri::State<'_, AppState>) -> CmdResult<Vec<Value>> {
    let (_, cfg) = state.cfg()?;
    let reg = Registry::open(cfg.resolve(&cfg.server.registry_file)).map_err(err)?;
    let now = zt_core::now_millis();
    Ok(reg
        .list()
        .into_iter()
        .map(|(id, e)| {
            let status = if e.revoked {
                "revoked"
            } else if e.expires_ms <= now {
                "expired"
            } else {
                "active"
            };
            json!({
                "peer_id": id.to_string(), "name": e.name, "services": svc_names(&e.services),
                "enrolled_ms": e.enrolled_ms, "expires_ms": e.expires_ms, "status": status, "reason": e.revoked_reason,
                "device": e.device.as_ref().map(|d| d.kind.as_str()).unwrap_or("none"),
                "device_sha256": e.device.as_ref().map(|d| d.fingerprint()),
            })
        })
        .collect())
}

#[tauri::command]
fn inspect_request(state: tauri::State<'_, AppState>, path: String) -> CmdResult<Value> {
    let (_, cfg) = state.cfg()?;
    let req = setup::read_request(Path::new(&path)).map_err(anyerr)?;
    let peer = req.identity.peer_id();
    let reg = Registry::open(cfg.resolve(&cfg.server.registry_file)).map_err(err)?;
    let existing = reg.get(&peer).map(|e| if e.revoked { "revoked" } else { "enrolled" });
    let policy = setup::check_device_policy(&cfg, &req).err().map(|e| e.to_string());
    Ok(
        json!({"name": req.name, "peer_id": peer.to_string(), "created_ms": req.created_ms, "existing": existing,
              "device": req.device.as_ref().map(|d| d.kind.as_str()).unwrap_or("none"),
              "device_sha256": req.device.as_ref().map(|d| d.fingerprint()), "policy_error": policy}),
    )
}

#[tauri::command]
async fn approve(state: tauri::State<'_, AppState>, request: String, services: Vec<String>, out: String) -> CmdResult<String> {
    let (_, cfg) = state.cfg()?;
    let id = state.identity()?;
    let svcs = services
        .iter()
        .map(|s| Service::parse(s))
        .collect::<Result<Vec<_>, _>>()
        .map_err(err)?;
    tauri::async_runtime::spawn_blocking(move || setup::approve_with(&cfg, &id, Path::new(&request), &svcs, Path::new(&out)))
        .await
        .map_err(err)?
        .map(|p| p.to_string())
        .map_err(anyerr)
}

#[tauri::command]
fn revoke(state: tauri::State<'_, AppState>, peer_id: String, reason: String) -> CmdResult<()> {
    let (path, _) = state.cfg()?;
    state.identity()?;
    PeerId::parse(&peer_id).map_err(err)?;
    let reason = if reason.trim().is_empty() {
        "revoked by administrator".to_string()
    } else {
        reason.trim().to_string()
    };
    setup::revoke(&path, &peer_id, &reason).map_err(anyerr)
}

// ---------------------------------------------------------------------------
// Audit
// ---------------------------------------------------------------------------

/// Reads at most the last `max_bytes` of a file, starting at a line boundary.
fn tail(path: &Path, max_bytes: u64) -> std::io::Result<String> {
    let mut f = std::fs::File::open(path)?;
    let len = f.metadata()?.len();
    let start = len.saturating_sub(max_bytes);
    f.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::with_capacity((len - start) as usize);
    f.read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf).into_owned();
    Ok(if start > 0 {
        text.split_once('\n').map(|x| x.1.to_string()).unwrap_or_default()
    } else {
        text
    })
}

#[tauri::command]
fn read_audit(state: tauri::State<'_, AppState>, which: String, limit: usize) -> CmdResult<Vec<Value>> {
    let (_, cfg) = state.cfg()?;
    let log = cfg.resolve(&cfg.server.audit_log);
    let path = if which == "admin" { audit::admin_log_path(&log) } else { log };
    if !path.exists() {
        return Ok(vec![]);
    }
    let text = tail(&path, 8 << 20).map_err(err)?;
    let mut out: Vec<Value> = text
        .lines()
        .rev()
        .filter(|l| !l.trim().is_empty())
        .take(limit.clamp(1, 5000))
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .map(|mut v| {
            if let Some(o) = v.as_object_mut() {
                o.remove("mac");
            }
            v
        })
        .collect();
    out.shrink_to_fit();
    Ok(out)
}

#[tauri::command]
async fn verify_audit(state: tauri::State<'_, AppState>) -> CmdResult<Value> {
    let (_, cfg) = state.cfg()?;
    tauri::async_runtime::spawn_blocking(move || {
        let log = cfg.resolve(&cfg.server.audit_log);
        let one = |p: PathBuf| -> Value {
            if !p.exists() {
                return json!({"present": false});
            }
            match audit::verify(&p) {
                Ok(n) => json!({"present": true, "ok": true, "records": n}),
                Err(e) => json!({"present": true, "ok": false, "error": e.to_string()}),
            }
        };
        json!({"gateway": one(log.clone()), "admin": one(audit::admin_log_path(&log))})
    })
    .await
    .map_err(err)
}

// ---------------------------------------------------------------------------
// Settings and helpers
// ---------------------------------------------------------------------------

#[tauri::command]
fn config_view(state: tauri::State<'_, AppState>) -> CmdResult<Value> {
    let (path, cfg) = state.cfg()?;
    let mut v = serde_json::to_value(&cfg).map_err(err)?;
    v["_path"] = json!(path.display().to_string());
    v["_dir"] = json!(cfg.base_dir.display().to_string());
    Ok(v)
}

/// Stops a console-hosted gateway cleanly, then closes the window.
#[tauri::command]
async fn stop_and_close<R: tauri::Runtime>(state: tauri::State<'_, AppState>, window: tauri::Window<R>) -> CmdResult<()> {
    let local = {
        let mut g = state.0.lock();
        g.closing = true;
        g.local.take()
    };
    if let Some(l) = local {
        l.stop.send_replace(true);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(8), l.task).await;
    }
    window.close().map_err(err)
}

#[tauri::command]
fn reveal(path: String) -> CmdResult<()> {
    let p = PathBuf::from(&path);
    #[cfg(windows)]
    {
        let arg = if p.is_dir() {
            p.display().to_string()
        } else {
            format!("/select,{}", p.display())
        };
        std::process::Command::new("explorer.exe").arg(arg).spawn().map_err(err)?;
    }
    #[cfg(not(windows))]
    {
        let _ = p;
    }
    Ok(())
}

/// Builds the application; generic over the runtime so tests can drive the
/// real command handlers through Tauri's mock runtime.
// ---------------------------------------------------------------------------
// Maintenance (health, backup, restore, support bundle, migration)
// ---------------------------------------------------------------------------

#[tauri::command]
fn ops_health(state: tauri::State<'_, AppState>) -> CmdResult<Value> {
    let (path, cfg) = state.cfg()?;
    let checks = zt_server::ops::health(&cfg);
    let worst = checks.iter().map(|c| c.level).max().unwrap_or(zt_server::ops::Level::Ok);
    Ok(
        json!({"status": worst, "checks": checks, "version": zt_server::ops::VERSION, "config": path.display().to_string(),
              "log_file": cfg.resolve(&cfg.ops.log_file).display().to_string(), "log_max_mb": cfg.ops.log_max_mb, "log_keep": cfg.ops.log_keep,
              "metrics_listen": cfg.ops.metrics_listen, "retired": cfg.retired_settings()}),
    )
}

/// Encrypted backup. Requires the console to be unlocked (proves the operator
/// holds the gateway passphrase).
#[tauri::command]
async fn ops_backup(state: tauri::State<'_, AppState>, out: String, passphrase: String, include_incoming: bool) -> CmdResult<Value> {
    state.identity()?;
    let (path, _) = state.cfg()?;
    let pass = Zeroizing::new(passphrase.into_bytes());
    let r = tauri::async_runtime::spawn_blocking(move || zt_server::ops::backup(&path, Path::new(&out), &pass, include_incoming))
        .await
        .map_err(err)?
        .map_err(anyerr)?;
    Ok(json!({"path": r.path.display().to_string(), "files": r.files, "bytes": r.bytes}))
}

#[tauri::command]
async fn ops_restore(from: String, dir: String, passphrase: String) -> CmdResult<Value> {
    let pass = Zeroizing::new(passphrase.into_bytes());
    let r = tauri::async_runtime::spawn_blocking(move || zt_server::ops::restore(Path::new(&from), Path::new(&dir), &pass))
        .await
        .map_err(err)?
        .map_err(anyerr)?;
    Ok(
        json!({"dir": r.dir.display().to_string(), "config": r.dir.join("server.toml").display().to_string(), "files": r.files,
              "gateway": r.gateway, "peer_id": r.peer_id, "created_ms": r.created_ms}),
    )
}

#[tauri::command]
async fn ops_support_bundle(state: tauri::State<'_, AppState>, out: String) -> CmdResult<usize> {
    let (path, _) = state.cfg()?;
    tauri::async_runtime::spawn_blocking(move || zt_server::ops::support_bundle(&path, Path::new(&out)).map(|v| v.len()))
        .await
        .map_err(err)?
        .map_err(anyerr)
}

#[tauri::command]
fn ops_migrate_config(state: tauri::State<'_, AppState>) -> CmdResult<Value> {
    state.identity()?;
    let (path, _) = state.cfg()?;
    let (retired, bak) = zt_server::ops::migrate_config(&path).map_err(anyerr)?;
    let cfg = ServerConfig::load(&path).map_err(err)?;
    state.0.lock().cfg = Some(cfg);
    Ok(json!({"removed": retired, "backup": bak.display().to_string()}))
}

// ---------------------------------------------------------------------------
// Enrolment portal, messaging and addresses
// ---------------------------------------------------------------------------

#[tauri::command]
fn portal_info(state: tauri::State<'_, AppState>) -> CmdResult<Value> {
    let (_, cfg) = state.cfg()?;
    let p = &cfg.portal;
    Ok(json!({
        "enabled": p.enabled, "listen": p.listen, "public_url": p.public_url, "organisation": p.organisation,
        "domains": p.allowed_email_domains, "default_services": p.default_services, "mail_mode": p.mail.mode,
        "fingerprint": zt_server::portal::cert_fingerprint(&cfg).ok(),
        "installer": cfg.resolve(&p.installer).is_file(), "installer_path": cfg.resolve(&p.installer).display().to_string(),
        "link_validity_hours": p.link_validity_hours,
        "outbox": cfg.resolve(&p.mail.outbox_dir).display().to_string(),
    }))
}

#[tauri::command]
fn portal_list(state: tauri::State<'_, AppState>) -> CmdResult<Vec<Value>> {
    let (_, cfg) = state.cfg()?;
    zt_server::portal::list(&cfg).map_err(anyerr)
}

fn parse_svcs(services: &[String]) -> CmdResult<Vec<Service>> {
    services
        .iter()
        .map(|s| Service::parse(s))
        .collect::<Result<Vec<_>, _>>()
        .map_err(err)
}

#[tauri::command]
async fn portal_approve(state: tauri::State<'_, AppState>, id: String, services: Vec<String>) -> CmdResult<Value> {
    state.identity()?;
    let (_, cfg) = state.cfg()?;
    let svcs = parse_svcs(&services)?;
    let (name, email) = zt_server::portal::approve(&cfg, &id, &svcs, "administrator (console)")
        .await
        .map_err(anyerr)?;
    Ok(json!({"name": name, "email": email}))
}

#[tauri::command]
async fn portal_reject(state: tauri::State<'_, AppState>, id: String, reason: String) -> CmdResult<Value> {
    state.identity()?;
    let (_, cfg) = state.cfg()?;
    let (name, email) = zt_server::portal::reject(&cfg, &id, &reason, "administrator (console)")
        .await
        .map_err(anyerr)?;
    Ok(json!({"name": name, "email": email}))
}

#[tauri::command]
fn messages_status(state: tauri::State<'_, AppState>) -> CmdResult<Value> {
    let (_, cfg) = state.cfg()?;
    zt_server::messages::status(&cfg).map_err(anyerr)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn notice_send(
    state: tauri::State<'_, AppState>,
    title: String,
    body: String,
    severity: String,
    require_ack: bool,
    to: Vec<String>,
    from: String,
) -> CmdResult<Value> {
    let id = state.identity()?;
    let (_, cfg) = state.cfg()?;
    let (n, count) = tauri::async_runtime::spawn_blocking(move || {
        zt_server::messages::create_notice(&cfg, &id, &from, &title, &body, &severity, require_ack, &to)
    })
    .await
    .map_err(err)?
    .map_err(anyerr)?;
    Ok(json!({"id": n.id, "devices": count}))
}

#[tauri::command]
fn addresses_get(state: tauri::State<'_, AppState>) -> CmdResult<Value> {
    let (_, cfg) = state.cfg()?;
    Ok(
        json!({"local": cfg.server.local_addrs, "public": cfg.server.public_addr, "all": cfg.all_addrs(), "listen": cfg.server.listen.to_string()}),
    )
}

#[tauri::command]
fn addresses_set(state: tauri::State<'_, AppState>, local: Vec<String>, public: String) -> CmdResult<Value> {
    state.identity()?;
    let (path, _) = state.cfg()?;
    setup::set_addresses(&path, Some(&local), Some(&public)).map_err(anyerr)?;
    let cfg = ServerConfig::load(&path).map_err(err)?;
    let all = cfg.all_addrs();
    state.0.lock().cfg = Some(cfg);
    Ok(json!({"all": all}))
}

fn builder<R: tauri::Runtime>(base: tauri::Builder<R>) -> tauri::Builder<R> {
    base.plugin(tauri_plugin_dialog::init())
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            get_context,
            open_gateway,
            create_gateway,
            unlock,
            lock,
            gateway_status,
            start_local,
            stop_local,
            service_action,
            list_clients,
            inspect_request,
            approve,
            revoke,
            read_audit,
            verify_audit,
            config_view,
            stop_and_close,
            reveal,
            ops_health,
            ops_backup,
            ops_restore,
            ops_support_bundle,
            ops_migrate_config,
            portal_info,
            portal_list,
            portal_approve,
            portal_reject,
            messages_status,
            notice_send,
            addresses_get,
            addresses_set,
        ])
        .on_window_event(|window, event| {
            use tauri::{Emitter, Manager};
            match event {
                // Closing the window would stop a gateway hosted in this
                // console; ask the administrator first.
                tauri::WindowEvent::CloseRequested { api, .. } => {
                    let state = window.state::<AppState>();
                    let g = state.0.lock();
                    if g.local.is_some() && !g.closing {
                        api.prevent_close();
                        let _ = window.emit("confirm-close", ());
                    }
                }
                tauri::WindowEvent::Destroyed => {
                    let state = window.state::<AppState>();
                    let local = state.0.lock().local.take();
                    if let Some(l) = local {
                        l.stop.send_replace(true);
                    }
                }
                _ => {}
            }
        })
}

fn main() {
    builder(tauri::Builder::default())
        .run(tauri::generate_context!())
        .expect("error while running the Latticeway Gateway Console");
}

#[cfg(test)]
mod ipc_tests;
