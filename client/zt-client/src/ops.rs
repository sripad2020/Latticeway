//! Client-side operations: support bundle and configuration migration.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use serde_json::{json, Value};
use zt_core::config::ClientConfig;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Collects what support needs to diagnose a device into one zip file: no
/// keys, no passphrase, no files. If the key passphrase is available in the
/// environment, it also tries a real connection and records the result.
pub async fn support_bundle(config_path: &Path, out: &Path) -> anyhow::Result<Vec<String>> {
    let cfg = ClientConfig::load(config_path)?;
    let capsule: Option<Value> = std::fs::read_to_string(cfg.resolve(&cfg.client.capsule_file))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok());
    let address = cfg
        .client
        .server_addr
        .clone()
        .or_else(|| capsule.as_ref().and_then(|c| c["server_addr"].as_str().map(String::from)))
        .unwrap_or_default();
    let resolved = match tokio::net::lookup_host(address.as_str()).await {
        Ok(a) => json!(a.map(|x| x.to_string()).collect::<Vec<_>>()),
        Err(e) => json!(format!("cannot resolve: {e}")),
    };
    let connection = if std::env::var(&cfg.security.key_passphrase_env).is_ok() {
        let attempt = async {
            let (cfg, id) = crate::load(config_path, None)?;
            let c = crate::client::Client::connect(cfg, id).await?;
            let p = c.ping().await?;
            let r = json!({"connected": true, "session": c.session().session_id_hex(), "rtt_ms": p.rtt.as_secs_f64() * 1000.0, "trust": p.trust_score});
            c.close().await;
            Ok::<Value, anyhow::Error>(r)
        };
        match tokio::time::timeout(Duration::from_secs(20), attempt).await {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => json!({"connected": false, "error": format!("{e:#}")}),
            Err(_) => json!({"connected": false, "error": "timed out after 20 s"}),
        }
    } else {
        json!({"tested": false, "why": format!("set {} to include a live connection test", cfg.security.key_passphrase_env)})
    };

    let f = std::fs::File::create(out).with_context(|| format!("creating {}", out.display()))?;
    let mut z = zip::ZipWriter::new(f);
    let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    let mut names = Vec::new();
    let mut add = |z: &mut zip::ZipWriter<std::fs::File>, name: &str, data: &[u8]| -> anyhow::Result<()> {
        z.start_file(name, opts)?;
        z.write_all(data)?;
        names.push(name.to_string());
        Ok(())
    };
    add(
        &mut z,
        "README.txt",
        b"Latticeway Client support bundle.\r\nContains: configuration (no secrets), enrollment summary, address resolution \
and an optional connection test.\r\nDoes NOT contain: the identity key, the passphrase or any files.\r\n",
    )?;
    add(
        &mut z,
        "system.json",
        serde_json::to_string_pretty(&json!({
            "product": "Latticeway Client", "version": VERSION, "os": std::env::consts::OS, "arch": std::env::consts::ARCH,
            "created_ms": zt_core::now_millis(), "config": config_path.display().to_string(),
            "retired_settings": cfg.retired_settings(),
        }))?
        .as_bytes(),
    )?;
    add(&mut z, "config/client.toml", cfg.to_toml()?.as_bytes())?;
    let gateway_peer = std::fs::read_to_string(cfg.resolve(&cfg.client.capsule_file))
        .ok()
        .and_then(|t| serde_json::from_str::<zt_common::enroll::Capsule>(&t).ok())
        .map(|c| c.server_identity.peer_id().to_string());
    let enrollment = capsule.map(|c| {
        json!({"gateway": c["server_name"], "address": c["server_addr"], "gateway_peer_id": gateway_peer,
               "device_peer_id": c["client_peer_id"], "services": c["services"], "issued_ms": c["issued_ms"],
               "expires_ms": c["expires_ms"], "expired": c["expires_ms"].as_u64().is_some_and(|e| e < zt_core::now_millis())})
    });
    add(
        &mut z,
        "enrollment.json",
        serde_json::to_string_pretty(&json!({"capsule": enrollment, "dial": address, "resolved": resolved}))?.as_bytes(),
    )?;
    add(
        &mut z,
        "connection-test.json",
        serde_json::to_string_pretty(&connection)?.as_bytes(),
    )?;
    z.finish()?;
    Ok(names)
}

/// Rewrites client.toml in the current format (retired settings dropped);
/// keeps the original as `client.toml.<timestamp>.bak`.
pub fn migrate_config(path: &Path) -> anyhow::Result<(Vec<&'static str>, PathBuf)> {
    let cfg = ClientConfig::load(path)?;
    let retired = cfg.retired_settings();
    let mut bak = path.as_os_str().to_os_string();
    bak.push(format!(".{}.bak", zt_core::now_millis() / 1000));
    let bak = PathBuf::from(bak);
    std::fs::copy(path, &bak)?;
    zt_core::identity::write_atomic(path, cfg.to_toml()?.as_bytes())?;
    ClientConfig::load(path).context("the migrated configuration does not load; the original is kept")?;
    Ok((retired, bak))
}
