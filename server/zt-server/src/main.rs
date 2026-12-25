//! `lwgateway`: the Latticeway gateway server.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Context;
use clap::{Parser, Subcommand, ValueEnum};
use tokio::sync::watch;
use zt_core::config::ServerConfig;
use zt_server::registry::Registry;
use zt_server::zt_common::enroll::Service;
use zt_server::{audit, secrets, server::Server, setup};

#[derive(Parser)]
#[command(name = "lwgateway", version, about = "Latticeway gateway: post-quantum zero-trust QUIC server")]
struct Cli {
    #[arg(long, global = true, value_enum, default_value_t = LogFormat::Text)]
    log_format: LogFormat,
    /// Log filter, for example "info" or "zt_server=debug" (also ZT_LOG).
    #[arg(long, global = true, env = "ZT_LOG", default_value = "info")]
    log: String,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum LogFormat {
    Text,
    Json,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new gateway: identity, TLS certificate, configuration.
    Init {
        #[arg(long)]
        dir: PathBuf,
        /// DNS-style gateway name, for example gw-1.example.internal.
        #[arg(long)]
        name: String,
        /// UDP address to listen on.
        #[arg(long)]
        listen: SocketAddr,
        /// host:port clients will dial over the internet (written into capsules).
        #[arg(long)]
        public_addr: String,
        /// Further host:port addresses inside the organisation (LAN), tried
        /// first by devices. Repeat or separate with commas.
        #[arg(long, value_delimiter = ',')]
        local_addr: Vec<String>,
        /// Store the identity key without a passphrase and accept software
        /// device keys (labs and development only).
        #[arg(long)]
        insecure_no_passphrase: bool,
    },
    /// Show or change the addresses written into new capsules.
    Addresses {
        #[arg(long, short)]
        config: PathBuf,
        /// Replace the LAN addresses (comma-separated; "" clears them).
        #[arg(long)]
        local: Option<String>,
        /// Replace the public (internet) address.
        #[arg(long)]
        public: Option<String>,
    },
    /// Send a signed notice to devices (all active devices, or --to).
    Notify {
        #[arg(long, short)]
        config: PathBuf,
        #[arg(long)]
        title: String,
        #[arg(long)]
        body: String,
        /// Device names or peer ids (comma-separated). Omit for every active device.
        #[arg(long, value_delimiter = ',')]
        to: Vec<String>,
        /// info, warning or critical.
        #[arg(long, default_value = "info")]
        severity: String,
        /// The user must confirm they have read it.
        #[arg(long)]
        require_ack: bool,
        /// Shown as the sender.
        #[arg(long, default_value = "IT department")]
        from: String,
    },
    /// Delivery state of notices and the user message queue.
    Messages {
        #[arg(long, short)]
        config: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// The enrolment website: sign-ups, approvals, certificate.
    #[command(subcommand)]
    Portal(PortalCmd),
    /// Run the gateway in the foreground.
    Run {
        #[arg(long, short)]
        config: PathBuf,
    },
    /// Show the running gateway's live status.
    Status {
        #[arg(long, short)]
        config: PathBuf,
    },
    /// Approve a client's enrollment request and issue its capsule.
    Approve {
        #[arg(long, short)]
        config: PathBuf,
        #[arg(long)]
        request: PathBuf,
        /// Comma-separated: ztop (files), voquic (calls), messages.
        #[arg(long, value_delimiter = ',', default_value = "ztop,messages")]
        services: Vec<String>,
        #[arg(long, short)]
        out: PathBuf,
    },
    /// Revoke a client; its sessions close immediately on their next request.
    Revoke {
        #[arg(long, short)]
        config: PathBuf,
        #[arg(long)]
        peer_id: String,
        #[arg(long, default_value = "revoked by administrator")]
        reason: String,
    },
    /// List enrolled clients.
    List {
        #[arg(long, short)]
        config: PathBuf,
    },
    /// Verify the audit logs' integrity chains.
    VerifyAudit {
        #[arg(long, short)]
        config: PathBuf,
    },
    /// Check configuration, keys and certificate without starting.
    Check {
        #[arg(long, short)]
        config: PathBuf,
    },
    /// Health check from the gateway's files: running, certificate, registry,
    /// audit chains, configuration. Exit code 0 = ok, 1 = warning, 2 = critical
    /// (for monitoring agents and scheduled tasks).
    Health {
        #[arg(long, short)]
        config: PathBuf,
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Write an encrypted backup of the gateway (keys, certificate, registry,
    /// audit logs, configuration). Passphrase from ZT_BACKUP_PASSPHRASE or prompted.
    Backup {
        #[arg(long, short)]
        config: PathBuf,
        #[arg(long, short)]
        out: PathBuf,
        /// Also include files received from devices (incoming folder).
        #[arg(long)]
        include_incoming: bool,
    },
    /// Restore a backup into a new, empty folder.
    Restore {
        /// The .lwbackup file.
        #[arg(long)]
        from: PathBuf,
        /// Folder to restore into (must be empty or not exist).
        #[arg(long)]
        dir: PathBuf,
    },
    /// Collect a support bundle (zip) with no keys, identities or audit contents.
    SupportBundle {
        #[arg(long, short)]
        config: PathBuf,
        #[arg(long, short)]
        out: PathBuf,
    },
    /// Rewrite server.toml in the current format (after an upgrade); keeps a .bak copy.
    MigrateConfig {
        #[arg(long, short)]
        config: PathBuf,
    },
    /// Persistent application queues: read device messages, answer them.
    #[command(subcommand)]
    Queue(QueueCmd),
    /// Subscribe to the gateway's Aeron event stream: print events, or a
    /// latency table per interval (builds with the "aeron" feature).
    AeronTail {
        /// Take channel, stream and driver directory from this server.toml.
        #[arg(long, short)]
        config: Option<PathBuf>,
        #[arg(long)]
        channel: Option<String>,
        #[arg(long)]
        stream_id: Option<i32>,
        /// Directory of a media driver already running on this host.
        #[arg(long)]
        aeron_dir: Option<PathBuf>,
        /// Start a private media driver from this aeronmd executable (on a
        /// host that has none, such as the SIEM collector).
        #[arg(long)]
        driver: Option<PathBuf>,
        /// Print latency per interval instead of events.
        #[arg(long)]
        latency: bool,
        /// Seconds per latency row.
        #[arg(long, default_value_t = 1)]
        interval: u64,
        /// Stop after this many events (0 = run until Ctrl+C).
        #[arg(long, default_value_t = 0)]
        count: u64,
        /// Append each latency row to this CSV file as well.
        #[arg(long)]
        csv: Option<PathBuf>,
        /// Busy-poll: lowest latency, uses one core.
        #[arg(long)]
        spin: bool,
    },
    /// Manage the Windows service.
    #[command(subcommand)]
    Service(ServiceCmd),
    /// Internal: entry point used by the Windows Service Control Manager.
    #[command(hide = true)]
    ServiceRun {
        #[arg(long)]
        config: PathBuf,
    },
}

#[derive(Subcommand)]
enum QueueCmd {
    /// Show messages from devices (c2s), as a named reader that resumes.
    Tail {
        #[arg(long, short)]
        config: PathBuf,
        #[arg(long, default_value = "cli")]
        name: String,
        #[arg(long)]
        follow: bool,
    },
    /// Queue a message for a device (s2c). Only one s2c writer at a time.
    Send {
        #[arg(long, short)]
        config: PathBuf,
        /// Device name or peer id.
        #[arg(long)]
        to: String,
        #[arg(long = "type", default_value_t = 1)]
        msg_type: u16,
        #[arg(long, default_value_t = 0)]
        correlation: u64,
        text: Option<String>,
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Reference backend: answer every device message with "re:" + it,
    /// same correlation id. Ctrl+C to stop.
    Echo {
        #[arg(long, short)]
        config: PathBuf,
        #[arg(long, default_value = "echo")]
        name: String,
    },
    /// Journal positions and sizes.
    Status {
        #[arg(long, short)]
        config: PathBuf,
    },
}

#[derive(Subcommand)]
enum PortalCmd {
    /// List sign-ups (newest first).
    List {
        #[arg(long, short)]
        config: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Approve a confirmed sign-up (id prefix or email); the person can then
    /// download the client and enrol one computer.
    Approve {
        #[arg(long, short)]
        config: PathBuf,
        id: String,
        /// Comma-separated; default from portal.default_services.
        #[arg(long, value_delimiter = ',')]
        services: Vec<String>,
    },
    /// Reject a sign-up.
    Reject {
        #[arg(long, short)]
        config: PathBuf,
        id: String,
        #[arg(long, default_value = "")]
        reason: String,
    },
    /// Create a self-signed portal certificate (labs; use a CA certificate in production).
    InitCert {
        #[arg(long, short)]
        config: PathBuf,
        /// DNS names and IP addresses people use to reach the portal (comma-separated).
        #[arg(long, value_delimiter = ',')]
        name: Vec<String>,
    },
    /// Remove unconfirmed and rejected sign-ups older than a week.
    Prune {
        #[arg(long, short)]
        config: PathBuf,
    },
}

#[derive(Subcommand)]
enum ServiceCmd {
    /// Install as an automatic-start Windows service and seal the passphrase.
    Install {
        #[arg(long, short)]
        config: PathBuf,
        /// Service account, for example "NT SERVICE\LatticewayGateway". Default: LocalSystem.
        #[arg(long)]
        account: Option<String>,
        /// Password for a domain or local account (not needed for virtual accounts).
        #[arg(long, env = "ZT_SERVICE_ACCOUNT_PASSWORD", hide_env_values = true)]
        account_password: Option<String>,
    },
    /// Stop and remove the Windows service.
    Uninstall,
    Start,
    Stop,
    Status,
    /// Seal the identity passphrase with DPAPI (done by install; use after a passphrase change).
    SealPassphrase {
        #[arg(long, short)]
        config: PathBuf,
    },
}

fn init_logging(format: LogFormat, filter: &str) {
    let filter = tracing_subscriber::EnvFilter::try_new(filter).unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let tty = std::io::IsTerminal::is_terminal(&std::io::stderr());
    let b = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .with_ansi(tty);
    match format {
        LogFormat::Text => b.init(),
        LogFormat::Json => b.json().init(),
    }
}

fn shutdown_signal() -> watch::Receiver<bool> {
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal handler");
            tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        let _ = tx.send(true);
    });
    rx
}

fn parse_services(v: &[String]) -> anyhow::Result<Vec<Service>> {
    let mut out = Vec::new();
    for s in v {
        let svc = Service::parse(s)?;
        if !out.contains(&svc) {
            out.push(svc);
        }
    }
    Ok(out)
}

/// Unlocks the identity to prove the passphrase is right, then seals it.
fn seal(config: &std::path::Path) -> anyhow::Result<()> {
    let cfg = ServerConfig::load(config)?;
    let pw =
        zt_server::zt_common::keys::passphrase(&cfg.security, Some("Gateway identity passphrase: "))?.context("no passphrase given")?;
    zt_server::zt_common::keys::load_identity_with(&cfg.resolve(&cfg.server.identity_file), &cfg.security, Some(&pw))?;
    let path = cfg.resolve(&cfg.server.passphrase_file);
    secrets::seal_passphrase(&path, &pw)?;
    println!("Passphrase sealed with DPAPI to {}", path.display());
    println!("Restrict this file to Administrators and the service account.");
    Ok(())
}

fn age(ms: u64) -> String {
    let s = zt_core::now_millis().saturating_sub(ms) / 1000;
    match s {
        0..=59 => format!("{s}s"),
        60..=3599 => format!("{}m", s / 60),
        _ => format!("{}h{:02}m", s / 3600, (s % 3600) / 60),
    }
}

fn backup_passphrase(confirm: bool) -> anyhow::Result<zeroize::Zeroizing<String>> {
    if let Ok(p) = std::env::var("ZT_BACKUP_PASSPHRASE") {
        return Ok(zeroize::Zeroizing::new(p));
    }
    let p = zeroize::Zeroizing::new(rpassword::prompt_password("Backup passphrase: ")?);
    if confirm {
        let again = zeroize::Zeroizing::new(rpassword::prompt_password("Repeat it: ")?);
        if *again != *p {
            anyhow::bail!("the passphrases do not match");
        }
    }
    Ok(p)
}

async fn portal_cmd(cmd: PortalCmd) -> anyhow::Result<()> {
    use zt_server::portal;
    match cmd {
        PortalCmd::List { config, json } => {
            let cfg = ServerConfig::load(&config)?;
            let list = portal::list(&cfg)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
                return Ok(());
            }
            if list.is_empty() {
                println!("No sign-ups.");
            }
            println!("{:<10} {:<22} {:<30} {:<14} {:>6}", "ID", "NAME", "EMAIL", "STATE", "AGE");
            for s in list {
                println!(
                    "{:<10} {:<22} {:<30} {:<14} {:>6}",
                    &s["id"].as_str().unwrap_or("")[..8],
                    s["name"].as_str().unwrap_or("").chars().take(22).collect::<String>(),
                    s["email"].as_str().unwrap_or("").chars().take(30).collect::<String>(),
                    s["state"].as_str().unwrap_or(""),
                    age(s["created_ms"].as_u64().unwrap_or(0))
                );
            }
        }
        PortalCmd::Approve { config, id, services } => {
            let cfg = ServerConfig::load(&config)?;
            let svcs = if services.is_empty() {
                cfg.portal.default_services.clone()
            } else {
                services
            };
            let (name, email) = portal::approve(&cfg, &id, &parse_services(&svcs)?, "administrator (CLI)").await?;
            println!(
                "Approved {name} <{email}> for {}. They can now download the client and enrol one computer for {} hours.",
                svcs.join(", "),
                cfg.portal.link_validity_hours
            );
        }
        PortalCmd::Reject { config, id, reason } => {
            let cfg = ServerConfig::load(&config)?;
            let (name, email) = portal::reject(&cfg, &id, &reason, "administrator (CLI)").await?;
            println!("Rejected {name} <{email}>.");
        }
        PortalCmd::InitCert { config, name } => {
            let cfg = ServerConfig::load(&config)?;
            let names = if name.is_empty() { vec![cfg.server.name.clone()] } else { name };
            let fp = portal::init_cert(&cfg, &names)?;
            println!("Self-signed portal certificate for {} written.", names.join(", "));
            println!("  SHA-256: {fp}");
            println!("Browsers will warn about it; for production put a certificate from your CA in portal.tls_cert / portal.tls_key.");
        }
        PortalCmd::Prune { config } => {
            let cfg = ServerConfig::load(&config)?;
            println!("Removed {} old sign-up(s).", portal::prune(&cfg)?);
        }
    }
    Ok(())
}

async fn run(cli: Cli) -> anyhow::Result<()> {
    let (log_format, log_filter) = (cli.log_format, cli.log.clone());
    match cli.cmd {
        Cmd::Init {
            dir,
            name,
            listen,
            public_addr,
            local_addr,
            insecure_no_passphrase,
        } => {
            let r = setup::init_server(&dir, &name, listen, &public_addr, insecure_no_passphrase)?;
            if !local_addr.is_empty() {
                setup::set_addresses(&r.config_path, Some(&local_addr), None)?;
            }
            println!("Gateway created.");
            println!("  config:          {}", r.config_path.display());
            println!("  peer id:         {}", r.peer_id);
            println!("  TLS fingerprint: {}", r.tls_fingerprint.unwrap_or_default());
            println!("Next: review the policy in server.toml ([ztop], [voquic]), then either");
            println!("  lwgateway run --config {}", r.config_path.display());
            println!(
                "  lwgateway service install --config {}   (as Administrator)",
                r.config_path.display()
            );
        }
        Cmd::Run { config } => {
            let cfg = ServerConfig::load(&config)?;
            let log = zt_server::ops::init_logging(&cfg, &log_filter, matches!(log_format, LogFormat::Json), true)?;
            tracing::info!(version = zt_server::ops::VERSION, log = %log.display(), "starting {}", zt_server::ops::PRODUCT);
            let id = secrets::load_gateway_identity(&cfg)?;
            Server::bind(cfg, id)?.run(shutdown_signal()).await?;
        }
        Cmd::Status { config } => {
            let cfg = ServerConfig::load(&config)?;
            let path = cfg.resolve(&cfg.server.status_file);
            let text =
                std::fs::read_to_string(&path).with_context(|| format!("no status at {}; is the gateway running?", path.display()))?;
            let v: serde_json::Value = serde_json::from_str(&text)?;
            let updated = v["updated_ms"].as_u64().unwrap_or(0);
            let live = v["state"] == "running" && zt_core::now_millis().saturating_sub(updated) < 10_000;
            println!(
                "{}  {}  ({})",
                v["name"].as_str().unwrap_or("?"),
                if live { "RUNNING" } else { "STOPPED" },
                v["listen"].as_str().unwrap_or("?")
            );
            if live {
                println!("  up {}, pid {}", age(v["started_ms"].as_u64().unwrap_or(0)), v["pid"]);
            }
            println!("  metrics: {}", v["metrics"]);
            let q = &v["voquic"];
            if q.is_object() {
                if q["enabled"] == false {
                    println!("  voquic: disabled");
                } else {
                    println!(
                        "  voquic: {} room(s), {} member(s) ({} online, {} in a call), {} voice packets relayed, {} file pipe(s) / {} bytes",
                        q["rooms"], q["members"], q["online"], q["in_call"], q["voice_datagrams"], q["file_pipes"], q["file_bytes"]
                    );
                }
            }
            let sessions = v["sessions"].as_array().cloned().unwrap_or_default();
            println!("  {} active session(s)", sessions.len());
            for s in sessions {
                println!(
                    "    {:<20} {:<22} trust {:>5.1}  {:<9} {}",
                    s["name"].as_str().unwrap_or(""),
                    s["remote"].as_str().unwrap_or(""),
                    s["trust"].as_f64().unwrap_or(0.0),
                    s["decision"].as_str().unwrap_or(""),
                    age(s["since_ms"].as_u64().unwrap_or(0))
                );
            }
            #[cfg(windows)]
            println!("  Windows service: {}", zt_server::winsvc::state());
        }
        Cmd::Approve {
            config,
            request,
            services,
            out,
        } => {
            let peer = setup::approve(&config, &request, &parse_services(&services)?, &out)?;
            println!("Approved {peer}. Give this capsule to the client: {}", out.display());
        }
        Cmd::Addresses { config, local, public } => {
            if local.is_some() || public.is_some() {
                let local: Option<Vec<String>> =
                    local.map(|l| l.split(',').map(|a| a.trim().to_string()).filter(|a| !a.is_empty()).collect());
                setup::set_addresses(&config, local.as_deref(), public.as_deref())?;
                println!("Saved. New capsules carry these addresses; devices enrolled earlier keep theirs until re-approved.");
            }
            let cfg = ServerConfig::load(&config)?;
            println!("Devices try, in order:");
            for a in cfg.all_addrs() {
                let kind = if a == cfg.server.public_addr { "internet" } else { "LAN" };
                println!("  {a:<32} {kind}");
            }
            println!("Listening on UDP {}", cfg.server.listen);
        }
        Cmd::Notify {
            config,
            title,
            body,
            to,
            severity,
            require_ack,
            from,
        } => {
            let cfg = ServerConfig::load(&config)?;
            let id = secrets::load_gateway_identity(&cfg)?;
            let (n, count) = zt_server::messages::create_notice(&cfg, &id, &from, &title, &body, &severity, require_ack, &to)?;
            println!(
                "Notice {} signed and queued for {count} device(s); the running gateway delivers it now to devices that are connected and to the others when they connect.",
                &n.id[..8]
            );
        }
        Cmd::Messages { config, json } => {
            let cfg = ServerConfig::load(&config)?;
            let v = zt_server::messages::status(&cfg)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&v)?);
                return Ok(());
            }
            println!(
                "User messages: {} waiting for delivery, {} sent in the last 24 h, {} device mailbox(es)",
                v["user_messages_waiting"], v["user_messages_24h"], v["mailboxes"]
            );
            for p in v["pending_import"].as_array().into_iter().flatten() {
                println!(
                    "  queued (gateway not running?): {} {}",
                    p["title"].as_str().unwrap_or(""),
                    p["severity"]
                );
            }
            println!(
                "{:<10} {:<9} {:<36} {:>9} {:>9} {:>6}",
                "NOTICE", "SEVERITY", "TITLE", "DELIVERED", "CONFIRMED", "AGE"
            );
            for n in v["notices"].as_array().into_iter().flatten() {
                let devs = n["devices"].as_u64().unwrap_or(0);
                let conf = if n["require_ack"] == true {
                    format!("{}/{devs}", n["acknowledged"])
                } else {
                    "-".into()
                };
                println!(
                    "{:<10} {:<9} {:<36} {:>9} {:>9} {:>6}",
                    &n["id"].as_str().unwrap_or("")[..8],
                    n["severity"].as_str().unwrap_or(""),
                    n["title"].as_str().unwrap_or("").chars().take(36).collect::<String>(),
                    format!("{}/{devs}", n["delivered"]),
                    conf,
                    age(n["created_ms"].as_u64().unwrap_or(0))
                );
            }
        }
        Cmd::Portal(cmd) => portal_cmd(cmd).await?,
        Cmd::Revoke { config, peer_id, reason } => {
            setup::revoke(&config, &peer_id, &reason)?;
            println!("Revoked {peer_id}.");
        }
        Cmd::List { config } => {
            let cfg = ServerConfig::load(&config)?;
            let reg = Registry::open(cfg.resolve(&cfg.server.registry_file))?;
            let now = zt_core::now_millis();
            println!("{:<44} {:<24} {:<10} {:<9} SERVICES", "PEER ID", "NAME", "STATUS", "DEVICE");
            for (id, e) in reg.list() {
                let status = if e.revoked {
                    "revoked"
                } else if e.expires_ms <= now {
                    "expired"
                } else {
                    "active"
                };
                let svcs: Vec<&str> = e.services.iter().map(|s| s.as_str()).collect();
                let dev = e.device.as_ref().map(|d| d.kind.as_str()).unwrap_or("none");
                println!("{:<44} {:<24} {:<10} {:<9} {}", id.to_string(), e.name, status, dev, svcs.join(","));
            }
        }
        Cmd::VerifyAudit { config } => {
            let cfg = ServerConfig::load(&config)?;
            let log = cfg.resolve(&cfg.server.audit_log);
            for p in [log.clone(), audit::admin_log_path(&log)] {
                if p.exists() {
                    let n = audit::verify(&p).with_context(|| format!("verifying {}", p.display()))?;
                    println!("{}: intact, {n} records verified.", p.display());
                }
            }
        }
        Cmd::Health { config, json } => {
            let cfg = ServerConfig::load(&config)?;
            let checks = zt_server::ops::health(&cfg);
            let worst = checks.iter().map(|c| c.level).max().unwrap_or(zt_server::ops::Level::Ok);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({"status": worst, "checks": checks}))?
                );
            } else {
                for c in &checks {
                    let tag = match c.level {
                        zt_server::ops::Level::Ok => "OK  ",
                        zt_server::ops::Level::Warning => "WARN",
                        zt_server::ops::Level::Critical => "CRIT",
                    };
                    println!("{tag}  {:<17} {}", c.name, c.detail);
                }
            }
            std::process::exit(worst as i32);
        }
        Cmd::Backup {
            config,
            out,
            include_incoming,
        } => {
            let pass = backup_passphrase(true)?;
            let r = tokio::task::spawn_blocking(move || zt_server::ops::backup(&config, &out, pass.as_bytes(), include_incoming)).await??;
            println!(
                "Backup written: {} ({} files, {} bytes before encryption).",
                r.path.display(),
                r.files,
                r.bytes
            );
            println!("Keep it and its passphrase apart. The Windows service passphrase is not included: after a restore,");
            println!("reinstall the service with `lwgateway service install` on the new machine.");
        }
        Cmd::Restore { from, dir } => {
            let pass = backup_passphrase(false)?;
            let r = tokio::task::spawn_blocking(move || zt_server::ops::restore(&from, &dir, pass.as_bytes())).await??;
            println!("Restored gateway {} ({} files) into {}.", r.gateway, r.files, r.dir.display());
            if let Some(p) = &r.peer_id {
                println!("  gateway peer id: {p}  (devices are pinned to it; it must match)");
            }
            println!("Next: `lwgateway check -c {}`, then start it.", r.dir.join("server.toml").display());
        }
        Cmd::SupportBundle { config, out } => {
            let names = zt_server::ops::support_bundle(&config, &out)?;
            println!(
                "Support bundle written: {} ({} entries; no keys, identities or audit contents).",
                out.display(),
                names.len()
            );
        }
        Cmd::MigrateConfig { config } => {
            let (retired, bak) = zt_server::ops::migrate_config(&config)?;
            if retired.is_empty() {
                println!("{} is already current (rewritten in the current format).", config.display());
            } else {
                println!("Removed retired settings: {}", retired.join(", "));
            }
            println!("The original is kept as {}.", bak.display());
        }
        Cmd::Check { config } => {
            let cfg = ServerConfig::load(&config)?;
            for r in cfg.retired_settings() {
                println!("note: ignoring retired setting {r}; run `lwgateway migrate-config` to remove it");
            }
            let id = secrets::load_gateway_identity(&cfg)?;
            zt_server::zt_common::tls::server_config(
                &cfg.resolve(&cfg.server.tls_cert),
                &cfg.resolve(&cfg.server.tls_key),
                cfg.security.require_pq_tls,
            )?;
            let log = cfg.resolve(&cfg.server.audit_log);
            for p in [log.clone(), audit::admin_log_path(&log)] {
                if p.exists() {
                    audit::verify(&p).with_context(|| format!("verifying {}", p.display()))?;
                }
            }
            zt_server::aeron_out::preflight(&cfg)?;
            println!("Configuration OK.");
            println!("  peer id:         {}", id.peer_id());
            println!("  TLS fingerprint: {}", setup::tls_fingerprint(&cfg)?);
            println!("  post-quantum TLS required: {}", cfg.security.require_pq_tls);
            if cfg.aeron.enabled {
                println!(
                    "  Aeron event stream: {} stream {} ({} driver, {})",
                    cfg.aeron.channel,
                    cfg.aeron.stream_id,
                    if cfg.aeron.managed_driver { "managed" } else { "external" },
                    cfg.aeron.idle
                );
            }
        }
        Cmd::AeronTail {
            config,
            channel,
            stream_id,
            aeron_dir,
            driver,
            latency,
            interval,
            count,
            csv,
            spin,
        } => {
            let mut o = match &config {
                Some(c) => zt_server::aeron_out::TailOptions::from_config(&ServerConfig::load(c)?)?,
                None => {
                    zt_server::aeron_out::TailOptions::from_config(&ServerConfig::template("gw", "127.0.0.1:7443".parse()?, "gw:7443"))?
                }
            };
            if config.is_none() {
                o.aeron_dir = None;
            }
            if let Some(c) = channel {
                o.channel = c;
            }
            if let Some(s) = stream_id {
                o.stream_id = s;
            }
            if aeron_dir.is_some() {
                o.aeron_dir = aeron_dir;
            }
            if driver.is_some() {
                o.aeron_dir = None;
            }
            o.driver = driver;
            o.latency = latency;
            o.interval = std::time::Duration::from_secs(interval.max(1));
            o.count = count;
            o.csv = csv;
            o.spin = spin;
            tokio::task::spawn_blocking(move || zt_server::aeron_out::tail(o)).await??;
        }
        Cmd::Queue(q) => {
            let cfg = ServerConfig::load(q_config(&q))?;
            tokio::task::spawn_blocking(move || queue_cmd(&cfg, q)).await??;
        }
        Cmd::Service(cmd) => service(cmd)?,
        Cmd::ServiceRun { config } => {
            #[cfg(windows)]
            zt_server::winsvc::run_dispatcher(config)?;
            #[cfg(not(windows))]
            anyhow::bail!("service-run is only used on Windows ({})", config.display());
        }
    }
    Ok(())
}

#[cfg(windows)]
fn service(cmd: ServiceCmd) -> anyhow::Result<()> {
    use zt_server::winsvc;
    match cmd {
        ServiceCmd::Install {
            config,
            account,
            account_password,
        } => {
            winsvc::ensure_can_install()?;
            seal(&config)?;
            winsvc::install(&config, account.map(|a| (a, account_password)))?;
            println!(
                "Installed service \"{}\" (automatic start, restart on failure).",
                winsvc::DISPLAY_NAME
            );
            println!("Start it with: lwgateway service start");
        }
        ServiceCmd::Uninstall => {
            winsvc::uninstall()?;
            println!("Service removed.");
        }
        ServiceCmd::Start => {
            winsvc::start()?;
            println!("Service starting.");
        }
        ServiceCmd::Stop => {
            winsvc::stop()?;
            println!("Service stopping.");
        }
        ServiceCmd::Status => println!("{}", winsvc::state()),
        ServiceCmd::SealPassphrase { config } => seal(&config)?,
    }
    Ok(())
}

#[cfg(not(windows))]
fn service(_cmd: ServiceCmd) -> anyhow::Result<()> {
    let _ = seal;
    anyhow::bail!("Windows service management is only available on Windows; use systemd (see docs/OPERATIONS.md)")
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    // The service and `run` write the rotating gateway log; everything else logs to stderr.
    if !matches!(cli.cmd, Cmd::ServiceRun { .. } | Cmd::Run { .. }) {
        init_logging(cli.log_format, &cli.log);
    }
    if let Cmd::ServiceRun { config } = &cli.cmd {
        // The service dispatcher must run on the main thread, outside any runtime.
        #[cfg(windows)]
        return match zt_server::winsvc::run_dispatcher(config.clone()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e:#}");
                ExitCode::FAILURE
            }
        };
        #[cfg(not(windows))]
        let _ = config;
    }
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("lwgateway")
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: cannot start runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(run(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn q_config(q: &QueueCmd) -> &std::path::Path {
    match q {
        QueueCmd::Tail { config, .. } | QueueCmd::Send { config, .. } | QueueCmd::Echo { config, .. } | QueueCmd::Status { config } => {
            config
        }
    }
}

fn print_envelope(index: u64, data: &[u8]) {
    match zt_journal::envelope::Envelope::decode(data) {
        Some(e) => println!(
            "#{index} {} type={} correlation={} seq={} {}",
            e.peer,
            e.meta.msg_type,
            e.meta.correlation_id,
            e.meta.origin_index,
            String::from_utf8_lossy(e.payload)
        ),
        None => println!("#{index} (not an envelope, {} bytes)", data.len()),
    }
}

fn queue_cmd(cfg: &ServerConfig, cmd: QueueCmd) -> anyhow::Result<()> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use zt_server::queue::{c2s_reader, dirs, BackendWriter};
    match cmd {
        QueueCmd::Tail { name, follow, .. } => {
            let mut t = c2s_reader(cfg, &name)?;
            loop {
                let mut n = 0;
                while let Some(e) = t.read()? {
                    print_envelope(e.index, e.data);
                    n += 1;
                }
                t.commit();
                if !follow {
                    if n == 0 {
                        println!("(no new messages)");
                    }
                    return Ok(());
                }
                t.wait(Duration::from_millis(500));
            }
        }
        QueueCmd::Send {
            to,
            msg_type,
            correlation,
            text,
            file,
            ..
        } => {
            let body = match (text, file) {
                (Some(t), None) => t.into_bytes(),
                (None, Some(f)) => std::fs::read(&f)?,
                _ => anyhow::bail!("give the message text, or --file"),
            };
            let reg = Registry::open(cfg.resolve(&cfg.server.registry_file))?;
            let peer = reg
                .list()
                .into_iter()
                .find(|(id, e)| id.as_str() == to || e.name.eq_ignore_ascii_case(&to))
                .map(|(id, _)| id.to_string())
                .with_context(|| format!("no enrolled device named {to}"))?;
            let mut w = BackendWriter::open(cfg)?;
            let i = w.send(&peer, msg_type, correlation, &body)?;
            w.flush()?;
            println!("queued for {to} as s2c #{i}");
        }
        QueueCmd::Echo { name, .. } => {
            let stop = std::sync::Arc::new(AtomicBool::new(false));
            {
                let stop = stop.clone();
                std::thread::spawn(move || {
                    if let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() {
                        rt.block_on(async {
                            let _ = tokio::signal::ctrl_c().await;
                        });
                    }
                    stop.store(true, Ordering::Release);
                });
            }
            let mut t = c2s_reader(cfg, &name)?;
            let mut w = BackendWriter::open(cfg)?;
            println!("Answering device messages. Ctrl+C to stop.");
            let mut n = 0u64;
            let mut reply = Vec::new();
            while !stop.load(Ordering::Acquire) {
                match t.read()? {
                    Some(e) => {
                        if let Some(env) = zt_journal::envelope::Envelope::decode(e.data) {
                            reply.clear();
                            reply.extend_from_slice(b"re:");
                            reply.extend_from_slice(env.payload);
                            let peer = env.peer.to_owned();
                            w.send(&peer, env.meta.msg_type, env.meta.correlation_id, &reply)?;
                            n += 1;
                        }
                        t.commit();
                    }
                    None => t.wait(Duration::from_millis(200)),
                }
            }
            println!("answered {n} messages");
        }
        QueueCmd::Status { .. } => {
            let (c2s, s2c) = dirs(cfg);
            for (name, d) in [("c2s (from devices)", c2s), ("s2c (to devices)", s2c)] {
                match zt_journal::info(&d) {
                    Ok(i) => println!(
                        "{name}: next #{} (first kept #{}), {} segments, {:.1} MB",
                        i.next_index,
                        i.first_index,
                        i.segments,
                        i.bytes as f64 / 1e6
                    ),
                    Err(_) => println!("{name}: empty"),
                }
            }
        }
    }
    Ok(())
}
