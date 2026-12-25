//! `lwclient`: the Latticeway client.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use zt_client::client::Client;
use zt_client::setup;
use zt_client::supervisor::Supervisor;

#[derive(Parser)]
#[command(
    name = "lwclient",
    version,
    about = "Latticeway client: secure file transfer and calls through a Latticeway gateway"
)]
struct Cli {
    #[arg(long, global = true, value_enum, default_value_t = LogFormat::Text)]
    log_format: LogFormat,
    #[arg(long, global = true, env = "ZT_LOG", default_value = "warn")]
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
enum QueueCmd {
    /// Run the bridge: keeps this device's queues in step with the gateway
    /// (reconnects by itself). Ctrl+C to stop.
    Run {
        #[arg(long, short)]
        config: PathBuf,
    },
    /// Queue a message for the gateway (c2s).
    Send {
        #[arg(long, short)]
        config: PathBuf,
        /// Application message type.
        #[arg(long = "type", default_value_t = 1)]
        msg_type: u16,
        /// Correlation id (default: the message's sequence number).
        #[arg(long)]
        correlation: Option<u64>,
        /// Message text (or use --file).
        text: Option<String>,
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Show messages delivered by the gateway (s2c).
    Tail {
        #[arg(long, short)]
        config: PathBuf,
        /// Named reader: resumes where it stopped.
        #[arg(long, default_value = "cli")]
        name: String,
        /// Keep waiting for new messages.
        #[arg(long)]
        follow: bool,
    },
    /// Journal positions and sizes.
    Status {
        #[arg(long, short)]
        config: PathBuf,
    },
}

#[derive(Subcommand)]
enum Cmd {
    /// Create this device's identity and an enrollment request for the administrator.
    Init {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        name: String,
        #[arg(long)]
        insecure_no_passphrase: bool,
        /// Where the device key lives: tpm (default) or software (labs and
        /// tests only; the default with --insecure-no-passphrase).
        #[arg(long)]
        device_key: Option<String>,
    },
    /// Enrol with the one-time key from your organisation's enrolment
    /// website (instead of exchanging request and capsule files).
    EnrolKey {
        #[arg(long, short)]
        config: PathBuf,
        /// The key, starting with ztenrol1:
        key: String,
    },
    /// Show this device's hardware key and whether it is usable.
    Device {
        #[arg(long, short)]
        config: PathBuf,
    },
    /// Show notices and messages (connects to collect new ones first).
    Messages {
        #[arg(long, short)]
        config: PathBuf,
        /// Seconds to wait for new items.
        #[arg(long, default_value_t = 3)]
        wait: u64,
        /// Mark everything shown as read (sends read receipts).
        #[arg(long)]
        read: bool,
    },
    /// Send an end-to-end encrypted message to a colleague.
    Message {
        #[arg(long, short)]
        config: PathBuf,
        /// Recipient name or peer id.
        #[arg(long)]
        to: String,
        text: String,
    },
    /// Confirm you have read a notice that asks for confirmation.
    Ack {
        #[arg(long, short)]
        config: PathBuf,
        /// Notice id (the first characters are enough).
        id: String,
    },
    /// Install the capsule issued by the administrator.
    Import {
        #[arg(long, short)]
        config: PathBuf,
        #[arg(long)]
        capsule: PathBuf,
    },
    /// Connect and measure round-trip time.
    Ping {
        #[arg(long, short)]
        config: PathBuf,
        #[arg(long, default_value_t = 4)]
        count: u32,
    },
    /// Send files to the gateway, or with --to to another enrolled device
    /// (ZTOP Direct: end-to-end encrypted, signed manifest and receipt).
    Send {
        #[arg(long, short)]
        config: PathBuf,
        /// Recipient device name or peer id (see `lwclient peers`).
        #[arg(long)]
        to: Option<String>,
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Receive files sent by other devices; asks before accepting each one.
    Receive {
        #[arg(long, short)]
        config: PathBuf,
        /// Folder to store files in (a subfolder per sender is created).
        #[arg(long, default_value = "received")]
        dir: PathBuf,
        /// Accept without asking.
        #[arg(long)]
        yes: bool,
        /// Only accept from these devices (names or peer ids, comma-separated).
        #[arg(long, value_delimiter = ',')]
        from: Vec<String>,
    },
    /// Collect a support bundle (zip) for IT: no keys, passphrase or files.
    SupportBundle {
        #[arg(long, short)]
        config: PathBuf,
        #[arg(long, short)]
        out: PathBuf,
    },
    /// Rewrite client.toml in the current format (after an upgrade); keeps a .bak copy.
    MigrateConfig {
        #[arg(long, short)]
        config: PathBuf,
    },
    /// Persistent application queues to and from systems behind the gateway.
    #[command(subcommand)]
    Queue(QueueCmd),
    /// List the devices you can send files to.
    Peers {
        #[arg(long, short)]
        config: PathBuf,
    },
    /// Join a VoQUIC room: end-to-end encrypted chat, private messages and
    /// voice calls with other enrolled devices (desktop or terminal).
    Call {
        #[arg(long, short)]
        config: PathBuf,
        /// Room code from a colleague (abcd1234.SECRET). Omit with --new.
        code: Option<String>,
        /// Create a new room and print its code.
        #[arg(long)]
        new: bool,
        /// Display name in the room (default: this device's name).
        #[arg(long)]
        name: Option<String>,
        /// Join the group call straight away.
        #[arg(long)]
        join_call: bool,
        /// Send a 440 Hz test tone instead of the microphone.
        #[arg(long)]
        tone: bool,
    },
}

fn init_logging(format: LogFormat, filter: &str) {
    let filter = tracing_subscriber::EnvFilter::try_new(filter).unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"));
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

async fn connect(config: &Path) -> anyhow::Result<Client> {
    let (cfg, id) = zt_client::load(config, None)?;
    Client::connect(cfg, id).await
}

type MessengerParts = (
    Client,
    std::sync::Arc<zt_client::messages::Messenger>,
    std::sync::Arc<zt_client::messages::Inbox>,
);

/// Connects and opens the messaging stream.
async fn messenger(config: &Path) -> anyhow::Result<MessengerParts> {
    let (cfg, id) = zt_client::load(config, None)?;
    let inbox = std::sync::Arc::new(zt_client::messages::Inbox::open(&cfg, &id)?);
    let c = Client::connect(cfg.clone(), id).await?;
    let (events, _) = tokio::sync::broadcast::channel(64);
    let m = zt_client::messages::Messenger::start(&c, &cfg, inbox.clone(), events).await?;
    Ok((c, m, inbox))
}

fn fmt_time(ms: u64) -> String {
    let secs = (ms / 1000) as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // civil-from-days (UTC)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", rem / 3600, rem % 3600 / 60)
}

async fn run(cli: Cli) -> anyhow::Result<()> {
    match cli.cmd {
        Cmd::Init {
            dir,
            name,
            insecure_no_passphrase,
            device_key,
        } => {
            let kind = device_key.unwrap_or_else(|| if insecure_no_passphrase { "software" } else { "tpm" }.into());
            let r = setup::init_client_opts(&dir, &name, insecure_no_passphrase, None, &kind)?;
            println!("Client identity created.");
            println!("  config:     {}", r.config_path.display());
            println!("  peer id:    {}", r.peer_id);
            if kind == "tpm" {
                println!("  device key: in this computer's TPM (cannot be copied)");
            } else {
                println!("  device key: software (lab mode; gateways accept it only when allowed)");
            }
            println!("Then either:");
            println!("  * enrol with the key from your organisation's enrolment website:");
            println!("      lwclient enrol-key --config {} ztenrol1:...", r.config_path.display());
            println!("  * or send this file to your gateway administrator and import the capsule you get back:");
            println!("      {}", r.request_path.display());
        }
        Cmd::EnrolKey { config, key } => {
            let cap = zt_client::portal::enrol_with_key(&config, &key).await?;
            println!("Enrolled with gateway {}.", cap.server_name);
            println!("  addresses:       {}", cap.addresses().join(", "));
            println!("  gateway peer id: {}", cap.server_identity.peer_id());
            println!(
                "  access:          {}",
                cap.services.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
            );
            println!("Next: lwclient ping --config {}", config.display());
        }
        Cmd::Device { config } => {
            let cfg = zt_core::config::ClientConfig::load(&config)?;
            match zt_client::device::recorded(&cfg) {
                None => println!("No device key: this profile was created before hardware binding. Create a new profile and enrol again."),
                Some(d) => {
                    println!(
                        "Device key: {}",
                        if d.is_hardware() {
                            "TPM 2.0 (non-exportable)"
                        } else {
                            "software (lab mode)"
                        }
                    );
                    println!("  fingerprint: {}", d.fingerprint());
                    let (_, id) = zt_client::load(&config, None)?;
                    match zt_client::device::load(&cfg, &id) {
                        Ok(k) => {
                            use zt_client::zt_common::device::DeviceSigner;
                            let sig = k.sign("self test", b"ok")?;
                            d.verify("self test", b"ok", &sig)?;
                            println!("  status:      usable on this computer (test signature verified)");
                        }
                        Err(e) => println!("  status:      NOT usable: {e:#}"),
                    }
                }
            }
            if let Err(e) = zt_client::device::tpm_status() {
                println!("TPM: {e}");
            }
        }
        Cmd::Messages { config, wait, read } => {
            let (c, m, inbox) = messenger(&config).await?;
            tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
            let items = inbox.list();
            if items.is_empty() {
                println!("No notices or messages.");
            }
            for i in &items {
                let when = fmt_time(i.at_ms);
                match i.kind.as_str() {
                    "notice" => {
                        let mark = if i.require_ack && !i.acknowledged {
                            "  [needs confirmation: lwclient ack]"
                        } else {
                            ""
                        };
                        println!(
                            "{} NOTICE {} from {} [{}]{}\n    {}\n    {}",
                            &i.id[..8],
                            when,
                            i.name,
                            i.severity,
                            mark,
                            i.title,
                            i.text.replace('\n', "\n    ")
                        );
                    }
                    "in" => println!(
                        "{} FROM {} {}{}\n    {}",
                        &i.id[..8],
                        i.name,
                        when,
                        if i.read { "" } else { "  (new)" },
                        i.text
                    ),
                    _ => println!("{} TO   {} {}  ({})\n    {}", &i.id[..8], i.name, when, i.status, i.text),
                }
                if read && !i.read {
                    m.mark_read(&i.id).await?;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            c.close().await;
        }
        Cmd::Message { config, to, text } => {
            let (c, m, _) = messenger(&config).await?;
            let people = m.directory().await?;
            let p = people
                .iter()
                .find(|p| p.peer == to || p.name.eq_ignore_ascii_case(&to))
                .ok_or_else(|| anyhow::anyhow!("{to} cannot receive messages (not enrolled for messages, or no such name)"))?;
            let item = m.send(&zt_client::zt_core::identity::PeerId::parse(&p.peer)?, &text).await?;
            println!(
                "Sent to {} ({}): end-to-end encrypted on this device, {}.",
                p.name,
                &item.id[..8],
                if p.online {
                    "they are online"
                } else {
                    "delivered when they connect"
                }
            );
            tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
            c.close().await;
        }
        Cmd::Ack { config, id } => {
            let (c, m, inbox) = messenger(&config).await?;
            tokio::time::sleep(std::time::Duration::from_millis(800)).await;
            let n = inbox
                .list()
                .into_iter()
                .find(|i| i.kind == "notice" && i.id.starts_with(id.trim()))
                .ok_or_else(|| anyhow::anyhow!("no notice {id}"))?;
            m.acknowledge(&n.id).await?;
            println!("Confirmed: {}", n.title);
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            c.close().await;
        }
        Cmd::Import { config, capsule } => {
            let cap = setup::import_capsule(&config, &capsule)?;
            println!("Capsule installed for gateway {} at {}.", cap.server_name, cap.server_addr);
            println!("  gateway peer id: {}", cap.server_identity.peer_id());
            println!(
                "Confirm this peer id with your administrator, then run: lwclient ping --config {}",
                config.display()
            );
        }
        Cmd::Ping { config, count } => {
            let c = connect(&config).await?;
            println!(
                "Connected to {} via {} ({}) with post-quantum session {}",
                c.capsule().server_name,
                c.dialled_address(),
                c.remote_address(),
                c.session().session_id_hex()
            );
            println!(
                "  device key: {}",
                match c.device_kind() {
                    "tpm" => "TPM, proven on this connection",
                    "software" => "software (lab mode), proven on this connection",
                    _ => "none (profile from before hardware binding)",
                }
            );
            for _ in 0..count.max(1) {
                let p = c.ping().await?;
                println!("  rtt {:>8.3} ms   trust {:>5.1}", p.rtt.as_secs_f64() * 1000.0, p.trust_score);
            }
            c.close().await;
        }
        Cmd::Send {
            config,
            to: Some(to),
            files,
        } => {
            let c = connect(&config).await?;
            let mut failed = 0;
            let tty = std::io::IsTerminal::is_terminal(&std::io::stderr());
            for f in &files {
                let name = f.display().to_string();
                let progress: Option<zt_client::direct::Progress> = if tty {
                    Some(std::sync::Arc::new(move |done: u64, total: u64| {
                        if let Some(pct) = done.saturating_mul(100).checked_div(total) {
                            eprint!("\r  {name}: {pct:>3}%");
                        }
                    }))
                } else {
                    None
                };
                eprint!("  {}: waiting for {to} to accept…", f.display());
                match zt_client::direct::send(&c, &to, f, progress).await {
                    Ok(r) if r.accepted => eprintln!(
                        "\r  {}: delivered to {} as {} ({} bytes, end-to-end encrypted, receipt signed by {})",
                        f.display(),
                        r.to_name,
                        r.stored_name,
                        r.bytes,
                        r.to_name
                    ),
                    Ok(r) => {
                        failed += 1;
                        eprintln!("\r  {}: refused by {}: {}", f.display(), r.to_name, r.message)
                    }
                    Err(e) => {
                        failed += 1;
                        eprintln!("\r  {}: not sent: {e:#}", f.display())
                    }
                }
            }
            c.close().await;
            if failed > 0 {
                anyhow::bail!("{failed} of {} files were not delivered", files.len());
            }
        }
        Cmd::SupportBundle { config, out } => {
            let names = zt_client::ops::support_bundle(&config, &out).await?;
            println!(
                "Support bundle written: {} ({} entries; no keys, passphrase or files).",
                out.display(),
                names.len()
            );
        }
        Cmd::Queue(q) => queue_cmd(q).await?,
        Cmd::MigrateConfig { config } => {
            let (retired, bak) = zt_client::ops::migrate_config(&config)?;
            if retired.is_empty() {
                println!("{} is already current (rewritten in the current format).", config.display());
            } else {
                println!("Removed retired settings: {}", retired.join(", "));
            }
            println!("The original is kept as {}.", bak.display());
        }
        Cmd::Peers { config } => {
            let c = connect(&config).await?;
            let list = zt_client::direct::directory(&c).await?;
            c.close().await;
            if list.is_empty() {
                println!("No other devices can receive files.");
                return Ok(());
            }
            println!("{:<44} {:<24} STATUS", "PEER ID", "NAME");
            for d in list {
                println!("{:<44} {:<24} {}", d.peer, d.name, if d.online { "online" } else { "offline" });
            }
        }
        Cmd::Receive { config, dir, yes, from } => {
            let (cfg, id) = zt_client::load(&config, None)?;
            let dir = std::path::absolute(&dir)?;
            std::fs::create_dir_all(&dir)?;
            let sup = Supervisor::start(cfg, id);
            let (sink, mut offers) = tokio::sync::mpsc::channel(16);
            sup.set_direct_sink(sink).await;
            println!(
                "Waiting for files from other devices; they are stored in {}. Ctrl-C to stop.",
                dir.display()
            );
            let mut stdin = tokio::io::AsyncBufReadExt::lines(tokio::io::BufReader::new(tokio::io::stdin()));
            loop {
                let o: zt_client::direct::IncomingOffer = tokio::select! {
                    o = offers.recv() => match o { Some(o) => o, None => break },
                    _ = tokio::signal::ctrl_c() => break,
                };
                let allowed = from.is_empty() || from.iter().any(|f| f.eq_ignore_ascii_case(&o.from_name) || *f == o.from_peer);
                if !allowed {
                    println!("Declined {} from {} (not in --from).", o.name, o.from_name);
                    o.decline("this device only accepts files from selected senders");
                    continue;
                }
                println!("{} ({}) wants to send you {} ({} bytes).", o.from_name, o.from_peer, o.name, o.size);
                let ok = yes
                    || {
                        print!("Accept? [y/N] ");
                        let _ = std::io::Write::flush(&mut std::io::stdout());
                        matches!(stdin.next_line().await, Ok(Some(l)) if l.trim().eq_ignore_ascii_case("y") || l.trim().eq_ignore_ascii_case("yes"))
                    };
                if !ok {
                    o.decline("declined by the recipient");
                    println!("Declined.");
                    continue;
                }
                let name = o.name.clone();
                match o.accept(dir.clone(), None).await {
                    Ok(Ok(r)) => match (&r.stored_path, &r.rejected) {
                        (Some(p), _) => println!(
                            "Received {} from {} -> {} (sha384 {}…, signature and Merkle root verified){}",
                            r.file_name,
                            r.from_name,
                            p.display(),
                            &r.sha384[..16],
                            if r.announced_mismatch {
                                " [WARNING: differs from what the sender announced]"
                            } else {
                                ""
                            }
                        ),
                        (None, Some(why)) => println!("Refused {name}: {why}"),
                        _ => {}
                    },
                    Ok(Err(e)) => println!("Transfer of {name} failed: {e:#}"),
                    Err(_) => println!("Transfer of {name} was abandoned"),
                }
            }
            sup.stop();
        }
        Cmd::Send { config, to: None, files } => {
            let c = connect(&config).await?;
            let mut failed = 0;
            let tty = std::io::IsTerminal::is_terminal(&std::io::stderr());
            for f in &files {
                let progress = |done: u64, total: u64| {
                    if let Some(pct) = done.saturating_mul(100).checked_div(total) {
                        eprint!("\r  {}: {:>3}%", f.display(), pct);
                    }
                };
                let progress: Option<&(dyn Fn(u64, u64) + Send + Sync)> = if tty { Some(&progress) } else { None };
                match c.send_file(f, progress).await {
                    Ok(r) if r.accepted => eprintln!(
                        "\r  {}: stored as {} ({} bytes, receipt verified)",
                        f.display(),
                        r.stored_name,
                        r.bytes
                    ),
                    Ok(r) => {
                        failed += 1;
                        eprintln!("\r  {}: rejected: {}", f.display(), r.message)
                    }
                    Err(e) => {
                        failed += 1;
                        eprintln!("\r  {}: failed: {e:#}", f.display())
                    }
                }
            }
            c.close().await;
            if failed > 0 {
                anyhow::bail!("{failed} of {} files were not delivered", files.len());
            }
        }
        Cmd::Call {
            config,
            code,
            new,
            name,
            join_call,
            tone,
        } => {
            let code = match (code, new) {
                (Some(c), false) => c,
                (None, true) => {
                    let c = zt_client::call::new_room_code();
                    println!("New room. Share this code with colleagues over a channel you trust:\n\n  {c}\n");
                    c
                }
                _ => anyhow::bail!("give a room code, or --new to create a room"),
            };
            let (cfg, id) = zt_client::load(&config, None)?;
            zt_client::call::run(
                cfg,
                id,
                zt_client::call::Options {
                    code,
                    name,
                    join_call,
                    tone,
                },
            )
            .await?;
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    init_logging(cli.log_format, &cli.log);
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("lwclient")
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

fn print_envelope(index: u64, data: &[u8]) {
    match zt_journal::envelope::Envelope::decode(data) {
        Some(e) => println!(
            "#{index} type={} correlation={} {}",
            e.meta.msg_type,
            e.meta.correlation_id,
            String::from_utf8_lossy(e.payload)
        ),
        None => println!("#{index} (not an envelope, {} bytes)", data.len()),
    }
}

async fn queue_cmd(cmd: QueueCmd) -> anyhow::Result<()> {
    use zt_core::config::ClientConfig;
    match cmd {
        QueueCmd::Run { config } => {
            let (cfg, id) = zt_client::load(&config, None)?;
            let bridge = zt_client::queue::Bridge::open(&cfg)?;
            let sup = Supervisor::start(cfg, id);
            let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
            let task = tokio::spawn(zt_client::queue::run_bridge(bridge.clone(), sup.clone(), stop_rx));
            println!("Queue bridge running. Ctrl+C to stop.");
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(10));
            loop {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => break,
                    _ = tick.tick() => println!("{}", bridge.snapshot()),
                }
            }
            let _ = stop_tx.send(true);
            let _ = task.await;
            sup.stop();
        }
        QueueCmd::Send {
            config,
            msg_type,
            correlation,
            text,
            file,
        } => {
            let cfg = ClientConfig::load(&config)?;
            let body = match (text, file) {
                (Some(t), None) => t.into_bytes(),
                (None, Some(f)) => std::fs::read(&f)?,
                _ => anyhow::bail!("give the message text, or --file"),
            };
            let mut p = zt_client::queue::Producer::open(&cfg)?;
            let corr = correlation.unwrap_or(p.next_index());
            let i = p.send(msg_type, corr, &body)?;
            p.flush()?;
            println!("queued as #{i} (correlation {corr}); `lwclient queue run` delivers it");
        }
        QueueCmd::Tail { config, name, follow } => {
            let cfg = ClientConfig::load(&config)?;
            let mut t = zt_client::queue::consumer(&cfg, &name)?;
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
                    break;
                }
                let mut t2 = t;
                t = tokio::task::spawn_blocking(move || {
                    t2.wait(std::time::Duration::from_millis(500));
                    t2
                })
                .await?;
            }
        }
        QueueCmd::Status { config } => {
            let cfg = ClientConfig::load(&config)?;
            let (c2s, s2c) = zt_client::queue::dirs(&cfg);
            for (name, d) in [("c2s (to the gateway)", c2s), ("s2c (from the gateway)", s2c)] {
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
