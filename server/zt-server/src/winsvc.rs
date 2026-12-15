//! Windows service integration.
//!
//! `lwgateway service install` registers the gateway with the Service Control
//! Manager (automatic start, restart on failure) and seals the identity
//! passphrase with DPAPI so the service starts unattended. The service runs
//! `lwgateway service-run --config <path>`, logs to `gateway.log` next to the
//! configuration, and stops cleanly on Stop or system shutdown.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::Context;
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

pub const SERVICE_NAME: &str = "LatticewayGateway";
pub const DISPLAY_NAME: &str = "Latticeway Gateway";
const DESCRIPTION: &str = "Post-quantum zero-trust QUIC gateway (SGCP, ZTSL, ZTOP, ZTOP Direct, VoQUIC).";

static CONFIG: OnceLock<PathBuf> = OnceLock::new();

fn manager(access: ServiceManagerAccess) -> anyhow::Result<ServiceManager> {
    ServiceManager::local_computer(None::<&str>, access).context("opening the Service Control Manager (run as Administrator)")
}

/// Fails early, before any secret is written, if this process may not
/// create services (it must run as Administrator).
pub fn ensure_can_install() -> anyhow::Result<()> {
    manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE).map(|_| ())
}

/// Registers the service. `account` is `None` for LocalSystem, or a
/// (name, password) pair; virtual accounts such as `NT SERVICE\LatticewayGateway`
/// take no password.
pub fn install(config: &Path, account: Option<(String, Option<String>)>) -> anyhow::Result<()> {
    let config = std::fs::canonicalize(config).with_context(|| format!("resolving {}", config.display()))?;
    let exe = std::env::current_exe()?;
    let (account_name, account_password) = match account {
        Some((n, p)) => (Some(OsString::from(n)), p.map(OsString::from)),
        None => (None, None),
    };
    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments: vec![OsString::from("service-run"), OsString::from("--config"), config.into_os_string()],
        dependencies: vec![],
        account_name,
        account_password,
    };
    let m = manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
    let svc = m
        .create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START)
        .context("creating the service (is it already installed?)")?;
    svc.set_description(DESCRIPTION)?;
    // Restart after 5 s, 30 s, then 2 min on failure; reset the count daily.
    svc.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(5),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(30),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(120),
            },
        ]),
    })?;
    Ok(())
}

pub fn uninstall() -> anyhow::Result<()> {
    let m = manager(ServiceManagerAccess::CONNECT)?;
    let svc = m.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
    )?;
    if svc.query_status()?.current_state != ServiceState::Stopped {
        let _ = svc.stop();
    }
    svc.delete()?;
    Ok(())
}

pub fn start() -> anyhow::Result<()> {
    let m = manager(ServiceManagerAccess::CONNECT)?;
    let svc = m.open_service(SERVICE_NAME, ServiceAccess::START)?;
    svc.start::<&str>(&[]).context("starting the service")?;
    Ok(())
}

pub fn stop() -> anyhow::Result<()> {
    let m = manager(ServiceManagerAccess::CONNECT)?;
    let svc = m.open_service(SERVICE_NAME, ServiceAccess::STOP)?;
    svc.stop().context("stopping the service")?;
    Ok(())
}

/// "not installed", "stopped", "starting", "running", "stopping" or "paused".
pub fn state() -> String {
    let Ok(m) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) else {
        return "unknown".into();
    };
    let Ok(svc) = m.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) else {
        return "not installed".into();
    };
    match svc.query_status().map(|s| s.current_state) {
        Ok(ServiceState::Stopped) => "stopped",
        Ok(ServiceState::StartPending) => "starting",
        Ok(ServiceState::StopPending) => "stopping",
        Ok(ServiceState::Running) => "running",
        Ok(_) => "paused",
        Err(_) => "unknown",
    }
    .into()
}

/// Entry point used when the SCM launches `lwgateway service-run`.
pub fn run_dispatcher(config: PathBuf) -> anyhow::Result<()> {
    let _ = CONFIG.set(config);
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).context("this command is only run by the Windows Service Control Manager")?;
    Ok(())
}

define_windows_service!(ffi_service_main, service_main);

fn service_main(_args: Vec<OsString>) {
    let Some(config) = CONFIG.get().cloned() else { return };
    // Log to the rotating gateway log configured in [ops] (gateway.log by default).
    match zt_core::config::ServerConfig::load(&config) {
        Ok(cfg) => {
            let filter = std::env::var("ZT_LOG").unwrap_or_else(|_| "info".into());
            let _ = crate::ops::init_logging(&cfg, &filter, false, false);
        }
        Err(_) => {
            let log_path = config
                .parent()
                .map(|p| p.join("gateway.log"))
                .unwrap_or_else(|| PathBuf::from("gateway.log"));
            if let Ok(file) = std::fs::OpenOptions::new().create(true).append(true).open(&log_path) {
                let _ = tracing_subscriber::fmt()
                    .with_ansi(false)
                    .with_writer(std::sync::Mutex::new(file))
                    .try_init();
            }
        }
    }
    if let Err(e) = run_service(config) {
        tracing::error!("gateway service failed: {e:#}");
    }
}

fn run_service(config: PathBuf) -> anyhow::Result<()> {
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let handler = move |ev| match ev {
        ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
            let _ = stop_tx.send(true);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let status = service_control_handler::register(SERVICE_NAME, handler)?;
    let set = |state: ServiceState, code: u32, wait: Duration| {
        let accept = if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        };
        let _ = status.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: 0,
            wait_hint: wait,
            process_id: None,
        });
    };
    set(ServiceState::StartPending, 0, Duration::from_secs(30));

    let result = (|| -> anyhow::Result<()> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("lwgateway")
            .build()?;
        rt.block_on(async {
            let cfg = zt_core::config::ServerConfig::load(&config)?;
            let id = crate::secrets::load_gateway_identity(&cfg)?;
            let server = crate::server::Server::bind(cfg, id)?;
            set(ServiceState::Running, 0, Duration::default());
            server.run(stop_rx).await
        })
    })();
    match &result {
        Ok(()) => set(ServiceState::Stopped, 0, Duration::default()),
        Err(_) => set(ServiceState::Stopped, 1, Duration::default()),
    }
    result
}
