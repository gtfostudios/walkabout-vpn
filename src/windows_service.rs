// Windows Service Control Manager (SCM) integration for `WalkaboutVPN`.
// Only compiled on `#[cfg(windows)]`; handles Stop/Shutdown events cleanly via shutdown channel.

use crate::api::ApiState;
use crate::config::Config;
use crate::server::run_daemon;
use crate::wireguard::RealWgBackend;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::watch;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
    ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

pub const SERVICE_NAME: &str = "WalkaboutVPN";

static SERVICE_CONFIG_PATH: OnceLock<PathBuf> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

/// Attempt to start as a Windows SCM service. Returns `Err` if invoked interactively outside SCM.
pub fn run_windows_service(config_path: PathBuf) -> Result<(), String> {
    let _ = SERVICE_CONFIG_PATH.set(config_path);
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .map_err(|e| format!("Windows SCM dispatcher failed: {}", e))
}

fn service_main(_args: Vec<OsString>) {
    let _ = run_service_inner();
}

fn run_service_inner() -> Result<(), String> {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let stop_tx = shutdown_tx.clone();

    let status_handle =
        service_control_handler::register(SERVICE_NAME, move |event| match event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = stop_tx.send(true);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        })
        .map_err(|e| format!("failed to register SCM handler: {}", e))?;

    let report = |state: ServiceState, exit_code: ServiceExitCode| {
        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code,
            checkpoint: 0,
            wait_hint: Duration::from_secs(5),
            process_id: None,
        });
    };

    report(ServiceState::StartPending, ServiceExitCode::Win32(0));

    let cfg_path = SERVICE_CONFIG_PATH
        .get()
        .cloned()
        .unwrap_or_else(crate::config::default_daemon_config_path);
    let config = match Config::load(&cfg_path) {
        Ok(c) => c,
        Err(e) => {
            report(ServiceState::Stopped, ServiceExitCode::ServiceSpecific(1));
            return Err(e);
        }
    };

    let state_dir = config.effective_state_dir(&cfg_path);
    let paused_path = config.paused_peers_path(&cfg_path);
    let backend = Arc::new(RealWgBackend::new(config.resolve_wg_bin(), state_dir));
    let api_state = match ApiState::new(config, backend, paused_path) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            report(ServiceState::Stopped, ServiceExitCode::ServiceSpecific(2));
            return Err(e);
        }
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build tokio runtime: {}", e))?;

    report(ServiceState::Running, ServiceExitCode::Win32(0));
    let result = rt.block_on(run_daemon(api_state, shutdown_tx, shutdown_rx));
    report(
        ServiceState::Stopped,
        if result.is_ok() {
            ServiceExitCode::Win32(0)
        } else {
            ServiceExitCode::ServiceSpecific(3)
        },
    );
    result
}
