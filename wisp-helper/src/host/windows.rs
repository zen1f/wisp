use std::ffi::OsString;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use tokio_util::sync::CancellationToken;
use windows_service::define_windows_service;
use windows_service::service::{ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle};
use windows_service::service_dispatcher;

use super::{BoxedTask, HostMode};

const SERVICE_NAME: &str = "wisp-helper";
const STOP_WAIT_HINT: Duration = Duration::from_secs(10);

type TaskFactory = Box<dyn FnOnce(CancellationToken) -> BoxedTask + Send>;

static SERVICE_TASK: Mutex<Option<TaskFactory>> = Mutex::new(None);

struct ServiceStatusReporter {
    handle: ServiceStatusHandle,
}

impl ServiceStatusReporter {
    fn new(handle: ServiceStatusHandle) -> Self {
        Self { handle }
    }

    fn report_running(&self) -> Result<()> {
        self.set_status(ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN, ServiceExitCode::Win32(0), Duration::default())
    }

    fn report_stop_pending(&self) -> Result<()> {
        self.set_status(ServiceState::StopPending, ServiceControlAccept::empty(), ServiceExitCode::Win32(0), STOP_WAIT_HINT)
    }

    fn report_stopped(&self, exit_code: ServiceExitCode) -> Result<()> {
        self.set_status(ServiceState::Stopped, ServiceControlAccept::empty(), exit_code, Duration::default())
    }

    fn set_status(&self, current_state: ServiceState, controls_accepted: ServiceControlAccept, exit_code: ServiceExitCode, wait_hint: Duration) -> Result<()> {
        self.handle
            .set_service_status(ServiceStatus {
                exit_code,
                wait_hint,
                current_state,
                controls_accepted,
                checkpoint: 0,
                process_id: None,
                service_type: ServiceType::OWN_PROCESS,
            })
            .context("failed to update Windows service status")
    }
}

/// Runs `task` in foreground mode (waiting on Ctrl+C) or under the Windows Service Control Manager
pub fn run<F>(mode: HostMode, task: F) -> Result<()>
where
    F: FnOnce(CancellationToken) -> BoxedTask + Send + 'static,
{
    match mode {
        HostMode::Foreground => run_foreground(task),
        HostMode::Service => run_service(Box::new(task)),
    }
}

fn run_foreground<F>(task: F) -> Result<()>
where
    F: FnOnce(CancellationToken) -> BoxedTask + Send + 'static,
{
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    rt.block_on(async move {
        let shutdown = CancellationToken::new();
        let signal_shutdown = shutdown.clone();
        tokio::spawn(async move {
            tokio::select! {
                res = tokio::signal::ctrl_c() => {
                    if let Err(err) = res {
                        log::warn!("failed to listen for Ctrl+C: {err}");
                        return;
                    }
                    log::info!("received Ctrl+C, shutting down helper server");
                }
                _ = signal_shutdown.cancelled() => return,
            }
            signal_shutdown.cancel();
        });

        let result = task(shutdown.clone()).await;
        shutdown.cancel();
        result
    })
}

fn run_service(task: TaskFactory) -> Result<()> {
    *SERVICE_TASK.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(task);
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).context("failed to start Windows service dispatcher")
}

define_windows_service!(ffi_service_main, service_main);

fn service_main(_arguments: Vec<OsString>) {
    if let Err(err) = run_service_inner() {
        log::error!("windows service exited with error: {err:#}");
    }
}

fn run_service_inner() -> Result<()> {
    let task = SERVICE_TASK.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).take().ok_or_else(|| anyhow!("windows service task missing"))?;

    let shutdown = CancellationToken::new();
    let reporter_slot: Arc<OnceLock<ServiceStatusReporter>> = Arc::new(OnceLock::new());

    let ctrl_shutdown = shutdown.clone();
    let ctrl_reporter = reporter_slot.clone();
    let handle = service_control_handler::register(SERVICE_NAME, move |control_event| match control_event {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            log::info!("received Windows SCM stop/shutdown control");
            if let Some(reporter) = ctrl_reporter.get() {
                let _ = reporter.report_stop_pending();
            }
            ctrl_shutdown.cancel();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })
    .context("failed to register Windows service control handler")?;

    let _ = reporter_slot.set(ServiceStatusReporter::new(handle));
    let reporter = reporter_slot.get().expect("service status reporter initialized");
    reporter.report_running()?;

    let run_result = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to build Tokio runtime")
        .and_then(|rt| rt.block_on(task(shutdown.clone())));

    let exit_code = match &run_result {
        Ok(()) => ServiceExitCode::Win32(0),
        Err(err) => {
            log::error!("helper server failed under Windows SCM: {err:#}");
            ServiceExitCode::ServiceSpecific(1)
        }
    };
    let _ = reporter.report_stopped(exit_code);
    run_result
}
