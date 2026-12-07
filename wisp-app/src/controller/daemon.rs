use std::sync::{Arc, Mutex};

use anyhow::{Result, anyhow};
use wisp_helper_ctl::DaemonStatus;

use crate::controller::AppKernel;
use crate::ui::menu::DaemonController;

/// Daemon deployment domain controller implementing [`DaemonController`] against [`AppKernel`]
pub struct AppDaemonController {
    kernel: Arc<Mutex<AppKernel>>,
}

impl AppDaemonController {
    /// Creates a daemon deployment controller backed by `kernel`
    pub const fn new(kernel: Arc<Mutex<AppKernel>>) -> Self {
        Self { kernel }
    }
}

impl DaemonController for AppDaemonController {
    fn service_name(&self) -> &'static str {
        self.kernel.lock().map_or("wisp-helper", |k| k.daemon().service_name())
    }

    fn status(&self) -> DaemonStatus {
        self.kernel.lock().map_or(DaemonStatus::NotInstalled, |k| k.daemon().status(k.tunnel().client()))
    }

    fn install(&mut self) -> Result<()> {
        let guard = self.kernel.lock().map_err(|_| anyhow!("application state lock poisoned"))?;
        log::info!("installing or updating helper daemon");
        guard
            .daemon()
            .install(guard.tunnel().client())
            .inspect(|()| log::info!("helper daemon installed and ready"))
            .inspect_err(|e| log::error!("failed to install helper daemon: {e:#}"))
    }

    fn uninstall(&mut self) -> Result<()> {
        let guard = self.kernel.lock().map_err(|_| anyhow!("application state lock poisoned"))?;
        log::info!("uninstalling helper daemon");
        guard
            .daemon()
            .uninstall(guard.tunnel().client())
            .inspect(|()| log::info!("helper daemon uninstalled"))
            .inspect_err(|e| log::error!("failed to uninstall helper daemon: {e:#}"))
    }
}
