use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::{Result, anyhow};

use crate::controller::AppKernel;
use crate::ui::menu::{LogController, LogKind};

/// Log domain controller implementing [`LogController`] against [`AppKernel`]
pub struct AppLogController {
    kernel: Arc<Mutex<AppKernel>>,
}

impl AppLogController {
    /// Creates a log domain controller backed by `kernel`
    pub const fn new(kernel: Arc<Mutex<AppKernel>>) -> Self {
        Self { kernel }
    }
}

impl LogController for AppLogController {
    fn prepare_log(&self, kind: LogKind) -> Result<PathBuf> {
        let guard = self.kernel.lock().map_err(|_| anyhow!("application state lock poisoned"))?;
        guard.logs().prepare(kind).inspect_err(|e| log::warn!("failed to prepare log file, kind={kind:?}, err={e:#}"))
    }

    fn clear_logs(&mut self) -> Result<()> {
        let guard = self.kernel.lock().map_err(|_| anyhow!("application state lock poisoned"))?;
        guard.logs().clear_all().inspect_err(|e| log::warn!("failed to clear logs: {e:#}"))
    }
}
