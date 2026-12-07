use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use anyhow::{Result, anyhow};
use wisp_helper_ctl::{SessionNotice, SessionStatus};

use crate::config::{AppSettings, TunnelProfile};
use crate::controller::AppKernel;
use crate::ui::menu::TunnelController;

/// Tunnel domain controller implementing [`TunnelController`] against [`AppKernel`]
pub struct AppTunnelController {
    kernel: Arc<Mutex<AppKernel>>,
}

impl AppTunnelController {
    /// Creates a tunnel domain controller backed by `kernel`
    pub const fn new(kernel: Arc<Mutex<AppKernel>>) -> Self {
        Self { kernel }
    }
}

impl TunnelController for AppTunnelController {
    fn launching_profiles(&self) -> BTreeSet<String> {
        self.kernel.lock().map_or_else(|_| BTreeSet::new(), |k| k.tunnel().launching_profiles())
    }

    fn active_sessions(&self) -> Vec<SessionStatus> {
        self.kernel.lock().map_or_else(|_| Vec::new(), |k| k.tunnel().active_sessions())
    }

    fn drain_session_notices(&self) -> Vec<SessionNotice> {
        self.kernel.lock().map_or_else(|_| Vec::new(), |k| k.tunnel().drain_session_notices())
    }

    fn settings(&self) -> AppSettings {
        self.kernel.lock().map_or_else(|_| AppSettings::default(), |k| k.settings())
    }

    fn profiles(&self) -> BTreeMap<String, TunnelProfile> {
        self.kernel.lock().map_or_else(|_| BTreeMap::new(), |k| k.profiles())
    }

    fn connect(&mut self, profile_name: &str) -> Result<()> {
        let mut guard = self.kernel.lock().map_err(|_| anyhow!("application state lock poisoned"))?;
        guard.connect_profile(profile_name)
    }

    fn disconnect(&mut self, profile_name: &str) -> Result<()> {
        let guard = self.kernel.lock().map_err(|_| anyhow!("application state lock poisoned"))?;
        guard.disconnect_profile(profile_name)
    }

    fn disconnect_all(&mut self) -> Result<()> {
        let guard = self.kernel.lock().map_err(|_| anyhow!("application state lock poisoned"))?;
        guard.disconnect_all()
    }
}
