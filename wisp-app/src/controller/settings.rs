use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};

use anyhow::{Result, anyhow};
use wisp_helper_ctl::{Client, ConnectionState, Daemon, DaemonStatus, SessionSpec};

use crate::config::{AppSettings, ImportConflictPolicy, ImportOutcome, TunnelProfile, WstunnelDraft};
use crate::storage::ProfileStore;
use crate::ui::settings_window::{ProfileCatalogController, SettingsController, TunnelActionOutcome};

/// Disk-backed settings controller used inside the `--settings` subprocess
pub struct FileSettingsController {
    store: Arc<Mutex<ProfileStore>>,
}

/// Disk-backed profile catalog and live-tunnel status controller used inside `--settings`
pub struct FileProfileCatalogController {
    store: Arc<Mutex<ProfileStore>>,
    client: Client,
    daemon: Daemon,

    outcome_tx: Sender<TunnelActionOutcome>,
    outcome_rx: Receiver<TunnelActionOutcome>,
}

impl FileSettingsController {
    /// Creates a settings controller backed by `store`
    pub const fn new(store: Arc<Mutex<ProfileStore>>) -> Self {
        Self { store }
    }
}

impl SettingsController for FileSettingsController {
    fn load_settings(&self) -> AppSettings {
        self.store.lock().map_or_else(|_| AppSettings::default(), |s| s.load_settings())
    }

    fn save_settings(&mut self, settings: &AppSettings) -> Result<()> {
        let guard = self.store.lock().map_err(|_| anyhow!("profile store lock poisoned"))?;
        guard.save_settings(settings)
    }

    fn config_dir(&self) -> PathBuf {
        self.store.lock().map_or_else(|_| PathBuf::new(), |s| s.config_dir())
    }
}

impl FileProfileCatalogController {
    /// Creates a profile catalog controller backed by `store`, helper `daemon`, and `client`
    pub fn new(store: Arc<Mutex<ProfileStore>>, daemon: Daemon, client: Client) -> Self {
        let (outcome_tx, outcome_rx) = mpsc::channel();
        Self {
            store,
            client,
            daemon,
            outcome_tx,
            outcome_rx,
        }
    }
}

impl ProfileCatalogController for FileProfileCatalogController {
    fn daemon_status(&self) -> DaemonStatus {
        self.daemon.status(&self.client)
    }

    fn list_profiles(&self) -> BTreeMap<String, TunnelProfile> {
        self.store.lock().map_or_else(|_| BTreeMap::new(), |s| s.all().clone())
    }

    fn active_profile_states(&self) -> BTreeMap<String, ConnectionState> {
        self.client.list_active_sessions().into_iter().map(|s| (s.profile_name, s.connection_state)).collect()
    }

    fn profile_path(&self, name: &str) -> Option<PathBuf> {
        self.store.lock().ok().and_then(|s| s.profile_path(name))
    }

    fn import_profile(&mut self, path: &Path, policy: ImportConflictPolicy) -> Result<ImportOutcome> {
        if policy == ImportConflictPolicy::Overwrite {
            let guard = self.store.lock().map_err(|_| anyhow!("profile store lock poisoned"))?;
            let stem = path.file_stem().and_then(|s| s.to_str()).map(|s| s.strip_suffix(".conf").unwrap_or(s)).unwrap_or("imported");
            if guard.find(stem).is_some() && self.active_profile_states().contains_key(stem) {
                return Err(anyhow!("cannot overwrite running tunnel '{stem}'; disconnect it first"));
            }
        }
        let mut guard = self.store.lock().map_err(|_| anyhow!("profile store lock poisoned"))?;
        guard.import_file(path, None, policy)
    }

    fn delete_profile(&mut self, name: &str) -> Result<()> {
        if self.active_profile_states().contains_key(name) {
            return Err(anyhow!("cannot delete running tunnel '{name}'; disconnect it first"));
        }
        let mut guard = self.store.lock().map_err(|_| anyhow!("profile store lock poisoned"))?;
        guard.delete_profile(name)
    }

    fn save_wstunnel(&mut self, name: &str, draft: &WstunnelDraft) -> Result<()> {
        let mut guard = self.store.lock().map_err(|_| anyhow!("profile store lock poisoned"))?;
        guard.save_profile_wstunnel(name, draft)
    }

    fn start_connect_profile(&mut self, name: &str, ws_draft: &WstunnelDraft) -> Result<()> {
        if self.daemon.status(&self.client) != DaemonStatus::Ready {
            return Err(anyhow!("helper daemon is not installed or outdated"));
        }

        let profile = {
            let guard = self.store.lock().map_err(|_| anyhow!("profile store lock poisoned"))?;
            let mut profile = guard.find(name).ok_or_else(|| anyhow!("profile not found: {name}"))?.clone();
            profile.apply_wstunnel_draft(ws_draft.clone())?;
            profile
        };
        let spec = SessionSpec::try_from(&profile)?;
        let client = self.client.clone();
        let tx = self.outcome_tx.clone();
        let profile_name = name.to_owned();
        std::thread::spawn(move || {
            let outcome = match client.start_session(spec) {
                Ok(()) => TunnelActionOutcome::Connected(profile_name),
                Err(err) => TunnelActionOutcome::Failed(format!("{profile_name}: {err:#}")),
            };
            let _ = tx.send(outcome);
        });
        Ok(())
    }

    fn start_disconnect_profile(&mut self, name: &str) {
        let client = self.client.clone();
        let tx = self.outcome_tx.clone();
        let profile_name = name.to_owned();
        std::thread::spawn(move || {
            let outcome = match client.stop_session(&profile_name) {
                Ok(()) => TunnelActionOutcome::Disconnected(profile_name),
                Err(err) => TunnelActionOutcome::Failed(format!("{profile_name}: {err:#}")),
            };
            let _ = tx.send(outcome);
        });
    }

    fn poll_action_outcome(&mut self) -> Option<TunnelActionOutcome> {
        self.outcome_rx.try_recv().ok()
    }
}
