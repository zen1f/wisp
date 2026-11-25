use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, anyhow};
use wisp_helper_ctl::{Client, ServerStatus, SessionSpec, Snapshot, TrafficSpeed};

use crate::config::{AppConfig, Language, ProfileStore, WstunnelConfig};
use crate::views::{ConnectionHandler, LogKind, WireGuardHandler, WstunnelHandler};

/// Application controller coordinating [`ProfileStore`] and [`Client`] to fulfill view handler contracts without GUI dependencies
pub struct Controller {
    store: ProfileStore,
    active_cfg: AppConfig,
    client: Client,
}

impl Controller {
    /// Creates a controller bound to `store` and `client`
    pub fn new(store: ProfileStore, client: Client) -> Self {
        let active_cfg = store.load_active();
        Self { store, active_cfg, client }
    }

    fn truncate_log_file(path: &Path) -> Result<()> {
        if path.exists() {
            OpenOptions::new().write(true).truncate(true).open(path).with_context(|| format!("failed to truncate log file at {}", path.display()))?;
        }
        Ok(())
    }
}

impl ConnectionHandler for Controller {
    fn poll_server_status(&self) -> ServerStatus {
        self.client.query_server_status()
    }

    fn install_server(&mut self) -> Result<()> {
        log::info!("installing or updating helper server");
        match self.client.install_server() {
            Ok(()) => {
                log::info!("helper server installed and ready");
                Ok(())
            }
            Err(e) => {
                log::error!("failed to install helper server: {e:#}");
                Err(e)
            }
        }
    }

    fn uninstall_server(&mut self) -> Result<()> {
        log::info!("uninstalling helper server");
        match self.client.uninstall_server() {
            Ok(()) => {
                log::info!("helper server uninstalled");
                Ok(())
            }
            Err(e) => {
                log::error!("failed to uninstall helper server: {e:#}");
                Err(e)
            }
        }
    }

    fn poll_snapshot(&mut self) -> Option<Snapshot> {
        self.client.fetch_session_snapshot()
    }

    fn poll_speed(&self) -> Option<TrafficSpeed> {
        self.client.fetch_session_speed()
    }

    fn is_bar_speed_visible(&self) -> bool {
        self.active_cfg.show_speed_in_bar
    }

    fn toggle_bar_speed(&mut self, visible: bool) -> Result<()> {
        self.active_cfg.show_speed_in_bar = visible;
        self.store.save_active(&self.active_cfg)?;
        log::info!("updated menu bar speed visibility, visible={visible}");
        Ok(())
    }

    fn is_launching(&self) -> bool {
        self.client.is_launching()
    }

    fn connect(&mut self) -> Result<()> {
        self.active_cfg = self.store.load_active();
        log::info!("connecting tunnel, profile={}, wstunnel={}", self.active_cfg.wireguard.name, self.active_cfg.wstunnel.enabled);
        let spec = SessionSpec::try_from(&self.active_cfg).inspect_err(|e| log::warn!("tunnel configuration not ready: {e:#}"))?;
        self.client.start_session(spec).inspect_err(|e| log::warn!("failed to start tunnel session: {e:#}"))
    }

    fn disconnect(&mut self) -> Result<()> {
        log::info!("disconnecting tunnel");
        self.client.stop_session().inspect_err(|e| log::warn!("failed to stop tunnel session: {e:#}"))
    }

    fn read_active_config(&self) -> &AppConfig {
        &self.active_cfg
    }

    fn read_language(&self) -> Language {
        self.active_cfg.language
    }

    fn switch_language(&mut self, language: Language) -> Result<()> {
        self.active_cfg.language = language;
        self.store.save_active(&self.active_cfg)?;
        log::info!("switched UI language, language={language:?}");
        Ok(())
    }

    fn open_config_file(&self) -> Result<()> {
        Command::new("open")
            .arg("-t")
            .arg(self.store.active_path())
            .spawn()
            .context("failed to open config file with system editor")
            .inspect_err(|e| log::warn!("failed to open config file: {e:#}"))?;
        Ok(())
    }

    fn open_log(&self, kind: LogKind) -> Result<()> {
        let target = match kind {
            LogKind::Core => self.client.server_log_path().to_path_buf(),
            LogKind::App => crate::app_log_path(),
        };
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create log directory at {}", parent.display()))
                .inspect_err(|e| log::warn!("failed to prepare log directory, kind={kind:?}, err={e:#}"))?;
        }
        if !target.exists() {
            fs::write(&target, "")
                .with_context(|| format!("failed to initialize log file at {}", target.display()))
                .inspect_err(|e| log::warn!("failed to initialize log file, kind={kind:?}, err={e:#}"))?;
        }
        Command::new("open")
            .arg("-t")
            .arg(&target)
            .spawn()
            .context("failed to open log file with system editor")
            .inspect_err(|e| log::warn!("failed to open log file, kind={kind:?}, err={e:#}"))?;
        Ok(())
    }

    fn clear_logs(&self) -> Result<()> {
        // Truncate in place instead of unlinking so the running LaunchDaemon and app logger keep writing to the same inodes
        Self::truncate_log_file(self.client.server_log_path()).inspect_err(|e| log::warn!("failed to clear core log: {e:#}"))?;
        Self::truncate_log_file(&crate::app_log_path()).inspect_err(|e| log::warn!("failed to clear app log: {e:#}"))?;
        Ok(())
    }
}

impl WireGuardHandler for Controller {
    fn list_profiles(&self) -> (&str, &BTreeMap<String, AppConfig>) {
        (&self.active_cfg.wireguard.name, self.store.all())
    }

    fn import_profile(&mut self, path: &Path) -> Result<String> {
        match self.store.import_file(path, Some(self.active_cfg.wstunnel.clone())) {
            Ok(imported) => {
                log::info!("imported wireguard profile, name={}, source={}", imported.wireguard.name, path.display());
                Ok(imported.wireguard.name)
            }
            Err(e) => {
                log::warn!("failed to import wireguard profile, source={}, err={e:#}", path.display());
                Err(e)
            }
        }
    }

    fn apply_profile(&mut self, name: &str) -> Result<()> {
        let mut chosen = self
            .store
            .find(name)
            .cloned()
            .ok_or_else(|| anyhow!("profile not found: {name}"))
            .inspect_err(|e| log::warn!("failed to apply profile, name={name}, err={e:#}"))?;
        chosen.language = self.active_cfg.language;
        chosen.show_speed_in_bar = self.active_cfg.show_speed_in_bar;
        chosen.wstunnel = self.active_cfg.wstunnel.clone();
        self.store.save_active(&chosen).inspect_err(|e| log::warn!("failed to save active profile, name={name}, err={e:#}"))?;
        self.active_cfg = chosen;
        log::info!("applied wireguard profile, name={name}");

        if self.client.fetch_session_snapshot().is_some() {
            log::info!("reconnecting tunnel with applied profile, name={name}");
            let spec = SessionSpec::try_from(&self.active_cfg).inspect_err(|e| log::warn!("failed to validate applied profile, name={name}, err={e:#}"))?;
            self.client.start_session(spec).inspect_err(|e| log::warn!("failed to reconnect after profile change, name={name}, err={e:#}"))?;
        }
        Ok(())
    }
}

impl WstunnelHandler for Controller {
    fn read_wstunnel_config(&self) -> &WstunnelConfig {
        &self.active_cfg.wstunnel
    }

    fn toggle_wstunnel(&mut self, enabled: bool) -> Result<()> {
        self.active_cfg.wstunnel.enabled = enabled;
        self.store.save_active(&self.active_cfg).inspect_err(|e| log::warn!("failed to save wstunnel toggle, enabled={enabled}, err={e:#}"))?;
        log::info!("toggled wstunnel mode, enabled={enabled}");

        if self.client.fetch_session_snapshot().is_some() {
            log::info!("reconnecting tunnel after wstunnel toggle, enabled={enabled}");
            let spec = SessionSpec::try_from(&self.active_cfg).inspect_err(|e| log::warn!("failed to validate config after wstunnel toggle: {e:#}"))?;
            self.client.start_session(spec).inspect_err(|e| log::warn!("failed to reconnect after wstunnel toggle: {e:#}"))?;
        }
        Ok(())
    }

    fn save_wstunnel_config(&mut self, cfg: WstunnelConfig) -> Result<()> {
        self.active_cfg.wstunnel = cfg;
        self.store.save_active(&self.active_cfg).inspect_err(|e| log::warn!("failed to save wstunnel config: {e:#}"))?;
        log::info!("saved wstunnel config, server_url={}, tls_verify={}", self.active_cfg.wstunnel.server_url, self.active_cfg.wstunnel.tls_verify_certificate);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::os::unix::fs::MetadataExt;

    use super::*;

    #[test]
    fn test_truncate_log_file_preserves_inode() {
        let dir = env::temp_dir().join(format!("wisp-ctrl-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let missing = dir.join("missing.log");
        Controller::truncate_log_file(&missing).unwrap();
        assert!(!missing.exists());

        let log_file = dir.join("tunnel.log");
        fs::write(&log_file, "some core log lines\n").unwrap();
        let before_ino = fs::metadata(&log_file).unwrap().ino();

        Controller::truncate_log_file(&log_file).unwrap();
        let after_meta = fs::metadata(&log_file).unwrap();
        assert_eq!(after_meta.ino(), before_ino);
        assert_eq!(after_meta.len(), 0);

        let _ = fs::remove_dir_all(&dir);
    }
}
