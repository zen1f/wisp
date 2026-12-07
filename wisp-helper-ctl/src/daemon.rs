use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};

use crate::client::Client;
use crate::owner::OwnerPrincipal;
use crate::service;

const READY_POLL_ATTEMPTS: usize = 40;
const READY_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Host service installation state reported by platform probes
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InstalledState {
    Missing,
    ConfigOutdated,
    ConfigCurrent,
}

/// Installation and version synchronization status of the privileged helper daemon
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonStatus {
    /// Privileged helper binary and host service registration are not installed
    NotInstalled,
    /// Installed helper version or host service config does not match the bundled binary, or the daemon is unreachable
    Outdated,
    /// Privileged helper is installed, running, and matches the bundled version and service configuration
    Ready,
}

/// Host deployment controller for querying, installing, and uninstalling the privileged helper daemon
#[derive(Debug, Clone)]
pub struct Daemon {
    owner: OwnerPrincipal,
    log_path: PathBuf,

    bundled_binary: PathBuf,
    bundled_version: Option<String>,
}

impl Daemon {
    /// Creates a deployment controller resolving the sibling `wisp-helper` binary, owner principal, and log path
    pub fn new() -> Result<Self> {
        let owner = OwnerPrincipal::current()?;
        let log_path = service::default_log_path();
        let exe = env::current_exe().context("failed to resolve current application executable path")?;
        let binary_name = format!("wisp-helper{}", env::consts::EXE_SUFFIX);
        let bundled_binary = exe.with_file_name(binary_name);
        let bundled_version = Self::read_bundled_version(&bundled_binary).ok();

        Ok(Self {
            owner,
            log_path,
            bundled_binary,
            bundled_version,
        })
    }

    /// Returns the platform-specific background service identifier
    pub fn service_name(&self) -> &'static str {
        service::name()
    }

    /// Returns the path of the helper daemon log file
    pub fn log_path(&self) -> &Path {
        &self.log_path
    }

    /// Probes the installation and version synchronization status of the helper daemon
    pub fn status(&self, client: &Client) -> DaemonStatus {
        let installed = service::probe(&self.log_path, &self.owner);
        if installed != InstalledState::ConfigCurrent {
            return Self::resolve_status(installed, self.bundled_version.as_deref(), None);
        }

        let running = client.query_version();
        Self::resolve_status(installed, self.bundled_version.as_deref(), running.as_deref())
    }

    /// Installs or upgrades the host background service with administrator authorization, then waits for readiness
    pub fn install(&self, client: &Client) -> Result<()> {
        if !self.bundled_binary.exists() {
            return Err(anyhow!("bundled helper binary not found at {}", self.bundled_binary.display()));
        }
        let expected_version = Self::read_bundled_version(&self.bundled_binary)?;

        // Stop any active tunnel before replacing the helper binary so existing routes are torn down cleanly
        let _ = client.stop_all_sessions();

        // Pre-create the log directory and empty log file so user-level viewing and truncation keep working
        if let Some(log_dir) = self.log_path.parent() {
            fs::create_dir_all(log_dir).context("failed to create helper log directory")?;
        }
        if !self.log_path.exists() {
            let _ = fs::write(&self.log_path, "");
        }

        service::install(&self.bundled_binary, &self.log_path, &self.owner)?;

        for _ in 0..READY_POLL_ATTEMPTS {
            if client.is_reachable() && client.query_version().as_deref() == Some(expected_version.as_str()) {
                return Ok(());
            }
            std::thread::sleep(READY_POLL_INTERVAL);
        }

        Err(anyhow!("helper daemon startup timed out, check log file: {}", self.log_path.display()))
    }

    /// Stops any active session and removes the host background service registration and binary
    pub fn uninstall(&self, client: &Client) -> Result<()> {
        let _ = client.stop_all_sessions();
        if service::probe(&self.log_path, &self.owner) == InstalledState::Missing {
            return Ok(());
        }
        service::uninstall()
    }

    fn resolve_status(installed: InstalledState, bundled_version: Option<&str>, running_version: Option<&str>) -> DaemonStatus {
        match installed {
            InstalledState::Missing => DaemonStatus::NotInstalled,
            InstalledState::ConfigOutdated => DaemonStatus::Outdated,
            InstalledState::ConfigCurrent => {
                let Some(expected) = bundled_version else {
                    return DaemonStatus::Outdated;
                };
                if running_version == Some(expected) {
                    DaemonStatus::Ready
                } else {
                    DaemonStatus::Outdated
                }
            }
        }
    }

    fn read_bundled_version(binary_path: &Path) -> Result<String> {
        let output =
            Command::new(binary_path).arg("--version").output().with_context(|| format!("failed to execute bundled helper at {}", binary_path.display()))?;
        anyhow::ensure!(output.status.success(), "bundled helper --version exited with status {}", output.status);
        let stdout = String::from_utf8(output.stdout).context("helper --version output is not valid UTF-8")?;
        Self::parse_version_output(&stdout)
    }

    fn parse_version_output(stdout: &str) -> Result<String> {
        let trimmed = stdout.trim();
        let ver = trimmed.strip_prefix("wisp-helper ").map(str::trim).ok_or_else(|| anyhow!("unexpected helper version output: {trimmed}"))?;
        anyhow::ensure!(!ver.is_empty(), "empty helper version output");
        Ok(ver.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_version_output() {
        assert_eq!(Daemon::parse_version_output("wisp-helper 1.2.3\n").unwrap(), "1.2.3");
        assert_eq!(Daemon::parse_version_output("wisp-helper 1.0.0").unwrap(), "1.0.0");
        assert!(Daemon::parse_version_output("wisp 1.0.0").is_err());
        assert!(Daemon::parse_version_output("wisp-helper   ").is_err());
        assert!(Daemon::parse_version_output("").is_err());
    }

    #[test]
    fn test_resolve_status() {
        assert_eq!(Daemon::resolve_status(InstalledState::Missing, Some("1.0.0"), None), DaemonStatus::NotInstalled);
        assert_eq!(Daemon::resolve_status(InstalledState::ConfigOutdated, Some("1.0.0"), Some("1.0.0")), DaemonStatus::Outdated);
        assert_eq!(Daemon::resolve_status(InstalledState::ConfigCurrent, None, Some("1.0.0")), DaemonStatus::Outdated);
        assert_eq!(Daemon::resolve_status(InstalledState::ConfigCurrent, Some("1.0.0"), None), DaemonStatus::Outdated);
        assert_eq!(Daemon::resolve_status(InstalledState::ConfigCurrent, Some("1.0.0"), Some("0.9.0")), DaemonStatus::Outdated);
        assert_eq!(Daemon::resolve_status(InstalledState::ConfigCurrent, Some("1.0.0"), Some("1.0.0")), DaemonStatus::Ready);
    }
}
