use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};

use crate::model::{ServerStatus, SessionSpec, Snapshot, TrafficSpeed};
use crate::wire::{self, ControlCmd, ControlResponse, HelperInfo};

/// Synchronous control client for querying, installing, and commanding the privileged helper daemon
#[derive(Debug, Clone)]
pub struct Client {
    socket_path: PathBuf,
    log_path: PathBuf,
    bundled_helper: PathBuf,
    bundled_version: Option<String>,
    expected_plist: String,
    timeout: Duration,
    launching: Arc<AtomicBool>,
}

impl Client {
    /// Creates a control client and resolves the sibling `wisp-helper` version and expected LaunchDaemon plist
    pub fn new() -> Result<Self> {
        let log_path =
            env::var("HOME").map(|h| PathBuf::from(h).join("Library/Logs/Wisp/tunnel.log")).unwrap_or_else(|_| PathBuf::from("/tmp/wisp-tunnel.log"));
        let exe = env::current_exe().context("failed to resolve current application executable path")?;
        let bundled_helper = exe.with_file_name("wisp-helper");
        let bundled_version = Self::read_bundled_version(&bundled_helper).ok();
        let owner_uid = unsafe { libc::getuid() };
        let expected_plist = Self::render_plist(&log_path, owner_uid);

        Ok(Self {
            socket_path: PathBuf::from(wire::CONTROL_SOCKET),
            log_path,
            bundled_helper,
            bundled_version,
            expected_plist,
            timeout: Duration::from_millis(600),
            launching: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Returns whether an asynchronous session start request is currently in flight
    pub fn is_launching(&self) -> bool {
        self.launching.load(Ordering::Relaxed)
    }

    /// Returns the path of the helper daemon stdout/stderr log file
    pub fn server_log_path(&self) -> &Path {
        &self.log_path
    }

    /// Probes the installation and version synchronization status of the privileged helper server
    pub fn query_server_status(&self) -> ServerStatus {
        let bin_exists = Path::new(wire::HELPER_BIN).exists();
        let plist_exists = Path::new(wire::HELPER_PLIST).exists();
        if !bin_exists && !plist_exists {
            return ServerStatus::NotInstalled;
        }
        let Some(expected_version) = self.bundled_version.as_deref() else {
            return ServerStatus::Outdated;
        };
        if !bin_exists || !plist_exists {
            return ServerStatus::Outdated;
        }
        if fs::read_to_string(wire::HELPER_PLIST).ok().as_deref() != Some(self.expected_plist.as_str()) {
            return ServerStatus::Outdated;
        }
        if self.fetch_server_info().is_some_and(|info| info.version == expected_version) {
            ServerStatus::Ready
        } else {
            ServerStatus::Outdated
        }
    }

    /// Installs or upgrades the macOS `LaunchDaemon` helper binary and plist via administrator authorization, then waits for readiness
    pub fn install_server(&self) -> Result<()> {
        if !self.bundled_helper.exists() {
            return Err(anyhow!("bundled helper binary not found at {}", self.bundled_helper.display()));
        }
        let expected_version = Self::read_bundled_version(&self.bundled_helper)?;

        // Stop any active tunnel before replacing the helper binary so existing utun routes are torn down cleanly
        let _ = self.stop_session();

        // Pre-create the user log directory and empty log file under the current user so ownership stays user-accessible
        if let Some(log_dir) = self.log_path.parent() {
            fs::create_dir_all(log_dir).context("failed to create user log directory")?;
        }
        if !self.log_path.exists() {
            let _ = fs::write(&self.log_path, "");
        }

        let cmd = Self::build_install_command(&self.bundled_helper, &self.expected_plist);
        Self::run_admin_shell(&cmd)?;

        for _ in 0..40 {
            if self.socket_path.exists() && self.fetch_server_info().is_some_and(|info| info.version == expected_version) {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }

        Err(anyhow!("helper server startup timed out, check log file: {}", self.log_path.display()))
    }

    /// Stops any active session and removes the macOS `LaunchDaemon` plist, helper binary, and control socket
    pub fn uninstall_server(&self) -> Result<()> {
        let _ = self.stop_session();
        if !Path::new(wire::HELPER_PLIST).exists() && !Path::new(wire::HELPER_BIN).exists() {
            return Ok(());
        }
        let cmd = format!(
            "(launchctl bootout system/{} 2>/dev/null || true) && rm -f {} {} {}",
            wire::HELPER_LABEL,
            Self::shell_quote(wire::HELPER_PLIST),
            Self::shell_quote(wire::HELPER_BIN),
            Self::shell_quote(wire::CONTROL_SOCKET)
        );
        Self::run_admin_shell(&cmd)
    }

    /// Submits a tunnel session start request asynchronously; returns an error if the helper server is not [`ServerStatus::Ready`]
    pub fn start_session(&self, spec: SessionSpec) -> Result<()> {
        spec.validate()?;
        if self.query_server_status() != ServerStatus::Ready {
            return Err(anyhow!("helper server is not installed or outdated"));
        }
        if self.launching.swap(true, Ordering::SeqCst) {
            return Ok(());
        }

        let client = self.clone();
        std::thread::spawn(move || {
            if let Err(e) = client.send_command(&ControlCmd::Start(Box::new(spec))).and_then(ControlResponse::into_result) {
                log::warn!("failed to start tunnel session: {e:#}");
            }
            client.launching.store(false, Ordering::SeqCst);
        });
        Ok(())
    }

    /// Stops the active tunnel session while leaving the helper daemon running in standby
    pub fn stop_session(&self) -> Result<()> {
        self.send_command(&ControlCmd::Stop)?.into_result()
    }

    /// Fetches the active tunnel session snapshot, returning `None` when idle or when the helper is unavailable
    pub fn fetch_session_snapshot(&self) -> Option<Snapshot> {
        if !self.socket_path.exists() {
            return None;
        }
        match self.send_command(&ControlCmd::QueryStatus).ok()? {
            ControlResponse::Status(snap) => snap,
            _ => None,
        }
    }

    /// Fetches the current upload/download speed of the active tunnel session, returning `None` when idle
    pub fn fetch_session_speed(&self) -> Option<TrafficSpeed> {
        if !self.socket_path.exists() {
            return None;
        }
        match self.send_command(&ControlCmd::QuerySpeed).ok()? {
            ControlResponse::Speed(speed) => speed,
            _ => None,
        }
    }

    fn fetch_server_info(&self) -> Option<HelperInfo> {
        if !self.socket_path.exists() {
            return None;
        }
        match self.send_command(&ControlCmd::QueryInfo).ok()? {
            ControlResponse::Info(info) => Some(info),
            _ => None,
        }
    }

    fn read_bundled_version(helper_path: &Path) -> Result<String> {
        let output =
            Command::new(helper_path).arg("--version").output().with_context(|| format!("failed to execute bundled helper at {}", helper_path.display()))?;
        anyhow::ensure!(output.status.success(), "bundled helper --version exited with status {}", output.status);
        let stdout = String::from_utf8(output.stdout).context("helper --version output is not valid UTF-8")?;
        Self::parse_helper_version(&stdout)
    }

    fn parse_helper_version(stdout: &str) -> Result<String> {
        let trimmed = stdout.trim();
        let ver = trimmed.strip_prefix("wisp-helper ").map(str::trim).ok_or_else(|| anyhow!("unexpected helper version output: {trimmed}"))?;
        anyhow::ensure!(!ver.is_empty(), "empty helper version output");
        Ok(ver.to_string())
    }

    fn render_plist(log_path: &Path, owner_uid: u32) -> String {
        let log_file = Self::escape_xml(&log_path.to_string_lossy());
        let label = wire::HELPER_LABEL;
        let bin = wire::HELPER_BIN;
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{bin}</string>
        <string>--owner-uid</string>
        <string>{owner_uid}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{log_file}</string>
    <key>StandardErrorPath</key>
    <string>{log_file}</string>
</dict>
</plist>
"#
        )
    }

    fn escape_xml(input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        for ch in input.chars() {
            match ch {
                '&' => out.push_str("&amp;"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '"' => out.push_str("&quot;"),
                '\'' => out.push_str("&apos;"),
                _ => out.push(ch),
            }
        }
        out
    }

    fn shell_quote(arg: &str) -> String {
        let mut out = String::with_capacity(arg.len() + 2);
        out.push('\'');
        for ch in arg.chars() {
            if ch == '\'' {
                out.push_str("'\\''");
            } else {
                out.push(ch);
            }
        }
        out.push('\'');
        out
    }

    fn build_install_command(bundled_helper: &Path, plist: &str) -> String {
        let helper_src = Self::shell_quote(&bundled_helper.to_string_lossy());
        let helper_dst = Self::shell_quote(wire::HELPER_BIN);
        let plist_dst = Self::shell_quote(wire::HELPER_PLIST);
        let plist_tmp = Self::shell_quote(&format!("{}.tmp", wire::HELPER_PLIST));
        let plist_args = plist.lines().map(Self::shell_quote).collect::<Vec<_>>().join(" ");

        format!(
            "mkdir -p /Library/PrivilegedHelperTools /Library/LaunchDaemons && \
             install -o root -g wheel -m 755 {helper_src} {helper_dst} && \
             printf '%s\\n' {plist_args} > {plist_tmp} && \
             chown root:wheel {plist_tmp} && \
             chmod 644 {plist_tmp} && \
             mv -f {plist_tmp} {plist_dst} && \
             (launchctl bootout system/{label} 2>/dev/null || true) && \
             launchctl bootstrap system {plist_dst}",
            label = wire::HELPER_LABEL,
        )
    }

    fn send_command(&self, cmd: &ControlCmd) -> Result<ControlResponse> {
        let mut stream = UnixStream::connect(&self.socket_path).context("failed to connect to helper control socket")?;
        stream.set_read_timeout(Some(self.timeout)).context("failed to set socket read timeout")?;

        let payload = serde_json::to_string(cmd).context("failed to serialize control command")?;
        stream.write_all(format!("{payload}\n").as_bytes()).context("failed to write control command")?;

        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).context("failed to read control response")?;
        let resp: ControlResponse = serde_json::from_str(&line).context("failed to parse control response")?;
        Ok(resp)
    }

    fn run_admin_shell(cmd: &str) -> Result<()> {
        let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
        let script = format!("do shell script \"{escaped}\" with administrator privileges");
        let status = Command::new("osascript").arg("-e").arg(script).status().context("failed to invoke osascript for administrator privileges")?;
        anyhow::ensure!(status.success(), "administrator authorization failed or cancelled");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_helper_version() {
        assert_eq!(Client::parse_helper_version("wisp-helper 1.2.3\n").unwrap(), "1.2.3");
        assert_eq!(Client::parse_helper_version("wisp-helper 1.0.0").unwrap(), "1.0.0");
        assert!(Client::parse_helper_version("wisp 1.0.0").is_err());
        assert!(Client::parse_helper_version("wisp-helper   ").is_err());
        assert!(Client::parse_helper_version("").is_err());
    }

    #[test]
    fn test_shell_quote() {
        assert_eq!(Client::shell_quote("/Applications/Wisp.app"), "'/Applications/Wisp.app'");
        assert_eq!(Client::shell_quote("/Users/o'neil/Wisp.app"), "'/Users/o'\\''neil/Wisp.app'");
    }

    #[test]
    fn test_render_plist_and_install_command() {
        let plist = Client::render_plist(Path::new("/Users/a&b'c/Library/Logs/Wisp/tunnel.log"), 501);
        assert!(plist.contains("<string>--owner-uid</string>"));
        assert!(plist.contains("<string>501</string>"));
        assert!(plist.contains("/Users/a&amp;b&apos;c/Library/Logs/Wisp/tunnel.log"));

        let cmd = Client::build_install_command(Path::new("/Users/o'neil/Wisp.app/Contents/MacOS/wisp-helper"), &plist);
        assert!(!cmd.contains("/tmp/"));
        assert!(!cmd.contains('\n'));
        assert!(cmd.contains("'/Users/o'\\''neil/Wisp.app/Contents/MacOS/wisp-helper'"));
        assert!(cmd.contains("install -o root -g wheel -m 755"));
    }
}
