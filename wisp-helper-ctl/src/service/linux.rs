use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};

use crate::daemon::InstalledState;
use crate::owner::OwnerPrincipal;

const SERVICE_NAME: &str = "wisp-helper";
const HELPER_BIN: &str = "/usr/local/libexec/wisp-helper";
const UNIT_PATH: &str = "/etc/systemd/system/wisp-helper.service";
const CONTROL_SOCKET: &str = "/run/wisp/wisp.sock";

pub(crate) fn name() -> &'static str {
    SERVICE_NAME
}

pub(crate) fn default_log_path() -> PathBuf {
    if let Ok(state_home) = env::var("XDG_STATE_HOME")
        && !state_home.trim().is_empty()
    {
        return PathBuf::from(state_home).join("wisp/tunnel.log");
    }

    env::var("HOME").map(|home| PathBuf::from(home).join(".local/state/wisp/tunnel.log")).unwrap_or_else(|_| env::temp_dir().join("wisp-tunnel.log"))
}

pub(crate) fn probe(log_path: &Path, owner: &OwnerPrincipal) -> InstalledState {
    let bin_exists = Path::new(HELPER_BIN).exists();
    let unit_exists = Path::new(UNIT_PATH).exists();
    if !bin_exists && !unit_exists {
        return InstalledState::Missing;
    }

    if !bin_exists || !unit_exists {
        return InstalledState::ConfigOutdated;
    }

    let expected_unit = render_unit(log_path, owner);
    if fs::read_to_string(UNIT_PATH).ok().as_deref() == Some(expected_unit.as_str()) {
        InstalledState::ConfigCurrent
    } else {
        InstalledState::ConfigOutdated
    }
}

pub(crate) fn install(helper_bin: &Path, log_path: &Path, owner: &OwnerPrincipal) -> Result<()> {
    let unit = render_unit(log_path, owner);
    let cmd = build_install_command(helper_bin, &unit);
    run_pkexec_shell(&cmd)
}

pub(crate) fn uninstall() -> Result<()> {
    let cmd = format!(
        "(systemctl disable --now {SERVICE_NAME} 2>/dev/null || true) && \
         rm -f {} {} {} && \
         systemctl daemon-reload",
        shell_quote(UNIT_PATH),
        shell_quote(HELPER_BIN),
        shell_quote(CONTROL_SOCKET)
    );
    run_pkexec_shell(&cmd)
}

fn render_unit(log_path: &Path, owner: &OwnerPrincipal) -> String {
    let owner_arg = owner.as_cli_arg();
    let log_arg = systemd_quote(&log_path.to_string_lossy());
    format!(
        "[Unit]\n\
         Description=Wisp Privileged Tunnel Helper\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         RuntimeDirectory=wisp\n\
         RuntimeDirectoryMode=0755\n\
         ExecStart={HELPER_BIN} --owner {owner_arg} --log-file {log_arg}\n\
         Restart=always\n\
         RestartSec=2\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    )
}

fn systemd_quote(value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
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

fn build_install_command(bundled_helper: &Path, unit: &str) -> String {
    let helper_src = shell_quote(&bundled_helper.to_string_lossy());
    let helper_dst = shell_quote(HELPER_BIN);
    let unit_dst = shell_quote(UNIT_PATH);
    let unit_stage = shell_quote(&format!("{UNIT_PATH}.new"));
    let unit_args = unit.lines().map(shell_quote).collect::<Vec<_>>().join(" ");

    format!(
        "mkdir -p /usr/local/libexec /etc/systemd/system && \
         install -o root -g root -m 755 {helper_src} {helper_dst} && \
         printf '%s\\n' {unit_args} > {unit_stage} && \
         chown root:root {unit_stage} && \
         chmod 644 {unit_stage} && \
         mv -f {unit_stage} {unit_dst} && \
         systemctl daemon-reload && \
         (systemctl reset-failed {SERVICE_NAME} 2>/dev/null || true) && \
         systemctl enable {SERVICE_NAME} && \
         systemctl restart {SERVICE_NAME}"
    )
}

fn run_pkexec_shell(cmd: &str) -> Result<()> {
    let output = Command::new("pkexec").args(["sh", "-c", cmd]).output().context("failed to invoke pkexec for administrator privileges")?;
    if output.status.success() {
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    let detail = stderr.trim();
    if detail.is_empty() {
        anyhow::bail!("administrator authorization failed or cancelled (exit status: {})", output.status);
    }
    anyhow::bail!("administrator command failed ({}): {detail}", output.status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_unit_and_install_command() {
        let owner = OwnerPrincipal::parse("1000").unwrap();
        let unit = render_unit(Path::new("/home/alice/.local/state/wisp/tunnel.log"), &owner);
        assert!(unit.contains("RuntimeDirectory=wisp"));
        assert!(unit.contains("RuntimeDirectoryMode=0755"));
        assert!(unit.contains("ExecStart=/usr/local/libexec/wisp-helper --owner 1000 --log-file \"/home/alice/.local/state/wisp/tunnel.log\""));

        let cmd = build_install_command(Path::new("/opt/wisp/wisp-helper"), &unit);
        assert!(!cmd.contains('\n'));
        assert!(cmd.contains("install -o root -g root -m 755"));
        assert!(cmd.contains("systemctl enable wisp-helper && systemctl restart wisp-helper"));
    }
}
