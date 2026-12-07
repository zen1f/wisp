use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};

use crate::daemon::InstalledState;
use crate::owner::OwnerPrincipal;

const SERVICE_NAME: &str = "io.github.zen1f.wisp.helper";
const HELPER_BIN: &str = "/Library/PrivilegedHelperTools/io.github.zen1f.wisp.helper";
const HELPER_PLIST: &str = "/Library/LaunchDaemons/io.github.zen1f.wisp.helper.plist";
const CONTROL_SOCKET: &str = "/var/run/wisp.sock";

pub(crate) fn name() -> &'static str {
    SERVICE_NAME
}

pub(crate) fn default_log_path() -> PathBuf {
    env::var("HOME").map(|home| PathBuf::from(home).join("Library/Logs/Wisp/tunnel.log")).unwrap_or_else(|_| env::temp_dir().join("wisp-tunnel.log"))
}

pub(crate) fn probe(log_path: &Path, owner: &OwnerPrincipal) -> InstalledState {
    let bin_exists = Path::new(HELPER_BIN).exists();
    let plist_exists = Path::new(HELPER_PLIST).exists();
    if !bin_exists && !plist_exists {
        return InstalledState::Missing;
    }

    if !bin_exists || !plist_exists {
        return InstalledState::ConfigOutdated;
    }

    let expected_plist = render_plist(log_path, owner);
    if fs::read_to_string(HELPER_PLIST).ok().as_deref() == Some(expected_plist.as_str()) {
        InstalledState::ConfigCurrent
    } else {
        InstalledState::ConfigOutdated
    }
}

pub(crate) fn install(helper_bin: &Path, log_path: &Path, owner: &OwnerPrincipal) -> Result<()> {
    let plist = render_plist(log_path, owner);
    let cmd = build_install_command(helper_bin, &plist);
    run_admin_shell(&cmd)
}

pub(crate) fn uninstall() -> Result<()> {
    let cmd = format!(
        "(launchctl bootout system/{SERVICE_NAME} 2>/dev/null || true) && rm -f {} {} {}",
        shell_quote(HELPER_PLIST),
        shell_quote(HELPER_BIN),
        shell_quote(CONTROL_SOCKET)
    );
    run_admin_shell(&cmd)
}

fn render_plist(log_path: &Path, owner: &OwnerPrincipal) -> String {
    let log_file = escape_xml(&log_path.to_string_lossy());
    let owner_arg = escape_xml(&owner.as_cli_arg());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{SERVICE_NAME}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{HELPER_BIN}</string>
        <string>--owner</string>
        <string>{owner_arg}</string>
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
    let helper_src = shell_quote(&bundled_helper.to_string_lossy());
    let helper_dst = shell_quote(HELPER_BIN);
    let plist_dst = shell_quote(HELPER_PLIST);
    let plist_stage = shell_quote(&format!("{HELPER_PLIST}.new"));
    let plist_args = plist.lines().map(shell_quote).collect::<Vec<_>>().join(" ");

    format!(
        "mkdir -p /Library/PrivilegedHelperTools /Library/LaunchDaemons && \
         install -o root -g wheel -m 755 {helper_src} {helper_dst} && \
         printf '%s\\n' {plist_args} > {plist_stage} && \
         chown root:wheel {plist_stage} && \
         chmod 644 {plist_stage} && \
         mv -f {plist_stage} {plist_dst} && \
         (launchctl bootout system/{SERVICE_NAME} 2>/dev/null || true) && \
         launchctl bootstrap system {plist_dst}"
    )
}

fn run_admin_shell(cmd: &str) -> Result<()> {
    let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
    let script = format!("do shell script \"{escaped}\" with administrator privileges");
    let status = Command::new("osascript").arg("-e").arg(script).status().context("failed to invoke osascript for administrator privileges")?;
    anyhow::ensure!(status.success(), "administrator authorization failed or cancelled");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_shell_quote() {
        assert_eq!(shell_quote("/Applications/Wisp.app"), "'/Applications/Wisp.app'");
        assert_eq!(shell_quote("/Users/o'neil/Wisp.app"), "'/Users/o'\\''neil/Wisp.app'");
    }

    #[test]
    fn test_render_plist_and_install_command() {
        let owner = OwnerPrincipal::parse("501").unwrap();
        let plist = render_plist(Path::new("/Users/a&b'c/Library/Logs/Wisp/tunnel.log"), &owner);
        assert!(plist.contains("<string>--owner</string>"));
        assert!(plist.contains("<string>501</string>"));
        assert!(plist.contains("/Users/a&amp;b&apos;c/Library/Logs/Wisp/tunnel.log"));

        let cmd = build_install_command(Path::new("/Users/o'neil/Wisp.app/Contents/MacOS/wisp-helper"), &plist);
        assert!(!cmd.contains("/tmp/"));
        assert!(!cmd.contains('\n'));
        assert!(cmd.contains("'/Users/o'\\''neil/Wisp.app/Contents/MacOS/wisp-helper'"));
        assert!(cmd.contains("install -o root -g wheel -m 755"));
    }
}
