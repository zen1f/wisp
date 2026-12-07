use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr;

use anyhow::{Context, Result, anyhow};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_SERVICE_DOES_NOT_EXIST, GetLastError, WAIT_OBJECT_0};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfigW, SC_MANAGER_CONNECT, SERVICE_QUERY_CONFIG,
};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

use crate::daemon::InstalledState;
use crate::owner::OwnerPrincipal;

const SERVICE_NAME: &str = "wisp-helper";

pub(crate) fn name() -> &'static str {
    SERVICE_NAME
}

pub(crate) fn default_log_path() -> PathBuf {
    env::var("ProgramData")
        .map(|dir| PathBuf::from(dir).join("Wisp").join("logs").join("tunnel.log"))
        .unwrap_or_else(|_| env::temp_dir().join("wisp-tunnel.log"))
}

pub(crate) fn probe(log_path: &Path, owner: &OwnerPrincipal) -> InstalledState {
    let bin_path = installed_binary_path();
    let bin_exists = bin_path.exists();
    let configured_bin_path = query_service_binary_path();

    if !bin_exists && configured_bin_path.is_none() {
        return InstalledState::Missing;
    }

    let Some(actual_cmd) = configured_bin_path else {
        return InstalledState::ConfigOutdated;
    };
    if !bin_exists {
        return InstalledState::ConfigOutdated;
    }

    let expected_cmd = build_service_bin_path(&bin_path, log_path, owner);
    if actual_cmd.eq_ignore_ascii_case(&expected_cmd) {
        InstalledState::ConfigCurrent
    } else {
        InstalledState::ConfigOutdated
    }
}

pub(crate) fn install(helper_bin: &Path, log_path: &Path, owner: &OwnerPrincipal) -> Result<()> {
    let target_dir = installed_dir();
    let target_bin = installed_binary_path();
    let bin_path_arg = build_service_bin_path(&target_bin, log_path, owner);
    let bundled_wintun = helper_bin.with_file_name("wintun.dll");

    let script = build_install_script(helper_bin, bundled_wintun.exists().then_some(bundled_wintun.as_path()), &target_dir, &target_bin, &bin_path_arg);
    run_elevated_powershell(&script)
}

pub(crate) fn uninstall() -> Result<()> {
    let target_bin = installed_binary_path();
    let target_wintun = target_bin.with_file_name("wintun.dll");
    let script = format!(
        "$ErrorActionPreference = 'Stop'\n\
         if (Get-Service -Name '{SERVICE_NAME}' -ErrorAction SilentlyContinue) {{\n\
             Stop-Service -Name '{SERVICE_NAME}' -Force -ErrorAction SilentlyContinue\n\
             & sc.exe delete '{SERVICE_NAME}' | Out-Null\n\
         }}\n\
         Remove-Item -LiteralPath '{}' -Force -ErrorAction SilentlyContinue\n\
         Remove-Item -LiteralPath '{}' -Force -ErrorAction SilentlyContinue\n",
        ps_escape(&target_bin.to_string_lossy()),
        ps_escape(&target_wintun.to_string_lossy()),
    );
    run_elevated_powershell(&script)
}

fn installed_dir() -> PathBuf {
    env::var("ProgramFiles").map(|dir| PathBuf::from(dir).join("Wisp")).unwrap_or_else(|_| PathBuf::from(r"C:\Program Files\Wisp"))
}

fn installed_binary_path() -> PathBuf {
    installed_dir().join("wisp-helper.exe")
}

fn build_service_bin_path(installed_binary: &Path, log_path: &Path, owner: &OwnerPrincipal) -> String {
    format!("\"{}\" --service --owner {} --log-file \"{}\"", installed_binary.to_string_lossy(), owner.as_cli_arg(), log_path.to_string_lossy())
}

fn ps_escape(input: &str) -> String {
    input.replace('\'', "''")
}

fn build_install_script(bundled_helper: &Path, bundled_wintun: Option<&Path>, target_dir: &Path, target_bin: &Path, bin_path_arg: &str) -> String {
    let copy_wintun = match bundled_wintun {
        Some(wintun) => format!(
            "Copy-Item -LiteralPath '{}' -Destination '{}' -Force\n",
            ps_escape(&wintun.to_string_lossy()),
            ps_escape(&target_dir.join("wintun.dll").to_string_lossy())
        ),
        None => String::new(),
    };

    format!(
        "$ErrorActionPreference = 'Stop'\n\
         New-Item -ItemType Directory -Path '{}' -Force | Out-Null\n\
         if (Get-Service -Name '{SERVICE_NAME}' -ErrorAction SilentlyContinue) {{\n\
             Stop-Service -Name '{SERVICE_NAME}' -Force -ErrorAction SilentlyContinue\n\
         }}\n\
         Copy-Item -LiteralPath '{}' -Destination '{}' -Force\n\
         {copy_wintun}\
         $binPath = '{}'\n\
         if (Get-Service -Name '{SERVICE_NAME}' -ErrorAction SilentlyContinue) {{\n\
             & sc.exe config '{SERVICE_NAME}' start= auto binPath= $binPath | Out-Null\n\
         }} else {{\n\
             & sc.exe create '{SERVICE_NAME}' start= auto binPath= $binPath DisplayName= 'Wisp Tunnel Helper' | Out-Null\n\
         }}\n\
         if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}\n\
         Start-Service -Name '{SERVICE_NAME}'\n",
        ps_escape(&target_dir.to_string_lossy()),
        ps_escape(&bundled_helper.to_string_lossy()),
        ps_escape(&target_bin.to_string_lossy()),
        ps_escape(bin_path_arg),
    )
}

fn query_service_binary_path() -> Option<String> {
    let scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return None;
    }

    let wide_name = encode_wide(SERVICE_NAME);
    let svc = unsafe { OpenServiceW(scm, wide_name.as_ptr(), SERVICE_QUERY_CONFIG) };
    if svc.is_null() {
        let _ = unsafe { GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST };
        unsafe { CloseServiceHandle(scm) };
        return None;
    }

    let result = (|| {
        let mut needed: u32 = 0;
        let _ = unsafe { QueryServiceConfigW(svc, ptr::null_mut(), 0, &mut needed) };
        if needed == 0 || unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }

        let mut buf = vec![0u8; needed as usize];
        let ok = unsafe { QueryServiceConfigW(svc, buf.as_mut_ptr().cast(), needed, &mut needed) };
        if ok == 0 {
            return None;
        }

        let cfg = unsafe { &*(buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>()) };
        if cfg.lpBinaryPathName.is_null() {
            return None;
        }
        unsafe {
            let mut len = 0usize;
            while *cfg.lpBinaryPathName.add(len) != 0 {
                len += 1;
            }
            Some(String::from_utf16_lossy(std::slice::from_raw_parts(cfg.lpBinaryPathName, len)))
        }
    })();

    unsafe {
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
    }
    result
}

fn run_elevated_powershell(script: &str) -> Result<()> {
    let script_path = env::temp_dir().join(format!("wisp-service-{}.ps1", std::process::id()));
    fs::write(&script_path, script).with_context(|| format!("failed to write temporary elevation script at {}", script_path.display()))?;

    let result = (|| {
        let verb = encode_wide("runas");
        let file = encode_wide("powershell.exe");
        let params = encode_wide(&format!("-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{}\"", script_path.to_string_lossy()));

        let mut exec = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS,
            hwnd: ptr::null_mut(),
            lpVerb: verb.as_ptr(),
            lpFile: file.as_ptr(),
            lpParameters: params.as_ptr(),
            lpDirectory: ptr::null(),
            nShow: SW_HIDE,
            hInstApp: ptr::null_mut(),
            lpIDList: ptr::null_mut(),
            lpClass: ptr::null(),
            hkeyClass: ptr::null_mut(),
            dwHotKey: 0,
            Anonymous: unsafe { std::mem::zeroed() },
            hProcess: ptr::null_mut(),
        };

        let ok = unsafe { ShellExecuteExW(&mut exec) };
        if ok == 0 {
            return Err(anyhow!("administrator authorization failed or cancelled, code={}", unsafe { GetLastError() }));
        }

        if exec.hProcess.is_null() {
            return Ok(());
        }

        let wait_status = unsafe { WaitForSingleObject(exec.hProcess, INFINITE) };
        let mut exit_code: u32 = 1;
        let got_code = unsafe { GetExitCodeProcess(exec.hProcess, &mut exit_code) };
        unsafe { CloseHandle(exec.hProcess) };

        anyhow::ensure!(wait_status == WAIT_OBJECT_0, "failed waiting for elevated service script");
        anyhow::ensure!(got_code != 0 && exit_code == 0, "elevated service command failed with exit code {exit_code}");
        Ok(())
    })();

    let _ = fs::remove_file(&script_path);
    result
}

fn encode_wide(input: &str) -> Vec<u16> {
    input.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_service_bin_path() {
        let owner = OwnerPrincipal::parse("S-1-5-21-100-200-300-1001").unwrap();
        let cmd = build_service_bin_path(Path::new(r"C:\Program Files\Wisp\wisp-helper.exe"), Path::new(r"C:\ProgramData\Wisp\logs\tunnel.log"), &owner);
        assert_eq!(
            cmd,
            r#""C:\Program Files\Wisp\wisp-helper.exe" --service --owner S-1-5-21-100-200-300-1001 --log-file "C:\ProgramData\Wisp\logs\tunnel.log""#
        );
    }
}
