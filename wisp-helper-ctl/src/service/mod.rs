#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
pub(crate) use self::linux::{default_log_path, install, name, probe, uninstall};
#[cfg(target_os = "macos")]
pub(crate) use self::macos::{default_log_path, install, name, probe, uninstall};
#[cfg(target_os = "windows")]
pub(crate) use self::windows::{default_log_path, install, name, probe, uninstall};
