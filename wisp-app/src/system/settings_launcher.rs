#[cfg(windows)]
use std::os::windows::process::CommandExt as _;
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
#[cfg(windows)]
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
use winit::event_loop::EventLoopProxy;

use crate::ui::menu::SettingsWindowOpener;
use crate::ui::{AppEvent, SettingsPage};

/// Exit code emitted by the `--settings` subprocess when changes are saved
pub const EXIT_CODE_SAVED: i32 = 0;
/// Exit code emitted by the `--settings` subprocess when closed without saving
pub const EXIT_CODE_CANCELLED: i32 = 2;

const CHILD_POLL_INTERVAL: Duration = Duration::from_millis(80);

/// Launches a single `--settings` child window and notifies the event loop when saved
pub struct SubprocessSettingsLauncher {
    child: Arc<Mutex<Option<(SettingsPage, Child)>>>,
    waker: EventLoopProxy<AppEvent>,
}

impl SubprocessSettingsLauncher {
    /// Creates a subprocess launcher bound to `waker`
    pub fn new(waker: EventLoopProxy<AppEvent>) -> Self {
        Self {
            waker,
            child: Arc::new(Mutex::new(None)),
        }
    }
}

impl SettingsWindowOpener for SubprocessSettingsLauncher {
    fn open_settings(&self, page: SettingsPage) -> Result<()> {
        let mut guard = self.child.lock().map_err(|_| anyhow!("settings window lock poisoned"))?;
        if let Some((running_page, existing)) = guard.as_mut()
            && existing.try_wait().ok().flatten().is_none()
        {
            if *running_page == page {
                return Ok(());
            }
            let _ = existing.kill();
            let _ = existing.wait();
            *guard = None;
        }

        let exe = std::env::current_exe().context("failed to resolve current executable path")?;
        let mut cmd = Command::new(exe);
        match page {
            SettingsPage::Tunnels => cmd.arg("--settings=tunnels"),
            SettingsPage::General => cmd.arg("--settings=general"),
        };
        #[cfg(target_os = "linux")]
        if std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty()) {
            // Prefer XWayland/X11 native compositor frames over winit Wayland CSD (sctk-adwaita)
            cmd.env_remove("WAYLAND_DISPLAY");
        }
        #[cfg(windows)]
        {
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let spawned = cmd.spawn().context("failed to launch settings window subprocess")?;
        *guard = Some((page, spawned));
        drop(guard);

        let slot = Arc::clone(&self.child);
        let waker = self.waker.clone();
        std::thread::spawn(move || {
            let exit_code = loop {
                std::thread::sleep(CHILD_POLL_INTERVAL);
                let Ok(mut guard) = slot.lock() else {
                    return;
                };
                let Some((_, child)) = guard.as_mut() else {
                    return;
                };
                match child.try_wait() {
                    Ok(Some(status)) => {
                        *guard = None;
                        break status.code();
                    }
                    Ok(None) => {}
                    Err(_) => {
                        *guard = None;
                        return;
                    }
                }
            };

            if exit_code == Some(EXIT_CODE_SAVED) {
                let _ = waker.send_event(AppEvent::SettingsSaved);
            } else {
                let _ = waker.send_event(AppEvent::SettingsClosed);
            }
        });

        Ok(())
    }

    fn close(&self) {
        let Ok(mut guard) = self.child.lock() else {
            return;
        };
        if let Some((_, mut child)) = guard.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
