//! Cross-platform Wisp desktop client binary supporting `--version`, `--import`, `--settings`, and resident status bar UI modes

#![cfg_attr(all(not(debug_assertions), target_os = "windows"), windows_subsystem = "windows")]

use std::env;
use std::io::{self, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use anyhow::{Context, Result, anyhow};
use tray_icon::menu::MenuEvent;
use winit::application::ApplicationHandler;
use winit::event::{StartCause, WindowEvent};
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop};
use winit::window::WindowId;
use wisp_app::config::{ImportConflictPolicy, ImportOutcome};
use wisp_app::controller::{
    AppDaemonController, AppKernel, AppLanguageController, AppLogController, AppTunnelController, FileProfileCatalogController, FileSettingsController,
};
use wisp_app::storage::ProfileStore;
use wisp_app::system::{
    AppLogger, EXIT_CODE_CANCELLED, EXIT_CODE_SAVED, InstanceLock, LogFiles, SubprocessSettingsLauncher, SystemNotifier, default_app_log_path, trim_memory,
};
use wisp_app::ui::menu::{DaemonMenu, LogMenu, MenuBar, Notifier, TunnelMenu};
use wisp_app::ui::settings_window::{SettingsWindow, SettingsWindowResult};
use wisp_app::ui::{AppEvent, SettingsPage};
use wisp_helper_ctl::{Client, Daemon};

#[derive(Debug, Clone, PartialEq, Eq)]
enum LaunchMode {
    Ui,
    Version,
    Settings(SettingsPage),
    Import(PathBuf),
}

struct UiApp {
    kernel: Arc<Mutex<AppKernel>>,
    menu_bar: MenuBar,
    next_poll: Instant,
}

impl ApplicationHandler<AppEvent> for UiApp {
    fn new_events(&mut self, event_loop: &ActiveEventLoop, cause: StartCause) {
        if matches!(cause, StartCause::Init | StartCause::ResumeTimeReached { .. }) {
            self.menu_bar.refresh();
            self.next_poll = Instant::now() + self.menu_bar.poll_interval();
        }
        event_loop.set_control_flow(ControlFlow::WaitUntil(self.next_poll));
    }

    fn resumed(&mut self, _event_loop: &ActiveEventLoop) {}

    fn user_event(&mut self, event_loop: &ActiveEventLoop, event: AppEvent) {
        match event {
            AppEvent::MenuClicked(menu_id) => {
                if self.menu_bar.on_click(&menu_id) {
                    self.menu_bar.shutdown();
                    event_loop.exit();
                    return;
                }
            }
            AppEvent::StateChanged => {
                self.menu_bar.refresh();
            }
            AppEvent::SettingsSaved => {
                if let Ok(mut guard) = self.kernel.lock()
                    && let Err(err) = guard.reload_after_settings_saved()
                {
                    log::warn!("failed to reload after settings save: {err:#}");
                }
                self.menu_bar.refresh();
            }
            AppEvent::SettingsClosed => {
                if let Ok(mut guard) = self.kernel.lock()
                    && let Err(err) = guard.reload_profiles()
                {
                    log::warn!("failed to reload profiles after settings close: {err:#}");
                }
                self.menu_bar.refresh();
            }
            AppEvent::TunnelStartFailed(reason) => {
                self.menu_bar.notify_connect_failed(&reason);
            }
        }

        self.next_poll = Instant::now() + self.menu_bar.poll_interval();
        trim_memory();
        event_loop.set_control_flow(ControlFlow::WaitUntil(self.next_poll));
    }

    fn window_event(&mut self, _event_loop: &ActiveEventLoop, _id: WindowId, _event: WindowEvent) {}
}

impl LaunchMode {
    fn parse<I: IntoIterator<Item = String>>(args: I) -> Result<Self> {
        let mut iter = args.into_iter();
        let Some(first) = iter.next() else {
            return Ok(Self::Ui);
        };

        if first == "--version" || first == "-V" {
            return Ok(Self::Version);
        }
        if first == "--settings" || first == "--settings=tunnels" {
            return Ok(Self::Settings(SettingsPage::Tunnels));
        }
        if first == "--settings=general" {
            return Ok(Self::Settings(SettingsPage::General));
        }
        if first == "--import" {
            let path = iter.next().ok_or_else(|| anyhow!("missing path argument for --import"))?;
            return Ok(Self::Import(PathBuf::from(path)));
        }

        Err(anyhow!("unknown argument: {first}"))
    }
}

fn main() -> ExitCode {
    let mode = match LaunchMode::parse(env::args().skip(1)) {
        Ok(mode) => mode,
        Err(err) => {
            let _ = writeln!(io::stderr(), "wisp: {err:#}");
            return ExitCode::from(1);
        }
    };

    match mode {
        LaunchMode::Version => {
            let _ = writeln!(io::stdout(), "wisp {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        LaunchMode::Import(path) => {
            AppLogger::init_for_cli();
            match run_import(path) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    log::error!("profile import failed: {err:#}");
                    ExitCode::from(1)
                }
            }
        }
        LaunchMode::Settings(page) => {
            AppLogger::init_for_cli();
            run_settings(page)
        }
        LaunchMode::Ui => {
            AppLogger::init_for_ui(default_app_log_path());
            log::info!("wisp ui started, version={}", env!("CARGO_PKG_VERSION"));
            match run_ui() {
                Ok(()) => {
                    log::info!("wisp ui exited cleanly");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    log::error!("wisp ui fatal exit: {err:#}");
                    ExitCode::from(1)
                }
            }
        }
    }
}

fn run_import(import_path: PathBuf) -> Result<()> {
    let mut store = ProfileStore::open()?;
    let ImportOutcome::Imported(profile) = store.import_file(&import_path, None, ImportConflictPolicy::Overwrite)? else {
        return Err(anyhow!("unexpected import conflict during overwrite"));
    };
    log::info!("imported wireguard profile, name={}, dir={}", profile.name(), store.config_dir().display());
    Ok(())
}

fn run_settings(page: SettingsPage) -> ExitCode {
    let store = match ProfileStore::open() {
        Ok(store) => Arc::new(Mutex::new(store)),
        Err(err) => {
            log::error!("failed to open profile store: {err:#}");
            return ExitCode::from(1);
        }
    };
    let daemon = match Daemon::new() {
        Ok(daemon) => daemon,
        Err(err) => {
            log::error!("failed to initialize helper daemon controller: {err:#}");
            return ExitCode::from(1);
        }
    };

    let settings = Box::new(FileSettingsController::new(Arc::clone(&store)));
    let profiles = Box::new(FileProfileCatalogController::new(store, daemon, Client::new()));

    match SettingsWindow::run(page, settings, profiles) {
        Ok(SettingsWindowResult::Saved) => ExitCode::from(EXIT_CODE_SAVED as u8),
        Ok(SettingsWindowResult::Cancelled) => ExitCode::from(EXIT_CODE_CANCELLED as u8),
        Err(err) => {
            log::error!("settings window failed: {err:#}");
            ExitCode::from(1)
        }
    }
}

fn run_ui() -> Result<()> {
    let Some(_instance_lock) = InstanceLock::acquire_default()? else {
        log::info!("another wisp instance is already running, exiting");
        return Ok(());
    };

    let notifier: Arc<dyn Notifier> = Arc::new(SystemNotifier::new());
    let event_loop = build_event_loop()?;

    let waker = event_loop.create_proxy();
    let menu_waker = waker.clone();
    MenuEvent::set_event_handler(Some(Arc::new(move |event: MenuEvent| {
        let _ = menu_waker.send_event(AppEvent::MenuClicked(event.id));
    })));

    let store = ProfileStore::open()?;
    let daemon = Daemon::new()?;
    let client = Client::new();
    let logs = LogFiles::new(daemon.log_path().to_path_buf(), default_app_log_path());
    let kernel = Arc::new(Mutex::new(AppKernel::new(store, daemon, client, logs, Some(waker.clone()))));

    let tunnel_menu = TunnelMenu::new(Box::new(AppTunnelController::new(Arc::clone(&kernel))), Arc::clone(&notifier));
    let daemon_menu = DaemonMenu::new(Box::new(AppDaemonController::new(Arc::clone(&kernel))), Arc::clone(&notifier));
    let log_menu = LogMenu::new(Box::new(AppLogController::new(Arc::clone(&kernel))), Arc::clone(&notifier));
    let language_ctrl = Box::new(AppLanguageController::new(Arc::clone(&kernel)));
    let launcher = Box::new(SubprocessSettingsLauncher::new(waker));

    let menu_bar = MenuBar::new(tunnel_menu, daemon_menu, log_menu, language_ctrl, launcher, notifier)?;
    trim_memory();

    let mut app = UiApp {
        kernel,
        menu_bar,
        next_poll: Instant::now(),
    };
    event_loop.run_app(&mut app).context("failed to run desktop event loop")
}

fn build_event_loop() -> Result<EventLoop<AppEvent>> {
    let mut builder = EventLoop::<AppEvent>::with_user_event();

    #[cfg(target_os = "macos")]
    {
        use winit::platform::macos::{ActivationPolicy, EventLoopBuilderExtMacOS};
        builder.with_activation_policy(ActivationPolicy::Accessory);
    }

    builder.build().context("failed to build desktop event loop")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_launch_mode_parse() {
        assert_eq!(LaunchMode::parse(Vec::<String>::new()).unwrap(), LaunchMode::Ui);
        assert_eq!(LaunchMode::parse(vec!["--version".into()]).unwrap(), LaunchMode::Version);
        assert_eq!(LaunchMode::parse(vec!["-V".into()]).unwrap(), LaunchMode::Version);
        assert_eq!(LaunchMode::parse(vec!["--settings".into()]).unwrap(), LaunchMode::Settings(SettingsPage::Tunnels));
        assert_eq!(LaunchMode::parse(vec!["--settings=tunnels".into()]).unwrap(), LaunchMode::Settings(SettingsPage::Tunnels));
        assert_eq!(LaunchMode::parse(vec!["--settings=general".into()]).unwrap(), LaunchMode::Settings(SettingsPage::General));
        assert_eq!(LaunchMode::parse(vec!["--import".into(), "/tmp/wg0.conf".into()]).unwrap(), LaunchMode::Import(PathBuf::from("/tmp/wg0.conf")));
        assert!(LaunchMode::parse(vec!["--import".into()]).is_err());
        assert!(LaunchMode::parse(vec!["--bad".into()]).is_err());
    }
}
