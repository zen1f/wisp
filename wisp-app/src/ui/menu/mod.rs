//! Status bar menu orchestrator aggregating domain menu modules and the native status icon

mod daemon;
mod icon;
mod log;
mod tunnel;

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use rfd::{MessageButtons, MessageDialog, MessageLevel};
use tray_icon::menu::{Menu, MenuId, MenuItem, PredefinedMenuItem, Submenu};

use crate::config::Language;
use crate::ui::SettingsPage;
use crate::ui::i18n::{Locale, Messages};

pub use self::daemon::{DaemonController, DaemonMenu};
pub use self::icon::StatusIcon;
pub use self::log::{LogController, LogKind, LogMenu};
pub use self::tunnel::{TunnelController, TunnelMenu};

const APP_VERSION_LABEL: &str = concat!("Wisp v", env!("CARGO_PKG_VERSION"));
const ACTIVE_POLL_INTERVAL: Duration = Duration::from_millis(1000);
const IDLE_POLL_INTERVAL: Duration = Duration::from_millis(2500);

/// Outbound port for delivering non-blocking desktop notifications
pub trait Notifier: Send + Sync {
    /// Enqueues a desktop notification with `title` and `body`
    fn notify(&self, title: &str, body: &str);
}

/// Outbound port for opening and closing the standalone settings window subprocess
pub trait SettingsWindowOpener {
    /// Opens the requested settings window page
    fn open_settings(&self, page: SettingsPage) -> Result<()>;
    /// Terminates any running settings window subprocess during application shutdown
    fn close(&self);
}

/// Inbound port providing the persisted UI language preference
pub trait LanguageController {
    /// Returns the currently configured UI language preference
    fn current_language(&self) -> Language;
}

/// Top-level status bar menu orchestrating the domain menus and [`StatusIcon`]
pub struct MenuBar {
    log: LogMenu,
    daemon: DaemonMenu,
    tunnel: TunnelMenu,

    language: Box<dyn LanguageController>,
    notifier: Arc<dyn Notifier>,
    settings_opener: Box<dyn SettingsWindowOpener>,

    msg: &'static Messages,
    icon: StatusIcon,
    last_locale: Locale,
    quit_entry: MenuItem,
    settings_submenu: Submenu,
    tunnel_settings_entry: MenuItem,
    general_settings_entry: MenuItem,
}

impl MenuBar {
    /// Builds the initial status bar menu and attaches it to the native status icon
    pub fn new(
        mut tunnel: TunnelMenu,
        mut daemon: DaemonMenu,
        mut log: LogMenu,
        language: Box<dyn LanguageController>,
        settings_opener: Box<dyn SettingsWindowOpener>,
        notifier: Arc<dyn Notifier>,
    ) -> Result<Self> {
        let locale = Locale::resolve(language.current_language());
        let msg = locale.messages();
        let daemon_status = daemon.status();

        let menu = Menu::new();
        tunnel.mount_status(&menu, msg, daemon_status)?;
        menu.append(&PredefinedMenuItem::separator()).context("failed to append menu separator")?;

        tunnel.mount_actions(&menu, msg, daemon_status)?;
        menu.append(&PredefinedMenuItem::separator()).context("failed to append menu separator")?;

        let settings_submenu = Submenu::new(msg.menu_settings, true);
        let tunnel_settings_entry = MenuItem::new(msg.menu_tunnel_settings, true, None);
        let general_settings_entry = MenuItem::new(msg.menu_general_settings, true, None);
        settings_submenu.append(&general_settings_entry).context("failed to append general settings menu item")?;
        settings_submenu.append(&tunnel_settings_entry).context("failed to append tunnel settings menu item")?;
        menu.append(&settings_submenu).context("failed to append settings submenu")?;
        log.mount(&menu, msg)?;
        daemon.mount(&menu, msg)?;
        menu.append(&PredefinedMenuItem::separator()).context("failed to append menu separator")?;

        let version_entry = MenuItem::new(APP_VERSION_LABEL, false, None);
        let quit_entry = MenuItem::new(msg.menu_quit, true, None);
        menu.append(&version_entry).context("failed to append version menu item")?;
        menu.append(&quit_entry).context("failed to append quit menu item")?;

        let icon = StatusIcon::new(menu, msg.tooltip)?;

        Ok(Self {
            log,
            msg,
            icon,
            daemon,
            tunnel,
            language,
            notifier,
            quit_entry,
            settings_opener,
            settings_submenu,
            tunnel_settings_entry,
            general_settings_entry,
            last_locale: locale,
        })
    }

    /// Returns the recommended next poll interval based on active tunnel state
    pub fn poll_interval(&self) -> Duration {
        if self.tunnel.is_active() { ACTIVE_POLL_INTERVAL } else { IDLE_POLL_INTERVAL }
    }

    /// Handles a menu click event; returns `true` when the user requested application exit
    pub fn on_click(&mut self, menu_id: &MenuId) -> bool {
        if menu_id == self.quit_entry.id() {
            ::log::info!("quit requested from status menu");
            return true;
        }

        if menu_id == self.tunnel_settings_entry.id() {
            if let Err(err) = self.settings_opener.open_settings(SettingsPage::Tunnels) {
                ::log::warn!("failed to open tunnel settings window: {err:#}");
                show_error_alert(self.msg.alert_action_failed, &format!("{err:#}"));
            }
            return false;
        }

        if menu_id == self.general_settings_entry.id() {
            if let Err(err) = self.settings_opener.open_settings(SettingsPage::General) {
                ::log::warn!("failed to open general settings window: {err:#}");
                show_error_alert(self.msg.alert_action_failed, &format!("{err:#}"));
            }
            return false;
        }

        if let Err(err) = self.dispatch_domain_click(menu_id) {
            ::log::warn!("menu action failed: {err:#}");
            show_error_alert(self.msg.alert_action_failed, &format!("{err:#}"));
        }

        self.refresh();
        false
    }

    /// Synchronizes language, daemon status, tunnel metrics, and tray icon state
    pub fn refresh(&mut self) {
        let next_locale = Locale::resolve(self.language.current_language());
        let daemon_status = self.daemon.sync(self.msg);

        if next_locale != self.last_locale {
            self.last_locale = next_locale;
            self.msg = next_locale.messages();
            self.retranslate(daemon_status);
        }

        let tunnel_state = self.tunnel.sync(self.msg, daemon_status);

        if StatusIcon::supports_bar_title() {
            let title = tunnel_state.bar_speed.as_deref().unwrap_or("");
            self.icon.set_title(title);
            self.icon.set_tooltip(self.msg.tooltip);
        } else if let Some(speed) = tunnel_state.bar_speed {
            self.icon.set_tooltip(&format!("Wisp ·{}", speed));
        } else {
            self.icon.set_tooltip(self.msg.tooltip);
        }
    }

    /// Sends a desktop notification for an async tunnel start failure and refreshes menu state
    pub fn notify_connect_failed(&mut self, reason: &str) {
        self.notifier.notify(self.msg.notify_connect_failed_title, reason);
        self.refresh();
    }

    /// Closes any open settings subprocess and disconnects all active tunnels before exit
    pub fn shutdown(&mut self) {
        self.settings_opener.close();
        self.tunnel.disconnect_if_connected();
    }

    fn dispatch_domain_click(&mut self, menu_id: &MenuId) -> Result<()> {
        let daemon_status = self.daemon.status();
        if self.tunnel.on_click(menu_id, daemon_status)? {
            return Ok(());
        }
        if self.daemon.on_click(menu_id, self.msg)? {
            return Ok(());
        }
        let _ = self.log.on_click(menu_id, self.msg)?;
        Ok(())
    }

    fn retranslate(&mut self, daemon_status: wisp_helper_ctl::DaemonStatus) {
        self.settings_submenu.set_text(self.msg.menu_settings);
        self.tunnel_settings_entry.set_text(self.msg.menu_tunnel_settings);
        self.general_settings_entry.set_text(self.msg.menu_general_settings);
        self.quit_entry.set_text(self.msg.menu_quit);
        self.tunnel.retranslate(self.msg, daemon_status);
        self.daemon.retranslate(self.msg);
        self.log.retranslate(self.msg);
    }
}

fn show_error_alert(title: &str, body: &str) {
    MessageDialog::new().set_level(MessageLevel::Error).set_title(title).set_description(body).set_buttons(MessageButtons::Ok).show();
}
