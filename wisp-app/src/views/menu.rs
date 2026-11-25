use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use objc2::msg_send;
use objc2::rc::autoreleasepool;
use objc2::runtime::{AnyClass, AnyObject, Bool};
use objc2_foundation::NSString;
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem, Submenu};
use wisp_helper_ctl::{ServerStatus, ServiceStatus, Snapshot, TrafficSpeed};

use super::form::NativeDialog;
use super::i18n::{Locale, Messages};
use super::{IconState, ProfileDialog, StatusIcon, WireGuardHandler, WstunnelDialog, WstunnelHandler};
use crate::config::{AppConfig, Language};

/// Log file selector for the Logs submenu
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogKind {
    /// Privileged helper daemon log (`tunnel.log`)
    Core,
    /// Desktop menu bar application log (`app.log`)
    App,
}

/// Tunnel lifecycle, helper management, and preference handler contract injected into [`MenuBarView`]
pub trait ConnectionHandler: 'static {
    /// Probes the installation and version synchronization status of the privileged helper server
    fn poll_server_status(&self) -> ServerStatus;
    /// Installs or upgrades the privileged helper `LaunchDaemon`
    fn install_server(&mut self) -> Result<()>;
    /// Uninstalls the privileged helper `LaunchDaemon`
    fn uninstall_server(&mut self) -> Result<()>;
    /// Fetches the active tunnel session snapshot, or `None` when disconnected
    fn poll_snapshot(&mut self) -> Option<Snapshot>;
    /// Fetches live upload/download transfer rates, or `None` when disconnected
    fn poll_speed(&self) -> Option<TrafficSpeed>;
    /// Returns whether live speed display in the menu bar is enabled
    fn is_bar_speed_visible(&self) -> bool;
    /// Toggles and persists live speed display in the menu bar
    fn toggle_bar_speed(&mut self, visible: bool) -> Result<()>;
    /// Returns whether a tunnel start command is currently being submitted
    fn is_launching(&self) -> bool;
    /// Validates the active configuration and starts the tunnel session
    fn connect(&mut self) -> Result<()>;
    /// Stops the active tunnel session
    fn disconnect(&mut self) -> Result<()>;
    /// Returns the currently active application configuration
    fn read_active_config(&self) -> &AppConfig;
    /// Returns the persisted language preference
    fn read_language(&self) -> Language;
    /// Persists a new language preference
    fn switch_language(&mut self, language: Language) -> Result<()>;
    /// Opens the active `config.toml` file in the default system editor
    fn open_config_file(&self) -> Result<()>;
    /// Opens the requested log file in the default system editor
    fn open_log(&self, kind: LogKind) -> Result<()>;
    /// Truncates both core and application log files in place without unlinking active file descriptors
    fn clear_logs(&self) -> Result<()>;
}

unsafe extern "C" {
    fn malloc_zone_pressure_relief(zone: *mut libc::c_void, goal: libc::size_t) -> libc::size_t;
}

/// macOS menu bar view owning native menu items, localized labels, and the injected handler `H`
pub struct MenuBarView<H>
where
    H: ConnectionHandler + WireGuardHandler + WstunnelHandler,
{
    handler: H,
    msg: &'static Messages,
    icon: StatusIcon,
    status_item: MenuItem,
    profile_item: MenuItem,
    speed_item: MenuItem,
    traffic_item: MenuItem,
    toggle_item: MenuItem,
    ws_toggle_item: CheckMenuItem,
    bar_speed_toggle_item: CheckMenuItem,
    wg_profiles_item: MenuItem,
    ws_settings_item: MenuItem,
    edit_config_item: MenuItem,
    logs_submenu: Submenu,
    core_log_item: MenuItem,
    app_log_item: MenuItem,
    clear_logs_item: MenuItem,
    server_action_item: MenuItem,
    lang_submenu: Submenu,
    lang_auto_item: CheckMenuItem,
    lang_zh_item: CheckMenuItem,
    lang_en_item: CheckMenuItem,
    version_item: MenuItem,
    quit_item: MenuItem,
    connected: bool,
    bar_speed_visible: bool,
    server_status: ServerStatus,
    last_toggle_enabled: bool,
    last_poll: Instant,
    last_status: String,
    last_profile: String,
    last_speed: String,
    last_traffic: String,
}

impl<H> MenuBarView<H>
where
    H: ConnectionHandler + WireGuardHandler + WstunnelHandler,
{
    /// Constructs the menu bar view and attaches all controls to `handler`
    pub fn new(handler: H) -> Result<Self> {
        let lang_pref = handler.read_language();
        let msg = Locale::resolve(lang_pref).messages();

        let menu = Menu::new();
        let server_status = handler.poll_server_status();
        let toggle_enabled = server_status == ServerStatus::Ready;
        let last_status = Self::disconnected_status_text(msg, false, server_status).to_string();
        let last_profile = msg.format_config_summary(handler.read_active_config());
        let last_speed = msg.format_speed("0 B/s", "0 B/s");
        let last_traffic = msg.format_traffic("0 B", "0 B");
        let ws_enabled = handler.read_wstunnel_config().enabled;
        let bar_speed_visible = handler.is_bar_speed_visible();

        let status_item = MenuItem::new(&last_status, false, None);
        let profile_item = MenuItem::new(&last_profile, false, None);
        let speed_item = MenuItem::new(&last_speed, false, None);
        let traffic_item = MenuItem::new(&last_traffic, false, None);
        let toggle_item = MenuItem::new(msg.menu_connect, toggle_enabled, None);
        let ws_toggle_item = CheckMenuItem::new(msg.menu_enable_wstunnel, true, ws_enabled, None);
        let bar_speed_toggle_item = CheckMenuItem::new(msg.menu_show_bar_speed, true, bar_speed_visible, None);
        let wg_profiles_item = MenuItem::new(msg.menu_wg_profiles, true, None);
        let ws_settings_item = MenuItem::new(msg.menu_ws_settings, true, None);
        let edit_config_item = MenuItem::new(msg.menu_open_config, true, None);
        let logs_submenu = Submenu::new(msg.menu_logs, true);
        let core_log_item = MenuItem::new(msg.menu_core_log, true, None);
        let app_log_item = MenuItem::new(msg.menu_app_log, true, None);
        let clear_logs_item = MenuItem::new(msg.menu_clear_logs, true, None);
        logs_submenu.append(&core_log_item)?;
        logs_submenu.append(&app_log_item)?;
        logs_submenu.append(&PredefinedMenuItem::separator())?;
        logs_submenu.append(&clear_logs_item)?;
        let server_action_item = MenuItem::new(Self::server_action_label(msg, server_status), true, None);

        let lang_submenu = Submenu::new(msg.menu_language, true);
        let lang_auto_item = CheckMenuItem::new(msg.lang_auto, true, lang_pref == Language::Auto, None);
        let lang_zh_item = CheckMenuItem::new(msg.lang_zh_cn, true, lang_pref == Language::ZhCn, None);
        let lang_en_item = CheckMenuItem::new(msg.lang_en, true, lang_pref == Language::En, None);
        lang_submenu.append(&lang_auto_item)?;
        lang_submenu.append(&lang_zh_item)?;
        lang_submenu.append(&lang_en_item)?;

        let version_label = format!("Wisp v{}", env!("CARGO_PKG_VERSION"));
        let version_item = MenuItem::new(&version_label, false, None);
        let quit_item = MenuItem::new(msg.menu_quit, true, None);

        menu.append(&status_item)?;
        menu.append(&profile_item)?;
        menu.append(&speed_item)?;
        menu.append(&traffic_item)?;
        menu.append(&PredefinedMenuItem::separator())?;
        menu.append(&toggle_item)?;
        menu.append(&ws_toggle_item)?;
        menu.append(&bar_speed_toggle_item)?;
        menu.append(&PredefinedMenuItem::separator())?;
        menu.append(&wg_profiles_item)?;
        menu.append(&ws_settings_item)?;
        menu.append(&PredefinedMenuItem::separator())?;
        menu.append(&edit_config_item)?;
        menu.append(&logs_submenu)?;
        menu.append(&server_action_item)?;
        menu.append(&lang_submenu)?;
        menu.append(&PredefinedMenuItem::separator())?;
        menu.append(&version_item)?;
        menu.append(&quit_item)?;

        let icon = StatusIcon::new(menu, msg.tooltip)?;
        Self::release_unused_memory();

        Ok(Self {
            handler,
            msg,
            icon,
            status_item,
            profile_item,
            speed_item,
            traffic_item,
            toggle_item,
            ws_toggle_item,
            bar_speed_toggle_item,
            wg_profiles_item,
            ws_settings_item,
            edit_config_item,
            logs_submenu,
            core_log_item,
            app_log_item,
            clear_logs_item,
            server_action_item,
            lang_submenu,
            lang_auto_item,
            lang_zh_item,
            lang_en_item,
            version_item,
            quit_item,
            connected: false,
            bar_speed_visible,
            server_status,
            last_toggle_enabled: toggle_enabled,
            last_poll: Instant::now() - Duration::from_secs(10),
            last_status,
            last_profile,
            last_speed,
            last_traffic,
        })
    }

    /// Runs the native macOS `NSApplication` event loop on the main thread, dispatching menu clicks and periodic status polls
    pub fn run(mut self) -> Result<()> {
        const NS_APPLICATION_ACTIVATION_POLICY_ACCESSORY: isize = 1;

        let app_cls = AnyClass::get(c"NSApplication").ok_or_else(|| anyhow!("NSApplication class unavailable"))?;
        let date_cls = AnyClass::get(c"NSDate").ok_or_else(|| anyhow!("NSDate class unavailable"))?;
        let default_mode = NSString::from_str("kCFRunLoopDefaultMode");

        let app: *mut AnyObject = unsafe { msg_send![app_cls, sharedApplication] };
        unsafe {
            let _: Bool = msg_send![app, setActivationPolicy: NS_APPLICATION_ACTIVATION_POLICY_ACCESSORY];
            let _: () = msg_send![app, finishLaunching];
        }

        let menu_channel = MenuEvent::receiver();

        loop {
            self.tick_status();
            while let Ok(menu_event) = menu_channel.try_recv() {
                if self.handle_menu_click(&menu_event.id) {
                    return Ok(());
                }
            }

            let wait_secs = self.time_until_next_poll().as_secs_f64();
            autoreleasepool(|_| unsafe {
                let until: *mut AnyObject = msg_send![date_cls, dateWithTimeIntervalSinceNow: wait_secs];
                let event: *mut AnyObject = msg_send![
                    app,
                    nextEventMatchingMask: usize::MAX,
                    untilDate: until,
                    inMode: &*default_mode,
                    dequeue: Bool::YES
                ];
                if !event.is_null() {
                    let _: () = msg_send![app, sendEvent: event];
                    let _: () = msg_send![app, updateWindows];
                }
            });
        }
    }

    fn time_until_next_poll(&self) -> Duration {
        self.poll_interval().saturating_sub(self.last_poll.elapsed())
    }

    fn poll_interval(&self) -> Duration {
        if self.connected || self.handler.is_launching() {
            Duration::from_millis(1000)
        } else {
            Duration::from_millis(2500)
        }
    }

    fn tick_status(&mut self) {
        if self.last_poll.elapsed() < self.poll_interval() {
            return;
        }
        self.last_poll = Instant::now();

        let server_status = self.handler.poll_server_status();
        self.sync_server_status(server_status);

        match self.handler.poll_snapshot() {
            Some(snap) => self.render_connected(snap),
            None => self.render_disconnected(),
        }
    }

    fn sync_server_status(&mut self, status: ServerStatus) {
        if self.server_status != status {
            log::info!("helper server status changed, status={status:?}");
            self.server_status = status;
            self.server_action_item.set_text(Self::server_action_label(self.msg, status));
        }
    }

    fn render_connected(&mut self, snap: Snapshot) {
        let was_connected = self.connected;
        self.connected = true;

        let failed_reason = snap.services.values().find_map(|s| match s {
            ServiceStatus::Failed(err) => Some(err.clone()),
            _ => None,
        });

        let (desired_icon, status_text) = if let Some(err) = failed_reason {
            (IconState::Error, self.msg.format_error(&err))
        } else if let Some(hs_secs) = snap.last_handshake_secs {
            let st = if snap.wstunnel_enabled {
                IconState::ConnectedWs
            } else {
                IconState::ConnectedUdp
            };
            (st, self.msg.format_connected(snap.wstunnel_enabled, hs_secs))
        } else {
            (IconState::Connecting, self.msg.format_handshaking(snap.wstunnel_enabled))
        };

        let speed = self.handler.poll_speed().unwrap_or_default();
        self.icon.transition_to(desired_icon);
        if self.bar_speed_visible {
            self.icon.set_title(&Self::format_bar_speed(speed));
        } else {
            self.icon.set_title("");
        }
        self.set_toggle_enabled(true);
        self.set_status(status_text);
        self.set_profile(self.msg.format_active_profile(&snap.profile_name, &snap.tunnel_ip, &snap.endpoint_display));
        self.set_speed(self.msg.format_speed(&Self::format_speed_rate(speed.tx_bps), &Self::format_speed_rate(speed.rx_bps)));
        self.set_traffic(self.msg.format_traffic(&Self::format_bytes(snap.tx_bytes), &Self::format_bytes(snap.rx_bytes)));

        if !was_connected {
            log::info!("tunnel session active, profile={}, wstunnel={}", snap.profile_name, snap.wstunnel_enabled);
            self.toggle_item.set_text(self.msg.menu_disconnect);
            Self::release_unused_memory();
        }
    }

    fn render_disconnected(&mut self) {
        self.icon.set_title("");
        let launching = self.handler.is_launching();
        if !launching && (self.connected || self.icon.state() != IconState::Off) {
            if self.connected {
                log::info!("tunnel session disconnected");
            }
            self.connected = false;
            self.icon.transition_to(IconState::Off);
            self.set_profile(self.msg.format_config_summary(self.handler.read_active_config()));
            self.set_speed(self.msg.format_speed("0 B/s", "0 B/s"));
            self.set_traffic(self.msg.format_traffic("0 B", "0 B"));
            self.toggle_item.set_text(self.msg.menu_connect);
            Self::release_unused_memory();
        }

        if launching {
            self.icon.transition_to(IconState::Connecting);
        }
        self.set_toggle_enabled(!launching && self.server_status == ServerStatus::Ready);
        self.set_status(Self::disconnected_status_text(self.msg, launching, self.server_status));
    }

    fn handle_menu_click(&mut self, id: &MenuId) -> bool {
        if *id == self.toggle_item.id() {
            if !self.connected {
                if self.server_status != ServerStatus::Ready {
                    return false;
                }
                match self.handler.connect() {
                    Ok(()) => {
                        self.icon.transition_to(IconState::Connecting);
                        self.set_status(self.msg.status_starting);
                        self.set_toggle_enabled(false);
                        self.last_poll = Instant::now() - Duration::from_secs(10);
                    }
                    Err(e) => NativeDialog::alert(self.msg.alert_config_not_ready, &format!("{e:#}"), self.msg.btn_ok),
                }
            } else {
                let _ = self.handler.disconnect();
                self.last_poll = Instant::now() - Duration::from_secs(10);
            }
        } else if *id == self.ws_toggle_item.id() {
            let enabled = self.ws_toggle_item.is_checked();
            if let Err(e) = self.handler.toggle_wstunnel(enabled) {
                NativeDialog::alert(self.msg.alert_toggle_mode_failed, &format!("{e:#}"), self.msg.btn_ok);
            }
            self.sync_summary();
        } else if *id == self.bar_speed_toggle_item.id() {
            let visible = self.bar_speed_toggle_item.is_checked();
            self.bar_speed_visible = visible;
            if let Err(e) = self.handler.toggle_bar_speed(visible) {
                log::warn!("failed to save bar speed preference: {e:#}");
            }
            if visible && self.connected {
                let speed = self.handler.poll_speed().unwrap_or_default();
                self.icon.set_title(&Self::format_bar_speed(speed));
            } else {
                self.icon.set_title("");
            }
        } else if *id == self.wg_profiles_item.id() {
            ProfileDialog::show(&mut self.handler, self.msg);
            self.sync_summary();
            Self::release_unused_memory();
        } else if *id == self.ws_settings_item.id() {
            WstunnelDialog::show(&mut self.handler, self.msg);
            self.sync_summary();
            Self::release_unused_memory();
        } else if *id == self.edit_config_item.id() {
            if let Err(e) = self.handler.open_config_file() {
                NativeDialog::alert(self.msg.alert_open_config_failed, &format!("{e:#}"), self.msg.btn_ok);
            }
        } else if *id == self.core_log_item.id() {
            if let Err(e) = self.handler.open_log(LogKind::Core) {
                NativeDialog::alert(self.msg.alert_open_log_failed, &format!("{e:#}"), self.msg.btn_ok);
            }
        } else if *id == self.app_log_item.id() {
            if let Err(e) = self.handler.open_log(LogKind::App) {
                NativeDialog::alert(self.msg.alert_open_log_failed, &format!("{e:#}"), self.msg.btn_ok);
            }
        } else if *id == self.clear_logs_item.id() {
            match self.handler.clear_logs() {
                Ok(()) => NativeDialog::notify(self.msg.notify_logs_cleared_title, self.msg.notify_logs_cleared_body),
                Err(e) => NativeDialog::alert(self.msg.alert_clear_logs_failed, &format!("{e:#}"), self.msg.btn_ok),
            }
        } else if *id == self.server_action_item.id() {
            if self.server_status == ServerStatus::Ready {
                match self.handler.uninstall_server() {
                    Ok(()) => {
                        self.last_poll = Instant::now() - Duration::from_secs(10);
                        self.tick_status();
                        NativeDialog::notify(self.msg.notify_helper_uninstalled_title, self.msg.notify_helper_uninstalled_body);
                    }
                    Err(e) => NativeDialog::alert(self.msg.alert_uninstall_failed, &format!("{e:#}"), self.msg.btn_ok),
                }
            } else {
                match self.handler.install_server() {
                    Ok(()) => {
                        self.last_poll = Instant::now() - Duration::from_secs(10);
                        self.tick_status();
                        NativeDialog::notify(self.msg.notify_server_installed_title, self.msg.notify_server_installed_body);
                    }
                    Err(e) => NativeDialog::alert(self.msg.alert_install_failed, &format!("{e:#}"), self.msg.btn_ok),
                }
            }
            Self::release_unused_memory();
        } else if *id == self.lang_auto_item.id() {
            self.apply_language(Language::Auto);
        } else if *id == self.lang_zh_item.id() {
            self.apply_language(Language::ZhCn);
        } else if *id == self.lang_en_item.id() {
            self.apply_language(Language::En);
        } else if *id == self.quit_item.id() {
            log::info!("quit requested from menu bar");
            if self.connected {
                let _ = self.handler.disconnect();
            }
            return true;
        }
        false
    }

    fn apply_language(&mut self, pref: Language) {
        let _ = self.handler.switch_language(pref);
        self.msg = Locale::resolve(pref).messages();
        self.lang_auto_item.set_checked(pref == Language::Auto);
        self.lang_zh_item.set_checked(pref == Language::ZhCn);
        self.lang_en_item.set_checked(pref == Language::En);
        self.retranslate_menu();
        self.last_poll = Instant::now() - Duration::from_secs(10);
    }

    fn retranslate_menu(&mut self) {
        self.icon.set_tooltip(self.msg.tooltip);
        self.toggle_item.set_text(if self.connected { self.msg.menu_disconnect } else { self.msg.menu_connect });
        self.ws_toggle_item.set_text(self.msg.menu_enable_wstunnel);
        self.bar_speed_toggle_item.set_text(self.msg.menu_show_bar_speed);
        self.wg_profiles_item.set_text(self.msg.menu_wg_profiles);
        self.ws_settings_item.set_text(self.msg.menu_ws_settings);
        self.edit_config_item.set_text(self.msg.menu_open_config);
        self.logs_submenu.set_text(self.msg.menu_logs);
        self.core_log_item.set_text(self.msg.menu_core_log);
        self.app_log_item.set_text(self.msg.menu_app_log);
        self.clear_logs_item.set_text(self.msg.menu_clear_logs);
        self.server_action_item.set_text(Self::server_action_label(self.msg, self.server_status));
        self.lang_submenu.set_text(self.msg.menu_language);
        self.lang_auto_item.set_text(self.msg.lang_auto);
        let _ = &self.version_item;
        self.quit_item.set_text(self.msg.menu_quit);

        if !self.connected {
            self.set_status(Self::disconnected_status_text(self.msg, self.handler.is_launching(), self.server_status));
            self.set_profile(self.msg.format_config_summary(self.handler.read_active_config()));
            self.set_speed(self.msg.format_speed("0 B/s", "0 B/s"));
            self.set_traffic(self.msg.format_traffic("0 B", "0 B"));
        }
    }

    fn sync_summary(&mut self) {
        let enabled = self.handler.read_wstunnel_config().enabled;
        self.ws_toggle_item.set_checked(enabled);
        self.set_profile(self.msg.format_config_summary(self.handler.read_active_config()));
    }

    fn server_action_label(msg: &Messages, status: ServerStatus) -> &'static str {
        match status {
            ServerStatus::NotInstalled => msg.menu_install_server,
            ServerStatus::Outdated => msg.menu_update_server,
            ServerStatus::Ready => msg.menu_uninstall_server,
        }
    }

    fn disconnected_status_text(msg: &Messages, launching: bool, server_status: ServerStatus) -> &'static str {
        if launching {
            return msg.status_starting;
        }
        match server_status {
            ServerStatus::NotInstalled => msg.status_server_not_installed,
            ServerStatus::Outdated => msg.status_server_outdated,
            ServerStatus::Ready => msg.status_disconnected,
        }
    }

    fn set_toggle_enabled(&mut self, enabled: bool) {
        if self.last_toggle_enabled != enabled {
            self.toggle_item.set_enabled(enabled);
            self.last_toggle_enabled = enabled;
        }
    }

    fn set_status(&mut self, text: impl Into<String>) {
        let s = text.into();
        if self.last_status != s {
            self.status_item.set_text(&s);
            self.last_status = s;
        }
    }

    fn set_profile(&mut self, text: impl Into<String>) {
        let s = text.into();
        if self.last_profile != s {
            self.profile_item.set_text(&s);
            self.last_profile = s;
        }
    }

    fn set_speed(&mut self, text: impl Into<String>) {
        let s = text.into();
        if self.last_speed != s {
            self.speed_item.set_text(&s);
            self.last_speed = s;
        }
    }

    fn set_traffic(&mut self, text: impl Into<String>) {
        let s = text.into();
        if self.last_traffic != s {
            self.traffic_item.set_text(&s);
            self.last_traffic = s;
        }
    }

    fn format_speed_rate(bps: u64) -> String {
        format!("{}/s", Self::format_bytes(bps))
    }

    fn format_bar_speed(speed: TrafficSpeed) -> String {
        format!(" ↑{} ↓{}", Self::format_compact_rate(speed.tx_bps), Self::format_compact_rate(speed.rx_bps))
    }

    fn format_compact_rate(bps: u64) -> String {
        const KB: f64 = 1024.0;
        const MB: f64 = KB * 1024.0;
        const GB: f64 = MB * 1024.0;
        let b = bps as f64;
        if b >= GB {
            format!("{:.2}G", b / GB)
        } else if b >= MB {
            format!("{:.1}M", b / MB)
        } else if b >= KB {
            format!("{:.0}K", b / KB)
        } else {
            format!("{bps}B")
        }
    }

    fn format_bytes(bytes: u64) -> String {
        const KB: f64 = 1024.0;
        const MB: f64 = KB * 1024.0;
        const GB: f64 = MB * 1024.0;
        let b = bytes as f64;
        if b >= GB {
            format!("{:.2} GB", b / GB)
        } else if b >= MB {
            format!("{:.1} MB", b / MB)
        } else if b >= KB {
            format!("{:.1} KB", b / KB)
        } else {
            format!("{bytes} B")
        }
    }

    fn release_unused_memory() {
        unsafe {
            malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
        }
    }
}
