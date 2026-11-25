use std::env;

use objc2::msg_send;
use objc2::rc::Retained;
use objc2::runtime::{AnyClass, AnyObject};
use objc2_foundation::NSString;

use crate::config::{AppConfig, Language};

/// Concrete UI locale resolved from user preference and macOS system settings
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Locale {
    /// Simplified Chinese
    ZhCn,
    /// English
    En,
}

impl Locale {
    /// Resolves `pref` to a concrete locale, querying macOS `NSLocale` when set to [`Language::Auto`]
    pub fn resolve(pref: Language) -> Self {
        match pref {
            Language::Auto => Self::detect_system(),
            Language::ZhCn => Self::ZhCn,
            Language::En => Self::En,
        }
    }

    /// Returns the static read-only message catalog for this locale with zero heap allocation
    pub fn messages(self) -> &'static Messages {
        match self {
            Self::ZhCn => &ZH_CN,
            Self::En => &EN,
        }
    }

    fn detect_system() -> Self {
        unsafe {
            if let Some(cls) = AnyClass::get(c"NSLocale") {
                let langs: *mut AnyObject = msg_send![cls, preferredLanguages];
                if !langs.is_null() {
                    let count: usize = msg_send![langs, count];
                    if count > 0 {
                        let first: *mut NSString = msg_send![langs, objectAtIndex: 0usize];
                        if !first.is_null()
                            && let Some(retained) = Retained::retain(first)
                        {
                            let code = retained.to_string().to_ascii_lowercase();
                            return if code.starts_with("zh") { Self::ZhCn } else { Self::En };
                        }
                    }
                }
            }
        }
        if let Ok(lang) = env::var("LANG")
            && lang.to_ascii_lowercase().starts_with("zh")
        {
            return Self::ZhCn;
        }
        Self::En
    }
}

/// Static read-only localized string catalog stored in the binary rodata segment
pub struct Messages {
    /// Status bar hover tooltip
    pub tooltip: &'static str,
    /// Menu item: connect tunnel
    pub menu_connect: &'static str,
    /// Menu item: disconnect tunnel
    pub menu_disconnect: &'static str,
    /// Menu item: enable WebSocket tunneling
    pub menu_enable_wstunnel: &'static str,
    /// Menu item: show live speed in menu bar
    pub menu_show_bar_speed: &'static str,
    /// Menu item: WireGuard profiles dialog
    pub menu_wg_profiles: &'static str,
    /// Menu item: WebSocket settings dialog
    pub menu_ws_settings: &'static str,
    /// Menu item: open active config file
    pub menu_open_config: &'static str,
    /// Menu submenu: logs
    pub menu_logs: &'static str,
    /// Menu item: daemon core log
    pub menu_core_log: &'static str,
    /// Menu item: desktop app log
    pub menu_app_log: &'static str,
    /// Menu item: clear log files
    pub menu_clear_logs: &'static str,
    /// Menu item: install privileged helper service
    pub menu_install_server: &'static str,
    /// Menu item: update privileged helper service
    pub menu_update_server: &'static str,
    /// Menu item: uninstall privileged helper service
    pub menu_uninstall_server: &'static str,
    /// Menu submenu: language selector
    pub menu_language: &'static str,
    /// Language option: follow system default
    pub lang_auto: &'static str,
    /// Language option: Simplified Chinese
    pub lang_zh_cn: &'static str,
    /// Language option: English
    pub lang_en: &'static str,
    /// Menu item: quit application
    pub menu_quit: &'static str,
    /// Status line: disconnected
    pub status_disconnected: &'static str,
    /// Status line: helper service not installed
    pub status_server_not_installed: &'static str,
    /// Status line: helper service update required
    pub status_server_outdated: &'static str,
    /// Status line: starting tunnel
    pub status_starting: &'static str,
    /// Status prefix: error state
    pub status_error_prefix: &'static str,
    /// Status prefix: handshaking state
    pub status_handshaking_prefix: &'static str,
    /// Status prefix: connected state
    pub status_connected_prefix: &'static str,
    /// Handshake age prefix
    pub handshake_prefix: &'static str,
    /// Handshake age suffix
    pub handshake_suffix: &'static str,
    /// Mode label: WebSocket tunnel
    pub mode_ws: &'static str,
    /// Mode label: direct UDP
    pub mode_udp: &'static str,
    /// Profile summary prefix
    pub profile_prefix: &'static str,
    /// Placeholder when direct UDP endpoint is unset
    pub endpoint_unset: &'static str,
    /// Placeholder when a saved profile has no direct endpoint
    pub endpoint_none: &'static str,
    /// Live speed summary prefix
    pub speed_prefix: &'static str,
    /// Cumulative traffic summary prefix
    pub traffic_prefix: &'static str,
    /// Generic button: OK
    pub btn_ok: &'static str,
    /// Generic button: Save
    pub btn_save: &'static str,
    /// Generic button: Cancel
    pub btn_cancel: &'static str,
    /// Profile dialog button: Apply
    pub btn_apply: &'static str,
    /// Profile dialog button: Import `.conf`
    pub btn_import_conf: &'static str,
    /// Open-file panel title
    pub picker_title: &'static str,
    /// Profile dialog title
    pub profile_dialog_title: &'static str,
    /// Profile dialog description
    pub profile_dialog_info: &'static str,
    /// Empty profile list placeholder
    pub profile_list_empty: &'static str,
    /// WebSocket settings dialog title
    pub ws_dialog_title: &'static str,
    /// WebSocket settings dialog description
    pub ws_dialog_info: &'static str,
    /// Form label: server URL
    pub label_server_url: &'static str,
    /// Form label: HTTP upgrade path prefix
    pub label_path_prefix: &'static str,
    /// Form label: remote WireGuard target address
    pub label_remote_wg_addr: &'static str,
    /// Input placeholder: path prefix
    pub placeholder_path_prefix: &'static str,
    /// Input placeholder: remote WireGuard address
    pub placeholder_remote_wg_addr: &'static str,
    /// Checkbox label: verify TLS certificate
    pub label_tls_verify: &'static str,
    /// Alert title: configuration not ready
    pub alert_config_not_ready: &'static str,
    /// Alert title: transport mode switch failed
    pub alert_toggle_mode_failed: &'static str,
    /// Alert title: profile import failed
    pub alert_import_failed: &'static str,
    /// Alert title: profile activation failed
    pub alert_apply_failed: &'static str,
    /// Alert title: saving settings failed
    pub alert_save_failed: &'static str,
    /// Alert title: opening config file failed
    pub alert_open_config_failed: &'static str,
    /// Alert title: opening log file failed
    pub alert_open_log_failed: &'static str,
    /// Alert title: clearing log files failed
    pub alert_clear_logs_failed: &'static str,
    /// Alert title: helper install or update failed
    pub alert_install_failed: &'static str,
    /// Alert title: helper uninstall failed
    pub alert_uninstall_failed: &'static str,
    /// Notification title: profile applied
    pub notify_profile_applied_title: &'static str,
    /// Notification body prefix: active profile
    pub notify_profile_applied_prefix: &'static str,
    /// Notification title: helper installed and ready
    pub notify_server_installed_title: &'static str,
    /// Notification body: helper installed and ready
    pub notify_server_installed_body: &'static str,
    /// Notification title: helper uninstalled
    pub notify_helper_uninstalled_title: &'static str,
    /// Notification body: helper uninstalled
    pub notify_helper_uninstalled_body: &'static str,
    /// Notification title: logs cleared
    pub notify_logs_cleared_title: &'static str,
    /// Notification body: logs cleared
    pub notify_logs_cleared_body: &'static str,
}

impl Messages {
    /// Formats the disconnected configuration summary line
    pub fn format_config_summary(&self, cfg: &AppConfig) -> String {
        let mode = if cfg.wstunnel.enabled {
            format!("WS ({})", cfg.wstunnel.server_url)
        } else {
            let ep = cfg.wireguard.endpoint.as_deref().unwrap_or(self.endpoint_unset);
            format!("UDP ({ep})")
        };
        format!("{}: {} ({}) · {mode}", self.profile_prefix, cfg.wireguard.name, cfg.wireguard.address)
    }

    /// Formats the active session profile summary line
    pub fn format_active_profile(&self, name: &str, ip: &str, endpoint: &str) -> String {
        format!("{}: {name} ({ip}) · {endpoint}", self.profile_prefix)
    }

    /// Formats the live upload/download speed line
    pub fn format_speed(&self, tx: &str, rx: &str) -> String {
        format!("{}: ↑{tx}  ↓{rx}", self.speed_prefix)
    }

    /// Formats the cumulative upload/download traffic line
    pub fn format_traffic(&self, tx: &str, rx: &str) -> String {
        format!("{}: ↑{tx}  ↓{rx}", self.traffic_prefix)
    }

    /// Formats the connected status line with transport mode and handshake age
    pub fn format_connected(&self, wstunnel_enabled: bool, hs_secs: u64) -> String {
        let mode = if wstunnel_enabled { self.mode_ws } else { self.mode_udp };
        format!("{} ({mode}) · {}{hs_secs}{}", self.status_connected_prefix, self.handshake_prefix, self.handshake_suffix)
    }

    /// Formats the handshaking status line with transport mode
    pub fn format_handshaking(&self, wstunnel_enabled: bool) -> String {
        let mode = if wstunnel_enabled { self.mode_ws } else { self.mode_udp };
        format!("{} ({mode})...", self.status_handshaking_prefix)
    }

    /// Formats the error status line
    pub fn format_error(&self, err: &str) -> String {
        format!("{} ({err})", self.status_error_prefix)
    }
}

static ZH_CN: Messages = Messages {
    tooltip: "Wisp - WireGuard 与 WebSocket 隧道",
    menu_connect: "连接隧道",
    menu_disconnect: "断开隧道",
    menu_enable_wstunnel: "启用 WebSocket 穿透",
    menu_show_bar_speed: "状态栏显示网速",
    menu_wg_profiles: "WireGuard 节点配置...",
    menu_ws_settings: "WebSocket 穿透设置...",
    menu_open_config: "打开配置文件 (config.toml)...",
    menu_logs: "查看日志",
    menu_core_log: "内核日志 (tunnel.log)",
    menu_app_log: "应用日志 (app.log)",
    menu_clear_logs: "清理日志",
    menu_install_server: "安装后台服务...",
    menu_update_server: "更新后台服务...",
    menu_uninstall_server: "卸载后台服务...",
    menu_language: "语言",
    lang_auto: "跟随系统",
    lang_zh_cn: "简体中文",
    lang_en: "English",
    menu_quit: "退出 Wisp",
    status_disconnected: "状态: 未连接",
    status_server_not_installed: "状态: 需要安装后台服务",
    status_server_outdated: "状态: 后台服务需要更新",
    status_starting: "状态: 正在启动隧道...",
    status_error_prefix: "状态: 异常",
    status_handshaking_prefix: "状态: 正在握手",
    status_connected_prefix: "状态: 已连接",
    handshake_prefix: "握手 ",
    handshake_suffix: "s 前",
    mode_ws: "WS 穿透",
    mode_udp: "UDP 直连",
    profile_prefix: "节点",
    endpoint_unset: "未设置 Endpoint",
    endpoint_none: "无直连端点",
    speed_prefix: "速率",
    traffic_prefix: "流量",
    btn_ok: "确定",
    btn_save: "保存",
    btn_cancel: "取消",
    btn_apply: "应用配置",
    btn_import_conf: "导入 .conf...",
    picker_title: "选择 WireGuard 配置文件 (.conf 或 .toml)",
    profile_dialog_title: "WireGuard 节点配置",
    profile_dialog_info: "从列表中选择要应用的 WireGuard 节点，或导入新的 .conf 配置文件：",
    profile_list_empty: "暂无已导入的节点配置\n请点击下方「导入 .conf...」添加",
    ws_dialog_title: "WebSocket 穿透参数设置",
    ws_dialog_info: "配置远端 wstunnel 服务端连接信息（支持 ⌘V 粘贴与 Tab 切换）：",
    label_server_url: "服务端地址:",
    label_path_prefix: "升级路径前缀:",
    label_remote_wg_addr: "远端 WG 地址:",
    placeholder_path_prefix: "v1 或自定义密钥前缀",
    placeholder_remote_wg_addr: "127.0.0.1:51820 或内网IP:端口",
    label_tls_verify: "严格校验服务端 TLS 证书",
    alert_config_not_ready: "配置尚未就绪",
    alert_toggle_mode_failed: "切换模式失败",
    alert_import_failed: "导入配置失败",
    alert_apply_failed: "应用节点失败",
    alert_save_failed: "保存参数失败",
    alert_open_config_failed: "打开配置文件失败",
    alert_open_log_failed: "打开日志文件失败",
    alert_clear_logs_failed: "清理日志文件失败",
    alert_install_failed: "安装或更新后台服务失败",
    alert_uninstall_failed: "卸载后台服务失败",
    notify_profile_applied_title: "已应用节点配置",
    notify_profile_applied_prefix: "当前节点",
    notify_server_installed_title: "后台服务已就绪",
    notify_server_installed_body: "已安装并启动 io.github.zen1f.wisp.helper 系统服务",
    notify_helper_uninstalled_title: "后台服务已卸载",
    notify_helper_uninstalled_body: "已移除 io.github.zen1f.wisp.helper 系统服务",
    notify_logs_cleared_title: "日志已清理",
    notify_logs_cleared_body: "已清空内核日志与应用日志",
};

static EN: Messages = Messages {
    tooltip: "Wisp - WireGuard & WebSocket Tunnel",
    menu_connect: "Connect",
    menu_disconnect: "Disconnect",
    menu_enable_wstunnel: "Enable WebSocket Tunnel",
    menu_show_bar_speed: "Show Speed in Menu Bar",
    menu_wg_profiles: "WireGuard Profiles...",
    menu_ws_settings: "WebSocket Settings...",
    menu_open_config: "Open Config (config.toml)...",
    menu_logs: "Logs",
    menu_core_log: "Core Log (tunnel.log)",
    menu_app_log: "App Log (app.log)",
    menu_clear_logs: "Clear Logs",
    menu_install_server: "Install Helper Service...",
    menu_update_server: "Update Helper Service...",
    menu_uninstall_server: "Uninstall Helper Service...",
    menu_language: "Language",
    lang_auto: "System Default",
    lang_zh_cn: "简体中文",
    lang_en: "English",
    menu_quit: "Quit Wisp",
    status_disconnected: "Status: Disconnected",
    status_server_not_installed: "Status: Helper Service Required",
    status_server_outdated: "Status: Helper Update Required",
    status_starting: "Status: Starting...",
    status_error_prefix: "Status: Error",
    status_handshaking_prefix: "Status: Handshaking",
    status_connected_prefix: "Status: Connected",
    handshake_prefix: "Handshake ",
    handshake_suffix: "s ago",
    mode_ws: "WS Tunnel",
    mode_udp: "Direct UDP",
    profile_prefix: "Profile",
    endpoint_unset: "No Endpoint",
    endpoint_none: "No Direct Endpoint",
    speed_prefix: "Speed",
    traffic_prefix: "Traffic",
    btn_ok: "OK",
    btn_save: "Save",
    btn_cancel: "Cancel",
    btn_apply: "Apply",
    btn_import_conf: "Import .conf...",
    picker_title: "Choose WireGuard Config (.conf or .toml)",
    profile_dialog_title: "WireGuard Profiles",
    profile_dialog_info: "Select a WireGuard profile to apply, or import a new .conf file:",
    profile_list_empty: "No imported profiles yet.\nClick \"Import .conf...\" below to add one.",
    ws_dialog_title: "WebSocket Tunnel Settings",
    ws_dialog_info: "Configure remote wstunnel server settings (⌘V paste & Tab supported):",
    label_server_url: "Server URL:",
    label_path_prefix: "Path Prefix:",
    label_remote_wg_addr: "Remote WG:",
    placeholder_path_prefix: "v1 or custom secret path",
    placeholder_remote_wg_addr: "127.0.0.1:51820 or host:port",
    label_tls_verify: "Verify Server TLS Certificate",
    alert_config_not_ready: "Configuration Not Ready",
    alert_toggle_mode_failed: "Failed to Switch Mode",
    alert_import_failed: "Failed to Import Profile",
    alert_apply_failed: "Failed to Apply Profile",
    alert_save_failed: "Failed to Save Settings",
    alert_open_config_failed: "Failed to Open Config File",
    alert_open_log_failed: "Failed to Open Log File",
    alert_clear_logs_failed: "Failed to Clear Logs",
    alert_install_failed: "Failed to Install Helper",
    alert_uninstall_failed: "Failed to Uninstall Helper",
    notify_profile_applied_title: "Profile Applied",
    notify_profile_applied_prefix: "Active profile",
    notify_server_installed_title: "Helper Service Ready",
    notify_server_installed_body: "Installed and started io.github.zen1f.wisp.helper system service",
    notify_helper_uninstalled_title: "Helper Service Uninstalled",
    notify_helper_uninstalled_body: "Removed io.github.zen1f.wisp.helper system service",
    notify_logs_cleared_title: "Logs Cleared",
    notify_logs_cleared_body: "Cleared core and app log files",
};
