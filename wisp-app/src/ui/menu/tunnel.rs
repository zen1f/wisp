use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::{Context, Result};
use tray_icon::menu::{CheckMenuItem, Menu, MenuId, MenuItem, Submenu};
use wisp_helper_ctl::{ComponentStatus, ConnectionState, DaemonStatus, SessionNotice, SessionNoticeKind, SessionStatus, TrafficSpeed};

use crate::config::{AppSettings, TunnelProfile};
use crate::ui::i18n::Messages;
use crate::ui::menu::Notifier;

/// Derived tunnel status returned to [`super::MenuBar`] for bar-title rendering
#[derive(Debug, Clone)]
pub struct TunnelViewState {
    pub active_count: usize,
    pub bar_speed: Option<String>,
}

/// Inbound tunnel domain controller port defined by [`TunnelMenu`]
pub trait TunnelController {
    fn launching_profiles(&self) -> BTreeSet<String>;
    fn active_sessions(&self) -> Vec<SessionStatus>;
    fn drain_session_notices(&self) -> Vec<SessionNotice>;
    fn settings(&self) -> AppSettings;
    fn profiles(&self) -> BTreeMap<String, TunnelProfile>;
    fn connect(&mut self, profile_name: &str) -> Result<()>;
    fn disconnect(&mut self, profile_name: &str) -> Result<()>;
    fn disconnect_all(&mut self) -> Result<()>;
}

struct TunnelSubmenu {
    submenu: Submenu,
    items: Vec<(String, CheckMenuItem)>,
    empty_item: Option<MenuItem>,
}

/// Multi-tunnel domain menu managing the summary status line, `Tunnels` submenu, and `Disconnect All` action
pub struct TunnelMenu {
    notifier: Arc<dyn Notifier>,
    controller: Box<dyn TunnelController>,

    status_entry: Option<MenuItem>,
    tunnels_submenu: Option<TunnelSubmenu>,
    disconnect_all_entry: Option<MenuItem>,

    active_names: BTreeSet<String>,
    last_status: String,
    last_submenu_title: String,
    last_disconnect_enabled: bool,
    last_profile_names: Vec<String>,
    last_row_labels: BTreeMap<String, String>,
}

impl TunnelMenu {
    /// Creates a tunnel domain menu backed by `controller` and `notifier`
    pub fn new(controller: Box<dyn TunnelController>, notifier: Arc<dyn Notifier>) -> Self {
        Self {
            notifier,
            controller,
            status_entry: None,
            tunnels_submenu: None,
            disconnect_all_entry: None,
            active_names: BTreeSet::new(),
            last_status: String::new(),
            last_submenu_title: String::new(),
            last_disconnect_enabled: false,
            last_profile_names: Vec::new(),
            last_row_labels: BTreeMap::new(),
        }
    }

    /// Returns whether any tunnel is currently connected or starting up
    pub fn is_active(&self) -> bool {
        !self.active_names.is_empty() || !self.controller.launching_profiles().is_empty()
    }

    /// Mounts the top read-only summary status line
    pub fn mount_status(&mut self, menu: &Menu, msg: &Messages, daemon_status: DaemonStatus) -> Result<()> {
        let status_text = summary_status_text(msg, daemon_status, &[], None, TrafficSpeed::default());
        let status = MenuItem::new(&status_text, false, None);
        menu.append(&status).context("failed to append tunnel status item")?;

        self.last_status = status_text;
        self.status_entry = Some(status);
        Ok(())
    }

    /// Mounts the `Tunnels (N/M)` submenu and `Disconnect All` action entry
    pub fn mount_actions(&mut self, menu: &Menu, msg: &Messages, daemon_status: DaemonStatus) -> Result<()> {
        let title = msg.format_tunnels_title(0, 0);
        let submenu = Submenu::new(&title, true);
        let disconnect_all = MenuItem::new(msg.menu_disconnect_all, false, None);

        menu.append(&submenu).context("failed to append tunnels submenu")?;
        menu.append(&disconnect_all).context("failed to append disconnect all item")?;

        self.last_submenu_title = title;
        self.last_disconnect_enabled = false;
        self.tunnels_submenu = Some(TunnelSubmenu {
            submenu,
            items: Vec::new(),
            empty_item: None,
        });
        self.disconnect_all_entry = Some(disconnect_all);
        let _ = self.sync(msg, daemon_status);
        Ok(())
    }

    /// Synchronizes summary status, per-tunnel submenu rows, and returns bar-title state
    pub fn sync(&mut self, msg: &Messages, daemon_status: DaemonStatus) -> TunnelViewState {
        for notice in self.controller.drain_session_notices() {
            ::log::info!("received session notice, profile={}, kind={:?}, reason={}", notice.profile_name, notice.kind, notice.reason);
            let (title, body) = format_session_notice(msg, &notice);
            self.notifier.notify(title, &body);
        }

        let profiles = self.controller.profiles();
        let sessions = self.controller.active_sessions();
        let launching = self.controller.launching_profiles();
        let settings = self.controller.settings();

        let active_sessions: BTreeMap<&str, &SessionStatus> = sessions.iter().map(|s| (s.profile_name.as_str(), s)).collect();
        self.active_names = sessions.iter().map(|s| s.profile_name.clone()).collect();

        let total_speed = aggregate_speed(sessions.iter().map(|s| s.speed));
        let active_count = sessions.len();
        let connected_count = sessions.iter().filter(|s| s.connection_state == ConnectionState::Connected).count();
        let daemon_ready = daemon_status == DaemonStatus::Ready;

        self.sync_submenu(msg, &profiles, &active_sessions, &launching, daemon_ready);
        self.set_disconnect_all_enabled(active_count > 0);

        let failed_reason = sessions.iter().find_map(|s| {
            s.components.values().find_map(|c| match c {
                ComponentStatus::Failed(err) => Some(err.as_str()),
                _ => None,
            })
        });

        let status_text = summary_status_text(msg, daemon_status, &sessions, failed_reason, total_speed);
        self.set_status(status_text);

        let bar_speed = (connected_count > 0 && settings.show_speed_in_bar).then(|| format_bar_speed(total_speed));

        TunnelViewState { active_count, bar_speed }
    }

    /// Re-translates static labels when the resolved UI locale changes
    pub fn retranslate(&mut self, msg: &Messages, daemon_status: DaemonStatus) {
        if let Some(disc) = &self.disconnect_all_entry {
            disc.set_text(msg.menu_disconnect_all);
        }
        if let Some(sub) = &self.tunnels_submenu
            && let Some(empty) = &sub.empty_item
        {
            empty.set_text(msg.menu_no_profiles);
        }
        self.last_row_labels.clear();
        self.last_submenu_title.clear();
        let _ = self.sync(msg, daemon_status);
    }

    /// Handles clicks on `Disconnect All` or any tunnel row inside the `Tunnels` submenu
    pub fn on_click(&mut self, menu_id: &MenuId, daemon_status: DaemonStatus) -> Result<bool> {
        if let Some(disc) = &self.disconnect_all_entry
            && menu_id == disc.id()
        {
            self.controller.disconnect_all()?;
            return Ok(true);
        }

        if let Some(target_name) = self.find_clicked_profile(menu_id) {
            if self.active_names.contains(&target_name) {
                self.controller.disconnect(&target_name)?;
                return Ok(true);
            }
            if daemon_status != DaemonStatus::Ready {
                return Ok(true);
            }
            self.controller.connect(&target_name)?;
            return Ok(true);
        }

        Ok(false)
    }

    /// Stops all active tunnel sessions during application shutdown
    pub fn disconnect_if_connected(&mut self) {
        if !self.active_names.is_empty() {
            let _ = self.controller.disconnect_all();
        }
    }

    fn sync_submenu(
        &mut self,
        msg: &Messages,
        profiles: &BTreeMap<String, TunnelProfile>,
        active_sessions: &BTreeMap<&str, &SessionStatus>,
        launching: &BTreeSet<String>,
        daemon_ready: bool,
    ) {
        let Some(sub) = &mut self.tunnels_submenu else {
            return;
        };

        let next_title = msg.format_tunnels_title(active_sessions.len(), profiles.len());
        if self.last_submenu_title != next_title {
            sub.submenu.set_text(&next_title);
            self.last_submenu_title = next_title;
        }

        let names: Vec<String> = profiles.keys().cloned().collect();
        if names != self.last_profile_names || (sub.items.is_empty() && sub.empty_item.is_none()) {
            for (_, item) in sub.items.drain(..) {
                let _ = sub.submenu.remove(&item);
            }
            if let Some(empty) = sub.empty_item.take() {
                let _ = sub.submenu.remove(&empty);
            }
            self.last_row_labels.clear();

            if names.is_empty() {
                let empty = MenuItem::new(msg.menu_no_profiles, false, None);
                let _ = sub.submenu.append(&empty);
                sub.empty_item = Some(empty);
            } else {
                for name in &names {
                    let Some(cfg) = profiles.get(name) else {
                        continue;
                    };
                    let session = active_sessions.get(name.as_str()).copied();
                    let is_launching = launching.contains(name);
                    let label = format_tunnel_row_label(msg, name, cfg, session);
                    let enabled = session.is_some() || (daemon_ready && !is_launching);
                    let item = CheckMenuItem::new(&label, enabled, session.is_some(), None);
                    let _ = sub.submenu.append(&item);
                    self.last_row_labels.insert(name.clone(), label);
                    sub.items.push((name.clone(), item));
                }
            }
            self.last_profile_names = names;
            return;
        }

        for (name, item) in &sub.items {
            let Some(cfg) = profiles.get(name) else {
                continue;
            };
            let session = active_sessions.get(name.as_str()).copied();
            let is_launching = launching.contains(name);
            let label = format_tunnel_row_label(msg, name, cfg, session);

            if self.last_row_labels.get(name).map(String::as_str) != Some(label.as_str()) {
                item.set_text(&label);
                self.last_row_labels.insert(name.clone(), label);
            }
            item.set_checked(session.is_some());
            item.set_enabled(session.is_some() || (daemon_ready && !is_launching));
        }
    }

    fn find_clicked_profile(&self, menu_id: &MenuId) -> Option<String> {
        let sub = self.tunnels_submenu.as_ref()?;
        sub.items.iter().find(|(_, item)| item.id() == menu_id).map(|(name, _)| name.clone())
    }

    fn set_disconnect_all_enabled(&mut self, enabled: bool) {
        if self.last_disconnect_enabled != enabled {
            if let Some(entry) = &self.disconnect_all_entry {
                entry.set_enabled(enabled);
            }
            self.last_disconnect_enabled = enabled;
        }
    }

    fn set_status(&mut self, text: String) {
        if self.last_status != text {
            if let Some(entry) = &self.status_entry {
                entry.set_text(&text);
            }
            self.last_status = text;
        }
    }
}

fn format_session_notice(msg: &Messages, notice: &SessionNotice) -> (&'static str, String) {
    match notice.kind {
        SessionNoticeKind::Connected => (msg.notify_connected_title, msg.format_tunnel_connected(&notice.profile_name)),
        SessionNoticeKind::Reconnecting => (msg.notify_reconnecting_title, msg.format_tunnel_reconnecting(&notice.profile_name, &notice.reason)),
        SessionNoticeKind::Reconnected => (msg.notify_reconnected_title, msg.format_tunnel_reconnected(&notice.profile_name)),
        SessionNoticeKind::NetworkConflict => (msg.notify_network_disconnected_title, msg.format_network_disconnected(&notice.profile_name, &notice.reason)),
        SessionNoticeKind::SessionFailed => (msg.notify_session_failed_title, msg.format_tunnel_failed(&notice.profile_name, &notice.reason)),
    }
}

fn summary_status_text(
    msg: &Messages,
    daemon_status: DaemonStatus,
    sessions: &[SessionStatus],
    failed_reason: Option<&str>,
    total_speed: TrafficSpeed,
) -> String {
    match daemon_status {
        DaemonStatus::NotInstalled => return msg.status_daemon_not_installed.to_string(),
        DaemonStatus::Outdated => return msg.status_daemon_outdated.to_string(),
        DaemonStatus::Ready => {}
    }

    if let Some(err) = failed_reason {
        return msg.format_error(err);
    }

    if sessions.is_empty() {
        return msg.status_disconnected.to_string();
    }

    let connected = sessions.iter().filter(|s| s.connection_state == ConnectionState::Connected).count();
    let reconnecting = sessions.iter().filter(|s| s.connection_state == ConnectionState::Reconnecting).count();
    let connecting = sessions.len().saturating_sub(connected + reconnecting);

    if connected == 0 && reconnecting > 0 {
        return msg.format_multi_reconnecting(reconnecting + connecting);
    }
    if connected == 0 {
        return msg.format_multi_connecting(connecting);
    }

    let speed_summary = format!("↑{} ↓{}", format_compact_rate(total_speed.tx_bps), format_compact_rate(total_speed.rx_bps));
    if reconnecting + connecting > 0 {
        return msg.format_multi_connected_and_reconnecting(connected, reconnecting + connecting, &speed_summary);
    }

    msg.format_multi_connected(connected, &speed_summary)
}

fn aggregate_speed(speeds: impl IntoIterator<Item = TrafficSpeed>) -> TrafficSpeed {
    speeds.into_iter().fold(TrafficSpeed::default(), |acc, s| TrafficSpeed {
        tx_bps: acc.tx_bps.saturating_add(s.tx_bps),
        rx_bps: acc.rx_bps.saturating_add(s.rx_bps),
    })
}

fn format_tunnel_row_label(msg: &Messages, name: &str, profile: &TunnelProfile, session: Option<&SessionStatus>) -> String {
    let ws = session.map_or(profile.wstunnel.enabled, |s| s.wstunnel_enabled);
    let mode = if ws { "WS" } else { "UDP" };
    let ip = session.map_or(profile.wireguard.address.as_str(), |s| s.tunnel_ip.as_str());

    let Some(active) = session else {
        return format!("{name}  ·  {mode} · {ip}");
    };

    match active.connection_state {
        ConnectionState::Connected => {
            format!("{name}  ·  {mode} · {ip} · ↑{} ↓{}", format_compact_rate(active.speed.tx_bps), format_compact_rate(active.speed.rx_bps))
        }
        ConnectionState::Connecting => format!("{name}  ·  {mode} · {ip} · {}", msg.profile_connecting_badge),
        ConnectionState::Reconnecting => format!("{name}  ·  {mode} · {ip} · {}", msg.profile_reconnecting_badge),
    }
}

fn format_bar_speed(speed: TrafficSpeed) -> String {
    format!(" ↑{} ↓{}", format_compact_rate(speed.tx_bps), format_compact_rate(speed.rx_bps))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_compact_and_aggregate_rates() {
        assert_eq!(format_compact_rate(512), "512B");
        assert_eq!(format_compact_rate(4096), "4K");
        assert_eq!(
            format_bar_speed(TrafficSpeed {
                tx_bps: 2048,
                rx_bps: 1024 * 1024
            }),
            " ↑2K ↓1.0M"
        );

        let speeds = [TrafficSpeed { tx_bps: 100, rx_bps: 200 }, TrafficSpeed { tx_bps: 50, rx_bps: 300 }];
        assert_eq!(aggregate_speed(speeds), TrafficSpeed { tx_bps: 150, rx_bps: 500 });
    }

    #[test]
    fn test_summary_status_text_reflects_connection_states() {
        let msg = crate::ui::i18n::Locale::En.messages();
        let make_session = |name: &str, state: ConnectionState| SessionStatus {
            tunnel_ip: String::from("10.0.0.2"),
            profile_name: name.to_owned(),
            endpoint_display: String::from("WS (wss://example.com)"),
            wstunnel_enabled: true,
            connection_state: state,
            speed: TrafficSpeed::default(),
            tx_bytes: 0,
            rx_bytes: 0,
            last_handshake_secs: None,
            components: BTreeMap::new(),
        };

        assert_eq!(summary_status_text(msg, DaemonStatus::Ready, &[], None, TrafficSpeed::default()), msg.status_disconnected);

        let connecting = [make_session("a", ConnectionState::Connecting)];
        assert_eq!(summary_status_text(msg, DaemonStatus::Ready, &connecting, None, TrafficSpeed::default()), "Status: Handshaking (1)...");

        let reconnecting = [make_session("a", ConnectionState::Reconnecting)];
        assert_eq!(summary_status_text(msg, DaemonStatus::Ready, &reconnecting, None, TrafficSpeed::default()), "Status: Reconnecting (1)...");

        let mixed = [make_session("a", ConnectionState::Connected), make_session("b", ConnectionState::Reconnecting)];
        assert_eq!(summary_status_text(msg, DaemonStatus::Ready, &mixed, None, TrafficSpeed::default()), "Status: Connected (1) · Reconnecting (1) · ↑0B ↓0B");
    }
}
