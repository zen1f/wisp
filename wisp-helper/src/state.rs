use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use wisp_helper_ctl::{ComponentStatus, ConnectionState, SessionNotice, SessionNoticeKind, SessionStatus, TrafficSpeed, TunnelComponent};

use crate::transport::wireguard;

const MAX_PENDING_NOTICES: usize = 64;

/// Shared session state store aggregating subsystem statuses, connection state transitions, notices, and WireGuard metrics
pub struct StateStore {
    notices: Arc<Mutex<Vec<SessionNotice>>>,
    components: RwLock<BTreeMap<TunnelComponent, ComponentStatus>>,
    wg_metrics: Arc<wireguard::Metrics>,
    connection_state: RwLock<ConnectionState>,

    tunnel_ip: RwLock<String>,
    profile_name: RwLock<String>,
    endpoint_display: RwLock<String>,
    wstunnel_enabled: AtomicBool,
}

impl StateStore {
    /// Creates a state store starting in [`ConnectionState::Connecting`] bound to `wg_metrics` and shared `notices`
    pub fn new(wg_metrics: Arc<wireguard::Metrics>, notices: Arc<Mutex<Vec<SessionNotice>>>) -> Self {
        Self {
            notices,
            wg_metrics,
            components: RwLock::new(BTreeMap::new()),
            connection_state: RwLock::new(ConnectionState::Connecting),
            tunnel_ip: RwLock::new("10.0.0.2".to_string()),
            profile_name: RwLock::new("default".to_string()),
            endpoint_display: RwLock::new(String::new()),
            wstunnel_enabled: AtomicBool::new(false),
        }
    }

    /// Populates immutable session metadata for the active profile and transport mode
    pub fn init_meta(&self, wstunnel_enabled: bool, profile_name: &str, tunnel_ip: &str, endpoint_display: &str) {
        self.wstunnel_enabled.store(wstunnel_enabled, Ordering::Relaxed);
        *self.profile_name.write().unwrap() = profile_name.to_string();
        *self.tunnel_ip.write().unwrap() = tunnel_ip.to_string();
        *self.endpoint_display.write().unwrap() = endpoint_display.to_string();
    }

    /// Updates the operational status of a tunnel subsystem component
    pub fn set_status(&self, component: TunnelComponent, status: ComponentStatus) {
        self.components.write().unwrap().insert(component, status);
    }

    /// Transitions the session into [`ConnectionState::Connected`] and queues a connect or reconnect notice on state change
    pub fn mark_connected(&self) {
        let notice_kind = {
            let mut guard = self.connection_state.write().unwrap();
            match *guard {
                ConnectionState::Connecting => {
                    *guard = ConnectionState::Connected;
                    Some(SessionNoticeKind::Connected)
                }
                ConnectionState::Reconnecting => {
                    *guard = ConnectionState::Connected;
                    Some(SessionNoticeKind::Reconnected)
                }
                ConnectionState::Connected => None,
            }
        };

        if let Some(kind) = notice_kind {
            self.push_notice(kind, String::new());
        }
    }

    /// Clears live speed and handshake age, and transitions `Connected -> Reconnecting` with a notice
    pub fn mark_reconnecting(&self, reason: impl Into<String>) {
        self.wg_metrics.record_speed(0, 0);
        self.wg_metrics.record_handshake(None);

        let should_notify = {
            let mut guard = self.connection_state.write().unwrap();
            if *guard == ConnectionState::Connected {
                *guard = ConnectionState::Reconnecting;
                true
            } else {
                false
            }
        };

        if should_notify {
            self.push_notice(SessionNoticeKind::Reconnecting, reason.into());
        }
    }

    /// Queues a terminal session notice when the session stops due to conflict or fatal error
    pub fn emit_terminal_notice(&self, kind: SessionNoticeKind, reason: impl Into<String>) {
        self.push_notice(kind, reason.into());
    }

    /// Captures a consistent operational status of the current tunnel session
    pub fn status(&self) -> SessionStatus {
        SessionStatus {
            tunnel_ip: self.tunnel_ip.read().unwrap().clone(),
            profile_name: self.profile_name.read().unwrap().clone(),
            endpoint_display: self.endpoint_display.read().unwrap().clone(),
            wstunnel_enabled: self.wstunnel_enabled.load(Ordering::Relaxed),
            connection_state: *self.connection_state.read().unwrap(),
            speed: TrafficSpeed {
                tx_bps: self.wg_metrics.tx_bps(),
                rx_bps: self.wg_metrics.rx_bps(),
            },
            tx_bytes: self.wg_metrics.tx_bytes(),
            rx_bytes: self.wg_metrics.rx_bytes(),
            last_handshake_secs: self.wg_metrics.last_handshake_secs(),
            components: self.components.read().unwrap().clone(),
        }
    }

    fn push_notice(&self, kind: SessionNoticeKind, reason: String) {
        let profile_name = self.profile_name.read().unwrap().clone();
        log::info!("queued session notice, profile={profile_name}, kind={kind:?}, reason={reason}");

        let Ok(mut queue) = self.notices.lock() else {
            return;
        };
        if queue.len() >= MAX_PENDING_NOTICES {
            queue.remove(0);
        }
        queue.push(SessionNotice { kind, reason, profile_name });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_connection_state_transitions_and_notice_dedup() {
        let metrics = Arc::new(wireguard::Metrics::new());
        let notices = Arc::new(Mutex::new(Vec::new()));
        let store = StateStore::new(Arc::clone(&metrics), Arc::clone(&notices));
        store.init_meta(true, "home", "10.0.0.2", "WS (wss://example.com)");

        assert_eq!(store.status().connection_state, ConnectionState::Connecting);

        // Interrupting before the initial handshake keeps Connecting without emitting Reconnecting
        store.mark_reconnecting("host network changed");
        assert_eq!(store.status().connection_state, ConnectionState::Connecting);
        assert!(notices.lock().unwrap().is_empty());

        // First handshake: Connecting -> Connected
        store.mark_connected();
        assert_eq!(store.status().connection_state, ConnectionState::Connected);
        store.mark_connected();

        // Interrupt after Connected: Connected -> Reconnecting (debounced on repeat)
        metrics.record_speed(1024, 2048);
        metrics.record_handshake(Some(5));
        store.mark_reconnecting("host network changed");
        store.mark_reconnecting("duplicate event");

        let status = store.status();
        assert_eq!(status.connection_state, ConnectionState::Reconnecting);
        assert_eq!(status.speed, TrafficSpeed::default());
        assert_eq!(status.last_handshake_secs, None);

        // Recovery: Reconnecting -> Connected
        store.mark_connected();
        assert_eq!(store.status().connection_state, ConnectionState::Connected);

        let drained = std::mem::take(&mut *notices.lock().unwrap());
        let kinds: Vec<SessionNoticeKind> = drained.iter().map(|n| n.kind).collect();
        assert_eq!(kinds, vec![SessionNoticeKind::Connected, SessionNoticeKind::Reconnecting, SessionNoticeKind::Reconnected]);
        assert_eq!(drained[1].reason, "host network changed");
    }

    #[test]
    fn test_notice_queue_drops_oldest_when_full() {
        let metrics = Arc::new(wireguard::Metrics::new());
        let notices = Arc::new(Mutex::new(Vec::new()));
        let store = StateStore::new(metrics, Arc::clone(&notices));
        store.init_meta(false, "home", "10.0.0.2", "UDP (1.2.3.4:51820)");

        for idx in 0..(MAX_PENDING_NOTICES + 5) {
            store.emit_terminal_notice(SessionNoticeKind::SessionFailed, format!("err-{idx}"));
        }

        let queue = notices.lock().unwrap();
        assert_eq!(queue.len(), MAX_PENDING_NOTICES);
        assert_eq!(queue.first().unwrap().reason, "err-5");
        assert_eq!(queue.last().unwrap().reason, format!("err-{}", MAX_PENDING_NOTICES + 4));
    }
}
