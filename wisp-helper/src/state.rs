use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use anyhow::{Result, anyhow};
use wisp_helper_ctl::{ComponentStatus, ConnectionState, SessionNotice, SessionNoticeKind, SessionSpec, SessionStatus, TrafficSpeed, TunnelComponent};

use crate::transport::wireguard;

/// Lifecycle phase of a single tunnel session
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionPhase {
    /// Establishing transport and awaiting the initial WireGuard handshake
    Connecting,
    /// Handshake completed and tunnel traffic is active
    Connected,
    /// Active tunnel interrupted and attempting to reconnect
    Reconnecting,
    /// Terminated by an unrecoverable error
    Failed(String),
    /// Stopped cleanly or due to a host network conflict
    Stopped,
}

/// Shared operational state of a single tunnel session
pub struct SessionState {
    spec: SessionSpec,
    endpoint_display: String,

    phase: RwLock<SessionPhase>,
    metrics: Arc<wireguard::Metrics>,
}

impl SessionState {
    /// Creates a session state starting in [`SessionPhase::Connecting`] for `spec` and `metrics`
    pub fn new(spec: SessionSpec, metrics: Arc<wireguard::Metrics>) -> Result<Self> {
        let endpoint_display = format_endpoint_display(&spec)?;
        Ok(Self {
            spec,
            metrics,
            endpoint_display,
            phase: RwLock::new(SessionPhase::Connecting),
        })
    }

    /// Returns the immutable launch specification of this session
    pub fn spec(&self) -> &SessionSpec {
        &self.spec
    }

    /// Returns the shared WireGuard transport counters for this session
    pub fn metrics(&self) -> &Arc<wireguard::Metrics> {
        &self.metrics
    }

    /// Returns the WireGuard `allowed_ips` list configured for this session
    pub fn allowed_ips(&self) -> &[String] {
        &self.spec.wireguard.allowed_ips
    }

    /// Returns the profile name identifying this session
    pub fn profile_name(&self) -> &str {
        &self.spec.wireguard.profile_name
    }

    /// Reports whether this session has not reached a terminal phase
    pub fn is_active(&self) -> bool {
        self.phase.read().unwrap().is_active()
    }

    /// Transitions into [`SessionPhase::Connected`] and returns a connect or reconnect notice on state change
    pub fn mark_connected(&self) -> Option<SessionNotice> {
        let mut guard = self.phase.write().unwrap();
        let kind = match *guard {
            SessionPhase::Connecting => SessionNoticeKind::Connected,
            SessionPhase::Reconnecting => SessionNoticeKind::Reconnected,
            SessionPhase::Connected | SessionPhase::Failed(_) | SessionPhase::Stopped => return None,
        };
        *guard = SessionPhase::Connected;
        drop(guard);

        Some(self.build_notice(kind, String::new()))
    }

    /// Clears live speed and handshake age, and transitions `Connected -> Reconnecting` with a notice
    pub fn mark_reconnecting(&self, reason: impl Into<String>) -> Option<SessionNotice> {
        self.metrics.reset_live();

        let mut guard = self.phase.write().unwrap();
        if *guard != SessionPhase::Connected {
            return None;
        }
        *guard = SessionPhase::Reconnecting;
        drop(guard);

        Some(self.build_notice(SessionNoticeKind::Reconnecting, reason.into()))
    }

    /// Clears live metrics, transitions an active session into [`SessionPhase::Failed`], and emits a failure notice
    pub fn mark_failed(&self, reason: impl Into<String>) -> Option<SessionNotice> {
        self.metrics.reset_live();
        let reason = reason.into();

        let mut guard = self.phase.write().unwrap();
        if !guard.is_active() {
            return None;
        }
        *guard = SessionPhase::Failed(reason.clone());
        drop(guard);

        Some(self.build_notice(SessionNoticeKind::SessionFailed, reason))
    }

    /// Clears live metrics, transitions an active session into [`SessionPhase::Stopped`], and emits a conflict notice
    pub fn mark_conflict(&self, reason: impl Into<String>) -> Option<SessionNotice> {
        self.metrics.reset_live();

        let mut guard = self.phase.write().unwrap();
        if !guard.is_active() {
            return None;
        }
        *guard = SessionPhase::Stopped;
        drop(guard);

        Some(self.build_notice(SessionNoticeKind::NetworkConflict, reason.into()))
    }

    /// Clears live metrics and transitions any active session into [`SessionPhase::Stopped`]
    pub fn mark_stopped(&self) {
        self.metrics.reset_live();

        let mut guard = self.phase.write().unwrap();
        if guard.is_active() {
            *guard = SessionPhase::Stopped;
        }
    }

    /// Captures a consistent operational status snapshot of this tunnel session
    pub fn status(&self) -> SessionStatus {
        let phase = self.phase.read().unwrap().clone();
        let wstunnel_enabled = self.spec.wstunnel.is_some();

        SessionStatus {
            tunnel_ip: self.spec.wireguard.address.clone(),
            profile_name: self.spec.wireguard.profile_name.clone(),
            endpoint_display: self.endpoint_display.clone(),
            wstunnel_enabled,
            connection_state: phase.connection_state(),
            speed: TrafficSpeed {
                tx_bps: self.metrics.tx_bps(),
                rx_bps: self.metrics.rx_bps(),
            },
            tx_bytes: self.metrics.tx_bytes(),
            rx_bytes: self.metrics.rx_bytes(),
            last_handshake_secs: self.metrics.last_handshake_secs(),
            components: phase.components(wstunnel_enabled),
        }
    }

    fn build_notice(&self, kind: SessionNoticeKind, reason: String) -> SessionNotice {
        SessionNotice {
            kind,
            reason,
            profile_name: self.spec.wireguard.profile_name.clone(),
        }
    }
}

impl SessionPhase {
    /// Reports whether this phase represents a non-terminal active session
    pub fn is_active(&self) -> bool {
        matches!(self, Self::Connecting | Self::Connected | Self::Reconnecting)
    }

    /// Maps this lifecycle phase to the client-facing [`ConnectionState`]
    pub fn connection_state(&self) -> ConnectionState {
        match self {
            Self::Connecting => ConnectionState::Connecting,
            Self::Connected => ConnectionState::Connected,
            Self::Reconnecting | Self::Failed(_) | Self::Stopped => ConnectionState::Reconnecting,
        }
    }

    /// Derives per-component statuses consistent with this lifecycle phase
    pub fn components(&self, wstunnel_enabled: bool) -> BTreeMap<TunnelComponent, ComponentStatus> {
        let (wg, ws) = match self {
            Self::Connecting => (ComponentStatus::Starting, ComponentStatus::Starting),
            Self::Connected => (ComponentStatus::Running, ComponentStatus::Running),
            Self::Reconnecting => (ComponentStatus::Reconnecting, ComponentStatus::Reconnecting),
            Self::Failed(reason) => (ComponentStatus::Failed(reason.clone()), ComponentStatus::Stopped),
            Self::Stopped => (ComponentStatus::Stopped, ComponentStatus::Stopped),
        };

        let wstunnel_status = if wstunnel_enabled { ws } else { ComponentStatus::Disabled };
        BTreeMap::from([(TunnelComponent::WireGuard, wg), (TunnelComponent::Wstunnel, wstunnel_status)])
    }
}

fn format_endpoint_display(spec: &SessionSpec) -> Result<String> {
    if let Some(ws) = &spec.wstunnel {
        return Ok(format!("WS ({})", ws.server_url));
    }

    let raw_ep =
        spec.wireguard.endpoint.as_deref().map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| anyhow!("missing wireguard endpoint in direct UDP mode"))?;
    Ok(format!("UDP ({raw_ep})"))
}

#[cfg(test)]
mod tests {
    use wisp_helper_ctl::{WireGuardSpec, WstunnelSpec};

    use super::*;

    fn sample_spec(wstunnel: bool) -> SessionSpec {
        SessionSpec {
            wireguard: WireGuardSpec {
                profile_name: String::from("home"),
                private_key: String::from("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
                preshared_key: None,
                peer_public_key: String::from("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="),
                endpoint: (!wstunnel).then(|| String::from("1.2.3.4:51820")),
                mtu: 1280,
                address: String::from("10.0.0.2"),
                netmask: String::from("255.255.255.0"),
                dns: Vec::new(),
                allowed_ips: vec![String::from("10.0.0.0/24")],
                persistent_keepalive: Some(25),
            },
            wstunnel: wstunnel.then(|| WstunnelSpec {
                server_url: String::from("wss://example.com"),
                path_prefix: String::from("tunnel"),
                remote_wg_addr: String::from("127.0.0.1:51820"),
                ping_frequency_sec: 30,
                tls_verify_certificate: true,
            }),
        }
    }

    #[test]
    fn test_connection_state_transitions_and_notice_dedup() {
        let metrics = Arc::new(wireguard::Metrics::new());
        let state = SessionState::new(sample_spec(true), Arc::clone(&metrics)).unwrap();

        assert!(state.is_active());
        assert_eq!(state.status().connection_state, ConnectionState::Connecting);
        assert_eq!(state.status().components.get(&TunnelComponent::WireGuard), Some(&ComponentStatus::Starting));
        assert_eq!(state.status().components.get(&TunnelComponent::Wstunnel), Some(&ComponentStatus::Starting));

        // Interrupting before the initial handshake keeps Connecting without emitting Reconnecting
        assert!(state.mark_reconnecting("host network changed").is_none());
        assert_eq!(state.status().connection_state, ConnectionState::Connecting);

        // First handshake: Connecting -> Connected
        let connected = state.mark_connected().unwrap();
        assert_eq!(connected.kind, SessionNoticeKind::Connected);
        assert_eq!(state.status().connection_state, ConnectionState::Connected);
        assert!(state.mark_connected().is_none());

        // Interrupt after Connected: Connected -> Reconnecting (debounced on repeat)
        metrics.record_speed(1024, 2048);
        metrics.record_handshake(Some(5));
        let reconnecting = state.mark_reconnecting("host network changed").unwrap();
        assert_eq!(reconnecting.kind, SessionNoticeKind::Reconnecting);
        assert_eq!(reconnecting.reason, "host network changed");
        assert!(state.mark_reconnecting("duplicate event").is_none());

        let status = state.status();
        assert_eq!(status.connection_state, ConnectionState::Reconnecting);
        assert_eq!(status.speed, TrafficSpeed::default());
        assert_eq!(status.last_handshake_secs, None);
        assert_eq!(status.components.get(&TunnelComponent::WireGuard), Some(&ComponentStatus::Reconnecting));

        // Recovery: Reconnecting -> Connected
        let reconnected = state.mark_connected().unwrap();
        assert_eq!(reconnected.kind, SessionNoticeKind::Reconnected);
        assert_eq!(state.status().connection_state, ConnectionState::Connected);
    }

    #[test]
    fn test_terminal_transitions_are_idempotent() {
        let metrics = Arc::new(wireguard::Metrics::new());
        let state = SessionState::new(sample_spec(false), metrics).unwrap();
        assert_eq!(state.status().components.get(&TunnelComponent::Wstunnel), Some(&ComponentStatus::Disabled));

        let failed = state.mark_failed("tun open failed").unwrap();
        assert_eq!(failed.kind, SessionNoticeKind::SessionFailed);
        assert_eq!(failed.reason, "tun open failed");
        assert!(!state.is_active());
        assert_eq!(state.status().components.get(&TunnelComponent::WireGuard), Some(&ComponentStatus::Failed(String::from("tun open failed"))));

        // Once terminal, further transitions emit no notice and do not overwrite Failed
        assert!(state.mark_connected().is_none());
        assert!(state.mark_conflict("overlap").is_none());
        state.mark_stopped();
        assert_eq!(state.status().components.get(&TunnelComponent::WireGuard), Some(&ComponentStatus::Failed(String::from("tun open failed"))));
    }
}
