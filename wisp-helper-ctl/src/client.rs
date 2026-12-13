use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};

use crate::protocol::{ControlCmd, ControlResponse};
use crate::{SessionNotice, SessionSpec, SessionStatus};

const QUERY_TIMEOUT: Duration = Duration::from_millis(600);
const MUTATION_TIMEOUT: Duration = Duration::from_secs(15);

/// Client-side IPC transport port owned by [`Client`]
pub(crate) trait Transport: Send + Sync {
    fn is_available(&self) -> bool;
    fn send(&self, request: &str, timeout: Duration) -> Result<String>;
}

/// Synchronous control-plane client for commanding and querying the running helper daemon
#[derive(Clone)]
pub struct Client {
    timeout: Duration,
    transport: Arc<dyn Transport>,
}

impl Client {
    pub(crate) fn with_transport(transport: Arc<dyn Transport>) -> Self {
        Self {
            transport,
            timeout: QUERY_TIMEOUT,
        }
    }

    /// Returns whether the control endpoint currently appears available
    pub fn is_reachable(&self) -> bool {
        self.transport.is_available()
    }

    /// Queries the version reported by the running helper daemon
    pub fn query_version(&self) -> Option<String> {
        if !self.transport.is_available() {
            return None;
        }
        self.send_command(&ControlCmd::QueryVersion, self.timeout).ok()?.into_version()
    }

    /// Validates `spec` and synchronously submits a tunnel session start command
    pub fn start_session(&self, spec: SessionSpec) -> Result<()> {
        spec.validate()?;
        self.send_command(&ControlCmd::Start(Box::new(spec)), MUTATION_TIMEOUT)?.into_ack()
    }

    /// Stops a single active tunnel session identified by `profile_name`
    pub fn stop_session(&self, profile_name: &str) -> Result<()> {
        self.send_command(&ControlCmd::Stop(profile_name.to_owned()), MUTATION_TIMEOUT)?.into_ack()
    }

    /// Stops all active tunnel sessions while leaving the helper daemon running in standby
    pub fn stop_all_sessions(&self) -> Result<()> {
        self.send_command(&ControlCmd::StopAll, MUTATION_TIMEOUT)?.into_ack()
    }

    /// Lists statuses of all active tunnel sessions, returning empty when idle or unavailable
    pub fn list_active_sessions(&self) -> Vec<SessionStatus> {
        if !self.transport.is_available() {
            return Vec::new();
        }
        self.send_command(&ControlCmd::QueryStatus, self.timeout).ok().map_or_else(Vec::new, ControlResponse::into_sessions)
    }

    /// Drains pending auto-disconnect notices from the helper daemon, returning empty when idle or unavailable
    pub fn drain_session_notices(&self) -> Vec<SessionNotice> {
        if !self.transport.is_available() {
            return Vec::new();
        }
        self.send_command(&ControlCmd::DrainNotices, self.timeout).ok().map_or_else(Vec::new, ControlResponse::into_notices)
    }

    fn send_command(&self, cmd: &ControlCmd, timeout: Duration) -> Result<ControlResponse> {
        let payload = serde_json::to_string(cmd).context("failed to serialize control command")?;
        let line = self.transport.send(&payload, timeout)?;
        let resp: ControlResponse = serde_json::from_str(&line).context("failed to parse control response")?;
        Ok(resp)
    }
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client").field("timeout", &self.timeout).finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use anyhow::anyhow;

    use super::*;
    use crate::{ComponentStatus, ConnectionState, SessionNoticeKind, TrafficSpeed, TunnelComponent, WireGuardSpec};

    struct StubTransport {
        available: bool,
        responder: Box<dyn Fn(ControlCmd) -> Result<ControlResponse> + Send + Sync>,
    }

    impl Transport for StubTransport {
        fn is_available(&self) -> bool {
            self.available
        }

        fn send(&self, request: &str, _timeout: Duration) -> Result<String> {
            let cmd: ControlCmd = serde_json::from_str(request)?;
            let resp = (self.responder)(cmd)?;
            Ok(serde_json::to_string(&resp)?)
        }
    }

    fn sample_spec() -> SessionSpec {
        SessionSpec {
            wireguard: WireGuardSpec {
                profile_name: String::from("test"),
                private_key: String::from("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
                preshared_key: None,
                peer_public_key: String::from("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="),
                endpoint: Some(String::from("example.com:51820")),
                mtu: 1280,
                address: String::from("10.0.0.2"),
                netmask: String::from("255.255.255.0"),
                dns: Vec::new(),
                allowed_ips: vec![String::from("0.0.0.0/0")],
                persistent_keepalive: Some(25),
            },
            wstunnel: None,
        }
    }

    #[test]
    fn test_client_queries_and_commands() {
        let transport = Arc::new(StubTransport {
            available: true,
            responder: Box::new(|cmd| match cmd {
                ControlCmd::QueryVersion => Ok(ControlResponse::Version(String::from("1.2.3"))),
                ControlCmd::Start(_) | ControlCmd::Stop(_) | ControlCmd::StopAll => Ok(ControlResponse::Ok),
                ControlCmd::QueryStatus => Ok(ControlResponse::Status(vec![SessionStatus {
                    tunnel_ip: String::from("10.0.0.2"),
                    profile_name: String::from("test"),
                    endpoint_display: String::from("UDP (example.com:51820)"),
                    wstunnel_enabled: false,
                    connection_state: ConnectionState::Connected,
                    speed: TrafficSpeed { tx_bps: 10, rx_bps: 20 },
                    tx_bytes: 100,
                    rx_bytes: 200,
                    last_handshake_secs: Some(3),
                    components: BTreeMap::from([(TunnelComponent::WireGuard, ComponentStatus::Running)]),
                }])),
                ControlCmd::DrainNotices => Ok(ControlResponse::Notices(vec![SessionNotice {
                    kind: SessionNoticeKind::NetworkConflict,
                    reason: String::from("subnet overlap"),
                    profile_name: String::from("test"),
                }])),
            }),
        });
        let client = Client::with_transport(transport);

        assert!(client.is_reachable());
        assert_eq!(client.query_version().as_deref(), Some("1.2.3"));
        assert!(client.start_session(sample_spec()).is_ok());
        assert!(client.stop_session("test").is_ok());
        assert!(client.stop_all_sessions().is_ok());
        let sessions = client.list_active_sessions();
        assert_eq!(sessions[0].profile_name, "test");
        assert_eq!(sessions[0].speed, TrafficSpeed { tx_bps: 10, rx_bps: 20 });
        let notices = client.drain_session_notices();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].profile_name, "test");
    }

    #[test]
    fn test_client_short_circuits_when_unavailable() {
        let transport = Arc::new(StubTransport {
            available: false,
            responder: Box::new(|_| Err(anyhow!("must not be called"))),
        });
        let client = Client::with_transport(transport);

        assert!(!client.is_reachable());
        assert!(client.query_version().is_none());
        assert!(client.list_active_sessions().is_empty());
    }

    #[test]
    fn test_client_surfaces_server_error_on_start() {
        let transport = Arc::new(StubTransport {
            available: true,
            responder: Box::new(|_| Ok(ControlResponse::Err(String::from("tun failed")))),
        });
        let client = Client::with_transport(transport);

        let err = client.start_session(sample_spec()).unwrap_err();
        assert!(err.to_string().contains("tun failed"));
    }
}
