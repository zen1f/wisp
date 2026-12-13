//! Control plane for the Wisp privileged helper daemon
//!
//! Encapsulates platform IPC transport, JSON-lines framing, and host background service deployment inside private modules;
//! default features build the lightweight synchronous [`Client`] and [`Daemon`], while the `server` feature exposes the async [`Server`] and [`SessionHandler`]

mod client;
mod daemon;
mod owner;
mod protocol;
#[cfg(feature = "server")]
mod server;
mod service;
mod transport;

use std::collections::BTreeMap;
#[cfg(feature = "server")]
use std::future::Future;
use std::net::Ipv4Addr;

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use url::{Host, Url};

pub use self::client::Client;
pub use self::daemon::{Daemon, DaemonStatus};
pub use self::owner::OwnerPrincipal;
#[cfg(feature = "server")]
pub use self::server::{Server, SessionHandler};

/// Subsystem component identifier within an active tunnel session
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TunnelComponent {
    /// WireGuard data-plane engine
    WireGuard,
    /// Embedded WebSocket tunnel forwarder
    Wstunnel,
}

/// Lifecycle state of a tunnel subsystem component
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ComponentStatus {
    /// Component is initializing
    Starting,
    /// Component is active
    Running,
    /// Component is reconnecting after a transport or network interruption
    Reconnecting,
    /// Component is disabled in the current mode
    Disabled,
    /// Component exited with a fatal error message
    Failed(String),
    /// Component stopped cleanly
    Stopped,
}

/// End-to-end connection state of an active tunnel session
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectionState {
    /// Establishing transport and awaiting the initial WireGuard handshake
    Connecting,
    /// Handshake completed and tunnel traffic is active
    #[default]
    Connected,
    /// Transport interrupted and actively reconnecting
    Reconnecting,
}

/// Classification of a tunnel session lifecycle notice emitted by the helper daemon
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionNoticeKind {
    /// Initial WireGuard handshake completed
    Connected,
    /// Active tunnel interrupted and reconnecting
    Reconnecting,
    /// Reconnected tunnel completed a new handshake
    Reconnected,
    /// Auto-stopped because a host network overlapped tunnel `allowed_ips`
    #[default]
    NetworkConflict,
    /// Stopped unexpectedly due to a fatal session error
    SessionFailed,
}

/// Real-time tunnel transfer rates in bytes per second
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficSpeed {
    /// Upload rate in bytes per second
    pub tx_bps: u64,
    /// Download rate in bytes per second
    pub rx_bps: u64,
}

/// Point-in-time operational status of an active tunnel session
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionStatus {
    /// Local tunnel interface IPv4 address
    pub tunnel_ip: String,
    /// Active WireGuard profile name
    pub profile_name: String,
    /// Human-readable outer transport endpoint summary
    pub endpoint_display: String,
    /// Whether WebSocket tunneling is enabled for this session
    pub wstunnel_enabled: bool,
    /// End-to-end tunnel connection state
    #[serde(default)]
    pub connection_state: ConnectionState,

    /// Current upload and download transfer rates
    #[serde(default)]
    pub speed: TrafficSpeed,
    /// Cumulative encrypted bytes transmitted
    pub tx_bytes: u64,
    /// Cumulative encrypted bytes received
    pub rx_bytes: u64,
    /// Elapsed seconds since the most recent completed WireGuard handshake
    pub last_handshake_secs: Option<u64>,

    /// Per-component lifecycle status map
    pub components: BTreeMap<TunnelComponent, ComponentStatus>,
}

/// One-shot notice emitted when a tunnel session changes connection state or stops automatically
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionNotice {
    /// Notice category used for localized notification titles and templates
    #[serde(default)]
    pub kind: SessionNoticeKind,
    /// Optional diagnostic detail such as a conflicting subnet or transport error
    #[serde(default)]
    pub reason: String,
    /// Name of the profile associated with this notice
    pub profile_name: String,
}

/// Runtime WireGuard interface and peer specification
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireGuardSpec {
    /// Display name of the active profile
    pub profile_name: String,

    /// Base64-encoded client private key
    pub private_key: String,
    /// Optional Base64-encoded pre-shared key
    pub preshared_key: Option<String>,
    /// Base64-encoded peer public key
    pub peer_public_key: String,

    /// Remote WireGuard UDP endpoint (`host:port`) for direct mode
    pub endpoint: Option<String>,

    /// Interface MTU in bytes
    pub mtu: u16,
    /// Local tunnel interface IPv4 address
    pub address: String,
    /// Local tunnel interface IPv4 subnet mask
    pub netmask: String,

    /// Optional DNS server addresses
    pub dns: Vec<String>,
    /// IPv4 CIDR routes routed through the tunnel
    pub allowed_ips: Vec<String>,
    /// Optional persistent keepalive interval in seconds
    pub persistent_keepalive: Option<u16>,
}

/// Runtime WebSocket tunnel parameters for embedded `wstunnel`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WstunnelSpec {
    /// Remote wstunnel server URL (`wss://` or `ws://`)
    pub server_url: String,
    /// HTTP Upgrade path prefix
    pub path_prefix: String,
    /// Remote WireGuard forward target (`host:port` or bare port)
    pub remote_wg_addr: String,

    /// WebSocket ping keepalive interval in seconds
    pub ping_frequency_sec: u64,
    /// Whether to strictly verify the remote server TLS certificate
    pub tls_verify_certificate: bool,
}

/// Runtime launch specification for a single tunnel session, decoupled from persisted UI preferences
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSpec {
    /// WireGuard interface and peer parameters
    pub wireguard: WireGuardSpec,
    /// Optional WebSocket tunnel parameters; `None` selects direct UDP mode
    pub wstunnel: Option<WstunnelSpec>,
}

impl Client {
    /// Creates a control client bound to the host platform IPC transport
    pub fn new() -> Self {
        Self::with_transport(transport::default_client())
    }
}

#[cfg(feature = "server")]
impl Server {
    /// Binds the host platform control transport and dispatches client requests until `shutdown` resolves
    pub async fn serve<H, F>(self, handler: H, shutdown: F) -> Result<()>
    where
        H: SessionHandler,
        F: Future<Output = ()> + Send,
    {
        let transport = transport::bind_server(self.allowed_owner())?;
        self.serve_with(transport, handler, shutdown).await
    }
}

impl SessionSpec {
    /// Validates required parameters for the selected transport mode
    pub fn validate(&self) -> Result<()> {
        self.wireguard.validate(self.wstunnel.is_none())?;
        if let Some(ws) = &self.wstunnel {
            ws.validate()?;
        }
        Ok(())
    }
}

impl WireGuardSpec {
    /// Validates key presence, IPv4 addressing, CIDR routes, and direct-mode endpoint requirements
    pub fn validate(&self, direct_mode: bool) -> Result<()> {
        if self.private_key.trim().is_empty() || self.private_key.contains("REPLACE_WITH_") {
            return Err(anyhow!("missing valid wireguard client private_key"));
        }
        if self.peer_public_key.trim().is_empty() || self.peer_public_key.contains("REPLACE_WITH_") {
            return Err(anyhow!("missing valid wireguard peer_public_key"));
        }

        self.address.trim().parse::<Ipv4Addr>().with_context(|| format!("invalid wireguard tunnel IPv4 address: {}", self.address))?;
        self.netmask.trim().parse::<Ipv4Addr>().with_context(|| format!("invalid wireguard netmask: {}", self.netmask))?;

        for cidr in &self.allowed_ips {
            let trimmed = cidr.trim();
            if trimmed.is_empty() {
                continue;
            }
            Self::validate_ipv4_cidr(trimmed)?;
        }

        if direct_mode {
            let ep = self.endpoint.as_deref().map(str::trim).unwrap_or("");
            if ep.is_empty() {
                return Err(anyhow!("missing wireguard endpoint in direct UDP mode"));
            }
        }
        Ok(())
    }

    fn validate_ipv4_cidr(cidr: &str) -> Result<()> {
        let (ip_str, prefix_str) = cidr.split_once('/').ok_or_else(|| anyhow!("invalid IPv4 CIDR route (missing prefix): {cidr}"))?;
        ip_str.parse::<Ipv4Addr>().with_context(|| format!("invalid IPv4 address in CIDR route: {cidr}"))?;
        let prefix: u8 = prefix_str.parse().with_context(|| format!("invalid prefix length in CIDR route: {cidr}"))?;
        anyhow::ensure!(prefix <= 32, "IPv4 CIDR prefix out of range (0..=32): {cidr}");
        Ok(())
    }
}

impl WstunnelSpec {
    /// Validates server URL syntax and remote forward target format
    pub fn validate(&self) -> Result<()> {
        if self.server_url.trim().is_empty() {
            return Err(anyhow!("wstunnel enabled but server_url is empty"));
        }
        Url::parse(self.server_url.trim()).with_context(|| format!("invalid wstunnel server_url: {}", self.server_url))?;
        self.parse_remote_target()?;
        Ok(())
    }

    /// Parses `remote_wg_addr` into a host and port tuple, expanding bare ports to `127.0.0.1`
    pub fn parse_remote_target(&self) -> Result<(Host<String>, u16)> {
        let raw = self.remote_wg_addr.trim();
        if raw.is_empty() {
            return Ok((Host::Ipv4(Ipv4Addr::new(127, 0, 0, 1)), 51820));
        }
        if let Ok(port_only) = raw.parse::<u16>() {
            return Ok((Host::Ipv4(Ipv4Addr::new(127, 0, 0, 1)), port_only));
        }

        let (host_part, port_str) = raw.rsplit_once(':').ok_or_else(|| anyhow!("invalid remote_wg_addr format (expected host:port): {raw}"))?;
        let port: u16 = port_str.trim().parse().with_context(|| format!("invalid remote_wg_addr port: {port_str}"))?;
        let host = Host::parse(host_part.trim()).with_context(|| format!("invalid remote_wg_addr host: {host_part}"))?;
        Ok((host, port))
    }
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_wg_spec() -> WireGuardSpec {
        WireGuardSpec {
            profile_name: String::from("test"),
            private_key: String::from("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
            preshared_key: None,
            peer_public_key: String::from("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="),
            endpoint: Some(String::from("example.com:51820")),
            mtu: 1280,
            address: String::from("10.0.0.2"),
            netmask: String::from("255.255.255.0"),
            dns: Vec::new(),
            allowed_ips: vec![String::from("0.0.0.0/0"), String::from("192.168.1.0/24")],
            persistent_keepalive: Some(25),
        }
    }

    #[test]
    fn test_wireguard_spec_validation() {
        assert!(sample_wg_spec().validate(true).is_ok());

        let mut bad_ip = sample_wg_spec();
        bad_ip.address = String::from("not-an-ip");
        assert!(bad_ip.validate(true).is_err());

        let mut bad_cidr = sample_wg_spec();
        bad_cidr.allowed_ips = vec![String::from("-host")];
        assert!(bad_cidr.validate(true).is_err());

        let mut bad_prefix = sample_wg_spec();
        bad_prefix.allowed_ips = vec![String::from("10.0.0.0/33")];
        assert!(bad_prefix.validate(true).is_err());
    }
}
