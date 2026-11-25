use std::collections::HashMap;
use std::net::Ipv4Addr;

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use url::{Host, Url};

/// Installation and version synchronization status of the privileged helper server
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerStatus {
    /// Privileged helper binary and LaunchDaemon plist are not installed
    NotInstalled,
    /// Installed helper version or LaunchDaemon plist does not match the bundled helper, or the daemon is unreachable
    Outdated,
    /// Privileged helper is installed, running, and matches the bundled version and plist
    Ready,
}

/// Lifecycle state of a tunnel subsystem component
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ServiceStatus {
    /// Component is initializing
    Starting,
    /// Component is active
    Running,
    /// Component is disabled in the current mode
    Disabled,
    /// Component exited with a fatal error message
    Failed(String),
    /// Component stopped cleanly
    Stopped,
}

/// Real-time tunnel transfer rates in bytes per second
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficSpeed {
    /// Upload rate in bytes per second
    pub tx_bps: u64,
    /// Download rate in bytes per second
    pub rx_bps: u64,
}

/// Point-in-time operational snapshot of an active tunnel session
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    /// Per-component status map keyed by subsystem name
    pub services: HashMap<String, ServiceStatus>,
    /// Cumulative encrypted bytes transmitted
    pub tx_bytes: u64,
    /// Cumulative encrypted bytes received
    pub rx_bytes: u64,
    /// Whether WebSocket tunneling is enabled for this session
    pub wstunnel_enabled: bool,
    /// Active WireGuard profile name
    pub profile_name: String,
    /// Local utun IPv4 address
    pub tunnel_ip: String,
    /// Human-readable outer transport endpoint summary
    pub endpoint_display: String,
    /// Elapsed seconds since the most recent completed WireGuard handshake
    pub last_handshake_secs: Option<u64>,
}

/// Runtime launch specification for a single tunnel session, decoupled from persisted UI preferences
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSpec {
    /// WireGuard interface and peer parameters
    pub wireguard: WireGuardSpec,
    /// Optional WebSocket tunnel parameters; `None` selects direct UDP mode
    pub wstunnel: Option<WstunnelSpec>,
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

/// Runtime WireGuard interface and peer specification
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireGuardSpec {
    /// Display name of the active profile
    pub profile_name: String,
    /// Base64-encoded client private key
    pub private_key: String,
    /// Base64-encoded peer public key
    pub peer_public_key: String,
    /// Optional Base64-encoded pre-shared key
    pub preshared_key: Option<String>,
    /// Remote WireGuard UDP endpoint (`host:port`) for direct mode
    pub endpoint: Option<String>,
    /// Local utun IPv4 address
    pub address: String,
    /// Local utun IPv4 subnet mask
    pub netmask: String,
    /// Interface MTU in bytes
    pub mtu: u16,
    /// Optional persistent keepalive interval in seconds
    pub persistent_keepalive: Option<u16>,
    /// IPv4 CIDR routes routed through the tunnel
    pub allowed_ips: Vec<String>,
    /// Optional DNS server addresses
    pub dns: Vec<String>,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_wg_spec() -> WireGuardSpec {
        WireGuardSpec {
            profile_name: "test".into(),
            private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            peer_public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=".into(),
            preshared_key: None,
            endpoint: Some("example.com:51820".into()),
            address: "10.0.0.2".into(),
            netmask: "255.255.255.0".into(),
            mtu: 1280,
            persistent_keepalive: Some(25),
            allowed_ips: vec!["0.0.0.0/0".into(), "192.168.1.0/24".into()],
            dns: vec![],
        }
    }

    #[test]
    fn test_wireguard_spec_validation() {
        assert!(sample_wg_spec().validate(true).is_ok());

        let mut bad_ip = sample_wg_spec();
        bad_ip.address = "not-an-ip".into();
        assert!(bad_ip.validate(true).is_err());

        let mut bad_cidr = sample_wg_spec();
        bad_cidr.allowed_ips = vec!["-host".into()];
        assert!(bad_cidr.validate(true).is_err());

        let mut bad_prefix = sample_wg_spec();
        bad_prefix.allowed_ips = vec!["10.0.0.0/33".into()];
        assert!(bad_prefix.validate(true).is_err());
    }
}
