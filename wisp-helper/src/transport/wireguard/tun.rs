use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;

use anyhow::{Context, Result};
use tun::{AbstractDevice, AsyncDevice, Configuration};
use wisp_helper_ctl::WireGuardSpec;

/// RAII guard for the macOS `utun` interface and system routing table entries, owned exclusively by [`super::Engine`]
pub(super) struct TunDevice {
    dev: AsyncDevice,
    iface: String,
    routes: Vec<String>,
    bypass_host: Option<(String, String)>,
}

impl TunDevice {
    /// Opens and configures a macOS `utun` device and installs system routes for `spec.allowed_ips`
    pub(super) fn open(spec: &WireGuardSpec, server_ip_to_bypass: Option<IpAddr>) -> Result<Self> {
        let addr: Ipv4Addr = spec.address.parse().with_context(|| format!("invalid tunnel IPv4 address: {}", spec.address))?;
        let netmask: Ipv4Addr = spec.netmask.parse().with_context(|| format!("invalid netmask: {}", spec.netmask))?;

        let mut tun_cfg = Configuration::default();
        tun_cfg
            .address(addr)
            .destination(addr)
            .netmask(netmask)
            .mtu(spec.mtu)
            .platform_config(|p| {
                // macOS utun prepends a 4-byte protocol information header on every read/write; let `tun` strip and prepend it
                p.packet_information(true);
                // Disable `tun`'s built-in 10.0.0.255 route so this guard manages and cleans up every route deterministically on Drop
                p.enable_routing(false);
            })
            .up();

        let dev = tun::create_as_async(&tun_cfg).context("failed to create utun device (root privileges required)")?;
        let iface = dev.tun_name().context("failed to read utun interface name")?;

        // Split 0.0.0.0/0 into two /1 routes instead of replacing the macOS default gateway directly
        let mut expanded_routes = Vec::new();
        let mut has_full_tunnel = false;
        for cidr in &spec.allowed_ips {
            let trimmed = cidr.trim();
            if trimmed == "0.0.0.0/0" {
                has_full_tunnel = true;
                expanded_routes.push("0.0.0.0/1".to_string());
                expanded_routes.push("128.0.0.0/1".to_string());
            } else if !trimmed.is_empty() {
                if trimmed == "0.0.0.0/1" || trimmed == "128.0.0.0/1" {
                    has_full_tunnel = true;
                }
                expanded_routes.push(trimmed.to_string());
            }
        }

        // Under full-tunnel routing, pin the outer server IP to the physical default gateway to prevent routing loops
        let mut bypass_host = None;
        if has_full_tunnel
            && let Some(IpAddr::V4(srv_ip)) = server_ip_to_bypass
            && !srv_ip.is_loopback()
            && let Some(gw) = Self::query_default_gateway()
        {
            let srv_str = srv_ip.to_string();
            let status = Command::new("route").args(["-n", "add", "-host", &srv_str, &gw]).status();
            if status.map(|s| s.success()).unwrap_or(false) {
                log::info!("added bypass route for outer server, server={srv_str}, gateway={gw}");
                bypass_host = Some((srv_str, gw));
            }
        }

        for cidr in &expanded_routes {
            let status = Command::new("route").args(["-n", "add", "-net", cidr, "-interface", &iface]).status();
            if !status.map(|s| s.success()).unwrap_or(false) {
                log::warn!("route add returned non-zero status, cidr={cidr}, iface={iface}");
            }
        }

        log::info!("utun device and routes ready, iface={iface}, ip={}", spec.address);

        Ok(Self {
            dev,
            iface,
            routes: expanded_routes,
            bypass_host,
        })
    }

    /// Reads a single raw IP packet from the `utun` interface
    pub(super) async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.dev.recv(buf).await
    }

    /// Writes a single raw IP packet to the `utun` interface
    pub(super) async fn send(&self, buf: &[u8]) -> io::Result<usize> {
        self.dev.send(buf).await
    }

    fn query_default_gateway() -> Option<String> {
        let out = Command::new("route").args(["-n", "get", "default"]).output().ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(gw) = trimmed.strip_prefix("gateway:") {
                let gw = gw.trim();
                if gw.parse::<Ipv4Addr>().is_ok() {
                    return Some(gw.to_string());
                }
            }
        }
        None
    }
}

impl Drop for TunDevice {
    fn drop(&mut self) {
        for cidr in &self.routes {
            let _ = Command::new("route").args(["-n", "delete", "-net", cidr, "-interface", &self.iface]).status();
        }
        if let Some((srv_ip, gw)) = &self.bypass_host {
            let _ = Command::new("route").args(["-n", "delete", "-host", srv_ip, gw]).status();
        }
        log::info!("cleaned up utun routes, iface={}", self.iface);
    }
}
