use std::net::Ipv4Addr;
use std::process::Command;

use anyhow::{Context, Result, anyhow};

use super::{Ipv4Cidr, RouteError, RouteTable};
use crate::transport::wireguard::tun::TunInterface;

pub(in crate::transport::wireguard) enum MacosRoute {
    Host { ip: Ipv4Addr, gateway: Ipv4Addr },
    Net { cidr: Ipv4Cidr, iface: String },
}

pub(in crate::transport::wireguard) struct MacosRouteTable;

impl MacosRouteTable {
    pub(super) fn new() -> Self {
        Self
    }
}

impl RouteTable for MacosRouteTable {
    type Gateway = Ipv4Addr;
    type Entry = MacosRoute;

    fn default_gateway(&self) -> Option<Self::Gateway> {
        let output = Command::new("route").args(["-n", "get", "default"]).output().ok()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        parse_default_gateway(&stdout)
    }

    fn gateway_key(gateway: &Self::Gateway) -> String {
        gateway.to_string()
    }

    fn add_bypass(&self, host: Ipv4Addr, gateway: &Self::Gateway) -> Result<Self::Entry, RouteError> {
        let host_str = host.to_string();
        let gw_str = gateway.to_string();
        run_add_route(&["-n", "add", "-host", &host_str, &gw_str])?;
        Ok(MacosRoute::Host { ip: host, gateway: *gateway })
    }

    fn add_tunnel_route(&self, cidr: Ipv4Cidr, iface: &TunInterface) -> Result<Self::Entry, RouteError> {
        let cidr_str = cidr.to_string();
        run_add_route(&["-n", "add", "-net", &cidr_str, "-interface", iface.name()])?;
        Ok(MacosRoute::Net {
            cidr,
            iface: iface.name().to_string(),
        })
    }

    fn remove_route(&self, entry: &Self::Entry) -> Result<()> {
        let output = match entry {
            MacosRoute::Host { ip, gateway } => Command::new("route")
                .args(["-n", "delete", "-host", &ip.to_string(), &gateway.to_string()])
                .output()
                .context("failed to execute macOS route delete for host")?,
            MacosRoute::Net { cidr, iface } => Command::new("route")
                .args(["-n", "delete", "-net", &cidr.to_string(), "-interface", iface])
                .output()
                .context("failed to execute macOS route delete for network")?,
        };

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(anyhow!("macOS route delete failed ({}): {}", output.status, stderr.trim()));
        }
        Ok(())
    }
}

fn run_add_route(args: &[&str]) -> Result<(), RouteError> {
    let output = Command::new("route").args(args).output().context("failed to execute macOS route add").map_err(RouteError::System)?;

    if output.status.success() {
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    if is_already_exists(&stderr) || is_already_exists(&stdout) {
        return Err(RouteError::AlreadyExists);
    }

    Err(RouteError::System(anyhow!("macOS route {:?} failed ({}): {}", args, output.status, stderr.trim())))
}

fn parse_default_gateway(stdout: &str) -> Option<Ipv4Addr> {
    for line in stdout.lines() {
        let Some(raw) = line.trim().strip_prefix("gateway:") else {
            continue;
        };
        if let Ok(ip) = raw.trim().parse::<Ipv4Addr>() {
            return Some(ip);
        }
    }
    None
}

fn is_already_exists(output: &str) -> bool {
    output.to_ascii_lowercase().contains("file exists")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_macos_default_gateway() {
        let sample = "\
   route to: default
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en0
";
        assert_eq!(parse_default_gateway(sample), Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(parse_default_gateway("gateway: link#6\n"), None);
        assert_eq!(parse_default_gateway(""), None);
    }

    #[test]
    fn test_macos_already_exists_detection() {
        assert!(is_already_exists("route: writing to routing socket: File exists\n"));
        assert!(!is_already_exists("route: bad address\n"));
    }
}
