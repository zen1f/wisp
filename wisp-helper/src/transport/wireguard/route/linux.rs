use std::net::Ipv4Addr;
use std::process::Command;

use anyhow::{Context, Result, anyhow};

use super::{Ipv4Cidr, RouteError, RouteTable};
use crate::transport::wireguard::tun::TunInterface;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::transport::wireguard) struct LinuxGateway {
    dev: String,
    via: Option<Ipv4Addr>,
}

pub(in crate::transport::wireguard) enum LinuxRoute {
    Bypass { host: Ipv4Addr, gateway: LinuxGateway },
    Tunnel { cidr: Ipv4Cidr, iface: String },
}

pub(in crate::transport::wireguard) struct LinuxRouteTable;

impl LinuxRouteTable {
    pub(super) fn new() -> Self {
        Self
    }
}

impl RouteTable for LinuxRouteTable {
    type Gateway = LinuxGateway;
    type Entry = LinuxRoute;

    fn default_gateway(&self) -> Option<Self::Gateway> {
        let output = Command::new("ip").args(["-4", "route", "show", "default"]).output().ok()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        parse_default_gateway(&stdout)
    }

    fn gateway_key(gateway: &Self::Gateway) -> String {
        match gateway.via {
            Some(via) => format!("{}:{via}", gateway.dev),
            None => gateway.dev.clone(),
        }
    }

    fn add_bypass(&self, host: Ipv4Addr, gateway: &Self::Gateway) -> Result<Self::Entry, RouteError> {
        let target = format!("{host}/32");
        let mut args = vec![String::from("-4"), String::from("route"), String::from("add"), target];
        if let Some(gw) = gateway.via {
            args.push(String::from("via"));
            args.push(gw.to_string());
        }
        args.push(String::from("dev"));
        args.push(gateway.dev.clone());

        run_add_route(&args)?;
        Ok(LinuxRoute::Bypass {
            host,
            gateway: gateway.clone(),
        })
    }

    fn add_tunnel_route(&self, cidr: Ipv4Cidr, iface: &TunInterface) -> Result<Self::Entry, RouteError> {
        let args = vec![
            String::from("-4"),
            String::from("route"),
            String::from("add"),
            cidr.to_string(),
            String::from("dev"),
            iface.name().to_string(),
        ];
        run_add_route(&args)?;
        Ok(LinuxRoute::Tunnel {
            cidr,
            iface: iface.name().to_string(),
        })
    }

    fn remove_route(&self, entry: &Self::Entry) -> Result<()> {
        let args = match entry {
            LinuxRoute::Bypass { host, gateway } => {
                let mut a = vec![String::from("-4"), String::from("route"), String::from("del"), format!("{host}/32")];
                if let Some(gw) = gateway.via {
                    a.push(String::from("via"));
                    a.push(gw.to_string());
                }
                a.push(String::from("dev"));
                a.push(gateway.dev.clone());
                a
            }
            LinuxRoute::Tunnel { cidr, iface } => vec![
                String::from("-4"),
                String::from("route"),
                String::from("del"),
                cidr.to_string(),
                String::from("dev"),
                iface.clone(),
            ],
        };

        let output = Command::new("ip").args(&args).output().context("failed to execute ip route del")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(anyhow!("ip route del failed ({}): {}", output.status, stderr.trim()));
        }
        Ok(())
    }
}

fn run_add_route(args: &[String]) -> Result<(), RouteError> {
    let output = Command::new("ip").args(args).output().context("failed to execute ip route add").map_err(RouteError::System)?;

    if output.status.success() {
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    if is_already_exists(&stderr) {
        return Err(RouteError::AlreadyExists);
    }

    Err(RouteError::System(anyhow!("ip {:?} failed ({}): {}", args, output.status, stderr.trim())))
}

fn parse_default_gateway(stdout: &str) -> Option<LinuxGateway> {
    for line in stdout.lines() {
        let mut tokens = line.split_whitespace();
        if tokens.next() != Some("default") {
            continue;
        }

        let mut via = None;
        let mut dev = None;
        while let Some(token) = tokens.next() {
            match token {
                "via" => {
                    via = tokens.next().and_then(|s| s.parse::<Ipv4Addr>().ok());
                }
                "dev" => {
                    dev = tokens.next().map(str::to_string);
                }
                _ => {}
            }
        }

        if let Some(dev) = dev {
            return Some(LinuxGateway { dev, via });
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
    fn test_parse_linux_default_gateway() {
        let ethernet = "default via 192.168.1.1 dev eth0 proto dhcp src 192.168.1.10 metric 100\n";
        assert_eq!(
            parse_default_gateway(ethernet),
            Some(LinuxGateway {
                dev: String::from("eth0"),
                via: Some(Ipv4Addr::new(192, 168, 1, 1)),
            })
        );

        let ppp = "default dev ppp0 scope link\n";
        assert_eq!(
            parse_default_gateway(ppp),
            Some(LinuxGateway {
                dev: String::from("ppp0"),
                via: None,
            })
        );

        assert_eq!(parse_default_gateway(""), None);
    }

    #[test]
    fn test_linux_already_exists_detection() {
        assert!(is_already_exists("RTNETLINK answers: File exists\n"));
        assert!(!is_already_exists("RTNETLINK answers: Network is unreachable\n"));
    }
}
