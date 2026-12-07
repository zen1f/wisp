use std::io;
use std::net::Ipv4Addr;

use anyhow::{Context, Result};
use tun::{AbstractDevice, AsyncDevice, Configuration};
use wisp_helper_ctl::WireGuardSpec;

/// Validated layer-3 interface parameters required to open a TUN device
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct TunConfig {
    pub(super) mtu: u16,

    pub(super) address: Ipv4Addr,
    pub(super) netmask: Ipv4Addr,
}

/// Immutable OS identifier of an opened TUN network interface
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TunInterface {
    name: String,
    index: u32,
}

/// Asynchronous TUN network interface owning the OS virtual device handle
pub(super) struct TunDevice {
    dev: AsyncDevice,
    iface: TunInterface,
}

impl TunDevice {
    /// Opens and configures an OS TUN interface using `cfg`
    pub(super) fn open(cfg: &TunConfig) -> Result<Self> {
        let mut tun_cfg = Configuration::default();
        tun_cfg.address(cfg.address).netmask(cfg.netmask).mtu(cfg.mtu).up();
        configure_platform(&mut tun_cfg, cfg)?;

        let dev = tun::create_as_async(&tun_cfg).context("failed to create TUN device (administrator privileges required)")?;
        let iface = read_interface(&dev)?;

        log::info!("tun device ready, iface={}, index={}, ip={}, mtu={}", iface.name(), iface.index(), cfg.address, cfg.mtu);

        Ok(Self { dev, iface })
    }

    /// Returns the OS identifier of this TUN interface
    pub(super) fn interface(&self) -> &TunInterface {
        &self.iface
    }

    /// Reads a single raw IP packet from the TUN interface
    pub(super) async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.dev.recv(buf).await
    }

    /// Writes a single raw IP packet to the TUN interface
    pub(super) async fn send(&self, buf: &[u8]) -> io::Result<usize> {
        self.dev.send(buf).await
    }
}

impl TunInterface {
    /// Creates an OS interface identifier from its name and numeric index
    pub(super) fn new(name: String, index: u32) -> Self {
        Self { name, index }
    }

    /// Returns the OS interface name
    pub(super) fn name(&self) -> &str {
        &self.name
    }

    /// Returns the OS network interface index
    pub(super) fn index(&self) -> u32 {
        self.index
    }
}

impl TryFrom<&WireGuardSpec> for TunConfig {
    type Error = anyhow::Error;

    fn try_from(spec: &WireGuardSpec) -> Result<Self> {
        let address: Ipv4Addr = spec.address.trim().parse().with_context(|| format!("invalid tunnel IPv4 address: {}", spec.address))?;
        let netmask: Ipv4Addr = spec.netmask.trim().parse().with_context(|| format!("invalid tunnel netmask: {}", spec.netmask))?;

        Ok(Self {
            address,
            netmask,
            mtu: spec.mtu,
        })
    }
}

#[cfg(target_os = "macos")]
fn configure_platform(tun_cfg: &mut Configuration, cfg: &TunConfig) -> Result<()> {
    tun_cfg.destination(cfg.address).platform_config(|p| {
        // macOS utun prepends a 4-byte protocol information header on every read/write; let `tun` strip and prepend it
        p.packet_information(true);
        // Disable `tun`'s built-in subnet route so TunnelRoutes controls all system routes explicitly
        p.enable_routing(false);
    });
    Ok(())
}

#[cfg(target_os = "linux")]
fn configure_platform(_tun_cfg: &mut Configuration, _cfg: &TunConfig) -> Result<()> {
    Ok(())
}

#[cfg(target_os = "windows")]
fn configure_platform(tun_cfg: &mut Configuration, _cfg: &TunConfig) -> Result<()> {
    let exe = std::env::current_exe().context("failed to resolve helper executable path for wintun.dll")?;
    let wintun_path = exe.with_file_name("wintun.dll");

    // Do not set `destination` on Windows: `tun` 0.7 treats `destination` as an adapter default gateway
    tun_cfg.tun_name("Wisp").platform_config(|p| {
        p.wintun_file(wintun_path);
    });
    Ok(())
}

fn read_interface(dev: &AsyncDevice) -> Result<TunInterface> {
    let name = dev.tun_name().context("failed to read TUN interface name")?;
    let raw_index = dev.tun_index().context("failed to read TUN interface index")?;
    let index = u32::try_from(raw_index).with_context(|| format!("invalid TUN interface index: {raw_index}"))?;

    Ok(TunInterface::new(name, index))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec() -> WireGuardSpec {
        WireGuardSpec {
            profile_name: String::from("test"),
            private_key: String::from("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
            preshared_key: None,
            peer_public_key: String::from("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="),
            endpoint: Some(String::from("1.2.3.4:51820")),
            mtu: 1280,
            address: String::from("10.0.0.2"),
            netmask: String::from("255.255.255.0"),
            dns: Vec::new(),
            allowed_ips: vec![String::from("0.0.0.0/0")],
            persistent_keepalive: Some(25),
        }
    }

    #[test]
    fn test_tun_config_from_wireguard_spec() {
        let cfg = TunConfig::try_from(&sample_spec()).unwrap();
        assert_eq!(cfg.address, Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(cfg.netmask, Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(cfg.mtu, 1280);

        let mut bad = sample_spec();
        bad.address = String::from("invalid");
        assert!(TunConfig::try_from(&bad).is_err());
    }
}
