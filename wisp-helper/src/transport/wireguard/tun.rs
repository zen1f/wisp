use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, anyhow};
use tun::{AbstractDevice, AsyncDevice, Configuration};
use wisp_helper_ctl::WireGuardSpec;

#[cfg(target_os = "linux")]
const LINUX_MAX_IFACE_NAME_LEN: usize = 15;
#[cfg(target_os = "windows")]
const WINDOWS_MAX_IFACE_NAME_UTF16: usize = 127;

/// Validated layer-3 interface parameters required to open a TUN device
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TunConfig {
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

/// Coordinates TUN creation across sessions, validates requested names against host interfaces, and tracks active TUN devices
pub(crate) struct TunCoordinator {
    tunnels: Mutex<BTreeMap<u32, String>>,
}

/// Asynchronous TUN network interface owning the OS virtual device handle and unregistering from [`TunCoordinator`] on [`Drop`]
pub(crate) struct TunDevice {
    dev: Option<AsyncDevice>,
    iface: TunInterface,
    coordinator: Arc<TunCoordinator>,
}

impl TunCoordinator {
    /// Creates an empty TUN coordinator with no tracked interfaces
    pub(crate) fn new() -> Self {
        Self {
            tunnels: Mutex::new(BTreeMap::new()),
        }
    }

    /// Validates `name` against host interfaces when provided, opens the TUN device, and tracks it until dropped
    pub(crate) fn open(self: &Arc<Self>, cfg: &TunConfig, name: Option<&str>) -> Result<TunDevice> {
        let name = name.map(str::trim);
        if let Some(name) = name {
            validate_tun_name(name)?;
        }

        let mut guard = self.tunnels.lock().map_err(|_| anyhow!("tun coordinator lock poisoned"))?;
        if let Some(name) = name {
            let existing = list_system_interface_names()?;
            ensure_tun_name_available(name, &existing)?;
        }

        let mut tun_cfg = Configuration::default();
        tun_cfg.address(cfg.address).netmask(cfg.netmask).mtu(cfg.mtu).up();
        configure_platform(&mut tun_cfg, cfg, name)?;

        let dev = tun::create_as_async(&tun_cfg).context("failed to create TUN device (administrator privileges required)")?;
        let iface = read_interface(&dev)?;
        guard.insert(iface.index(), iface.name().to_owned());

        log::info!("tun device ready, iface={}, index={}, ip={}, mtu={}", iface.name(), iface.index(), cfg.address, cfg.mtu);

        Ok(TunDevice {
            iface,
            dev: Some(dev),
            coordinator: Arc::clone(self),
        })
    }

    /// Returns a point-in-time map of active TUN interface names keyed by OS interface index
    pub(crate) fn tunnels(&self) -> BTreeMap<u32, String> {
        self.tunnels.lock().map_or_else(|_| BTreeMap::new(), |guard| guard.clone())
    }

    fn release(&self, index: u32) {
        if let Ok(mut guard) = self.tunnels.lock() {
            guard.remove(&index);
        }
    }
}

impl TunDevice {
    /// Returns the OS identifier of this TUN interface
    pub(super) fn interface(&self) -> &TunInterface {
        &self.iface
    }

    /// Reads a single raw IP packet from the TUN interface
    pub(super) async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.dev.as_ref().expect("tun device is alive until drop").recv(buf).await
    }

    /// Writes a single raw IP packet to the TUN interface
    pub(super) async fn send(&self, buf: &[u8]) -> io::Result<usize> {
        self.dev.as_ref().expect("tun device is alive until drop").send(buf).await
    }
}

impl Drop for TunDevice {
    fn drop(&mut self) {
        drop(self.dev.take());
        self.coordinator.release(self.iface.index());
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

impl Default for TunCoordinator {
    fn default() -> Self {
        Self::new()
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

/// Derives the platform TUN interface name from `profile_name`; returns `None` on Unix so the kernel allocates one
pub(crate) fn default_tun_name(profile_name: &str) -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        Some(derive_windows_tun_name(profile_name))
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = profile_name;
        None
    }
}

#[cfg(any(target_os = "windows", test))]
fn derive_windows_tun_name(profile_name: &str) -> String {
    let cleaned: String =
        profile_name.trim().chars().filter(|ch| !ch.is_control() && !matches!(ch, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|')).collect();

    if cleaned.is_empty() {
        return String::from("Wisp");
    }

    let raw = format!("Wisp-{cleaned}");
    let mut out = String::new();
    let mut utf16_len = 0usize;
    for ch in raw.chars() {
        let ch_len = ch.len_utf16();
        if utf16_len + ch_len > 127 {
            break;
        }
        out.push(ch);
        utf16_len += ch_len;
    }
    out
}

fn validate_tun_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(anyhow!("TUN interface name cannot be empty"));
    }
    validate_platform_tun_name(name)
}

fn ensure_tun_name_available(name: &str, existing: &BTreeSet<String>) -> Result<()> {
    #[cfg(target_os = "windows")]
    let conflict = existing.iter().any(|ex| ex.eq_ignore_ascii_case(name));
    #[cfg(not(target_os = "windows"))]
    let conflict = existing.contains(name);

    if conflict {
        return Err(anyhow!("TUN interface name already exists on host: {name}"));
    }

    Ok(())
}

#[cfg(target_os = "macos")]
fn validate_platform_tun_name(name: &str) -> Result<()> {
    let Some(suffix) = name.strip_prefix("utun") else {
        return Err(anyhow!("macOS TUN interface name must match utun<number>: {name}"));
    };
    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) || suffix.parse::<u32>().is_err() {
        return Err(anyhow!("macOS TUN interface name must match utun<number>: {name}"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_platform_tun_name(name: &str) -> Result<()> {
    if name.len() > LINUX_MAX_IFACE_NAME_LEN {
        return Err(anyhow!("Linux TUN interface name exceeds {LINUX_MAX_IFACE_NAME_LEN} bytes: {name}"));
    }
    if name.contains('/') || name.chars().any(char::is_whitespace) {
        return Err(anyhow!("Linux TUN interface name contains illegal characters: {name}"));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn validate_platform_tun_name(name: &str) -> Result<()> {
    if name.encode_utf16().count() > WINDOWS_MAX_IFACE_NAME_UTF16 {
        return Err(anyhow!("Windows TUN interface name exceeds {WINDOWS_MAX_IFACE_NAME_UTF16} UTF-16 code units: {name}"));
    }
    if name.contains('\0') {
        return Err(anyhow!("Windows TUN interface name contains NUL byte: {name}"));
    }
    Ok(())
}

#[cfg(unix)]
fn list_system_interface_names() -> Result<BTreeSet<String>> {
    use std::ffi::CStr;

    // SAFETY: `if_nameindex` returns a heap-allocated array terminated by an entry with `if_index == 0`
    let head = unsafe { libc::if_nameindex() };
    if head.is_null() {
        return Err(anyhow!("if_nameindex failed: {}", io::Error::last_os_error()));
    }

    let mut names = BTreeSet::new();
    let mut cur = head;
    loop {
        // SAFETY: `cur` points within the terminated array returned by `if_nameindex`
        let entry = unsafe { &*cur };
        if entry.if_index == 0 && entry.if_name.is_null() {
            break;
        }
        if !entry.if_name.is_null() {
            // SAFETY: `if_name` is a NUL-terminated C string owned by `if_nameindex`
            let name = unsafe { CStr::from_ptr(entry.if_name) }.to_string_lossy().into_owned();
            names.insert(name);
        }
        // SAFETY: advancing to the next element before the sentinel
        cur = unsafe { cur.add(1) };
    }

    // SAFETY: `head` was allocated by `if_nameindex`
    unsafe { libc::if_freenameindex(head) };
    Ok(names)
}

#[cfg(windows)]
fn list_system_interface_names() -> Result<BTreeSet<String>> {
    use std::ptr;

    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, MIB_IF_ROW2, MIB_IF_TABLE2};

    let mut table_ptr: *mut MIB_IF_TABLE2 = ptr::null_mut();
    // SAFETY: `GetIfTable2` allocates a `MIB_IF_TABLE2` and writes its pointer to `table_ptr`
    let status = unsafe { GetIfTable2(&mut table_ptr) };
    if status != NO_ERROR || table_ptr.is_null() {
        return Err(anyhow!("GetIfTable2 failed with code {status}"));
    }

    let mut names = BTreeSet::new();
    // SAFETY: `GetIfTable2` succeeded and initialized `NumEntries` rows in `Table`
    let count = unsafe { (*table_ptr).NumEntries } as usize;
    let rows_ptr = unsafe { ptr::addr_of!((*table_ptr).Table).cast::<MIB_IF_ROW2>() };
    for idx in 0..count {
        // SAFETY: `idx < count` stays within the entries populated by `GetIfTable2`
        let row = unsafe { &*rows_ptr.add(idx) };
        let len = row.Alias.iter().position(|&ch| ch == 0).unwrap_or(row.Alias.len());
        let alias = String::from_utf16_lossy(&row.Alias[..len]);
        if !alias.is_empty() {
            names.insert(alias);
        }
    }

    // SAFETY: `table_ptr` was allocated by `GetIfTable2`
    unsafe { FreeMibTable(table_ptr.cast()) };
    Ok(names)
}

#[cfg(target_os = "macos")]
fn configure_platform(tun_cfg: &mut Configuration, cfg: &TunConfig, name: Option<&str>) -> Result<()> {
    if let Some(name) = name {
        tun_cfg.tun_name(name);
    }
    tun_cfg.destination(cfg.address).platform_config(|p| {
        // macOS utun prepends a 4-byte protocol information header on every read/write; let `tun` strip and prepend it
        p.packet_information(true);
        // Disable `tun`'s built-in subnet route so TunnelRoutes controls all system routes explicitly
        p.enable_routing(false);
    });
    Ok(())
}

#[cfg(target_os = "linux")]
fn configure_platform(tun_cfg: &mut Configuration, _cfg: &TunConfig, name: Option<&str>) -> Result<()> {
    if let Some(name) = name {
        tun_cfg.tun_name(name);
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn configure_platform(tun_cfg: &mut Configuration, _cfg: &TunConfig, name: Option<&str>) -> Result<()> {
    let exe = std::env::current_exe().context("failed to resolve helper executable path for wintun.dll")?;
    let wintun_path = exe.with_file_name("wintun.dll");

    // Do not set `destination` on Windows: `tun` 0.7 treats `destination` as an adapter default gateway
    tun_cfg.tun_name(name.unwrap_or("Wisp")).platform_config(|p| {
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

    #[test]
    fn test_validate_tun_name_and_availability() {
        let existing = BTreeSet::from([String::from("utun4"), String::from("Wisp-home")]);

        assert!(validate_tun_name("").is_err());

        #[cfg(target_os = "macos")]
        {
            assert!(validate_tun_name("utun5").is_ok());
            assert!(validate_tun_name("wisp0").is_err());
            assert!(validate_tun_name("utun").is_err());
            assert!(ensure_tun_name_available("utun5", &existing).is_ok());
            assert!(ensure_tun_name_available("utun4", &existing).is_err());
        }

        #[cfg(target_os = "windows")]
        {
            assert!(validate_tun_name("Wisp-work").is_ok());
            assert!(ensure_tun_name_available("Wisp-work", &existing).is_ok());
            assert!(ensure_tun_name_available("wisp-home", &existing).is_err());
        }
    }

    #[test]
    fn test_derive_windows_tun_name() {
        assert_eq!(derive_windows_tun_name("home"), "Wisp-home");
        assert_eq!(derive_windows_tun_name("corp/prod:1"), "Wisp-corpprod1");
        assert_eq!(derive_windows_tun_name("   "), "Wisp");
    }
}
