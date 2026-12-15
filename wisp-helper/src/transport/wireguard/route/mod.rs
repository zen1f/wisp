#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
mod watcher;
#[cfg(target_os = "windows")]
mod windows;

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

use anyhow::{Context, Result, anyhow};

use super::tun::TunInterface;

#[cfg(target_os = "linux")]
pub(super) use self::linux::LinuxRouteTable as PlatformRouteTable;
#[cfg(target_os = "macos")]
pub(super) use self::macos::MacosRouteTable as PlatformRouteTable;
pub(crate) use self::watcher::HostAddrWatcher;
#[cfg(target_os = "windows")]
pub(super) use self::windows::WindowsRouteTable as PlatformRouteTable;

const FULL_TUNNEL_LOWER: Ipv4Cidr = Ipv4Cidr {
    network: Ipv4Addr::new(0, 0, 0, 0),
    prefix_len: 1,
};
const FULL_TUNNEL_UPPER: Ipv4Cidr = Ipv4Cidr {
    network: Ipv4Addr::new(128, 0, 0, 0),
    prefix_len: 1,
};

/// Canonical IPv4 CIDR prefix with host bits masked to zero
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct Ipv4Cidr {
    network: Ipv4Addr,
    prefix_len: u8,
}

/// IPv4 address and subnet bound to a local host network interface
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct HostInterfaceAddr {
    ip: Ipv4Addr,
    name: String,
    index: u32,
    subnet: Ipv4Cidr,
}

/// Platform-independent routing plan derived from tunnel `allowed_ips` and outer server address
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RoutePlan {
    bypass_host: Option<Ipv4Addr>,
    tunnel_routes: Vec<Ipv4Cidr>,
}

/// Error returned by a [`RouteTable`] implementation when mutating host routes
#[derive(Debug)]
pub(super) enum RouteError {
    /// Target route already exists in the host routing table
    AlreadyExists,
    /// Underlying OS command or API failed
    System(anyhow::Error),
}

/// Host routing table port owned by [`TunnelRoutes`]
pub(super) trait RouteTable: Send {
    type Gateway;
    type Entry: Send;

    fn default_gateway(&self) -> Option<Self::Gateway>;
    fn gateway_key(gateway: &Self::Gateway) -> String;
    fn add_bypass(&self, host: Ipv4Addr, gateway: &Self::Gateway) -> Result<Self::Entry, RouteError>;
    fn add_tunnel_route(&self, cidr: Ipv4Cidr, iface: &TunInterface) -> Result<Self::Entry, RouteError>;
    fn remove_route(&self, entry: &Self::Entry) -> Result<()>;
}

/// Active host routes installed for a tunnel session; removes owned entries in reverse order on [`Drop`]
pub(super) struct TunnelRoutes<R: RouteTable = PlatformRouteTable> {
    table: R,
    installed: Vec<R::Entry>,
}

impl TunnelRoutes<PlatformRouteTable> {
    /// Installs `plan` onto the host routing table targeting `iface`
    pub(super) fn install(iface: &TunInterface, plan: &RoutePlan) -> Result<Self> {
        Self::install_with(PlatformRouteTable::new(), iface, plan)
    }
}

impl<R: RouteTable> TunnelRoutes<R> {
    /// Installs `plan` through `table`, skipping pre-existing routes without taking ownership and rolling back on system errors
    pub(super) fn install_with(table: R, iface: &TunInterface, plan: &RoutePlan) -> Result<Self> {
        let mut routes = Self { table, installed: Vec::new() };

        if let Some(host) = plan.bypass_host() {
            if let Some(gw) = routes.table.default_gateway() {
                match routes.table.add_bypass(host, &gw) {
                    Ok(entry) => {
                        routes.installed.push(entry);
                        log::info!("added bypass route for outer server, host={host}");
                    }
                    Err(RouteError::AlreadyExists) => {
                        log::warn!("bypass route already exists, skipping ownership, host={host}");
                    }
                    Err(RouteError::System(err)) => return Err(err),
                }
            } else {
                log::warn!("default gateway unavailable, skipping bypass route, host={host}");
            }
        }

        for &cidr in plan.tunnel_routes() {
            match routes.table.add_tunnel_route(cidr, iface) {
                Ok(entry) => routes.installed.push(entry),
                Err(RouteError::AlreadyExists) => {
                    log::warn!("tunnel route already exists, skipping ownership, cidr={cidr}, iface={}", iface.name());
                }
                Err(RouteError::System(err)) => return Err(err),
            }
        }

        log::info!("tunnel routes ready, iface={}, installed={}", iface.name(), routes.installed.len());
        Ok(routes)
    }
}

impl<R: RouteTable> Drop for TunnelRoutes<R> {
    fn drop(&mut self) {
        let count = self.installed.len();
        for entry in self.installed.iter().rev() {
            if let Err(err) = self.table.remove_route(entry) {
                log::warn!("failed to remove tunnel route on cleanup: {err:#}");
            }
        }
        if count > 0 {
            log::info!("cleaned up tunnel routes, removed={count}");
        }
    }
}

impl RoutePlan {
    /// Returns a sorted list of local non-loopback IPv4 interface addresses
    pub(crate) fn list_host_ipv4_addrs() -> Result<Vec<HostInterfaceAddr>> {
        let mut addrs = query_host_ipv4_addrs()?;
        addrs.sort();
        addrs.dedup();
        Ok(addrs)
    }

    /// Returns a stable identifier for the current host IPv4 default gateway, if any
    pub(crate) fn default_gateway_key() -> Option<String> {
        let table = PlatformRouteTable::new();
        table.default_gateway().map(|gw| PlatformRouteTable::gateway_key(&gw))
    }

    /// Rejects non-default `allowed_ips` prefixes that overlap any interface subnet in `host_addrs`
    pub(crate) fn check_allowed_ips_against_addrs(allowed_ips: &[String], host_addrs: &[HostInterfaceAddr]) -> Result<()> {
        Self::reject_host_ip_conflicts(allowed_ips, host_addrs)
    }

    /// Returns the first overlapping `(existing_cidr, incoming_cidr)` pair between two `allowed_ips` lists, if any
    pub(crate) fn find_allowed_ips_overlap(existing: &[String], incoming: &[String]) -> Option<(String, String)> {
        let existing_cidrs: Vec<Ipv4Cidr> = existing.iter().filter_map(|raw| Ipv4Cidr::from_str(raw.trim()).ok()).collect();
        for raw in incoming {
            let Ok(inc) = Ipv4Cidr::from_str(raw.trim()) else {
                continue;
            };
            if let Some(ex) = existing_cidrs.iter().find(|ex| ex.overlaps(&inc)) {
                return Some((ex.to_string(), inc.to_string()));
            }
        }
        None
    }

    /// Expands `0.0.0.0/0` into two `/1` prefixes, deduplicates routes, and determines the outer server bypass host
    pub(super) fn from_allowed_ips(allowed_ips: &[String], outer_server_ip: Option<IpAddr>) -> Result<Self> {
        let mut tunnel_routes = Vec::new();
        let mut has_full_tunnel = false;

        for raw in allowed_ips {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }

            let cidr = Ipv4Cidr::from_str(trimmed)?;
            if cidr.is_default_route() {
                has_full_tunnel = true;
                push_unique(&mut tunnel_routes, FULL_TUNNEL_LOWER);
                push_unique(&mut tunnel_routes, FULL_TUNNEL_UPPER);
                continue;
            }

            if cidr.is_full_tunnel_half() {
                has_full_tunnel = true;
            }
            push_unique(&mut tunnel_routes, cidr);
        }

        let bypass_host = match (has_full_tunnel, outer_server_ip) {
            (true, Some(IpAddr::V4(ip))) if !ip.is_loopback() => Some(ip),
            _ => None,
        };

        Ok(Self { bypass_host, tunnel_routes })
    }

    pub(super) fn bypass_host(&self) -> Option<Ipv4Addr> {
        self.bypass_host
    }

    pub(super) fn tunnel_routes(&self) -> &[Ipv4Cidr] {
        &self.tunnel_routes
    }

    fn reject_host_ip_conflicts(allowed_ips: &[String], host_addrs: &[HostInterfaceAddr]) -> Result<()> {
        for raw in allowed_ips {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }

            let cidr = Ipv4Cidr::from_str(trimmed)?;
            if cidr.is_default_route() {
                continue;
            }

            if let Some(conflict) = host_addrs.iter().find(|addr| addr.overlaps(cidr)) {
                return Err(anyhow!("AllowedIPs {cidr} overlaps local interface {} ({}, {})", conflict.name, conflict.ip, conflict.subnet));
            }
        }
        Ok(())
    }
}

impl fmt::Display for RouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyExists => f.write_str("route already exists"),
            Self::System(err) => write!(f, "{err:#}"),
        }
    }
}

impl std::error::Error for RouteError {}

impl HostInterfaceAddr {
    /// Returns the OS network interface index
    pub(crate) fn index(&self) -> u32 {
        self.index
    }

    pub(super) fn overlaps(&self, cidr: Ipv4Cidr) -> bool {
        self.subnet.overlaps(&cidr)
    }
}

impl Ipv4Cidr {
    pub(super) fn new(ip: Ipv4Addr, prefix_len: u8) -> Result<Self> {
        anyhow::ensure!(prefix_len <= 32, "IPv4 CIDR prefix out of range (0..=32): {ip}/{prefix_len}");
        let mask = if prefix_len == 0 { 0 } else { !0u32 << (32 - prefix_len) };
        let network = Ipv4Addr::from(u32::from(ip) & mask);
        Ok(Self { network, prefix_len })
    }

    pub(super) fn from_netmask(ip: Ipv4Addr, netmask: Ipv4Addr) -> Self {
        let bits = u32::from(netmask);
        let prefix_len = bits.leading_ones() as u8;
        let expected_mask = if prefix_len == 0 { 0 } else { !0u32 << (32 - prefix_len) };
        if prefix_len == 0 || bits != expected_mask {
            return Self { network: ip, prefix_len: 32 };
        }
        let network = Ipv4Addr::from(u32::from(ip) & bits);
        Self { network, prefix_len }
    }

    #[cfg(target_os = "windows")]
    pub(super) fn network(&self) -> Ipv4Addr {
        self.network
    }

    #[cfg(target_os = "windows")]
    pub(super) fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    pub(super) fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = if self.prefix_len == 0 { 0 } else { !0u32 << (32 - self.prefix_len) };
        (u32::from(ip) & mask) == u32::from(self.network)
    }

    pub(super) fn overlaps(&self, other: &Self) -> bool {
        self.contains(other.network) || other.contains(self.network)
    }

    fn is_default_route(&self) -> bool {
        self.prefix_len == 0
    }

    fn is_full_tunnel_half(&self) -> bool {
        *self == FULL_TUNNEL_LOWER || *self == FULL_TUNNEL_UPPER
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

impl FromStr for Ipv4Cidr {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let (ip_str, prefix_str) = s.split_once('/').ok_or_else(|| anyhow!("invalid IPv4 CIDR route (missing prefix): {s}"))?;
        let ip: Ipv4Addr = ip_str.parse().with_context(|| format!("invalid IPv4 address in CIDR route: {s}"))?;
        let prefix_len: u8 = prefix_str.parse().with_context(|| format!("invalid prefix length in CIDR route: {s}"))?;
        Self::new(ip, prefix_len)
    }
}

fn push_unique(routes: &mut Vec<Ipv4Cidr>, cidr: Ipv4Cidr) {
    if !routes.contains(&cidr) {
        routes.push(cidr);
    }
}

#[cfg(unix)]
fn query_host_ipv4_addrs() -> Result<Vec<HostInterfaceAddr>> {
    use std::ffi::CStr;
    use std::ptr;

    let mut head: *mut libc::ifaddrs = ptr::null_mut();
    // SAFETY: `getifaddrs` writes a heap-allocated linked list pointer to `head` on success
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(anyhow!("getifaddrs failed: {}", std::io::Error::last_os_error()));
    }

    let mut addrs = Vec::new();
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` is a non-null node in the linked list returned by `getifaddrs`
        let ifa = unsafe { &*cur };
        if !ifa.ifa_addr.is_null() && i32::from(unsafe { (*ifa.ifa_addr).sa_family }) == libc::AF_INET {
            // SAFETY: `sa_family == AF_INET` guarantees `ifa_addr` points to a `sockaddr_in`
            let sin = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in>()) };
            let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
            if !ip.is_loopback() && !ip.is_unspecified() {
                let subnet = if !ifa.ifa_netmask.is_null() && i32::from(unsafe { (*ifa.ifa_netmask).sa_family }) == libc::AF_INET {
                    // SAFETY: `sa_family == AF_INET` guarantees `ifa_netmask` points to a `sockaddr_in`
                    let mask_sin = unsafe { &*(ifa.ifa_netmask.cast::<libc::sockaddr_in>()) };
                    let mask = Ipv4Addr::from(mask_sin.sin_addr.s_addr.to_ne_bytes());
                    Ipv4Cidr::from_netmask(ip, mask)
                } else {
                    Ipv4Cidr { network: ip, prefix_len: 32 }
                };
                let (name, index) = if ifa.ifa_name.is_null() {
                    (String::from("unknown"), 0)
                } else {
                    // SAFETY: `ifa_name` is a NUL-terminated C string owned by `getifaddrs`
                    let name = unsafe { CStr::from_ptr(ifa.ifa_name) }.to_string_lossy().into_owned();
                    let index = unsafe { libc::if_nametoindex(ifa.ifa_name) };
                    (name, index)
                };
                addrs.push(HostInterfaceAddr { ip, name, index, subnet });
            }
        }
        cur = ifa.ifa_next;
    }

    // SAFETY: `head` was allocated by `getifaddrs`
    unsafe { libc::freeifaddrs(head) };
    Ok(addrs)
}

#[cfg(windows)]
fn query_host_ipv4_addrs() -> Result<Vec<HostInterfaceAddr>> {
    use std::ptr;

    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetIpAddrTable, MIB_IPADDRROW_XP, MIB_IPADDRTABLE};

    let mut size: u32 = 0;
    // SAFETY: passing null buffer queries the required byte size
    let probe = unsafe { GetIpAddrTable(ptr::null_mut(), &mut size, 0) };
    if probe != ERROR_INSUFFICIENT_BUFFER && probe != NO_ERROR {
        return Err(anyhow!("GetIpAddrTable size query failed with code {probe}"));
    }
    if size == 0 {
        return Ok(Vec::new());
    }

    let mut buf = vec![0u8; size as usize];
    let table_ptr = buf.as_mut_ptr().cast::<MIB_IPADDRTABLE>();
    // SAFETY: `buf` holds at least `size` writable bytes for `GetIpAddrTable`
    let status = unsafe { GetIpAddrTable(table_ptr, &mut size, 0) };
    if status != NO_ERROR {
        return Err(anyhow!("GetIpAddrTable failed with code {status}"));
    }

    let mut addrs = Vec::new();
    // SAFETY: `GetIpAddrTable` succeeded and initialized `dwNumEntries` rows in `table`
    let count = unsafe { (*table_ptr).dwNumEntries } as usize;
    let rows_ptr = unsafe { ptr::addr_of!((*table_ptr).table).cast::<MIB_IPADDRROW_XP>() };
    for idx in 0..count {
        // SAFETY: `idx < count` stays within the entries written by `GetIpAddrTable`
        let row = unsafe { &*rows_ptr.add(idx) };
        let ip = Ipv4Addr::from(row.dwAddr.to_ne_bytes());
        if !ip.is_loopback() && !ip.is_unspecified() {
            let mask = Ipv4Addr::from(row.dwMask.to_ne_bytes());
            let subnet = Ipv4Cidr::from_netmask(ip, mask);
            addrs.push(HostInterfaceAddr {
                ip,
                subnet,
                index: row.dwIndex,
                name: format!("if{}", row.dwIndex),
            });
        }
    }

    Ok(addrs)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Op {
        AddBypass(Ipv4Addr, Ipv4Addr),
        AddTunnel(Ipv4Cidr, String),
        Remove(MockEntry),
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum MockEntry {
        Bypass(Ipv4Addr),
        Tunnel(Ipv4Cidr),
    }

    struct MockRouteTable {
        gateway: Option<Ipv4Addr>,
        ops: Arc<Mutex<Vec<Op>>>,
        already_exists: Vec<Ipv4Cidr>,
        fail_on: Option<Ipv4Cidr>,
    }

    impl RouteTable for MockRouteTable {
        type Gateway = Ipv4Addr;
        type Entry = MockEntry;

        fn default_gateway(&self) -> Option<Self::Gateway> {
            self.gateway
        }

        fn gateway_key(gateway: &Self::Gateway) -> String {
            gateway.to_string()
        }

        fn add_bypass(&self, host: Ipv4Addr, gateway: &Self::Gateway) -> Result<Self::Entry, RouteError> {
            self.ops.lock().unwrap().push(Op::AddBypass(host, *gateway));
            Ok(MockEntry::Bypass(host))
        }

        fn add_tunnel_route(&self, cidr: Ipv4Cidr, iface: &TunInterface) -> Result<Self::Entry, RouteError> {
            self.ops.lock().unwrap().push(Op::AddTunnel(cidr, iface.name().to_string()));
            if self.already_exists.contains(&cidr) {
                return Err(RouteError::AlreadyExists);
            }
            if self.fail_on == Some(cidr) {
                return Err(RouteError::System(anyhow!("route injection failed")));
            }
            Ok(MockEntry::Tunnel(cidr))
        }

        fn remove_route(&self, entry: &Self::Entry) -> Result<()> {
            self.ops.lock().unwrap().push(Op::Remove(entry.clone()));
            Ok(())
        }
    }

    #[test]
    fn test_ipv4_cidr_normalization_and_validation() {
        let masked = Ipv4Cidr::from_str("192.168.1.42/24").unwrap();
        assert_eq!(masked, Ipv4Cidr::new(Ipv4Addr::new(192, 168, 1, 0), 24).unwrap());
        assert_eq!(masked.to_string(), "192.168.1.0/24");

        let default = Ipv4Cidr::from_str("10.1.2.3/0").unwrap();
        assert_eq!(default.to_string(), "0.0.0.0/0");

        let host = Ipv4Cidr::from_str("8.8.8.8/32").unwrap();
        assert_eq!(host.to_string(), "8.8.8.8/32");

        assert!(Ipv4Cidr::from_str("10.0.0.0/33").is_err());
        assert!(Ipv4Cidr::from_str("10.0.0.1").is_err());
    }

    #[test]
    fn test_route_plan_expands_full_tunnel_and_selects_bypass() {
        let plan =
            RoutePlan::from_allowed_ips(&["0.0.0.0/0".into(), "10.0.0.0/24".into(), "0.0.0.0/1".into()], Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))))
                .unwrap();

        assert_eq!(plan.bypass_host(), Some(Ipv4Addr::new(203, 0, 113, 10)));
        assert_eq!(plan.tunnel_routes(), &[FULL_TUNNEL_LOWER, FULL_TUNNEL_UPPER, Ipv4Cidr::from_str("10.0.0.0/24").unwrap()]);

        // Loopback outer server must not install a bypass route
        let loopback = RoutePlan::from_allowed_ips(&["0.0.0.0/0".into()], Some(IpAddr::V4(Ipv4Addr::LOCALHOST))).unwrap();
        assert_eq!(loopback.bypass_host(), None);

        // Split tunnel must not install a bypass route
        let split = RoutePlan::from_allowed_ips(&["10.0.0.0/24".into()], Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)))).unwrap();
        assert_eq!(split.bypass_host(), None);
        assert_eq!(split.tunnel_routes(), &[Ipv4Cidr::from_str("10.0.0.0/24").unwrap()]);
    }

    #[test]
    fn test_tunnel_routes_install_order_and_reverse_drop() {
        let ops = Arc::new(Mutex::new(Vec::new()));
        let table = MockRouteTable {
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
            ops: ops.clone(),
            already_exists: Vec::new(),
            fail_on: None,
        };
        let iface = TunInterface::new(String::from("utun9"), 9);
        let plan = RoutePlan::from_allowed_ips(&["0.0.0.0/0".into()], Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))).unwrap();

        {
            let _routes = TunnelRoutes::install_with(table, &iface, &plan).unwrap();
        }

        assert_eq!(
            *ops.lock().unwrap(),
            vec![
                Op::AddBypass(Ipv4Addr::new(198, 51, 100, 7), Ipv4Addr::new(192, 168, 1, 1)),
                Op::AddTunnel(FULL_TUNNEL_LOWER, "utun9".into()),
                Op::AddTunnel(FULL_TUNNEL_UPPER, "utun9".into()),
                Op::Remove(MockEntry::Tunnel(FULL_TUNNEL_UPPER)),
                Op::Remove(MockEntry::Tunnel(FULL_TUNNEL_LOWER)),
                Op::Remove(MockEntry::Bypass(Ipv4Addr::new(198, 51, 100, 7))),
            ]
        );
    }

    #[test]
    fn test_tunnel_routes_skips_already_exists_without_owning_it() {
        let existing = Ipv4Cidr::from_str("10.0.0.0/24").unwrap();
        let added = Ipv4Cidr::from_str("172.16.0.0/16").unwrap();
        let ops = Arc::new(Mutex::new(Vec::new()));
        let table = MockRouteTable {
            gateway: None,
            ops: ops.clone(),
            already_exists: vec![existing],
            fail_on: None,
        };
        let iface = TunInterface::new(String::from("tun0"), 1);
        let plan = RoutePlan::from_allowed_ips(&["10.0.0.0/24".into(), "172.16.0.0/16".into()], None).unwrap();

        {
            let _routes = TunnelRoutes::install_with(table, &iface, &plan).unwrap();
        }

        assert_eq!(
            *ops.lock().unwrap(),
            vec![
                Op::AddTunnel(existing, "tun0".into()),
                Op::AddTunnel(added, "tun0".into()),
                Op::Remove(MockEntry::Tunnel(added)),
            ]
        );
    }

    #[test]
    fn test_tunnel_routes_rolls_back_on_system_error() {
        let ops = Arc::new(Mutex::new(Vec::new()));
        let table = MockRouteTable {
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
            ops: ops.clone(),
            already_exists: Vec::new(),
            fail_on: Some(FULL_TUNNEL_UPPER),
        };
        let iface = TunInterface::new(String::from("utun9"), 9);
        let plan = RoutePlan::from_allowed_ips(&["0.0.0.0/0".into()], Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))).unwrap();

        assert!(TunnelRoutes::install_with(table, &iface, &plan).is_err());

        assert_eq!(
            *ops.lock().unwrap(),
            vec![
                Op::AddBypass(Ipv4Addr::new(198, 51, 100, 7), Ipv4Addr::new(192, 168, 1, 1)),
                Op::AddTunnel(FULL_TUNNEL_LOWER, "utun9".into()),
                Op::AddTunnel(FULL_TUNNEL_UPPER, "utun9".into()),
                Op::Remove(MockEntry::Tunnel(FULL_TUNNEL_LOWER)),
                Op::Remove(MockEntry::Bypass(Ipv4Addr::new(198, 51, 100, 7))),
            ]
        );
    }

    #[test]
    fn test_reject_host_ip_conflicts_exempts_default_route_and_rejects_overlap() {
        let host_addrs = vec![HostInterfaceAddr {
            ip: Ipv4Addr::new(10, 100, 0, 52),
            name: String::from("eth0"),
            index: 1,
            subnet: Ipv4Cidr::from_netmask(Ipv4Addr::new(10, 100, 0, 52), Ipv4Addr::new(255, 255, 255, 0)),
        }];

        // Default route 0.0.0.0/0 is exempted
        assert!(RoutePlan::reject_host_ip_conflicts(&["0.0.0.0/0".into()], &host_addrs).is_ok());

        // Non-overlapping subnet succeeds
        assert!(RoutePlan::reject_host_ip_conflicts(&["10.200.0.0/24".into()], &host_addrs).is_ok());

        // Overlapping subnet or exact host /32 fails with interface details
        let err = RoutePlan::reject_host_ip_conflicts(&["10.100.0.0/24".into()], &host_addrs).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("10.100.0.0/24"), "unexpected error: {msg}");
        assert!(msg.contains("eth0"), "unexpected error: {msg}");
        assert!(msg.contains("10.100.0.52"), "unexpected error: {msg}");

        // Narrower AllowedIPs inside the wider host subnet must also be rejected
        assert!(RoutePlan::reject_host_ip_conflicts(&["10.100.0.10/32".into()], &host_addrs).is_err());
        assert!(RoutePlan::reject_host_ip_conflicts(&["10.100.0.52/32".into()], &host_addrs).is_err());
    }

    #[test]
    fn test_ipv4_cidr_from_netmask() {
        let subnet = Ipv4Cidr::from_netmask(Ipv4Addr::new(192, 168, 1, 42), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(subnet.to_string(), "192.168.1.0/24");

        let invalid_mask = Ipv4Cidr::from_netmask(Ipv4Addr::new(192, 168, 1, 42), Ipv4Addr::new(0, 0, 0, 0));
        assert_eq!(invalid_mask.to_string(), "192.168.1.42/32");

        let non_contiguous = Ipv4Cidr::from_netmask(Ipv4Addr::new(192, 168, 1, 42), Ipv4Addr::new(255, 0, 255, 0));
        assert_eq!(non_contiguous.to_string(), "192.168.1.42/32");
    }
}
