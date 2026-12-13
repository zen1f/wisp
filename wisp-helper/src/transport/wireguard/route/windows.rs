use std::mem;
use std::net::Ipv4Addr;
use std::ptr;

use anyhow::{Result, anyhow};
use windows_sys::Win32::Foundation::{ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceIndexToLuid, CreateIpForwardEntry2, DeleteIpForwardEntry2, GetBestRoute2, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_INET};

use super::{Ipv4Cidr, RouteError, RouteTable};
use crate::transport::wireguard::tun::TunInterface;

pub(in crate::transport::wireguard) struct WindowsGateway {
    luid: NET_LUID_LH,
    next_hop: SOCKADDR_INET,
}

pub(in crate::transport::wireguard) struct WindowsRouteTable;

impl WindowsRouteTable {
    pub(super) fn new() -> Self {
        Self
    }
}

impl RouteTable for WindowsRouteTable {
    type Gateway = WindowsGateway;
    type Entry = MIB_IPFORWARD_ROW2;

    fn default_gateway(&self) -> Option<Self::Gateway> {
        let dest = ipv4_sockaddr(Ipv4Addr::UNSPECIFIED);
        // SAFETY: `MIB_IPFORWARD_ROW2` and `SOCKADDR_INET` are plain C POD structs filled by `GetBestRoute2`
        let mut best_route: MIB_IPFORWARD_ROW2 = unsafe { mem::zeroed() };
        let mut best_src: SOCKADDR_INET = unsafe { mem::zeroed() };

        let status = unsafe { GetBestRoute2(ptr::null(), 0, ptr::null(), &dest, 0, &mut best_route, &mut best_src) };
        if status != NO_ERROR {
            return None;
        }

        Some(WindowsGateway {
            luid: best_route.InterfaceLuid,
            next_hop: best_route.NextHop,
        })
    }

    fn gateway_key(gateway: &Self::Gateway) -> String {
        // SAFETY: `Value` is the plain 64-bit integer view of `NET_LUID_LH`
        let luid = unsafe { gateway.luid.Value };
        // SAFETY: `GetBestRoute2` for `AF_INET` populates the `Ipv4` branch of `SOCKADDR_INET`
        let next_hop = Ipv4Addr::from(unsafe { gateway.next_hop.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes());
        format!("{luid}:{next_hop}")
    }

    fn add_bypass(&self, host: Ipv4Addr, gateway: &Self::Gateway) -> Result<Self::Entry, RouteError> {
        let cidr = Ipv4Cidr::new(host, 32).map_err(RouteError::System)?;
        let row = build_forward_row(gateway.luid, cidr, gateway.next_hop, 0);
        create_route(row)
    }

    fn add_tunnel_route(&self, cidr: Ipv4Cidr, iface: &TunInterface) -> Result<Self::Entry, RouteError> {
        let luid = interface_luid(iface.index()).map_err(RouteError::System)?;
        let on_link = ipv4_sockaddr(Ipv4Addr::UNSPECIFIED);
        let row = build_forward_row(luid, cidr, on_link, 0);
        create_route(row)
    }

    fn remove_route(&self, entry: &Self::Entry) -> Result<()> {
        let status = unsafe { DeleteIpForwardEntry2(entry) };
        if status != NO_ERROR {
            return Err(anyhow!("DeleteIpForwardEntry2 failed with code {status}"));
        }
        Ok(())
    }
}

fn ipv4_sockaddr(ip: Ipv4Addr) -> SOCKADDR_INET {
    // SAFETY: zero-initializing C union `SOCKADDR_INET` and setting `Ipv4` fields is valid
    let mut addr: SOCKADDR_INET = unsafe { mem::zeroed() };
    addr.si_family = AF_INET;
    addr.Ipv4.sin_family = AF_INET;
    addr.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
    addr
}

fn interface_luid(index: u32) -> Result<NET_LUID_LH> {
    // SAFETY: `NET_LUID_LH` is a C union written by `ConvertInterfaceIndexToLuid`
    let mut luid: NET_LUID_LH = unsafe { mem::zeroed() };
    let status = unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) };
    if status != NO_ERROR {
        return Err(anyhow!("ConvertInterfaceIndexToLuid({index}) failed with code {status}"));
    }
    Ok(luid)
}

fn build_forward_row(luid: NET_LUID_LH, cidr: Ipv4Cidr, next_hop: SOCKADDR_INET, metric: u32) -> MIB_IPFORWARD_ROW2 {
    // SAFETY: `InitializeIpForwardEntry` populates default fields of `MIB_IPFORWARD_ROW2`
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { mem::zeroed() };
    unsafe { InitializeIpForwardEntry(&mut row) };

    row.InterfaceLuid = luid;
    row.DestinationPrefix.Prefix = ipv4_sockaddr(cidr.network());
    row.DestinationPrefix.PrefixLength = cidr.prefix_len();
    row.NextHop = next_hop;
    row.Metric = metric;
    row
}

fn create_route(row: MIB_IPFORWARD_ROW2) -> Result<MIB_IPFORWARD_ROW2, RouteError> {
    let status = unsafe { CreateIpForwardEntry2(&row) };
    if status == NO_ERROR {
        return Ok(row);
    }
    if status == ERROR_OBJECT_ALREADY_EXISTS {
        return Err(RouteError::AlreadyExists);
    }
    Err(RouteError::System(anyhow!("CreateIpForwardEntry2 failed with code {status}")))
}
