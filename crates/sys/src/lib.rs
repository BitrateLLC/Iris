//! Operating system kernel abstraction layer (analogous to BIRD's `sysdep/`).
//!
//! Primary target is Linux via Netlink (`netlink` module). Also includes an in-memory
//! backend (`memory` module) for dry-run mode and automated testing.

pub mod bridge;
#[cfg(target_os = "linux")]
pub mod link;
pub mod memory;
#[cfg(target_os = "linux")]
pub mod mroute;
#[cfg(target_os = "linux")]
pub mod netlink;
#[cfg(target_os = "linux")]
mod nft;
#[cfg(target_os = "linux")]
pub mod raw;
#[cfg(target_os = "linux")]
mod rtnl;
#[cfg(target_os = "linux")]
pub mod tcp;
mod receive;
#[cfg(target_os = "linux")]
mod stand_ins;
pub mod tcp_auth;
#[cfg(target_os = "linux")]
pub mod tunnel;
#[cfg(target_os = "linux")]
pub mod udp;

#[cfg(target_os = "linux")]
pub use socket2::SockFilter;
pub use receive::{ReceivedV6, receive_v6, report_interface_v6};

use std::net::IpAddr;

use async_trait::async_trait;
use ipnet::Ipv6Net;
use iris_types::{
    AddrFamily, FlowActions, FlowRule, InterfaceInfo, NetAddr, Nexthop, RouteDest, Sid,
};
use thiserror::Error;

use bridge::{BridgeFilter, Ethernet, FdbEntry, LabelPorts, MdbEntry, NeighborEntry};

/// Custom Linux `rtm_protocol` value assigned to routes installed by Iris.
/// Distinct from `RTPROT_BIRD` (12) and FRR's protocol range (186..=197, including `bgp`=186
/// and `pbr`=195) so Iris never collides with or purges routes owned by FRR/BIRD/kernel (KRT-3 / REV-8).
pub const RTPROT_IRIS: u8 = 199;

/// Default Linux route metric (`RTA_PRIORITY`) for Iris-installed routes, matching BIRD2's
/// default kernel metric of 32 so Iris routes coexist safely alongside `proto kernel` (metric 0)
/// connected subnet routes (P0-1 / KRT-6).
pub const KRT_DEFAULT_METRIC: u32 = 32;

/// Default Linux `main` routing table ID (`RT_TABLE_MAIN`).
pub const RT_TABLE_MAIN: u32 = 254;

/// The checksum of RFC 1071. All parts but the last must have an even length.
pub fn internet_checksum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0u32;
    for pair in parts.iter().flat_map(|part| part.chunks(2)) {
        let low = pair.get(1).copied().unwrap_or(0);
        sum += u32::from(u16::from_be_bytes([pair[0], low]));
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[derive(Debug, Error)]
pub enum SysError {
    #[error("interface '{0}' not found")]
    InterfaceNotFound(String),
    #[error("netlink error: {0}")]
    Netlink(String),
    #[error("unsupported route destination: {0}")]
    UnsupportedDest(String),
    #[error("backend unavailable on this platform")]
    UnsupportedPlatform,
}

/// Representation of a route stored in the OS kernel FIB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelRoute {
    pub table_id: u32,
    pub prefix: NetAddr,
    pub dest: RouteDest,
    pub protocol: u8,
    pub metric: Option<u32>,
    /// The source address for this host's own traffic (`RTA_PREFSRC`).
    pub pref_src: Option<IpAddr>,
}

/// What the kernel does with packets whose top MPLS label is `label`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MplsRoute {
    pub label: u32,
    /// Each one's labels replace `label`. Without any hops, the label is removed and the packet
    /// treated as if it had come in without it.
    pub hops: Vec<Nexthop>,
}

/// Packets of one address family with this mark take the routes of another table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Steering {
    pub mark: u32,
    pub v6: bool,
    pub table_id: u32,
}

/// The marks that Iris uses, and tables of its own with the same numbers
pub const MARKS: std::ops::RangeInclusive<u32> = 0x1f10_0000..=0x1f10_ffff;

/// A flow specification, what to do, and the mark for [`Steering`]
pub type FlowFilter = (FlowRule, FlowActions, Option<u32>);

/// An interface with a MAC address of its own on top of another one: a macvlan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualLink {
    pub name: String,
    pub parent: String,
    pub parent_index: u32,
    pub mac: [u8; 6],
    pub addrs: Vec<NetAddr>,
}

/// Async interface to the OS routing table & network interfaces.
#[async_trait]
pub trait KernelBackend: Send + Sync {
    async fn list_interfaces(&self) -> Result<Vec<InterfaceInfo>, SysError>;

    /// The MAC address of a neighbor, if the kernel knows it
    async fn neighbor_mac(&self, _index: u32, _ip: IpAddr) -> Result<Option<[u8; 6]>, SysError> {
        Ok(None)
    }

    async fn list_routes(
        &self,
        family: AddrFamily,
        table_id: u32,
    ) -> Result<Vec<KernelRoute>, SysError>;

    async fn replace_route(&self, route: &KernelRoute) -> Result<(), SysError>;

    /// Deletes a kernel route matching `(table_id, prefix, metric)` (passes `RTA_PRIORITY` when set).
    async fn delete_route(
        &self,
        table_id: u32,
        prefix: NetAddr,
        metric: Option<u32>,
    ) -> Result<(), SysError>;

    /// Makes the kernel use labels below `labels`, and accept them on these interfaces.
    async fn enable_mpls(&self, _labels: u32, _interfaces: &[String]) -> Result<(), SysError> {
        Err(SysError::UnsupportedPlatform)
    }

    /// The label routes that Iris installed.
    async fn list_mpls_routes(&self) -> Result<Vec<MplsRoute>, SysError> {
        Ok(Vec::new())
    }

    async fn replace_mpls_route(&self, _route: &MplsRoute) -> Result<(), SysError> {
        Err(SysError::UnsupportedPlatform)
    }

    async fn delete_mpls_route(&self, _label: u32) -> Result<(), SysError> {
        Err(SysError::UnsupportedPlatform)
    }

    /// Accepts packets with segment routing headers on these interfaces. `vrf` is for segments
    /// that need a VRF.
    async fn enable_srv6(&self, _interfaces: &[String], _vrf: bool) -> Result<(), SysError> {
        Err(SysError::UnsupportedPlatform)
    }

    /// The addresses of the SRv6 segments that Iris installed.
    async fn list_sids(&self) -> Result<Vec<Ipv6Net>, SysError> {
        Ok(Vec::new())
    }

    async fn replace_sid(&self, _sid: &Sid, _device: &str) -> Result<(), SysError> {
        Err(SysError::UnsupportedPlatform)
    }

    async fn delete_sid(&self, _prefix: Ipv6Net) -> Result<(), SysError> {
        Err(SysError::UnsupportedPlatform)
    }

    /// Makes these the only flow specifications that the kernel applies, in their order. `None`
    /// removes everything that has to do with them. Returns the ones that are too complicated.
    async fn replace_flow_rules(
        &self,
        _rules: Option<Vec<FlowFilter>>,
    ) -> Result<Vec<FlowRule>, SysError> {
        Err(SysError::UnsupportedPlatform)
    }

    /// Makes these the only ones.
    async fn set_steering(&self, _all: &[Steering]) -> Result<(), SysError> {
        Err(SysError::UnsupportedPlatform)
    }

    /// Creates an interface and brings it up, replacing any other of the same name.
    ///
    /// Only this interface answers ARP requests for its addresses, and none for any others.
    async fn create_virtual_link(&self, _link: &VirtualLink) -> Result<(), SysError> {
        Err(SysError::UnsupportedPlatform)
    }

    /// Does nothing if there is no such interface.
    async fn delete_virtual_link(&self, _name: &str) -> Result<(), SysError> {
        Err(SysError::UnsupportedPlatform)
    }

    /// All links, and who is behind them
    async fn ethernet(&self) -> Result<Ethernet, SysError> {
        Ok(Ethernet::default())
    }

    /// Says where a MAC address is, or that it is no longer there.
    async fn set_fdb(&self, _entry: &FdbEntry, _is_there: bool) -> Result<(), SysError> {
        Err(SysError::UnsupportedPlatform)
    }

    async fn set_neighbor(&self, _entry: &NeighborEntry, _is_there: bool) -> Result<(), SysError> {
        Err(SysError::UnsupportedPlatform)
    }

    /// Cleans up after entries with several routers.
    async fn forget_router_groups(&self) -> Result<(), SysError> {
        Ok(())
    }

    /// Says who gets some packets for many receivers.
    async fn set_multicast(&self, _entry: &MdbEntry, _is_there: bool) -> Result<(), SysError> {
        Err(SysError::UnsupportedPlatform)
    }

    /// Says whether a port of a bridge gets all of those that nobody has asked for.
    async fn set_router_port(&self, _port: u32, _gets_all: Option<bool>) -> Result<(), SysError> {
        Err(SysError::UnsupportedPlatform)
    }

    /// Replaces the filter of a protocol.
    async fn filter_bridges(&self, _owner: &str, _new: &BridgeFilter) -> Result<(), SysError> {
        Err(SysError::UnsupportedPlatform)
    }

    /// Replaces the networks over MPLS.
    async fn set_label_ports(&self, _new: &LabelPorts) -> Result<(), SysError> {
        Err(SysError::UnsupportedPlatform)
    }

    /// Sends an Ethernet frame out of an interface.
    async fn send_frame(&self, _port: u32, _frame: &[u8]) -> Result<(), SysError> {
        Err(SysError::UnsupportedPlatform)
    }

    /// Tells when a neighbor or MAC address has come, moved, or gone.
    fn subscribe_neighbor_events(&self) -> Option<tokio::sync::mpsc::Receiver<()>> {
        None
    }

    /// Optional real-time OS interface/address change notification stream (e.g. Linux Netlink multicast).
    fn subscribe_interface_events(&self) -> Option<tokio::sync::mpsc::Receiver<()>> {
        None
    }

    /// Optional real-time OS routing table change notification stream (`RTMGRP_*_ROUTE`).
    fn subscribe_route_events(&self) -> Option<tokio::sync::mpsc::Receiver<()>> {
        None
    }
}
