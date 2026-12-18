//! Operating system kernel abstraction layer (analogous to BIRD's `sysdep/`).
//!
//! Primary target is Linux via Netlink (`netlink` module). Also includes an in-memory
//! backend (`memory` module) for dry-run mode and automated testing.

pub mod memory;
#[cfg(target_os = "linux")]
pub mod netlink;

use async_trait::async_trait;
use iris_types::{AddrFamily, InterfaceInfo, NetAddr, RouteDest};
use thiserror::Error;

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
}

/// Async interface to the OS routing table & network interfaces.
#[async_trait]
pub trait KernelBackend: Send + Sync {
    async fn list_interfaces(&self) -> Result<Vec<InterfaceInfo>, SysError>;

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

    /// Optional real-time OS interface/address change notification stream (e.g. Linux Netlink multicast).
    fn subscribe_interface_events(&self) -> Option<tokio::sync::mpsc::Receiver<()>> {
        None
    }

    /// Optional real-time OS routing table change notification stream (`RTMGRP_*_ROUTE`).
    fn subscribe_route_events(&self) -> Option<tokio::sync::mpsc::Receiver<()>> {
        None
    }
}
