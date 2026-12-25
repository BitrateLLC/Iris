//! Tunnels between the parts of a VPN that are an Ethernet network of their own (RFC 9135 4.1,
//! RFC 9136 4.4.1): packets for another router go to its MAC address there.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use iris_core::{OverlayRoute, VXLAN};
use iris_sys::bridge::{Entries, EntryKind, Ethernet, FdbEntry, LinkKind, NeighborEntry};
use iris_sys::{KernelBackend, SysError};
use iris_types::{NetAddr, Nexthop, OverlayKey};

pub struct Tunnel {
    pub vni: u32,
    /// The address of this end
    pub local: IpAddr,
    /// Of this router in the network
    pub mac: [u8; 6],
    port: u32,
    bridge: (u32, String),
    macs: BTreeMap<IpAddr, [u8; 6]>,
    pub entries: Entries,
}

/// Whether a route has all that is needed. Those of hosts are not for the router that they are
/// connected to (RFC 9135 5.2).
pub fn is_usable(key: &OverlayKey, route: &OverlayRoute, tunnel: Option<&Tunnel>) -> bool {
    let has_vni = match key {
        OverlayKey::Mac { .. } => {
            let is_here = tunnel.is_some_and(|t| route.next_hop() == Some(t.local));
            !is_here && route.info.labels.len() > 1
        }
        // A gateway would be another router in some network of the VRF (RFC 9136 4.1).
        _ => route.info.gateway.is_none(),
    };
    has_vni && route.is_vxlan() && route.router_mac().is_some()
}

impl Tunnel {
    pub fn find(eth: &Ethernet, device: &str, vrf: &str) -> Result<Self, String> {
        let link = eth.link_named(device).filter(|l| l.up);
        let link = link.ok_or_else(|| format!("{device} is not there or not up"))?;
        let LinkKind::Vxlan { vni, local, .. } = link.kind else {
            return Err(format!("{device} is no VXLAN device"));
        };
        let bridge = link.controller.and_then(|c| eth.link(c));
        let bridge = bridge.filter(|b| b.kind == LinkKind::Bridge && b.up);
        let bridge = bridge.ok_or_else(|| format!("{device} is not in a bridge that is up"))?;
        let controller = bridge.controller.and_then(|c| eth.link(c));
        if controller.is_none_or(|c| c.name != vrf) {
            return Err(format!(
                "the bridge {} is not in the VRF {vrf}",
                bridge.name
            ));
        }
        Ok(Self {
            vni,
            local: local.ok_or_else(|| format!("{device} has no `local` address"))?,
            mac: bridge.mac.ok_or("the bridge has no MAC address")?,
            port: link.index,
            bridge: (bridge.index, bridge.name.clone()),
            macs: BTreeMap::new(),
            entries: Entries::default(),
        })
    }

    pub fn is_same(&self, other: &Self) -> bool {
        (self.vni, self.local, self.mac) == (other.vni, other.local, other.mac)
            && (self.port, &self.bridge) == (other.port, &other.bridge)
    }

    /// What others need to know besides the VNI
    pub fn communities(&self) -> [iris_types::ExtCommunity; 2] {
        let [a, b, c, d, e, f] = self.mac;
        let mac = u64::from_be_bytes([6, 3, a, b, c, d, e, f]);
        [VXLAN, mac].map(iris_types::ExtCommunity::Plain)
    }

    /// The way to a router for a route
    pub fn hop(&mut self, net: NetAddr, router: IpAddr, mac: [u8; 6]) -> Nexthop {
        self.macs.insert(router, mac);
        let gateway = match (net, router) {
            (NetAddr::V6(_), IpAddr::V4(ip)) => ip.to_ipv6_mapped().into(),
            _ => router,
        };
        Nexthop {
            gateway: Some(gateway),
            interface: Some(self.bridge.1.clone()),
            onlink: true,
            ..Nexthop::default()
        }
    }

    /// Says where these routers are.
    pub async fn tell_kernel(
        &mut self,
        kernel: &dyn KernelBackend,
        routers: BTreeSet<IpAddr>,
    ) -> Result<(), SysError> {
        self.macs.retain(|router, _| routers.contains(router));
        let (mut fdb, mut neighbors) = (BTreeSet::new(), BTreeSet::new());
        for (router, mac) in &self.macs {
            fdb.insert(FdbEntry {
                port: self.port,
                mac: *mac,
                vlan: None,
                remote: Some(*router),
                others: Vec::new(),
                kind: EntryKind::Foreign,
            });
            let mapped = match router {
                IpAddr::V4(ip) => Some(ip.to_ipv6_mapped().into()),
                IpAddr::V6(_) => None,
            };
            neighbors.extend([Some(*router), mapped].into_iter().flatten().map(|ip| {
                NeighborEntry {
                    link: self.bridge.0,
                    ip,
                    mac: *mac,
                    is_foreign: true,
                }
            }));
        }
        let eth = kernel.ethernet().await?;
        let devices = (&[self.port].into(), &[self.bridge.0].into());
        let entries = self.entries.set(kernel, &eth, devices, fdb, neighbors);
        entries.await
    }
}
