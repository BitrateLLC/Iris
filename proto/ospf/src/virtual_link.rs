//! Virtual links (RFC 2328 15, RFC 5340 4.7): a border router without a connection to the backbone
//! gets one through another area, the transit area, to a border router that has one.
//!
//! To the engine, a virtual link is an interface of the backbone that only exists while the other
//! end can be reached.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use ipnet::IpNet;
use tracing::info;

use crate::db::Scope;
use crate::engine::{Engine, Interface, LinkKind};
use crate::lsa::{IntraPrefixBody, Kind, PREFIX_LOCAL, ROUTER_VIRTUAL};
use crate::packet::Version;
use crate::spf::{self, BACKBONE};
use crate::{AreaKind, InterfaceConfig};

/// The indexes of virtual links start here, as they must differ from those of real interfaces.
const FIRST_INDEX: u32 = 1 << 31;

/// A virtual link must work through tunnels, too.
const MTU: u32 = 1280;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualLinkConfig {
    /// The router ID of the other end
    pub router: Ipv4Addr,
    /// Only the intervals, `auth` and `instance` matter.
    pub interface: InterfaceConfig,
}

/// The other end of a virtual link
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtualEnd {
    /// The area that the link leads through
    pub transit: Ipv4Addr,
    pub router: Ipv4Addr,
    pub address: IpAddr,
}

impl Engine {
    /// The indexes and transit areas of the virtual links with their configurations
    fn configured_links(&self) -> Vec<(u32, Ipv4Addr, VirtualLinkConfig)> {
        let areas = self.cfg.areas.iter();
        let links = areas.flat_map(|a| a.virtual_links.iter().map(|l| (a.id, l.clone())));
        let numbered = (FIRST_INDEX..).zip(links);
        numbered.map(|(i, (area, link))| (i, area, link)).collect()
    }

    /// Starts and ends virtual links after the routes were calculated.
    pub(crate) fn update_virtual_links(&mut self) {
        for (index, transit, config) in self.configured_links() {
            let new = self.virtual_interface(index, transit, &config);
            let old = self.interfaces.get_mut(&index);
            match (old, new) {
                (None, None) => {}
                (Some(old), Some(new)) if old.address == new.address => {
                    self.dirty |= old.cfg.cost != new.cfg.cost;
                    old.cfg.cost = new.cfg.cost;
                    old.virtual_end = new.virtual_end;
                }
                (old, new) => {
                    if old.is_some() {
                        info!(router = %config.router, area = %transit, "OSPF virtual link is down");
                        self.interfaces.remove(&index);
                        self.expire_all(|(scope, _)| *scope == Scope::Link(index));
                    }
                    if let Some(new) = new {
                        info!(router = %config.router, area = %transit, address = ?new.address, "OSPF virtual link is up");
                        self.interfaces.insert(index, new);
                    }
                    self.dirty = true;
                }
            }
        }
    }

    fn virtual_interface(
        &self,
        index: u32,
        transit: Ipv4Addr,
        config: &VirtualLinkConfig,
    ) -> Option<Interface> {
        let router = config.router;
        let path = self.tables.routers.get(&transit)?.get(&router)?;
        // With a cost like that, the area does not want to carry traffic.
        let cost = u16::try_from(path.cost).ok().filter(|c| *c < u16::MAX)?;
        let (own, address) = match self.cfg.version {
            Version::V2 => {
                let hop = path.hops.first()?;
                let own = self.interfaces.get(&hop.index)?.address?;
                (own, path.address?)
            }
            _ => (
                self.forwarding_address(transit)?,
                self.announced_address(transit, router)?,
            ),
        };
        let mut cfg = config.interface.clone();
        cfg.cost = cost;
        let end = VirtualEnd {
            transit,
            router,
            address,
        };
        let name = format!("virtual link to {router}");
        let mut interface = Interface::new(index, &name, BACKBONE, cfg, self.now);
        interface.area_kind = AreaKind::Normal;
        interface.kind = LinkKind::Virtual;
        interface.mtu = MTU;
        interface.address = Some(own);
        interface.virtual_end = Some(end);
        Some(interface)
    }

    /// The address by which a router can be reached from afar in version 3, whose neighbors only
    /// need the link-local ones
    fn announced_address(&self, area: Ipv4Addr, router: Ipv4Addr) -> Option<IpAddr> {
        let lsas = self.db.of_kind(Scope::Area(area), Kind::IntraPrefix);
        let own = lsas.filter(|lsa| lsa.header.key.router == router);
        own.filter_map(|lsa| IntraPrefixBody::read(self.cfg.version, lsa))
            .flat_map(|body| body.prefixes)
            .find(|(net, options, _)| net.prefix_len() == 128 && options & PREFIX_LOCAL != 0)
            .map(|(net, ..)| net.addr())
    }

    /// The address that lets the other ends of virtual links through an area find this router
    pub(crate) fn address_for_virtual_links(&self, area: Ipv4Addr) -> Option<IpNet> {
        let config = self.cfg.areas.iter().find(|a| a.id == area)?;
        if self.cfg.version == Version::V2 || config.virtual_links.is_empty() {
            return None;
        }
        self.forwarding_address(area).map(IpNet::from)
    }

    /// The areas that carry traffic for a virtual link of some router
    pub(crate) fn transit_areas(&self) -> BTreeSet<Ipv4Addr> {
        let areas = self.cfg.areas.iter().map(|a| a.id);
        let used = |area: &Ipv4Addr| {
            let bodies = spf::router_bodies(&self.db, *area);
            bodies.values().any(|b| b.flags & ROUTER_VIRTUAL != 0)
        };
        areas.filter(|a| *a != BACKBONE && used(a)).collect()
    }

    /// Whether this router is the end of a virtual link through this area that works.
    pub(crate) fn has_virtual_link_through(&self, area: Ipv4Addr) -> bool {
        let through = |i: &&Interface| i.virtual_end.is_some_and(|end| end.transit == area);
        let mut links = self.interfaces.values().filter(through);
        links.any(|i| i.neighbors.values().any(|n| n.is_adjacent()))
    }
}
