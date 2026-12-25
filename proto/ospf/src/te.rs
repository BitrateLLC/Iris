//! Traffic engineering: tells all routers of an area what our links are like (RFC 3630 for
//! version 2, RFC 5329 for version 3), and reads what they say.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use iris_core::{Bandwidths, NOT_RESERVABLE, TeEnd, TeLink, TeNetwork};
use iris_types::te::{Groups, read_groups, write_groups};

use crate::AreaConfig;
use crate::db::{Db, DbKey, Scope};
use crate::engine::{Engine, Interface};
use crate::extended::{opaque, tlv, tlvs};
use crate::flex::delay_bytes;
use crate::lsa::{Kind, Link, LinkTo};
use crate::packet::{Reader, Version};
use crate::spf::{Hop, router_bodies};

/// A type of opaque LSAs
const TRAFFIC_ENGINEERING: u8 = 1;

const TLV_ROUTER: u16 = 1;
const TLV_LINK: u16 = 2;
const TLV_ROUTER_V6: u16 = 3;

/// The parts of a link
const SUB_KIND: u16 = 1;
const SUB_END: u16 = 2;
const SUB_LOCAL: u16 = 3;
const SUB_REMOTE: u16 = 4;
const SUB_METRIC: u16 = 5;
const SUB_BANDWIDTH: u16 = 6;
const SUB_RESERVABLE: u16 = 7;
const SUB_FREE: u16 = 8;
const SUB_GROUP: u16 = 9;
const SUB_RISKS: u16 = 16;
const SUB_NEIGHBOR: u16 = 18;
const SUB_LOCAL_V6: u16 = 19;
const SUB_GROUPS: u16 = 26;
const SUB_DELAY: u16 = 28;

const POINT_TO_POINT: u8 = 1;
const MULTI_ACCESS: u8 = 2;

/// The same things in BGP-LS (RFC 9552 5.3.2)
const NAMES: [(u16, u16); 7] = [
    (SUB_GROUP, 1088),
    (SUB_BANDWIDTH, 1089),
    (SUB_RESERVABLE, 1090),
    (SUB_FREE, 1091),
    (SUB_METRIC, 1092),
    (SUB_RISKS, 1096),
    (SUB_DELAY, 1115),
];

fn read_link(from: Ipv4Addr, value: &[u8]) -> Option<TeLink> {
    let mut kind = None;
    let mut end = None;
    let mut out = TeLink {
        from,
        to: TeEnd::Router(from),
        local: None,
        remote: None,
        metric: 1,
        free: [0.0; 8],
        groups: Groups::new(),
    };
    for (part, value) in tlvs(value) {
        let mut r = Reader(value);
        match part {
            SUB_KIND => kind = r.u8(),
            SUB_END => end = r.id(),
            SUB_LOCAL => out.local = r.id().map(IpAddr::V4),
            SUB_REMOTE => {
                let address = r.id().filter(|ip| !ip.is_unspecified());
                out.remote = address.map(IpAddr::V4);
            }
            SUB_METRIC => out.metric = r.u32()?,
            SUB_FREE => {
                for free in &mut out.free {
                    *free = f32::from_bits(r.u32()?);
                }
            }
            SUB_GROUP | SUB_GROUPS => out.groups.extend(read_groups(value)),
            _ => {}
        }
    }
    out.to = match kind? {
        POINT_TO_POINT => TeEnd::Router(end?),
        MULTI_ACCESS => TeEnd::Network(end?),
        _ => return None,
    };
    Some(out)
}

/// What a router says about a link for traffic engineering, as attributes for BGP-LS
pub(crate) fn link_state(
    db: &Db,
    scope: Scope,
    router: Ipv4Addr,
    link: &Link,
) -> Vec<(u16, Vec<u8>)> {
    let id = match link.to {
        LinkTo::Router(id) => id,
        LinkTo::Network(id) => id.id,
        _ => return Vec::new(),
    };
    let lsas = opaque(db, scope, TRAFFIC_ENGINEERING).filter(|(from, _)| *from == router);
    let links = lsas.flat_map(|(_, body)| tlvs(body));
    let mut links = links.filter(|(kind, _)| *kind == TLV_LINK);
    let is_it = |value: &[u8]| {
        let has = |kind, bytes: [u8; 4]| tlvs(value).any(|(k, v)| k == kind && v == bytes);
        let is_numbered = link.own >> 24 != 0;
        has(SUB_END, id.octets()) && (!is_numbered || has(SUB_LOCAL, link.own.to_be_bytes()))
    };
    let Some((_, value)) = links.find(|(_, value)| is_it(value)) else {
        return Vec::new();
    };
    let parts = tlvs(value).filter_map(|(kind, value)| {
        let (_, name) = NAMES.iter().find(|(k, _)| *k == kind)?;
        Some((*name, value.to_vec()))
    });
    parts.collect()
}

impl Engine {
    /// Says how much of our interfaces is free, by their names.
    pub fn set_free(&mut self, free: BTreeMap<String, Bandwidths>) {
        if self.free != free {
            self.free = free;
            self.dirty = true;
        }
    }

    fn write_link(&self, interface: &Interface, link: &Link, hop: &Hop) -> Option<Vec<u8>> {
        let te = self.attributes(interface);
        let v2 = self.cfg.version == Version::V2;
        let mut out = Vec::new();
        match link.to {
            LinkTo::Router(router) if v2 => {
                tlv(&mut out, SUB_KIND, &[POINT_TO_POINT]);
                tlv(&mut out, SUB_END, &router.octets());
                if let Some(IpAddr::V4(gateway)) = hop.gateway {
                    tlv(&mut out, SUB_REMOTE, &gateway.octets());
                }
            }
            LinkTo::Network(network) if v2 => {
                tlv(&mut out, SUB_KIND, &[MULTI_ACCESS]);
                tlv(&mut out, SUB_END, &network.id.octets());
            }
            LinkTo::Router(router) => {
                tlv(&mut out, SUB_KIND, &[POINT_TO_POINT]);
                let ids = [link.peer.to_be_bytes(), router.octets()].concat();
                tlv(&mut out, SUB_NEIGHBOR, &ids);
            }
            LinkTo::Network(network) => {
                tlv(&mut out, SUB_KIND, &[MULTI_ACCESS]);
                let ids = [network.id.octets(), network.router.octets()].concat();
                tlv(&mut out, SUB_NEIGHBOR, &ids);
            }
            _ => return None,
        }
        if v2 {
            tlv(&mut out, SUB_LOCAL, &link.own.to_be_bytes());
        } else {
            let networks = interface.networks.iter().map(ipnet::IpNet::addr);
            let addresses: Vec<u8> = networks
                .filter_map(|ip| match ip {
                    IpAddr::V6(ip) if !ip.is_unicast_link_local() => Some(ip.octets()),
                    _ => None,
                })
                .flatten()
                .collect();
            if !addresses.is_empty() {
                tlv(&mut out, SUB_LOCAL_V6, &addresses);
            }
        }
        let metric = te.metric.unwrap_or(link.metric.into());
        tlv(&mut out, SUB_METRIC, &metric.to_be_bytes());
        let bandwidth = te.bandwidth.unwrap_or(0) as f32;
        let reservable = te.reservable.map_or(bandwidth, |r| r as f32);
        let free = self.free.get(&*interface.name);
        let free = free.copied().unwrap_or([reservable; 8]);
        tlv(&mut out, SUB_BANDWIDTH, &bandwidth.to_be_bytes());
        tlv(&mut out, SUB_RESERVABLE, &reservable.to_be_bytes());
        let free: Vec<u8> = free.iter().flat_map(|f| f.to_be_bytes()).collect();
        tlv(&mut out, SUB_FREE, &free);
        let groups = write_groups(&te.groups);
        if let Some(first) = groups.first_chunk::<4>() {
            tlv(&mut out, SUB_GROUP, first);
        }
        if groups.len() > 4 {
            tlv(&mut out, SUB_GROUPS, &groups);
        }
        if !te.risks.is_empty() {
            let risks: Vec<u8> = te.risks.iter().flat_map(|r| r.to_be_bytes()).collect();
            tlv(&mut out, SUB_RISKS, &risks);
        }
        if let Some(delay) = te.delay {
            tlv(&mut out, SUB_DELAY, &delay_bytes(delay));
        }
        Some(out)
    }

    /// The LSAs about this router and its links
    pub(crate) fn traffic_engineering(
        &self,
        area: &AreaConfig,
        options: u8,
    ) -> Vec<(DbKey, u8, Vec<u8>)> {
        let Some(address) = self.cfg.traffic_engineering else {
            return Vec::new();
        };
        let v2 = self.cfg.version == Version::V2;
        let mut bodies = Vec::new();
        let mut body = Vec::new();
        match address {
            IpAddr::V4(ip) => tlv(&mut body, TLV_ROUTER, &ip.octets()),
            IpAddr::V6(ip) => tlv(&mut body, TLV_ROUTER_V6, &ip.octets()),
        }
        bodies.push(body);
        let here = |i: &&Interface| i.area == area.id && !i.cfg.te.is_empty();
        for interface in self.active_interfaces().filter(here) {
            for (link, hop) in self.links(interface) {
                if let Some(value) = self.write_link(interface, &link, &hop) {
                    let mut body = Vec::new();
                    tlv(&mut body, TLV_LINK, &value);
                    bodies.push(body);
                }
            }
        }
        let lsas = (0u32..).zip(bodies).map(|(n, body)| {
            if v2 {
                (
                    self.opaque_key(area.id, TRAFFIC_ENGINEERING, n),
                    options,
                    body,
                )
            } else {
                let scope = Scope::Area(area.id);
                (self.key(scope, Kind::TrafficEngineering, n.into()), 0, body)
            }
        });
        lsas.collect()
    }

    /// The network with what can be reserved in it. Only version 2 has enough for that.
    pub fn te_network(&self) -> TeNetwork {
        let mut out = TeNetwork::default();
        if self.cfg.version != Version::V2 || self.cfg.traffic_engineering.is_none() {
            return out;
        }
        out.own = Some(self.router);
        for (area, reachable) in &self.tables.routers {
            for (router, body) in opaque(&self.db, Scope::Area(*area), TRAFFIC_ENGINEERING) {
                if router != self.router && !reachable.contains_key(&router) {
                    continue;
                }
                for (kind, value) in tlvs(body) {
                    match kind {
                        TLV_ROUTER => {
                            let address = Reader(value).id().map(IpAddr::V4);
                            out.routers.extend(address.map(|ip| (router, ip)));
                        }
                        TLV_LINK => out.links.extend(read_link(router, value)),
                        _ => {}
                    }
                }
            }
            for (router, body) in router_bodies(&self.db, *area) {
                if router != self.router && !reachable.contains_key(&router) {
                    continue;
                }
                let from = TeEnd::Router(router);
                // Some only say something about links that RSVP uses.
                let known = |to: TeEnd, local: Option<IpAddr>| {
                    let mut links = out.links.iter().filter(|link| link.from == router);
                    links.any(|link| link.to == to && (local.is_none() || link.local == local))
                };
                let more = body.links.iter().filter_map(|link| {
                    let to = match link.to {
                        LinkTo::Router(id) => TeEnd::Router(id),
                        LinkTo::Network(network) => TeEnd::Network(network.id),
                        _ => return None,
                    };
                    let is_numbered = link.own >> 24 != 0;
                    let local = is_numbered.then(|| Ipv4Addr::from(link.own).into());
                    (!known(to, local)).then(|| TeLink {
                        from: router,
                        to,
                        local,
                        remote: None,
                        metric: link.metric.into(),
                        free: NOT_RESERVABLE,
                        groups: Groups::new(),
                    })
                });
                let more: Vec<_> = more.collect();
                out.links.extend(more);
                out.routers.entry(router).or_insert(router.into());
                for link in &body.links {
                    match link.to {
                        LinkTo::Router(id) => {
                            let to = TeEnd::Router(id);
                            out.segments.add_link(from, to, link.metric.into());
                        }
                        LinkTo::Network(network) => {
                            let network = TeEnd::Network(network.id);
                            out.segments.add_link(from, network, link.metric.into());
                            out.segments.add_link(network, from, 0);
                        }
                        _ => {}
                    }
                }
            }
        }
        for (router, all) in self.hosts() {
            let hosts = all.into_iter().map(|address| (address, router));
            out.segments.hosts.extend(hosts);
        }
        self.describe_labels(&mut out.segments);
        out
    }
}
