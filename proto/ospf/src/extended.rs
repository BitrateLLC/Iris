//! What routers say about themselves and their links beyond the router LSA: in opaque LSAs of
//! version 2 (RFC 7684, RFC 7770), and in extended LSAs of version 3 (RFC 8362). It is for
//! segment routing, and for links that are about to go away (RFC 8379).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use crate::AreaConfig;
use crate::db::{Db, DbKey, Scope};
use crate::engine::{Engine, Interface, Neighbor};
use crate::lsa::{Kind, Link, LinkTo, RouterBody};
use crate::packet::{LsaKey, Reader, Version};

/// Types of opaque LSAs
pub(crate) const ROUTER_INFORMATION: u8 = 4;
const EXTENDED_LINK: u8 = 8;

/// In Router Information LSAs
const TLV_CAPABILITIES: u16 = 1;
/// Restarts gracefully and helps others with it, can be a stub router, knows two-part metrics.
const CAPABILITIES: u32 = 0xe200_0000;
const TWO_PART_METRIC: u32 = 0x0200_0000;

/// The one TLV about a link
const TLV_LINK: u16 = 1;
/// Version 2: the way from a transit network to the router (RFC 8042)
const SUB_FROM_NETWORK: u16 = 4;
const SUB_REMOTE_ADDRESS: u16 = 8;
const SUB_LINK_IDS: u16 = 9;
const SUB_BANDWIDTH: u16 = 23;

const MAX_LINK_METRIC: [u8; 2] = [0xff; 2];

fn sub_shutdown(version: Version) -> u16 {
    match version {
        Version::V2 => 7,
        _ => 8,
    }
}

/// Adds a TLV, which starts and ends at a multiple of 4 bytes.
pub(crate) fn tlv(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    out.extend(kind.to_be_bytes());
    out.extend((value.len() as u16).to_be_bytes());
    out.extend(value);
    out.resize(out.len().next_multiple_of(4), 0);
}

pub(crate) fn tlvs(mut data: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let mut r = Reader(data);
        let (kind, len) = (r.u16()?, usize::from(r.u16()?));
        let value = r.0.get(..len)?;
        data = r.0.get(len.next_multiple_of(4)..).unwrap_or(&[]);
        Some((kind, value))
    })
}

/// The bodies of all opaque LSAs of a type, with who made them.
pub(crate) fn opaque(db: &Db, scope: Scope, kind: u8) -> impl Iterator<Item = (Ipv4Addr, &[u8])> {
    let number = if scope == Scope::As { 11 } else { 10 };
    let key = |id: [u8; 3], router| {
        let id = Ipv4Addr::new(kind, id[0], id[1], id[2]);
        let kind = number;
        (scope, LsaKey { kind, id, router })
    };
    let range = key([0; 3], Ipv4Addr::UNSPECIFIED)..=key([255; 3], Ipv4Addr::BROADCAST);
    let lsas = db.map.range(range).map(|(_, entry)| &entry.lsa);
    let lsas = lsas.filter(|lsa| !lsa.header.is_max_age());
    lsas.map(|lsa| (lsa.header.key.router, &lsa.body[..]))
}

/// What all routers say about themselves
pub(crate) fn router_information(db: &Db, scope: Scope) -> impl Iterator<Item = (Ipv4Addr, &[u8])> {
    let v2 = db.version == Version::V2;
    let old = opaque(db, scope, ROUTER_INFORMATION).filter(move |_| v2);
    let new = db.of_kind(scope, Kind::RouterInformation);
    old.chain(new.map(|lsa| (lsa.header.key.router, &lsa.body[..])))
}

/// How a link starts in the TLV about it; the metric of version 3 does not identify it.
fn link_fields(version: Version, link: &Link) -> Option<Vec<u8>> {
    if version != Version::V2 {
        let body = RouterBody {
            flags: 0,
            options: 0,
            links: vec![*link],
        };
        return Some(body.write(version).split_off(4));
    }
    let (kind, id) = match link.to {
        LinkTo::Router(id) => (1, id),
        LinkTo::Network(id) => (2, id.id),
        LinkTo::Stub(_) | LinkTo::Virtual(_) => return None,
    };
    let mut fields = vec![kind, 0, 0, 0];
    fields.extend(id.octets());
    fields.extend(link.own.to_be_bytes());
    Some(fields)
}

/// The parts of what a router says about one of its links.
pub(crate) fn link_parts<'a>(
    db: &'a Db,
    scope: Scope,
    router: Ipv4Addr,
    link: &Link,
) -> Vec<(u16, &'a [u8])> {
    let Some(wanted) = link_fields(db.version, link) else {
        return Vec::new();
    };
    let bodies: Vec<&[u8]> = match db.version {
        Version::V2 => {
            let lsas = opaque(db, scope, EXTENDED_LINK);
            let own = lsas.filter(|(from, _)| *from == router);
            own.map(|(_, body)| body).collect()
        }
        _ => {
            let lsas = db.of_kind(scope, Kind::ExtendedRouter);
            let own = lsas.filter(|lsa| lsa.header.key.router == router);
            own.filter_map(|lsa| lsa.body.get(4..)).collect()
        }
    };
    let links = bodies.into_iter().flat_map(tlvs);
    let links = links.filter(|(kind, _)| *kind == TLV_LINK);
    let parts = links.filter_map(|(_, value)| {
        let (fields, parts) = value.split_at_checked(wanted.len())?;
        ((fields[0], &fields[4..]) == (wanted[0], &wanted[4..])).then_some(parts)
    });
    parts.flat_map(tlvs).collect()
}

/// A router, and what identifies a link of its in LSAs about links
pub(crate) type LinkKey = (Ipv4Addr, Vec<u8>);

/// What identifies a link: its fields without the metric
pub(crate) fn link_key(version: Version, router: Ipv4Addr, link: &Link) -> Option<LinkKey> {
    let mut fields = link_fields(version, link)?;
    fields[1..4].fill(0);
    Some((router, fields))
}

/// The parts of what all routers say about their links.
pub(crate) fn all_link_parts(db: &Db, scope: Scope) -> BTreeMap<LinkKey, Vec<(u16, &[u8])>> {
    let bodies: Vec<(Ipv4Addr, &[u8], usize)> = match db.version {
        Version::V2 => {
            let all = opaque(db, scope, EXTENDED_LINK);
            all.map(|(router, body)| (router, body, 12)).collect()
        }
        _ => {
            let all = db.of_kind(scope, Kind::ExtendedRouter);
            all.filter_map(|lsa| Some((lsa.header.key.router, lsa.body.get(4..)?, 16)))
                .collect()
        }
    };
    let mut out: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for (router, body, len) in bodies {
        for (_, value) in tlvs(body).filter(|(kind, _)| *kind == TLV_LINK) {
            if let Some((fields, parts)) = value.split_at_checked(len) {
                let mut fields = fields.to_vec();
                fields[1..4].fill(0);
                let all = out.entry((router, fields)).or_default();
                all.extend(tlvs(parts));
            }
        }
    }
    out
}

/// All links with the routers at their ends and what else is known. For networks, the other end
/// is the designated router.
pub(crate) fn link_routers(db: &Db, scope: Scope) -> Vec<(Ipv4Addr, Option<Ipv4Addr>, &[u8])> {
    let mut out = Vec::new();
    if db.version == Version::V2 {
        for (router, body) in opaque(db, scope, EXTENDED_LINK) {
            for (_, value) in tlvs(body).filter(|(kind, _)| *kind == TLV_LINK) {
                let mut r = Reader(value);
                if let (Some(kind), Some(_)) = (r.u8(), r.take(3))
                    && let (Some(id), Some(_)) = (r.id(), r.u32())
                {
                    let end = match kind {
                        1 => Some(id),
                        _ => {
                            let mut lsas = db.with_id(scope, Kind::Network, id);
                            lsas.next().map(|lsa| lsa.header.key.router)
                        }
                    };
                    out.push((router, end, r.0));
                }
            }
        }
        return out;
    }
    for lsa in db.of_kind(scope, Kind::ExtendedRouter) {
        let links = tlvs(lsa.body.get(4..).unwrap_or_default());
        for (_, value) in links.filter(|(kind, _)| *kind == TLV_LINK) {
            // The type, the metric and the numbers of both interfaces
            if let Some((fields, rest)) = value.split_at_checked(16) {
                let end = Reader(&fields[12..]).id();
                out.push((lsa.header.key.router, end, rest));
            }
        }
    }
    out
}

/// Whether a router wants to take a link out of service.
pub(crate) fn shuts_down(db: &Db, scope: Scope, router: Ipv4Addr, link: &Link) -> bool {
    let wanted = sub_shutdown(db.version);
    let parts = link_parts(db, scope, router, link);
    parts.iter().any(|(kind, _)| *kind == wanted)
}

/// The metrics from transit networks to routers where they are not zero, by the addresses of
/// the designated routers. All routers have to know that (RFC 8042 3.7).
pub(crate) fn metrics_from_networks(
    db: &Db,
    scope: Scope,
    routers: impl Iterator<Item = Ipv4Addr>,
) -> BTreeMap<(Ipv4Addr, Ipv4Addr), u32> {
    let mut out = BTreeMap::new();
    if db.version != Version::V2 {
        return out;
    }
    for (router, body) in opaque(db, scope, EXTENDED_LINK) {
        for (_, value) in tlvs(body).filter(|(kind, _)| *kind == TLV_LINK) {
            let mut r = Reader(value);
            if let (Some(2), Some(_)) = (r.u8(), r.take(3))
                && let (Some(network), Some(_)) = (r.id(), r.u32())
                && let Some((_, metric)) = tlvs(r.0).find(|(k, _)| *k == SUB_FROM_NETWORK)
                && let &[0, _, a, b] = metric
            {
                out.insert((router, network), u16::from_be_bytes([a, b]).into());
            }
        }
    }
    if !out.is_empty() {
        let information = opaque(db, scope, ROUTER_INFORMATION);
        let able = information.filter_map(|(router, body)| {
            let (_, bits) = tlvs(body).find(|(kind, _)| *kind == TLV_CAPABILITIES)?;
            let bits = u32::from_be_bytes(*bits.first_chunk()?);
            (bits & TWO_PART_METRIC != 0).then_some(router)
        });
        let able: std::collections::BTreeSet<_> = able.collect();
        if !routers.into_iter().all(|router| able.contains(&router)) {
            out.clear();
        }
    }
    out
}

impl Engine {
    /// Whether the neighbor at the other end of our link wants to take it out of service.
    pub(crate) fn peer_shuts_down(
        &self,
        interface: &Interface,
        router: Ipv4Addr,
        neighbor: &Neighbor,
    ) -> bool {
        let scope = Scope::Area(interface.area);
        let to_us = |link: &&Link| {
            let is_here = match neighbor.address {
                IpAddr::V4(address) if self.cfg.version == Version::V2 => {
                    // Without an address, it is an index that we do not know.
                    link.own == u32::from(address) || link.own >> 24 == 0
                }
                _ => (link.own, link.peer) == (neighbor.interface_id, interface.index),
            };
            is_here && link.to == LinkTo::Router(self.router)
        };
        let lsas = self.db.of_kind(scope, Kind::Router);
        let own = lsas.filter(|lsa| lsa.header.key.router == router);
        let mut bodies = own.filter_map(|lsa| RouterBody::read(self.cfg.version, lsa));
        bodies.any(|body| {
            let mut links = body.links.iter().filter(to_us);
            links.any(|link| shuts_down(&self.db, scope, router, link))
        })
    }

    /// The LSAs about the abilities of this router and about its links.
    pub(crate) fn extended_topology(
        &self,
        area: &AreaConfig,
        options: u8,
        router: &RouterBody,
    ) -> Vec<(DbKey, u8, Vec<u8>)> {
        let version = self.cfg.version;
        let v2 = version == Version::V2;
        let mut information = Vec::new();
        tlv(
            &mut information,
            TLV_CAPABILITIES,
            &CAPABILITIES.to_be_bytes(),
        );
        let basic = information.len();
        if self.segment_routing().is_some() || self.has_locators() {
            self.write_algorithms(area.id, &mut information);
        }
        self.sr_information(&mut information);
        self.srv6_information(&mut information);
        let mut out = Vec::new();
        if v2 {
            let key = self.opaque_key(area.id, ROUTER_INFORMATION, 0);
            out.push((key, options, information));
        } else if information.len() > basic {
            let key = self.key(
                Scope::Area(area.id),
                Kind::RouterInformation,
                Ipv4Addr::UNSPECIFIED,
            );
            out.push((key, 0, information));
        }

        let mut all = Vec::new();
        for interface in self.active_interfaces().filter(|i| i.area == area.id) {
            for (link, _) in self.links(interface) {
                let Some(mut value) = link_fields(version, &link) else {
                    continue;
                };
                let fixed = value.len();
                let label = self.write_link_labels(interface, link.to, &mut value);
                self.write_link_sids(area, interface, link.to, &mut value);
                self.write_attributes(interface, &mut value);
                if let Some(bandwidth) = interface.cfg.te.bandwidth {
                    let bandwidth = bandwidth as f32;
                    tlv(&mut value, SUB_BANDWIDTH, &bandwidth.to_be_bytes());
                }
                if interface.cfg.graceful_shutdown {
                    self.write_shutdown(interface, &link, &mut value);
                }
                if value.len() > fixed {
                    let mut body = Vec::new();
                    tlv(&mut body, TLV_LINK, &value);
                    all.push((interface.index, link.to, label, body));
                }
            }
        }
        if v2 {
            /// Labels are the IDs for links to a single neighbor, if there are any.
            const LINKS: u32 = 0x40_0000;
            const NETWORKS: u32 = 0x80_0000;
            for (n, (index, to, label, body)) in (LINKS..).zip(all) {
                let id = match (to, label) {
                    (LinkTo::Router(_), Some(label)) => label,
                    (LinkTo::Router(_), None) => n,
                    _ => NETWORKS | index & (NETWORKS - 1),
                };
                out.push((self.opaque_key(area.id, EXTENDED_LINK, id), options, body));
            }
        } else if !all.is_empty() {
            let head = RouterBody {
                links: Vec::new(),
                ..router.clone()
            };
            let mut body = head.write(version);
            body.extend(all.into_iter().flat_map(|(.., link)| link));
            let key = self.key(
                Scope::Area(area.id),
                Kind::ExtendedRouter,
                Ipv4Addr::UNSPECIFIED,
            );
            out.push((key, 0, body));
        }
        out
    }

    fn write_shutdown(&self, interface: &Interface, link: &Link, out: &mut Vec<u8>) {
        let version = self.cfg.version;
        tlv(out, sub_shutdown(version), &[]);
        match link.to {
            _ if version != Version::V2 => {}
            LinkTo::Router(router) => {
                if link.own == interface.index {
                    let ids = [link.own.to_be_bytes(), [0; 4]].concat();
                    tlv(out, SUB_LINK_IDS, &ids);
                } else if let Some(n) = interface.neighbors.get(&router)
                    && let IpAddr::V4(address) = n.address
                {
                    tlv(out, SUB_REMOTE_ADDRESS, &address.octets());
                }
            }
            _ => {
                let [a, b] = MAX_LINK_METRIC;
                tlv(out, SUB_FROM_NETWORK, &[0, 0, a, b]);
            }
        }
    }
}
