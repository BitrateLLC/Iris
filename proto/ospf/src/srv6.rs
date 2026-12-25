//! SRv6 segments for version 3 (RFC 9513, with the parts of RFC 7770, RFC 8362 and RFC 8476 that
//! it needs).
//!
//! A router has one or more locators: prefixes that lead to it, for the addresses of its segments.
//! They are announced like other prefixes, for routers that know nothing of SRv6, and once more
//! together with the segments. Segments for links to neighbors go along with the links.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv6Net};
use iris_core::repair::Sids;
use iris_types::{Nexthop, Sid, SidAction};

use crate::db::{Db, Scope};
use crate::engine::{Engine, Interface};
use crate::extended::{link_parts, link_routers, tlv, tlvs};
use crate::lsa::{IntraPrefixBody, Kind, Link, LinkTo, PREFIX_NO_UNICAST, ROUTER_BORDER};
use crate::packet::{Reader, Version};
use crate::spf::{BACKBONE, Input, Route, RouteKind, Tables, offer, way_to_router};
use crate::{AreaConfig, AreaKind};

/// In Router Information LSAs
const TLV_NODE_MSD: u16 = 12;
const TLV_CAPABILITIES: u16 = 20;
/// What Linux can do: the most segments that may be left in a packet, that can be put on a packet,
/// and that may have been there when it is unwrapped. (The type for flavors is missing.)
const DEPTHS: [u8; 6] = [41, 126, 44, 127, 45, 127];

/// In locator LSAs
const TLV_LOCATOR: u16 = 1;
const SUB_END: u16 = 1;
const SUB_STRUCTURE: u16 = 10;
pub(crate) const INTRA_AREA: u8 = 1;
const INTER_AREA: u8 = 2;
const UNREACHABLE: u32 = u32::MAX;

/// In extended router LSAs
const SUB_LINK_STRUCTURE: u16 = 30;
const SUB_END_X: u16 = 31;
const SUB_LAN_END_X: u16 = 32;
/// The segment stays the same after a restart.
const PERSISTENT: u8 = 0x20;

/// A locator as some router announces it
pub(crate) struct Locator<'a> {
    pub route_type: u8,
    pub algorithm: u8,
    pub metric: u32,
    /// The segments and other things about it, as TLVs
    parts: &'a [u8],
}

/// The values of a segment: its address, the number of its behavior, and the lengths of its parts
pub(crate) type EndSid<'a> = (Ipv6Addr, u16, Option<&'a [u8]>);

fn read_locator(value: &[u8]) -> Option<(Ipv6Net, Locator<'_>)> {
    let mut r = Reader(value);
    let (route_type, algorithm, len, options) = (r.u8()?, r.u8()?, r.u8()?, r.u8()?);
    let metric = r.u32()?;
    let mut address = [0; 16];
    let bytes = usize::from(len.div_ceil(32)) * 4;
    address.get_mut(..bytes)?.copy_from_slice(r.take(bytes)?);
    let prefix = Ipv6Net::new(address.into(), len).ok()?.trunc();
    let usable = len > 0 && options & PREFIX_NO_UNICAST == 0;
    let locator = Locator {
        route_type,
        algorithm,
        metric,
        parts: r.0,
    };
    usable.then_some((prefix, locator))
}

fn write_locator(
    route_type: u8,
    algorithm: u8,
    prefix: Ipv6Net,
    metric: u32,
    parts: &[u8],
) -> Vec<u8> {
    let len = prefix.prefix_len();
    let mut value = vec![route_type, algorithm, len, 0];
    value.extend(metric.to_be_bytes());
    value.extend(&prefix.network().octets()[..usize::from(len.div_ceil(32)) * 4]);
    value.extend(parts);
    let mut body = Vec::new();
    tlv(&mut body, TLV_LOCATOR, &value);
    body
}

/// The parts of a SID structure, if they make sense.
fn read_structure(kind: u16, parts: &[u8]) -> Option<Option<&[u8]>> {
    let mut found = tlvs(parts).filter(|(k, _)| *k == kind);
    let Some((_, lengths)) = found.next() else {
        return Some(None);
    };
    let sum: u32 = lengths.iter().map(|len| u32::from(*len)).sum();
    (found.next().is_none() && lengths.len() == 4 && sum <= 128).then_some(Some(lengths))
}

impl Locator<'_> {
    /// The segments that belong to the locator.
    pub fn sids(&self, prefix: Ipv6Net) -> Vec<EndSid<'_>> {
        let mut out: Vec<EndSid<'_>> = Vec::new();
        for (_, value) in tlvs(self.parts).filter(|(kind, _)| *kind == SUB_END) {
            let read = || {
                let mut r = Reader(value);
                let behavior = (r.u32()? & 0xffff) as u16;
                let sid = Ipv6Addr::from(<[u8; 16]>::try_from(r.take(16)?).ok()?);
                Some((sid, behavior, read_structure(SUB_STRUCTURE, r.0)?))
            };
            if let Some(sid) = read()
                && prefix.contains(&sid.0)
                && out.iter().all(|other| other.0 != sid.0)
            {
                out.push(sid);
            }
        }
        out
    }
}

/// The locators that are announced in an area or everywhere, with those who do so. Where one
/// router does it twice, the first time counts.
pub(crate) fn announced(db: &Db, scope: Scope) -> BTreeMap<(Ipv4Addr, Ipv6Net), Locator<'_>> {
    let kind = match scope {
        Scope::As => Kind::ExternalLocator,
        _ => Kind::Locator,
    };
    let mut out = BTreeMap::new();
    if db.version == Version::V3 {
        for lsa in db.of_kind(scope, kind) {
            for (_, value) in tlvs(&lsa.body).filter(|(kind, _)| *kind == TLV_LOCATOR) {
                if let Some((prefix, locator)) = read_locator(value) {
                    let key = (lsa.header.key.router, prefix);
                    out.entry(key).or_insert(locator);
                }
            }
        }
    }
    out
}

/// Adds routes for locators that are not announced as prefixes, too.
pub(crate) fn add_routes(input: &Input<'_>, tables: &mut Tables) {
    let number = input.algorithm.map_or(0, |a| a.number);
    let mut found = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let areas = input
        .areas
        .iter()
        .map(|&(a, k)| (Scope::Area(a), Some((a, k))));
    for (scope, area) in areas.chain([(Scope::As, None)]) {
        for ((router, prefix), locator) in announced(input.db, scope) {
            let is_new = seen.insert((router, prefix)) || scope != Scope::As;
            let is_known = tables.routes.contains_key(&prefix.into());
            if locator.algorithm != number
                || router == input.router
                || is_known
                || !is_new
                || locator.metric == UNREACHABLE
            {
                continue;
            }
            let is_even = locator.route_type.is_multiple_of(2);
            let (path, kind, nssa) = match (locator.route_type, area) {
                (INTRA_AREA | INTER_AREA, Some((area, _))) => {
                    let Some(path) = tables.routers.get(&area).and_then(|r| r.get(&router)) else {
                        continue;
                    };
                    // As for prefixes of other areas
                    let is_border = path.flags & ROUTER_BORDER != 0;
                    if is_even && (!is_border || input.border && area != BACKBONE) {
                        continue;
                    }
                    let kind = if is_even {
                        RouteKind::Inter
                    } else {
                        RouteKind::Intra
                    };
                    (path, kind, Some(area))
                }
                (3 | 4, None) | (5 | 6, Some((_, AreaKind::Nssa))) => {
                    let nssa = area.map(|(area, _)| area);
                    let Some((path, _)) = way_to_router(tables, router, nssa) else {
                        continue;
                    };
                    let kind = if is_even {
                        RouteKind::External2
                    } else {
                        RouteKind::External1
                    };
                    (path, kind, nssa)
                }
                _ => continue,
            };
            let is_apart = kind == RouteKind::External2;
            let route = Route {
                via: path.via,
                kind,
                area: nssa,
                cost: path
                    .cost
                    .saturating_add(if is_apart { 0 } else { locator.metric }),
                cost2: if is_apart { locator.metric } else { 0 },
                tag: 0,
                hops: path.hops.clone(),
                router,
                algorithm: number,
            };
            offer(&mut found, prefix.into(), route);
        }
    }
    match number {
        0 => tables.routes.extend(found),
        _ => tables.locators = found,
    }
}

/// What routers say about their abilities with SRv6, as it is.
pub(crate) fn capabilities(db: &Db, scope: Scope) -> BTreeMap<Ipv4Addr, Vec<u8>> {
    let lsas = db.of_kind(scope, Kind::RouterInformation);
    let mut out = BTreeMap::new();
    for lsa in lsas {
        let mut all = tlvs(&lsa.body);
        if let Some((_, value)) = all.find(|(kind, _)| *kind == TLV_CAPABILITIES)
            && let Some(value) = value.get(..4)
        {
            let first = out.entry(lsa.header.key.router);
            first.or_insert_with(|| value.to_vec());
        }
    }
    out
}

/// A segment for a link: whether the neighbor is given, the fields before the segment in the
/// order of BGP-LS, and the lengths of its parts
pub(crate) type LinkSid = (bool, Vec<u8>, Option<Vec<u8>>);

/// The segments that a router has for one of its links. They need a locator of that router.
pub(crate) fn link_sids(
    db: &Db,
    locators: &BTreeMap<(Ipv4Addr, Ipv6Net), Locator<'_>>,
    scope: Scope,
    router: Ipv4Addr,
    link: &Link,
) -> Vec<LinkSid> {
    let is_covered = |sid: &[u8]| {
        let mut own = locators.keys().filter(|(from, _)| *from == router);
        let sid = sid.last_chunk::<16>().map(|sid| Ipv6Addr::from(*sid));
        sid.is_some_and(|sid| own.any(|(_, prefix)| prefix.contains(&sid)))
    };
    let mut out = Vec::new();
    for (kind, value) in link_parts(db, scope, router, link) {
        let rest = match kind {
            SUB_END_X => 16,
            SUB_LAN_END_X => 20,
            _ => continue,
        };
        if let &[b0, b1, flags, _, algorithm, weight, _, _, ref more @ ..] = value
            && let Some((sid, parts)) = more.split_at_checked(rest)
            && let Some(structure) = read_structure(SUB_LINK_STRUCTURE, parts)
            && is_covered(sid)
        {
            let fixed = [&[b0, b1, flags, algorithm, weight, 0], sid].concat();
            let structure = structure.map(<[u8]>::to_vec);
            out.push((kind == SUB_LAN_END_X, fixed, structure));
        }
    }
    out
}

/// The neighbor if there are several, the segment and the number of its behavior
fn read_end_x(kind: u16, value: &[u8]) -> Option<(Option<Ipv4Addr>, Ipv6Addr, u16)> {
    let mut r = Reader(value);
    let behavior = r.u16()?;
    r.take(6)?;
    let router = match kind {
        SUB_END_X => None,
        SUB_LAN_END_X => Some(r.id()?),
        _ => return None,
    };
    let sid = <[u8; 16]>::try_from(r.take(16)?).ok()?;
    Some((router, sid.into(), behavior))
}

fn contains(area: &AreaConfig, sid: &Sid) -> bool {
    let mut nets = area.locators.iter();
    nets.any(|(net, _)| net.contains(&sid.address))
}

impl Engine {
    /// The segments that backup paths can use, by area and algorithm
    pub(crate) fn srv6_paths(&self) -> BTreeMap<(Ipv4Addr, u8), Sids<Ipv4Addr>> {
        let mut out: BTreeMap<_, Sids<Ipv4Addr>> = BTreeMap::new();
        if self.cfg.version != Version::V3 {
            return out;
        }
        for area in &self.cfg.areas {
            let scope = Scope::Area(area.id);
            let mut all = announced(&self.db, scope);
            all.retain(|_, locator| locator.route_type == INTRA_AREA);
            for ((router, prefix), locator) in &all {
                let sids = out.entry((area.id, locator.algorithm)).or_default();
                for (sid, behavior, _) in locator.sids(*prefix) {
                    sids.add(*router, None, sid, behavior);
                }
            }
            if all.is_empty() {
                continue;
            }
            for (from, link, value) in link_routers(&self.db, scope) {
                for (kind, value) in tlvs(value) {
                    let Some((to, sid, behavior)) = read_end_x(kind, value) else {
                        continue;
                    };
                    // It has the algorithm of its locator.
                    let mut own = all.iter().filter(|((router, _), _)| *router == from);
                    let own = own.find(|((_, prefix), _)| prefix.contains(&sid));
                    if let Some((_, locator)) = own
                        && let Some(to) = to.or(link)
                    {
                        let sids = out.entry((area.id, locator.algorithm)).or_default();
                        sids.add(from, Some(to), sid, behavior);
                    }
                }
            }
        }
        out
    }

    pub(crate) fn has_locators(&self) -> bool {
        self.cfg.areas.iter().any(|area| !area.locators.is_empty())
    }

    /// Says which segments this router has.
    pub fn set_sids(&mut self, mut sids: Vec<Sid>) {
        sids.retain(|sid| self.cfg.areas.iter().any(|area| contains(area, sid)));
        if self.sids != sids {
            self.sids = sids;
            self.dirty = true;
        }
    }

    /// Says what this router can do with SRv6.
    pub(crate) fn srv6_information(&self, out: &mut Vec<u8>) {
        if self.has_locators() {
            tlv(out, TLV_NODE_MSD, &DEPTHS);
            tlv(out, TLV_CAPABILITIES, &[0; 4]);
        }
    }

    /// Adds the segments for a link that belong to the locators of the area.
    pub(crate) fn write_link_sids(
        &self,
        area: &AreaConfig,
        interface: &Interface,
        to: LinkTo,
        out: &mut Vec<u8>,
    ) {
        for sid in self.sids.iter().filter(|sid| contains(area, sid)) {
            self.write_link_sid(interface, to, sid, out);
        }
    }

    /// Adds a segment if it leads to a neighbor over this link.
    fn write_link_sid(&self, interface: &Interface, to: LinkTo, sid: &Sid, out: &mut Vec<u8>) {
        let is_single = matches!(to, LinkTo::Router(_));
        let hop = match &sid.action {
            SidAction::EndX(hop) => hop,
            // On other links, that may be some host.
            SidAction::EndDx4(hop) | SidAction::EndDx6(hop) if is_single => hop,
            _ => return,
        };
        let Some(router) = self.neighbor_at(interface, hop) else {
            return;
        };
        let needs_name = match to {
            LinkTo::Router(id) if id == router => false,
            LinkTo::Network(_) => router != interface.dr,
            _ => return,
        };
        let [b0, b1] = sid.behavior().to_be_bytes();
        let mut locators = self.cfg.areas.iter().flat_map(|a| &a.locators);
        let locator = locators.find(|(net, _)| net.contains(&sid.address));
        let algorithm = locator.map_or(0, |(_, algorithm)| *algorithm);
        let mut value = vec![b0, b1, PERSISTENT, 0, algorithm, 0, 0, 0];
        if needs_name {
            value.extend(router.octets());
        }
        value.extend(sid.address.octets());
        if let Some(structure) = sid.next {
            tlv(&mut value, SUB_LINK_STRUCTURE, &structure.bytes());
        }
        let kind = if needs_name { SUB_LAN_END_X } else { SUB_END_X };
        tlv(out, kind, &value);
    }

    /// Which neighbor on an interface a next hop means.
    fn neighbor_at(&self, interface: &Interface, hop: &Nexthop) -> Option<Ipv4Addr> {
        let gateway = hop.gateway?;
        let is_here = match &hop.interface {
            Some(name) => **name == *interface.name,
            None => self.is_on_link(interface.index, gateway),
        };
        let adjacent = interface.neighbors.iter().filter(|(_, n)| n.is_adjacent());
        let routers: Vec<Ipv4Addr> = adjacent.map(|(router, _)| *router).collect();
        match (is_here, &routers[..]) {
            (true, [one]) => Some(*one),
            // Routers only say which networks they have there, unless it is an address of theirs.
            (true, _) => routers.into_iter().find(|router| {
                let lsas = self
                    .db
                    .of_kind(Scope::Area(interface.area), Kind::IntraPrefix);
                let mut own = lsas.filter(|lsa| lsa.header.key.router == *router);
                own.any(|lsa| {
                    let prefixes =
                        IntraPrefixBody::read(Version::V3, lsa).map_or(Vec::new(), |b| b.prefixes);
                    let mut prefixes = prefixes.into_iter();
                    prefixes.any(|(net, ..)| net.prefix_len() == 128 && net.addr() == gateway)
                })
            }),
            _ => None,
        }
    }

    /// The locator LSAs for an area: with our own segments, and those of other areas that we as a
    /// border router tell it about.
    pub(crate) fn locators(
        &self,
        area: &AreaConfig,
        others: &BTreeSet<IpNet>,
    ) -> Vec<(IpNet, Vec<u8>)> {
        let mut out = Vec::new();
        for (prefix, algorithm) in &area.locators {
            let mut parts = Vec::new();
            for sid in self.sids.iter().filter(|sid| prefix.contains(&sid.address)) {
                use SidAction::{End, EndDt4, EndDt6, EndDt46};
                if matches!(sid.action, End | EndDt4(_) | EndDt6(_) | EndDt46(_)) {
                    let [b0, b1] = sid.behavior().to_be_bytes();
                    let mut value = vec![0, 0, b0, b1];
                    value.extend(sid.address.octets());
                    if let Some(structure) = sid.next {
                        tlv(&mut value, SUB_STRUCTURE, &structure.bytes());
                    }
                    tlv(&mut parts, SUB_END, &value);
                }
            }
            let body = write_locator(INTRA_AREA, *algorithm, *prefix, 0, &parts);
            out.push(((*prefix).into(), body));
        }
        for other in self.tables.routers.keys().filter(|id| **id != area.id) {
            for ((router, prefix), locator) in announced(&self.db, Scope::Area(*other)) {
                let net = IpNet::from(prefix);
                let Some(route) = self
                    .tables
                    .routes
                    .get(&net)
                    .filter(|_| others.contains(&net))
                else {
                    continue;
                };
                if (route.area, route.router) == (Some(*other), router) {
                    let body = write_locator(
                        INTER_AREA,
                        locator.algorithm,
                        prefix,
                        route.cost,
                        locator.parts,
                    );
                    out.push((net, body));
                }
            }
        }
        out
    }
}
