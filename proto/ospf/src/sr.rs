//! Segment routing with MPLS: RFC 8665 for version 2, on top of RFC 7684 and RFC 7770, and
//! RFC 8666 for version 3, on top of RFC 8362.
//!
//! Every router says which labels it sets aside, and gives its prefixes indexes into them. So all
//! know the label that leads to a prefix at each router, without a protocol such as LDP. Links to
//! neighbors get labels too, which only mean something to the router that has the link.
//!
//! SIDs from mapping servers are used, but Iris is none itself.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use ipnet::{IpNet, Ipv4Net};
use iris_core::TeSegments;
use iris_core::link_state::{TLV_ADJACENCY_SID, TLV_LAN_ADJACENCY_SID};
use iris_core::repair::{Sids, Tunnels, label_stack};
use iris_types::Nexthop;
use iris_types::te::{LastHop, PrefixSid, SegmentRouting, SidRange};
use tracing::warn;

use crate::db::{Db, DbKey, Scope};
use crate::engine::{Engine, Interface, State};
use crate::extended::{self, opaque, router_information, tlv, tlvs};
use crate::flex::Algorithm;
use crate::lsa::{Kind, LinkTo, read_prefix, write_prefix};
use crate::packet::{Reader, Version};
use crate::repair::{self, Repairs, Segment};
use crate::spf::{Hop, Input, Route, RouteKind, Tables};

/// A type of opaque LSAs
const EXTENDED_PREFIX: u8 = 7;

/// In Router Information LSAs
pub(crate) const TLV_ALGORITHM: u16 = 8;
const TLV_SID_RANGE: u16 = 9;
const SUB_LABEL: u16 = 1;

/// In Extended Prefix LSAs
const TLV_PREFIX: u16 = 1;
const TLV_PREFIX_RANGE: u16 = 2;
const SUB_PREFIX_SID: u16 = 2;
const SUB_PREFIX_METRIC: u16 = 3;
/// The same in version 3, where a header comes first in LSAs about our own prefixes
const TLV_INTER_PREFIX_V3: u16 = 3;
const TLV_EXTERNAL_PREFIX_V3: u16 = 5;
const TLV_INTRA_PREFIX_V3: u16 = 6;
const TLV_PREFIX_RANGE_V3: u16 = 9;
const INTRA_HEADER_LEN: usize = 12;
const SUB_PREFIX_SID_V3: u16 = 4;
const SUB_PREFIX_METRIC_V3: u16 = 26;
/// The metric does not add up with others.
const METRIC_TYPE_2: u8 = 0x80;
/// The prefix stands for one router.
const PREFIX_NODE_V3: u8 = 0x20;
/// The prefix belongs to the border router itself.
const PREFIX_ATTACHED: u8 = 0x80;
/// The prefix stands for one router.
const PREFIX_NODE: u8 = 0x40;
const SID_NO_PHP: u8 = 0x40;
const SID_EXPLICIT_NULL: u8 = 0x10;
/// The SID is a label (`V`) and only valid at the router that announces it (`L`).
const SID_LOCAL_LABEL: u8 = 0x0c;

/// In Extended Link LSAs
const SUB_ADJ_SID: u16 = 2;
const SUB_LAN_ADJ_SID: u16 = 3;
const SUB_ADJ_SID_V3: u16 = 5;
const SUB_LAN_ADJ_SID_V3: u16 = 6;
const ADJ_LOCAL_LABEL: u8 = 0x60;

const EXPLICIT_NULL: u32 = 0;
const EXPLICIT_NULL_V6: u32 = 2;

/// The labels that lead to routers and over links, for the segments of backup paths
pub(crate) struct Labels {
    announced: Announced,
    /// By area and algorithm
    nodes: BTreeMap<(Ipv4Addr, u8, Ipv4Addr), u32>,
    links: BTreeMap<(Ipv4Addr, Ipv4Addr, Ipv4Addr), u32>,
}

impl Labels {
    fn new(engine: &Engine) -> Self {
        let announced = engine.announced();
        let mut nodes = BTreeMap::new();
        for ((scope, prefix, algorithm), sids) in &announced.sids {
            let Some(route) = engine.tables.routes.get(prefix) else {
                continue;
            };
            let is_host = prefix.prefix_len() == prefix.max_prefix_len();
            if let Scope::Area(area) = scope
                && is_host
                && (route.kind, route.area) == (RouteKind::Intra, Some(*area))
                && let Some(sid) = sids.get(&route.router)
            {
                let key = (*area, *algorithm, route.router);
                nodes.entry(key).or_insert(sid.index);
            }
        }
        let mut links = BTreeMap::new();
        for area in &engine.cfg.areas {
            let found = extended::link_routers(&engine.db, Scope::Area(area.id));
            for (from, link, value) in found {
                for (kind, value) in tlvs(value) {
                    if let Some((to, label)) = read_adjacency(engine.cfg.version, kind, value)
                        && let Some(to) = to.or(link)
                    {
                        links.entry((area.id, from, to)).or_insert(label);
                    }
                }
            }
        }
        Self {
            announced,
            nodes,
            links,
        }
    }

    /// The labels for packets that go to `first` next, and the router that they lead to.
    fn stack(
        &self,
        (area, algorithm): (Ipv4Addr, u8),
        first: Ipv4Addr,
        segments: &[Segment],
    ) -> Option<(Vec<u32>, Ipv4Addr)> {
        let node = |at, router| {
            let index = *self.nodes.get(&(area, algorithm, router))?;
            self.announced.label(at, index)
        };
        let link = |from, to| self.links.get(&(area, from, to)).copied();
        label_stack(first, segments, node, link)
    }
}

/// Everything that backup paths can be put together from
struct Detours {
    labels: Option<Labels>,
    /// By area and algorithm
    sids: BTreeMap<(Ipv4Addr, u8), Sids<Ipv4Addr>>,
}

impl Detours {
    /// Puts the segments of a backup path into a next hop. `None` if some of it is missing.
    fn apply(
        &self,
        place: (Ipv4Addr, u8),
        first: Ipv4Addr,
        segments: &[Segment],
        hop: &mut Nexthop,
    ) -> Option<()> {
        if segments.is_empty() {
            return Some(());
        }
        let labels = self.labels.as_ref();
        if let Some((labels, _)) = labels.and_then(|l| l.stack(place, first, segments)) {
            hop.labels = labels;
            return Some(());
        }
        self.sids.get(&place)?.apply(segments, true, hop)
    }
}

/// The label of a link, with the neighbor if there are several on it.
fn read_adjacency(version: Version, kind: u16, value: &[u8]) -> Option<(Option<Ipv4Addr>, u32)> {
    let (one, several) = match version {
        Version::V2 => (SUB_ADJ_SID, SUB_LAN_ADJ_SID),
        _ => (SUB_ADJ_SID_V3, SUB_LAN_ADJ_SID_V3),
    };
    let mut r = Reader(value);
    let flags = r.u8()?;
    r.take(3)?;
    let router = match kind {
        _ if kind == one => None,
        _ if kind == several => Some(r.id()?),
        _ => return None,
    };
    let &[a, b, c] = r.0 else { return None };
    let is_label = flags & ADJ_LOCAL_LABEL == ADJ_LOCAL_LABEL;
    is_label.then_some((router, u32::from_be_bytes([0, a, b, c]) & 0xf_ffff))
}

/// What the engine keeps for segment routing.
#[derive(Default)]
pub(crate) struct SrState {
    /// The labels of our links to neighbors, by interface index and router ID
    adjacencies: BTreeMap<(u32, Ipv4Addr), u32>,
    /// The labels of prefixes that are in the label table
    installed: BTreeSet<u32>,
    /// The next hops that have to put something on packets for a prefix
    push: BTreeMap<(IpNet, Hop), Nexthop>,
    warned: BTreeSet<IpNet>,
    /// There are SRv6 segments for backup paths.
    pub has_sids: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Sid {
    pub index: u32,
    pub flags: u8,
}

/// What all routers say about segment routing.
#[derive(Default)]
pub(crate) struct Announced {
    /// The label ranges of the routers that take part, with their sizes
    pub blocks: BTreeMap<Ipv4Addr, Vec<(u32, u32)>>,
    /// The last one is the algorithm.
    pub sids: BTreeMap<(Scope, IpNet, u8), BTreeMap<Ipv4Addr, Sid>>,
    /// For flexible algorithms: whether it is apart from others, and the metric
    pub metrics: BTreeMap<(Scope, Ipv4Addr, IpNet, u8), (bool, u32)>,
    /// Of mapping servers, by router ID
    ranges: Vec<(Ipv4Addr, SidRange)>,
}

impl Announced {
    pub fn read(db: &Db, scopes: impl Iterator<Item = Scope>) -> Self {
        let mut out = Self::default();
        for scope in scopes {
            for (router, body) in router_information(db, scope) {
                if let Some(blocks) = read_blocks(body) {
                    out.blocks.entry(router).or_insert(blocks);
                }
            }
            for (router, body) in opaque(db, scope, EXTENDED_PREFIX) {
                for (kind, value) in tlvs(body) {
                    match kind {
                        TLV_PREFIX => {
                            if let Some((prefix, parts)) = read_prefix_part(value) {
                                out.add(scope, router, prefix, read_sids(parts));
                                out.add_metrics(scope, router, prefix, parts, SUB_PREFIX_METRIC);
                            }
                        }
                        TLV_PREFIX_RANGE => {
                            out.ranges.extend(read_range(value).map(|r| (router, r)));
                        }
                        _ => {}
                    }
                }
            }
            if db.version != Version::V2 {
                out.read_v3(db, scope);
            }
        }
        out.ranges.sort_by_key(|(router, _)| *router);
        // RFC 8665, 5: the SIDs of others are not for prefixes and algorithms.
        let blocks = &out.blocks;
        for sids in out.sids.values_mut() {
            sids.retain(|router, _| blocks.contains_key(router));
        }
        out
    }

    fn add(&mut self, scope: Scope, router: Ipv4Addr, prefix: IpNet, sids: Vec<(u8, Sid)>) {
        for (algorithm, sid) in sids {
            let all = self.sids.entry((scope, prefix, algorithm)).or_default();
            all.insert(router, sid);
        }
    }

    fn add_metrics(
        &mut self,
        scope: Scope,
        router: Ipv4Addr,
        prefix: IpNet,
        parts: &[u8],
        wanted: u16,
    ) {
        for (_, value) in tlvs(parts).filter(|(kind, _)| *kind == wanted) {
            if let &[algorithm, flags, _, _, a, b, c, d] = value {
                let metric = (flags & METRIC_TYPE_2 != 0, u32::from_be_bytes([a, b, c, d]));
                let all = self.metrics.entry((scope, router, prefix, algorithm));
                all.or_insert(metric);
            }
        }
    }

    fn read_v3(&mut self, db: &Db, scope: Scope) {
        for (kind, skip) in [
            (Kind::ExtendedPrefix, INTRA_HEADER_LEN),
            (Kind::ExtendedInterPrefix, 0),
            (Kind::ExtendedExternal, 0),
        ] {
            for lsa in db.of_kind(scope, kind) {
                let router = lsa.header.key.router;
                for (kind, value) in tlvs(lsa.body.get(skip..).unwrap_or_default()) {
                    let is_prefix = matches!(
                        kind,
                        TLV_INTER_PREFIX_V3 | TLV_EXTERNAL_PREFIX_V3 | TLV_INTRA_PREFIX_V3
                    );
                    if is_prefix
                        && let Some((prefix, parts)) = read_prefix_part_v3(db.version, value)
                    {
                        self.add(scope, router, prefix, read_sids_v3(parts));
                        if kind != TLV_INTRA_PREFIX_V3 {
                            self.add_metrics(scope, router, prefix, parts, SUB_PREFIX_METRIC_V3);
                        }
                    } else if kind == TLV_PREFIX_RANGE_V3 {
                        let range = read_range_v3(db.version, value);
                        self.ranges.extend(range.map(|r| (router, r)));
                    }
                }
            }
        }
    }

    fn label(&self, router: Ipv4Addr, index: u32) -> Option<u32> {
        let mut rest = index;
        for (first, size) in self.blocks.get(&router)? {
            if rest < *size {
                return Some(first + rest);
            }
            rest -= size;
        }
        None
    }

    /// The index for a route, and whether a mapping server gave it.
    fn index(&self, prefix: IpNet, route: &Route, algorithm: u8) -> Option<(u32, bool)> {
        let sids = self.sids.get(&(scope_of(route), prefix, algorithm));
        let sid = sids.and_then(|s| s.get(&route.router).or_else(|| s.values().next()));
        if let Some(sid) = sid {
            return Some((sid.index, false));
        }
        let mut ranges = self.ranges.iter().filter(|_| algorithm == 0);
        let index = ranges.find_map(|(_, r)| r.index_of(prefix));
        index.map(|index| (index, true))
    }

    /// The labels for packets that go to `neighbor` next. `None` if it does not take part.
    fn labels(
        &self,
        prefix: IpNet,
        route: &Route,
        neighbor: Ipv4Addr,
        area: Ipv4Addr,
        algorithm: u8,
    ) -> Option<Vec<u32>> {
        let (index, mapped) = self.index(prefix, route, algorithm)?;
        let label = self.label(neighbor, index)?;
        let own = |scope| self.sids.get(&(scope, prefix, algorithm))?.get(&neighbor);
        let is_last = route.kind == RouteKind::Intra && route.router == neighbor;
        Some(match own(Scope::Area(area)).or_else(|| own(Scope::As)) {
            Some(sid) if sid.flags & SID_NO_PHP == 0 => Vec::new(),
            Some(sid) if sid.flags & SID_EXPLICIT_NULL != 0 => vec![match prefix {
                IpNet::V4(_) => EXPLICIT_NULL,
                IpNet::V6(_) => EXPLICIT_NULL_V6,
            }],
            None if mapped && is_last => Vec::new(),
            _ => vec![label],
        })
    }
}

fn scope_of(route: &Route) -> Scope {
    route.area.map_or(Scope::As, Scope::Area)
}

fn label_bytes(label: u32) -> [u8; 3] {
    let [_, a, b, c] = label.to_be_bytes();
    [a, b, c]
}

/// The label ranges in a Router Information LSA. `None` if the router does not use the shortest
/// paths for segment routing.
fn read_blocks(body: &[u8]) -> Option<Vec<(u32, u32)>> {
    let algorithms = tlvs(body).find(|(kind, _)| *kind == TLV_ALGORITHM)?.1;
    if !algorithms.contains(&0) {
        return None;
    }
    let ranges = tlvs(body).filter(|(kind, _)| *kind == TLV_SID_RANGE);
    let blocks = ranges.filter_map(|(_, value)| {
        let mut r = Reader(value);
        let size = r.u32()? >> 8;
        let (_, first) = tlvs(r.0).find(|(kind, _)| *kind == SUB_LABEL)?;
        // Four bytes would be a SID, which is not for MPLS.
        let &[a, b, c] = first else { return None };
        let first = u32::from_be_bytes([0, a, b, c]) & 0xf_ffff;
        (size > 0 && first + size <= 1 << 20).then_some((first, size))
    });
    let blocks: Vec<_> = blocks.collect();
    (!blocks.is_empty()).then_some(blocks)
}

/// Of several SIDs for the same algorithm, none counts.
fn single(all: impl Iterator<Item = (u8, Sid)>) -> Vec<(u8, Sid)> {
    let all: Vec<_> = all.collect();
    let count = |algorithm| all.iter().filter(|(a, _)| *a == algorithm).count();
    let single = all.iter().filter(|(algorithm, _)| count(*algorithm) == 1);
    single.copied().collect()
}

/// The SIDs among the parts of a prefix, with their algorithms
fn read_sids(parts: &[u8]) -> Vec<(u8, Sid)> {
    let sids = tlvs(parts).filter(|(kind, _)| *kind == SUB_PREFIX_SID);
    single(sids.filter_map(|(_, value)| {
        let mut r = Reader(value);
        let (flags, _, topology, algorithm) = (r.u8()?, r.u8()?, r.u8()?, r.u8()?);
        let index = r.u32()?;
        let is_usable = flags & SID_LOCAL_LABEL == 0 && topology == 0;
        is_usable.then_some((algorithm, Sid { index, flags }))
    }))
}

fn read_prefix_part(value: &[u8]) -> Option<(IpNet, &[u8])> {
    let mut r = Reader(value);
    let (_route_type, len, family, _flags) = (r.u8()?, r.u8()?, r.u8()?, r.u8()?);
    let prefix = Ipv4Net::new(r.id()?, len).ok()?.trunc();
    (family == 0).then_some((prefix.into(), r.0))
}

/// As [`read_sids`], but the fields have another order.
fn read_sids_v3(parts: &[u8]) -> Vec<(u8, Sid)> {
    let sids = tlvs(parts).filter(|(kind, _)| *kind == SUB_PREFIX_SID_V3);
    single(sids.filter_map(|(_, value)| {
        let mut r = Reader(value);
        let (flags, algorithm, _) = (r.u8()?, r.u8()?, r.u16()?);
        let index = r.u32()?;
        let is_usable = flags & SID_LOCAL_LABEL == 0;
        is_usable.then_some((algorithm, Sid { index, flags }))
    }))
}

fn read_prefix_part_v3(version: Version, value: &[u8]) -> Option<(IpNet, &[u8])> {
    let mut r = Reader(value);
    r.u32()?;
    let (prefix, ..) = read_prefix(version, &mut r)?;
    Some((prefix, r.0))
}

/// The index for shortest paths
fn first_index(sids: Vec<(u8, Sid)>) -> Option<u32> {
    let mut sids = sids.into_iter();
    Some(sids.find(|(algorithm, _)| *algorithm == 0)?.1.index)
}

fn read_range_v3(version: Version, value: &[u8]) -> Option<SidRange> {
    let mut r = Reader(value);
    let (len, family, count) = (r.u8()?, r.u8()?, r.u16()?);
    r.u32()?;
    let bytes = r.take(usize::from(len).div_ceil(32) * 4)?;
    let first = [&[len, 0, 0, 0], bytes].concat();
    let wanted = if version == Version::V3 { 1 } else { 0 };
    Some(SidRange {
        first: read_prefix(version, &mut Reader(&first))?.0,
        count: count.into(),
        index: first_index(read_sids_v3(r.0)).filter(|_| family == wanted)?,
    })
}

fn read_range(value: &[u8]) -> Option<SidRange> {
    let mut r = Reader(value);
    let (len, family, count) = (r.u8()?, r.u8()?, r.u16()?);
    r.u32()?;
    Some(SidRange {
        first: Ipv4Net::new(r.id()?, len).ok()?.trunc().into(),
        count: count.into(),
        index: first_index(read_sids(r.0)).filter(|_| family == 0)?,
    })
}

/// What this router says about a prefix
#[derive(Default)]
struct PrefixParts {
    sids: Vec<(u8, Sid)>,
    /// For flexible algorithms
    metrics: Vec<(u8, u32)>,
}

impl PrefixParts {
    fn write(&self, version: Version, out: &mut Vec<u8>) {
        let v2 = version == Version::V2;
        for (algorithm, sid) in &self.sids {
            let (kind, mut value) = match v2 {
                true => (SUB_PREFIX_SID, vec![sid.flags, 0, 0, *algorithm]),
                false => (SUB_PREFIX_SID_V3, vec![sid.flags, *algorithm, 0, 0]),
            };
            value.extend(sid.index.to_be_bytes());
            tlv(out, kind, &value);
        }
        for (algorithm, metric) in &self.metrics {
            let kind = match v2 {
                true => SUB_PREFIX_METRIC,
                false => SUB_PREFIX_METRIC_V3,
            };
            let mut value = vec![*algorithm, 0, 0, 0];
            value.extend(metric.to_be_bytes());
            tlv(out, kind, &value);
        }
    }
}

fn prefix_sid_body(route_type: u8, prefix: Ipv4Net, flags: u8, parts: &PrefixParts) -> Vec<u8> {
    let mut value = vec![route_type, prefix.prefix_len(), 0, flags];
    value.extend(prefix.network().octets());
    parts.write(Version::V2, &mut value);
    let mut body = Vec::new();
    tlv(&mut body, TLV_PREFIX, &value);
    body
}

/// About a prefix of our own, or one of another area
fn prefix_sid_body_v3(
    router: Option<Ipv4Addr>,
    prefix: IpNet,
    metric: u32,
    parts: &PrefixParts,
) -> Vec<u8> {
    let is_host = prefix.prefix_len() == prefix.max_prefix_len();
    let options = if is_host { PREFIX_NODE_V3 } else { 0 };
    let mut value = metric.to_be_bytes().to_vec();
    write_prefix(prefix, options, 0, &mut value);
    parts.write(Version::V3, &mut value);
    let mut body = Vec::new();
    let Some(router) = router else {
        tlv(&mut body, TLV_INTER_PREFIX_V3, &value);
        return body;
    };
    // The LSA that this belongs to
    body.extend([0, 0]);
    body.extend(Kind::ExtendedRouter.number(Version::V3).to_be_bytes());
    body.extend([0; 4]);
    body.extend(router.octets());
    tlv(&mut body, TLV_INTRA_PREFIX_V3, &value);
    body
}

/// The first free ID for an Extended Prefix LSA.
pub(crate) fn choose_id(taken: &BTreeSet<Ipv4Addr>) -> Option<Ipv4Addr> {
    let first = u32::from(Ipv4Addr::new(EXTENDED_PREFIX, 0, 0, 0));
    let mut ids = (first..=first | 0xff_ffff).map(Ipv4Addr::from);
    ids.find(|id| !taken.contains(id))
}

/// The labels among the parts of a link, as attributes for BGP-LS.
pub(crate) fn link_labels(version: Version, parts: &[(u16, &[u8])]) -> Vec<(u16, Vec<u8>)> {
    let v2 = version == Version::V2;
    let sids = parts.iter().filter_map(|(kind, value)| {
        // The same fields, but in another order and without the topology.
        let kind = match *kind {
            SUB_ADJ_SID if v2 => TLV_ADJACENCY_SID,
            SUB_LAN_ADJ_SID if v2 => TLV_LAN_ADJACENCY_SID,
            SUB_ADJ_SID_V3 if !v2 => TLV_ADJACENCY_SID,
            SUB_LAN_ADJ_SID_V3 if !v2 => TLV_LAN_ADJACENCY_SID,
            _ => return None,
        };
        let (flags, weight, rest) = match value {
            [flags, _, 0, weight, rest @ ..] if v2 => (flags, weight, rest),
            [flags, weight, _, _, rest @ ..] if !v2 => (flags, weight, rest),
            _ => return None,
        };
        Some((kind, [&[*flags, *weight, 0, 0], rest].concat()))
    });
    sids.collect()
}

impl Engine {
    pub(crate) fn segment_routing(&self) -> Option<&SegmentRouting> {
        self.cfg.segment_routing.as_ref()
    }

    /// Tells which labels lead to routers and over links.
    pub(crate) fn describe_labels(&self, out: &mut TeSegments) {
        let labels = Labels::new(self);
        for ((_, from, to), label) in &labels.links {
            out.labels.insert((*from, *to), *label);
        }
        for ((_, algorithm, router), index) in &labels.nodes {
            if *algorithm == 0 {
                out.routers.insert(*router, *index);
            }
        }
        // There may be no route to our own.
        for ((_, prefix, algorithm), sids) in &labels.announced.sids {
            if *algorithm == 0
                && prefix.prefix_len() == prefix.max_prefix_len()
                && let Some(sid) = sids.get(&self.router).filter(|_| sids.len() == 1)
            {
                out.routers.entry(self.router).or_insert(sid.index);
            }
        }
        out.blocks = labels.announced.blocks;
    }

    fn detours(&self) -> Detours {
        Detours {
            labels: self.segment_routing().map(|_| Labels::new(self)),
            sids: self.srv6_paths(),
        }
    }

    /// Finds backup paths for the routes.
    pub(crate) fn backups(&self, inputs: &[(&Input<'_>, &Tables)]) -> Repairs {
        let detours = self.detours();
        let hosts = self.hosts();
        let mut out = Repairs::new();
        for (input, tables) in inputs {
            let algorithm = input.algorithm.map_or(0, |a| a.number);
            let has_segments = detours.labels.is_some() || !detours.sids.is_empty();
            let can_reach = |hop: &Hop, router| self.relay_label(&hosts, hop, router).is_some();
            for (area, _) in input.areas {
                let is_possible = |first, segments: &[Segment]| {
                    let mut hop = Nexthop::default();
                    let place = (*area, algorithm);
                    detours.apply(place, first, segments, &mut hop).is_some()
                };
                let tunnels = if has_segments {
                    Tunnels::Segments(&is_possible)
                } else if self.relays.is_empty() {
                    Tunnels::None
                } else {
                    Tunnels::Router(&can_reach)
                };
                repair::compute(input, tables, *area, &tunnels, &mut out);
            }
        }
        out
    }

    /// The addresses of other routers
    pub(crate) fn hosts(&self) -> BTreeMap<Ipv4Addr, Vec<IpAddr>> {
        let mut out: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for (prefix, route) in &self.tables.routes {
            let is_host = prefix.prefix_len() == prefix.max_prefix_len();
            if is_host && route.kind == RouteKind::Intra {
                out.entry(route.router).or_default().push(prefix.addr());
            }
        }
        out
    }

    /// The label of LDP that takes packets to a router, and the address that it is for.
    fn relay_label(
        &self,
        hosts: &BTreeMap<Ipv4Addr, Vec<IpAddr>>,
        hop: &Hop,
        router: Ipv4Addr,
    ) -> Option<(IpAddr, u32)> {
        let gateway = hop.gateway?;
        let mut hosts = hosts.get(&router)?.iter();
        hosts.find_map(|host| Some((*host, *self.relays.get(&(gateway, *host))?)))
    }

    /// Whether backup paths go through tunnels of LDP
    fn uses_relays(&self) -> bool {
        self.segment_routing().is_none() && !self.sr.has_sids
    }

    /// Has LDP ask the routers at the end of backup paths for their labels.
    pub(crate) fn request_relays(&self) {
        if !self.uses_relays() {
            return;
        }
        let hosts = self.hosts();
        let ends = self
            .repairs
            .values()
            .filter_map(|hop| match hop.segments[..] {
                [Segment::Node(router)] => Some(self.relay_label(&hosts, hop, router)?.0),
                _ => None,
            });
        self.labels.paths.set_targets(&self.name, ends.collect());
    }

    /// Whether there are still labels for all of a backup path.
    pub(crate) fn has_labels(&self, hop: &Hop) -> bool {
        match hop.segments[..] {
            [Segment::Node(router)] if self.uses_relays() => {
                self.relay_label(&self.hosts(), hop, router).is_some()
            }
            _ => true,
        }
    }

    /// Finds the labels of LDP for backup paths that are now in use.
    fn label_relays(&self) -> BTreeMap<(IpNet, Hop), Nexthop> {
        let hosts = self.hosts();
        let mut push = BTreeMap::new();
        for (prefix, route) in &self.tables.routes {
            for hop in &route.hops {
                if let [Segment::Node(router)] = hop.segments[..]
                    && let Some((_, label)) = self.relay_label(&hosts, hop, router)
                {
                    let labels = vec![label];
                    let new = Nexthop {
                        labels,
                        ..self.plain_nexthop(hop)
                    };
                    push.insert((*prefix, hop.clone()), new);
                }
            }
        }
        push
    }

    /// The next hop for the routing table, with the labels for this prefix.
    pub fn nexthop(&self, prefix: IpNet, hop: &Hop) -> Nexthop {
        let labeled = self.sr.push.get(&(prefix, hop.clone()));
        labeled.cloned().unwrap_or_else(|| self.plain_nexthop(hop))
    }

    fn plain_nexthop(&self, hop: &Hop) -> Nexthop {
        let is_far = |g: IpAddr| g.is_ipv4() && !self.is_on_link(hop.index, g);
        Nexthop {
            gateway: hop.gateway,
            interface: Some(hop.interface.to_string()),
            onlink: hop.gateway.is_some_and(is_far),
            ..Nexthop::default()
        }
    }

    pub(crate) fn opaque_key(&self, area: Ipv4Addr, kind: u8, id: u32) -> DbKey {
        let [_, a, b, c] = id.to_be_bytes();
        let id = Ipv4Addr::new(kind, a, b, c);
        self.key(Scope::Area(area), Kind::Extension, id)
    }

    /// Gives labels to the links to our neighbors.
    pub(crate) fn label_adjacencies(&mut self) {
        if self.segment_routing().is_none() {
            return;
        }
        let mut wanted = BTreeMap::new();
        for i in self.active_interfaces() {
            for (router, n) in &i.neighbors {
                let close = i.has_dr() && n.state >= State::TwoWay;
                if n.is_adjacent() || close {
                    let hop = Hop {
                        index: i.index,
                        interface: i.name.clone(),
                        gateway: Some(self.next_hop(i, *router, n)),
                        segments: Vec::new(),
                    };
                    let purpose = format!("link to {router} on {}", i.name);
                    wanted.insert((i.index, *router), (purpose, self.plain_nexthop(&hop)));
                }
            }
        }
        let old = std::mem::take(&mut self.sr.adjacencies);
        for (key, label) in old {
            if wanted.contains_key(&key) {
                self.sr.adjacencies.insert(key, label);
            } else {
                self.labels.release(&self.name, label);
            }
        }
        for (key, (purpose, hop)) in wanted {
            if let Some(label) = self.labels.assign(&self.name, &purpose) {
                self.labels
                    .set(&self.name, label, &purpose, Some(vec![hop]));
                self.sr.adjacencies.insert(key, label);
            }
        }
    }

    /// Says which labels this router has for prefixes.
    pub(crate) fn sr_information(&self, out: &mut Vec<u8>) {
        let Some(sr) = self.segment_routing() else {
            return;
        };
        let (first, last) = (*sr.global_block.start(), *sr.global_block.end());
        let mut range = ((last - first + 1) << 8).to_be_bytes().to_vec();
        tlv(&mut range, SUB_LABEL, &label_bytes(first));
        tlv(out, TLV_SID_RANGE, &range);
    }

    /// Adds the labels for the neighbors on a link. Returns that of a link to a single one.
    pub(crate) fn write_link_labels(
        &self,
        interface: &Interface,
        to: LinkTo,
        out: &mut Vec<u8>,
    ) -> Option<u32> {
        let label = |router| self.sr.adjacencies.get(&(interface.index, router));
        if let LinkTo::Router(router) = to {
            let label = *label(router)?;
            adjacency_sid(self.cfg.version, out, None, label);
            return Some(label);
        }
        for (router, n) in &interface.neighbors {
            if let Some(label) = label(*router) {
                let is_dr = interface.name_of(*router, Some(n.address)) == interface.dr;
                adjacency_sid(self.cfg.version, out, (!is_dr).then_some(*router), *label);
            }
        }
        None
    }

    /// The Extended Prefix LSAs for an area: about our own prefixes in it, and those that we as a
    /// border router tell it about.
    pub(crate) fn prefix_sids(
        &self,
        area: Ipv4Addr,
        own: &[(IpNet, u16)],
        others: &BTreeSet<IpNet>,
        algorithms: &[Algorithm],
    ) -> Vec<(IpNet, Kind, Vec<u8>)> {
        let Some(sr) = self.segment_routing() else {
            return Vec::new();
        };
        let v2 = self.cfg.version == Version::V2;
        let configured = |prefix: &IpNet| {
            let own = sr.prefix_sids.iter();
            let own = own.filter(|s| s.prefix.trunc() == *prefix).map(|sid| {
                let flags = match sid.last_hop {
                    LastHop::Pop => 0,
                    LastHop::Keep => SID_NO_PHP,
                    LastHop::ExplicitNull => SID_NO_PHP | SID_EXPLICIT_NULL,
                };
                let index = sid.index;
                (sid.algorithm, Sid { index, flags })
            });
            let sids: Vec<_> = own.collect();
            PrefixParts {
                sids,
                metrics: Vec::new(),
            }
        };
        let node = |prefix: Ipv4Net| {
            if prefix.prefix_len() == 32 {
                PREFIX_NODE
            } else {
                0
            }
        };
        let mut out = Vec::new();
        for (prefix, metric) in own {
            let parts = configured(prefix);
            if parts.sids.is_empty() {
                continue;
            }
            out.push(match prefix {
                IpNet::V4(net) if v2 => {
                    let body = prefix_sid_body(1, *net, node(*net), &parts);
                    (*prefix, Kind::Extension, body)
                }
                _ => {
                    let metric = (*metric).into();
                    let body = prefix_sid_body_v3(Some(self.router), *prefix, metric, &parts);
                    (*prefix, Kind::ExtendedPrefix, body)
                }
            });
        }
        if others.is_empty() {
            return out;
        }
        let announced = self.announced();
        for prefix in others {
            let route = &self.tables.routes[prefix];
            let mut parts = configured(prefix);
            let is_own = !parts.sids.is_empty();
            let flags = SID_NO_PHP;
            if !is_own {
                // Routers look at what mapping servers say themselves.
                if let Some((index, false)) = announced.index(*prefix, route, 0) {
                    parts.sids.push((0, Sid { index, flags }));
                }
            }
            for (algorithm, (number, tables)) in algorithms.iter().zip(&self.flex) {
                let way = tables.routes.get(prefix).filter(|r| r.area != Some(area));
                if let Some(way) = way {
                    if !is_own && let Some((index, _)) = announced.index(*prefix, way, *number) {
                        parts.sids.push((*number, Sid { index, flags }));
                    }
                    let from = way.area.unwrap_or(area);
                    if algorithm.uses_metrics(area) || algorithm.uses_metrics(from) {
                        parts.metrics.push((*number, way.cost));
                    }
                }
            }
            if parts.sids.is_empty() {
                continue;
            }
            out.push(match prefix {
                IpNet::V4(net) if v2 => {
                    let flags = node(*net) | if is_own { PREFIX_ATTACHED } else { 0 };
                    let body = prefix_sid_body(3, *net, flags, &parts);
                    (*prefix, Kind::Extension, body)
                }
                _ => {
                    let body = prefix_sid_body_v3(None, *prefix, route.cost, &parts);
                    (*prefix, Kind::ExtendedInterPrefix, body)
                }
            });
        }
        out
    }

    /// Finds the labels that lead to all prefixes, for packets with and without one.
    pub(crate) fn label_routes(&mut self) {
        let detours = self.detours();
        self.sr.push = match &detours.labels {
            Some(labels) => self.label_prefixes(labels),
            None => self.label_relays(),
        };
        for (prefix, route) in &self.tables.routes {
            for hop in route.hops.iter().filter(|h| !h.segments.is_empty()) {
                let key = (*prefix, hop.clone());
                let mut new = self.plain_nexthop(hop);
                if !self.sr.push.contains_key(&key)
                    && let Some((_, area)) = self.router_at(hop)
                    && let Some(sids) = detours.sids.get(&(area, route.algorithm))
                    && sids.apply(&hop.segments, true, &mut new).is_some()
                {
                    self.sr.push.insert(key, new);
                }
            }
        }
    }

    fn label_prefixes(&mut self, all: &Labels) -> BTreeMap<(IpNet, Hop), Nexthop> {
        let Some(sr) = self.segment_routing().cloned() else {
            return BTreeMap::new();
        };
        let announced = &all.announced;
        let (first, last) = (*sr.global_block.start(), *sr.global_block.end());
        let mut push = BTreeMap::new();
        // Of several prefixes with the same index, the first one gets the label.
        let mut wanted: BTreeMap<u32, (IpNet, u8, Vec<Nexthop>)> = BTreeMap::new();
        for sid in &sr.prefix_sids {
            let prefix = sid.prefix.trunc();
            wanted.insert(first + sid.index, (prefix, sid.algorithm, Vec::new()));
        }
        let mut refused = BTreeSet::new();
        let usual = self.tables.routes.iter().map(|route| (0, route));
        let others = self.flex.iter();
        let others = others.flat_map(|(n, tables)| tables.routes.iter().map(|r| (*n, r)));
        for (algorithm, (prefix, route)) in usual.chain(others) {
            let is_own = |s: &PrefixSid| s.prefix.trunc() == *prefix && s.algorithm == algorithm;
            if route.is_attached() || sr.prefix_sids.iter().any(is_own) {
                continue;
            }
            let place = |area| (area, algorithm.max(route.algorithm));
            let index = announced.index(*prefix, route, algorithm);
            let index = index.map(|(index, _)| index);
            let mut hops = Vec::new();
            for hop in &route.hops {
                let Some((router, area)) = self.router_at(hop) else {
                    continue;
                };
                let Some((mut labels, router)) = all.stack(place(area), router, &hop.segments)
                else {
                    continue;
                };
                match announced.labels(*prefix, route, router, area, algorithm) {
                    Some(rest) => labels.extend(rest),
                    // Without labels of its own, the prefix still needs those of a backup path.
                    None => {
                        if !labels.is_empty() && algorithm == 0 {
                            let plain = self.plain_nexthop(hop);
                            let new = Nexthop { labels, ..plain };
                            push.insert((*prefix, hop.clone()), new);
                        }
                        continue;
                    }
                }
                let is_plain = labels.is_empty();
                let new = Nexthop {
                    labels,
                    ..self.plain_nexthop(hop)
                };
                hops.push(new.clone());
                // Only labels take the paths of flexible algorithms.
                if !is_plain && algorithm == 0 {
                    push.insert((*prefix, hop.clone()), new);
                }
            }
            let Some(index) = index.filter(|_| !hops.is_empty()) else {
                continue;
            };
            let label = first.checked_add(index).filter(|l| *l <= last);
            match label.map(|l| wanted.entry(l)) {
                Some(std::collections::btree_map::Entry::Vacant(e)) => {
                    e.insert((*prefix, algorithm, hops));
                }
                _ => {
                    refused.insert(*prefix);
                    if !self.sr.warned.contains(prefix) {
                        warn!(protocol = %self.name, %prefix, index, router = %route.router, "this SID is in use for another prefix or outside of the global block; it gets no label");
                    }
                }
            }
        }
        let gone = self.sr.installed.iter().filter(|l| !wanted.contains_key(l));
        for label in gone {
            self.labels.release(&self.name, *label);
        }
        for (label, (prefix, algorithm, hops)) in &wanted {
            let purpose = match algorithm {
                0 => prefix.to_string(),
                _ => format!("{prefix} algorithm {algorithm}"),
            };
            if !self
                .labels
                .set(&self.name, *label, &purpose, Some(hops.clone()))
            {
                warn!(protocol = %self.name, %prefix, label, "this label is already in use");
            }
        }
        self.sr.installed = wanted.into_keys().collect();
        self.sr.warned = refused;
        push
    }

    /// The neighbor that a hop leads to, and the area of the link.
    fn router_at(&self, hop: &Hop) -> Option<(Ipv4Addr, Ipv4Addr)> {
        let interface = self.interfaces.get(&hop.index)?;
        let mut neighbors = interface.neighbors.iter();
        let is_it = |router, n| Some(self.next_hop(interface, router, n)) == hop.gateway;
        let (router, _) = neighbors.find(|(router, n)| is_it(**router, n))?;
        Some((*router, interface.area))
    }
}

/// Adds the label of a link; `router` is for neighbors that are not the designated router.
fn adjacency_sid(version: Version, out: &mut Vec<u8>, router: Option<Ipv4Addr>, label: u32) {
    let mut value = vec![ADJ_LOCAL_LABEL, 0, 0, 0];
    value.extend(router.iter().flat_map(Ipv4Addr::octets));
    value.extend(label_bytes(label));
    let kind = match (version, router) {
        (Version::V2, None) => SUB_ADJ_SID,
        (Version::V2, Some(_)) => SUB_LAN_ADJ_SID,
        (_, None) => SUB_ADJ_SID_V3,
        (_, Some(_)) => SUB_LAN_ADJ_SID_V3,
    };
    tlv(out, kind, &value);
}
