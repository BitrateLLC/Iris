//! Segment routing with MPLS (RFC 8667), and the segments of SRv6 (RFC 9352)
//!
//! Every router says which labels it sets aside, and gives its prefixes indexes into them. So all
//! know the label that leads to a prefix at each router, without a protocol such as LDP. Links to
//! neighbors get labels too, which only mean something to the router that has the link.
//!
//! SIDs from mapping servers are used, but Iris is none itself.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use iris_core::TeSegments;
use iris_core::repair::{Sids, label_stack};
use iris_types::te::{LastHop, PrefixSid, SegmentRouting, SidRange};
use iris_types::{Nexthop, Sid as LocalSid, SidAction};
use tracing::warn;

use crate::engine::{Circuit, Engine};
use crate::packet::{BASE, Locator, SUB_PREFIX_SID, SubTlv, System, TOPOLOGY_V6, write_sub};
use crate::repair::Segment;
use crate::route::{Route, Way};
use crate::spf::Network;

/// About a router
const SUB_CAPABILITIES: u8 = 2;
pub const SUB_ALGORITHMS: u8 = 19;
const SUB_DEPTHS: u8 = 23;
const SUB_CAPABILITIES_V6: u8 = 25;
/// It understands labels for IPv4 and for IPv6.
const FOR_V4: u8 = 0x80;
const FOR_V6: u8 = 0x40;
/// A label inside of `SUB_CAPABILITIES`
const PART_LABEL: u8 = 1;
/// How many labels Linux can put on a packet (RFC 8491)
const DEPTH_LABELS: [u8; 2] = [1, 30];
/// The same for SRv6 (RFC 9352 4): the most segments that may be left in a packet, that can be put on a
/// packet, and that may have been there when it is unwrapped
const DEPTHS: [u8; 6] = [41, 126, 44, 127, 45, 127];

/// About a prefix (RFC 7794 2.1)
const SUB_ATTRIBUTES: u8 = 4;
const EXTERNAL: u8 = 0x80;
/// It comes from another level.
const FROM_ELSEWHERE: u8 = 0x40;
/// It stands for one router.
const FOR_NODE: u8 = 0x20;
/// The metric of a prefix for an algorithm (RFC 9350 9)
const SUB_PREFIX_METRIC: u8 = 6;

const SID_FROM_ELSEWHERE: u8 = 0x80;
const SID_NODE: u8 = 0x40;
const SID_NO_PHP: u8 = 0x20;
const SID_EXPLICIT_NULL: u8 = 0x10;
/// The SID is a label (`V`) and only valid at the router that announces it (`L`).
const SID_LOCAL_LABEL: u8 = 0x0c;

/// About a link
const SUB_ADJACENCY: u8 = 31;
const SUB_ADJACENCY_LAN: u8 = 32;
const SUB_END_X: u8 = 43;
const SUB_END_X_LAN: u8 = 44;
const LINK_V6: u8 = 0x80;
const LINK_LOCAL_LABEL: u8 = 0x30;
/// The segment stays the same after a restart.
const PERSISTENT: u8 = 0x20;

/// About a locator
const SUB_END: u8 = 5;
const PART_STRUCTURE: u8 = 1;

const EXPLICIT_NULL: u32 = 0;
const EXPLICIT_NULL_V6: u32 = 2;

pub fn is_v6(prefix: &IpNet) -> bool {
    matches!(prefix, IpNet::V6(_))
}

fn label_bytes(label: u32) -> [u8; 3] {
    let [_, a, b, c] = label.to_be_bytes();
    [a, b, c]
}

fn read_label(bytes: &[u8]) -> Option<u32> {
    let &[a, b, c] = bytes else { return None };
    Some(u32::from_be_bytes([0, a, b, c]) & 0xf_ffff)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Sid {
    index: u32,
    flags: u8,
}

/// What the routers of a level say about segment routing
#[derive(Debug, Clone, Default)]
pub struct Announced {
    /// The label ranges of the routers that take part, with their sizes
    blocks: BTreeMap<System, Vec<(u32, u32)>>,
    /// By prefix and algorithm
    sids: BTreeMap<(IpNet, u8), BTreeMap<System, Sid>>,
    /// The indexes that lead to routers, for an algorithm and an address family
    nodes: BTreeMap<(System, u8, bool), u32>,
    /// The labels of links, with whether they are for IPv6
    links: BTreeMap<(System, System), Vec<(bool, u32)>>,
    ranges: Vec<SidRange>,
    /// By algorithm
    segments: BTreeMap<u8, Sids<System>>,
}

/// The label ranges in a router's capabilities
fn read_blocks(value: &[u8]) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    let mut rest = value.get(1..).unwrap_or_default();
    while let [a, b, c, PART_LABEL, 3, x, y, z, more @ ..] = rest {
        let size = u32::from_be_bytes([0, *a, *b, *c]);
        let first = u32::from_be_bytes([0, *x, *y, *z]) & 0xf_ffff;
        if size > 0 && first + size <= 1 << 20 {
            out.push((first, size));
        }
        rest = more;
    }
    out
}

/// Of several SIDs for the same algorithm, none counts.
fn read_sids(subs: &[SubTlv]) -> Vec<(u8, Sid)> {
    let sids = subs.iter().filter(|(kind, _)| *kind == SUB_PREFIX_SID);
    let all: Vec<_> = sids
        .filter_map(|(_, value)| {
            let &[flags, algorithm, a, b, c, d] = &value[..] else {
                return None;
            };
            let index = u32::from_be_bytes([a, b, c, d]);
            (flags & SID_LOCAL_LABEL == 0).then_some((algorithm, Sid { index, flags }))
        })
        .collect();
    let count = |algorithm| all.iter().filter(|(a, _)| *a == algorithm).count();
    let single = all.iter().filter(|(algorithm, _)| count(*algorithm) == 1);
    single.copied().collect()
}

/// The segments of a locator, with the numbers of their behaviors
fn read_ends(locator: &Locator) -> impl Iterator<Item = (Ipv6Addr, u16)> {
    let ends = locator.subs.iter().filter(|(kind, _)| *kind == SUB_END);
    ends.filter_map(|(_, value)| {
        let [_, a, b, rest @ ..] = &value[..] else {
            return None;
        };
        let sid = Ipv6Addr::from(*rest.first_chunk::<16>()?);
        let is_inside = locator.prefix.contains(&sid);
        is_inside.then_some((sid, u16::from_be_bytes([*a, *b])))
    })
}

/// The metric of a prefix for an algorithm, if there is one of its own
pub fn prefix_metric(subs: &[SubTlv], algorithm: u8) -> Option<u32> {
    let mut all = subs.iter().filter(|(kind, _)| *kind == SUB_PREFIX_METRIC);
    all.find_map(|(_, value)| match value[..] {
        [number, a, b, c, d] if number == algorithm => Some(u32::from_be_bytes([a, b, c, d])),
        _ => None,
    })
}

/// Whether a prefix comes from another level or another protocol
pub fn is_from_elsewhere(subs: &[SubTlv]) -> bool {
    subs.iter().any(|(kind, value)| {
        let flags = value.first().copied().unwrap_or(0);
        match *kind {
            SUB_ATTRIBUTES => flags & (EXTERNAL | FROM_ELSEWHERE) != 0,
            SUB_PREFIX_SID => flags & SID_FROM_ELSEWHERE != 0,
            _ => false,
        }
    })
}

/// The algorithms that a router takes part in
pub fn algorithms(capabilities: &[SubTlv]) -> &[u8] {
    let found = capabilities
        .iter()
        .find(|(kind, _)| *kind == SUB_ALGORITHMS);
    found.map_or(&[], |(_, value)| value)
}

impl Announced {
    /// `v6` is the topology for IPv6.
    pub fn read(network: &Network, v6: u16) -> Self {
        let mut out = Self::default();
        for (node, said) in network {
            out.ranges.extend(said.ranges.iter().cloned());
            if node.circuit != 0 {
                continue;
            }
            let system = node.system;
            for (topology, locator) in &said.locators {
                if *topology == v6 {
                    let all = out.segments.entry(locator.algorithm).or_default();
                    for (sid, behavior) in read_ends(locator) {
                        all.add(system, None, sid, behavior);
                    }
                }
            }
            for (_, link) in &said.links {
                out.read_link(system, link.to.system, &link.subs);
            }
            // The SIDs of others are not for prefixes and algorithms (RFC 8667 3.1).
            let all = || said.capabilities.iter().map(|(_, subs)| subs);
            let mut own = all().flatten().filter(|(k, _)| *k == SUB_CAPABILITIES);
            let blocks = own.next().map(|(_, value)| read_blocks(value));
            let Some(blocks) = blocks.filter(|b| !b.is_empty()) else {
                continue;
            };
            if !all().any(|subs| algorithms(subs).contains(&0)) {
                continue;
            }
            out.blocks.insert(system, blocks);
            for (topology, reachable) in &said.reachable {
                let prefix = reachable.prefix;
                if *topology != if is_v6(&prefix) { v6 } else { BASE } {
                    continue;
                }
                let is_host = prefix.prefix_len() == prefix.max_prefix_len();
                for (algorithm, sid) in read_sids(&reachable.subs) {
                    if is_host && !is_from_elsewhere(&reachable.subs) && !reachable.is_down {
                        let key = (system, algorithm, is_v6(&prefix));
                        out.nodes.entry(key).or_insert(sid.index);
                    }
                    let all = out.sids.entry((prefix, algorithm)).or_default();
                    all.insert(system, sid);
                }
            }
        }
        out
    }

    fn read_link(&mut self, from: System, to: System, subs: &[SubTlv]) {
        for (kind, value) in subs {
            match (*kind, &value[..]) {
                (SUB_ADJACENCY, [flags, _, label @ ..]) => {
                    self.add_link(from, to, *flags, label);
                }
                (SUB_ADJACENCY_LAN, [flags, _, a, b, c, d, e, f, label @ ..]) => {
                    self.add_link(from, [*a, *b, *c, *d, *e, *f], *flags, label);
                }
                (SUB_END_X, [_, algorithm, _, x, y, rest @ ..]) => {
                    self.add_segment(from, to, *algorithm, [*x, *y], rest);
                }
                (SUB_END_X_LAN, [a, b, c, d, e, f, _, algorithm, _, x, y, rest @ ..]) => {
                    let to = [*a, *b, *c, *d, *e, *f];
                    self.add_segment(from, to, *algorithm, [*x, *y], rest);
                }
                _ => {}
            }
        }
    }

    fn add_link(&mut self, from: System, to: System, flags: u8, label: &[u8]) {
        if let Some(label) = read_label(label).filter(|_| flags & LINK_LOCAL_LABEL != 0) {
            let all = self.links.entry((from, to)).or_default();
            all.push((flags & LINK_V6 != 0, label));
        }
    }

    fn add_segment(
        &mut self,
        from: System,
        to: System,
        algorithm: u8,
        behavior: [u8; 2],
        rest: &[u8],
    ) {
        if let Some(sid) = rest.first_chunk::<16>() {
            let all = self.segments.entry(algorithm).or_default();
            all.add(from, Some(to), (*sid).into(), u16::from_be_bytes(behavior));
        }
    }

    fn label(&self, router: System, index: u32) -> Option<u32> {
        let mut rest = index;
        for (first, size) in self.blocks.get(&router)? {
            if rest < *size {
                return Some(first + rest);
            }
            rest -= size;
        }
        None
    }

    /// The index of a prefix, and whether a mapping server gave it.
    fn index(&self, prefix: IpNet, algorithm: u8, origin: System) -> Option<(u32, bool)> {
        let sids = self.sids.get(&(prefix, algorithm));
        let sid = sids.and_then(|s| s.get(&origin).or_else(|| s.values().next()));
        if let Some(sid) = sid {
            return Some((sid.index, false));
        }
        let mut ranges = self.ranges.iter().filter(|_| algorithm == 0);
        let index = ranges.find_map(|r| r.index_of(prefix));
        index.map(|index| (index, true))
    }

    /// The labels for packets that go to `neighbor` next. `None` if it does not take part.
    fn labels(
        &self,
        prefix: IpNet,
        algorithm: u8,
        origin: System,
        neighbor: System,
    ) -> Option<Vec<u32>> {
        let (index, mapped) = self.index(prefix, algorithm, origin)?;
        let label = self.label(neighbor, index)?;
        let own = self.sids.get(&(prefix, algorithm));
        Some(match own.and_then(|sids| sids.get(&neighbor)) {
            Some(sid) if sid.flags & SID_NO_PHP == 0 => Vec::new(),
            Some(sid) if sid.flags & SID_EXPLICIT_NULL != 0 => vec![match is_v6(&prefix) {
                false => EXPLICIT_NULL,
                true => EXPLICIT_NULL_V6,
            }],
            None if mapped && origin == neighbor => Vec::new(),
            _ => vec![label],
        })
    }

    /// The labels for packets that go to `first` next, and the router that they lead to
    fn stack(
        &self,
        algorithm: u8,
        is_v6: bool,
        first: System,
        segments: &[Segment],
    ) -> Option<(Vec<u32>, System)> {
        let node = |at, router| {
            let of = |v6| self.nodes.get(&(router, algorithm, v6));
            self.label(at, *of(is_v6).or_else(|| of(!is_v6))?)
        };
        let link = |from, to| {
            let all = self.links.get(&(from, to))?;
            let same = all.iter().find(|(v6, _)| *v6 == is_v6);
            Some(same.or(all.first())?.1)
        };
        label_stack(first, segments, node, link)
    }

    /// Puts the segments of a backup path into a next hop. `None` if some of it is missing.
    pub fn apply(
        &self,
        algorithm: u8,
        is_v6: bool,
        first: System,
        segments: &[Segment],
        hop: &mut Nexthop,
    ) -> Option<()> {
        if segments.is_empty() {
            return Some(());
        }
        if let Some((labels, _)) = self.stack(algorithm, is_v6, first, segments) {
            hop.labels = labels;
            return Some(());
        }
        self.segments.get(&algorithm)?.apply(segments, is_v6, hop)
    }

    /// Tells which segments the routers have, by their addresses.
    pub fn describe(&self, address: impl Fn(System) -> Option<Ipv4Addr>, out: &mut TeSegments) {
        for (system, blocks) in &self.blocks {
            let known = address(*system).map(|router| (router, blocks.clone()));
            out.blocks.extend(known);
        }
        for ((system, algorithm, is_v6), index) in &self.nodes {
            if let Some(router) = address(*system).filter(|_| (*algorithm, *is_v6) == (0, false)) {
                out.routers.insert(router, *index);
            }
        }
        for ((from, to), labels) in &self.links {
            if let (Some(from), Some(to)) = (address(*from), address(*to))
                && let Some((_, label)) = labels.iter().find(|(is_v6, _)| !is_v6)
            {
                out.labels.insert((from, to), *label);
            }
        }
        if let Some(sids) = self.segments.get(&0) {
            let mut known = Sids::default();
            for (system, all) in &sids.nodes {
                known
                    .nodes
                    .extend(address(*system).map(|r| (r, all.clone())));
            }
            for ((from, to), all) in &sids.links {
                let ends = address(*from).zip(address(*to));
                known.links.extend(ends.map(|ends| (ends, all.clone())));
            }
            out.add_sids(&known);
        }
    }

    /// Whether backup paths can have segments
    pub fn has_segments(&self) -> bool {
        !self.blocks.is_empty() || !self.segments.is_empty()
    }
}

/// What the engine keeps for segment routing.
#[derive(Default)]
pub struct SrState {
    /// The labels of our links to neighbors, by interface index, for IPv4 and IPv6
    adjacencies: BTreeMap<(u32, System, bool), u32>,
    /// The labels of prefixes that are in the label table
    installed: BTreeSet<u32>,
    warned: BTreeSet<IpNet>,
}

impl Engine {
    pub(crate) fn segment_routing(&self) -> Option<&SegmentRouting> {
        self.cfg.segment_routing.as_ref()
    }

    /// Says which SRv6 segments this router has.
    pub fn set_sids(&mut self, mut sids: Vec<LocalSid>) {
        sids.retain(|sid| self.locator_of(sid).is_some());
        if self.sids != sids {
            self.sids = sids;
            self.write_later();
        }
    }

    /// The algorithm of the locator that a segment belongs to
    fn locator_of(&self, sid: &LocalSid) -> Option<u8> {
        let mut all = self.cfg.locators.iter();
        let locator = all.find(|(net, _)| net.contains(&sid.address))?;
        Some(locator.1)
    }

    pub(crate) fn topology_v6(&self) -> u16 {
        if self.cfg.multi_topology {
            TOPOLOGY_V6
        } else {
            BASE
        }
    }

    /// Gives labels to the links to our neighbors.
    pub(crate) fn label_adjacencies(&mut self) {
        if self.segment_routing().is_none() {
            return;
        }
        let mut wanted = BTreeMap::new();
        for (index, circuit) in &self.circuits {
            for (hop, system) in circuit.hops() {
                for v6 in [false, true] {
                    if let Some(hop) = self.next_hop(hop, v6) {
                        let name = crate::packet::system_name(&system);
                        let family = if v6 { "IPv6" } else { "IPv4" };
                        let purpose = format!("link to {name} on {} for {family}", circuit.name);
                        wanted.insert((*index, system, v6), (purpose, hop));
                    }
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
                let hops = Some(vec![hop]);
                self.labels.set(&self.name, label, &purpose, hops);
                self.sr.adjacencies.insert(key, label);
            }
        }
    }

    /// What this router says about itself, in several parts if one would be too long
    pub(crate) fn capabilities(&self, level: usize) -> Vec<Vec<u8>> {
        let mut first = Vec::new();
        if let Some(sr) = self.segment_routing() {
            let (start, end) = (*sr.global_block.start(), *sr.global_block.end());
            let v4 = u8::from(self.cfg.ipv4) * FOR_V4;
            let mut value = vec![v4 | (u8::from(self.cfg.ipv6) * FOR_V6)];
            value.extend(label_bytes(end - start + 1));
            write_sub(&mut value, PART_LABEL, &label_bytes(start));
            write_sub(&mut first, SUB_CAPABILITIES, &value);
        }
        let mut depths = Vec::new();
        if self.segment_routing().is_some() {
            depths.extend(DEPTH_LABELS);
        }
        if !self.cfg.locators.is_empty() {
            write_sub(&mut first, SUB_CAPABILITIES_V6, &[0, 0]);
            depths.extend(DEPTHS);
        }
        if first.is_empty() {
            return Vec::new();
        }
        write_sub(&mut first, SUB_DEPTHS, &depths);
        write_sub(&mut first, SUB_ALGORITHMS, &self.known_algorithms(level));
        let all = std::iter::once(first).chain(self.definitions());
        // The router ID, and that it stays in the level
        let head = [&self.cfg.router_id.octets()[..], &[0]].concat();
        all.map(|subs| [&head[..], &subs].concat()).collect()
    }

    /// The labels and SRv6 segments of a link, one after the other
    pub(crate) fn link_segments(&self, circuit: &Circuit, level: usize) -> Vec<SubTlv> {
        let mut out = Vec::new();
        for (mac, adjacency) in circuit.up(level) {
            let system = adjacency.system;
            for v6 in [false, true] {
                let label = self.sr.adjacencies.get(&(circuit.index, system, v6));
                if let Some(label) = label {
                    let flags = LINK_LOCAL_LABEL | if v6 { LINK_V6 } else { 0 };
                    let mut value = vec![flags, 0];
                    let kind = match circuit.is_lan {
                        true => {
                            value.extend(system);
                            SUB_ADJACENCY_LAN
                        }
                        false => SUB_ADJACENCY,
                    };
                    value.extend(label_bytes(*label));
                    out.push((kind, value));
                }
            }
            for sid in &self.sids {
                let hop = match &sid.action {
                    SidAction::EndX(hop) => hop,
                    // On other links, that may be some host.
                    SidAction::EndDx4(hop) | SidAction::EndDx6(hop) if !circuit.is_lan => hop,
                    _ => continue,
                };
                let is_it = self.is_neighbor(circuit, mac, hop, level);
                let Some(algorithm) = self.locator_of(sid).filter(|_| is_it) else {
                    continue;
                };
                let mut value = Vec::new();
                let kind = match circuit.is_lan {
                    true => {
                        value.extend(system);
                        SUB_END_X_LAN
                    }
                    false => SUB_END_X,
                };
                value.extend([PERSISTENT, algorithm, 0]);
                write_segment(&mut value, sid);
                out.push((kind, value));
            }
        }
        out
    }

    /// Whether a next hop of the configuration is this neighbor.
    fn is_neighbor(&self, circuit: &Circuit, mac: [u8; 6], hop: &Nexthop, level: usize) -> bool {
        let Some(gateway) = hop.gateway else {
            return false;
        };
        let is_here = match &hop.interface {
            Some(name) => *name == circuit.name,
            None => circuit.networks.iter().any(|net| net.contains(&gateway)),
        };
        if !is_here || !circuit.is_lan {
            return is_here;
        }
        let mut all = circuit.up(level).filter(|(m, _)| *m == mac);
        let network = self.levels[level].as_ref().map(|l| &l.network);
        all.any(|(_, a)| {
            let node = crate::packet::Node::router(a.system);
            let said = network.and_then(|n| n.get(&node));
            a.address_v6.is_some_and(|ip| gateway == ip)
                || said.is_some_and(|s| s.addresses_v6.iter().any(|ip| gateway == *ip))
        })
    }

    /// Our own locators, and those of the other level
    pub(crate) fn locators(&self, level: usize) -> Vec<Locator> {
        let own = self.cfg.locators.iter().map(|(prefix, algorithm)| {
            let sids = self.sids.iter().filter(|s| prefix.contains(&s.address));
            let ends = sids.filter(|sid| {
                use SidAction::{End, EndDt4, EndDt6, EndDt46};
                matches!(sid.action, End | EndDt4(_) | EndDt6(_) | EndDt46(_))
            });
            let ends = ends.map(|sid| {
                let mut value = vec![0];
                write_segment(&mut value, sid);
                (SUB_END, value)
            });
            Locator {
                prefix: *prefix,
                metric: 0,
                is_down: false,
                algorithm: *algorithm,
                subs: ends.collect(),
            }
        });
        let mut out: Vec<_> = own.collect();
        for (prefix, route) in self.routes.iter().filter(|(p, r)| self.leaks(p, r, level)) {
            let other = self.levels[route.level].as_ref();
            let said = other.and_then(|l| {
                let node = crate::packet::Node::router(route.from);
                l.network.get(&node)
            });
            let locators = said.into_iter().flat_map(|s| &s.locators);
            let mut same = locators
                .filter(|(_, l)| (IpNet::V6(l.prefix), l.algorithm) == (*prefix, route.algorithm));
            if let Some((_, locator)) = same.next() {
                out.push(Locator {
                    metric: route.metric,
                    is_down: level == 0,
                    ..locator.clone()
                });
            }
        }
        out
    }

    /// Whether a level gets to know a route of the other one (RFC 1195 3.2, RFC 5302)
    pub(crate) fn leaks(&self, prefix: &IpNet, route: &Route, level: usize) -> bool {
        match (route.level, level) {
            (0, 1) => !route.is_down && !route.is_default,
            (1, 0) => self.cfg.leak.iter().any(|net| net.contains(prefix)),
            _ => false,
        }
    }

    /// Adds what there is to say about a prefix, which may come from the other level.
    pub(crate) fn describe_prefix(
        &self,
        prefix: IpNet,
        is_external: bool,
        route: Option<&Route>,
        level: usize,
        subs: &mut Vec<SubTlv>,
    ) {
        let own = self.segment_routing().into_iter();
        let own = own.flat_map(|sr| &sr.prefix_sids);
        let own: Vec<_> = own.filter(|s| s.prefix.trunc() == prefix).collect();
        let has_segments = self.segment_routing().is_some() || !self.cfg.locators.is_empty();
        if !has_segments {
            return;
        }
        let is_host = prefix.prefix_len() == prefix.max_prefix_len();
        let is_node = is_host && !is_external && route.is_none();
        let flags = (u8::from(is_external && !is_v6(&prefix)) * EXTERNAL)
            | (u8::from(route.is_some()) * FROM_ELSEWHERE)
            | (u8::from(is_node) * FOR_NODE);
        if flags != 0 {
            subs.push((SUB_ATTRIBUTES, vec![flags]));
        }
        let mut add = |flags: u8, algorithm: u8, index: u32| {
            let value = [&[flags, algorithm], &index.to_be_bytes()[..]].concat();
            subs.push((SUB_PREFIX_SID, value));
        };
        for sid in &own {
            let last_hop = match sid.last_hop {
                LastHop::Pop => 0,
                LastHop::Keep => SID_NO_PHP,
                LastHop::ExplicitNull => SID_NO_PHP | SID_EXPLICIT_NULL,
            };
            add(
                last_hop | (u8::from(is_node) * SID_NODE),
                sid.algorithm,
                sid.index,
            );
        }
        let Some(route) = route.filter(|_| self.segment_routing().is_some()) else {
            return;
        };
        let Some(other) = &self.levels[route.level] else {
            return;
        };
        let is_known = |algorithm| own.iter().any(|sid| sid.algorithm == algorithm);
        let flags = SID_FROM_ELSEWHERE | SID_NO_PHP;
        // Routers look at what mapping servers say themselves.
        if let Some((index, false)) = other.announced.index(prefix, 0, route.from)
            && !is_known(0)
        {
            add(flags, 0, index);
        }
        let mut metrics = Vec::new();
        for (number, routes) in &self.flex {
            let Some(way) = routes.get(&prefix).filter(|r| r.level == route.level) else {
                continue;
            };
            if let Some((index, _)) = other.announced.index(prefix, *number, way.from)
                && !is_known(*number)
            {
                add(flags, *number, index);
            }
            if self.uses_metrics(level, *number) || self.uses_metrics(route.level, *number) {
                let value = [&[*number], &way.metric.to_be_bytes()[..]].concat();
                metrics.push((SUB_PREFIX_METRIC, value));
            }
        }
        subs.extend(metrics);
    }

    /// Whether anybody has given a prefix an index for an algorithm
    pub(crate) fn has_index(&self, level: usize, prefix: IpNet, algorithm: u8) -> bool {
        let level = self.levels[level].as_ref();
        level.is_some_and(|l| l.announced.sids.contains_key(&(prefix, algorithm)))
    }

    /// The next hop for a way, with its labels or segments, and whether it needs any. `None` if
    /// there are not all of them.
    fn finish_way(
        &self,
        prefix: IpNet,
        route: &Route,
        way: &Way,
        origin: System,
    ) -> Option<(Nexthop, bool)> {
        let v6 = is_v6(&prefix);
        let mut hop = self.next_hop(way.hop, v6)?;
        let neighbor = self.system_at(way.hop)?;
        let announced = &self.levels[route.level].as_ref()?.announced;
        if self.segment_routing().is_none() {
            if let [Segment::Node(relay)] = way.segments[..]
                && !announced.has_segments()
            {
                hop.labels = vec![self.relay_label(way.hop, relay)?.1];
            } else {
                announced.apply(route.algorithm, v6, neighbor, &way.segments, &mut hop)?;
            }
            return Some((hop, false));
        }
        let stack = announced.stack(route.algorithm, v6, neighbor, &way.segments);
        let Some((labels, last)) = stack else {
            announced.apply(route.algorithm, v6, neighbor, &way.segments, &mut hop)?;
            return Some((hop, false));
        };
        hop.labels = labels;
        let rest = announced.labels(prefix, route.algorithm, origin, last);
        let has_labels = rest.is_some();
        hop.labels.extend(rest.into_iter().flatten());
        Some((hop, has_labels))
    }

    /// Finds the next hops of all routes, and the labels that lead to them.
    pub(crate) fn finish_routes(&mut self) {
        let mut routes = std::mem::take(&mut self.routes);
        let mut flex = std::mem::take(&mut self.flex);
        // Of several prefixes with the same index, the first one gets the label.
        let mut wanted: BTreeMap<u32, (IpNet, u8, Vec<Nexthop>)> = BTreeMap::new();
        let mut refused = BTreeSet::new();
        let sr = self.segment_routing().cloned();
        let own = sr.iter().flat_map(|sr| &sr.prefix_sids);
        let own: Vec<PrefixSid> = own.copied().collect();
        let range = sr.map_or(0..=0, |sr| sr.global_block);
        for sid in &own {
            let new = (sid.prefix.trunc(), sid.algorithm, Vec::new());
            wanted.insert(range.start() + sid.index, new);
        }
        let all = routes
            .iter_mut()
            .chain(flex.values_mut().flat_map(|r| r.iter_mut()));
        for (prefix, route) in all {
            let ways = route.ways.iter();
            let ways = ways.filter_map(|(way, o)| self.finish_way(*prefix, route, way, *o));
            let mut hops = Vec::new();
            let mut labeled = Vec::new();
            for (hop, has_labels) in ways {
                if has_labels {
                    labeled.push(hop.clone());
                }
                if !hops.contains(&hop) {
                    hops.push(hop);
                }
            }
            route.hops = hops;
            let is_own =
                |s: &PrefixSid| (s.prefix.trunc(), s.algorithm) == (*prefix, route.algorithm);
            if labeled.is_empty() || own.iter().any(is_own) {
                continue;
            }
            let announced = self.levels[route.level].as_ref().map(|l| &l.announced);
            let index = announced.and_then(|a| a.index(*prefix, route.algorithm, route.from));
            let Some((index, _)) = index else {
                continue;
            };
            let label = range.start().checked_add(index);
            let label = label.filter(|label| range.contains(label));
            match label.map(|l| wanted.entry(l)) {
                Some(std::collections::btree_map::Entry::Vacant(e)) => {
                    e.insert((*prefix, route.algorithm, labeled));
                }
                _ => {
                    refused.insert(*prefix);
                    if !self.sr.warned.contains(prefix) {
                        warn!(protocol = %self.name, %prefix, index, router = %self.name_of(route.from), "this SID is in use for another prefix or outside of the global block; it gets no label");
                    }
                }
            }
        }
        (self.routes, self.flex) = (routes, flex);
        if self.segment_routing().is_none() {
            return;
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
            let hops = Some(hops.clone());
            if !self.labels.set(&self.name, *label, &purpose, hops) {
                warn!(protocol = %self.name, %prefix, label, "this label is already in use");
            }
        }
        self.sr.installed = wanted.into_keys().collect();
        self.sr.warned = refused;
    }
}

/// The behavior, the segment and how it is put together (RFC 9352 7.2, 8.1)
fn write_segment(out: &mut Vec<u8>, sid: &LocalSid) {
    out.extend(sid.behavior().to_be_bytes());
    out.extend(sid.address.octets());
    let mut parts = Vec::new();
    if let Some(structure) = sid.next {
        write_sub(&mut parts, PART_STRUCTURE, &structure.bytes());
    }
    out.push(parts.len() as u8);
    out.extend(parts);
}
