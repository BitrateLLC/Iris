//! Flexible algorithms (RFC 9350): shortest paths by another metric, or over some of the links
//! only. The routers that take part have labels or SRv6 locators of their own for each one.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use ipnet::IpNet;
use iris_types::te::{AlgorithmDefinition, Definition, LinkTe, MAX_DELAY, read_groups};

use crate::AreaConfig;
use crate::db::{Db, DbKey, Scope};
use crate::engine::{Engine, Interface};
use crate::extended::{LinkKey, all_link_parts, opaque, router_information, tlv, tlvs};
use crate::lsa::{INFINITY, Kind};
use crate::packet::{Reader, Version};
use crate::sr::{Announced, TLV_ALGORITHM};

/// A part of what routers say about themselves
const TLV_DEFINITION: u16 = 16;

/// The applications that attributes are for, by RFC 9492: SR policies, loop-free alternates and
/// flexible algorithms
const FOR_ALL: u8 = 0x70;
const FOR_FLEX: u8 = 0x10;

/// Version 2: a type of opaque LSAs with the way to AS boundary routers, and its parts
const BORDER_ROUTERS: u8 = 11;
const TLV_BORDER_ROUTER: u16 = 1;
const SUB_BORDER_METRIC: u16 = 1;
/// The same in version 3
const TLV_INTER_ROUTER_V3: u16 = 4;
const SUB_BORDER_METRIC_V3: u16 = 33;

/// An algorithm that this router takes part in
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlgorithmConfig {
    pub number: u8,
    /// What this router tells the others about it
    pub definition: Option<AlgorithmDefinition>,
}

/// What an area has agreed on about an algorithm
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Plan {
    pub definition: AlgorithmDefinition,
    pub routers: BTreeSet<Ipv4Addr>,
}

/// An algorithm that this router can use
pub(crate) struct Algorithm {
    pub number: u8,
    pub areas: BTreeMap<Ipv4Addr, Plan>,
    /// The metrics that routers announce prefixes with, and whether they are apart from others
    metrics: BTreeMap<(Scope, Ipv4Addr, IpNet), (bool, u32)>,
    /// What it costs border routers to reach AS boundary routers
    pub borders: BTreeMap<(Ipv4Addr, Ipv4Addr, Ipv4Addr), u32>,
}

impl Algorithm {
    pub fn uses_metrics(&self, area: Ipv4Addr) -> bool {
        let plan = self.areas.get(&area);
        plan.is_some_and(|plan| plan.definition.prefix_metric)
    }

    /// The metric of a prefix from another area or from outside. `None`: it cannot be reached.
    pub fn metric(
        &self,
        area: Ipv4Addr,
        scope: Scope,
        router: Ipv4Addr,
        prefix: IpNet,
        usual: (bool, u32),
    ) -> Option<(bool, u32)> {
        match self.uses_metrics(area) {
            true => self.metrics.get(&(scope, router, prefix)).copied(),
            false => Some(usual),
        }
    }
}

/// The numbers of the parts of a link that have attributes
struct Numbers {
    attributes: u16,
    risks: u16,
    delay: u16,
    group: u16,
    groups: u16,
    metric: u16,
}

fn numbers(version: Version) -> Numbers {
    // Version 3 has something else in the first places.
    let shift = u16::from(version != Version::V2);
    Numbers {
        attributes: 10 + shift,
        risks: 11 + shift,
        delay: 13 + shift,
        group: 19 + shift,
        groups: 20 + shift,
        metric: 22,
    }
}

/// The attributes of a link for flexible algorithms, among the parts of what a router says
/// about it
pub(crate) fn read_attributes(version: Version, parts: &[(u16, &[u8])]) -> LinkTe {
    let numbers = numbers(version);
    let read = |value: &[u8]| {
        let mut r = Reader(value);
        let (standard, other) = (r.u8()?, r.u8()?);
        r.u16()?;
        let is_valid = [standard, other].iter().all(|len| matches!(len, 0 | 4 | 8));
        let mask = r.take(standard.into())?;
        r.take(other.into())?;
        let is_ours = mask.first().is_some_and(|bits| bits & FOR_FLEX != 0);
        let is_for_any = (standard, other) == (0, 0);
        let offset = value.len() - r.0.len();
        (is_valid && (is_ours || is_for_any)).then_some((is_for_any, offset))
    };
    let all = parts.iter().filter(|(kind, _)| *kind == numbers.attributes);
    let mut all: Vec<_> = all
        .filter_map(|(_, value)| {
            let (is_for_any, offset) = read(value)?;
            Some((is_for_any, &value[offset..]))
        })
        .collect();
    // Those for anybody only count without any for us, and the first one of several.
    if all.iter().any(|(is_for_any, _)| !is_for_any) {
        all.retain(|(is_for_any, _)| !is_for_any);
    }
    let mut out = LinkTe::default();
    let mut seen = BTreeSet::new();
    for (kind, value) in all.into_iter().flat_map(|(_, value)| tlvs(value)) {
        if !seen.insert(kind) {
            continue;
        }
        if kind == numbers.risks {
            let risks = value.as_chunks::<4>().0.iter();
            out.risks = risks.map(|risk| u32::from_be_bytes(*risk)).collect();
        } else if kind == numbers.delay
            && let &[_, a, b, c, _, x, y, z] = value
        {
            let least = u32::from_be_bytes([0, a, b, c]);
            out.delay = Some((least, u32::from_be_bytes([0, x, y, z])));
        } else if kind == numbers.group || kind == numbers.groups {
            out.groups.extend(read_groups(value));
        } else if kind == numbers.metric
            && let Some(metric) = value.first_chunk()
        {
            out.metric = Some(u32::from_be_bytes(*metric));
        }
    }
    out
}

/// The least and the most delay of a link (RFC 7471 4.2)
pub(crate) fn delay_bytes((least, most): (u32, u32)) -> [u8; 8] {
    let [a, b] = [least, most].map(|delay| delay.min(MAX_DELAY).to_be_bytes());
    [a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3]]
}

/// The attributes of all links in an area
pub(crate) fn all_attributes(db: &Db, scope: Scope) -> BTreeMap<LinkKey, LinkTe> {
    let all = all_link_parts(db, scope).into_iter();
    all.map(|(key, parts)| (key, read_attributes(db.version, &parts)))
        .collect()
}

/// What a router says about an algorithm
fn read_definition(body: &[u8], number: u8) -> Option<Definition> {
    let definitions = tlvs(body).filter(|(kind, _)| *kind == TLV_DEFINITION);
    let mut own = definitions.filter(|(_, value)| value.first() == Some(&number));
    let (_, value) = own.next()?;
    let &[_, metric, calculation, priority, ref parts @ ..] = value else {
        return None;
    };
    Definition::read(metric, calculation, priority, tlvs(parts))
}

fn takes_part(body: &[u8], number: u8) -> bool {
    let mut parts = tlvs(body);
    let algorithms = parts.find(|(kind, _)| *kind == TLV_ALGORITHM);
    algorithms.is_some_and(|(_, all)| all.contains(&number))
}

impl Engine {
    fn plan(&self, area: Ipv4Addr, config: &AlgorithmConfig) -> Option<Plan> {
        let mut said: BTreeMap<Ipv4Addr, Definition> = BTreeMap::new();
        let mut routers = BTreeSet::from([self.router]);
        // What is only for the area counts more.
        for scope in [Scope::Area(area), Scope::As] {
            for (router, body) in router_information(&self.db, scope) {
                if router == self.router {
                    continue;
                }
                if takes_part(body, config.number) {
                    routers.insert(router);
                }
                if let Some(definition) = read_definition(body, config.number) {
                    said.entry(router).or_insert(definition);
                }
            }
        }
        let own = config.definition.clone().map(Definition::Known);
        said.extend(own.map(|definition| (self.router, definition)));
        Some(Plan {
            definition: Definition::choose(said.into_iter())?,
            routers,
        })
    }

    /// The algorithms that this router takes part in, and has a definition for (RFC 9350 5.3)
    pub(crate) fn algorithms(&self) -> Vec<Algorithm> {
        if self.cfg.algorithms.is_empty() {
            return Vec::new();
        }
        let announced = self.announced();
        let of = |config: &AlgorithmConfig| {
            let areas = self.cfg.areas.iter();
            let plans = areas.filter_map(|a| Some((a.id, self.plan(a.id, config)?)));
            let metrics = announced.metrics.iter();
            let metrics = metrics.filter(|((.., number), _)| *number == config.number);
            Algorithm {
                number: config.number,
                areas: plans.collect(),
                metrics: metrics
                    .map(|((scope, router, prefix, _), metric)| {
                        ((*scope, *router, *prefix), *metric)
                    })
                    .collect(),
                borders: self.border_metrics(config.number),
            }
        };
        self.cfg.algorithms.iter().map(of).collect()
    }

    /// Says what this router takes part in, and what it knows about that.
    pub(crate) fn write_algorithms(&self, area: Ipv4Addr, out: &mut Vec<u8>) {
        let mut numbers = vec![0];
        let known = self.cfg.algorithms.iter();
        numbers.extend(
            known
                .filter(|a| self.plan(area, a).is_some())
                .map(|a| a.number),
        );
        tlv(out, TLV_ALGORITHM, &numbers);
        for algorithm in &self.cfg.algorithms {
            if let Some(definition) = &algorithm.definition {
                let [metric, calculation, priority] = definition.head();
                let mut value = vec![algorithm.number, metric, calculation, priority];
                for (kind, part) in definition.parts() {
                    tlv(&mut value, kind, &part);
                }
                tlv(out, TLV_DEFINITION, &value);
            }
        }
    }

    /// The attributes of a link of ours. It must look bad if others are to avoid it
    /// (RFC 9350 15.3).
    pub(crate) fn attributes(&self, interface: &Interface) -> LinkTe {
        let mut te = interface.cfg.te.clone();
        if self.cfg.stub_router || interface.cfg.graceful_shutdown {
            te.metric = te.metric.map(|_| u32::MAX);
            te.delay = te.delay.map(|_| (MAX_DELAY, MAX_DELAY));
        }
        te
    }

    /// Adds the attributes of a link.
    pub(crate) fn write_attributes(&self, interface: &Interface, out: &mut Vec<u8>) {
        let numbers = numbers(self.cfg.version);
        let te = self.attributes(interface);
        let mut value = vec![4, 0, 0, 0, FOR_ALL, 0, 0, 0];
        let empty = value.len();
        if !te.risks.is_empty() {
            let risks: Vec<u8> = te.risks.iter().flat_map(|r| r.to_be_bytes()).collect();
            tlv(&mut value, numbers.risks, &risks);
        }
        if let Some(delay) = te.delay {
            tlv(&mut value, numbers.delay, &delay_bytes(delay));
        }
        if !te.groups.is_empty() {
            let groups = iris_types::te::write_groups(&te.groups);
            let kind = match groups.len() {
                4 => numbers.group,
                _ => numbers.groups,
            };
            tlv(&mut value, kind, &groups);
        }
        if let Some(metric) = te.metric {
            tlv(&mut value, numbers.metric, &metric.to_be_bytes());
        }
        if value.len() > empty {
            tlv(out, numbers.attributes, &value);
        }
    }

    /// What border routers say about the way to AS boundary routers in other areas.
    fn border_metrics(&self, number: u8) -> BTreeMap<(Ipv4Addr, Ipv4Addr, Ipv4Addr), u32> {
        let mut out = BTreeMap::new();
        for area in &self.cfg.areas {
            let scope = Scope::Area(area.id);
            let mut add = |border, router, parts, wanted| {
                let mut all = tlvs(parts).filter(|(kind, _)| *kind == wanted);
                let own = all.find(|(_, value)| value.first() == Some(&number));
                if let Some((_, &[_, _, _, _, a, b, c, d])) = own {
                    let metric = u32::from_be_bytes([a, b, c, d]);
                    out.entry((area.id, border, router)).or_insert(metric);
                }
            };
            if self.cfg.version == Version::V2 {
                for (border, body) in opaque(&self.db, scope, BORDER_ROUTERS) {
                    for (kind, value) in tlvs(body) {
                        let mut r = Reader(value);
                        if let Some(router) = r.id().filter(|_| kind == TLV_BORDER_ROUTER) {
                            add(border, router, r.0, SUB_BORDER_METRIC);
                        }
                    }
                }
                continue;
            }
            for lsa in self.db.of_kind(scope, Kind::ExtendedInterRouter) {
                for (kind, value) in tlvs(&lsa.body) {
                    let mut r = Reader(value);
                    if kind == TLV_INTER_ROUTER_V3
                        && let (Some(_), Some(router)) = (r.take(8), r.id())
                    {
                        add(lsa.header.key.router, router, r.0, SUB_BORDER_METRIC_V3);
                    }
                }
            }
        }
        out
    }

    /// Tells an area what it costs to reach AS boundary routers in others.
    pub(crate) fn border_lsas(
        &self,
        area: &AreaConfig,
        options: u8,
        algorithms: &[Algorithm],
    ) -> Vec<(DbKey, u8, Vec<u8>)> {
        let mut found: BTreeMap<Ipv4Addr, Vec<(u8, u32)>> = BTreeMap::new();
        for (algorithm, (_, tables)) in algorithms.iter().zip(&self.flex) {
            let others = algorithm.areas.keys().filter(|id| **id != area.id);
            let is_wanted = algorithm.uses_metrics(area.id)
                || others.into_iter().any(|id| algorithm.uses_metrics(*id));
            if !is_wanted {
                continue;
            }
            let here = tables.routers.get(&area.id);
            let near = tables.routers.iter().filter(|(id, _)| **id != area.id);
            let near = near.flat_map(|(_, routers)| routers);
            let far = tables
                .remote
                .iter()
                .filter(|_| area.id != crate::spf::BACKBONE);
            let mut metrics: BTreeMap<Ipv4Addr, u32> = BTreeMap::new();
            for (router, path) in near.chain(far) {
                let is_known = here.is_some_and(|routers| routers.contains_key(router));
                if path.flags & crate::lsa::ROUTER_EXTERNAL != 0 && !is_known {
                    let metric = metrics.entry(*router).or_insert(path.cost);
                    *metric = path.cost.min(*metric);
                }
            }
            for (router, metric) in metrics {
                let all = found.entry(router).or_default();
                all.push((algorithm.number, metric));
            }
        }
        let v2 = self.cfg.version == Version::V2;
        let all = (0..).zip(found).map(|(n, (router, metrics))| {
            let sub = match v2 {
                true => SUB_BORDER_METRIC,
                false => SUB_BORDER_METRIC_V3,
            };
            let mut value = Vec::new();
            if !v2 {
                // The metric is in the LSA that this belongs to.
                value.extend([[0; 4], INFINITY.to_be_bytes()].concat());
            }
            value.extend(router.octets());
            for (number, metric) in metrics {
                let metric = metric.to_be_bytes();
                tlv(&mut value, sub, &[&[number, 0, 0, 0], &metric[..]].concat());
            }
            let mut body = Vec::new();
            if v2 {
                tlv(&mut body, TLV_BORDER_ROUTER, &value);
                (self.opaque_key(area.id, BORDER_ROUTERS, n), options, body)
            } else {
                tlv(&mut body, TLV_INTER_ROUTER_V3, &value);
                let scope = Scope::Area(area.id);
                let key = self.key(scope, Kind::ExtendedInterRouter, n.into());
                (key, 0, body)
            }
        });
        all.collect()
    }

    pub(crate) fn announced(&self) -> Announced {
        let areas = self.cfg.areas.iter().map(|a| Scope::Area(a.id));
        Announced::read(&self.db, areas.chain([Scope::As]))
    }
}
