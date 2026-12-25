//! Flexible algorithms (RFC 9350): shortest paths by another metric, or over some of the links
//! only. The routers that take part have labels or SRv6 locators of their own for each one.

use std::collections::{BTreeMap, BTreeSet};

use iris_types::te::{
    AlgorithmDefinition, Definition, LinkTe, MAX_DELAY, read_groups, write_groups,
};

use crate::engine::{Circuit, Engine};
use crate::packet::{Link, Node, SubTlv, System, read_subs, write_sub};
use crate::spf::{Network, Path, Said};
use crate::sr::algorithms;
use crate::te::{SUB_DELAY, SUB_GROUP, SUB_GROUPS, SUB_LOCAL, SUB_METRIC, short_metric};

/// A part of what routers say about themselves
const SUB_DEFINITION: u8 = 26;
/// The attributes of a link for applications (RFC 9479 4.2)
const SUB_ATTRIBUTES: u8 = 16;
/// The applications that attributes are for: SR policies, loop-free alternates and flexible
/// algorithms
const FOR_ALL: u8 = 0x70;
const FOR_FLEX: u8 = 0x10;
/// The attributes are those for RSVP-TE.
const LEGACY: u8 = 0x80;

/// What a level has agreed on about an algorithm, and the paths by that in each topology
#[derive(Debug, Clone)]
pub struct Plan {
    pub definition: AlgorithmDefinition,
    pub routers: BTreeSet<System>,
    pub paths: BTreeMap<u16, BTreeMap<Node, Path>>,
}

impl Plan {
    /// What it costs to use a link, if that is possible
    pub fn cost(&self, network: &Network, from: Node, link: &Link) -> Option<u32> {
        if link.to.circuit == 0 && !self.routers.contains(&link.to.system) {
            return None;
        }
        if from.circuit != 0 {
            return Some(link.metric);
        }
        let te = read_attributes(network.get(&from)?, link);
        self.definition.cost(link.metric, &te)
    }
}

/// The attributes of a link for flexible algorithms
fn read_attributes(said: &Said, link: &Link) -> LinkTe {
    let read = |value: &[u8]| {
        let (&[standard, other], rest) = value.split_first_chunk()?;
        let (mask, rest) = rest.split_at_checked(usize::from(standard & 0x7f))?;
        let (_, rest) = rest.split_at_checked(other.into())?;
        let is_for_any = mask.is_empty() && other == 0;
        let is_ours = mask.first().is_some_and(|bits| bits & FOR_FLEX != 0);
        let subs = match standard & LEGACY != 0 {
            true => link.subs.clone(),
            false => read_subs(rest),
        };
        (is_ours || is_for_any).then_some((is_for_any, subs))
    };
    let all = link.subs.iter().filter(|(kind, _)| *kind == SUB_ATTRIBUTES);
    let mut all: Vec<_> = all.filter_map(|(_, value)| read(value)).collect();
    // Those for anybody only count without any for us.
    if all.iter().any(|(is_for_any, _)| !is_for_any) {
        all.retain(|(is_for_any, _)| !is_for_any);
    }
    let mut out = LinkTe::default();
    let mut seen = BTreeSet::new();
    for (kind, value) in all.into_iter().flat_map(|(_, subs)| subs) {
        if !seen.insert(kind) {
            continue;
        }
        match (kind, &value[..]) {
            (SUB_GROUP | SUB_GROUPS, groups) => out.groups.extend(read_groups(groups)),
            (SUB_METRIC, &[a, b, c]) => out.metric = Some(u32::from_be_bytes([0, a, b, c])),
            (SUB_DELAY, &[_, a, b, c, _, x, y, z]) => {
                let least = u32::from_be_bytes([0, a, b, c]);
                out.delay = Some((least, u32::from_be_bytes([0, x, y, z])));
            }
            _ => {}
        }
    }
    let address = |subs: &[SubTlv]| {
        let found = subs.iter().find(|(kind, _)| *kind == SUB_LOCAL);
        found.map(|(_, value)| value.clone())
    };
    for (to, applications, subs, risks) in &said.risks {
        let is_ours = applications.first().is_none_or(|bits| bits & FOR_FLEX != 0);
        let is_it = match (address(subs), address(&link.subs)) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        };
        if *to == link.to && is_ours && is_it {
            out.risks.extend(risks);
        }
    }
    out
}

/// What a router says about an algorithm
fn read_definition(capabilities: &[SubTlv], number: u8) -> Option<Definition> {
    let all = capabilities
        .iter()
        .filter(|(kind, _)| *kind == SUB_DEFINITION);
    let mut own = all.filter(|(_, value)| value.first() == Some(&number));
    let (_, value) = own.next()?;
    let &[_, metric, calculation, priority, ref parts @ ..] = &value[..] else {
        return None;
    };
    let parts = read_subs(parts);
    let parts = parts
        .iter()
        .map(|(kind, value)| (u16::from(*kind), &value[..]));
    Definition::read(metric, calculation, priority, parts)
}

impl Engine {
    /// `None` if a level has no usable definition (RFC 9350 5.3)
    pub(crate) fn plan(
        &self,
        network: &Network,
        number: u8,
        own: Option<&AlgorithmDefinition>,
    ) -> Option<Plan> {
        let mut said: BTreeMap<System, Definition> = BTreeMap::new();
        let mut routers = BTreeSet::from([self.system]);
        for (node, said_by) in network {
            let system = node.system;
            if node.circuit != 0 || system == self.system {
                continue;
            }
            let all = || said_by.capabilities.iter().map(|(_, subs)| subs);
            if all().any(|subs| algorithms(subs).contains(&number)) {
                routers.insert(system);
            }
            let definition = all().find_map(|subs| read_definition(subs, number));
            said.extend(definition.map(|d| (system, d)));
        }
        let own = own.cloned().map(Definition::Known);
        said.extend(own.map(|definition| (self.system, definition)));
        Some(Plan {
            definition: Definition::choose(said.into_iter())?,
            routers,
            paths: BTreeMap::new(),
        })
    }

    /// Those that this router takes part in and can use, with the usual one
    pub(crate) fn known_algorithms(&self, level: usize) -> Vec<u8> {
        let network = self.levels[level].as_ref().map(|l| &l.network);
        let known = self.cfg.algorithms.iter().filter(|(number, own)| {
            network.is_some_and(|n| self.plan(n, *number, own.as_ref()).is_some())
        });
        std::iter::once(0)
            .chain(known.map(|(number, _)| *number))
            .collect()
    }

    /// What this router says about algorithms
    pub(crate) fn definitions(&self) -> Vec<Vec<u8>> {
        let all = self.cfg.algorithms.iter();
        let all = all.filter_map(|(number, definition)| {
            let definition = definition.as_ref()?;
            let [metric, calculation, priority] = definition.head();
            let mut value = vec![*number, metric, calculation, priority];
            for (kind, part) in definition.parts() {
                write_sub(&mut value, kind as u8, &part);
            }
            let mut out = Vec::new();
            write_sub(&mut out, SUB_DEFINITION, &value);
            Some(out)
        });
        all.collect()
    }

    /// Whether the metrics between levels are those of the algorithm
    pub(crate) fn uses_metrics(&self, level: usize, number: u8) -> bool {
        let level = self.levels[level].as_ref();
        let plan = level.and_then(|l| l.flex.get(&number));
        plan.is_some_and(|plan| plan.definition.prefix_metric)
    }

    /// The attributes of a link of ours for applications
    pub(crate) fn application_attributes(&self, circuit: &Circuit) -> Option<SubTlv> {
        let te = &circuit.cfg.te;
        let mut value = vec![1, 0, FOR_ALL];
        let empty = value.len();
        let groups = write_groups(&te.groups);
        match groups.len() {
            0 => {}
            4 => write_sub(&mut value, SUB_GROUP, &groups),
            _ => write_sub(&mut value, SUB_GROUPS, &groups),
        }
        if let Some(metric) = te.metric {
            write_sub(&mut value, SUB_METRIC, &short_metric(metric));
        }
        if let Some((least, most)) = te.delay {
            let both = [least, most].map(|delay| delay.min(MAX_DELAY).to_be_bytes());
            write_sub(&mut value, SUB_DELAY, &both.concat());
        }
        (value.len() > empty).then_some((SUB_ATTRIBUTES, value))
    }

    /// The risk groups of a link of ours, as the content of a TLV
    pub(crate) fn risks(&self, circuit: &Circuit, to: Node) -> Option<Vec<u8>> {
        let risks = &circuit.cfg.te.risks;
        if risks.is_empty() {
            return None;
        }
        let mut out = to.bytes().to_vec();
        out.extend([1, 0, FOR_ALL]);
        let mut subs = Vec::new();
        if let Some(address) = circuit.addresses.first() {
            write_sub(&mut subs, SUB_LOCAL, &address.octets());
        }
        out.push(subs.len() as u8);
        out.extend(subs);
        let most = (255 - out.len()) / 4;
        let risks = risks.iter().take(most);
        out.extend(risks.flat_map(|risk| risk.to_be_bytes()));
        Some(out)
    }
}
