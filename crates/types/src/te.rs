//! What links are like beyond their cost (RFC 3630, RFC 7308, RFC 7471, RFC 9492), and the
//! algorithms that choose paths by that (RFC 9350). OSPF and IS-IS have it in common.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::ops::RangeInclusive;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

/// What the router before the last one does with the label of a prefix
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LastHop {
    Pop,
    Keep,
    /// Replace it with the explicit null label.
    ExplicitNull,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrefixSid {
    pub prefix: IpNet,
    pub index: u32,
    /// 0 for shortest paths, or a flexible one
    pub algorithm: u8,
    pub last_hop: LastHop,
}

/// The labels for prefixes (RFC 8402)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentRouting {
    /// The labels for the prefixes of all routers, usually the same ones on each
    pub global_block: RangeInclusive<u32>,
    /// The indexes of our own prefixes in the global block
    pub prefix_sids: Vec<PrefixSid>,
}

/// Several prefixes that follow each other, and so do their indexes, from a mapping server
/// (RFC 8661)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidRange {
    pub first: IpNet,
    pub count: u32,
    pub index: u32,
}

impl SidRange {
    pub fn index_of(&self, prefix: IpNet) -> Option<u32> {
        let number = |net: IpNet| match net.network() {
            IpAddr::V4(ip) => u128::from(u32::from(ip)),
            IpAddr::V6(ip) => u128::from(ip),
        };
        let bits = u32::from(prefix.max_prefix_len() - prefix.prefix_len());
        let distance = number(prefix).checked_sub(number(self.first))?;
        let n = distance.checked_shr(bits).unwrap_or(0);
        let is_alike = (prefix.prefix_len(), prefix.max_prefix_len())
            == (self.first.prefix_len(), self.first.max_prefix_len());
        let n = u32::try_from(n)
            .ok()
            .filter(|n| is_alike && *n < self.count)?;
        Some(self.index.saturating_add(n))
    }
}

/// The flexible algorithms that a router takes part in, and what it says about them
pub type Algorithms = Vec<(u8, Option<AlgorithmDefinition>)>;

/// Groups that links can be in, often called colors: numbers that only the operator knows the
/// meaning of
pub type Groups = BTreeSet<u16>;

/// The attributes of a link
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkTe {
    /// Another metric than the one for shortest paths
    pub metric: Option<u32>,
    pub groups: Groups,
    /// Links that fail together have one in common.
    pub risks: BTreeSet<u32>,
    /// The least and the most, in microseconds
    pub delay: Option<(u32, u32)>,
    /// In bytes per second
    pub bandwidth: Option<u64>,
    /// How much of it can be reserved, if not all
    pub reservable: Option<u64>,
}

impl LinkTe {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// The highest delay that fits into its field
pub const MAX_DELAY: u32 = 0xff_ffff;

/// As a bit for each group
pub fn write_groups(groups: &Groups) -> Vec<u8> {
    let words = groups.last().map_or(0, |last| usize::from(last / 32) + 1);
    let mut out = vec![0u32; words];
    for group in groups {
        out[usize::from(group / 32)] |= 1 << (group % 32);
    }
    out.into_iter().flat_map(u32::to_be_bytes).collect()
}

pub fn read_groups(bytes: &[u8]) -> Groups {
    let mut out = Groups::new();
    for (n, word) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let word = u32::from_be_bytes(*word);
        let set = (0..32).filter(|bit| word >> bit & 1 != 0);
        out.extend(set.filter_map(|bit| u16::try_from(n * 32 + bit).ok()));
    }
    out
}

fn numbers(bytes: &[u8]) -> BTreeSet<u32> {
    let words = bytes.as_chunks::<4>().0.iter();
    words.map(|word| u32::from_be_bytes(*word)).collect()
}

/// Which attribute of a link is the cost
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Metric {
    #[default]
    Igp,
    Delay,
    Te,
}

impl Metric {
    pub const ALL: [(&str, Self); 3] =
        [("igp", Self::Igp), ("delay", Self::Delay), ("te", Self::Te)];

    pub fn number(self) -> u8 {
        self as u8
    }
}

/// How the routers that take part in a flexible algorithm find their paths (RFC 9350 5)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlgorithmDefinition {
    pub priority: u8,
    pub metric: Metric,
    /// No links of these groups
    pub exclude: Groups,
    /// Only links that are in one of these groups, or in all of them
    pub include_any: Groups,
    pub include_all: Groups,
    pub exclude_risks: BTreeSet<u32>,
    /// The metrics between areas are those of the algorithm.
    pub prefix_metric: bool,
}

impl Default for AlgorithmDefinition {
    fn default() -> Self {
        Self {
            priority: Self::DEFAULT_PRIORITY,
            metric: Metric::Igp,
            exclude: Groups::new(),
            include_any: Groups::new(),
            include_all: Groups::new(),
            exclude_risks: BTreeSet::new(),
            prefix_metric: false,
        }
    }
}

/// The parts of a definition
const EXCLUDE: u16 = 1;
const INCLUDE_ANY: u16 = 2;
const INCLUDE_ALL: u16 = 3;
const FLAGS: u16 = 4;
const EXCLUDE_RISKS: u16 = 5;
const PREFIX_METRIC: u8 = 0x80;

/// What somebody says about an algorithm
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Definition {
    Known(AlgorithmDefinition),
    /// Only those can take part who know more than Iris.
    Unknown {
        priority: u8,
    },
}

impl Definition {
    /// `None` if it has to be ignored.
    pub fn read<'a>(
        metric: u8,
        calculation: u8,
        priority: u8,
        parts: impl Iterator<Item = (u16, &'a [u8])>,
    ) -> Option<Self> {
        let mut out = AlgorithmDefinition {
            priority,
            ..AlgorithmDefinition::default()
        };
        let known = Metric::ALL.iter().find(|(_, m)| m.number() == metric);
        out.metric = known.map_or(Metric::Igp, |(_, metric)| *metric);
        let mut is_known = known.is_some() && calculation == 0;
        let mut seen = BTreeSet::new();
        for (kind, value) in parts {
            if !seen.insert(kind) {
                return None;
            }
            match kind {
                EXCLUDE => out.exclude = read_groups(value),
                INCLUDE_ANY => out.include_any = read_groups(value),
                INCLUDE_ALL => out.include_all = read_groups(value),
                EXCLUDE_RISKS => out.exclude_risks = numbers(value),
                FLAGS => {
                    let first = value.first().copied().unwrap_or(0);
                    out.prefix_metric = first & PREFIX_METRIC != 0;
                    let rest = value.iter().skip(1).any(|flags| *flags != 0);
                    is_known &= first & !PREFIX_METRIC == 0 && !rest;
                }
                _ => is_known = false,
            }
        }
        Some(match is_known {
            true => Self::Known(out),
            false => Self::Unknown { priority },
        })
    }

    pub fn priority(&self) -> u8 {
        match self {
            Self::Known(definition) => definition.priority,
            Self::Unknown { priority } => *priority,
        }
    }

    /// The one that counts among those of several routers, by their IDs (RFC 9350 5.3). `None`
    /// if there is none, or if Iris cannot follow it.
    pub fn choose<R: Ord>(all: impl Iterator<Item = (R, Self)>) -> Option<AlgorithmDefinition> {
        match all.max_by(|(a, x), (b, y)| (x.priority(), a).cmp(&(y.priority(), b)))? {
            (_, Self::Known(definition)) => Some(definition),
            (_, Self::Unknown { .. }) => None,
        }
    }
}

impl AlgorithmDefinition {
    pub const DEFAULT_PRIORITY: u8 = 128;

    /// The metric, the calculation and the priority
    pub fn head(&self) -> [u8; 3] {
        [self.metric.number(), 0, self.priority]
    }

    pub fn parts(&self) -> Vec<(u16, Vec<u8>)> {
        let mut out = Vec::new();
        for (kind, groups) in [
            (EXCLUDE, &self.exclude),
            (INCLUDE_ANY, &self.include_any),
            (INCLUDE_ALL, &self.include_all),
        ] {
            if !groups.is_empty() {
                out.push((kind, write_groups(groups)));
            }
        }
        if self.prefix_metric {
            out.push((FLAGS, vec![PREFIX_METRIC, 0, 0, 0]));
        }
        if !self.exclude_risks.is_empty() {
            let risks = self.exclude_risks.iter();
            let risks = risks.flat_map(|risk| risk.to_be_bytes()).collect();
            out.push((EXCLUDE_RISKS, risks));
        }
        out
    }

    /// What a link costs. `None` if no path can use it (RFC 9350 13).
    pub fn cost(&self, igp: u32, link: &LinkTe) -> Option<u32> {
        let is_out = !self.exclude.is_disjoint(&link.groups)
            || !self.exclude_risks.is_disjoint(&link.risks)
            || !self.include_any.is_empty() && self.include_any.is_disjoint(&link.groups)
            || !self.include_all.is_subset(&link.groups);
        if is_out {
            return None;
        }
        match self.metric {
            Metric::Igp => Some(igp),
            Metric::Delay => link.delay.map(|(least, _)| least),
            Metric::Te => link.metric,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7308_groups_are_bits() {
        assert_eq!(
            write_groups(&Groups::from([0, 33])),
            [0, 0, 0, 1, 0, 0, 0, 2]
        );
        assert_eq!(read_groups(&[0, 0, 0, 1, 0, 0, 0, 2]), [0, 33].into());
        assert!(write_groups(&Groups::new()).is_empty());
    }

    #[test]
    fn rfc9350_definitions() {
        let definition = AlgorithmDefinition {
            priority: 7,
            metric: Metric::Delay,
            exclude: [1].into(),
            include_any: [2, 40].into(),
            include_all: [3].into(),
            exclude_risks: [9, 10].into(),
            prefix_metric: true,
        };
        let parts = definition.parts();
        let read = |parts: &[(u16, Vec<u8>)], [metric, calculation, priority]: [u8; 3]| {
            let parts = parts.iter().map(|(kind, value)| (*kind, &value[..]));
            Definition::read(metric, calculation, priority, parts)
        };
        let known = Definition::Known(definition.clone());
        assert_eq!(read(&parts, definition.head()), Some(known.clone()));
        // The same part twice, and things that nobody knows yet
        assert_eq!(read(&[&parts[..], &parts[..1]].concat(), [0, 0, 1]), None);
        let unknown = Definition::Unknown { priority: 8 };
        for (parts, head) in [
            (vec![(99, vec![])], [0, 0, 8]),
            (vec![(FLAGS, vec![0xc0])], [0, 0, 8]),
            (vec![], [77, 0, 8]),
            (vec![], [0, 1, 8]),
        ] {
            assert_eq!(read(&parts, head), Some(unknown.clone()));
        }
        // The highest priority, then the highest router ID
        let other = Definition::Known(AlgorithmDefinition {
            priority: 7,
            ..AlgorithmDefinition::default()
        });
        let all = [(1, known), (0, other)];
        assert_eq!(
            Definition::choose(all.clone().into_iter()),
            Some(definition.clone())
        );
        let all = all.into_iter().chain([(0, unknown)]);
        assert_eq!(Definition::choose(all), None);

        let link = |groups: &[u16], risk| LinkTe {
            groups: groups.iter().copied().collect(),
            risks: [risk].into(),
            delay: Some((50, 60)),
            ..LinkTe::default()
        };
        let cost = |link| definition.cost(10, &link);
        assert_eq!(cost(link(&[2, 3], 1)), Some(50));
        assert_eq!(cost(link(&[2, 3, 1], 1)), None);
        assert_eq!(cost(link(&[3], 1)), None);
        assert_eq!(cost(link(&[40], 1)), None);
        assert_eq!(cost(link(&[2, 3], 10)), None);
        let without_delay = LinkTe {
            delay: None,
            ..link(&[2, 3], 1)
        };
        assert_eq!(cost(without_delay), None);
    }
}
