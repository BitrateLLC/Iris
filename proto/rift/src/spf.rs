//! Which way leads where (RFC 9692 6.4 to 6.6), and who should pass on what we say (6.3.9)
//!
//! Nodes know everything below them. What is above is hidden behind a default route, unless some
//! of the nodes there cannot reach something that others can.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use ipnet::IpNet;

use crate::engine::{Engine, Link, Route};
use crate::flood::Side;
use crate::originate::is_default;
use crate::packet::{Attributes, Clock, Direction, Element, INFINITY, LEAF, Node, TieId, kind};

/// How many ways from those above to those above them should pass on what we say
const REDUNDANCY: u32 = 2;
/// Nodes whose numbers of neighbors differ by that are as good as each other.
const SIMILARITY: usize = 1;
/// Clocks do not agree better than that (RFC 9692 6.8.4).
const CLOCK_DIFFERENCE: u128 = 200_000_000;

/// Better ones first (RFC 9692 6.8.1)
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Preference {
    North,
    NorthExternal,
    South,
    SouthExternal,
    Negative,
}

/// A way to a prefix
#[derive(Debug, Clone)]
struct Way {
    preference: Preference,
    metric: u32,
    tag: Option<u64>,
    clock: Option<Clock>,
    from: u64,
    /// Which neighbors it leads through, and how much each of them gets
    via: BTreeMap<u64, u32>,
}

/// How to get to a node
#[derive(Debug, Clone)]
struct Reached {
    cost: u32,
    via: BTreeSet<u64>,
}

/// What others have to know
#[derive(Debug, Default)]
pub struct Found {
    pub has_default: bool,
    /// Nobody else at our level has a way up.
    pub is_highest: bool,
    /// What others at our level cannot reach, and whether it comes from another protocol
    pub positive: BTreeMap<IpNet, (u32, bool)>,
    /// What we cannot reach but others can
    pub negative: BTreeSet<IpNet>,
    pub same_plane: BTreeSet<u64>,
}

/// Everything that is known about nodes, from what they flood up and down
struct Nodes(BTreeMap<(Direction, u64), Node>);

impl Nodes {
    fn new(engine: &Engine) -> Self {
        let mut all: BTreeMap<_, Node> = BTreeMap::new();
        for (id, stored) in &engine.db {
            let content = stored.content.as_ref().map(|c| &c.element);
            let (Some(Element::Node(node)), true) = (content, stored.until > engine.now) else {
                continue;
            };
            match all.get_mut(&(id.direction, id.origin)) {
                Some(known) => {
                    let neighbors = node.neighbors.iter().map(|(id, n)| (*id, n.clone()));
                    known.neighbors.extend(neighbors);
                }
                None => _ = all.insert((id.direction, id.origin), node.clone()),
            }
        }
        Self(all)
    }

    fn get(&self, direction: Direction, system: u64) -> Option<&Node> {
        self.0.get(&(direction, system))
    }

    /// Whether `from` says that it has a link to a node at that level
    fn sees(&self, direction: Direction, from: u64, to: u64, level: u8) -> bool {
        let neighbor = self
            .get(direction, from)
            .and_then(|node| node.neighbors.get(&to));
        neighbor.is_some_and(|n| n.level == level)
    }

    /// Others at a level that share a neighbor below with us, and those of its neighbors below
    fn beside(&self, own: u64, level: u8, below: &BTreeSet<u64>) -> BTreeMap<u64, BTreeSet<u64>> {
        let all = self.0.iter();
        let all = all.filter(|((direction, system), node)| {
            *direction == Direction::South && *system != own && node.level == level
        });
        let all = all.map(|((_, system), node)| {
            let below = node.neighbors.iter().filter(|(_, n)| n.level < level);
            let below = below.map(|(id, _)| *id).filter(|id| {
                // Those that we do not know may well be right.
                self.get(Direction::North, *id).is_none()
                    || self.sees(Direction::North, *id, *system, level)
            });
            (*system, below.collect::<BTreeSet<u64>>())
        });
        all.filter(|(_, theirs)| !theirs.is_disjoint(below))
            .collect()
    }
}

/// Finds the shortest ways from `start` over neighbors that `next` says may be used.
fn shortest(
    start: BTreeMap<u64, u32>,
    next: impl Fn(u64) -> Vec<(u64, u32)>,
) -> BTreeMap<u64, Reached> {
    let mut found: BTreeMap<u64, Reached> = BTreeMap::new();
    let mut open: BTreeMap<u64, Reached> = BTreeMap::new();
    let meet = |open: &mut BTreeMap<u64, Reached>, to: u64, new: Reached| match open.get_mut(&to) {
        Some(old) if old.cost < new.cost => {}
        Some(old) if old.cost == new.cost => old.via.extend(new.via),
        _ => _ = open.insert(to, new),
    };
    for (system, cost) in start {
        let via = BTreeSet::from([system]);
        meet(&mut open, system, Reached { cost, via });
    }
    while let Some(system) = open.iter().min_by_key(|(_, r)| r.cost).map(|(id, _)| *id) {
        let reached = open.remove(&system).expect("just found");
        for (to, cost) in next(system) {
            if !found.contains_key(&to) && to != system {
                let cost = reached.cost.saturating_add(cost);
                let via = reached.via.clone();
                meet(&mut open, to, Reached { cost, via });
            }
        }
        found.insert(system, reached);
    }
    found
}

/// Something without a clock is older than anything with one.
fn compare_clocks(a: Option<Clock>, b: Option<Clock>) -> Ordering {
    let (Some(a), Some(b)) = (a, b) else {
        return a.is_some().cmp(&b.is_some());
    };
    let time = |c: &Clock| u128::from(c.seconds) * 1_000_000_000 + u128::from(c.nanoseconds);
    if time(&a).abs_diff(time(&b)) > CLOCK_DIFFERENCE {
        return time(&a).cmp(&time(&b));
    }
    match (a.transaction, b.transaction) {
        // The numbers start again after the highest one.
        (Some(a), Some(b)) => (a.wrapping_sub(b) as i8).cmp(&0),
        (a, b) => a.is_some().cmp(&b.is_some()),
    }
}

/// Takes the better way, or both if they are equally good.
fn attach(ways: &mut BTreeMap<IpNet, Way>, prefix: IpNet, new: Way) {
    let Some(old) = ways.get_mut(&prefix) else {
        ways.insert(prefix, new);
        return;
    };
    let order = old
        .preference
        .cmp(&new.preference)
        // Whatever has moved is where it was seen last.
        .then(compare_clocks(new.clock, old.clock))
        .then(old.metric.cmp(&new.metric));
    match order {
        Ordering::Less => {}
        Ordering::Equal => old.via.extend(new.via),
        Ordering::Greater => *old = new,
    }
}

/// The longest prefix that includes this one but is not the same
fn around<'a>(ways: &'a BTreeMap<IpNet, Way>, prefix: &IpNet) -> Option<&'a Way> {
    let mut net = *prefix;
    while let Some(wider) = net.supernet() {
        if let Some(way) = ways.get(&wider) {
            return Some(way);
        }
        net = wider;
    }
    None
}

impl Engine {
    /// What a node has said about prefixes
    fn prefixes(
        &self,
        direction: Direction,
        origin: u64,
        kind: u32,
    ) -> impl Iterator<Item = (&IpNet, &Attributes)> {
        let id = |number| TieId {
            direction,
            origin,
            kind,
            number,
        };
        let stored = self.db.range(id(0)..=id(u32::MAX)).map(|(_, s)| s);
        let content = stored
            .filter(|s| s.until > self.now)
            .filter_map(|s| s.content.as_ref());
        let all = content.filter_map(|c| match &c.element {
            Element::Prefixes(all) => Some(all),
            _ => None,
        });
        all.flatten().filter(|(p, _)| self.has_family(p))
    }

    /// Neighbors on one side, and what the cheapest link to each costs
    fn adjacent(&self, side: Side) -> BTreeMap<u64, u32> {
        let mut all = BTreeMap::new();
        for link in self.links.values() {
            if let Some(peer) = link.up().filter(|p| p.side == side) {
                let cost = all.entry(peer.system).or_insert(link.cfg.metric);
                *cost = link.cfg.metric.min(*cost);
            }
        }
        all
    }

    /// Finds everything out again. Returns whether routes have changed.
    pub fn compute(&mut self) -> bool {
        let Some(level) = self.ztp.level() else {
            let had_any = !self.routes.is_empty();
            self.routes.clear();
            return had_any;
        };
        let nodes = Nodes::new(self);
        let own = self.settings.system;
        let mut found = Found::default();
        // The ways down
        let below: BTreeMap<u64, u32> = self
            .adjacent(Side::South)
            .into_iter()
            .filter(|(id, _)| nodes.sees(Direction::North, *id, own, level))
            .collect();
        let down = |from: u64| {
            let node = nodes.get(Direction::North, from).filter(|n| !n.overload);
            let Some(node) = node else {
                return Vec::new();
            };
            let next = node.neighbors.iter().filter(|(id, n)| {
                let is_usable = n.level < node.level && (1..INFINITY).contains(&n.cost);
                is_usable && nodes.sees(Direction::North, **id, from, node.level)
            });
            next.map(|(id, n)| (*id, n.cost)).collect()
        };
        let reached = shortest(below.clone(), down);
        let mut ways = BTreeMap::new();
        for (system, node) in reached.iter().filter(|(system, _)| **system != own) {
            self.attach_north(&mut ways, *system, node);
        }
        let neighbors: BTreeSet<u64> = below.keys().copied().collect();
        let others = nodes.beside(own, level, &neighbors);
        self.disaggregate(&nodes, &others, &ways, &mut found);
        self.attach_neighbors(&nodes, level, &mut ways);
        self.attach_negative(&nodes, level, &mut ways, &mut found);
        if self.is_top() {
            self.find_fallen(&nodes, &reached, &ways, &mut found);
            found.same_plane = others.keys().copied().collect();
        }
        found.has_default = ways.keys().any(is_default);
        found.is_highest = others.keys().all(|id| {
            let node = nodes.get(Direction::South, *id).expect("one of them");
            node.overload || node.neighbors.values().all(|n| n.level <= level)
        });
        self.elect(&nodes);
        self.originate_all(&found);
        let routes = self.install(ways, &found);
        std::mem::replace(&mut self.routes, routes) != self.routes
    }

    /// Adds what a node below has.
    fn attach_north(&self, ways: &mut BTreeMap<IpNet, Way>, system: u64, node: &Reached) {
        for (kind, preference) in [
            (kind::PREFIX, Preference::North),
            (kind::EXTERNAL, Preference::NorthExternal),
        ] {
            for (prefix, a) in self.prefixes(Direction::North, system, kind) {
                if a.metric >= INFINITY {
                    continue;
                }
                let way = Way {
                    preference,
                    metric: node.cost.saturating_add(a.metric),
                    tag: a.tags.first().copied(),
                    clock: a.clock,
                    from: system,
                    via: node.via.iter().map(|id| (*id, 1)).collect(),
                };
                attach(ways, *prefix, way);
            }
        }
    }

    /// Whether others at our level may be unable to reach something (RFC 9692 6.5.1)
    fn disaggregate(
        &self,
        nodes: &Nodes,
        others: &BTreeMap<u64, BTreeSet<u64>>,
        ways: &BTreeMap<IpNet, Way>,
        found: &mut Found,
    ) {
        // Those do not attract anything.
        let others = others.iter().filter(|(id, _)| {
            let node = nodes.get(Direction::South, **id);
            node.is_some_and(|node| !node.overload)
        });
        let others: Vec<&BTreeSet<u64>> = others.map(|(_, below)| below).collect();
        for (prefix, way) in ways.iter().filter(|(p, _)| !is_default(p)) {
            let is_lost = |below: &&&BTreeSet<u64>| !way.via.keys().any(|id| below.contains(id));
            if others.iter().any(|below| is_lost(&below)) {
                let is_external = way.preference == Preference::NorthExternal;
                found.positive.insert(*prefix, (way.metric, is_external));
            }
        }
    }

    /// Adds what nodes above or beside us have (RFC 9692 6.4.1).
    fn attach_neighbors(&self, nodes: &Nodes, level: u8, ways: &mut BTreeMap<IpNet, Way>) {
        let own = self.settings.system;
        let is_real = |(id, _): &(&u64, &u32)| {
            let peer = self.links.values().filter_map(Link::up);
            let peer = peer.filter(|p| p.system == **id).map(|p| p.level).next();
            let node = nodes.get(Direction::South, **id);
            let is_same = node.is_some_and(|node| Some(node.level) == peer);
            is_same && nodes.sees(Direction::South, **id, own, level)
        };
        let above = self.adjacent(Side::North);
        let factors = self.balance(nodes, &above);
        let kinds = [
            (kind::PREFIX, Preference::South),
            (kind::POSITIVE, Preference::South),
            (kind::EXTERNAL, Preference::SouthExternal),
            (kind::POSITIVE_EXTERNAL, Preference::SouthExternal),
        ];
        let from = |system: u64, cost: u32| {
            let is_overloaded = nodes
                .get(Direction::South, system)
                .is_some_and(|node| node.overload);
            let all = kinds.into_iter().flat_map(move |(kind, preference)| {
                let all = self.prefixes(Direction::South, system, kind);
                all.map(move |(prefix, a)| (preference, prefix, a))
            });
            let all = all
                .filter(move |(_, _, a)| a.metric < INFINITY && (a.is_attached || !is_overloaded));
            all.map(move |(preference, prefix, a)| {
                let way = Way {
                    preference,
                    metric: cost.saturating_add(a.metric),
                    tag: a.tags.first().copied(),
                    clock: None,
                    from: system,
                    via: BTreeMap::from([(system, 1)]),
                };
                (*prefix, a.metric, way)
            })
        };
        // Default routes are shared out by bandwidth, and the others go the shortest way.
        let mut defaults: BTreeMap<IpNet, Vec<(u32, Way)>> = BTreeMap::new();
        let least = above.values().min().copied().unwrap_or(0);
        let mut southern = BTreeMap::new();
        for (system, cost) in above.iter().filter(is_real) {
            for (prefix, metric, way) in from(*system, *cost) {
                if is_default(&prefix) {
                    let distance = metric.max(1).saturating_mul(factors[system]);
                    let distance = distance.saturating_add(cost - least);
                    defaults.entry(prefix).or_default().push((distance, way));
                } else {
                    attach(&mut southern, prefix, way);
                }
            }
        }
        for (prefix, all) in defaults {
            let best = all.iter().map(|(_, way)| way.preference).min();
            let all = all
                .into_iter()
                .filter(|(_, way)| Some(way.preference) == best);
            let all: Vec<(u32, Way)> = all.collect();
            let nearest = all.iter().map(|(distance, _)| *distance).min();
            let nearest = nearest.expect("at least one");
            let mut merged: Option<Way> = None;
            for (distance, way) in all {
                // 16 steps are fine enough, and go through what neighbors have in links.
                let weight = (nearest.saturating_mul(16) + distance / 2) / distance;
                let merged = merged.get_or_insert_with(|| Way {
                    via: BTreeMap::new(),
                    ..way.clone()
                });
                merged.metric = merged.metric.min(way.metric);
                merged.via.insert(way.from, weight.clamp(1, 16));
            }
            attach(&mut southern, prefix, merged.expect("at least one"));
        }
        if !self.is_top() {
            let local = self.local();
            let own_nets = local.keys().chain(self.exports.keys());
            let own_nets: BTreeSet<IpNet> = own_nets.copied().collect();
            let is_known = |prefix: &IpNet| {
                let mut known = southern.keys().chain(&own_nets);
                known.any(|p| !is_default(p) && p.contains(prefix))
            };
            let mut beside = BTreeMap::new();
            let peers = self.adjacent(Side::Beside);
            for (system, cost) in peers.iter().filter(is_real) {
                let node = nodes.get(Direction::South, *system).expect("it is real");
                let has_way_up = node.neighbors.values().any(|n| n.level > level);
                for (prefix, _, way) in from(*system, *cost) {
                    let is_usable = match is_default(&prefix) {
                        true => above.is_empty() && has_way_up,
                        false => !is_known(&prefix),
                    };
                    if is_usable {
                        attach(&mut beside, prefix, way);
                    }
                }
            }
            if level == LEAF {
                // Leaves use links between them for each other (RFC 9692 6.8.9).
                for (system, cost) in &peers {
                    if nodes.sees(Direction::North, *system, own, level) {
                        let via = BTreeSet::from([*system]);
                        self.attach_north(ways, *system, &Reached { cost: *cost, via });
                    }
                }
            }
            southern.extend(beside.into_iter().filter(|(p, _)| {
                // Networks of ours count as well, but the default route only is there once.
                !is_default(p) || above.is_empty()
            }));
        }
        for (prefix, way) in southern {
            attach(ways, prefix, way);
        }
    }

    /// By how much to multiply the distance through each neighbor above (RFC 9692 6.8.7.1)
    fn balance(&self, nodes: &Nodes, above: &BTreeMap<u64, u32>) -> BTreeMap<u64, u32> {
        let steps = above.keys().map(|system| {
            let links = self.links.values();
            let links = links.filter(|l| l.up().is_some_and(|p| p.system == *system));
            let ours: u64 = links.map(|l| u64::from(l.cfg.bandwidth)).sum();
            let node = nodes.get(Direction::South, *system);
            let theirs = node.into_iter().flat_map(|node| {
                let neighbors = node.neighbors.values();
                neighbors.filter(|n| n.level > node.level)
            });
            let theirs: u64 = theirs.map(|n| u64::from(n.bandwidth)).sum();
            (*system, (ours + theirs).next_power_of_two().ilog2())
        });
        let steps: BTreeMap<u64, u32> = steps.collect();
        let most = steps.values().max().copied().unwrap_or(0);
        steps
            .into_iter()
            .map(|(id, m)| (id, 1 + most - m))
            .collect()
    }

    /// Takes away the neighbors above that have no way to something (RFC 9692 6.6).
    fn attach_negative(
        &self,
        nodes: &Nodes,
        level: u8,
        ways: &mut BTreeMap<IpNet, Way>,
        found: &mut Found,
    ) {
        let own = self.settings.system;
        let mut negative: BTreeMap<IpNet, BTreeSet<u64>> = BTreeMap::new();
        for system in self.adjacent(Side::North).into_keys() {
            if nodes.sees(Direction::South, system, own, level) {
                for (prefix, _) in self.prefixes(Direction::South, system, kind::NEGATIVE) {
                    negative.entry(*prefix).or_default().insert(system);
                }
            }
        }
        let mut negative: Vec<_> = negative.into_iter().collect();
        // Longer ones may build on shorter ones.
        negative.sort_by_key(|(prefix, _)| prefix.prefix_len());
        for (prefix, without) in negative {
            if ways.contains_key(&prefix) {
                continue;
            }
            let Some(way) = around(ways, &prefix) else {
                continue;
            };
            let mut way = way.clone();
            let before = way.via.len();
            way.via.retain(|system, _| !without.contains(system));
            if way.via.len() == before {
                continue;
            }
            if way.via.is_empty() {
                found.negative.insert(prefix);
            }
            way.preference = Preference::Negative;
            ways.insert(prefix, way);
        }
    }

    /// What only other nodes at the top have a way to (RFC 9692 6.5.2.3)
    fn find_fallen(
        &self,
        nodes: &Nodes,
        reached: &BTreeMap<u64, Reached>,
        ways: &BTreeMap<IpNet, Way>,
        found: &mut Found,
    ) {
        let everywhere = shortest(self.adjacent(Side::Beside), |from| {
            let Some(node) = nodes.get(Direction::North, from) else {
                return Vec::new();
            };
            let is_top = node.level == self.ztp.level().unwrap_or(LEAF);
            let next = node.neighbors.iter().filter(|(id, n)| {
                let is_usable = n.level < node.level || is_top && n.level == node.level;
                is_usable
                    && (is_top || !node.overload)
                    && nodes.sees(Direction::North, **id, from, node.level)
            });
            next.map(|(id, _)| (*id, 1)).collect()
        });
        for system in everywhere.keys() {
            let node = nodes.get(Direction::North, *system);
            let is_top = node.is_none_or(|node| Some(node.level) == self.ztp.level());
            if is_top || reached.contains_key(system) {
                continue;
            }
            for kind in [kind::PREFIX, kind::EXTERNAL] {
                let lost = self.prefixes(Direction::North, *system, kind);
                let lost = lost.filter(|(p, _)| !ways.contains_key(p) && !is_default(p));
                found.negative.extend(lost.map(|(prefix, _)| *prefix));
            }
        }
    }

    /// Chooses who above should pass on what we say.
    fn elect(&mut self, nodes: &Nodes) {
        let above = self.adjacent(Side::North);
        // Each of them with those that are above it
        let mut parents: Vec<(u64, BTreeSet<u64>)> = above
            .keys()
            .map(|system| {
                let node = nodes.get(Direction::South, *system);
                let up = node.into_iter().flat_map(|node| {
                    let up = node.neighbors.iter();
                    up.filter(|(_, n)| n.level > node.level).map(|(id, _)| *id)
                });
                (*system, up.collect())
            })
            .collect();
        parents.sort_by_key(|(system, up)| std::cmp::Reverse((up.len(), *system)));
        let seed = self.settings.system ^ self.random;
        let words = (0..4u32).map(|n| ((seed >> (16 * n)) as u16).rotate_left(n + 1));
        let number = usize::from(words.fold(0, |all, word| all ^ word));
        // Those that are equally good change places, so that others choose others.
        let mut start = 0;
        while start < parents.len() {
            let most = parents[start].1.len();
            let same = parents[start..].iter();
            let len = same
                .take_while(|(_, up)| most - up.len() <= SIMILARITY)
                .count();
            for n in (1..len).rev() {
                parents.swap(start + n, start + number % n);
            }
            start += len;
        }
        let mut covered: BTreeMap<u64, u32> = BTreeMap::new();
        let mut chosen = BTreeSet::new();
        for (system, up) in &parents {
            let is_needed = |id| covered.get(id).is_none_or(|n| *n < REDUNDANCY);
            // Those without anybody above them may still tell others beside them.
            if up.is_empty() || up.iter().any(is_needed) {
                chosen.insert(*system);
                for id in up {
                    *covered.entry(*id).or_default() += 1;
                }
            }
        }
        let is_on = self.settings.flood_reduction;
        for link in self.links.values_mut() {
            let above = link.up().filter(|p| p.side == Side::North);
            let system = above.map(|p| p.system);
            let is_repeater = system.is_none_or(|id| !is_on || chosen.contains(&id));
            if link.is_repeater != is_repeater {
                link.is_repeater = is_repeater;
                link.greet_soon();
            }
        }
    }

    /// Turns ways into routes.
    fn install(&self, ways: BTreeMap<IpNet, Way>, found: &Found) -> BTreeMap<IpNet, Route> {
        let mut routes = BTreeMap::new();
        let local = self.local();
        for (prefix, way) in ways {
            if local.contains_key(&prefix) {
                continue;
            }
            let mut hops = Vec::new();
            for (system, weight) in &way.via {
                let links = self.links.values();
                let links = links.filter(|l| l.up().is_some_and(|p| p.system == *system));
                let least = links.clone().map(|l| l.cfg.metric).min();
                let links = links.filter(|l| Some(l.cfg.metric) == least);
                let own = links.filter_map(|l| l.hop(prefix.addr().is_ipv6()));
                let own: Vec<_> = own.collect();
                // The links of a neighbor share what it gets.
                let share = weight * 15 / own.len().max(1) as u32;
                hops.extend(own.into_iter().map(|hop| (share.max(1), hop)));
            }
            if hops.is_empty() && !way.via.is_empty() {
                // Nobody has an address for that.
                continue;
            }
            let divisor = hops.iter().fold(0, |a, (b, _)| gcd(a, *b)).max(1);
            let hops = hops.into_iter().map(|(weight, mut hop)| {
                hop.weight = (weight / divisor).clamp(1, 255) as u8;
                hop
            });
            let route = Route {
                metric: way.metric,
                tag: way.tag,
                hops: hops.collect(),
                from: way.from,
            };
            routes.insert(prefix, route);
        }
        if self.drops_the_rest(found) {
            for is_v6 in self.families() {
                let prefix = crate::originate::default_route(is_v6);
                if !self.exports.contains_key(&prefix) {
                    routes.entry(prefix).or_insert(Route {
                        metric: INFINITY,
                        tag: None,
                        hops: Vec::new(),
                        from: self.settings.system,
                    });
                }
            }
        }
        routes
    }
}

fn gcd(a: u32, b: u32) -> u32 {
    if b == 0 { a } else { gcd(b, a % b) }
}
