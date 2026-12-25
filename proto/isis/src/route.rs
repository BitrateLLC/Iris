//! From paths to routes (RFC 1195, RFC 5302, RFC 7775)

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use iris_types::Nexthop;

use crate::engine::{Engine, nearest};
use crate::originate::SUB_TAG;
use crate::packet::{BASE, MAX_PATH, Node, System};
use crate::repair::Segment;
use crate::spf::{Hop, paths, read};
use crate::sr::{self, Announced};

/// A neighbor, and where packets have to go from there before they can go their usual way
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Way {
    pub hop: Hop,
    /// Only backup paths have any.
    pub segments: Vec<Segment>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    /// 0 for level 1
    pub level: usize,
    /// 0, or the flexible algorithm that found the way
    pub algorithm: u8,
    pub metric: u32,
    /// With the routers that they lead to
    pub ways: BTreeMap<Way, System>,
    /// The same for the routing table
    pub hops: Vec<Nexthop>,
    pub from: System,
    pub is_down: bool,
    pub is_external: bool,
    /// Towards a router that leads to other areas
    pub is_default: bool,
    /// No other router of the level has said anything about the prefix.
    pub is_only: bool,
    pub tag: Option<u32>,
}

impl Route {
    /// The lower, the better.
    fn rank(&self) -> (bool, bool, bool, usize, u32) {
        let is_leaked = self.level == 0 && self.is_down;
        let level = if self.is_down { 0 } else { self.level };
        (self.is_default, is_leaked, self.is_down, level, self.metric)
    }
}

/// Keeps the better one of two routes, or all ways if they are equally good.
fn offer(out: &mut BTreeMap<IpNet, Route>, prefix: IpNet, mut new: Route) {
    if new.ways.is_empty() || new.metric > MAX_PATH {
        return;
    }
    let Some(old) = out.get_mut(&prefix) else {
        out.insert(prefix, new);
        return;
    };
    let is_only = new.level != old.level && old.is_only;
    match new.rank().cmp(&old.rank()) {
        Ordering::Less => {
            new.is_only = new.level != old.level;
            *old = new;
        }
        Ordering::Equal => {
            for (way, origin) in new.ways {
                old.ways.entry(way).or_insert(origin);
            }
            old.is_only = is_only;
        }
        Ordering::Greater => old.is_only = is_only,
    }
}

impl Engine {
    fn topologies(&self) -> BTreeSet<u16> {
        [BASE, self.topology_v6()].into()
    }

    pub(crate) fn run_spf(&mut self, number: usize) {
        let own = Node::router(self.system);
        let Some(level) = &self.levels[number] else {
            return;
        };
        let network = read(&level.db);
        let all = self.topologies().into_iter().map(|topology| {
            let starts = self.starts(number, topology, None);
            let cost = |_, link: &crate::packet::Link| Some(link.metric);
            (topology, paths(&network, own, &starts, topology, cost))
        });
        let all = all.collect();
        let mut flex = BTreeMap::new();
        for (algorithm, definition) in &self.cfg.algorithms {
            let Some(mut plan) = self.plan(&network, *algorithm, definition.as_ref()) else {
                continue;
            };
            let found = self.topologies().into_iter().map(|topology| {
                let starts = self.starts(number, topology, Some(&plan));
                let cost = |from, link: &_| plan.cost(&network, from, link);
                (topology, paths(&network, own, &starts, topology, cost))
            });
            plan.paths = found.collect();
            flex.insert(*algorithm, plan);
        }
        let announced = Announced::read(&network, self.topology_v6());
        if let Some(level) = &mut self.levels[number] {
            level.network = network;
            level.paths = all;
            level.flex = flex;
            level.announced = announced;
        }
    }

    /// The neighbor at a hop, if it is still there
    pub(crate) fn system_at(&self, hop: Hop) -> Option<System> {
        let circuit = self.circuits.get(&hop.index)?;
        Some(circuit.adjacency(hop.mac).next()?.system)
    }

    pub(crate) fn next_hop(&self, hop: Hop, is_v6: bool) -> Option<Nexthop> {
        let circuit = self.circuits.get(&hop.index)?;
        let adjacency = circuit.adjacency(hop.mac).next()?;
        let gateway = match is_v6 {
            true => IpAddr::V6(adjacency.address_v6?),
            false => IpAddr::V4(nearest(circuit, adjacency)?),
        };
        let mut networks = circuit.networks.iter();
        let is_near = is_v6 || networks.any(|net| net.contains(&gateway));
        Some(Nexthop {
            onlink: !is_near,
            ..Nexthop::via_dev(gateway, circuit.name.clone())
        })
    }

    /// The routes by an algorithm, whose next hops come later
    pub(crate) fn collect_routes(&self, algorithm: u8) -> BTreeMap<IpNet, Route> {
        let mut out = BTreeMap::new();
        for (number, level) in self.levels.iter().enumerate() {
            let Some(level) = level else {
                continue;
            };
            let plan = level.flex.get(&algorithm);
            let all = match algorithm {
                0 => &level.paths,
                _ => match plan {
                    Some(plan) => &plan.paths,
                    None => continue,
                },
            };
            for (is_v6, topology) in [(false, BASE), (true, self.topology_v6())] {
                if !(if is_v6 { self.cfg.ipv6 } else { self.cfg.ipv4 }) {
                    continue;
                }
                for (node, path) in all.get(&topology).into_iter().flatten() {
                    let Some(said) = level.network.get(node) else {
                        continue;
                    };
                    if node.circuit != 0 || node.system == self.system {
                        continue;
                    }
                    let hops = path.hops.iter();
                    let hops = hops.filter(|hop| self.next_hop(**hop, is_v6).is_some());
                    let ways = hops.map(|hop| Way {
                        hop: *hop,
                        segments: Vec::new(),
                    });
                    let new = Route {
                        level: number,
                        algorithm,
                        metric: path.cost,
                        ways: ways.map(|way| (way, node.system)).collect(),
                        hops: Vec::new(),
                        from: node.system,
                        is_down: false,
                        is_external: false,
                        is_default: false,
                        is_only: true,
                        tag: None,
                    };
                    for (t, reachable) in &said.reachable {
                        let is_wanted = *t == topology && is_v6 == sr::is_v6(&reachable.prefix);
                        if !is_wanted || reachable.metric > MAX_PATH {
                            continue;
                        }
                        let mut metric = reachable.metric;
                        if let Some(plan) = plan {
                            // Only labels take the paths of flexible algorithms.
                            if !self.has_index(number, reachable.prefix, algorithm) {
                                continue;
                            }
                            let is_other =
                                reachable.is_down || sr::is_from_elsewhere(&reachable.subs);
                            if is_other && plan.definition.prefix_metric {
                                let own = sr::prefix_metric(&reachable.subs, algorithm);
                                let Some(own) = own else { continue };
                                metric = own;
                            }
                        }
                        let tag = reachable.subs.iter().find(|(kind, _)| *kind == SUB_TAG);
                        let tag = tag.and_then(|(_, value)| value.first_chunk());
                        let route = Route {
                            metric: path.cost.saturating_add(metric),
                            is_down: reachable.is_down,
                            is_external: reachable.is_external,
                            tag: tag.map(|bytes| u32::from_be_bytes(*bytes)),
                            ..new.clone()
                        };
                        offer(&mut out, reachable.prefix, route);
                    }
                    if algorithm == 0 && number == 0 && said.is_attached(topology) {
                        let everything = match is_v6 {
                            true => IpNet::V6(Ipv6Net::default()),
                            false => IpNet::V4(Ipv4Net::default()),
                        };
                        if !self.is_attached() {
                            let is_default = true;
                            offer(&mut out, everything, Route { is_default, ..new });
                        }
                    }
                }
            }
        }
        // Our own networks need no routes.
        let own = self.circuits.values().flat_map(|c| &c.networks);
        for prefix in own {
            out.remove(prefix);
        }
        out
    }

    /// The routes to SRv6 locators by an algorithm (RFC 9352 5)
    pub(crate) fn locator_routes(&self, algorithm: u8) -> BTreeMap<IpNet, Route> {
        let mut out = BTreeMap::new();
        let topology = self.topology_v6();
        let levels = self.levels.iter().enumerate();
        for (number, level) in levels.filter_map(|(n, l)| Some((n, l.as_ref()?))) {
            let paths = match algorithm {
                0 => level.paths.get(&topology),
                _ => level
                    .flex
                    .get(&algorithm)
                    .and_then(|p| p.paths.get(&topology)),
            };
            for (node, path) in paths.into_iter().flatten().filter(|_| self.cfg.ipv6) {
                let said = level
                    .network
                    .get(node)
                    .filter(|_| node.system != self.system);
                for (t, locator) in said.into_iter().flat_map(|s| &s.locators) {
                    if (*t, locator.algorithm) != (topology, algorithm) || locator.metric > MAX_PATH
                    {
                        continue;
                    }
                    let hops = path.hops.iter();
                    let hops = hops.filter(|hop| self.next_hop(**hop, true).is_some());
                    let ways = hops.map(|hop| Way {
                        hop: *hop,
                        segments: Vec::new(),
                    });
                    let route = Route {
                        level: number,
                        algorithm,
                        metric: path.cost.saturating_add(locator.metric),
                        ways: ways.map(|way| (way, node.system)).collect(),
                        hops: Vec::new(),
                        from: node.system,
                        is_down: locator.is_down,
                        is_external: false,
                        is_default: false,
                        is_only: true,
                        tag: None,
                    };
                    offer(&mut out, locator.prefix.into(), route);
                }
            }
        }
        for (prefix, _) in &self.cfg.locators {
            out.remove(&IpNet::V6(*prefix));
        }
        out
    }

    /// Calculates all routes from the paths.
    pub(crate) fn update_routes(&mut self) {
        let mut routes = self.collect_routes(0);
        let mut flex = BTreeMap::new();
        let numbers = self.cfg.algorithms.iter().map(|(number, _)| *number);
        for number in numbers {
            let new = self.collect_routes(number);
            flex.insert(number, new);
        }
        // Ordinary routes to the same prefix come first.
        for number in std::iter::once(0).chain(flex.keys().copied()) {
            for (prefix, route) in self.locator_routes(number) {
                routes.entry(prefix).or_insert(route);
            }
        }
        (self.routes, self.flex) = (routes, flex);
        self.update_backups();
        self.finish_routes();
    }

    pub fn routes(&self) -> &BTreeMap<IpNet, Route> {
        &self.routes
    }

    /// The router ID to show for a system: what it has told, or something made from its ID
    pub fn address_of(&self, system: System) -> Ipv4Addr {
        let mut networks = self.levels.iter().flatten().map(|l| &l.network);
        let said = networks.find_map(|n| n.get(&Node::router(system))?.router_id);
        said.unwrap_or_else(|| {
            // Mostly it was made from an address, with 3 digits for each part.
            let digits: String = system.iter().map(|b| format!("{b:02x}")).collect();
            let parts = (0..4).map(|n| digits[n * 3..][..3].parse::<u8>().ok());
            let parts: Option<Vec<u8>> = parts.collect();
            let [_, _, a, b, c, d] = system;
            parts.map_or(Ipv4Addr::new(a, b, c, d), |p| {
                Ipv4Addr::new(p[0], p[1], p[2], p[3])
            })
        })
    }
}
