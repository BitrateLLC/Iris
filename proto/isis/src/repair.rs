//! Backup paths for the time until all routers know about a failure (RFC 5286, RFC 7490,
//! RFC 9855): what [`iris_core::repair`] needs to know, and what becomes of its answers.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use ipnet::IpNet;
use iris_core::Relays;
use iris_core::repair::{self, Adjacent, Graph, Tunnels};
use iris_types::Nexthop;
use tracing::info;

use crate::engine::Engine;
use crate::packet::{BASE, Node, System, UNUSABLE};
use crate::route::{Route, Way};
use crate::spf::{Hop, edges};
use crate::sr::is_v6;

pub type Segment = repair::Segment<System>;

/// What all routes with the same paths have in common: the level, the algorithm and whether it
/// is for IPv6
type Kind = (usize, u8, bool);

/// The backup for each router that is only reachable through one neighbor
pub type Repairs = BTreeMap<(Kind, System, Hop), Way>;

impl repair::Vertex for Node {
    type Router = System;

    fn of(router: System) -> Self {
        Self::router(router)
    }

    fn router(self) -> Option<System> {
        (self.circuit == 0).then_some(self.system)
    }
}

impl Engine {
    fn graph(&self, (number, algorithm, v6): Kind) -> Option<Graph<Node, Hop>> {
        let level = self.levels[number].as_ref()?;
        let topology = if v6 { self.topology_v6() } else { BASE };
        let plan = match algorithm {
            0 => None,
            _ => Some(level.flex.get(&algorithm)?),
        };
        let edges = edges(&level.network, topology, |from, link| match plan {
            Some(plan) => plan.cost(&level.network, from, link),
            None => Some(link.metric),
        });
        let mut adjacent = Vec::new();
        for start in self.starts(number, topology, plan) {
            let name = self.circuits.get(&start.index)?.name.as_str();
            let interface: Arc<str> = name.into();
            for (node, hop) in start.neighbors {
                adjacent.push(Adjacent {
                    router: node.system,
                    hop,
                    interface: interface.clone(),
                    cost: start.metric,
                    link: (start.to, start.metric),
                    is_last_resort: start.metric >= UNUSABLE,
                });
            }
        }
        Some(Graph::new(Node::router(self.system), edges, adjacent))
    }

    /// Finds the backup paths for the routes.
    pub(crate) fn update_backups(&mut self) {
        self.repairs = match self.cfg.fast_reroute {
            true => self.backups(),
            false => Repairs::new(),
        };
        self.request_relays();
    }

    fn backups(&self) -> Repairs {
        let mut wanted: BTreeMap<Kind, BTreeMap<Hop, BTreeSet<Node>>> = BTreeMap::new();
        for (prefix, route) in self.all_routes() {
            let mut ways = route.ways.iter();
            // Others may choose another one of several routers with the same prefix.
            if let (Some((way, origin)), None) = (ways.next(), ways.next())
                && way.segments.is_empty()
                && route.is_only
            {
                let kind = (route.level, route.algorithm, is_v6(prefix));
                let all = wanted.entry(kind).or_default();
                let routers = all.entry(way.hop).or_default();
                routers.insert(Node::router(*origin));
            }
        }
        let mut out = Repairs::new();
        for (kind, hops) in wanted {
            let (number, algorithm, v6) = kind;
            let (Some(graph), Some(level)) = (self.graph(kind), &self.levels[number]) else {
                continue;
            };
            let announced = &level.announced;
            let is_possible = |first, segments: &[Segment]| {
                let mut hop = Nexthop::default();
                announced
                    .apply(algorithm, v6, first, segments, &mut hop)
                    .is_some()
            };
            let can_reach = |hop: &Hop, router| self.relay_label(*hop, router).is_some();
            let tunnels = if announced.has_segments() {
                Tunnels::Segments(&is_possible)
            } else if self.relays.is_empty() {
                Tunnels::None
            } else {
                Tunnels::Router(&can_reach)
            };
            for (hop, routers) in hops {
                for (node, (to, segments)) in graph.backups(&hop, &routers, &tunnels) {
                    let backup = Way { hop: to, segments };
                    out.insert((kind, node.system, hop), backup);
                }
            }
        }
        out
    }

    fn all_routes(&self) -> impl Iterator<Item = (&IpNet, &Route)> {
        let flex = self.flex.values().flatten();
        self.routes.iter().chain(flex)
    }

    /// How many routes there are, and how many of them have more than one way or a backup
    pub fn protected_routes(&self) -> usize {
        let has_backup = self.routes.iter().filter(|(prefix, route)| {
            let mut ways = route.ways.iter();
            let (Some((way, origin)), other) = (ways.next(), ways.next()) else {
                return false;
            };
            let kind = (route.level, route.algorithm, is_v6(prefix));
            other.is_some() || self.repairs.contains_key(&(kind, *origin, way.hop))
        });
        has_backup.count()
    }

    /// Moves the traffic away from neighbors that are gone.
    pub(crate) fn reroute(&mut self) {
        if !self.cfg.fast_reroute {
            return;
        }
        let is_there = |way: &Way| self.system_at(way.hop).is_some();
        let ready = self.repairs.iter().filter(|(_, way)| is_there(way));
        let ready: BTreeMap<_, _> = ready.map(|(k, w)| (*k, w.clone())).collect();
        let ways = self.all_routes().flat_map(|(_, r)| r.ways.keys());
        let gone: BTreeSet<Hop> = ways.filter(|w| !is_there(w)).map(|w| w.hop).collect();
        let mut count = 0;
        let flex = self.flex.values_mut().flat_map(|r| r.iter_mut());
        for (prefix, route) in self.routes.iter_mut().chain(flex) {
            if !route.ways.keys().any(|way| gone.contains(&way.hop)) {
                continue;
            }
            let mut left = route.ways.clone();
            left.retain(|way, _| !gone.contains(&way.hop));
            if left.is_empty() {
                let kind = (route.level, route.algorithm, is_v6(prefix));
                let mut old = route.ways.iter();
                let backup = old.find_map(|(way, origin)| {
                    let backup = ready.get(&(kind, *origin, way.hop))?;
                    Some((backup.clone(), *origin))
                });
                let Some(backup) = backup.filter(|_| route.is_only) else {
                    continue;
                };
                left = [backup].into();
            }
            route.ways = left;
            count += 1;
        }
        if count > 0 {
            info!(protocol = %self.name, routes = count, "using backup paths");
            self.finish_routes();
            self.generation += 1;
        }
    }

    /// The addresses of another router
    fn hosts(&self, router: System) -> impl Iterator<Item = IpAddr> {
        let own = self.routes.iter().filter(move |(prefix, route)| {
            route.from == router
                && prefix.prefix_len() == prefix.max_prefix_len()
                && !route.is_down
                && !route.is_external
        });
        own.map(|(prefix, _)| prefix.addr())
    }

    /// The label of LDP that takes packets to a router, and the address that it is for.
    pub(crate) fn relay_label(&self, hop: Hop, router: System) -> Option<(IpAddr, u32)> {
        let gateways = [false, true].map(|v6| self.next_hop(hop, v6)?.gateway);
        let gateways: Vec<IpAddr> = gateways.into_iter().flatten().collect();
        self.hosts(router).find_map(|host| {
            let mut labels = gateways.iter();
            let label = labels.find_map(|gateway| self.relays.get(&(*gateway, host)));
            Some((host, *label?))
        })
    }

    /// Has LDP ask the routers at the end of backup paths for their labels.
    fn request_relays(&self) {
        let ends = self.repairs.iter().filter_map(|((kind, ..), way)| {
            let level = self.levels[kind.0].as_ref()?;
            match way.segments[..] {
                [Segment::Node(router)] if !level.announced.has_segments() => {
                    Some(self.relay_label(way.hop, router)?.0)
                }
                _ => None,
            }
        });
        self.labels.paths.set_targets(&self.name, ends.collect());
    }

    /// Takes the labels of LDP that lead to other routers.
    pub fn set_relays(&mut self, relays: Arc<Relays>) {
        self.relays = relays;
        self.update_backups();
    }
}
