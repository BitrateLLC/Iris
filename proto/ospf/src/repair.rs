//! Backup paths for the time until all routers know about a failure: loop-free alternates
//! (RFC 5286), through a tunnel if there is none (RFC 7490), and with segment routing along the
//! path that the traffic will take in the end (RFC 9855).
//!
//! They are calculated in advance. Once a neighbor is gone, the routes through it use them until
//! the next calculation.

use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::net::Ipv4Addr;
use std::rc::Rc;

use tracing::info;

use crate::engine::Engine;
use crate::lsa::{INFINITY, LinkTo, ROUTER_BORDER};
use crate::spf::{Area, BACKBONE, Hop, Hops, Input, Place, RouteKind, Tables, Vertex};

/// A part of the way that others do not choose by themselves
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Segment {
    /// The shortest path to a router
    Node(Ipv4Addr),
    /// The link from one router to the next
    Link(Ipv4Addr, Ipv4Addr),
}

/// The backup for each destination that is only reachable through one neighbor
pub(crate) type Repairs = BTreeMap<(Place, Hop), Hop>;

/// How packets can be sent another way than the shortest one.
pub(crate) enum Tunnels<'a> {
    None,
    /// To a single router, for unlabeled packets: whether that works for this next hop
    Router(&'a dyn Fn(&Hop, Ipv4Addr) -> bool),
    /// Any path, if there are labels for these segments of an area
    Segments(&'a dyn Fn(Ipv4Addr, Ipv4Addr, &[Segment]) -> bool),
}

type Distances = BTreeMap<Vertex, u32>;

/// Another router that is one hop away
#[derive(Debug, Clone)]
struct Adjacent {
    router: Ipv4Addr,
    hop: Hop,
    cost: u32,
    /// Where the link leads to, and its cost
    link: (Vertex, u32),
}

struct Graph<'a> {
    area: Area<'a>,
    own: Vertex,
    adjacent: Vec<Adjacent>,
    distances: RefCell<BTreeMap<Vertex, Rc<Distances>>>,
}

impl<'a> Graph<'a> {
    fn new(input: &Input<'a>, id: Ipv4Addr) -> Self {
        let area = Area::read(input.db, id, None);
        let mut adjacent = Vec::new();
        for (link, hop) in input.links.get(&id).into_iter().flatten() {
            let cost = u32::from(link.metric);
            match link.to {
                LinkTo::Router(router) => adjacent.push(Adjacent {
                    router,
                    hop: hop.clone(),
                    cost,
                    link: (Vertex::Router(router), cost),
                }),
                LinkTo::Network(network) => {
                    let vertex = Vertex::Network(network);
                    for (to, back, end) in area.edges(vertex) {
                        let Vertex::Router(router) = to else { continue };
                        let gateway = area.address(hop, router, end);
                        if router == input.router || gateway.is_none() {
                            continue;
                        }
                        let hop = Hop {
                            gateway,
                            ..hop.clone()
                        };
                        adjacent.push(Adjacent {
                            router,
                            hop,
                            cost: cost + back,
                            link: (vertex, cost),
                        });
                    }
                }
                LinkTo::Stub(_) | LinkTo::Virtual(_) => {}
            }
        }
        Self {
            area,
            own: Vertex::Router(input.router),
            adjacent,
            distances: RefCell::default(),
        }
    }

    /// The costs of the shortest paths from a vertex, before the failure
    fn from(&self, vertex: Vertex) -> Rc<Distances> {
        let mut all = self.distances.borrow_mut();
        let distances = all.entry(vertex).or_insert_with(|| {
            let tree = self.tree(vertex, |vertex| {
                let edges = self.area.edges(vertex).into_iter();
                edges.map(|(to, cost, _)| (to, cost)).collect()
            });
            Rc::new(tree.into_iter().map(|(v, (cost, _))| (v, cost)).collect())
        });
        Rc::clone(distances)
    }

    /// The costs and the previous vertex on the way from `root`
    fn tree(
        &self,
        root: Vertex,
        edges: impl Fn(Vertex) -> Vec<(Vertex, u32)>,
    ) -> BTreeMap<Vertex, (u32, Vertex)> {
        let mut done = BTreeMap::new();
        let mut open = BinaryHeap::from([Reverse((0, root, root))]);
        while let Some(Reverse((cost, vertex, before))) = open.pop() {
            if done.contains_key(&vertex) {
                continue;
            }
            done.insert(vertex, (cost, before));
            for (to, metric) in edges(vertex) {
                if !done.contains_key(&to) {
                    open.push(Reverse((cost + metric, to, vertex)));
                }
            }
        }
        done
    }
}

/// What the backup path must not touch
struct Failure<'a> {
    graph: &'a Graph<'a>,
    neighbor: &'a Adjacent,
    /// The neighbor itself, and not only the link to it
    node: bool,
}

impl Failure<'_> {
    /// Whether no shortest path from `a` to `b` goes through what failed.
    fn is_safe(&self, a: Vertex, b: Vertex) -> bool {
        let g = self.graph;
        let from_a = g.from(a);
        let Some(&whole) = from_a.get(&b) else {
            return false;
        };
        if a == b {
            return true;
        }
        let (end, cost) = self.neighbor.link;
        let through = |from: Vertex, metric: u32, to: Vertex| {
            let rest = g.from(to).get(&b).copied();
            from_a
                .get(&from)
                .zip(rest)
                .is_some_and(|(x, y)| x + metric + y == whole)
        };
        let node = Vertex::Router(self.neighbor.router);
        let back = g.area.edges(end).into_iter();
        let back = back
            .filter(|(to, ..)| *to == g.own)
            .map(|(_, cost, _)| cost)
            .min();
        !through(g.own, cost, end)
            && !back.is_some_and(|cost| through(end, cost, g.own))
            && !(self.node && node != b && through(node, 0, node))
    }

    fn is_usable(&self, a: &Adjacent) -> bool {
        a.hop.interface != self.neighbor.hop.interface
            && !(self.node && a.router == self.neighbor.router)
    }

    fn usable(&self) -> impl Iterator<Item = &Adjacent> {
        self.graph.adjacent.iter().filter(|a| self.is_usable(a))
    }

    /// Whoever can take the traffic over just like that (RFC 5286)
    fn alternate(&self, to: Vertex) -> Option<Hop> {
        let g = self.graph;
        let cost = |a: &Adjacent| Some(a.cost + g.from(Vertex::Router(a.router)).get(&to)?);
        let safe = self.usable().filter(|a| {
            a.link.1 < INFINITY.min(0xffff) && self.is_safe(Vertex::Router(a.router), to)
        });
        let best = safe.min_by_key(|a| (cost(a), a.hop.clone()))?;
        Some(best.hop.clone())
    }

    /// The shortest paths after the failure
    fn paths(&self) -> BTreeMap<Vertex, (u32, Vertex)> {
        let g = self.graph;
        let failed = Vertex::Router(self.neighbor.router);
        g.tree(g.own, |vertex| {
            if vertex == g.own {
                let all = self.usable().map(|a| (Vertex::Router(a.router), a.cost));
                return all.collect();
            }
            let edges = g.area.edges(vertex).into_iter();
            let edges = edges.filter(|(to, ..)| *to != g.own && !(self.node && *to == failed));
            edges.map(|(to, cost, _)| (to, cost)).collect()
        })
    }

    /// Follows the new shortest path with as few segments as possible (RFC 9855).
    fn segments(
        &self,
        paths: &BTreeMap<Vertex, (u32, Vertex)>,
        to: Vertex,
    ) -> Option<(&Adjacent, Vec<Segment>)> {
        let g = self.graph;
        let mut path = vec![to];
        while let Some((_, before)) = paths.get(path.last()?) {
            if *before == g.own {
                break;
            }
            path.push(*before);
        }
        path.reverse();
        let Vertex::Router(first) = path[0] else {
            return None;
        };
        let cost = paths.get(&path[0])?.0;
        let mut links = self
            .usable()
            .filter(|a| (a.router, a.cost) == (first, cost));
        let first = links.next()?;
        let routers: Vec<Ipv4Addr> = path
            .iter()
            .filter_map(|vertex| match vertex {
                Vertex::Router(id) => Some(*id),
                Vertex::Network(_) => None,
            })
            .collect();
        let mut out = Vec::new();
        let mut at = 0;
        while !self.is_safe(Vertex::Router(routers[at]), to) {
            let here = Vertex::Router(routers[at]);
            let mut far = (at + 1..routers.len()).rev();
            if let Some(next) = far.find(|n| self.is_safe(here, Vertex::Router(routers[*n]))) {
                out.push(Segment::Node(routers[next]));
                at = next;
            } else {
                let next = *routers.get(at + 1)?;
                out.push(Segment::Link(routers[at], next));
                at += 1;
            }
        }
        Some((first, out))
    }

    /// The nearest router that packets reach without help, and that can pass them on to the
    /// neighbor (RFC 7490). It is good for all destinations behind the neighbor.
    fn relay(&self, can_reach: &dyn Fn(&Hop, Ipv4Addr) -> bool) -> Option<Hop> {
        let g = self.graph;
        let end = Vertex::Router(self.neighbor.router);
        let mut best: Option<(u32, Hop)> = None;
        for a in self.usable() {
            for (vertex, cost) in &*g.from(Vertex::Router(a.router)) {
                let Vertex::Router(relay) = *vertex else {
                    continue;
                };
                let cost = a.cost + cost;
                if relay != a.router
                    && *vertex != g.own
                    && best.as_ref().is_none_or(|(old, _)| cost < *old)
                    && self.is_safe(Vertex::Router(a.router), *vertex)
                    && self.is_safe(*vertex, end)
                    && can_reach(&a.hop, relay)
                {
                    let segments = vec![Segment::Node(relay)];
                    let hop = a.hop.clone();
                    best = Some((cost, Hop { segments, ..hop }));
                }
            }
        }
        Some(best?.1)
    }
}

pub(crate) fn compute(input: &Input<'_>, tables: &Tables, tunnels: &Tunnels<'_>) -> Repairs {
    let mut wanted: BTreeMap<(Ipv4Addr, Hop), BTreeSet<Vertex>> = BTreeMap::new();
    for route in tables.routes.values() {
        let mut hops = route.hops.iter();
        if let (Some(hop), None, Some((area, vertex))) = (hops.next(), hops.next(), route.via)
            && !route.is_attached()
            && route.algorithm == 0
            && is_predictable(tables, route.kind, (area, vertex))
        {
            wanted
                .entry((area, hop.clone()))
                .or_default()
                .insert(vertex);
        }
    }
    let mut graphs = BTreeMap::new();
    let mut out = Repairs::new();
    for ((area, hop), vertices) in wanted {
        // Traffic of the backbone may take a way that is not in its own database.
        if area == BACKBONE && !(input.virtual_links.is_empty() && input.transit.is_empty()) {
            continue;
        }
        let graph = &*graphs
            .entry(area)
            .or_insert_with(|| Graph::new(input, area));
        let Some(neighbor) = graph.adjacent.iter().find(|a| a.hop == hop) else {
            continue;
        };
        let failure = |node| Failure {
            graph,
            neighbor,
            node,
        };
        let failures = [failure(true), failure(false)].map(|f| {
            let paths = matches!(tunnels, Tunnels::Segments(_)).then(|| f.paths());
            (f, paths)
        });
        let relay = match tunnels {
            Tunnels::Router(can_reach) => failures[1].0.relay(can_reach),
            _ => None,
        };
        for vertex in vertices {
            let itself = vertex == Vertex::Router(neighbor.router);
            let found = failures.iter().filter(|(f, _)| !(f.node && itself));
            let mut found = found.filter_map(|(failure, paths)| {
                let through = paths.as_ref().and_then(|paths| {
                    let (first, segments) = failure.segments(paths, vertex)?;
                    let is_possible = match tunnels {
                        Tunnels::Segments(f) => f(area, first.router, &segments),
                        _ => false,
                    };
                    let hop = first.hop.clone();
                    is_possible.then_some(Hop { segments, ..hop })
                });
                through.or_else(|| failure.alternate(vertex))
            });
            if let Some(backup) = found.next().or_else(|| relay.clone()) {
                out.insert(((area, vertex), hop.clone()), backup);
            }
        }
    }
    out
}

/// Whether all routers on the way certainly choose the same exit from the area (RFC 5286 6.3).
fn is_predictable(tables: &Tables, kind: RouteKind, (area, vertex): Place) -> bool {
    if kind <= RouteKind::Inter {
        return true;
    }
    // Border routers may have found another way to a boundary router that is one of them.
    let Vertex::Router(router) = vertex else {
        return true;
    };
    let path = tables.routers.get(&area).and_then(|r| r.get(&router));
    path.is_some_and(|p| p.flags & ROUTER_BORDER == 0)
}

impl Engine {
    /// How many routes there are that have a backup
    pub fn protected_routes(&self) -> usize {
        let routes = self.tables.routes.values();
        let has_backup = routes.filter(|route| {
            let mut hops = route.hops.iter();
            let (Some(hop), other) = (hops.next(), hops.next()) else {
                return false;
            };
            other.is_some()
                || route
                    .via
                    .is_some_and(|via| self.repairs.contains_key(&(via, hop.clone())))
        });
        has_backup.filter(|route| !route.is_attached()).count()
    }

    /// Moves the traffic away from next hops that are gone.
    pub(crate) fn reroute(&mut self, is_gone: impl Fn(&Hop) -> bool) {
        if !self.cfg.fast_reroute || self.generation == 0 || self.restart.is_some() {
            return;
        }
        let ready = self
            .repairs
            .values()
            .filter(|h| !is_gone(h) && self.has_labels(h));
        let ready: BTreeSet<Hop> = ready.cloned().collect();
        let mut count = 0;
        for route in self.tables.routes.values_mut() {
            if route.is_attached() || !route.hops.iter().any(&is_gone) {
                continue;
            }
            let left: Hops = route.hops.iter().filter(|h| !is_gone(h)).cloned().collect();
            let hops = if left.is_empty() {
                let hop = route.hops.first().filter(|_| route.hops.len() == 1);
                let backup = hop.zip(route.via).and_then(|(hop, via)| {
                    self.repairs
                        .get(&(via, hop.clone()))
                        .filter(|h| ready.contains(h))
                });
                match backup {
                    Some(backup) => Hops::from([backup.clone()]),
                    None => continue,
                }
            } else {
                left
            };
            route.hops = hops;
            count += 1;
        }
        if count > 0 {
            info!(protocol = %self.name, routes = count, "using backup paths");
            self.label_routes();
            self.generation += 1;
        }
    }
}
