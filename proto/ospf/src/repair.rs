//! Backup paths for the time until all routers know about a failure (RFC 5286, RFC 7490,
//! RFC 9855): what [`iris_core::repair`] needs to know, and what becomes of its answers.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use iris_core::repair::{self, Adjacent, Graph, Tunnels};
use tracing::info;

use crate::db::Scope;
use crate::engine::Engine;
use crate::lsa::{Kind, LinkTo, NetworkId, ROUTER_BORDER};
use crate::spf::{Area, BACKBONE, Hop, Hops, Input, Place, RouteKind, Tables, Vertex};

pub(crate) type Segment = repair::Segment<Ipv4Addr>;

/// The backup for each destination of an algorithm that is only reachable through one neighbor
pub(crate) type Repairs = BTreeMap<(u8, Place, Hop), Hop>;

impl repair::Vertex for Vertex {
    type Router = Ipv4Addr;

    fn of(router: Ipv4Addr) -> Self {
        Self::Router(router)
    }

    fn router(self) -> Option<Ipv4Addr> {
        match self {
            Self::Router(id) => Some(id),
            Self::Network(_) => None,
        }
    }
}

fn graph(input: &Input<'_>, id: Ipv4Addr) -> Graph<Vertex, Hop> {
    let plan = input.algorithm.and_then(|a| a.areas.get(&id));
    let area = Area::read(input.db, id, plan);
    let ends = |vertex| {
        let edges = area.edges(vertex).into_iter();
        edges.filter(|(to, ..)| area.takes_part(*to))
    };
    let mut adjacent = Vec::new();
    for (link, hop) in input.links.get(&id).into_iter().flatten() {
        let Some(cost) = area.cost(input.router, link) else {
            continue;
        };
        let new = |router, hop: &Hop, back, vertex| Adjacent {
            router,
            interface: hop.interface.clone(),
            hop: hop.clone(),
            cost: cost + back,
            link: (vertex, cost),
            is_last_resort: link.metric == u16::MAX,
        };
        match link.to {
            LinkTo::Router(router) if area.takes_part(Vertex::Router(router)) => {
                adjacent.push(new(router, hop, 0, Vertex::Router(router)));
            }
            LinkTo::Network(network) => {
                let vertex = Vertex::Network(network);
                for (to, back, end) in ends(vertex) {
                    let Vertex::Router(router) = to else { continue };
                    let gateway = area.address(hop, router, end);
                    if router == input.router || gateway.is_none() {
                        continue;
                    }
                    let hop = Hop {
                        gateway,
                        ..hop.clone()
                    };
                    adjacent.push(new(router, &hop, back, vertex));
                }
            }
            _ => {}
        }
    }
    let routers = area.bodies.keys().map(|id| Vertex::Router(*id));
    let networks = input.db.of_kind(Scope::Area(id), Kind::Network);
    let networks = networks.map(|lsa| NetworkId::of(input.db.version, &lsa.header.key));
    let edges = routers.chain(networks.map(Vertex::Network)).map(|vertex| {
        let edges = ends(vertex).map(|(to, cost, _)| (to, cost));
        (vertex, edges.collect())
    });
    let edges = edges.collect();
    Graph::new(Vertex::Router(input.router), edges, adjacent)
}

/// Adds the backups for the routes through an area.
pub(crate) fn compute(
    input: &Input<'_>,
    tables: &Tables,
    area: Ipv4Addr,
    tunnels: &Tunnels<'_, Ipv4Addr, Hop>,
    out: &mut Repairs,
) {
    // Traffic of the backbone may take a way that is not in its own database.
    if area == BACKBONE && !(input.virtual_links.is_empty() && input.transit.is_empty()) {
        return;
    }
    let number = input.algorithm.map_or(0, |a| a.number);
    let mut wanted: BTreeMap<Hop, BTreeSet<Vertex>> = BTreeMap::new();
    for route in tables.routes.values().chain(tables.locators.values()) {
        let mut hops = route.hops.iter();
        if let (Some(hop), None, Some((through, vertex))) = (hops.next(), hops.next(), route.via)
            && through == area
            && !route.is_attached()
            // The others have their own tables.
            && (number != 0 || route.algorithm == 0)
            && is_predictable(tables, route.kind, (area, vertex))
        {
            wanted.entry(hop.clone()).or_default().insert(vertex);
        }
    }
    if wanted.is_empty() {
        return;
    }
    let graph = graph(input, area);
    for (hop, vertices) in wanted {
        for (vertex, (to, segments)) in graph.backups(&hop, &vertices, tunnels) {
            let backup = Hop { segments, ..to };
            out.insert((number, (area, vertex), hop.clone()), backup);
        }
    }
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
                || route.via.is_some_and(|via| {
                    self.repairs
                        .contains_key(&(route.algorithm, via, hop.clone()))
                })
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
        let main = self.tables.routes.values_mut().map(|r| (r.algorithm, r));
        let others = self.flex.iter_mut();
        let others = others.flat_map(|(n, t)| t.routes.values_mut().map(|r| (*n, r)));
        for (algorithm, route) in main.chain(others) {
            if route.is_attached() || !route.hops.iter().any(&is_gone) {
                continue;
            }
            let left: Hops = route.hops.iter().filter(|h| !is_gone(h)).cloned().collect();
            let hops = if left.is_empty() {
                let hop = route.hops.first().filter(|_| route.hops.len() == 1);
                let backup = hop.zip(route.via).and_then(|(hop, via)| {
                    self.repairs
                        .get(&(algorithm, via, hop.clone()))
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
