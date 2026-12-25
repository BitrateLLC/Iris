//! From the link state database to routes (RFC 2328 16, RFC 5340 4.8 and RFC 3101 2.5), and the
//! election of designated routers.

use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use ipnet::IpNet;
use iris_types::te::{LinkTe, Metric};

use crate::db::{Db, Scope};
use crate::extended::LinkKey;
use crate::flex::{Algorithm, Plan, all_attributes};
use crate::lsa::{
    ExternalBody, INFINITY, InterPrefixBody, InterRouterBody, IntraPrefixBody, Kind, Link,
    LinkBody, LinkTo, NetworkBody, NetworkId, PREFIX_NO_UNICAST, ROUTER_BORDER, ROUTER_EXTERNAL,
    RouterBody,
};
use crate::packet::{OPTION_R, OPTION_V6, Version};
use crate::repair::Segment;
use crate::{AreaKind, extended, srv6};

pub const BACKBONE: Ipv4Addr = Ipv4Addr::UNSPECIFIED;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hop {
    pub index: u32,
    pub interface: Arc<str>,
    /// `None` if the destination itself is on the link.
    pub gateway: Option<IpAddr>,
    /// Of a backup path: where packets have to go before they can go their usual way
    pub segments: Vec<Segment>,
}

/// An area and the router or network where the way through it ends.
pub(crate) type Place = (Ipv4Addr, Vertex);

pub type Hops = BTreeSet<Hop>;

/// In the order of preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RouteKind {
    Intra,
    Inter,
    External1,
    External2,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub kind: RouteKind,
    /// Of external routes, only those from type-7 LSAs have one.
    pub area: Option<Ipv4Addr>,
    pub cost: u32,
    /// Only for `External2`
    pub cost2: u32,
    pub tag: u32,
    pub hops: Hops,
    /// Who announced it
    pub router: Ipv4Addr,
    /// 0, or the flexible algorithm that found the way to a locator
    pub algorithm: u8,
    pub(crate) via: Option<Place>,
}

impl Route {
    /// The networks that this router is attached to need no route.
    pub fn is_attached(&self) -> bool {
        self.hops.is_empty() || self.hops.iter().any(|h| h.gateway.is_none())
    }
}

/// The way to a router.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Path {
    pub cost: u32,
    pub hops: Hops,
    /// Version 2: one of its addresses, on the network where the way ends
    pub address: Option<IpAddr>,
    /// As in its router LSA
    pub flags: u8,
    pub options: u32,
    pub(crate) via: Option<Place>,
}

#[derive(Debug, Default)]
pub struct Tables {
    /// All reachable routers in each area
    pub routers: BTreeMap<Ipv4Addr, BTreeMap<Ipv4Addr, Path>>,
    /// AS boundary routers that only other border routers know
    pub remote: BTreeMap<Ipv4Addr, Path>,
    pub routes: BTreeMap<IpNet, Route>,
    /// With a flexible algorithm: the ways to SRv6 locators
    pub locators: BTreeMap<IpNet, Route>,
}

pub struct Input<'a> {
    pub db: &'a Db,
    pub router: Ipv4Addr,
    pub areas: &'a [(Ipv4Addr, AreaKind)],
    pub border: bool,
    /// Our own links in each area and where they lead.
    pub links: &'a BTreeMap<Ipv4Addr, Vec<(Link, Hop)>>,
    /// The networks on our interfaces
    pub attached: &'a BTreeMap<IpNet, Hop>,
    /// The indexes of our virtual links with the areas that they go through
    pub virtual_links: &'a BTreeMap<u32, Ipv4Addr>,
    /// All areas that virtual links go through, no matter whose
    pub transit: &'a BTreeSet<Ipv4Addr>,
    /// `areas` are only those that know it.
    pub(crate) algorithm: Option<&'a Algorithm>,
}

/// Networks come first, as the way from them to a router usually costs nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Vertex {
    Network(NetworkId),
    Router(Ipv4Addr),
}

#[derive(Debug, Clone, Default)]
struct Node {
    cost: u32,
    hops: Hops,
    /// Version 2, of a router: its side of the link where the way ends
    end: u32,
}

pub fn compute(input: &Input<'_>) -> Tables {
    let mut tables = Tables::default();
    let mut trees = BTreeMap::new();
    // Virtual links of the backbone lead through the others.
    let mut areas: Vec<_> = input.areas.iter().map(|(area, _)| *area).collect();
    areas.sort_by_key(|area| *area == BACKBONE);
    for area in areas {
        let plan = input.algorithm.and_then(|a| a.areas.get(&area));
        let graph = Area::read(input.db, area, plan);
        let bodies = &graph.bodies;
        let tree = shortest_paths(input, &graph, &tables);
        let routers = tree.iter().filter_map(|(vertex, node)| match vertex {
            Vertex::Router(id) => {
                let body = bodies.get(id);
                let path = Path {
                    cost: node.cost,
                    hops: node.hops.clone(),
                    address: address_of(node.end).filter(|_| input.db.version == Version::V2),
                    flags: body.map_or(0, |b| b.flags),
                    options: body.map_or(0, |b| b.options),
                    via: Some((area, *vertex)),
                };
                Some((*id, path))
            }
            Vertex::Network(_) => None,
        });
        tables.routers.insert(area, routers.collect());
        trees.insert(area, tree);
    }
    for (area, tree) in &trees {
        intra_area(input, *area, tree, &mut tables.routes);
    }
    for &(area, _) in input.areas {
        // Border routers only learn about other areas from the backbone.
        if !input.border || area == BACKBONE {
            inter_area(input, area, &mut tables);
        }
    }
    if input.border && input.algorithm.is_none() {
        for area in input.transit {
            shortcuts(input, *area, &mut tables);
        }
    }
    external(input, &mut tables);
    srv6::add_routes(input, &mut tables);
    tables
}

/// Links without an address have the index of the interface instead.
fn address_of(own: u32) -> Option<IpAddr> {
    let address = Ipv4Addr::from(own);
    (address.octets()[0] != 0).then(|| address.into())
}

/// What the routers of an area say. In version 3, one may have several LSAs.
pub fn router_bodies(db: &Db, area: Ipv4Addr) -> BTreeMap<Ipv4Addr, RouterBody> {
    let mut out: BTreeMap<_, RouterBody> = BTreeMap::new();
    for lsa in db.of_kind(Scope::Area(area), Kind::Router) {
        let Some(body) = RouterBody::read(db.version, lsa) else {
            continue;
        };
        match out.get_mut(&lsa.header.key.router) {
            Some(all) => {
                all.flags |= body.flags;
                all.options |= body.options;
                all.links.extend(body.links);
            }
            None => {
                out.insert(lsa.header.key.router, body);
            }
        }
    }
    out
}

fn network_body(db: &Db, area: Ipv4Addr, id: NetworkId) -> Option<NetworkBody> {
    let mut lsas = db.with_id(Scope::Area(area), Kind::Network, id.id);
    let lsa = lsas.find(|l| db.version == Version::V2 || l.header.key.router == id.router)?;
    NetworkBody::read(db.version, lsa)
}

/// The routers and networks of an area with the links between them
pub(crate) struct Area<'a> {
    db: &'a Db,
    id: Ipv4Addr,
    pub bodies: BTreeMap<Ipv4Addr, RouterBody>,
    /// The metrics from networks to routers, unless they are zero
    from_networks: BTreeMap<(Ipv4Addr, Ipv4Addr), u32>,
    /// With a flexible algorithm: what it is like, and the attributes of the links
    plan: Option<(&'a Plan, BTreeMap<LinkKey, LinkTe>)>,
}

impl<'a> Area<'a> {
    pub fn read(db: &'a Db, id: Ipv4Addr, plan: Option<&'a Plan>) -> Self {
        let mut area = Self {
            db,
            id,
            bodies: router_bodies(db, id),
            from_networks: BTreeMap::new(),
            plan: plan.map(|plan| (plan, all_attributes(db, Scope::Area(id)))),
        };
        let scope = Scope::Area(id);
        let routers = area.bodies.keys().copied();
        area.from_networks = extended::metrics_from_networks(db, scope, routers);
        area
    }

    /// Whether paths can lead through or to a vertex
    pub fn takes_part(&self, vertex: Vertex) -> bool {
        match (vertex, &self.plan) {
            (Vertex::Router(id), Some((plan, _))) => plan.routers.contains(&id),
            _ => true,
        }
    }

    /// What it costs to use a link, if that is possible
    pub fn cost(&self, router: Ipv4Addr, link: &Link) -> Option<u32> {
        let Some((plan, links)) = &self.plan else {
            return Some(link.metric.into());
        };
        let key = extended::link_key(self.db.version, router, link)?;
        let none = LinkTe::default();
        let attributes = links.get(&key).unwrap_or(&none);
        plan.definition.cost(link.metric.into(), attributes)
    }

    fn links_of(&self, id: Ipv4Addr) -> &[Link] {
        self.bodies.get(&id).map_or(&[], |b| &b.links)
    }

    /// RFC 5340 A.2: some routers do not forward IPv6, or only for themselves.
    fn has(&self, id: Ipv4Addr, options: u32) -> bool {
        // The latter does not matter for other families.
        let options = match self.db.version {
            Version::V2 => return true,
            Version::V3 => options,
            Version::V3Ipv4 => options & !OPTION_V6,
        };
        let body = self.bodies.get(&id);
        body.is_some_and(|b| b.options & options == options)
    }

    /// The other end's side of a link, if it agrees that there is one
    fn back(&self, link: &Link, from: Ipv4Addr) -> Option<(Ipv4Addr, u32)> {
        let (to, wanted) = match link.to {
            LinkTo::Router(to) => (to, LinkTo::Router(from)),
            LinkTo::Virtual(to) => (to, LinkTo::Virtual(from)),
            _ => return None,
        };
        let v2 = self.db.version == Version::V2;
        let same = |l: &&Link| l.to == wanted && (v2 || (l.own, l.peer) == (link.peer, link.own));
        self.links_of(to).iter().find(same).map(|l| (to, l.own))
    }

    /// Where a link leads to, and the side of the router there
    fn end(&self, link: &Link, from: Ipv4Addr) -> Option<(Vertex, u32)> {
        match link.to {
            LinkTo::Router(_) | LinkTo::Virtual(_) => {
                let (to, end) = self
                    .back(link, from)
                    .filter(|(to, _)| self.has(*to, OPTION_V6))?;
                Some((Vertex::Router(to), end))
            }
            LinkTo::Network(net) => {
                is_attached(self.db, self.id, net, from).then_some((Vertex::Network(net), 0))
            }
            LinkTo::Stub(_) => None,
        }
    }

    /// Where to go from a vertex: the next one, the cost, and the side of the router there
    pub fn edges(&self, vertex: Vertex) -> Vec<(Vertex, u32, u32)> {
        match vertex {
            Vertex::Router(id) => {
                let links = self.links_of(id).iter();
                let links = links.filter(|_| self.has(id, OPTION_R));
                let ends = links.filter_map(|link| {
                    let (to, end) = self.end(link, id)?;
                    Some((to, self.cost(id, link)?, end))
                });
                ends.collect()
            }
            Vertex::Network(net) => {
                let body = network_body(self.db, self.id, net);
                let routers = body.map_or(Vec::new(), |b| b.routers).into_iter();
                let routers = routers.filter(|id| self.has(*id, OPTION_V6));
                let ends = routers.filter_map(|id| {
                    let mut links = self.links_of(id).iter();
                    let back = links.find(|l| l.to == LinkTo::Network(net))?;
                    let metric = self.from_networks.get(&(id, net.id));
                    let is_igp = |(plan, _): &(&Plan, _)| plan.definition.metric == Metric::Igp;
                    let metric = metric.filter(|_| self.plan.as_ref().is_none_or(is_igp));
                    Some((Vertex::Router(id), metric.copied().unwrap_or(0), back.own))
                });
                ends.collect()
            }
        }
    }

    /// The address of a router on a network that a hop leads to
    pub fn address(&self, hop: &Hop, router: Ipv4Addr, end: u32) -> Option<IpAddr> {
        address_on_link(self.db, hop.index, router, end)
    }
}

fn shortest_paths(input: &Input<'_>, graph: &Area<'_>, tables: &Tables) -> BTreeMap<Vertex, Node> {
    let mut done: BTreeMap<Vertex, Node> = BTreeMap::new();
    let mut seen = BTreeMap::from([(Vertex::Router(input.router), Node::default())]);
    let mut open = BinaryHeap::from([Reverse((0u32, Vertex::Router(input.router)))]);
    while let Some(Reverse((cost, vertex))) = open.pop() {
        if done.contains_key(&vertex) {
            continue;
        }
        let Some(node) = seen.remove(&vertex) else {
            continue;
        };
        // Where to go from here: the vertex, the cost, the way out of this router, and the side of
        // the vertex
        let mut next: Vec<(Vertex, u32, Hops, u32)> = Vec::new();
        if vertex == Vertex::Router(input.router) {
            for (link, hop) in input.links.get(&graph.id).into_iter().flatten() {
                let Some((to, end)) = graph.end(link, input.router) else {
                    continue;
                };
                let mut hops = Hops::from([hop.clone()]);
                if let Some(transit) = input.virtual_links.get(&hop.index)
                    && let Vertex::Router(to) = to
                {
                    let routers = tables.routers.get(transit);
                    let Some(path) = routers.and_then(|r| r.get(&to)) else {
                        continue;
                    };
                    hops = path.hops.clone();
                }
                if let Some(cost) = graph.cost(input.router, link) {
                    next.push((to, cost, hops, end));
                }
            }
        } else {
            for (to, metric, end) in graph.edges(vertex) {
                let hops: Hops = match (vertex, to) {
                    (Vertex::Network(_), Vertex::Router(router)) => {
                        let hops = node.hops.iter().filter_map(|hop| {
                            let gateway = match hop.gateway {
                                Some(gateway) => gateway,
                                None => graph.address(hop, router, end)?,
                            };
                            Some(Hop {
                                gateway: Some(gateway),
                                ..hop.clone()
                            })
                        });
                        hops.collect()
                    }
                    _ => node.hops.clone(),
                };
                if !hops.is_empty() {
                    next.push((to, metric, hops, end));
                }
            }
        }
        done.insert(vertex, node);
        for (to, metric, hops, end) in next {
            if done.contains_key(&to) || !graph.takes_part(to) {
                continue;
            }
            let cost = cost.saturating_add(metric);
            match seen.get_mut(&to) {
                Some(node) if node.cost < cost => {}
                Some(node) if node.cost == cost => node.hops.extend(hops),
                _ => {
                    seen.insert(to, Node { cost, hops, end });
                    open.push(Reverse((cost, to)));
                }
            }
        }
    }
    done
}

fn is_attached(db: &Db, area: Ipv4Addr, net: NetworkId, router: Ipv4Addr) -> bool {
    network_body(db, area, net).is_some_and(|b| b.routers.contains(&router))
}

/// The address of another router on a link that we are attached to, too. `own` is from its link
/// to that network.
pub(crate) fn address_on_link(db: &Db, index: u32, router: Ipv4Addr, own: u32) -> Option<IpAddr> {
    if db.version == Version::V2 {
        return Some(Ipv4Addr::from(own).into());
    }
    let mut lsas = db.with_id(Scope::Link(index), Kind::Link, own.into());
    let lsa = lsas.find(|l| l.header.key.router == router)?;
    Some(LinkBody::read(db.version, lsa)?.address)
}

/// Keeps the better one of two routes, or both next hops if they are equally good.
pub(crate) fn offer(routes: &mut BTreeMap<IpNet, Route>, prefix: IpNet, route: Route) {
    let rank = |r: &Route| (r.kind, r.cost2, r.cost);
    match routes.get_mut(&prefix) {
        Some(old) => match rank(&route).cmp(&rank(old)) {
            Ordering::Less => *old = route,
            Ordering::Equal if !old.is_attached() && !route.is_attached() => {
                old.hops.extend(route.hops);
                old.via = None;
            }
            _ => {}
        },
        None => {
            routes.insert(prefix, route);
        }
    }
}

fn intra_area(
    input: &Input<'_>,
    area: Ipv4Addr,
    tree: &BTreeMap<Vertex, Node>,
    routes: &mut BTreeMap<IpNet, Route>,
) {
    let db = input.db;
    let mut add = |vertex: Vertex, node: &Node, prefix: IpNet, metric: u16, router| {
        let mut hops = node.hops.clone();
        if router == input.router && hops.is_empty() {
            hops.extend(input.attached.get(&prefix).cloned());
        }
        let route = Route {
            kind: RouteKind::Intra,
            area: Some(area),
            cost: node.cost.saturating_add(metric.into()),
            cost2: 0,
            tag: 0,
            hops,
            router,
            algorithm: 0,
            via: Some((area, vertex)),
        };
        offer(routes, prefix, route);
    };
    let scope = Scope::Area(area);
    if db.version == Version::V2 {
        for lsa in db.of_kind(scope, Kind::Router) {
            let router = lsa.header.key.router;
            let vertex = Vertex::Router(router);
            let Some(node) = tree.get(&vertex) else {
                continue;
            };
            let links = RouterBody::read(db.version, lsa).map_or(Vec::new(), |b| b.links);
            for link in links {
                if let LinkTo::Stub(net) = link.to {
                    add(vertex, node, net.into(), link.metric, router);
                }
            }
        }
        for lsa in db.of_kind(scope, Kind::Network) {
            let id = NetworkId::of(db.version, &lsa.header.key);
            let prefix = NetworkBody::read(db.version, lsa).and_then(|b| b.prefix);
            let vertex = Vertex::Network(id);
            if let (Some(node), Some(prefix)) = (tree.get(&vertex), prefix) {
                add(vertex, node, prefix.into(), 0, lsa.header.key.router);
            }
        }
        return;
    }
    for lsa in db.of_kind(scope, Kind::IntraPrefix) {
        let Some(body) = IntraPrefixBody::read(db.version, lsa) else {
            continue;
        };
        let router = body.of.router;
        let vertex = match Kind::of(db.version, &body.of) {
            Kind::Router => Vertex::Router(router),
            Kind::Network => Vertex::Network(NetworkId::of(db.version, &body.of)),
            _ => continue,
        };
        if router != lsa.header.key.router {
            continue;
        }
        if let Some(node) = tree.get(&vertex) {
            for (net, options, metric) in body.prefixes {
                if options & PREFIX_NO_UNICAST == 0 {
                    add(vertex, node, net, metric, router);
                }
            }
        }
    }
}

fn inter_area(input: &Input<'_>, area: Ipv4Addr, tables: &mut Tables) {
    let db = input.db;
    let scope = Scope::Area(area);
    let way = |routers: &BTreeMap<Ipv4Addr, Path>, router: Ipv4Addr| {
        let path = routers.get(&router)?;
        (router != input.router && path.flags & ROUTER_BORDER != 0).then(|| path.clone())
    };
    for lsa in db.of_kind(scope, Kind::InterPrefix) {
        let router = lsa.header.key.router;
        let (Some(path), Some(body)) = (
            way(&tables.routers[&area], router),
            InterPrefixBody::read(db.version, lsa),
        ) else {
            continue;
        };
        let usual = (false, body.metric);
        let metric = match input.algorithm {
            Some(a) => a.metric(area, scope, router, body.prefix, usual),
            None => Some(usual),
        };
        if let Some((_, metric)) = metric
            && body.metric < INFINITY
        {
            let route = Route {
                kind: RouteKind::Inter,
                area: Some(area),
                cost: path.cost.saturating_add(metric),
                cost2: 0,
                tag: 0,
                hops: path.hops,
                router,
                algorithm: 0,
                via: path.via,
            };
            offer(&mut tables.routes, body.prefix, route);
        }
    }
    let bodies: Vec<(Ipv4Addr, InterRouterBody)> = match input.algorithm {
        Some(algorithm) if algorithm.uses_metrics(area) => {
            let all = algorithm.borders.iter().filter(|((a, ..), _)| *a == area);
            all.map(|((_, border, router), metric)| {
                let (router, metric) = (*router, *metric);
                (*border, InterRouterBody { router, metric })
            })
            .collect()
        }
        _ => {
            let all = db.of_kind(scope, Kind::InterRouter);
            all.filter_map(|lsa| {
                let body = InterRouterBody::read(db.version, lsa)?;
                Some((lsa.header.key.router, body))
            })
            .collect()
        }
    };
    for (border, body) in bodies {
        let Some(mut path) = way(&tables.routers[&area], border) else {
            continue;
        };
        if body.metric >= INFINITY || body.router == input.router {
            continue;
        }
        path.cost = path.cost.saturating_add(body.metric);
        path.flags = ROUTER_EXTERNAL;
        path.options = 0;
        match tables.remote.get_mut(&body.router) {
            Some(old) if old.cost < path.cost => {}
            Some(old) if old.cost == path.cost => {
                old.hops.extend(path.hops);
                old.via = None;
            }
            _ => {
                tables.remote.insert(body.router, path);
            }
        }
    }
}

/// Traffic for the backbone that goes through a transit area does not have to pass the end of the
/// virtual link: the routers in the area may know a better way (RFC 2328 16.3).
fn shortcuts(input: &Input<'_>, area: Ipv4Addr, tables: &mut Tables) {
    let db = input.db;
    let scope = Scope::Area(area);
    let Some(borders) = tables.routers.get(&area).cloned() else {
        return;
    };
    let way = |router: Ipv4Addr, metric: u32| {
        let path = borders.get(&router).filter(|_| router != input.router)?;
        let is_usable = path.flags & ROUTER_BORDER != 0 && metric < INFINITY;
        is_usable.then(|| (path.cost + metric, path.hops.clone()))
    };
    let improve = |cost: &mut u32, hops: &mut Hops, via: &mut Option<Place>, new: (u32, Hops)| {
        match new.0.cmp(cost) {
            Ordering::Less => (*cost, *hops) = new,
            Ordering::Equal => hops.extend(new.1),
            Ordering::Greater => return,
        }
        *via = None;
    };
    for lsa in db.of_kind(scope, Kind::InterPrefix) {
        if let Some(body) = InterPrefixBody::read(db.version, lsa)
            && let Some(new) = way(lsa.header.key.router, body.metric)
            && let Some(route) = tables.routes.get_mut(&body.prefix)
            && route.area == Some(BACKBONE)
            && !route.is_attached()
        {
            improve(&mut route.cost, &mut route.hops, &mut route.via, new);
        }
    }
    for lsa in db.of_kind(scope, Kind::InterRouter) {
        if let Some(body) = InterRouterBody::read(db.version, lsa)
            && let Some(new) = way(lsa.header.key.router, body.metric)
        {
            let near = tables.routers.get_mut(&BACKBONE);
            let near = near.and_then(|routers| routers.get_mut(&body.router));
            let far = tables.remote.get_mut(&body.router);
            for path in near.into_iter().chain(far) {
                improve(&mut path.cost, &mut path.hops, &mut path.via, new.clone());
            }
        }
    }
}

/// An external route and what it has to be compared by.
struct Candidate {
    route: Route,
    /// Paths through areas other than the backbone are better (RFC 2328 16.4.1).
    by_backbone: bool,
    /// RFC 3101 2.5 (6) (e): type 7 to be translated, type 5, other type 7
    source: u8,
}

impl Candidate {
    fn rank(&self) -> impl Ord + use<> {
        let r = &self.route;
        (r.kind, r.cost2, self.by_backbone, r.cost, self.source)
    }
}

fn external(input: &Input<'_>, tables: &mut Tables) {
    let version = input.db.version;
    let mut best: BTreeMap<IpNet, Candidate> = BTreeMap::new();
    let nssas = input.areas.iter().filter(|(_, k)| *k == AreaKind::Nssa);
    let sources = std::iter::once((Scope::As, Kind::External, None))
        .chain(nssas.map(|(id, _)| (Scope::Area(*id), Kind::Nssa, Some(*id))));
    for (scope, kind, nssa) in sources {
        for lsa in input.db.of_kind(scope, kind) {
            let router = lsa.header.key.router;
            let Some(body) = ExternalBody::read(version, lsa) else {
                continue;
            };
            // Border routers do not use each other's default routes for the NSSA.
            let foreign_default =
                nssa.is_some() && input.border && !body.propagate && body.prefix.prefix_len() == 0;
            if router == input.router || body.metric >= INFINITY || foreign_default {
                continue;
            }
            let Some((path, by_backbone)) = way_to_router(tables, router, nssa) else {
                continue;
            };
            let (cost, hops, by_backbone, via) = match body.forward {
                None => (path.cost, path.hops.clone(), by_backbone, path.via),
                Some(address) => match way_to_address(tables, address, nssa) {
                    Some(way) => way,
                    None => continue,
                },
            };
            let usual = (body.type2, body.metric);
            let metric = match (input.algorithm, via) {
                (Some(algorithm), Some((area, _))) => {
                    algorithm.metric(area, scope, router, body.prefix, usual)
                }
                _ => Some(usual),
            };
            let Some((type2, metric)) = metric else {
                continue;
            };
            let candidate = Candidate {
                route: Route {
                    kind: if type2 {
                        RouteKind::External2
                    } else {
                        RouteKind::External1
                    },
                    area: nssa,
                    cost: cost.saturating_add(if type2 { 0 } else { metric }),
                    cost2: if type2 { metric } else { 0 },
                    tag: body.tag,
                    hops,
                    router,
                    algorithm: 0,
                    via,
                },
                by_backbone,
                source: match nssa {
                    Some(_) if body.propagate && body.forward.is_some() => 0,
                    None => 1,
                    Some(_) => 2,
                },
            };
            match best.get_mut(&body.prefix) {
                Some(old) => match candidate.rank().cmp(&old.rank()) {
                    Ordering::Less => *old = candidate,
                    Ordering::Equal => {
                        old.route.hops.extend(candidate.route.hops);
                        old.route.via = None;
                    }
                    Ordering::Greater => {}
                },
                None => {
                    best.insert(body.prefix, candidate);
                }
            }
        }
    }
    for (prefix, candidate) in best {
        tables.routes.entry(prefix).or_insert(candidate.route);
    }
}

/// The best path to an AS boundary router, in `nssa` if that is given.
pub(crate) fn way_to_router(
    tables: &Tables,
    router: Ipv4Addr,
    nssa: Option<Ipv4Addr>,
) -> Option<(&Path, bool)> {
    let areas = tables.routers.iter();
    let areas = areas.filter(|(area, _)| nssa.is_none_or(|n| n == **area));
    areas
        .filter_map(|(area, routers)| Some((routers.get(&router)?, *area == BACKBONE)))
        .filter(|(path, _)| path.flags & ROUTER_EXTERNAL != 0)
        .min_by_key(|(path, by_backbone)| (*by_backbone, path.cost))
        .or_else(|| Some((tables.remote.get(&router).filter(|_| nssa.is_none())?, true)))
}

/// The way to the forwarding address of an external route.
fn way_to_address(
    tables: &Tables,
    address: IpAddr,
    nssa: Option<Ipv4Addr>,
) -> Option<(u32, Hops, bool, Option<Place>)> {
    let bits = if address.is_ipv4() { 32 } else { 128 };
    let route = (0..=bits).rev().find_map(|len| {
        let net = IpNet::new(address, len).ok()?.trunc();
        tables.routes.get(&net)
    })?;
    let usable = match nssa {
        Some(area) => route.kind == RouteKind::Intra && route.area == Some(area),
        None => route.kind <= RouteKind::Inter,
    };
    if !usable || route.hops.is_empty() {
        return None;
    }
    let hops = route.hops.iter().map(|hop| Hop {
        gateway: hop.gateway.or(Some(address)),
        ..hop.clone()
    });
    let by_backbone = route.kind == RouteKind::Inter || route.area == Some(BACKBONE);
    Some((route.cost, hops.collect(), by_backbone, route.via))
}

/// A router on a broadcast network that may become its designated router. `name` is what the
/// fields of Hellos call it: its address in version 2, its router ID in version 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Contender {
    pub router: Ipv4Addr,
    pub name: Ipv4Addr,
    pub priority: u8,
    /// What it says that the designated router and its backup are.
    pub dr: Ipv4Addr,
    pub bdr: Ipv4Addr,
}

/// Elects the designated router and its backup (RFC 2328 9.4). Those who have the role keep it.
/// The first contender is this router itself.
pub fn elect(mut contenders: Vec<Contender>) -> (Option<Contender>, Option<Contender>) {
    let once = |contenders: &[Contender]| {
        let eligible = || contenders.iter().copied().filter(|c| c.priority > 0);
        let best = |among: &mut dyn Iterator<Item = Contender>| {
            among.max_by_key(|c| (c.priority, c.router))
        };
        let others = || eligible().filter(|c| c.dr != c.name);
        let bdr = best(&mut others().filter(|c| c.bdr == c.name)).or_else(|| best(&mut others()));
        let dr = best(&mut eligible().filter(|c| c.dr == c.name)).or(bdr);
        (dr, bdr)
    };
    let name = |c: Option<Contender>| c.map_or(Ipv4Addr::UNSPECIFIED, |c| c.name);
    let (dr, bdr) = once(&contenders);
    let own = &mut contenders[0];
    let before = (own.dr == own.name, own.bdr == own.name);
    (own.dr, own.bdr) = (name(dr), name(bdr));
    if before == (own.dr == own.name, own.bdr == own.name) {
        return (dr, bdr);
    }
    // Only for this router: what the others think of theirs is up to them.
    once(&contenders)
}
