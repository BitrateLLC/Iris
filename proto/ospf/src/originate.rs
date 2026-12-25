//! The LSAs that this router makes (RFC 2328 12.4, RFC 5340 4.4, RFC 3101).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use ipnet::IpNet;

use crate::db::{DbKey, Scope};
use crate::engine::{Engine, Interface, LinkKind, Neighbor, Role};
use crate::flex::Algorithm;
use crate::lsa::{
    ExternalBody, INFINITY, InterPrefixBody, InterRouterBody, IntraPrefixBody, Kind, Link,
    LinkBody, LinkTo, NetworkBody, NetworkId, PREFIX_LOCAL, PREFIX_NO_UNICAST, ROUTER_BORDER,
    ROUTER_EXTERNAL, ROUTER_TRANSLATES, ROUTER_VIRTUAL, RouterBody,
};
use crate::packet::{LsaKey, OPTION_DC, OPTION_E, Version};
use crate::repair::Repairs;
use crate::spf::{self, BACKBONE, Hop, Input, RouteKind};
use crate::sr;
use crate::{AreaConfig, AreaKind};

/// For links that only traffic to this router itself should use (RFC 6987)
const MAX_LINK_METRIC: u16 = 0xffff;
/// The largest metric that is not infinite
const MAX_METRIC: u32 = INFINITY - 1;

impl Engine {
    /// The areas that have interfaces.
    fn active_areas(&self) -> Vec<(Ipv4Addr, AreaKind)> {
        let used: BTreeSet<Ipv4Addr> = self.interfaces.values().map(|i| i.area).collect();
        let areas = self.cfg.areas.iter().filter(|a| used.contains(&a.id));
        areas.map(|a| (a.id, a.kind)).collect()
    }

    fn config(&self, area: Ipv4Addr) -> &AreaConfig {
        let mut areas = self.cfg.areas.iter();
        areas.find(|a| a.id == area).expect("it is active")
    }

    /// Whether this router connects areas, which only works through the backbone (RFC 3509).
    fn is_border(&self) -> bool {
        let areas = self.active_areas();
        areas.len() > 1 && areas.iter().any(|(id, _)| *id == BACKBONE)
    }

    pub(crate) fn key(&self, scope: Scope, kind: Kind, id: Ipv4Addr) -> DbKey {
        let key = LsaKey {
            kind: kind.number(self.cfg.version),
            id,
            router: self.router,
        };
        (scope, key)
    }

    /// The options in the header of LSAs of version 2.
    fn header_options(&self, area: AreaKind) -> u8 {
        match self.cfg.version {
            Version::V2 => (self.options(area) & OPTION_E | OPTION_DC) as u8,
            _ => 0,
        }
    }

    /// The transit network of an interface, if it is one: some neighbor has to be adjacent, or
    /// the designated router if that is another one.
    fn transit(&self, interface: &Interface) -> Option<NetworkId> {
        if !interface.has_dr() {
            return None;
        }
        let v2 = self.cfg.version == Version::V2;
        let mut adjacent = interface.neighbors.iter().filter(|(_, n)| n.is_adjacent());
        let id = if interface.role == Role::Designated {
            adjacent.next()?;
            interface.index
        } else {
            let (_, dr) = adjacent.find(|(router, n)| match n.address {
                IpAddr::V4(address) if v2 => address == interface.dr,
                _ => **router == interface.dr,
            })?;
            dr.interface_id
        };
        Some(if v2 {
            NetworkId {
                router: Ipv4Addr::UNSPECIFIED,
                id: interface.dr,
            }
        } else {
            NetworkId {
                router: interface.dr,
                id: id.into(),
            }
        })
    }

    /// Our links to other routers and to transit networks.
    pub(crate) fn links(&self, interface: &Interface) -> Vec<(Link, Hop)> {
        let own = match (self.cfg.version, interface.address) {
            (Version::V2, Some(IpAddr::V4(address))) => address.into(),
            _ => interface.index,
        };
        // Without the labels of the neighbors, labeled packets would be lost there (RFC 5443).
        let unlabeled = interface.cfg.ldp_sync && !self.labeled.contains(&*interface.name);
        let avoid = self.cfg.stub_router || interface.cfg.graceful_shutdown || unlabeled;
        let metric = if avoid {
            MAX_LINK_METRIC
        } else {
            interface.cfg.cost
        };
        let link = |to, peer| Link {
            to,
            own,
            peer,
            metric,
        };
        let hop = |gateway| Hop {
            index: interface.index,
            interface: interface.name.clone(),
            gateway,
            segments: Vec::new(),
        };
        if let Some(network) = self.transit(interface) {
            let peer = network.id.into();
            return vec![(link(LinkTo::Network(network), peer), hop(None))];
        }
        if interface.has_dr() || !interface.is_active() {
            return Vec::new();
        }
        let to = match interface.kind {
            LinkKind::Virtual => LinkTo::Virtual,
            _ => LinkTo::Router,
        };
        let adjacent = interface.neighbors.iter().filter(|(_, n)| n.is_adjacent());
        adjacent
            .map(|(router, n)| {
                let mut link = link(to(*router), n.interface_id);
                if self.peer_shuts_down(interface, *router, n) {
                    link.metric = MAX_LINK_METRIC;
                }
                (link, hop(Some(self.next_hop(interface, *router, n))))
            })
            .collect()
    }

    /// The address of a neighbor to send traffic to
    pub(crate) fn next_hop(
        &self,
        interface: &Interface,
        router: Ipv4Addr,
        neighbor: &Neighbor,
    ) -> IpAddr {
        let known = || {
            let own = neighbor.interface_id;
            spf::address_on_link(&self.db, interface.index, router, own)
        };
        match self.cfg.version {
            // As long as that is unknown, the other family has to do.
            Version::V3Ipv4 => known().unwrap_or(neighbor.address),
            _ => neighbor.address,
        }
    }

    fn all_links(&self) -> BTreeMap<Ipv4Addr, Vec<(Link, Hop)>> {
        let mut out: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for interface in self.interfaces.values() {
            let links = self.links(interface);
            out.entry(interface.area).or_default().extend(links);
        }
        out
    }

    /// The networks on our interfaces, except loopback ones.
    fn attached(&self) -> BTreeMap<IpNet, Hop> {
        let interfaces = self.interfaces.values();
        let real = interfaces.filter(|i| i.kind != LinkKind::Loopback);
        real.flat_map(|i| {
            i.networks.iter().map(|net| {
                let hop = Hop {
                    index: i.index,
                    interface: i.name.clone(),
                    gateway: None,
                    segments: Vec::new(),
                };
                (net.trunc(), hop)
            })
        })
        .collect()
    }

    /// The networks that are only reachable through this router, with their metrics.
    fn stub_networks(&self, area: &AreaConfig) -> Vec<(IpNet, u16)> {
        let v2 = self.cfg.version == Version::V2;
        let mut out = Vec::new();
        for interface in self.interfaces.values().filter(|i| i.area == area.id) {
            let transit = self.transit(interface).is_some();
            for net in &interface.networks {
                // The designated router announces those of a transit network.
                if transit && (!v2 || Some(net.addr()) == interface.address) {
                    continue;
                }
                let is_address = match interface.kind {
                    LinkKind::Loopback => true,
                    // The neighbors may not reach all of the network.
                    LinkKind::PointToMultipoint => !v2 || Some(net.addr()) == interface.address,
                    _ => false,
                };
                if is_address {
                    out.push((net.addr().into(), 0));
                } else {
                    out.push((net.trunc(), interface.cfg.cost));
                }
            }
        }
        out.extend(area.networks.iter().map(|(net, cost)| (net.trunc(), *cost)));
        // Those of flexible algorithms are no prefixes for everybody (RFC 9513 5.1).
        let locators = area
            .locators
            .iter()
            .filter(|(_, algorithm)| *algorithm == 0);
        out.extend(locators.map(|(net, _)| ((*net).into(), 0)));
        out.extend(self.address_for_virtual_links(area.id).map(|net| (net, 0)));
        out.sort();
        out.dedup_by_key(|(net, _)| *net);
        out
    }

    fn router_flags(&self, area: &AreaConfig) -> u8 {
        let border = self.is_border();
        let translates = border
            && self
                .active_areas()
                .iter()
                .any(|(_, k)| *k == AreaKind::Nssa);
        let external = self.cfg.exports || translates;
        let mut flags = 0;
        if border {
            flags |= ROUTER_BORDER;
        }
        if external && area.kind != AreaKind::Stub {
            flags |= ROUTER_EXTERNAL;
        }
        if border && area.kind == AreaKind::Nssa && area.always_translate {
            flags |= ROUTER_TRANSLATES;
        }
        if self.has_virtual_link_through(area.id) {
            flags |= ROUTER_VIRTUAL;
        }
        flags
    }

    /// Makes the LSAs that describe this router and its links.
    pub(crate) fn originate_topology(&mut self) {
        for (key, options, body) in self.topology() {
            self.make(key, options, body);
        }
    }

    fn topology(&self) -> Vec<(DbKey, u8, Vec<u8>)> {
        let version = self.cfg.version;
        let v2 = version == Version::V2;
        let mut out = Vec::new();
        for interface in self.interfaces.values().filter(|_| !v2) {
            let address = match version {
                Version::V3Ipv4 => interface.ipv4_address(),
                _ => interface.address,
            };
            let is_real = interface.is_active() && interface.kind != LinkKind::Virtual;
            if let Some(address) = address.filter(|_| is_real) {
                let networks = interface.networks.iter();
                let body = LinkBody {
                    priority: interface.cfg.priority,
                    options: self.options(interface.area_kind),
                    address,
                    prefixes: networks.map(|net| (net.trunc(), 0)).collect(),
                };
                let scope = Scope::Link(interface.index);
                let key = self.key(scope, Kind::Link, interface.index.into());
                out.push((key, 0, body.write()));
            }
        }
        let links = self.all_links();
        for (area, kind) in self.active_areas() {
            let scope = Scope::Area(area);
            let options = self.header_options(kind);
            let config = self.config(area);
            let stubs = self.stub_networks(config);

            let mut body = RouterBody {
                flags: self.router_flags(config),
                options: self.options(kind),
                links: links[&area].iter().map(|(link, _)| *link).collect(),
            };
            let id = if v2 {
                self.router
            } else {
                Ipv4Addr::UNSPECIFIED
            };
            let router_key = self.key(scope, Kind::Router, id);
            for (net, metric) in stubs.iter().filter(|_| v2) {
                if let IpNet::V4(net) = net {
                    body.links.push(Link {
                        to: LinkTo::Stub(*net),
                        own: 0,
                        peer: 0,
                        metric: *metric,
                    });
                }
            }
            out.push((router_key, options, body.write(version)));

            let prefixes: Vec<_> = stubs
                .iter()
                .map(|(net, metric)| {
                    let host = net.prefix_len() == net.max_prefix_len();
                    (*net, if host { PREFIX_LOCAL } else { 0 }, *metric)
                })
                .collect();
            if !prefixes.is_empty() && !v2 {
                let of = router_key.1;
                let key = self.key(scope, Kind::IntraPrefix, Ipv4Addr::UNSPECIFIED);
                out.push((key, 0, IntraPrefixBody { of, prefixes }.write()));
            }
            out.extend(self.extended_topology(config, options, &body));
            out.extend(self.traffic_engineering(config, options));
            for interface in self.interfaces.values().filter(|i| i.area == area) {
                if interface.role == Role::Designated && self.transit(interface).is_some() {
                    self.transit_network(interface, options, &mut out);
                }
            }
        }
        out
    }

    /// The LSAs of a designated router for its network.
    fn transit_network(
        &self,
        interface: &Interface,
        options: u8,
        out: &mut Vec<(DbKey, u8, Vec<u8>)>,
    ) {
        let v2 = self.cfg.version == Version::V2;
        let scope = Scope::Area(interface.area);
        let adjacent = interface.neighbors.iter().filter(|(_, n)| n.is_adjacent());
        let mut routers = vec![self.router];
        routers.extend(adjacent.map(|(router, _)| *router));
        let mut body = NetworkBody {
            prefix: if v2 { interface.own_network() } else { None },
            options: 0,
            routers,
        };
        let id = if v2 {
            interface.dr
        } else {
            interface.index.into()
        };
        let key = self.key(scope, Kind::Network, id);
        if v2 {
            out.push((key, options, body.write()));
            return;
        }
        let mut prefixes = BTreeSet::new();
        for lsa in self.db.of_kind(Scope::Link(interface.index), Kind::Link) {
            if body.routers.contains(&lsa.header.key.router)
                && let Some(link) = LinkBody::read(self.cfg.version, lsa)
            {
                body.options |= link.options;
                let usable = |net: &IpNet, options: u8| {
                    options & (PREFIX_NO_UNICAST | PREFIX_LOCAL) == 0
                        && !matches!(net, IpNet::V6(net) if net.addr().is_unicast_link_local())
                };
                let nets = link.prefixes.iter().filter(|(net, o)| usable(net, *o));
                prefixes.extend(nets.map(|(net, _)| *net));
            }
        }
        out.push((key, 0, body.write()));
        if !prefixes.is_empty() {
            let of = key.1;
            let prefixes = prefixes.into_iter().map(|net| (net, 0, 0)).collect();
            let key = self.key(scope, Kind::IntraPrefix, id);
            out.push((key, 0, IntraPrefixBody { of, prefixes }.write()));
        }
    }

    pub(crate) fn calculate(&mut self) {
        self.tables = self.with_input(spf::compute);
        self.flex = Vec::new();
        for algorithm in self.algorithms() {
            let tables = self.with_input(|input| {
                spf::compute(&Input {
                    areas: &Self::areas_of(input, &algorithm),
                    algorithm: Some(&algorithm),
                    ..*input
                })
            });
            // Locators are the only prefixes of theirs that packets can use without labels.
            for (prefix, route) in &tables.locators {
                let routes = &mut self.tables.routes;
                routes.entry(*prefix).or_insert_with(|| route.clone());
            }
            self.flex.push((algorithm.number, tables));
        }
        self.update_backups();
        self.update_virtual_links();
    }

    /// The areas that have a definition for an algorithm
    fn areas_of(input: &Input<'_>, algorithm: &Algorithm) -> Vec<(Ipv4Addr, AreaKind)> {
        let known = |(area, _): &&(Ipv4Addr, _)| algorithm.areas.contains_key(area);
        input.areas.iter().filter(known).copied().collect()
    }

    /// Finds the backup paths for the routes.
    pub(crate) fn update_backups(&mut self) {
        self.sr.has_sids = !self.srv6_paths().is_empty();
        self.repairs = if self.cfg.fast_reroute && self.restart.is_none() {
            let algorithms = self.algorithms();
            self.with_input(|input| {
                let areas = algorithms.iter().map(|a| Self::areas_of(input, a));
                let areas: Vec<_> = areas.collect();
                let all = algorithms
                    .iter()
                    .zip(&areas)
                    .map(|(algorithm, areas)| Input {
                        areas,
                        algorithm: Some(algorithm),
                        ..*input
                    });
                let all: Vec<_> = all.collect();
                let tables = self.flex.iter().map(|(_, tables)| tables);
                let others = all.iter().zip(tables);
                let main = std::iter::once((input, &self.tables));
                self.backups(&main.chain(others).collect::<Vec<_>>())
            })
        } else {
            Repairs::new()
        };
        self.request_relays();
    }

    fn with_input<T>(&self, f: impl FnOnce(&Input<'_>) -> T) -> T {
        let ends = self.interfaces.values();
        let ends = ends.filter_map(|i| Some((i.index, i.virtual_end?.transit)));
        f(&Input {
            db: &self.db,
            router: self.router,
            areas: &self.active_areas(),
            border: self.is_border(),
            links: &self.all_links(),
            attached: &self.attached(),
            virtual_links: &ends.collect(),
            transit: &self.transit_areas(),
            algorithm: None,
        })
    }

    /// Makes the LSAs that depend on routes, and removes all that are no longer wanted.
    pub(crate) fn originate_derived(&mut self) {
        let mut out = self.topology();
        let mut prefixes = Vec::new();
        self.externals(&mut prefixes);
        let locators = self.cfg.areas.iter().flat_map(|a| &a.locators);
        self.discard = locators.map(|(net, _)| (*net).into()).collect();
        let algorithms = self.algorithms();
        for (area, kind) in self.active_areas() {
            let others = if self.is_border() {
                self.summaries(area, kind, &mut prefixes, &mut out)
            } else {
                BTreeSet::new()
            };
            let own = self.stub_networks(self.config(area));
            let options = self.header_options(kind);
            if self.is_border() && kind == AreaKind::Normal {
                out.extend(self.border_lsas(self.config(area), options, &algorithms));
            }
            let sids = self.prefix_sids(area, &own, &others, &algorithms);
            let sids = sids.into_iter();
            prefixes.extend(
                sids.map(|(net, kind, body)| (Scope::Area(area), kind, net, options, body)),
            );
            let locators = self.locators(self.config(area), &others).into_iter();
            prefixes.extend(
                locators.map(|(net, body)| (Scope::Area(area), Kind::Locator, net, 0, body)),
            );
        }
        let old_ids = std::mem::take(&mut self.ids);
        let mut taken: BTreeMap<_, BTreeSet<Ipv4Addr>> = BTreeMap::new();
        for (scope, ids) in &old_ids {
            taken.insert(*scope, ids.values().copied().collect());
        }
        for (scope, kind, prefix, options, body) in prefixes {
            let pool = (scope, kind.number(self.cfg.version));
            let taken = taken.entry(pool).or_default();
            let old = old_ids.get(&pool).and_then(|ids| ids.get(&prefix));
            let Some(id) = old.copied().or_else(|| match kind {
                Kind::Extension => sr::choose_id(taken),
                _ => choose_id(self.cfg.version, prefix, taken),
            }) else {
                tracing::warn!(%prefix, "no OSPF link state ID left for this prefix");
                continue;
            };
            taken.insert(id);
            self.ids.entry(pool).or_default().insert(prefix, id);
            out.push((self.key(scope, kind, id), options, body));
        }

        let wanted: BTreeSet<DbKey> = out.iter().map(|(key, _, _)| *key).collect();
        let ours = self
            .db
            .map
            .keys()
            .filter(|(_, key)| key.router == self.router);
        let unwanted = ours.filter(|key| !wanted.contains(key));
        for key in unwanted.copied().collect::<Vec<_>>() {
            self.expire(key);
        }
        for (key, options, body) in out {
            self.make(key, options, body);
        }
    }

    /// The routes from outside, as type-5 LSAs and, inside an NSSA, as type-7 LSAs.
    fn externals(&self, out: &mut Vec<PrefixLsa>) {
        let areas = self.active_areas();
        let border = self.is_border();
        let is_normal = areas.iter().any(|(_, kind)| *kind == AreaKind::Normal);
        let options = self.header_options(AreaKind::Normal);
        for (prefix, export) in &self.exports {
            let body = ExternalBody {
                prefix: *prefix,
                metric: export.metric.min(MAX_METRIC),
                type2: export.type2,
                forward: None,
                tag: export.tag,
                propagate: false,
            };
            if is_normal {
                let (options, body) = body.write(self.cfg.version, options);
                out.push((Scope::As, Kind::External, *prefix, options, body));
            }
            for (area, _) in areas.iter().filter(|(_, kind)| *kind == AreaKind::Nssa) {
                let forward = self.forwarding_address(*area);
                let body = ExternalBody {
                    forward,
                    // A border router tells the other areas itself, and nobody can translate an
                    // LSA without a forwarding address.
                    propagate: !border && forward.is_some(),
                    ..body
                };
                let (options, body) =
                    body.write(self.cfg.version, self.header_options(AreaKind::Nssa));
                out.push((Scope::Area(*area), Kind::Nssa, *prefix, options, body));
            }
        }
        if border {
            for (area, _) in areas.iter().filter(|(_, kind)| *kind == AreaKind::Nssa) {
                self.translate(*area, options, out);
            }
        }
    }

    /// One of our addresses in the area.
    pub(crate) fn forwarding_address(&self, area: Ipv4Addr) -> Option<IpAddr> {
        let interfaces = || self.interfaces.values().filter(move |i| i.area == area);
        let loopback = interfaces().filter(|i| i.kind == LinkKind::Loopback);
        let others = interfaces().filter(|i| i.kind != LinkKind::Loopback);
        loopback.chain(others).find_map(|i| match self.cfg.version {
            Version::V2 => i.own_network().map(|net| net.addr().into()),
            _ => i.networks.first().map(IpNet::addr),
        })
    }

    /// Whether this router passes the external routes of an NSSA on (RFC 3101 3.1).
    fn is_translator(&self, area: Ipv4Addr) -> bool {
        let rank = |flags: u8, router: Ipv4Addr| (flags & ROUTER_TRANSLATES != 0, router);
        let own = rank(self.router_flags(self.config(area)), self.router);
        let routers = self.tables.routers.get(&area).into_iter().flatten();
        routers
            .filter(|(router, path)| **router != self.router && path.flags & ROUTER_BORDER != 0)
            .all(|(router, path)| rank(path.flags, *router) < own)
    }

    /// Turns the type-7 LSAs of an NSSA into type-5 LSAs (RFC 3101 3.2).
    fn translate(&self, area: Ipv4Addr, options: u8, out: &mut Vec<PrefixLsa>) {
        if !self.is_translator(area) {
            return;
        }
        let mut best: BTreeMap<IpNet, (_, ExternalBody)> = BTreeMap::new();
        for lsa in self.db.of_kind(Scope::Area(area), Kind::Nssa) {
            let router = lsa.header.key.router;
            let Some(body) = ExternalBody::read(self.cfg.version, lsa) else {
                continue;
            };
            // The route has to be in use, and one from the same NSSA.
            let route = self.tables.routes.get(&body.prefix);
            if router == self.router
                || !body.propagate
                || body.forward.is_none()
                || self.exports.contains_key(&body.prefix)
                || route.is_none_or(|r| r.kind < RouteKind::External1 || r.area != Some(area))
            {
                continue;
            }
            let rank = (body.type2, body.metric, std::cmp::Reverse(router));
            if best.get(&body.prefix).is_none_or(|(old, _)| rank < *old) {
                best.insert(body.prefix, (rank, body));
            }
        }
        for (prefix, (_, mut body)) in best {
            body.propagate = false;
            let (options, body) = body.write(self.cfg.version, options);
            out.push((Scope::As, Kind::External, prefix, options, body));
        }
    }

    /// What a border router tells an area about the others (RFC 2328 12.4.3). Returns the networks
    /// that are announced as they are.
    fn summaries(
        &mut self,
        area: Ipv4Addr,
        kind: AreaKind,
        prefixes: &mut Vec<PrefixLsa>,
        out: &mut Vec<(DbKey, u8, Vec<u8>)>,
    ) -> BTreeSet<IpNet> {
        let scope = Scope::Area(area);
        let options = self.header_options(kind);
        let mut single = BTreeSet::new();
        let config = self.config(area).clone();
        let is_transit = self.transit_areas().contains(&area);
        let mut costs: BTreeMap<IpNet, u32> = BTreeMap::new();
        if config.summary {
            for (prefix, route) in &self.tables.routes {
                let from = route.area.unwrap_or(BACKBONE);
                let through_here = || {
                    let mut hops = route.hops.iter();
                    hops.any(|h| {
                        self.interfaces
                            .get(&h.index)
                            .is_some_and(|i| i.area == area)
                    })
                };
                let usable = match route.kind {
                    RouteKind::Intra => true,
                    RouteKind::Inter => area != BACKBONE,
                    _ => false,
                };
                if !usable || from == area || through_here() {
                    continue;
                }
                if route.algorithm != 0 {
                    // Only the locator LSA says that.
                    single.insert(*prefix);
                    continue;
                }
                let config = self.cfg.areas.iter().find(|a| a.id == from);
                // A transit area has to know the ways in the backbone.
                let config = config.filter(|_| from != BACKBONE || !is_transit);
                let ranges = config.map_or(&[][..], |c| &c.ranges);
                let range = ranges.iter().find(|r| r.prefix.contains(prefix));
                match range.filter(|_| route.kind == RouteKind::Intra) {
                    Some(range) => {
                        if range.advertise {
                            let cost = costs.entry(range.prefix).or_default();
                            *cost = range.cost.unwrap_or((*cost).max(route.cost));
                            self.discard.insert(range.prefix);
                        }
                    }
                    None => {
                        costs.insert(*prefix, route.cost);
                        single.insert(*prefix);
                    }
                }
            }
        }
        let default = match config.network_zero(self.cfg.version) {
            prefix if kind == AreaKind::Stub => Some((prefix, config.default_cost.unwrap_or(1))),
            // Without summaries, the area cannot do without it.
            prefix if kind == AreaKind::Nssa && !config.summary => {
                Some((prefix, config.default_cost.unwrap_or(1)))
            }
            prefix => {
                // With summaries, it must not be preferred over them (RFC 3101 2.7).
                if let Some(metric) = config.default_cost.filter(|_| kind == AreaKind::Nssa) {
                    let body = ExternalBody {
                        prefix,
                        metric,
                        type2: true,
                        forward: None,
                        tag: 0,
                        propagate: false,
                    };
                    let (options, body) = body.write(self.cfg.version, options);
                    prefixes.push((scope, Kind::Nssa, prefix, options, body));
                }
                None
            }
        };
        costs.extend(default);
        for (prefix, metric) in costs {
            if metric < INFINITY {
                let body = InterPrefixBody { prefix, metric }.write(self.cfg.version);
                prefixes.push((scope, Kind::InterPrefix, prefix, options, body));
            }
        }

        if kind != AreaKind::Normal {
            return single;
        }
        let mut routers: BTreeMap<Ipv4Addr, (u32, u32)> = BTreeMap::new();
        let near = self.tables.routers.iter().filter(|(a, _)| **a != area);
        let near = near.flat_map(|(_, routers)| routers);
        let far = self.tables.remote.iter().filter(|_| area != BACKBONE);
        for (router, path) in near.chain(far) {
            // The backbone may be new, with the first virtual link.
            let here = self.tables.routers.get(&area);
            let known = here.is_some_and(|routers| routers.contains_key(router));
            if path.flags & ROUTER_EXTERNAL == 0 || known || path.cost >= INFINITY {
                continue;
            }
            let entry = routers.entry(*router).or_insert((path.cost, path.options));
            entry.0 = entry.0.min(path.cost);
        }
        for (router, (metric, router_options)) in routers {
            let body = InterRouterBody { router, metric };
            let key = self.key(scope, Kind::InterRouter, router);
            out.push((key, options, body.write(self.cfg.version, router_options)));
        }
        single
    }
}

/// The scope, kind, prefix, options and body of an LSA whose ID has to be chosen.
type PrefixLsa = (Scope, Kind, IpNet, u8, Vec<u8>);

/// An unused link state ID. In version 2, it has to be within the prefix, and the address of the
/// network where possible (RFC 2328 E).
fn choose_id(version: Version, prefix: IpNet, taken: &BTreeSet<Ipv4Addr>) -> Option<Ipv4Addr> {
    /// More would take too long.
    const TRIES: u32 = 1000;
    let free = |id: &Ipv4Addr| !taken.contains(id);
    match prefix {
        IpNet::V4(net) if version == Version::V2 => {
            let first = u32::from(net.network());
            let last = u32::from(net.broadcast());
            let rest = (first..=last).take(TRIES as usize).map(Ipv4Addr::from);
            let preferred = [net.network(), net.broadcast()].into_iter();
            preferred.chain(rest).find(free)
        }
        _ => {
            // Usually the one after the last
            let last = taken.last().map_or(0, |id| u32::from(*id));
            let next = last.checked_add(1).map(Ipv4Addr::from);
            next.or_else(|| (1..u32::MAX).map(Ipv4Addr::from).find(free))
        }
    }
}
