//! What OSPF knows about the network, for BGP-LS (RFC 9552, for segment routing RFC 9085).
//!
//! It leaves out what routers say that are not reachable: that may be long outdated.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use ipnet::{IpNet, Ipv6Net};
use iris_core::link_state::*;

use crate::db::Scope;
use crate::engine::Engine;
use crate::extended::{link_parts, shuts_down};
use crate::lsa::{
    ExternalBody, INFINITY, InterPrefixBody, InterRouterBody, IntraPrefixBody, Kind, Link, LinkTo,
    NetworkBody, NetworkId, PREFIX_LOCAL, PREFIX_NO_UNICAST, PREFIX_PROPAGATE, ROUTER_BORDER,
    ROUTER_EXTERNAL, RouterBody,
};
use crate::packet::{Lsa, OPTION_R, OPTION_V6, Version};
use crate::spf::router_bodies;
use crate::sr::{self, Announced};
use crate::srv6::{self, Locator};
use crate::te;

/// Route types
const INTRA_AREA: u8 = 1;
const INTER_AREA: u8 = 2;
const EXTERNAL: u8 = 3;
const NSSA: u8 = 5;

struct Topology<'a> {
    engine: &'a Engine,
    instance: u64,
    sr: Announced,
    /// The SRv6 locators in the current area
    locators: BTreeMap<(Ipv4Addr, Ipv6Net), Locator<'a>>,
    objects: BTreeMap<Object, Vec<u8>>,
}

impl Engine {
    pub fn link_state(&self, instance: u64) -> BTreeMap<Object, Vec<u8>> {
        let areas = self.tables.routers.keys().map(|a| Scope::Area(*a));
        let mut topology = Topology {
            engine: self,
            instance,
            sr: Announced::read(&self.db, areas.chain([Scope::As])),
            locators: BTreeMap::new(),
            objects: BTreeMap::new(),
        };
        // Those that announce routes from outside, in any area
        let mut external: BTreeSet<Ipv4Addr> = BTreeSet::new();
        for (area, routers) in &self.tables.routers {
            topology.area(*area, &routers.keys().copied().collect());
            external.extend(routers.keys());
            for lsa in self.db.of_kind(Scope::Area(*area), Kind::InterRouter) {
                if routers.contains_key(&lsa.header.key.router)
                    && let Some(body) = InterRouterBody::read(self.db.version, lsa)
                {
                    external.insert(body.router);
                }
            }
        }
        for lsa in self.db.of_kind(Scope::As, Kind::External) {
            if external.contains(&lsa.header.key.router) {
                topology.external(Scope::As, lsa, EXTERNAL);
            }
        }
        topology.objects
    }
}

/// What to call a transit network
fn network_node(area: Ipv4Addr, router: Ipv4Addr, id: Ipv4Addr) -> Node {
    Node {
        area: Some(area),
        id: [router.octets(), id.octets()].concat(),
    }
}

fn router_node(scope: Scope, router: Ipv4Addr) -> Node {
    Node {
        area: match scope {
            Scope::Area(area) => Some(area),
            _ => None,
        },
        id: router.octets().to_vec(),
    }
}

/// Interfaces without an address have their index in its place.
fn link_address(own: u32) -> Option<Vec<u8>> {
    (own >> 24 != 0).then(|| own.to_be_bytes().to_vec())
}

fn link_ids(own: u32, peer: u32) -> (u16, Vec<u8>) {
    let ids = [own.to_be_bytes(), peer.to_be_bytes()];
    (TLV_LINK_IDS, ids.concat())
}

impl Topology<'_> {
    fn version(&self) -> Version {
        self.engine.db.version
    }

    fn add(&mut self, node: Node, kind: ObjectKind, mut attributes: Tlvs) {
        attributes.sort_by_key(|(kind, _)| *kind);
        let object = Object {
            protocol: match self.version() {
                Version::V2 => PROTOCOL_OSPF_V2,
                _ => PROTOCOL_OSPF_V3,
            },
            instance: self.instance,
            node,
            kind,
        };
        self.objects.insert(object, write_tlvs(&attributes));
    }

    fn prefix(&mut self, node: Node, kind: u8, prefix: IpNet, metric: u32, mut attributes: Tlvs) {
        let mut reachability = vec![prefix.prefix_len()];
        let bytes = usize::from(prefix.prefix_len()).div_ceil(8);
        match prefix.network() {
            IpAddr::V4(ip) => reachability.extend(&ip.octets()[..bytes]),
            IpAddr::V6(ip) => reachability.extend(&ip.octets()[..bytes]),
        }
        let descriptors = vec![
            (TLV_ROUTE_TYPE, vec![kind]),
            (TLV_REACHABILITY, reachability),
        ];
        attributes.push((TLV_PREFIX_METRIC, metric.to_be_bytes().to_vec()));
        if let IpNet::V6(prefix) = prefix
            && let Some(router) = node.id.first_chunk().filter(|_| node.id.len() == 4)
            && let Some(locator) = self.locators.get(&(Ipv4Addr::from(*router), prefix))
        {
            let value = [[0, locator.algorithm, 0, 0], locator.metric.to_be_bytes()].concat();
            attributes.push((TLV_LOCATOR, value));
        }
        let v6 = matches!(prefix, IpNet::V6(_));
        self.add(node, ObjectKind::Prefix { v6, descriptors }, attributes);
    }

    /// The SID that a router has given a prefix.
    fn sid(&self, scope: Scope, router: Ipv4Addr, prefix: IpNet) -> Tlvs {
        let first = (scope, prefix, 0);
        let sids = self.sr.sids.range(first..=(scope, prefix, u8::MAX));
        let sids = sids.filter_map(|((.., algorithm), sids)| {
            let sid = sids.get(&router)?;
            let mut value = vec![sid.flags, *algorithm, 0, 0];
            value.extend(sid.index.to_be_bytes());
            Some((TLV_PREFIX_SID, value))
        });
        sids.collect()
    }

    fn area(&mut self, area: Ipv4Addr, reachable: &BTreeSet<Ipv4Addr>) {
        let engine = self.engine;
        let (db, scope) = (&engine.db, Scope::Area(area));
        let bodies = router_bodies(db, area);
        self.locators = srv6::announced(db, scope);
        self.locators
            .retain(|(router, _), _| reachable.contains(router));
        self.segments(scope);
        let capabilities = srv6::capabilities(db, scope);
        let networks: BTreeMap<NetworkId, (Ipv4Addr, NetworkBody)> = db
            .of_kind(scope, Kind::Network)
            .filter(|lsa| reachable.contains(&lsa.header.key.router))
            .filter_map(|lsa| {
                let id = NetworkId::of(db.version, &lsa.header.key);
                let body = NetworkBody::read(db.version, lsa)?;
                Some((id, (lsa.header.key.router, body)))
            })
            .collect();
        for (router, body) in bodies.iter().filter(|(id, _)| reachable.contains(id)) {
            let node = router_node(scope, *router);
            self.router(&node, *router, body, capabilities.get(router));
            for link in &body.links {
                self.link(
                    area,
                    *router,
                    body,
                    link,
                    |to| {
                        let known = reachable.contains(&to);
                        known.then(|| bodies.get(&to)).flatten()
                    },
                    &networks,
                );
            }
        }
        for (id, (router, body)) in &networks {
            self.network(area, *id, *router, body, &bodies);
        }
        let from_reachable = |lsa: &&Lsa| reachable.contains(&lsa.header.key.router);
        for lsa in db.of_kind(scope, Kind::InterPrefix).filter(from_reachable) {
            let router = lsa.header.key.router;
            if let Some(body) = InterPrefixBody::read(db.version, lsa)
                && body.metric < INFINITY
            {
                let sid = self.sid(scope, router, body.prefix);
                let node = router_node(scope, router);
                self.prefix(node, INTER_AREA, body.prefix, body.metric, sid);
            }
        }
        for lsa in db.of_kind(scope, Kind::Nssa).filter(from_reachable) {
            self.external(scope, lsa, NSSA);
        }
        for lsa in db.of_kind(scope, Kind::IntraPrefix).filter(from_reachable) {
            let Some(body) = IntraPrefixBody::read(db.version, lsa) else {
                continue;
            };
            let node = match Kind::of(db.version, &body.of) {
                Kind::Router => router_node(scope, body.of.router),
                Kind::Network => network_node(area, body.of.router, body.of.id),
                _ => continue,
            };
            for (prefix, options, metric) in body.prefixes {
                let mut flags = prefix_flags(options);
                flags.extend(self.sid(scope, body.of.router, prefix));
                self.prefix(node.clone(), INTRA_AREA, prefix, metric.into(), flags);
            }
        }
    }

    /// SRv6 segments, and their locators for as long as no LSA has these as ordinary prefixes
    fn segments(&mut self, scope: Scope) {
        for ((router, prefix), locator) in srv6::announced(&self.engine.db, scope) {
            if !self.locators.contains_key(&(router, prefix)) {
                continue;
            }
            let node = router_node(scope, router);
            if locator.route_type == srv6::INTRA_AREA {
                for (sid, behavior, structure) in locator.sids(prefix) {
                    let [b0, b1] = behavior.to_be_bytes();
                    let mut attributes = vec![(TLV_BEHAVIOR, vec![b0, b1, 0, 0])];
                    attributes.extend(structure.map(|s| (TLV_SID_STRUCTURE, s.to_vec())));
                    self.add(node.clone(), ObjectKind::Sid(sid), attributes);
                }
            }
            let (kind, metric) = (locator.route_type, locator.metric);
            self.prefix(node, kind, prefix.into(), metric, Vec::new());
        }
    }

    fn router(&mut self, node: &Node, router: Ipv4Addr, body: &RouterBody, srv6: Option<&Vec<u8>>) {
        let v3 = self.version() != Version::V2;
        let flags = [
            (body.flags & ROUTER_EXTERNAL != 0, 0x20),
            (body.flags & ROUTER_BORDER != 0, 0x10),
            (v3 && body.options & OPTION_R != 0, 0x08),
            (v3 && body.options & OPTION_V6 != 0, 0x04),
        ];
        let flags = flags.iter().filter(|(on, _)| *on).map(|(_, bit)| bit).sum();
        let mut attributes = vec![(TLV_NODE_FLAGS, vec![flags])];
        if let Some(blocks) = self.sr.blocks.get(&router) {
            let mut ranges = vec![0, 0];
            for (first, size) in blocks {
                ranges.extend(&size.to_be_bytes()[1..]);
                write_tlv(&mut ranges, TLV_SID_LABEL, &first.to_be_bytes()[1..]);
            }
            attributes.push((TLV_SR_CAPABILITIES, ranges));
            attributes.push((TLV_SR_ALGORITHM, vec![0]));
        }
        if let Some(capabilities) = srv6 {
            attributes.push((TLV_SRV6_CAPABILITIES, capabilities.clone()));
            attributes.push((TLV_SR_ALGORITHM, vec![0]));
        }
        self.add(node.clone(), ObjectKind::Node, attributes);
    }

    /// A link of a router, if the other end has it too.
    #[allow(clippy::too_many_arguments)]
    fn link<'b>(
        &mut self,
        area: Ipv4Addr,
        router: Ipv4Addr,
        body: &RouterBody,
        link: &Link,
        body_of: impl Fn(Ipv4Addr) -> Option<&'b RouterBody>,
        networks: &BTreeMap<NetworkId, (Ipv4Addr, NetworkBody)>,
    ) {
        let Link {
            to, own, metric, ..
        } = *link;
        let scope = Scope::Area(area);
        let node = router_node(scope, router);
        let v2 = self.version() == Version::V2;
        let (remote, descriptors) = match to {
            // Not a link of its own, but a way through others
            LinkTo::Virtual(_) => return,
            LinkTo::Stub(net) => {
                let sid = self.sid(scope, router, net.into());
                self.prefix(node, INTRA_AREA, net.into(), metric.into(), sid);
                return;
            }
            LinkTo::Network(network) => {
                let Some((designated, _)) = networks
                    .get(&network)
                    .filter(|(_, n)| n.routers.contains(&router))
                else {
                    return;
                };
                let descriptor = if v2 {
                    (TLV_INTERFACE_V4, own.to_be_bytes().to_vec())
                } else {
                    link_ids(own, network.id.into())
                };
                let remote = network_node(area, *designated, network.id);
                (remote, vec![descriptor])
            }
            LinkTo::Router(id) => {
                let Some(peer) = body_of(id) else { return };
                let back = peer.links.iter().filter(|l| l.to == LinkTo::Router(router));
                let back: Vec<_> = if v2 {
                    back.collect()
                } else {
                    let peers = body.links.iter().filter(|l| (l.to, l.own) == (to, own));
                    let peers: Vec<u32> = peers.map(|l| l.peer).collect();
                    back.filter(|l| l.peer == own && peers.contains(&l.own))
                        .collect()
                };
                // Version 2 does not say which of several links it is, but the networks do.
                let shared = |other: u32| {
                    body.links.iter().any(|l| {
                        matches!(l.to, LinkTo::Stub(net)
                            if net.contains(&Ipv4Addr::from(own))
                                && net.contains(&Ipv4Addr::from(other)))
                    })
                };
                let other = match back[..] {
                    [] => return,
                    [one] => Some(one.own),
                    _ => back.iter().map(|l| l.own).find(|other| shared(*other)),
                };
                let descriptors = match link_address(own).filter(|_| v2) {
                    Some(address) => {
                        let neighbor = other.and_then(link_address);
                        let neighbor = neighbor.map(|n| (TLV_NEIGHBOR_V4, n));
                        [(TLV_INTERFACE_V4, address)]
                            .into_iter()
                            .chain(neighbor)
                            .collect()
                    }
                    None => vec![link_ids(own, other.unwrap_or(0))],
                };
                (router_node(scope, id), descriptors)
            }
        };
        let mut attributes = vec![(TLV_IGP_METRIC, metric.to_be_bytes().to_vec())];
        let parts = link_parts(&self.engine.db, scope, router, link);
        attributes.extend(sr::link_labels(self.version(), &parts));
        attributes.extend(te::link_state(&self.engine.db, scope, router, link));
        if !v2 {
            for (is_lan, mut value, structure) in
                srv6::link_sids(&self.engine.db, &self.locators, scope, router, link)
            {
                if let Some(lengths) = structure {
                    write_tlv(&mut value, TLV_SID_STRUCTURE, &lengths);
                }
                attributes.push((if is_lan { TLV_LAN_END_X } else { TLV_END_X }, value));
            }
        }
        if shuts_down(&self.engine.db, scope, router, link) {
            attributes.push((TLV_SHUTDOWN, Vec::new()));
        }
        let kind = ObjectKind::Link {
            remote,
            descriptors,
        };
        self.add(node, kind, attributes);
    }

    /// A transit network, its prefix and the links to its routers
    fn network(
        &mut self,
        area: Ipv4Addr,
        id: NetworkId,
        router: Ipv4Addr,
        body: &NetworkBody,
        bodies: &BTreeMap<Ipv4Addr, RouterBody>,
    ) {
        let scope = Scope::Area(area);
        let node = network_node(area, router, id.id);
        let flags = (TLV_NODE_FLAGS, vec![0]);
        self.add(node.clone(), ObjectKind::Node, vec![flags]);
        if let Some(prefix) = body.prefix {
            let sid = self.sid(scope, router, prefix.into());
            self.prefix(node.clone(), INTRA_AREA, prefix.into(), 0, sid);
        }
        for router in &body.routers {
            let links = bodies.get(router).map_or(&[][..], |b| &b.links);
            for link in links.iter().filter(|l| l.to == LinkTo::Network(id)) {
                let descriptor = match self.version() {
                    Version::V2 => (TLV_NEIGHBOR_V4, link.own.to_be_bytes().to_vec()),
                    _ => link_ids(id.id.into(), link.own),
                };
                let kind = ObjectKind::Link {
                    remote: router_node(scope, *router),
                    descriptors: vec![descriptor],
                };
                self.add(node.clone(), kind, vec![(TLV_IGP_METRIC, vec![0, 0])]);
            }
        }
    }

    fn external(&mut self, scope: Scope, lsa: &Lsa, kind: u8) {
        let Some(body) = ExternalBody::read(self.version(), lsa) else {
            return;
        };
        if body.metric >= INFINITY {
            return;
        }
        let router = lsa.header.key.router;
        let mut attributes = self.sid(scope, router, body.prefix);
        if body.tag != 0 {
            attributes.push((TLV_ROUTE_TAG, body.tag.to_be_bytes().to_vec()));
        }
        if body.propagate {
            attributes.extend(prefix_flags(PREFIX_PROPAGATE));
        }
        if let Some(forward) = body.forward {
            let forward = match forward {
                IpAddr::V4(ip) => ip.octets().to_vec(),
                IpAddr::V6(ip) => ip.octets().to_vec(),
            };
            attributes.push((TLV_FORWARDING_ADDRESS, forward));
        }
        let kind = kind + u8::from(body.type2);
        let node = router_node(scope, router);
        self.prefix(node, kind, body.prefix, body.metric, attributes);
    }
}

fn prefix_flags(options: u8) -> Tlvs {
    let flags = [
        (PREFIX_NO_UNICAST, 0x40),
        (PREFIX_LOCAL, 0x20),
        (PREFIX_PROPAGATE, 0x10),
    ];
    let set = flags.iter().filter(|(option, _)| options & option != 0);
    match set.map(|(_, bit)| bit).sum() {
        0 => Vec::new(),
        flags => vec![(TLV_IGP_FLAGS, vec![flags])],
    }
}
