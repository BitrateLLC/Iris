//! Whole networks of engines, with a clock that runs as fast as they can work.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ipnet::IpNet;
use iris_auth::{MacAlgorithm, OspfAuth};
use iris_types::csid::SidStructure;
use iris_types::te::{AlgorithmDefinition, LastHop, LinkTe, Metric, PrefixSid};
use iris_types::{BfdTimers, InterfaceInfo, NetAddr, Nexthop, Sid, SidAction, SpfDelay};

use crate::db::Scope;
use crate::engine::{Destination, Engine, Export, Output, State};
use crate::lsa::Kind;
use crate::packet::{INITIAL_SEQ, Lsa, LsaKey, Version};
use crate::spf::{self, Contender, Route, RouteKind};
use crate::{
    AreaConfig, AreaKind, InterfaceConfig, NetworkType, Range, SegmentRouting, Settings,
    VirtualLinkConfig,
};

use AreaKind::{Normal, Nssa, Stub};
use LinkType::{Broadcast, PointToPoint};
use Version::{V2, V3, V3Ipv4};

const STEP: Duration = Duration::from_millis(100);

struct Node {
    engine: Engine,
    settings: Settings,
    infos: Vec<InterfaceInfo>,
    dr_groups: BTreeSet<u32>,
    /// The neighbors that BFD is to look after
    watched: BTreeSet<IpAddr>,
    alive: bool,
}

struct Sim {
    version: Version,
    now: Instant,
    steps: u32,
    nodes: Vec<Node>,
    /// The nodes and interface indexes on each link
    links: Vec<Vec<(usize, u32)>>,
    /// Lose every n-th packet.
    lose: Option<u32>,
    packets: u32,
}

fn area(n: u8) -> Ipv4Addr {
    Ipv4Addr::new(0, 0, 0, n)
}

fn router(node: usize) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, node as u8 + 1)
}

fn interface(name: String) -> InterfaceConfig {
    InterfaceConfig {
        name,
        network_type: None,
        neighbors: Vec::new(),
        multi_area: false,
        cost: 10,
        hello_interval: 10,
        dead_interval: 40,
        priority: 1,
        passive: false,
        bfd: None,
        bfd_strict: false,
        graceful_shutdown: false,
        ldp_sync: false,
        auth: OspfAuth::None,
        instance: 0,
        te: LinkTe::default(),
    }
}

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}

fn with_host_bits(net: IpNet) -> NetAddr {
    match net {
        IpNet::V4(net) => NetAddr::V4(net),
        IpNet::V6(net) => NetAddr::V6(net),
    }
}

impl Sim {
    /// The interfaces of area 1 are called `a1-` and so on.
    fn new(version: Version, nodes: usize, areas: &[(u8, AreaKind)]) -> Self {
        let now = Instant::now();
        let areas = areas.iter().map(|&(n, kind)| AreaConfig {
            kind,
            interfaces: vec![interface(format!("a{n}-*"))],
            ..AreaConfig::new(area(n))
        });
        let settings = Settings {
            version,
            areas: areas.collect(),
            stub_router: false,
            exports: false,
            segment_routing: None,
            algorithms: Vec::new(),
            traffic_engineering: None,
            spf_delay: SpfDelay::default(),
            fast_reroute: false,
        };
        let nodes = (0..nodes).map(|n| Node {
            engine: Engine::new(settings.clone(), router(n), now),
            settings: settings.clone(),
            infos: Vec::new(),
            dr_groups: BTreeSet::new(),
            watched: BTreeSet::new(),
            alive: true,
        });
        Self {
            version,
            now,
            steps: 0,
            nodes: nodes.collect(),
            links: Vec::new(),
            lose: None,
            packets: 0,
        }
    }

    fn configure(&mut self, node: usize, change: impl FnOnce(&mut Settings)) {
        change(&mut self.nodes[node].settings);
        self.restart(node);
    }

    fn restart(&mut self, node: usize) {
        let n = &mut self.nodes[node];
        // A real start takes place at a later second than the one before.
        let seq = n.engine.seq + (1 << 32);
        let floor = n.engine.plain_seq();
        n.engine = Engine::new(n.settings.clone(), router(node), self.now);
        n.engine.seq = seq;
        n.engine.plain_seq_floor = floor;
        n.engine.set_interfaces(&n.infos, self.now);
        n.dr_groups.clear();
        n.alive = true;
    }

    fn add_interface(&mut self, node: usize, name: String, addrs: &[String], kind: LinkType) {
        let n = &mut self.nodes[node];
        n.infos.push(InterfaceInfo {
            index: n.infos.len() as u32 + 1,
            name,
            up: true,
            mtu: 1500,
            carrier: true,
            addrs: addrs.iter().map(|a| with_host_bits(net(a))).collect(),
            point_to_point: kind == LinkType::PointToPoint,
            loopback: kind == LinkType::Loopback,
            ..InterfaceInfo::default()
        });
        n.engine.set_interfaces(&n.infos, self.now);
    }

    /// Link 3 has 10.0.3.0/24 or 2001:db8:3::/64, and node 0 has the address 1 there.
    fn link(&mut self, area: u8, kind: LinkType, nodes: &[usize]) {
        let id = self.links.len();
        let mut ends = Vec::new();
        for &node in nodes {
            let host = node + 1;
            let addrs = match self.version {
                V2 => vec![format!("10.0.{id}.{host}/24")],
                V3Ipv4 => vec![
                    format!("fe80::{id}:{host}/64"),
                    format!("10.0.{id}.{host}/24"),
                ],
                V3 => vec![
                    format!("fe80::{id}:{host}/64"),
                    format!("2001:db8:{id}::{host}/64"),
                ],
            };
            self.add_interface(node, format!("a{area}-{id}"), &addrs, kind);
            ends.push((node, self.nodes[node].infos.len() as u32));
        }
        self.links.push(ends);
    }

    fn loopback(&mut self, area: u8, node: usize, address: &str) {
        self.add_interface(
            node,
            format!("a{area}-lo"),
            &[address.into()],
            LinkType::Loopback,
        );
    }

    fn address(&self, node: usize, index: u32) -> IpAddr {
        let addr = self.nodes[node].infos[index as usize - 1].addrs[0];
        IpNet::from(addr).addr()
    }

    fn run(&mut self, secs: u32) {
        for _ in 0..secs * 10 {
            self.now += STEP;
            self.steps += 1;
            for node in 0..self.nodes.len() {
                let n = &mut self.nodes[node];
                if !n.alive {
                    continue;
                }
                if self.steps % 10 == node as u32 % 10 {
                    n.engine.tick(self.now);
                }
                for output in n.engine.poll(self.now) {
                    self.deliver(node, output);
                }
            }
        }
    }

    fn deliver(&mut self, from: usize, output: Output) {
        let (index, to, packet) = match output {
            Output::Send { index, to, packet } => (index, to, packet),
            Output::DrGroup { index, join } => {
                let groups = &mut self.nodes[from].dr_groups;
                if join {
                    groups.insert(index);
                } else {
                    groups.remove(&index);
                }
                return;
            }
            Output::Watch(peer, _) => {
                self.nodes[from].watched.insert(peer);
                return;
            }
        };
        assert!(packet.len() <= 1480, "{} bytes", packet.len());
        self.packets += 1;
        if self.lose.is_some_and(|n| self.packets.is_multiple_of(n)) {
            return;
        }
        // Such as a virtual link that has just ended
        let Some(interface) = self.nodes[from].engine.interfaces.get(&index) else {
            return;
        };
        if let Destination::Address(to) = to
            && interface.virtual_end.is_some()
        {
            let source = interface.address.unwrap();
            for node in self.nodes.iter_mut().filter(|n| n.alive) {
                let is_here =
                    |i: &InterfaceInfo| i.addrs.iter().any(|a| IpNet::from(*a).addr() == to);
                if node.infos.iter().any(is_here) {
                    let interfaces = node.engine.interfaces.values();
                    let virtual_ones = interfaces.filter(|i| i.virtual_end.is_some());
                    for index in virtual_ones.map(|i| i.index).collect::<Vec<_>>() {
                        node.engine.receive(index, source, &packet, self.now);
                    }
                }
            }
            return;
        }
        let source = self.address(from, index);
        let Some(ends) = self.links.iter().find(|l| l.contains(&(from, index))) else {
            return;
        };
        for (node, index) in ends.clone() {
            let wanted = match to {
                Destination::AllRouters => true,
                Destination::DrRouters => self.nodes[node].dr_groups.contains(&index),
                Destination::Address(address) => address == self.address(node, index),
            };
            if node != from && wanted && self.nodes[node].alive {
                let engine = &mut self.nodes[node].engine;
                engine.receive(index, source, &packet, self.now);
            }
        }
    }

    fn route(&self, node: usize, prefix: &str) -> Option<&Route> {
        self.nodes[node].engine.tables().routes.get(&net(prefix))
    }

    /// The kind, the costs and the gateways of a route.
    fn way(&self, node: usize, prefix: &str) -> Option<(RouteKind, u32, u32, Vec<String>)> {
        let route = self.route(node, prefix)?;
        let gateways = route
            .hops
            .iter()
            .filter_map(|h| Some(h.gateway?.to_string()));
        Some((route.kind, route.cost, route.cost2, gateways.collect()))
    }

    #[track_caller]
    fn assert_way(&self, node: usize, prefix: &str, kind: RouteKind, cost: u32, gateways: &[&str]) {
        let way = self.way(node, prefix);
        let gateways = gateways.iter().map(|g| g.to_string()).collect();
        assert_eq!(way, Some((kind, cost, 0, gateways)), "{prefix} at {node}");
    }

    fn state(&self, node: usize, index: u32, neighbor: usize) -> Option<State> {
        let interface = &self.nodes[node].engine.interfaces[&index];
        Some(interface.neighbors.get(&router(neighbor))?.state)
    }

    fn lsas(&self, node: usize, scope: Scope, kind: Kind) -> Vec<&Lsa> {
        self.nodes[node].engine.db.of_kind(scope, kind).collect()
    }

    /// All routers of an area have to agree on what is in the database.
    fn assert_same_databases(&self, scope: Scope, nodes: &[usize]) {
        let content = |node: usize| {
            let map = &self.nodes[node].engine.db.map;
            let entries = map.iter().filter(|((s, _), _)| *s == scope);
            entries
                .map(|((_, key), e)| (*key, e.lsa.header.seq, e.lsa.body.clone()))
                .collect::<Vec<(LsaKey, _, _)>>()
        };
        for pair in nodes.windows(2) {
            assert_eq!(content(pair[0]), content(pair[1]), "{pair:?}");
        }
    }

    fn export(&mut self, node: usize, prefix: &str, metric: u32) {
        let export = Export {
            metric,
            type2: true,
            tag: 7,
        };
        self.nodes[node]
            .engine
            .set_export(net(prefix), Some(export));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkType {
    Broadcast,
    PointToPoint,
    Loopback,
}

#[test]
fn point_to_point_links_and_equal_paths() {
    // 0 - 1 - 3 and 0 - 2 - 3
    let mut sim = Sim::new(V2, 4, &[(0, Normal)]);
    for nodes in [[0, 1], [0, 2], [1, 3], [2, 3]] {
        sim.link(0, PointToPoint, &nodes);
    }
    sim.loopback(0, 3, "10.9.0.4/32");
    sim.run(30);
    let both = ["10.0.0.2", "10.0.1.3"];
    sim.assert_way(0, "10.9.0.4/32", RouteKind::Intra, 20, &both);
    sim.assert_way(0, "10.0.2.0/24", RouteKind::Intra, 20, &both[..1]);
    sim.assert_same_databases(Scope::Area(area(0)), &[0, 1, 2, 3]);

    // A router that dies is noticed after the dead interval.
    sim.nodes[1].alive = false;
    sim.run(45);
    sim.assert_way(0, "10.9.0.4/32", RouteKind::Intra, 20, &both[1..]);
}

#[test]
fn designated_routers() {
    for version in [V2, V3] {
        let mut sim = Sim::new(version, 5, &[(0, Normal)]);
        sim.configure(1, |s| s.areas[0].interfaces[0].priority = 9);
        sim.configure(4, |s| s.areas[0].interfaces[0].priority = 0);
        sim.link(0, Broadcast, &[0, 1, 2, 3, 4]);
        let (lo, gateway) = match version {
            V2 => ("10.9.0.1/32", "10.0.0.1"),
            _ => ("2001:db8:ffff::1/128", "fe80::1"),
        };
        sim.loopback(0, 0, lo);
        sim.run(60);
        // 1 has the highest priority, 3 the next router ID.
        assert_eq!(sim.state(0, 1, 1), Some(State::Full));
        assert_eq!(sim.state(0, 1, 3), Some(State::Full));
        assert_eq!(sim.state(0, 1, 2), Some(State::TwoWay));
        for node in 1..5 {
            sim.assert_way(node, lo, RouteKind::Intra, 10, &[gateway]);
        }
        sim.assert_same_databases(Scope::Area(area(0)), &[0, 1, 2, 3, 4]);
        let network = |sim: &Sim| {
            let lsas = sim.lsas(0, Scope::Area(area(0)), Kind::Network);
            let routers = lsas.iter().map(|l| l.header.key.router);
            routers.collect::<Vec<_>>()
        };
        assert_eq!(network(&sim), [router(1)]);

        sim.nodes[1].alive = false;
        sim.run(60);
        assert!(network(&sim).contains(&router(3)));
        assert_eq!(sim.state(4, 1, 2), Some(State::Full), "the new backup");
        sim.assert_way(4, lo, RouteKind::Intra, 10, &[gateway]);

        // Who comes back does not take the role away.
        sim.restart(1);
        sim.run(60);
        assert_eq!(network(&sim), [router(3)]);
        sim.assert_way(1, lo, RouteKind::Intra, 10, &[gateway]);
    }
}

#[test]
fn others_may_bring_what_a_neighbor_was_asked_for() {
    let mut sim = Sim::new(V2, 3, &[(0, Normal)]);
    sim.link(0, Broadcast, &[0, 1, 2]);
    sim.run(60);
    let key = (
        Scope::Area(area(0)),
        sim.lsas(1, Scope::Area(area(0)), Kind::Router)
            .iter()
            .find(|lsa| lsa.header.key.router == router(2))
            .unwrap()
            .header
            .key,
    );
    // Router 1 waits for the next LSA of router 2, but the answer of router 0 got lost.
    let now = sim.now;
    let engine = &mut sim.nodes[1].engine;
    let mut wanted = engine.db.map[&key].lsa.header;
    wanted.seq += 1;
    let interface = engine.interfaces.get_mut(&1).unwrap();
    let neighbor = interface.neighbors.get_mut(&router(0)).unwrap();
    neighbor.state = State::Loading;
    neighbor.requests.insert(key, wanted);
    neighbor.asked = (BTreeSet::from([key]), now);

    // Router 2 sends it itself, which is enough.
    sim.loopback(0, 2, "10.9.0.3/32");
    sim.run(2);
    assert_eq!(sim.nodes[1].engine.db.map[&key].lsa.header.seq, wanted.seq);
    assert_eq!(sim.state(1, 1, 0), Some(State::Full));
}

#[test]
fn areas_ranges_and_stubs() {
    // 0 -(area 1)- 1 -(backbone)- 2 -(area 2, stub)- 3
    let mut sim = Sim::new(V2, 4, &[(0, Normal), (1, Normal), (2, Stub)]);
    sim.configure(1, |s| {
        s.areas[1].ranges = vec![
            Range {
                prefix: net("10.9.0.0/16"),
                cost: None,
                advertise: true,
            },
            Range {
                prefix: net("10.8.0.0/16"),
                cost: None,
                advertise: false,
            },
        ];
    });
    sim.link(1, PointToPoint, &[0, 1]);
    sim.link(0, Broadcast, &[1, 2]);
    sim.link(2, Broadcast, &[2, 3]);
    sim.loopback(1, 0, "10.9.1.1/32");
    sim.loopback(1, 0, "10.8.1.1/32");
    sim.loopback(2, 3, "10.7.0.1/32");
    sim.nodes[0].settings.exports = true;
    sim.restart(0);
    sim.export(0, "172.16.0.0/16", 5);
    sim.run(90);

    sim.assert_way(0, "10.7.0.1/32", RouteKind::Inter, 30, &["10.0.0.2"]);
    sim.assert_way(3, "10.9.0.0/16", RouteKind::Inter, 30, &["10.0.2.3"]);
    assert_eq!(sim.way(3, "10.9.1.1/32"), None);
    assert_eq!(sim.way(3, "10.8.1.1/32"), None);
    assert_eq!(sim.way(2, "10.8.1.1/32"), None);
    sim.assert_way(1, "10.8.1.1/32", RouteKind::Intra, 10, &["10.0.0.1"]);
    assert!(sim.nodes[1].engine.discard().contains(&net("10.9.0.0/16")));

    // External routes pass normal areas, and stub areas get a default route.
    let way = sim.way(2, "172.16.0.0/16");
    let gateways = vec!["10.0.1.2".to_string()];
    assert_eq!(way, Some((RouteKind::External2, 20, 5, gateways)));
    assert_eq!(sim.route(2, "172.16.0.0/16").unwrap().tag, 7);
    assert_eq!(sim.way(3, "172.16.0.0/16"), None);
    sim.assert_way(3, "0.0.0.0/0", RouteKind::Inter, 11, &["10.0.2.3"]);

    // What is gone at one end is gone at the other.
    sim.nodes[0].engine.set_export(net("172.16.0.0/16"), None);
    sim.run(10);
    assert_eq!(sim.way(2, "172.16.0.0/16"), None);
    assert!(sim.lsas(2, Scope::As, Kind::External).is_empty());
}

#[test]
fn virtual_links() {
    // 0 -(backbone)- 1 -(area 1)- 2 -(area 1)- 3 -(area 2)- 4, and 1 to 3 is a virtual link
    for version in [V2, V3] {
        let mut sim = Sim::new(version, 5, &[(0, Normal), (1, Normal), (2, Normal)]);
        for (node, peer) in [(1, 3), (3, 1)] {
            sim.configure(node, |s| {
                s.areas[1].virtual_links = vec![VirtualLinkConfig {
                    router: router(peer),
                    interface: InterfaceConfig {
                        auth: OspfAuth::Cryptographic {
                            key_id: 1,
                            key: "secret".into(),
                            algorithm: Some(MacAlgorithm::HmacSha256),
                            extended: false,
                        },
                        ..interface(String::new())
                    },
                }];
            });
        }
        sim.link(0, PointToPoint, &[0, 1]);
        sim.link(1, Broadcast, &[1, 2]);
        sim.link(1, PointToPoint, &[2, 3]);
        sim.link(2, Broadcast, &[3, 4]);
        let (first, last) = match version {
            V2 => ("10.9.0.1/32", "10.7.0.1/32"),
            _ => ("2001:db8:9::1/128", "2001:db8:7::1/128"),
        };
        sim.loopback(0, 0, first);
        sim.loopback(2, 4, last);
        sim.nodes[4].settings.exports = true;
        sim.restart(4);
        let external = if version == V2 {
            "172.16.0.0/16"
        } else {
            "2001:db8:16::/48"
        };
        sim.export(4, external, 5);
        sim.run(120);

        let ways = |sim: &Sim| {
            let hops = [
                (0, last, 40),
                (1, last, 30),
                (2, last, 20),
                (2, first, 20),
                (3, first, 30),
                (4, first, 40),
            ];
            for (node, prefix, cost) in hops {
                let way = sim.way(node, prefix);
                let way = way.map(|(_, cost, _, gateways)| (cost, gateways.len()));
                assert_eq!(way, Some((cost, 1)), "{prefix} at {node}");
            }
        };
        ways(&sim);
        assert_eq!(sim.way(0, external).unwrap().1, 40);
        assert_eq!(sim.nodes[1].engine.neighbor_counts(), (3, 3));
        let hop = sim.route(3, first).unwrap().hops.first().unwrap().clone();
        assert_eq!(&*hop.interface, "a1-2");

        // Router 3 restarts, and nobody notices.
        let outputs = sim.nodes[3].engine.announce_restart(sim.now);
        for output in outputs {
            sim.deliver(3, output);
        }
        sim.restart(3);
        let now = sim.now;
        sim.nodes[3].engine.begin_restart(now);
        for _ in 0..60 {
            sim.run(1);
            for (node, prefix) in [(0, last), (4, first), (0, external)] {
                assert!(sim.way(node, prefix).is_some(), "{prefix} at {node}");
            }
        }
        assert!(sim.nodes[3].engine.has_rejoined());
        let now = sim.now;
        sim.nodes[3].engine.finish_restart_at(now);
        sim.run(10);
        ways(&sim);

        // Without a way through the area, there is no virtual link.
        sim.nodes[2].alive = false;
        sim.run(60);
        assert_eq!(sim.way(0, last), None);
        assert_eq!(sim.way(4, first), None);
        assert_eq!(sim.nodes[1].engine.neighbor_counts(), (1, 1));
    }
}

#[test]
fn nssa_translation() {
    // 0 is in an NSSA with the border routers 1 and 2; 3 is in the backbone.
    for version in [V2, V3] {
        let mut sim = Sim::new(version, 4, &[(0, Normal), (1, Nssa)]);
        sim.configure(0, |s| s.exports = true);
        sim.configure(1, |s| s.areas[1].default_cost = Some(33));
        sim.link(1, PointToPoint, &[0, 1]);
        sim.link(1, PointToPoint, &[0, 2]);
        sim.link(0, Broadcast, &[1, 2, 3]);
        let (prefix, default) = match version {
            V2 => ("172.16.0.0/16", "0.0.0.0/0"),
            _ => ("2001:db8:f000::/48", "::/0"),
        };
        sim.export(0, prefix, 5);
        sim.run(90);
        let translators = |sim: &Sim| {
            let lsas = sim.lsas(3, Scope::As, Kind::External);
            let routers = lsas.iter().map(|l| l.header.key.router);
            routers.collect::<Vec<_>>()
        };
        assert_eq!(translators(&sim), [router(2)], "the higher router ID");
        assert!(sim.lsas(0, Scope::As, Kind::External).is_empty());
        let route = sim.route(3, prefix).unwrap();
        assert_eq!(
            (route.kind, route.cost2, route.tag),
            (RouteKind::External2, 5, 7)
        );
        assert_eq!(sim.route(1, prefix).unwrap().area, Some(area(1)));
        let default_route = sim.route(0, default).unwrap();
        assert_eq!((default_route.cost2, default_route.router), (33, router(1)));

        // The other border router takes over.
        sim.nodes[2].alive = false;
        sim.run(60);
        assert!(translators(&sim).contains(&router(1)));
        let route = sim.route(3, prefix).unwrap();
        assert_eq!(route.router, router(1));
    }
}

#[test]
fn version_3_areas() {
    let mut sim = Sim::new(V3, 4, &[(0, Normal), (1, Normal), (2, Stub)]);
    sim.configure(0, |s| s.exports = true);
    sim.link(1, PointToPoint, &[0, 1]);
    sim.link(0, Broadcast, &[1, 2]);
    sim.link(2, Broadcast, &[2, 3]);
    sim.loopback(1, 0, "2001:db8:ffff::1/128");
    sim.export(0, "2001:db8:f000::/48", 5);
    sim.run(90);
    sim.assert_way(
        3,
        "2001:db8:ffff::1/128",
        RouteKind::Inter,
        30,
        &["fe80::2:3"],
    );
    sim.assert_way(3, "::/0", RouteKind::Inter, 11, &["fe80::2:3"]);
    sim.assert_way(0, "2001:db8:2::/64", RouteKind::Inter, 30, &["fe80::2"]);
    let route = sim.route(2, "2001:db8:f000::/48").unwrap();
    assert_eq!(
        (route.kind, route.cost, route.cost2),
        (RouteKind::External2, 20, 5)
    );
    assert_eq!(sim.way(3, "2001:db8:f000::/48"), None);
}

#[test]
fn big_databases_over_bad_links() {
    let mut sim = Sim::new(V2, 3, &[(0, Normal)]);
    sim.configure(0, |s| s.exports = true);
    sim.lose = Some(5);
    sim.link(0, Broadcast, &[0, 1]);
    sim.link(0, PointToPoint, &[1, 2]);
    for n in 0..1000 {
        sim.export(0, &format!("172.16.{}.{}/32", n / 250, n % 250), 5);
    }
    sim.run(200);
    sim.lose = None;
    sim.run(20);
    let count = sim.lsas(2, Scope::As, Kind::External).len();
    assert_eq!(count, 1000);
    sim.assert_same_databases(Scope::As, &[0, 1, 2]);
    // Nothing is left to do.
    let before = sim.packets;
    sim.run(20);
    assert!(sim.packets - before < 20, "{}", sim.packets - before);
}

#[test]
fn refresh_and_age() {
    let mut sim = Sim::new(V2, 3, &[(0, Normal)]);
    sim.link(0, PointToPoint, &[0, 1]);
    sim.link(0, PointToPoint, &[1, 2]);
    sim.run(30);
    let seq = |sim: &Sim, of: usize| {
        let lsas = sim.lsas(0, Scope::Area(area(0)), Kind::Router);
        let lsa = lsas.iter().find(|l| l.header.key.router == router(of));
        lsa.map(|l| l.header.seq)
    };
    let first = seq(&sim, 2).unwrap();
    sim.run(1900);
    assert_eq!(seq(&sim, 2), Some(first + 1));
    sim.nodes[2].alive = false;
    sim.run(3700);
    assert_eq!(seq(&sim, 2), None);
    assert!(seq(&sim, 1).is_some());
}

#[test]
fn a_restarted_router_takes_its_old_lsas_back() {
    let mut sim = Sim::new(V2, 3, &[(0, Normal)]);
    sim.configure(0, |s| s.exports = true);
    sim.link(0, PointToPoint, &[0, 1]);
    sim.link(0, PointToPoint, &[1, 2]);
    sim.export(0, "172.16.0.0/16", 5);
    sim.export(0, "172.17.0.0/16", 5);
    sim.run(30);
    assert!(sim.route(2, "172.17.0.0/16").is_some());
    sim.restart(0);
    sim.export(0, "172.16.0.0/16", 6);
    sim.run(60);
    assert_eq!(sim.route(2, "172.16.0.0/16").unwrap().cost2, 6);
    assert_eq!(sim.way(2, "172.17.0.0/16"), None);
    sim.assert_same_databases(Scope::As, &[0, 1, 2]);
}

#[test]
fn own_lsas_that_answer_a_request_complete_an_adjacency() {
    // Which packet gets lost decides what the restarted router still waits for when the rest of
    // its exports arrive.
    for lost in 0..8 {
        let mut sim = Sim::new(V2, 2, &[(0, Normal)]);
        sim.configure(0, |s| s.exports = true);
        sim.link(0, PointToPoint, &[0, 1]);
        let export = |sim: &mut Sim, nets: std::ops::Range<u8>| {
            nets.for_each(|n| sim.export(0, &format!("10.50.{n}.0/24"), 1));
        };
        export(&mut sim, 0..150);
        sim.run(20);
        sim.restart(0);
        (sim.lose, sim.packets) = (Some(8), lost);
        export(&mut sim, 0..20);
        sim.run(2);
        export(&mut sim, 20..150);
        sim.run(10);
        sim.lose = None;
        sim.run(30);
        assert_eq!(sim.state(0, 1, 1), Some(State::Full));
        for prefix in ["10.50.0.0/24", "10.50.149.0/24"] {
            assert!(sim.route(1, prefix).is_some(), "{prefix} with {lost}");
        }
    }
}

#[test]
fn authentication() {
    let auth = |key: &str, extended| OspfAuth::Cryptographic {
        algorithm: Some(MacAlgorithm::HmacSha256),
        key_id: 3,
        key: key.into(),
        extended,
    };
    for (version, extended) in [(V2, false), (V2, true), (V3, false)] {
        let mut sim = Sim::new(version, 3, &[(0, Normal)]);
        for (node, key) in ["right", "right", "wrong"].into_iter().enumerate() {
            let auth = auth(key, extended);
            sim.configure(node, |s| s.areas[0].interfaces[0].auth = auth);
        }
        sim.link(0, Broadcast, &[0, 1, 2]);
        sim.run(60);
        assert_eq!(sim.state(0, 1, 1), Some(State::Full));
        assert_eq!(sim.state(0, 1, 2), None);
    }
}

/// Some neighbors do not accept the same number twice, even within a second.
#[test]
fn plain_sequence_numbers_always_rise() {
    let mut sim = Sim::new(V2, 2, &[(0, Normal)]);
    for node in 0..2 {
        sim.configure(node, |s| {
            s.areas[0].interfaces[0].auth = OspfAuth::Cryptographic {
                algorithm: None,
                key_id: 3,
                key: "k".into(),
                extended: false,
            };
        });
    }
    sim.nodes[0].engine.plain_seq_floor = 4_000_000_000;
    sim.link(0, PointToPoint, &[0, 1]);
    let mut last = 4_000_000_000;
    let mut count = 0;
    for _ in 0..200 {
        let n = &mut sim.nodes[0];
        sim.now += STEP;
        n.engine.tick(sim.now);
        for output in n.engine.poll(sim.now) {
            if let Output::Send { packet, .. } = output {
                let number = u32::from_be_bytes(packet[20..24].try_into().unwrap());
                assert!(number > last, "{number} after {last}");
                (last, count) = (number, count + 1);
            }
        }
    }
    assert!(count > 1);
    assert_eq!(sim.nodes[0].engine.plain_seq(), u64::from(last));
}

/// RFC 3623 3 and RFC 5187: the routes through a neighbor that restarts stay.
#[test]
fn restarting_neighbors() {
    for version in [V2, V3] {
        let (lo, gateway) = match version {
            V2 => ("10.9.0.1/32", "10.0.0.1"),
            _ => ("2001:db8:ffff::1/128", "fe80::1"),
        };
        let grace = |sim: &mut Sim| {
            // The period (120 s), the reason, and in version 2 the address
            let mut body = vec![0, 1, 0, 4, 0, 0, 0, 120, 0, 2, 0, 1, 1, 0, 0, 0];
            if version == V2 {
                body.extend([0, 3, 0, 4, 10, 0, 0, 1]);
            }
            let engine = &mut sim.nodes[0].engine;
            let id = match version {
                V2 => Ipv4Addr::new(3, 0, 0, 0),
                _ => 1.into(),
            };
            let key = LsaKey {
                kind: Kind::Grace.number(version),
                id,
                router: router(0),
            };
            engine.make((Scope::Link(1), key), 0, body);
            for output in engine.poll(sim.now) {
                sim.deliver(0, output);
            }
        };
        let mut sim = Sim::new(version, 3, &[(0, Normal)]);
        sim.link(0, PointToPoint, &[0, 1]);
        sim.link(0, PointToPoint, &[1, 2]);
        sim.loopback(0, 0, lo);
        sim.run(30);
        grace(&mut sim);
        sim.nodes[0].alive = false;
        sim.run(80);
        sim.assert_way(1, lo, RouteKind::Intra, 10, &[gateway]);
        assert!(sim.route(2, lo).is_some());
        sim.restart(0);
        sim.run(60);
        sim.assert_way(1, lo, RouteKind::Intra, 10, &[gateway]);
        assert_eq!(sim.state(1, 1, 0), Some(State::Full));

        // It does not come back in time.
        grace(&mut sim);
        sim.nodes[0].alive = false;
        sim.run(130);
        assert_eq!(sim.way(2, lo), None);

        // The topology changes while it is away: a new LSA of the one that waits for it.
        sim.restart(0);
        sim.run(60);
        grace(&mut sim);
        sim.nodes[0].alive = false;
        sim.run(60);
        assert!(sim.route(2, lo).is_some());
        let new = match version {
            V2 => "10.8.0.0/16",
            _ => "2001:db8:8::/48",
        };
        sim.export(1, new, 1);
        sim.run(20);
        assert_eq!((sim.way(1, lo), sim.way(2, lo)), (None, None));
    }
}

#[test]
fn restarting_gracefully_oneself() {
    // Once as the designated router, once as its backup, and once as neither.
    for (version, node) in [(V2, 0), (V2, 1), (V2, 2), (V3, 0), (V3, 1), (V3, 2)] {
        let (lo, new) = match version {
            V2 => ("10.9.0.1/32", "10.8.0.0/16"),
            _ => ("2001:db8:ffff::1/128", "2001:db8:8::/48"),
        };
        let mut sim = Sim::new(version, 4, &[(0, Normal)]);
        sim.link(0, Broadcast, &[0, 1, 2]);
        sim.link(0, PointToPoint, &[node, 3]);
        sim.loopback(0, node, lo);
        sim.configure(node, |s| s.exports = true);
        sim.run(100);
        sim.export(node, new, 1);
        sim.run(10);
        let others: Vec<usize> = (0..4).filter(|n| *n != node).collect();
        let before: Vec<_> = others.iter().map(|n| sim.way(*n, lo)).collect();
        assert!(before.iter().all(Option::is_some));
        assert!(others.iter().all(|n| sim.route(*n, new).is_some()));

        let hand_over = |sim: &mut Sim, away: u32| {
            for output in sim.nodes[node].engine.announce_restart(sim.now) {
                sim.deliver(node, output);
            }
            sim.nodes[node].alive = false;
            sim.run(away);
            let now = sim.now;
            sim.restart(node);
            sim.nodes[node].engine.begin_restart(now);
        };
        hand_over(&mut sim, 5);
        for second in 0..60 {
            sim.run(1);
            let ways: Vec<_> = others.iter().map(|n| sim.way(*n, lo)).collect();
            assert_eq!(ways, before, "{version:?}, node {node}, after {second} s");
            assert!(others.iter().all(|n| sim.route(*n, new).is_some()));
        }
        let engine = &mut sim.nodes[node].engine;
        assert!(engine.has_rejoined() && engine.restart.is_some());
        // All but its own one from outside
        let routes = engine.tables().routes.len();
        assert_eq!(routes + 1, sim.nodes[3].engine.tables().routes.len());

        // Only now, it makes LSAs again: the route from outside is gone, and so is the notice.
        let now = sim.now;
        sim.nodes[node].engine.finish_restart_at(now);
        sim.run(10);
        assert!(sim.nodes[node].engine.restart.is_none());
        for (n, way) in others.iter().zip(before) {
            assert_eq!(sim.way(*n, lo), way);
            assert!(sim.route(*n, new).is_none());
            assert!(sim.lsas(*n, Scope::Link(1), Kind::Grace).is_empty());
        }

        // Somebody does not wait. Then it is like any other restart.
        hand_over(&mut sim, 5);
        sim.export(others[0], new, 1);
        sim.run(60);
        let now = sim.now;
        assert!(sim.nodes[node].engine.has_rejoined());
        sim.nodes[node].engine.finish_restart_at(now);
        sim.run(20);
        assert!(others.iter().all(|n| sim.way(*n, lo).is_some()));
    }
}

#[test]
fn stub_routers_and_passive_interfaces() {
    // 0 - 1 - 3 is as long as 0 - 2 - 3, but 1 wants no traffic.
    let mut sim = Sim::new(V2, 4, &[(0, Normal)]);
    sim.configure(1, |s| s.stub_router = true);
    for nodes in [[0, 1], [0, 2], [1, 3], [2, 3]] {
        sim.link(0, PointToPoint, &nodes);
    }
    sim.loopback(0, 3, "10.9.0.4/32");
    sim.configure(3, |s| {
        let mut passive = s.areas[0].interfaces[0].clone();
        passive.passive = true;
        passive.name = "a0-4".into();
        s.areas[0].interfaces.insert(0, passive);
        s.areas[0].networks = vec![(net("10.8.0.0/24"), 7)];
    });
    sim.link(0, Broadcast, &[2, 3]);
    sim.run(30);
    sim.assert_way(0, "10.9.0.4/32", RouteKind::Intra, 20, &["10.0.1.3"]);
    sim.assert_way(0, "10.8.0.0/24", RouteKind::Intra, 27, &["10.0.1.3"]);
    assert_eq!(sim.state(2, 3, 3), None);
}

#[test]
fn goodbye() {
    let mut sim = Sim::new(V2, 2, &[(0, Normal)]);
    sim.link(0, PointToPoint, &[0, 1]);
    sim.loopback(0, 0, "10.9.0.1/32");
    sim.run(20);
    assert!(sim.route(1, "10.9.0.1/32").is_some());
    for output in sim.nodes[0].engine.goodbye() {
        sim.deliver(0, output);
    }
    sim.nodes[0].alive = false;
    sim.run(2);
    assert_eq!(sim.way(1, "10.9.0.1/32"), None);
}

#[test]
fn routers_agree_on_who_is_designated() {
    // The second one starts while the first one still waits, and later.
    for delay in [1, 15, 30, 38, 42, 60] {
        let mut sim = Sim::new(V2, 3, &[(0, Normal)]);
        sim.link(0, Broadcast, &[0, 1, 2]);
        for node in [1, 2] {
            sim.nodes[node].alive = false;
            sim.run(delay);
            sim.restart(node);
        }
        sim.run(60);
        let roles = |node: usize| {
            let interface = &sim.nodes[node].engine.interfaces[&1];
            (interface.dr, interface.bdr)
        };
        assert!(roles(0).0 != roles(0).1, "{delay}");
        assert_eq!([roles(1), roles(2)], [roles(0); 2], "{delay}");
        sim.assert_same_databases(Scope::Area(area(0)), &[0, 1, 2]);
    }
}

#[test]
fn an_election_only_repeats_for_oneself() {
    let name = |n| Ipv4Addr::new(10, 0, 0, n);
    let contender = |n, dr, bdr| Contender {
        router: name(n),
        name: name(n),
        priority: 1,
        dr: name(dr),
        bdr: name(bdr),
    };
    let elect = |contenders| {
        let (dr, bdr) = spf::elect(contenders);
        (dr.unwrap().router, bdr.unwrap().router)
    };
    let nobody = |n| Contender {
        dr: Ipv4Addr::UNSPECIFIED,
        bdr: Ipv4Addr::UNSPECIFIED,
        ..contender(n, 0, 0)
    };
    // The other router has not said yet that it takes the role, so this one cannot be its backup.
    assert_eq!(elect(vec![nobody(3), nobody(4)]), (name(4), name(4)));
    assert_eq!(elect(vec![nobody(4), nobody(3)]), (name(4), name(3)));
    let settled = vec![contender(3, 4, 4), contender(4, 4, 3)];
    assert_eq!(elect(settled), (name(4), name(3)));
    // Whoever has the role keeps it.
    assert_eq!(
        elect(vec![nobody(9), contender(3, 3, 4), contender(4, 3, 4)]),
        (name(3), name(4))
    );
}

/// What a node tells BGP-LS, as people see it
fn link_state(sim: &Sim, node: usize) -> Vec<String> {
    let table = iris_core::LinkStateTable::default();
    table.publish("o", sim.nodes[node].engine.link_state(0));
    let all = table.list().into_iter();
    let all = all.map(|e| format!("{} | {}", e.object, e.attributes));
    all.map(|s| s.replace(" area 0.0.0.0", "").replace("192.0.2.", "R"))
        .collect()
}

#[test]
fn bgp_ls_shows_the_whole_network() {
    // 0 and 1 have two links with each other; 1 and 2 share a network.
    let mut sim = Sim::new(V2, 3, &[(0, Normal)]);
    sim.configure(0, |s| {
        s.segment_routing = Some(SegmentRouting {
            global_block: 16_000..=16_099,
            prefix_sids: vec![PrefixSid {
                prefix: "10.9.0.1/32".parse().unwrap(),
                index: 7,
                algorithm: 0,
                last_hop: LastHop::Pop,
            }],
        });
    });
    sim.configure(2, |s| s.exports = true);
    sim.loopback(0, 0, "10.9.0.1/32");
    sim.link(0, PointToPoint, &[0, 1]);
    sim.link(0, PointToPoint, &[0, 1]);
    sim.link(0, Broadcast, &[1, 2]);
    let (metric, type2, tag) = (20, true, 5);
    let export = Export { metric, type2, tag };
    sim.nodes[2]
        .engine
        .set_export(net("10.77.0.0/16"), Some(export));
    sim.run(90);
    let shown = link_state(&sim, 0);
    assert_eq!(shown, link_state(&sim, 2));
    let expected = [
        "ospf2 node R1 | labels 16000-16099",
        "ospf2 link R1 to R2 from 10.0.0.1 via 10.0.0.2 | metric 10, label 24000",
        "ospf2 link R1 to R2 from 10.0.1.1 via 10.0.1.2 | metric 10, label 24001",
        "ospf2 prefix 10.0.0.0/24 at R1 intra-area | metric 10",
        "ospf2 prefix 10.9.0.1/32 at R1 intra-area | metric 0, sid 7",
        "ospf2 link R2 to R1 from 10.0.0.2 via 10.0.0.1 | metric 10",
        "ospf2 link R2 to R3:10.0.2.3 from 10.0.2.2 | metric 10",
        "ospf2 node R3:10.0.2.3 | ",
        "ospf2 link R3:10.0.2.3 to R2 via 10.0.2.2 | metric 0",
        "ospf2 prefix 10.0.2.0/24 at R3:10.0.2.3 intra-area | metric 0",
        "ospf2 node R3 | external",
        "ospf2 prefix 10.77.0.0/16 at R3 external-2 | tag 5, metric 20",
    ];
    for line in expected {
        assert!(
            shown.iter().any(|s| s == line),
            "{line} is not in {shown:#?}"
        );
    }

    // Its LSAs are still there, but nobody can reach it.
    sim.nodes[2].alive = false;
    sim.run(60);
    let shown = link_state(&sim, 0);
    assert!(!shown.iter().any(|s| s.contains("R3")), "{shown:#?}");
}

#[test]
fn bgp_ls_of_version_3() {
    let mut sim = Sim::new(V3, 3, &[(0, Normal)]);
    sim.link(0, PointToPoint, &[0, 1]);
    sim.link(0, Broadcast, &[1, 2]);
    sim.run(90);
    let shown = link_state(&sim, 0);
    let expected = [
        "ospf3 node R1 | router ipv6",
        "ospf3 link R1 to R2 ids 1/1 | metric 10",
        "ospf3 link R2 to R3%1 ids 2/1 | metric 10",
        "ospf3 link R3%1 to R2 ids 1/2 | metric 0",
    ];
    for line in expected {
        assert!(
            shown.iter().any(|s| s == line),
            "{line} is not in {shown:#?}"
        );
    }
    let networks = shown.iter().filter(|s| s.contains(" prefix "));
    let networks: Vec<_> = networks.filter(|s| s.contains(" at R3%1 ")).collect();
    assert_eq!(networks.len(), 1, "{shown:#?}");
}

#[test]
fn locators_and_segments() {
    // Area 1 has 0 - 1, area 0 the network 1, 2 and the link 2 - 3.
    let mut sim = Sim::new(V3, 4, &[(0, Normal), (1, Normal)]);
    let locator = |n: usize| format!("fc00:{n}::/32");
    for (node, area) in [(0, 1), (2, 0)] {
        sim.configure(node, |s| {
            s.areas[area].locators = vec![(locator(node).parse().unwrap(), 0)];
        });
    }
    sim.link(1, PointToPoint, &[0, 1]);
    sim.link(0, Broadcast, &[1, 2]);
    sim.link(0, PointToPoint, &[2, 3]);
    let hop = |interface: &str, gateway: &str| Nexthop {
        gateway: Some(gateway.parse().unwrap()),
        interface: Some(interface.into()),
        ..Nexthop::default()
    };
    let sid = |address: &str, action| Sid {
        address: address.parse().unwrap(),
        action,
        next: None,
        psp: false,
    };
    let sids = vec![
        sid("fc00:2::1", SidAction::End),
        sid("fc00:2::46", SidAction::EndDt46(10)),
        sid("fc00:2::a", SidAction::EndX(hop("a0-1", "fe80::1:2"))),
        sid("fc00:2::b", SidAction::EndDx6(hop("a0-2", "fe80::2:4"))),
        // Not a neighbor, and not in the locator
        sid("fc00:2::c", SidAction::EndDx4(hop("a0-7", "10.0.0.1"))),
        Sid {
            next: SidStructure::new(24, 8, 16),
            ..sid("fc00:2:77::", SidAction::End)
        },
        sid("fc00:9::1", SidAction::End),
    ];
    sim.nodes[2].engine.set_sids(sids);
    sim.nodes[0]
        .engine
        .set_sids(vec![sid("fc00:0::1", SidAction::End)]);
    sim.run(90);
    sim.assert_way(0, "fc00:2::/32", RouteKind::Inter, 20, &["fe80::2"]);
    sim.assert_way(3, "fc00:0::/32", RouteKind::Inter, 30, &["fe80::2:3"]);
    assert!(sim.nodes[2].engine.discard().contains(&net("fc00:2::/32")));

    let shown = link_state(&sim, 3);
    let expected = [
        "ospf3 node R3 | router ipv6, srv6",
        "ospf3 segment fc00:2::1 at R3 | end",
        "ospf3 segment fc00:2::46 at R3 | end-dt46",
        "ospf3 prefix fc00:2::/32 at R3 intra-area | metric 0, locator",
        "ospf3 prefix fc00::/32 at R2 inter-area | metric 10, locator",
    ];
    for line in expected {
        let is_there = shown.iter().any(|s| s == line);
        assert!(is_there, "{line} is not in {shown:#?}");
    }
    let links = shown.iter().filter(|s| s.contains("ospf3 link R3 "));
    let links = links.cloned().collect::<Vec<_>>().join("\n");
    // Whether the neighbor is named depends on who is the designated router.
    assert!(links.contains("end-x fc00:2::a"), "{links}");
    assert!(links.contains("end-dx6 fc00:2::b"), "{links}");
    assert!(!shown.iter().any(|s| s.contains("fc00:2::c")), "{shown:#?}");
    assert!(!shown.iter().any(|s| s.contains("fc00:9")), "{shown:#?}");

    // Some routers announce locators without the ordinary prefixes.
    let body = |route_type, prefix: [u8; 4]| {
        let mut body = vec![0, 1, 0, 12, route_type, 0, 32, 0, 0, 0, 0, 5];
        body.extend(prefix);
        body
    };
    for (id, route_type, prefix) in [
        (201, 1, [0xfc, 0, 0, 0x51]),
        (202, 2, [0xfc, 0, 0, 0x52]),
        // There already is a route for this one.
        (203, 1, [0xfc, 0, 0, 2]),
    ] {
        let key = LsaKey {
            kind: Kind::Locator.number(V3),
            id: area(id),
            router: router(1),
        };
        let lsa = Lsa::new(V3, 0, key, INITIAL_SEQ, body(route_type, prefix));
        let engine = &mut sim.nodes[0].engine;
        engine.install((Scope::Area(area(1)), key), lsa, false);
    }
    // The routes come before router 1 gets rid of what it did not make.
    let engine = &mut sim.nodes[0].engine;
    engine.poll(sim.now + Duration::from_secs(1));
    engine.poll(engine.deadline().unwrap());
    sim.assert_way(0, "fc00:51::/32", RouteKind::Intra, 15, &["fe80::2"]);
    sim.assert_way(0, "fc00:52::/32", RouteKind::Inter, 15, &["fe80::2"]);
    sim.assert_way(0, "fc00:2::/32", RouteKind::Inter, 20, &["fe80::2"]);

    // Without the segments, only the locators are left.
    sim.nodes[2].engine.set_sids(Vec::new());
    sim.run(20);
    let shown = link_state(&sim, 3);
    assert!(!shown.iter().any(|s| s.contains(" segment ")), "{shown:#?}");
    sim.assert_way(3, "fc00:2::/32", RouteKind::Intra, 10, &["fe80::2:3"]);
}

#[test]
fn labels_lead_to_prefixes() {
    // Area 0 has 0 - 1 and the network 1, 2, 3; area 1 has 3 - 4.
    let mut sim = Sim::new(V2, 5, &[(0, Normal), (1, Normal)]);
    let keep = [
        LastHop::Pop,
        LastHop::Pop,
        LastHop::Pop,
        LastHop::ExplicitNull,
        LastHop::Keep,
    ];
    for (node, last_hop) in keep.into_iter().enumerate() {
        let prefix = format!("10.9.0.{}/32", node + 1).parse().unwrap();
        let first = 16_000 + node as u32 * 1000;
        sim.configure(node, |s| {
            s.segment_routing = Some(SegmentRouting {
                global_block: first..=first + 99,
                prefix_sids: vec![PrefixSid {
                    prefix,
                    index: node as u32 + 1,
                    algorithm: 0,
                    last_hop,
                }],
            });
        });
        sim.loopback(u8::from(node == 4), node, &prefix.to_string());
    }
    sim.link(0, PointToPoint, &[0, 1]);
    sim.link(0, Broadcast, &[1, 2, 3]);
    sim.link(1, PointToPoint, &[3, 4]);
    sim.run(90);

    let labels = |sim: &Sim, node: usize| {
        let entries = sim.nodes[node].engine.labels.list().into_iter();
        let entries = entries.filter(|e| e.label < 24_000);
        let text = entries.map(|e| {
            let hops = e.hops.unwrap();
            let hops = hops
                .iter()
                .map(|h| format!("{} {:?}", h.gateway.unwrap(), h.labels));
            format!(
                "{} {}: {}",
                e.label,
                e.purpose,
                hops.collect::<Vec<_>>().join(", ")
            )
        });
        text.collect::<Vec<_>>()
    };
    // The label of 5 stays on up to 4, as 3 is not the one that has it.
    assert_eq!(
        labels(&sim, 0),
        [
            "16001 10.9.0.1/32: ",
            "16002 10.9.0.2/32: 10.0.0.2 []",
            "16003 10.9.0.3/32: 10.0.0.2 [17003]",
            "16004 10.9.0.4/32: 10.0.0.2 [17004]",
            "16005 10.9.0.5/32: 10.0.0.2 [17005]",
        ]
    );
    assert_eq!(
        labels(&sim, 1)[2..],
        [
            "17003 10.9.0.3/32: 10.0.1.3 []",
            "17004 10.9.0.4/32: 10.0.1.4 [0]",
            "17005 10.9.0.5/32: 10.0.1.4 [19005]",
        ]
    );
    assert_eq!(labels(&sim, 3)[4], "19005 10.9.0.5/32: 10.0.2.5 [20005]");
    assert_eq!(labels(&sim, 4)[0], "20001 10.9.0.1/32: 10.0.2.4 [19001]");
    // What the routing table gets
    let engine = &sim.nodes[0].engine;
    let hop = |prefix| {
        let hop = engine.tables().routes[&net(prefix)].hops.first().unwrap();
        engine.nexthop(net(prefix), hop).labels
    };
    assert_eq!(
        (hop("10.9.0.5/32"), hop("10.0.2.0/24")),
        (vec![17_005], vec![])
    );

    // Links have labels too, also those between routers that are not designated.
    let links = |node: usize| {
        let entries = sim.nodes[node].engine.labels.list().into_iter();
        let links = entries.filter(|e| e.label >= 24_000);
        links
            .map(|e| e.hops.unwrap()[0].gateway.unwrap().to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(links(1), ["10.0.0.1", "10.0.1.3", "10.0.1.4"]);
    let link_lsas = |node: usize| {
        let lsas = sim.lsas(0, Scope::Area(area(0)), Kind::Extension);
        let of =
            |l: &&&Lsa| l.header.key.router == router(node) && l.header.key.id.octets()[0] == 8;
        lsas.iter()
            .filter(of)
            .map(|l| l.body.len())
            .collect::<Vec<_>>()
    };
    // One neighbor on the link; the designated router and another one on the network
    assert_eq!(link_lsas(1), [16 + 12, 16 + 12 + 16]);
    sim.assert_same_databases(Scope::Area(area(0)), &[0, 1, 2, 3]);

    // Without 4, nothing leads to it.
    sim.nodes[3].alive = false;
    sim.run(45);
    assert_eq!(labels(&sim, 0).len(), 3);
    assert_eq!(links_of(&sim, 1), 2);
}

#[test]
fn rfc5838_ipv4_over_version_3() {
    // Area 0 has 0 - 1 and the network 1, 2, 3; area 1 has 3 - 4.
    let mut sim = Sim::new(V3Ipv4, 5, &[(0, Normal), (1, Normal)]);
    sim.configure(4, |s| s.exports = true);
    for (node, area) in [(0, 0), (4, 1)] {
        sim.loopback(area, node, &format!("10.9.0.{}/32", node + 1));
    }
    sim.link(0, PointToPoint, &[0, 1]);
    sim.link(0, Broadcast, &[1, 2, 3]);
    sim.link(1, PointToPoint, &[3, 4]);
    sim.export(4, "198.51.100.0/24", 5);
    sim.run(90);
    sim.assert_way(0, "10.9.0.5/32", RouteKind::Inter, 30, &["10.0.0.2"]);
    sim.assert_way(0, "10.0.2.0/24", RouteKind::Inter, 30, &["10.0.0.2"]);
    sim.assert_way(1, "10.9.0.5/32", RouteKind::Inter, 20, &["10.0.1.4"]);
    sim.assert_way(4, "10.9.0.1/32", RouteKind::Inter, 30, &["10.0.2.4"]);
    let way = sim.way(0, "198.51.100.0/24").unwrap();
    assert_eq!(
        (way.0, way.2, way.3),
        (RouteKind::External2, 5, vec!["10.0.0.2".into()])
    );
    sim.assert_same_databases(Scope::Area(area(0)), &[0, 1, 2, 3]);
    // Both kinds of routers must not become adjacent.
    let mut sim = Sim::new(V3Ipv4, 2, &[(0, Normal)]);
    sim.nodes[1].settings.version = V3;
    sim.restart(1);
    sim.link(0, PointToPoint, &[0, 1]);
    sim.run(60);
    assert_eq!(sim.state(0, 1, 1), None);
}

#[test]
fn networks_without_multicast() {
    // The network 0, 1, 2, 3 and the link 3 - 4
    for (version, kind) in [
        (V2, NetworkType::NonBroadcast),
        (V3, NetworkType::NonBroadcast),
        (V2, NetworkType::PointToMultipoint),
        (V3, NetworkType::PointToMultipoint),
        (V3Ipv4, NetworkType::PointToMultipoint),
    ] {
        let mut sim = Sim::new(version, 5, &[(0, Normal)]);
        let address = |node: usize| match version {
            V2 => format!("10.0.0.{}", node + 1),
            _ => format!("fe80::{}", node + 1),
        };
        for node in 0..4 {
            sim.configure(node, |s| {
                let mut hub = interface("a0-0".into());
                hub.network_type = Some(kind);
                // One side is enough, and not all of them can reach each other.
                hub.neighbors = match (node, kind) {
                    (0, _) => (1..4).map(|n| address(n).parse().unwrap()).collect(),
                    (_, NetworkType::NonBroadcast) => {
                        (0..4).map(|n| address(n).parse().unwrap()).collect()
                    }
                    _ => vec![address(0).parse().unwrap()],
                };
                s.areas[0].interfaces.insert(0, hub);
            });
        }
        sim.link(0, Broadcast, &[0, 1, 2, 3]);
        sim.link(0, PointToPoint, &[3, 4]);
        let host = match version {
            V3 => ["2001:db8:9::5/128", "2001:db8:0::2/128"],
            _ => ["10.9.0.5/32", "10.0.0.2/32"],
        };
        sim.loopback(0, 4, host[0]);
        sim.run(150);
        sim.assert_same_databases(Scope::Area(area(0)), &[0, 1, 2, 3, 4]);
        let route = sim.route(1, host[0]).map(|r| r.cost);
        let networks = sim.lsas(0, Scope::Area(area(0)), Kind::Network).len();
        if kind == NetworkType::NonBroadcast {
            assert_eq!((route, networks), (Some(20), 1), "{version:?}");
        } else {
            // Through the only one that everybody can reach
            assert_eq!((route, networks), (Some(30), 0), "{version:?}");
            assert_eq!(sim.route(4, host[1]).map(|r| r.cost), Some(30));
        }
    }
}

#[test]
fn rfc5185_one_link_in_two_areas() {
    // 0 - 1 is in area 0; in area 1 there is 0 - 2 - 3 - 1. The short way has to be in area 1.
    for (version, kind) in [(V2, PointToPoint), (V2, Broadcast), (V3, PointToPoint)] {
        let run = |with: bool| {
            let mut sim = Sim::new(version, 4, &[(0, Normal), (1, Normal)]);
            for node in [0, 1] {
                sim.configure(node, |s| {
                    let mut second = interface("a0-0".into());
                    second.multi_area = true;
                    if with {
                        s.areas[1].interfaces.push(second);
                    }
                });
            }
            sim.link(0, kind, &[0, 1]);
            for nodes in [[0, 2], [2, 3], [3, 1]] {
                sim.link(1, PointToPoint, &nodes);
            }
            let host = match version {
                V2 => "10.9.0.2/32",
                _ => "2001:db8:9::2/128",
            };
            sim.loopback(1, 1, host);
            sim.run(90);
            sim.assert_same_databases(Scope::Area(area(1)), &[0, 1, 2, 3]);
            [0, 2].map(|node| sim.route(node, host).unwrap().cost)
        };
        assert_eq!(run(false), [30, 20], "{version:?} {kind:?}");
        assert_eq!(run(true), [10, 20], "{version:?} {kind:?}");
    }
}

#[test]
fn rfc8666_labels_in_version_3() {
    // Area 0 has 0 - 1 and the network 1, 2, 3; area 1 has 3 - 4.
    for (version, ends) in [
        (V3, ["2001:db8:9::1/128", "2001:db8:9::5/128"]),
        (V3Ipv4, ["10.9.0.1/32", "10.9.0.5/32"]),
    ] {
        let mut sim = Sim::new(version, 5, &[(0, Normal), (1, Normal)]);
        for node in 0..5 {
            let first = 16_000 + node as u32 * 1000;
            let own = [0, 4].iter().position(|n| *n == node).map(|n| PrefixSid {
                prefix: ends[n].parse().unwrap(),
                index: node as u32 + 1,
                algorithm: 0,
                last_hop: if node == 4 {
                    LastHop::ExplicitNull
                } else {
                    LastHop::Pop
                },
            });
            sim.configure(node, |s| {
                s.segment_routing = Some(SegmentRouting {
                    global_block: first..=first + 99,
                    prefix_sids: own.into_iter().collect(),
                });
            });
        }
        sim.loopback(0, 0, ends[0]);
        sim.loopback(1, 4, ends[1]);
        sim.link(0, PointToPoint, &[0, 1]);
        sim.link(0, Broadcast, &[1, 2, 3]);
        sim.link(1, PointToPoint, &[3, 4]);
        sim.run(90);
        let label = |node: usize, end: usize| {
            let engine = &sim.nodes[node].engine;
            let prefix = net(ends[end]);
            let hop = engine.tables().routes[&prefix].hops.first().unwrap();
            engine.nexthop(prefix, hop).labels
        };
        assert_eq!([label(0, 1), label(1, 1)], [[17_005], [19_005]]);
        let null = if version == V3 { 2 } else { 0 };
        assert_eq!([label(3, 1), label(4, 0)], [[null], [19_001]]);
        assert!(label(1, 0).is_empty());
        assert_eq!((links_of(&sim, 1), links_of(&sim, 4)), (3, 1));
        sim.assert_same_databases(Scope::Area(area(0)), &[0, 1, 2, 3]);
    }
}

#[test]
fn rfc9355_waiting_for_bfd() {
    let auth = OspfAuth::Cryptographic {
        key_id: 1,
        key: "k".into(),
        algorithm: Some(MacAlgorithm::HmacSha256),
        extended: false,
    };
    for (version, auth) in [
        (V2, OspfAuth::None),
        (V2, auth.clone()),
        (V3, OspfAuth::None),
        (V3, auth),
        (V3Ipv4, OspfAuth::None),
    ] {
        // 2 does not wait for BFD, so that nobody waits with it.
        let mut sim = Sim::new(version, 3, &[(0, Normal)]);
        for node in 0..3 {
            sim.configure(node, |s| {
                let i = &mut s.areas[0].interfaces[0];
                i.auth = auth.clone();
                i.bfd = Some(BfdTimers::default());
                i.bfd_strict = node != 2;
            });
        }
        sim.link(0, PointToPoint, &[0, 1]);
        sim.link(0, PointToPoint, &[1, 2]);
        sim.run(60);
        assert_eq!(sim.state(0, 1, 1), Some(State::Init), "{version:?}");
        assert_eq!(sim.state(1, 1, 0), Some(State::Init));
        assert_eq!(sim.state(1, 2, 2), Some(State::Full));
        let bfd = |sim: &mut Sim, node: usize, up| {
            let peer = match version {
                V3Ipv4 => format!("10.0.0.{}", 2 - node).parse().unwrap(),
                _ => sim.address(1 - node, 1),
            };
            assert!(sim.nodes[node].watched.contains(&peer));
            sim.nodes[node].engine.set_bfd(peer, up, sim.now);
        };
        bfd(&mut sim, 0, true);
        sim.run(30);
        assert_eq!(sim.state(1, 1, 0), Some(State::Init));
        bfd(&mut sim, 1, true);
        sim.run(30);
        assert_eq!(sim.state(0, 1, 1), Some(State::Full));
        assert_eq!(sim.state(1, 1, 0), Some(State::Full));
        bfd(&mut sim, 0, false);
        bfd(&mut sim, 1, false);
        sim.run(30);
        assert_eq!(sim.state(0, 1, 1), Some(State::Init));
    }
}

#[test]
fn rfc8379_links_that_are_about_to_go_away() {
    // 0 - 1 - 3 and 0 - 2 - 3, where 2 costs more
    for (version, kind) in [(V2, PointToPoint), (V3, PointToPoint), (V2, Broadcast)] {
        let mut sim = Sim::new(version, 4, &[(0, Normal)]);
        for nodes in [[0, 1], [0, 2], [1, 3], [2, 3]] {
            sim.link(0, kind, &nodes);
        }
        let (ends, address) = match version {
            V2 => (["10.9.0.1/32", "10.9.0.4/32"], "10.0.0.2"),
            _ => (["2001:db8:9::1/128", "2001:db8:9::4/128"], "fe80::2"),
        };
        sim.loopback(0, 0, ends[0]);
        sim.loopback(0, 3, ends[1]);
        sim.run(90);
        let costs = |sim: &Sim| {
            let cost = |node, end| sim.route(node, ends[end]).map(|r| (r.cost, r.hops.len()));
            (cost(0, 1), cost(3, 0))
        };
        assert_eq!(costs(&sim), (Some((20, 2)), Some((20, 2))));
        // 1 wants to take its link to 0 out of service.
        let shut_down = |sim: &mut Sim, on| {
            let node = &mut sim.nodes[1];
            let mut settings = node.settings.clone();
            let mut link = interface("a0-0".into());
            link.graceful_shutdown = on;
            settings.areas[0].interfaces.insert(0, link);
            node.engine.reconfigure(settings, sim.now);
            sim.run(20);
        };
        shut_down(&mut sim, true);
        assert_eq!(
            costs(&sim),
            (Some((20, 1)), Some((20, 1))),
            "{version:?} {kind:?}"
        );
        let hops = &sim.route(0, ends[1]).unwrap().hops;
        assert!(
            hops.iter()
                .all(|h| h.gateway.unwrap().to_string() != address)
        );
        assert_eq!(sim.state(0, 1, 1), Some(State::Full));
        shut_down(&mut sim, false);
        assert_eq!(costs(&sim), (Some((20, 2)), Some((20, 2))));
    }
}

fn links_of(sim: &Sim, node: usize) -> usize {
    let labels = sim.nodes[node].engine.labels.list();
    labels.iter().filter(|e| e.label >= 24_000).count()
}

/// How packets move while only the routers next to a failure know about it.
struct Failed<'a> {
    sim: &'a Sim,
    /// A link and the router that is no longer on it
    link: usize,
    node: usize,
}

impl Failed<'_> {
    /// Follows a packet, with labels if there are any. Returns the last router.
    fn follow(&self, from: usize, prefix: &str) -> Result<usize, String> {
        let mut at = from;
        let mut labels: Vec<u32> = Vec::new();
        let mut way = vec![from];
        for _ in 0..30 {
            let engine = &self.sim.nodes[at].engine;
            let hop = if let Some(label) = labels.first().copied() {
                labels.remove(0);
                let entries = engine.labels.list();
                let entry = entries.into_iter().find(|e| e.label == label);
                let entry = entry.ok_or(format!("{way:?}: no label {label}"))?;
                match entry.hops.unwrap().into_iter().next() {
                    Some(hop) => hop,
                    None => continue,
                }
            } else {
                let Some(route) = engine.tables().routes.get(&net(prefix)) else {
                    return Err(format!("{way:?}: no route"));
                };
                let Some(hop) = route.hops.first().filter(|_| !route.is_attached()) else {
                    return Ok(at);
                };
                engine.nexthop(net(prefix), hop)
            };
            labels = [hop.labels, labels].concat();
            let infos = &self.sim.nodes[at].infos;
            let index = infos
                .iter()
                .position(|i| Some(&i.name) == hop.interface.as_ref());
            let end = (at, index.unwrap() as u32 + 1);
            let link = self
                .sim
                .links
                .iter()
                .position(|l| l.contains(&end))
                .unwrap();
            let gateway = hop.gateway.unwrap();
            let is_next = |n: &&(usize, u32)| self.sim.address(n.0, n.1) == gateway;
            let next = self.sim.links[link].iter().find(is_next).unwrap().0;
            if link == self.link && [at, next].contains(&self.node) {
                return Err(format!("{way:?}: {next} over link {link} is gone"));
            }
            at = next;
            way.push(at);
        }
        Err(format!("{way:?}: a loop"))
    }
}

#[test]
fn backup_paths_reach_their_destination() {
    // A generator that always gives the same numbers
    let mut state = 1u32;
    let mut random = |n: u32| {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12345);
        (state >> 16) % n
    };
    let (mut protected, mut plain, mut all) = (0, 0, 0);
    for round in 0..12 {
        let has_labels = round % 2 == 0;
        let nodes = 7;
        let mut links: Vec<(LinkType, Vec<usize>, u16)> = Vec::new();
        for node in 1..nodes {
            links.push((PointToPoint, vec![random(node as u32) as usize, node], 0));
        }
        for _ in 0..4 {
            let (a, b) = (random(nodes as u32) as usize, random(nodes as u32) as usize);
            let is_new = links.iter().all(|(_, l, _)| *l != [a.min(b), a.max(b)]);
            if a != b && is_new {
                links.push((PointToPoint, vec![a.min(b), a.max(b)], 0));
            }
        }
        links.push((Broadcast, vec![0, 3, 5], 0));
        for link in &mut links {
            link.2 = 1 + random(12) as u16;
        }
        let mut sim = Sim::new(V2, nodes, &[(0, Normal)]);
        for node in 0..nodes {
            sim.configure(node, |s| {
                s.fast_reroute = true;
                let costs = links.iter().enumerate().map(|(id, link)| InterfaceConfig {
                    cost: link.2,
                    ..interface(format!("a0-{id}"))
                });
                s.areas[0]
                    .interfaces
                    .splice(0..0, costs.collect::<Vec<_>>());
                s.segment_routing = has_labels.then(|| SegmentRouting {
                    global_block: 16_000..=16_099,
                    prefix_sids: vec![PrefixSid {
                        prefix: net(&format!("10.9.0.{}/32", node + 1)),
                        index: node as u32 + 1,
                        algorithm: 0,
                        last_hop: LastHop::Pop,
                    }],
                });
            });
            sim.loopback(0, node, &format!("10.9.0.{}/32", node + 1));
        }
        for (kind, nodes, _) in &links {
            sim.link(0, *kind, nodes);
        }
        sim.run(80);
        for link in 0..links.len() {
            // The router at one end finds out that the link is down.
            let [at, other] = links[link].1[..2] else {
                unreachable!()
            };
            let index = sim.links[link].iter().find(|e| e.0 == at).unwrap().1;
            let before = sim.nodes[at].engine.tables().routes.clone();
            sim.nodes[at].engine.reroute(|hop| hop.index == index);
            for node in (0..nodes).filter(|n| *n != at) {
                let prefix = format!("10.9.0.{}/32", node + 1);
                let Some(old) = before[&net(&prefix)].hops.first() else {
                    continue;
                };
                if old.index != index || before[&net(&prefix)].hops.len() > 1 {
                    continue;
                }
                all += 1;
                let hops = &sim.nodes[at].engine.tables().routes[&net(&prefix)].hops;
                if hops.first() == Some(old) {
                    continue;
                }
                protected += 1;
                plain += usize::from(hops.first().unwrap().segments.is_empty());
                let failed = Failed {
                    sim: &sim,
                    link,
                    node: at,
                };
                let end = failed.follow(at, &prefix);
                assert_eq!(
                    end,
                    Ok(node),
                    "round {round}, {links:?}, link {link} ({at}-{other})"
                );
            }
            // Everything back as it was
            let engine = &mut sim.nodes[at].engine;
            engine.tables.routes = before;
            engine.label_routes();
        }
    }
    println!("{all} routes, {protected} with a backup, {plain} without segments");
    assert!(plain < protected && plain > 0 && protected * 4 > all * 3);
}

#[test]
fn rfc7490_a_relay_in_a_ring() {
    // In a ring of five, the neighbor on the other side would send packets for 1 back.
    let mut sim = Sim::new(V2, 5, &[(0, Normal)]);
    for node in 0..5 {
        sim.configure(node, |s| s.fast_reroute = true);
        sim.loopback(0, node, &format!("10.9.0.{}/32", node + 1));
    }
    for node in 0..5 {
        sim.link(0, PointToPoint, &[node, (node + 1) % 5]);
    }
    sim.run(60);
    let engine = &mut sim.nodes[0].engine;
    let targets = engine.labels.paths.targets();
    let before = engine.protected_routes();
    // Label 77 at router 4 leads to router 3, and 78 to router 2.
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let relays = [("10.9.0.4", 77), ("10.9.0.3", 78)];
    let relays = relays.map(|(to, label)| ((ip("10.0.4.5"), ip(to)), label));
    engine.set_relays(Arc::new(relays.into_iter().collect()), sim.now);
    assert!(engine.protected_routes() > before);
    // Both would do, but router 3 is nearer.
    assert_eq!(targets.borrow()[""], BTreeSet::from([ip("10.9.0.4")]));
    engine.reroute(|hop| hop.index == 2);
    let prefix = net("10.9.0.2/32");
    let hop = engine.tables().routes[&prefix].hops.first().unwrap();
    let hop = engine.nexthop(prefix, hop);
    assert_eq!((hop.gateway, hop.labels), (Some(ip("10.0.4.5")), vec![77]));
}

#[test]
fn srv6_backups_in_a_ring() {
    let mut sim = Sim::new(V3, 5, &[(0, Normal)]);
    let locator = |algorithm: u8, node| format!("fc00:{algorithm}:{node}::");
    for node in 0..5 {
        let net = |algorithm| format!("{}/48", locator(algorithm, node)).parse().unwrap();
        sim.configure(node, |s| {
            s.fast_reroute = true;
            s.algorithms = vec![(128, Some(AlgorithmDefinition::default()))];
            s.areas[0].locators = vec![(net(0), 0), (net(128), 128)];
        });
        let sids = [0, 128].map(|algorithm| Sid {
            address: format!("{}1", locator(algorithm, node)).parse().unwrap(),
            action: SidAction::End,
            next: None,
            psp: true,
        });
        sim.nodes[node].engine.set_sids(sids.to_vec());
    }
    for node in 0..5 {
        sim.link(0, PointToPoint, &[node, (node + 1) % 5]);
    }
    sim.run(60);
    let engine = &mut sim.nodes[0].engine;
    engine.reroute(|hop| hop.index == 1);
    for algorithm in [0, 128] {
        let prefix = net(&format!("{}/48", locator(algorithm, 1)));
        let hop = engine.tables().routes[&prefix].hops.first().unwrap();
        let hop = engine.nexthop(prefix, hop);
        // The last router that the neighbor does not reach through us
        let relay = format!("{}1", locator(algorithm, 2)).parse().unwrap();
        assert_eq!((hop.segments, hop.inserted), (vec![relay], true));
        assert_eq!(hop.gateway, Some("fe80::4:5".parse().unwrap()));
    }
}

#[test]
fn rfc5443_no_traffic_without_labels() {
    let mut sim = Sim::new(V2, 2, &[(0, Normal)]);
    sim.configure(0, |s| s.areas[0].interfaces[0].ldp_sync = true);
    sim.loopback(0, 1, "10.9.0.2/32");
    sim.link(0, PointToPoint, &[0, 1]);
    sim.run(60);
    let cost = |sim: &Sim| sim.route(0, "10.9.0.2/32").unwrap().cost;
    assert_eq!(cost(&sim), 0xffff);
    let engine = &mut sim.nodes[0].engine;
    engine.set_labeled(BTreeSet::from(["a0-0".into()]), sim.now);
    sim.run(10);
    assert_eq!(cost(&sim), 10);
}

impl Sim {
    /// Sets the attributes of all ends of a link in area 0 or 1.
    fn describe(&mut self, id: usize, te: &LinkTe) {
        for (node, index) in self.links[id].clone() {
            let name = self.nodes[node].infos[index as usize - 1].name.clone();
            let area = usize::from(name.starts_with("a1"));
            let mut config = interface(name);
            config.te = te.clone();
            self.configure(node, |s| s.areas[area].interfaces.insert(0, config));
        }
    }

    /// What a label of a node leads to
    fn label(&self, node: usize, label: u32) -> Option<String> {
        let entries = self.nodes[node].engine.labels.list();
        let entry = entries.into_iter().find(|e| e.label == label)?;
        let hops = entry.hops?;
        let hops = hops
            .iter()
            .map(|h| format!("{} {:?}", h.gateway.unwrap(), h.labels));
        Some(hops.collect::<Vec<_>>().join(", "))
    }
}

#[test]
fn rfc9350_paths_by_other_rules() {
    for version in [V2, V3] {
        // Area 0 has the ways 0 - 1 - 3 and 0 - 2 - 3, area 1 has 3 - 4.
        let mut sim = Sim::new(version, 5, &[(0, Normal), (1, Normal)]);
        let host = |node: usize| match version {
            V2 => format!("10.9.0.{}/32", node + 1),
            _ => format!("2001:db8:9::{}/128", node + 1),
        };
        let definition = |metric, exclude: &[u16]| AlgorithmDefinition {
            metric,
            exclude: exclude.iter().copied().collect(),
            prefix_metric: true,
            ..AlgorithmDefinition::default()
        };
        for node in 0..5 {
            let prefix = net(&host(node));
            let sid = |algorithm, first| PrefixSid {
                prefix,
                index: first + node as u32,
                algorithm,
                last_hop: LastHop::Pop,
            };
            sim.configure(node, |s| {
                s.segment_routing = Some(SegmentRouting {
                    global_block: 16_000..=16_999,
                    prefix_sids: vec![sid(0, 0), sid(128, 100), sid(129, 200)],
                });
                // Only 3 says what they are, and 2 does not know the other one.
                let is_known = |number: &u8| node != 2 || *number == 128;
                let algorithms = [128, 129].into_iter().filter(is_known);
                let algorithms = algorithms.map(|number| {
                    let definition = (node == 3).then(|| match number {
                        128 => definition(Metric::Delay, &[1]),
                        _ => definition(Metric::Te, &[]),
                    });
                    (number, definition)
                });
                s.algorithms = algorithms.collect();
                s.exports = node == 4;
                if version == V3 {
                    let locator = |n: usize| format!("fc00:{n}:{node}::/48").parse().unwrap();
                    s.areas[usize::from(node == 4)].locators = vec![(locator(1), 128)];
                }
            });
            sim.loopback(u8::from(node == 4), node, &prefix.to_string());
        }
        sim.link(0, PointToPoint, &[0, 1]);
        sim.link(0, Broadcast, &[1, 3]);
        sim.link(0, PointToPoint, &[0, 2]);
        sim.link(0, Broadcast, &[2, 3]);
        sim.link(1, PointToPoint, &[3, 4]);
        let te = |delay, metric, group| LinkTe {
            delay: Some((delay, delay)),
            metric: Some(metric),
            groups: [group].into(),
            ..LinkTe::default()
        };
        for (link, te) in [
            (0, te(1, 7, 1)),
            (1, te(1, 7, 40)),
            (2, te(100, 1, 2)),
            (3, te(100, 1, 2)),
            (4, te(5, 3, 2)),
        ] {
            sim.describe(link, &te);
        }
        sim.export(
            4,
            if version == V2 {
                "192.0.2.0/24"
            } else {
                "2001:db8:77::/48"
            },
            5,
        );
        sim.run(90);
        let via = |link: usize, node: usize| match version {
            V2 => format!("10.0.{link}.{}", node + 1),
            _ => net(&format!("fe80::{link}:{}/128", node + 1))
                .addr()
                .to_string(),
        };
        let to = |link, node, label: u32| Some(format!("{} [{label}]", via(link, node)));
        // The short way does not have the right links for one, and the other cannot use 2.
        let both = [to(0, 1, 16_003), to(2, 2, 16_003)].map(Option::unwrap);
        assert_eq!(sim.label(0, 16_003), Some(both.join(", ")));
        assert_eq!(sim.label(0, 16_103), to(2, 2, 16_103));
        assert_eq!(sim.label(0, 16_203), to(0, 1, 16_203));
        assert_eq!(sim.label(1, 16_100), to(1, 3, 16_100));
        assert_eq!(sim.label(2, 16_203), None);
        // Another area, with its own metrics
        assert_eq!(sim.label(0, 16_104), to(2, 2, 16_104));
        assert_eq!(sim.label(4, 16_100), to(4, 3, 16_100));
        let flex = |node: usize, algorithm: usize| &sim.nodes[node].engine.flex[algorithm].1;
        assert_eq!(flex(0, 0).routes[&net(&host(4))].cost, 205);
        assert_eq!(flex(0, 1).routes[&net(&host(4))].cost, 17);
        assert_eq!(flex(4, 0).routes[&net(&host(0))].cost, 205);
        // The way to the one who knows what is outside
        assert_eq!(flex(0, 0).remote[&router(4)].cost, 205);
        assert_eq!(flex(0, 1).remote[&router(4)].cost, 17);
        if version == V3 {
            let route = sim.route(0, "fc00:1:3::/48").unwrap();
            let gateways = route.hops.iter().map(|h| h.gateway.unwrap().to_string());
            assert_eq!(gateways.collect::<Vec<_>>(), [via(2, 2)]);
            assert_eq!(sim.route(0, "fc00:1:4::/48").unwrap().cost, 205);
        }
        // Without a definition, nobody can take part any more.
        sim.configure(3, |s| s.algorithms[0].1 = None);
        sim.run(90);
        assert_eq!(sim.label(0, 16_103), None);
        assert_eq!(sim.label(0, 16_203), to(0, 1, 16_203));
        // Nobody has their locators as ordinary prefixes.
        assert!(version == V2 || sim.route(1, "fc00:1:4::/48").is_none());
    }
}

#[test]
fn rfc3630_everybody_knows_what_is_free() {
    use iris_core::Constraints;
    // 0 - 1 - 3 is shorter than 0 - 2 - 3.
    let mut sim = Sim::new(V2, 4, &[(0, Normal)]);
    for node in 0..4 {
        let address = format!("10.9.0.{}", node + 1);
        sim.configure(node, |s| {
            s.traffic_engineering = Some(address.parse().unwrap());
        });
        sim.loopback(0, node, &format!("{address}/32"));
    }
    sim.link(0, PointToPoint, &[0, 1]);
    sim.link(0, Broadcast, &[1, 3]);
    sim.link(0, PointToPoint, &[0, 2]);
    sim.link(0, Broadcast, &[2, 3]);
    for link in 0..4 {
        let te = LinkTe {
            metric: Some(if link < 2 { 1 } else { 5 }),
            bandwidth: Some(1000),
            reservable: Some(800),
            groups: [link as u16, 35].into(),
            risks: [9].into(),
            ..LinkTe::default()
        };
        sim.describe(link, &te);
    }
    sim.run(90);
    let path = |sim: &Sim, bandwidth: f32| {
        let network = sim.nodes[0].engine.te_network();
        assert_eq!(network.links.len(), 8);
        let wanted = Constraints {
            bandwidth,
            priority: 7,
            include_all: [35].into(),
            ..Constraints::default()
        };
        let (path, metric) = network.path("10.9.0.4".parse().unwrap(), &wanted)?;
        let path = path.iter().map(ToString::to_string).collect::<Vec<_>>();
        Some((path.join(" "), metric))
    };
    let short = Some(("10.0.0.2 10.0.1.4".to_string(), 2));
    assert_eq!(path(&sim, 700.0), short);
    assert_eq!(path(&sim, 900.0), None);
    // 1 has less left for those with the lowest priority.
    let free = [800.0, 800.0, 800.0, 800.0, 800.0, 800.0, 800.0, 600.0];
    let free = [("a0-1".to_string(), free)];
    sim.nodes[1].engine.set_free(free.into());
    sim.run(10);
    assert_eq!(path(&sim, 600.0), short);
    let long = Some(("10.0.2.3 10.0.3.4".to_string(), 10));
    assert_eq!(path(&sim, 700.0), long);
    let shown = link_state(&sim, 2);
    let link = shown
        .iter()
        .find(|l| l.contains("link 192.0.2.2 to") || l.contains("link R2 to"));
    let link = link.unwrap_or_else(|| panic!("{shown:#?}"));
    assert!(link.contains("1092:"), "{link}");
}
