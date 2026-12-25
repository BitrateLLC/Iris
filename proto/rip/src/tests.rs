use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use iris_auth::{RipAuth, RipKey};
use iris_types::{InterfaceInfo, NetAddr};

use crate::engine::{Engine, Export, InterfaceSettings, Settings, SplitHorizon};

/// Routers that are connected by links
struct Sim {
    engines: Vec<Engine>,
    /// The ends, and whether it is up
    links: Vec<([usize; 2], bool)>,
    is_v6: bool,
    now: Instant,
}

fn address(is_v6: bool, link: usize, node: usize) -> IpAddr {
    match is_v6 {
        true => IpAddr::from([0xfe80, 0, 0, 0, 0, 0, link as u16, node as u16 + 1]),
        false => IpAddr::from([10, 0, link as u8, node as u8 + 1]),
    }
}

fn net(is_v6: bool, number: usize) -> NetAddr {
    let net = match is_v6 {
        true => format!("2001:db8:{number}::/48"),
        false => format!("10.9.{number}.0/24"),
    };
    net.parse().unwrap()
}

fn settings(is_v6: bool, auth: &RipAuth) -> Settings {
    Settings {
        is_v6,
        interfaces: vec![InterfaceSettings {
            pattern: "e*".into(),
            metric: 1,
            passive: false,
            split_horizon: SplitHorizon::Poison,
            auth: auth.clone(),
        }],
        update: Duration::from_secs(30),
        timeout: Duration::from_secs(180),
        garbage: Duration::from_secs(120),
    }
}

impl Sim {
    fn new(is_v6: bool, nodes: usize, links: &[[usize; 2]], auth: &RipAuth) -> Self {
        let now = Instant::now();
        let engines = (0..nodes).map(|_| Engine::new(settings(is_v6, auth), 1, now));
        let mut sim = Self {
            engines: engines.collect(),
            links: links.iter().map(|ends| (*ends, true)).collect(),
            is_v6,
            now,
        };
        sim.connect();
        sim
    }

    fn connect(&mut self) {
        for (node, engine) in self.engines.iter_mut().enumerate() {
            let own = self.links.iter().enumerate();
            let own = own.filter(|(_, (ends, up))| *up && ends.contains(&node));
            let interfaces = own.map(|(link, _)| {
                let ip = address(self.is_v6, link, node);
                let ip = match ip {
                    IpAddr::V4(ip) => NetAddr::V4(ipnet::Ipv4Net::new(ip, 24).unwrap()),
                    IpAddr::V6(ip) => NetAddr::V6(ipnet::Ipv6Net::new(ip, 64).unwrap()),
                };
                InterfaceInfo {
                    index: link as u32 + 1,
                    name: format!("e{link}"),
                    up: true,
                    carrier: true,
                    mtu: 1500,
                    addrs: vec![ip],
                    ..InterfaceInfo::default()
                }
            });
            let interfaces: Vec<_> = interfaces.collect();
            engine.set_interfaces(&interfaces, self.now);
        }
    }

    fn run(&mut self, seconds: u64) {
        for _ in 0..seconds * 2 {
            self.now += Duration::from_millis(500);
            for engine in &mut self.engines {
                engine.tick(self.now);
            }
            for _ in 0..4 {
                for from in 0..self.engines.len() {
                    for output in self.engines[from].take_outputs() {
                        let (ends, up) = self.links[output.interface as usize - 1];
                        let to = ends[usize::from(ends[0] == from)];
                        let own = address(self.is_v6, output.interface as usize - 1, to);
                        let destination = output.destination.ip();
                        if !up || !(destination.is_multicast() || destination == own) {
                            continue;
                        }
                        let source = SocketAddr::new(output.source, self.engines[from].port());
                        let (index, group) = (output.interface, destination.is_multicast());
                        let now = self.now;
                        self.engines[to].receive(index, source, 255, group, &output.data, now);
                    }
                }
            }
        }
    }

    fn export(&mut self, node: usize, tag: u16) {
        let export = Export {
            metric: 1,
            tag,
            next_hop: None,
        };
        self.engines[node].set_export(net(self.is_v6, node), Some(export));
    }

    /// The metric, the tag and the neighbors that lead to a network of another router
    fn route(&self, node: usize, to: usize) -> Option<(u8, u16, Vec<IpAddr>)> {
        let routes: BTreeMap<_, _> = self.engines[node].routes().collect();
        let route = routes.get(&net(self.is_v6, to))?;
        let hops = route.hops.iter().filter_map(|h| h.gateway);
        Some((route.metric, route.tag, hops.collect()))
    }
}

#[test]
fn finds_the_shortest_way_and_another_one() {
    let key = RipKey {
        id: 3,
        algorithm: None,
        key: "secret".into(),
    };
    for (is_v6, auth) in [(false, RipAuth::Keys(vec![key])), (true, RipAuth::None)] {
        // 0 - 1 - 3, 0 - 2 - 4 - 3
        let links = [[0, 1], [1, 3], [0, 2], [2, 4], [4, 3]];
        let mut sim = Sim::new(is_v6, 5, &links, &auth);
        sim.export(3, 7);
        sim.run(20);
        let via = |link, node| vec![address(is_v6, link, node)];
        assert_eq!(sim.route(0, 3), Some((3, 7, via(0, 1))));
        sim.links[1].1 = false;
        sim.connect();
        sim.run(40);
        assert_eq!(sim.route(0, 3), Some((4, 7, via(2, 2))));
        assert_eq!(sim.route(1, 3), Some((5, 7, via(0, 0))));
        // Nobody has it any more, and nobody keeps on believing that somebody does.
        sim.engines[3].set_export(net(is_v6, 3), None);
        sim.run(30);
        assert!((0..5).all(|node| sim.route(node, 3).is_none()));
    }
}

#[test]
fn uses_equal_ways_and_forgets_silent_neighbors() {
    let links = [[0, 1], [0, 2], [1, 3], [2, 3]];
    let mut sim = Sim::new(false, 4, &links, &RipAuth::None);
    sim.export(3, 0);
    sim.run(20);
    let both = vec![address(false, 0, 1), address(false, 1, 2)];
    assert_eq!(sim.route(0, 3), Some((3, 0, both)));
    // It breaks without anybody noticing.
    sim.links[0].1 = false;
    sim.run(120);
    assert_eq!(sim.route(0, 3).unwrap().2.len(), 2);
    sim.run(100);
    let other = vec![address(false, 1, 2)];
    assert_eq!(sim.route(0, 3), Some((3, 0, other)));
}

#[test]
fn ignores_strangers() {
    let mut sim = Sim::new(false, 2, &[[0, 1]], &RipAuth::Password("secret".into()));
    let mut other = Engine::new(settings(false, &RipAuth::None), 1, sim.now);
    std::mem::swap(&mut sim.engines[1], &mut other);
    sim.connect();
    sim.export(1, 0);
    sim.run(40);
    assert_eq!(sim.route(0, 1), None);
    assert_eq!(sim.engines[0].neighbor_count(), 0);
}
