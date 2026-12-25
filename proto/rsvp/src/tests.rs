use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ipnet::Ipv4Net;
use iris_core::{LabelTable, PathStep, TeEnd, TeLink, TeNetwork};
use iris_types::{InterfaceInfo, NetAddr};

use crate::engine::{Engine, Settings, TunnelConfig};
use crate::packet::Step;

const STEP: Duration = Duration::from_millis(100);

/// Routers that are connected by links. Router 0 has the address 10.9.0.1, and 10.0.3.1 on
/// link 3.
struct Sim {
    engines: Vec<Engine>,
    labels: Vec<LabelTable>,
    /// The ends, and whether it is up
    links: Vec<([usize; 2], bool)>,
    now: Instant,
}

fn own(node: usize) -> Ipv4Addr {
    Ipv4Addr::new(10, 9, 0, node as u8 + 1)
}

fn on_link(link: usize, node: usize) -> Ipv4Addr {
    Ipv4Addr::new(10, 0, link as u8, node as u8 + 1)
}

fn tunnel(to: usize, bandwidth: f32) -> TunnelConfig {
    TunnelConfig {
        name: "t".into(),
        to: own(to),
        bandwidth,
        setup: 7,
        hold: 7,
        path: Vec::new(),
        ask: false,
        exclude: [].into(),
        include_any: [].into(),
        include_all: [].into(),
        routes: Vec::new(),
    }
}

fn strict(address: Ipv4Addr) -> Step {
    Step {
        address,
        len: 32,
        loose: false,
    }
}

impl Sim {
    /// Every link has a bandwidth of 100.
    fn new(nodes: usize, links: &[[usize; 2]], tunnels: &[(usize, TunnelConfig)]) -> Self {
        let now = Instant::now();
        let labels: Vec<_> = (0..nodes).map(|_| LabelTable::default()).collect();
        let engines = labels.iter().enumerate().map(|(node, labels)| {
            let own_tunnels = tunnels.iter().filter(|(at, _)| *at == node);
            let settings = Settings {
                address: own(node),
                interfaces: vec![("e*".into(), Some(100.0))],
                refresh: Duration::from_secs(30),
                hello: Some(Duration::from_secs(1)),
                tunnels: own_tunnels.map(|(_, t)| t.clone()).collect(),
            };
            Engine::new(settings, "rsvp", labels.clone(), now)
        });
        let mut sim = Self {
            engines: engines.collect(),
            labels,
            links: links.iter().map(|ends| (*ends, true)).collect(),
            now,
        };
        sim.connect();
        sim
    }

    /// Tells the routers which links are there.
    fn connect(&mut self) {
        for node in 0..self.engines.len() {
            let info = |index: usize, name, address, len| InterfaceInfo {
                index: index as u32,
                name,
                up: true,
                carrier: true,
                mtu: 1500,
                addrs: vec![NetAddr::V4(Ipv4Net::new(address, len).unwrap())],
                ..InterfaceInfo::default()
            };
            let mut all = vec![info(1, "lo".into(), own(node), 32)];
            for (link, (ends, up)) in self.links.iter().enumerate() {
                if *up && ends.contains(&node) {
                    let address = on_link(link, node);
                    all.push(info(10 + link, format!("e{link}"), address, 24));
                }
            }
            self.engines[node].set_interfaces(&all, self.now);
        }
    }

    /// Tells the routers what a link-state protocol would. Links with higher numbers cost more.
    fn describe(&mut self) {
        let mut links = Vec::new();
        for (link, (ends, up)) in self.links.iter().enumerate() {
            for (from, to) in [(ends[0], ends[1]), (ends[1], ends[0])] {
                let name = format!("e{link}");
                links.extend(up.then(|| TeLink {
                    from: own(from),
                    to: TeEnd::Router(own(to)),
                    local: Some(on_link(link, from).into()),
                    remote: Some(on_link(link, to).into()),
                    metric: link as u32 + 1,
                    free: self.engines[from].bandwidths()[&name],
                    groups: [link as u16].into(),
                }));
            }
        }
        let routers = (0..self.engines.len()).map(|n| (own(n), own(n).into()));
        let routers: BTreeMap<_, _> = routers.collect();
        for (node, engine) in self.engines.iter_mut().enumerate() {
            let network = TeNetwork {
                own: Some(own(node)),
                routers: routers.clone(),
                links: links.clone(),
            };
            engine.set_networks(vec![Arc::new(network)], self.now);
        }
    }

    /// Only the next router towards each other one, by its number and link
    fn route(&mut self, node: usize, ways: &[(usize, usize, usize)]) {
        let ways = ways.iter().map(|&(to, next, link)| {
            let way = (10 + link as u32, on_link(link, next));
            (own(to), Some(way))
        });
        self.engines[node].set_ways(ways.collect(), self.now);
    }

    fn run(&mut self, seconds: f32) {
        for step in 0..(seconds * 10.0) as u32 {
            self.now += STEP;
            for node in 0..self.engines.len() {
                if step % 5 == 0 {
                    self.engines[node].tick(self.now);
                }
                self.engines[node].poll(self.now);
                for output in self.engines[node].take_outputs() {
                    let link = output.packet.interface as usize - 10;
                    let (ends, up) = self.links[link];
                    let other = if ends[0] == node { ends[1] } else { ends[0] };
                    assert_eq!(output.neighbor, on_link(link, other));
                    if up {
                        let packet = iris_sys::raw::Packet::from_ipv4(
                            output.packet.interface,
                            &output.packet.with_header(46),
                        );
                        assert_eq!(packet.as_ref(), Some(&output.packet));
                        self.engines[other].receive(&output.packet, self.now);
                    }
                }
            }
        }
    }

    /// Answers a question for a path.
    fn answer(&mut self, node: usize, path: &[Ipv4Addr]) {
        let questions = self.engines[node].take_questions();
        assert_eq!(questions.len(), 1);
        let steps = path.iter().map(|address| PathStep {
            address: (*address).into(),
            loose: false,
        });
        self.engines[node].set_path(questions[0].0, Ok(steps.collect()), self.now);
    }

    /// The routers that packets of the tunnel to `to` get to, by their labels
    fn trace(&self, from: usize, to: usize) -> Option<Vec<usize>> {
        let route = self.engines[from].routes();
        let route = route.iter().find(|r| r.prefix.addr() == own(to))?;
        let (mut hop, mut at, mut out) = (route.hop.clone(), from, vec![]);
        loop {
            let name = hop.interface.as_ref().unwrap();
            let (ends, up) = self.links[name[1..].parse::<usize>().unwrap()];
            assert!(up && ends.contains(&at));
            at = if ends[0] == at { ends[1] } else { ends[0] };
            out.push(at);
            let Some(label) = hop.labels.first() else {
                return Some(out);
            };
            let all = self.labels[at].list();
            hop = all.into_iter().find(|e| e.label == *label)?.hops?[0].clone();
        }
    }

    fn free(&self, node: usize, link: usize) -> f32 {
        self.engines[node].bandwidths()[&format!("e{link}")][7]
    }
}

/// 0 - 1 - 3 is the best way, and 0 - 2 - 3 another one.
const SQUARE: [[usize; 2]; 4] = [[0, 1], [1, 3], [0, 2], [2, 3]];

#[test]
fn rfc3209_tunnels_come_and_go() {
    let mut sim = Sim::new(4, &SQUARE, &[(0, tunnel(3, 60.0))]);
    sim.describe();
    sim.run(3.0);
    assert_eq!(sim.trace(0, 3), Some(vec![1, 3]));
    assert_eq!((sim.free(0, 0), sim.free(1, 1)), (40.0, 40.0));
    // It stays for as long as it is refreshed.
    sim.run(400.0);
    assert_eq!(sim.trace(0, 3), Some(vec![1, 3]));
    assert_eq!(sim.engines[3].lsp_count(), 1);
    // A link fails: the other way is free.
    sim.links[1].1 = false;
    sim.connect();
    sim.run(0.5);
    sim.describe();
    sim.run(3.0);
    assert_eq!(sim.trace(0, 3), Some(vec![2, 3]));
    assert_eq!(sim.free(0, 0), 100.0);
    // It is back, and better. The tunnel moves without an interruption.
    sim.links[1].1 = true;
    sim.connect();
    sim.run(1.0);
    sim.describe();
    for _ in 0..50 {
        sim.run(0.1);
        assert!(sim.trace(0, 3).is_some());
    }
    assert_eq!(sim.trace(0, 3), Some(vec![1, 3]));
    sim.run(5.0);
    assert_eq!(sim.engines[2].lsp_count(), 0);
    // The beginning is gone, which it says.
    sim.engines[0].stop();
    sim.run(1.0);
    for engine in &sim.engines {
        assert_eq!(engine.lsp_count(), 0);
    }
    assert!(sim.labels.iter().all(|labels| labels.list().is_empty()));
}

#[test]
fn rfc3209_bandwidth_goes_to_the_important_ones() {
    let mut first = tunnel(3, 60.0);
    first.path = vec![strict(on_link(0, 1)), strict(own(3))];
    let mut second = TunnelConfig {
        setup: 7,
        hold: 6,
        ..first.clone()
    };
    second.name = "u".into();
    let mut sim = Sim::new(4, &SQUARE, &[(0, first.clone()), (0, second)]);
    sim.describe();
    sim.run(3.0);
    // There is not enough for both, and none may take it from the other.
    assert_eq!(sim.engines[0].counts(), (1, 2, 0));
    assert_eq!(sim.engines[1].counts(), (0, 0, 1));
    assert_eq!(sim.free(1, 1), 40.0);
    let details = sim.engines[0].details();
    assert!(
        details[0].rows[1][3].contains("not enough bandwidth"),
        "{details:?}"
    );

    // The same with one from 2 through 1 that is more important
    let important = TunnelConfig {
        setup: 3,
        hold: 3,
        path: vec![strict(on_link(2, 0)), strict(on_link(0, 1))],
        ..first.clone()
    };
    let mut sim = Sim::new(4, &SQUARE, &[(0, first), (2, important)]);
    sim.describe();
    sim.run(5.0);
    assert_eq!(sim.trace(2, 3), Some(vec![0, 1, 3]));
    assert_eq!(sim.trace(0, 3), None);
}

#[test]
fn rfc3209_paths_without_a_map() {
    // Nobody knows more than the next router, and 1 is only on the way.
    let mut loose = tunnel(3, 0.0);
    loose.path = vec![Step {
        loose: true,
        ..strict(own(2))
    }];
    let mut sim = Sim::new(4, &SQUARE, &[(0, tunnel(3, 0.0)), (1, loose)]);
    let tell = |sim: &mut Sim| {
        sim.route(0, &[(3, 1, 0), (2, 2, 2)]);
        sim.route(1, &[(3, 3, 1), (2, 0, 0)]);
        sim.route(2, &[(3, 3, 3)]);
    };
    tell(&mut sim);
    sim.run(3.0);
    assert_eq!(sim.trace(0, 3), Some(vec![1, 3]));
    assert_eq!(sim.trace(1, 3), Some(vec![0, 2, 3]));
    // The routing table of 1 sends packets back: such a path is refused.
    sim.route(1, &[(3, 0, 0), (2, 0, 0)]);
    sim.run(3.0);
    assert_eq!(sim.trace(0, 3), None);
    // Neither is there one if a router does not know any way.
    sim.engines[1].set_ways([(own(3), None), (own(2), None)].into(), sim.now);
    sim.run(20.0);
    assert_eq!(sim.trace(0, 3), None);
    let details = sim.engines[0].details();
    assert!(
        details[0].rows[0][3].contains("no way to the destination"),
        "{details:?}"
    );
}

#[test]
fn rfc3209_neighbors_that_restart() {
    let mut sim = Sim::new(4, &SQUARE, &[(0, tunnel(3, 1.0))]);
    sim.describe();
    sim.run(5.0);
    assert_eq!(sim.trace(0, 3), Some(vec![1, 3]));
    let before = sim.labels[1].list()[0].label;
    // A new process does not know the LSP. The others notice with the next hello.
    let settings = Settings {
        address: own(1),
        interfaces: vec![("e*".into(), Some(100.0))],
        refresh: Duration::from_secs(30),
        hello: Some(Duration::from_secs(1)),
        tunnels: Vec::new(),
    };
    sim.labels[1].release_all("rsvp");
    sim.engines[1] = Engine::new(settings, "rsvp", sim.labels[1].clone(), sim.now);
    sim.connect();
    sim.run(3.0);
    sim.describe();
    sim.run(5.0);
    assert!(sim.trace(0, 3).is_some());
    assert_ne!(sim.labels[1].list().first().map(|l| l.label), Some(before));
}

#[test]
fn rfc5440_paths_from_somebody_else() {
    let mut tunnel = tunnel(3, 60.0);
    tunnel.ask = true;
    let mut sim = Sim::new(4, &SQUARE, &[(0, tunnel)]);
    sim.run(1.0);
    assert_eq!(sim.trace(0, 3), None);
    sim.answer(0, &[on_link(2, 2), on_link(3, 3)]);
    sim.run(3.0);
    assert_eq!(sim.trace(0, 3), Some(vec![2, 3]));
    // Changes in the network may allow for a better one.
    sim.describe();
    sim.run(1.0);
    sim.answer(0, &[on_link(0, 1), on_link(1, 3)]);
    for _ in 0..60 {
        sim.run(0.1);
        assert!(sim.trace(0, 3).is_some());
    }
    assert_eq!(sim.trace(0, 3), Some(vec![1, 3]));
    assert_eq!(sim.engines[2].lsp_count(), 0);
}
