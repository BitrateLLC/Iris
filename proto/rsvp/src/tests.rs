use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ipnet::Ipv4Net;
use iris_core::{
    Constraints, LabelTable, PathStep, TeEnd, TeLink, TeNetwork, TunnelOrder, TunnelOrders,
};
use iris_types::{InterfaceInfo, NetAddr};

use crate::engine::{Engine, Output, ProtectionConfig, Settings, TunnelConfig};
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
    /// Whether the routing tables have the ways to all routers, and what the engines know of them
    is_routed: bool,
    ways: Vec<BTreeMap<Ipv4Addr, Option<(u32, Ipv4Addr)>>>,
    /// How many packets there were, and one of how many is lost
    count: usize,
    loss: usize,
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
        protection: None,
        routes: Vec::new(),
    }
}

fn settings(node: usize, tunnels: Vec<TunnelConfig>) -> Settings {
    Settings {
        address: own(node),
        interfaces: vec![("e*".into(), Some(100.0))],
        refresh: Duration::from_secs(30),
        hello: Some(Duration::from_secs(1)),
        reduce: true,
        node_hello: Duration::from_secs(9),
        tunnels,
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
        Self::with(nodes, links, tunnels, |_| {})
    }

    fn with(
        nodes: usize,
        links: &[[usize; 2]],
        tunnels: &[(usize, TunnelConfig)],
        change: impl Fn(&mut Settings),
    ) -> Self {
        let now = Instant::now();
        let labels: Vec<_> = (0..nodes).map(|_| LabelTable::default()).collect();
        let engines = labels.iter().enumerate().map(|(node, labels)| {
            let own_tunnels = tunnels.iter().filter(|(at, _)| *at == node);
            let mut settings = settings(node, own_tunnels.map(|(_, t)| t.clone()).collect());
            change(&mut settings);
            Engine::new(settings, "rsvp", labels.clone(), now)
        });
        let mut sim = Self {
            engines: engines.collect(),
            labels,
            links: links.iter().map(|ends| (*ends, true)).collect(),
            now,
            is_routed: false,
            ways: vec![BTreeMap::new(); nodes],
            count: 0,
            loss: usize::MAX,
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
                ..TeNetwork::default()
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
                if self.is_routed {
                    let wanted = self.engines[node].wanted_ways().iter();
                    let ways = wanted.map(|to| (*to, self.way(node, *to)));
                    let ways: BTreeMap<_, _> = ways.collect();
                    if ways != self.ways[node] {
                        self.ways[node].clone_from(&ways);
                        self.engines[node].set_ways(ways, self.now);
                    }
                }
                for output in self.engines[node].take_outputs() {
                    self.count += 1;
                    let number = self.count.wrapping_mul(0x9e37_79b1) >> 9;
                    if !number.is_multiple_of(self.loss) {
                        self.deliver(node, output);
                    }
                }
            }
        }
    }

    fn other(&self, link: usize, node: usize) -> Option<usize> {
        let (ends, up) = self.links[link];
        let other = if ends[0] == node { ends[1] } else { ends[0] };
        up.then_some(other)
    }

    /// The interface and the next router on the shortest way
    fn way(&self, from: usize, to: Ipv4Addr) -> Option<(u32, Ipv4Addr)> {
        let mut costs = vec![u32::MAX; self.engines.len()];
        let end = (0..costs.len()).find(|node| {
            let on_links = (0..self.links.len()).any(|link| on_link(link, *node) == to);
            own(*node) == to || on_links
        })?;
        costs[end] = 0;
        for _ in 0..costs.len() {
            for (link, (ends, _)) in self.links.iter().enumerate().filter(|(_, (_, up))| *up) {
                for [a, b] in [*ends, [ends[1], ends[0]]] {
                    costs[a] = costs[a].min(costs[b].saturating_add(link as u32 + 1));
                }
            }
        }
        let all = self.links.iter().enumerate();
        let near = all.filter(|(_, (ends, up))| *up && ends.contains(&from));
        let near = near.map(|(link, _)| (link, self.other(link, from).expect("it is up")));
        let best = near.min_by_key(|(link, node)| costs[*node].saturating_add(*link as u32 + 1));
        let (link, node) = best.filter(|(_, node)| costs[*node] != u32::MAX)?;
        Some((10 + link as u32, on_link(link, node)))
    }

    /// Brings a packet to whoever takes it.
    fn deliver(&mut self, mut node: usize, output: Output) {
        let mut hop = (output.packet.interface, output.neighbor);
        let mut labels = output.labels;
        let mut packet = output.packet;
        for _ in 0..20 {
            let link = hop.0 as usize - 10;
            let Some(next) = self.other(link, node) else {
                return;
            };
            assert_eq!(hop.1, on_link(link, next));
            node = next;
            if !labels.is_empty() {
                let label = labels.remove(0);
                let known = self.labels[node].list();
                let entry = known.into_iter().find(|e| e.label == label);
                let Some(to) = entry.and_then(|e| e.hops).map(|hops| hops[0].clone()) else {
                    return;
                };
                labels.splice(..0, to.labels.iter().copied());
                let interface = to.interface.unwrap()[1..].parse::<u32>().unwrap() + 10;
                let Some(std::net::IpAddr::V4(gateway)) = to.gateway else {
                    return;
                };
                hop = (interface, gateway);
                continue;
            }
            packet.interface = hop.0;
            let std::net::IpAddr::V4(to) = packet.destination else {
                return;
            };
            let is_ours = |link| on_link(link, node) == to;
            if packet.alert || own(node) == to || (0..self.links.len()).any(is_ours) {
                let received = iris_sys::raw::Packet::from_ipv4(hop.0, &packet.with_header(46));
                assert_eq!(received.as_ref(), Some(&packet));
                self.engines[node].receive(&packet, self.now);
                return;
            }
            let Some(way) = self.way(node, to) else {
                return;
            };
            hop = way;
        }
        panic!("a packet goes around in circles");
    }

    /// Runs until something is true, and returns how long it took.
    fn wait(&mut self, limit: f32, is_done: impl Fn(&Self) -> bool) -> f32 {
        let begin = self.now;
        while !is_done(self) {
            let passed = (self.now - begin).as_secs_f32();
            assert!(passed < limit, "nothing happens in {limit} s");
            self.run(0.5);
        }
        (self.now - begin).as_secs_f32()
    }

    /// How many LSPs of the tunnel that is configured lead to or through a router
    fn lsps(&self, node: usize) -> usize {
        let all = self.detail(node, 1);
        all.iter()
            .filter(|row| row[0].contains("tunnel 1 "))
            .count()
    }

    fn detail(&self, node: usize, section: usize) -> Vec<Vec<String>> {
        self.engines[node].details().swap_remove(section).rows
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
        let mut labels = Vec::new();
        loop {
            let name = hop.interface.as_ref().unwrap();
            at = self.other(name[1..].parse().unwrap(), at)?;
            out.push(at);
            labels.splice(..0, hop.labels.iter().copied());
            if labels.is_empty() {
                return Some(out);
            }
            let label = labels.remove(0);
            let all = self.labels[at].list();
            hop = all.into_iter().find(|e| e.label == label)?.hops?[0].clone();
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
fn a_destination_can_become_an_own_address() {
    let mut sim = Sim::new(4, &SQUARE, &[(0, tunnel(3, 0.0))]);
    sim.route(0, &[(3, 1, 0)]);
    sim.route(1, &[(3, 3, 1)]);
    sim.run(3.0);
    assert_eq!(sim.trace(0, 3), Some(vec![1, 3]));
    let info = |index, name: &str, address, len| InterfaceInfo {
        index,
        name: name.into(),
        up: true,
        carrier: true,
        mtu: 1500,
        addrs: vec![NetAddr::V4(Ipv4Net::new(address, len).unwrap())],
        ..InterfaceInfo::default()
    };
    let own = [
        info(1, "lo", own(0), 32),
        info(2, "lo2", own(3), 32),
        info(10, "e0", on_link(0, 0), 24),
        info(12, "e2", on_link(2, 0), 24),
    ];
    sim.engines[0].set_interfaces(&own, sim.now);
    sim.route(0, &[(3, 2, 2)]);
    sim.run(3.0);
    assert_eq!(sim.trace(0, 3), None);
}

#[test]
fn rfc3209_neighbors_that_restart() {
    let mut sim = Sim::new(4, &SQUARE, &[(0, tunnel(3, 1.0))]);
    sim.describe();
    sim.run(5.0);
    assert_eq!(sim.trace(0, 3), Some(vec![1, 3]));
    let before = sim.labels[1].list()[0].label;
    // A new process does not know the LSP. The others notice with the next hello.
    sim.labels[1].release_all("rsvp");
    sim.engines[1] = Engine::new(
        settings(1, Vec::new()),
        "rsvp",
        sim.labels[1].clone(),
        sim.now,
    );
    sim.connect();
    sim.run(3.0);
    sim.describe();
    sim.run(5.0);
    assert!(sim.trace(0, 3).is_some());
    assert_ne!(sim.labels[1].list().first().map(|l| l.label), Some(before));
    // That was all: they do not go on telling each other about restarts.
    let lsp = |sim: &Sim| sim.engines[0].states()["t"].number;
    let known = lsp(&sim);
    sim.run(10.0);
    assert_eq!(lsp(&sim), known);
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

#[test]
fn rfc8231_servers_control_tunnels() {
    let mut mine = tunnel(3, 60.0);
    mine.ask = true;
    let mut sim = Sim::new(4, &SQUARE, &[(0, mine)]);
    sim.describe();
    sim.run(1.0);
    let order = |to: usize, path: &[Ipv4Addr], bandwidth| {
        let steps = path.iter().map(|address| PathStep {
            address: (*address).into(),
            loose: false,
        });
        TunnelOrder {
            to: own(to).into(),
            path: steps.collect(),
            wanted: Constraints {
                bandwidth,
                priority: 7,
                ..Constraints::default()
            },
            hold: 7,
        }
    };
    let over = |link: usize, middle: usize| [on_link(link, middle), on_link(link + 1, 3)];
    let mut orders = TunnelOrders::default();
    let state = |sim: &Sim, name: &str| sim.engines[0].states().remove(name);
    assert!(state(&sim, "t").is_some_and(|s| s.is_delegated && !s.is_up));
    let first = order(3, &over(2, 2), 60.0);
    orders.changed.insert("t".into(), first.clone());
    sim.engines[0].set_orders(&orders, sim.now);
    sim.run(3.0);
    assert_eq!(sim.trace(0, 3), Some(vec![2, 3]));
    let now = state(&sim, "t").unwrap();
    assert_eq!((now.is_up, &now.path), (true, &first.path));
    // It moves, and another one takes its place.
    orders
        .changed
        .insert("t".into(), order(3, &over(0, 1), 70.0));
    let new = order(3, &over(2, 2), 80.0);
    orders.created.insert("new".into(), new);
    sim.engines[0].set_orders(&orders, sim.now);
    for _ in 0..80 {
        sim.run(0.1);
        assert!(sim.trace(0, 3).is_some());
    }
    assert_eq!((sim.free(0, 0), sim.free(0, 2)), (30.0, 20.0));
    assert!(state(&sim, "new").is_some_and(|s| s.is_up && !s.is_delegated));
    // No path: there must not be an LSP.
    orders.changed.insert("t".into(), order(3, &[], 70.0));
    orders.created.clear();
    sim.engines[0].set_orders(&orders, sim.now);
    sim.run(3.0);
    for engine in &sim.engines {
        assert_eq!(engine.lsp_count(), 0);
    }
    assert!(state(&sim, "new").is_none());
    // Without the server, it asks for a path as before.
    sim.engines[0].take_questions();
    sim.engines[0].set_orders(&TunnelOrders::default(), sim.now);
    assert_eq!(sim.engines[0].take_questions().len(), 1);
}

#[test]
fn rfc2961_messages_arrive_and_are_not_repeated() {
    let line = [[0, 1], [1, 2]];
    let mut counts = Vec::new();
    for reduce in [false, true] {
        let mut sim = Sim::with(3, &line, &[(0, tunnel(2, 1.0))], |settings| {
            settings.reduce = reduce;
            settings.hello = None;
        });
        sim.is_routed = true;
        sim.describe();
        sim.run(60.0);
        assert_eq!(sim.trace(0, 2), Some(vec![1, 2]));
        // Much longer than what would be enough to forget it
        sim.count = 0;
        sim.run(3600.0);
        assert_eq!(sim.trace(0, 2), Some(vec![1, 2]));
        assert_eq!(sim.engines[2].lsp_count(), 1);
        counts.push(sim.count);
    }
    // RFC 8370: only hellos, and four messages for each refresh
    assert!(counts[0] > 400 && counts[1] < 1700, "{counts:?}");

    // Every third packet is lost, which does not take long to notice.
    let mut sim = Sim::new(3, &line, &[(0, tunnel(2, 1.0))]);
    (sim.is_routed, sim.loss) = (true, 3);
    sim.describe();
    let time = sim.wait(10.0, |sim| sim.trace(0, 2).is_some());
    assert!(time <= 6.0, "{time}");
    sim.engines[0].stop();
    sim.run(8.0);
    assert_eq!(sim.engines[2].lsp_count(), 0);
}

/// 0 - 1 - 2 - 3 is the best way, 0 - 4 - 2 a way around 1, and 2 - 5 - 3 one around the last
/// link.
const LADDER: [[usize; 2]; 7] = [[0, 1], [1, 2], [2, 3], [0, 4], [4, 2], [2, 5], [5, 3]];

fn protected(node: bool, bandwidth: bool) -> TunnelConfig {
    TunnelConfig {
        protection: Some(ProtectionConfig { node, bandwidth }),
        ..tunnel(3, 60.0)
    }
}

fn ladder(tunnel: TunnelConfig, change: impl Fn(&mut Settings)) -> Sim {
    let mut sim = Sim::with(6, &LADDER, &[(0, tunnel)], change);
    sim.is_routed = true;
    sim.describe();
    // Until everybody knows everybody
    sim.run(40.0);
    assert_eq!(sim.trace(0, 3), Some(vec![1, 2, 3]));
    assert_eq!(sim.detail(0, 0)[0][4], "ready");
    sim
}

/// A link fails, and packets get through at once.
fn fail(sim: &mut Sim, link: usize, path: &[usize]) {
    sim.links[link].1 = false;
    sim.connect();
    assert_eq!(sim.trace(0, 3).as_deref(), Some(path));
}

#[test]
fn rfc4090_bypasses_around_links() {
    for reduce in [true, false] {
        let mut sim = ladder(protected(false, false), |s| s.reduce = reduce);
        // 1 sends everything back, and around itself to 2.
        fail(&mut sim, 1, &[1, 0, 4, 2, 3]);
        sim.run(1.0);
        assert_eq!(sim.trace(0, 3), Some(vec![1, 0, 4, 2, 3]));
        assert_eq!(sim.detail(0, 0)[0][4], "in use");
        // The beginning finds a better way, without an interruption, even if nobody says
        // anything about the link.
        if reduce {
            sim.describe();
        }
        for _ in 0..80 {
            sim.run(0.1);
            assert!(sim.trace(0, 3).is_some());
        }
        assert_eq!(sim.trace(0, 3), Some(vec![4, 2, 3]));
        sim.engines[0].stop();
        sim.run(20.0);
        assert_eq!(sim.lsps(3), 0);
    }
}

#[test]
fn rfc4090_bypasses_around_routers() {
    for reduce in [true, false] {
        let mut sim = ladder(protected(true, false), |s| s.reduce = reduce);
        let bypasses = sim.detail(0, 2);
        assert_eq!(bypasses[0][0], own(2).to_string(), "{bypasses:?}");
        // 1 fails.
        sim.links[1].1 = false;
        fail(&mut sim, 0, &[4, 2, 3]);
        for _ in 0..60 {
            sim.run(10.0);
            assert_eq!(sim.trace(0, 3), Some(vec![4, 2, 3]));
        }
        // RFC 9705: 1 does not wait for messages that do not come.
        assert_eq!(sim.lsps(1), 0);
        // The end is there once, and so is the router in front of it.
        assert_eq!(sim.lsps(3), 1);
        sim.describe();
        sim.run(10.0);
        assert_eq!(sim.trace(0, 3), Some(vec![4, 2, 3]));
        assert_eq!(sim.detail(0, 0)[0][4], "ready");
    }
}

#[test]
fn rfc4090_fixed_paths_come_back() {
    let mut fixed = protected(false, true);
    fixed.path = [(0, 1), (1, 2), (2, 3)]
        .map(|(link, node)| strict(on_link(link, node)))
        .into();
    let mut sim = ladder(fixed, |_| {});
    // The bypass has the bandwidth, too.
    assert_eq!((sim.free(0, 3), sim.free(4, 4)), (40.0, 40.0));
    assert_eq!(sim.free(2, 5), 40.0);
    fail(&mut sim, 0, &[4, 2, 1, 2, 3]);
    sim.describe();
    // Nobody forgets it while there is nothing better.
    for _ in 0..60 {
        sim.run(10.0);
        assert_eq!(sim.trace(0, 3), Some(vec![4, 2, 1, 2, 3]));
    }
    // The link is there again.
    sim.links[0].1 = true;
    sim.connect();
    sim.describe();
    sim.wait(90.0, |sim| sim.trace(0, 3) == Some(vec![1, 2, 3]));
    sim.run(10.0);
    assert_eq!(sim.lsps(3), 1);
    assert_eq!(sim.detail(0, 0)[0][4], "ready");
}

#[test]
fn rfc4090_links_that_come_back_soon() {
    let mut sim = ladder(protected(false, false), |_| {});
    fail(&mut sim, 1, &[1, 0, 4, 2, 3]);
    sim.run(1.0);
    sim.links[1].1 = true;
    sim.connect();
    sim.run(10.0);
    assert_eq!(sim.trace(0, 3), Some(vec![1, 2, 3]));
    assert_eq!(sim.detail(0, 0)[0][4], "ready");
}

#[test]
fn rfc9705_nothing_stays_behind() {
    // The tunnel ends before anybody could send anything through the bypass.
    let mut sim = ladder(protected(true, false), |_| {});
    sim.links[1].1 = false;
    fail(&mut sim, 0, &[4, 2, 3]);
    sim.engines[0].stop();
    sim.run(5.0);
    for node in [1, 3] {
        assert_eq!(sim.lsps(node), 0, "{node}");
    }
    // Without a bypass, everybody behind the link forgets it.
    let mut sim = ladder(protected(true, false), |_| {});
    for link in [0, 3, 1] {
        sim.links[link].1 = false;
    }
    sim.connect();
    sim.run(60.0);
    for node in [0, 1, 3, 4] {
        assert_eq!(sim.lsps(node), 0, "{node}");
    }
}

#[test]
fn rfc9705_routers_that_are_left_out() {
    // 1 has a bypass to 3 over 0 and 4, so that 2 is not on the path any more.
    let links = [[0, 1], [1, 2], [2, 3], [0, 4], [2, 4], [3, 4]];
    let mut sim = Sim::with(5, &links, &[(0, protected(true, false))], |_| {});
    sim.is_routed = true;
    sim.describe();
    sim.run(40.0);
    assert_eq!(sim.trace(0, 3), Some(vec![1, 2, 3]));
    fail(&mut sim, 1, &[1, 0, 4, 3]);
    sim.run(1.0);
    assert_eq!(sim.trace(0, 3), Some(vec![1, 0, 4, 3]));
    assert_eq!((sim.lsps(2), sim.lsps(3)), (0, 1));
    sim.describe();
    sim.run(60.0);
    assert_eq!(sim.trace(0, 3), Some(vec![4, 3]));
    assert_eq!((sim.lsps(1), sim.lsps(2), sim.lsps(3)), (0, 0, 1));
}
