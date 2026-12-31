use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use iris_auth::IsisAuth;
use iris_types::{InterfaceInfo, NetAddr, SpfDelay};

use crate::engine::{Engine, Export, Group, InterfaceConfig, MetricStyle, Output, Settings};
use crate::packet::Levels;

mod segments;

/// Routers that are connected by links and networks. Link 0 is interface 1 of everybody there.
struct Sim {
    engines: Vec<Engine>,
    /// The routers there, and whether it works
    links: Vec<(Vec<usize>, bool)>,
    now: Instant,
}

const ONE: Levels = Levels {
    one: true,
    two: false,
};
const TWO: Levels = Levels {
    one: false,
    two: true,
};

fn settings(node: usize, area: u8, levels: Levels) -> Settings {
    let interface = InterfaceConfig {
        pattern: "e*".into(),
        levels: Levels::BOTH,
        is_link: true,
        metric: None,
        priority: 64,
        hello_interval: 3,
        multiplier: 3,
        passive: false,
        padding: true,
        bfd: None,
        auth: IsisAuth::None,
        te: Default::default(),
    };
    let network = InterfaceConfig {
        pattern: "n*".into(),
        is_link: false,
        ..interface.clone()
    };
    Settings {
        areas: vec![vec![0x49, area]],
        system: [0, 0, 0, 0, 0, node as u8 + 1],
        levels,
        hostname: Some(format!("r{node}")),
        ipv4: true,
        ipv6: true,
        multi_topology: false,
        metric_style: MetricStyle::Wide,
        interfaces: vec![interface, network],
        auth: [IsisAuth::None, IsisAuth::None],
        overload: false,
        overload_at_start: Duration::ZERO,
        lifetime: 1200,
        refresh: 900,
        lsp_size: 1492,
        leak: Vec::new(),
        traffic_engineering: None,
        router_id: [10, 9, 0, node as u8 + 1].into(),
        segment_routing: None,
        algorithms: Vec::new(),
        locators: Vec::new(),
        fast_reroute: false,
        spf_delay: SpfDelay::default(),
    }
}

fn mac(node: usize) -> [u8; 6] {
    [2, 0, 0, 0, 0, node as u8 + 1]
}

fn own(node: usize, is_v6: bool) -> NetAddr {
    let text = match is_v6 {
        true => format!("2001:db8:{node}::/48"),
        false => format!("10.9.{node}.0/24"),
    };
    text.parse().unwrap()
}

/// Nobody uses it unless the settings say so.
fn loopback(node: usize) -> InterfaceInfo {
    let v4 = format!("10.8.0.{}/32", node + 1).parse().unwrap();
    let v6 = format!("2001:db8:8::{}/128", node + 1).parse().unwrap();
    InterfaceInfo {
        index: 100,
        name: "lo".into(),
        up: true,
        carrier: true,
        loopback: true,
        mtu: 65536,
        addrs: vec![NetAddr::V4(v4), NetAddr::V6(v6)],
        ..InterfaceInfo::default()
    }
}

impl Sim {
    /// Links between two are called e0, e1 and so on, and networks with more n2.
    fn new(all: Vec<Settings>, links: &[&[usize]]) -> Self {
        let now = Instant::now();
        let engines = all.into_iter().map(|s| Engine::new(s, now));
        let mut sim = Self {
            engines: engines.collect(),
            links: links.iter().map(|l| (l.to_vec(), true)).collect(),
            now,
        };
        for node in 0..sim.engines.len() {
            sim.announce(node);
        }
        sim.connect();
        sim
    }

    fn announce(&mut self, node: usize) {
        for is_v6 in [false, true] {
            let export = Export {
                metric: 5,
                level: None,
                tag: Some(node as u32 + 100),
            };
            self.engines[node].set_export(own(node, is_v6), Some(export));
        }
    }

    fn connect(&mut self) {
        for node in 0..self.engines.len() {
            self.connect_node(node, None);
        }
    }

    /// Only this node may know that a link is down.
    fn connect_node(&mut self, node: usize, down: Option<usize>) {
        let own = self.links.iter().enumerate();
        let own = own.filter(|(n, (ends, up))| *up && ends.contains(&node) && down != Some(*n));
        let interfaces = own.map(|(link, (ends, _))| InterfaceInfo {
            index: link as u32 + 1,
            name: format!("{}{link}", if ends.len() == 2 { 'e' } else { 'n' }),
            up: true,
            carrier: true,
            mtu: 1500,
            mac: Some(mac(node)),
            addrs: [
                format!("10.0.{link}.{}/24", node + 1),
                format!("fe80::{link}:{}/64", node + 1),
            ]
            .iter()
            .map(|text| {
                let net: ipnet::IpNet = text.parse().unwrap();
                match net {
                    ipnet::IpNet::V4(net) => NetAddr::V4(net),
                    ipnet::IpNet::V6(net) => NetAddr::V6(net),
                }
            })
            .collect(),
            ..InterfaceInfo::default()
        });
        let interfaces: Vec<_> = interfaces.chain([loopback(node)]).collect();
        self.engines[node].set_interfaces(&interfaces, self.now);
    }

    fn run(&mut self, seconds: u64) {
        for _ in 0..seconds * 10 {
            self.now += Duration::from_millis(100);
            for engine in &mut self.engines {
                engine.tick(self.now);
            }
            for _ in 0..3 {
                self.deliver();
            }
        }
    }

    fn deliver(&mut self) {
        for from in 0..self.engines.len() {
            for output in self.engines[from].take_outputs() {
                let Output::Send { index, pdu, to } = output else {
                    continue;
                };
                let (ends, up) = &self.links[index as usize - 1];
                assert_eq!(to == Group::All, ends.len() == 2);
                assert!(pdu.len() <= 1497);
                for to in ends.iter().filter(|to| *up && **to != from) {
                    self.engines[*to].receive(index, mac(from), &pdu, self.now);
                }
            }
        }
    }

    /// The metric and the gateways
    fn route(&self, node: usize, to: NetAddr) -> Option<(u32, Vec<IpAddr>)> {
        let route = self.engines[node].routes().get(&to.into())?;
        let hops = route.hops.iter().filter_map(|h| h.gateway);
        Some((route.metric, hops.collect()))
    }

    fn check(&self, node: usize, to: usize, metric: u32, hops: &[(usize, usize)]) {
        let v4 = hops
            .iter()
            .map(|(link, node)| format!("10.0.{link}.{}", node + 1));
        let v6 = hops
            .iter()
            .map(|(link, node)| format!("fe80::{link}:{}", node + 1));
        let ips = |all: Vec<String>| all.iter().map(|ip| ip.parse().unwrap()).collect();
        let v4 = (metric, ips(v4.collect()));
        let v6 = (metric, ips(v6.collect()));
        assert_eq!(self.route(node, own(to, false)), Some(v4), "{node} -> {to}");
        assert_eq!(self.route(node, own(to, true)), Some(v6), "{node} -> {to}");
    }

    fn set_link(&mut self, link: usize, up: bool) {
        self.links[link].1 = up;
        self.connect();
    }
}

fn flat(nodes: usize, change: impl Fn(&mut Settings)) -> Vec<Settings> {
    let all = (0..nodes).map(|node| {
        let mut out = settings(node, 1, TWO);
        change(&mut out);
        out
    });
    all.collect()
}

#[test]
fn iso10589_links_and_networks() {
    // 0 - 1 - 3, 0 - 2 - 3, and all but 0 on a network
    let links: [&[usize]; 5] = [&[0, 1], &[1, 3], &[0, 2], &[2, 3], &[1, 2, 3, 4]];
    let password = |s: &mut Settings| {
        s.auth[1] = IsisAuth::Md5("secret".into());
        s.interfaces[0].auth = IsisAuth::Password("hello".into());
    };
    let topologies = |s: &mut Settings| s.multi_topology = true;
    let narrow = |s: &mut Settings| s.metric_style = MetricStyle::Narrow;
    let changes: [&dyn Fn(&mut Settings); 4] = [&|_| {}, &password, &topologies, &narrow];
    for change in changes {
        let mut sim = Sim::new(flat(5, change), &links);
        sim.run(12);
        sim.check(0, 3, 25, &[(0, 1), (2, 2)]);
        sim.check(0, 4, 25, &[(0, 1), (2, 2)]);
        sim.check(4, 0, 25, &[(4, 1), (4, 2)]);
        sim.check(4, 3, 15, &[(4, 3)]);
        assert!(sim.engines.iter().all(Engine::is_quiet));
        assert_eq!(sim.engines[1].neighbor_counts(), (4, 4));
        // The designated router is 4, with the highest address.
        let network = |sim: &Sim, node: usize| sim.engines[node].circuits[&5].network(1);
        assert!((1..5).all(|n| network(&sim, n).unwrap().system[5] == 5));
        sim.set_link(1, false);
        sim.set_link(4, false);
        sim.run(12);
        sim.check(0, 3, 25, &[(2, 2)]);
        sim.check(1, 3, 35, &[(0, 0)]);
        // The LSPs of 4 are still there, but nothing leads to it.
        assert_eq!(sim.route(0, own(4, false)), None);
        sim.set_link(4, true);
        sim.run(12);
        sim.check(1, 3, 15, &[(4, 3)]);
    }
}

#[test]
fn rfc5302_levels() {
    // 0 and 1 in area 1, 2 in area 2 and 3 in area 3
    let mut all = vec![
        settings(0, 1, ONE),
        settings(1, 1, Levels::BOTH),
        settings(2, 2, Levels::BOTH),
        settings(3, 3, TWO),
    ];
    all[1].leak = vec!["10.9.3.0/24".parse().unwrap()];
    let mut sim = Sim::new(all, &[&[0, 1], &[1, 2], &[2, 3]]);
    sim.run(12);
    sim.check(3, 0, 35, &[(2, 2)]);
    sim.check(1, 3, 25, &[(1, 2)]);
    let gateway = vec!["10.0.0.2".parse().unwrap()];
    // Only what is allowed to, and the way to everything else
    let route = |sim: &Sim, net: &str| sim.route(0, net.parse().unwrap());
    assert_eq!(route(&sim, "10.9.3.0/24"), Some((35, gateway.clone())));
    assert_eq!(route(&sim, "10.9.2.0/24"), None);
    assert_eq!(route(&sim, "0.0.0.0/0"), Some((10, gateway)));
    let route = &sim.engines[0].routes()[&own(3, false).into()];
    assert!(route.is_down);
    assert_eq!(route.tag, Some(103));
    // What came from level 2 does not go back there.
    assert_eq!(sim.engines[2].routes()[&own(3, false).into()].metric, 15);
    sim.set_link(1, false);
    sim.run(12);
    assert!(sim.engines[0].routes().is_empty());
}

#[test]
fn takes_over_after_a_restart() {
    let links: [&[usize]; 3] = [&[0, 1], &[1, 2], &[0, 1, 2]];
    let mut sim = Sim::new(flat(3, |_| {}), &links);
    sim.run(12);
    sim.check(0, 2, 15, &[(2, 2)]);
    // Its old LSPs have higher numbers than the new ones.
    for _ in 0..3 {
        sim.engines[2].set_export(own(2, false), None);
        sim.run(3);
        sim.announce(2);
        sim.run(3);
    }
    let mut new = settings(2, 1, TWO);
    new.overload = true;
    sim.engines[2] = Engine::new(new, sim.now);
    sim.announce(2);
    sim.connect();
    sim.run(12);
    sim.check(0, 2, 15, &[(2, 2)]);
    sim.check(2, 0, 15, &[(2, 0)]);
    // It is overloaded, so that nothing goes through it.
    sim.set_link(2, false);
    sim.set_link(0, false);
    sim.run(12);
    sim.check(1, 2, 15, &[(1, 2)]);
    sim.set_link(0, true);
    sim.run(12);
    sim.check(0, 2, 25, &[(0, 1)]);
    // It says goodbye.
    sim.engines[2].goodbye();
    sim.deliver();
    sim.engines[2] = Engine::new(settings(2, 1, ONE), sim.now);
    sim.run(12);
    assert_eq!(sim.route(0, own(2, false)), None);
    // Nobody has to remember that for ever.
    sim.run(120);
    let level = sim.engines[0].levels[1].as_ref().unwrap();
    assert_eq!(level.db.lsps.len(), 2);
}

#[test]
fn nothing_expires_while_everybody_is_there() {
    let all = (0..2).map(|node| Settings {
        lifetime: 60,
        refresh: 45,
        ..settings(node, 1, Levels::BOTH)
    });
    let mut sim = Sim::new(all.collect(), &[&[0, 1]]);
    sim.run(12);
    let number = |sim: &Sim| {
        let level = sim.engines[1].levels[1].as_ref().unwrap();
        level.db.lsps.values().map(|s| s.lsp.entry.sequence).max()
    };
    let before = number(&sim);
    // A network that comes and goes must not keep the rest from being told again.
    let export = Export {
        metric: 5,
        level: None,
        tag: None,
    };
    for round in 0..60 {
        let is_there = round % 2 == 0;
        sim.engines[0].set_export(own(7, false), is_there.then(|| export.clone()));
        sim.run(5);
        sim.check(1, 0, 15, &[(0, 0)]);
        sim.check(0, 1, 15, &[(0, 1)]);
    }
    assert!(number(&sim) > before);
    // Somebody else has let one of ours expire.
    let level = sim.engines[0].levels[1].as_mut().unwrap();
    let own_id = |id: &&crate::packet::LspId| id.node.system[5] == 1;
    let id = *level.db.lsps.keys().find(own_id).unwrap();
    level.db.lsps.remove(&id);
    sim.run(60);
    sim.check(1, 0, 15, &[(0, 0)]);
}

#[test]
fn spreads_over_many_lsps() {
    let mut sim = Sim::new(flat(2, |_| {}), &[&[0, 1]]);
    let prefix = |n: u32| NetAddr::V4(ipnet::Ipv4Net::new((n << 8 | 11 << 24).into(), 24).unwrap());
    let export = |metric| Export {
        metric,
        level: None,
        tag: None,
    };
    for n in 0..5000 {
        sim.engines[0].set_export(prefix(n), Some(export(n)));
    }
    sim.run(12);
    assert_eq!(sim.engines[1].routes().len(), 5002);
    for n in 0..4900 {
        sim.engines[0].set_export(prefix(n), None);
    }
    sim.run(12);
    assert_eq!(sim.engines[1].routes().len(), 102);
}

#[test]
fn rfc5305_attributes() {
    let change = |s: &mut Settings| {
        s.traffic_engineering = Some([10, 9, 0, s.system[5]].into());
        s.interfaces[0].te.bandwidth = Some(1000);
        s.interfaces[0].te.metric = Some(7);
        s.interfaces[0].te.groups = [1, 40].into();
        s.interfaces[1].te.bandwidth = Some(500);
    };
    let mut sim = Sim::new(flat(4, change), &[&[0, 1], &[1, 2, 3]]);
    let free = BTreeMap::from([("e0".to_string(), [5.0; 8])]);
    sim.engines[1].set_free(free);
    sim.run(12);
    let network = sim.engines[0].te_network();
    assert_eq!(network.routers.len(), 4);
    let to = "10.9.0.4".parse().unwrap();
    let (path, cost) = network.path(to, &Default::default()).unwrap();
    let wanted: [IpAddr; 2] = ["10.0.0.2".parse().unwrap(), "10.0.1.4".parse().unwrap()];
    assert_eq!((path, cost), (wanted.to_vec(), 17));
    let back = network.links.iter();
    let mut back = back.filter(|l| l.local == Some(wanted[0]));
    let back = back.next().unwrap();
    assert_eq!((back.free, back.groups.len()), ([5.0; 8], 2));
}

#[test]
fn rfc8706_nobody_notices_a_restart() {
    // 2 speaks for the network; 0 - 1 - 2 - 3, and 1, 2 and 4 on the network
    let links: [&[usize]; 4] = [&[0, 1], &[1, 2], &[2, 3], &[1, 2, 4]];
    let high = |node: usize| {
        let mut s = settings(node, 1, TWO);
        s.interfaces[1].priority = if node == 2 { 100 } else { 64 };
        s
    };
    let mut sim = Sim::new((0..5).map(high).collect(), &links);
    sim.run(20);
    let routes = |sim: &Sim| [0, 1, 3, 4].map(|n| sim.engines[n].routes().clone());
    let before = (routes(&sim), sim.engines[2].routes().clone());
    let generations = |sim: &Sim| [0, 1, 3, 4].map(|n| sim.engines[n].generation());
    let calm = generations(&sim);
    // The old process says that it will be back.
    sim.engines[2].announce_restart();
    sim.deliver();
    sim.deliver();
    assert!(sim.engines[2].is_restart_known());
    // That takes longer than neighbors usually wait.
    let others = [0, 1, 3, 4];
    for _ in 0..200 {
        sim.now += Duration::from_millis(100);
        for node in others {
            sim.engines[node].tick(sim.now);
        }
        sim.deliver();
    }
    let mut new = Engine::new(high(2), sim.now);
    new.begin_restart(sim.now);
    sim.engines[2] = new;
    sim.connect_node(2, None);
    sim.run(3);
    assert!(sim.engines[2].has_rejoined());
    assert_eq!(sim.engines[2].routes(), &before.1);
    assert_eq!(generations(&sim), calm);
    // The others are only told anything once everything else is back.
    let sequence = |sim: &Sim| {
        let level = sim.engines[0].levels[1].as_ref().unwrap();
        let own = level
            .db
            .lsps
            .iter()
            .filter(|(id, _)| id.node.system[5] == 3);
        own.map(|(_, s)| (s.lsp.entry.sequence, s.is_purged()))
            .collect::<Vec<_>>()
    };
    let first = sequence(&sim);
    assert_eq!(first.len(), 2);
    sim.announce(2);
    let now = sim.now;
    sim.engines[2].finish_restart_at(now);
    sim.run(12);
    assert!(
        sequence(&sim)
            .iter()
            .zip(&first)
            .all(|(new, old)| new > old && !new.1)
    );
    assert_eq!((routes(&sim), sim.engines[2].routes().clone()), before);

    // Without an announcement, the neighbors still wait as long as they do anyway.
    let mut new = Engine::new(high(2), sim.now);
    new.begin_restart(sim.now);
    sim.engines[2] = new;
    let calm = generations(&sim);
    sim.connect_node(2, None);
    sim.run(4);
    assert!(sim.engines[2].has_rejoined());
    assert_eq!(generations(&sim), calm);
    // If somebody is gone, there is no point in waiting longer than the others do.
    let mut new = Engine::new(high(2), sim.now);
    new.begin_restart(sim.now);
    sim.engines[2] = new;
    sim.set_link(2, false);
    sim.run(4);
    assert!(!sim.engines[2].has_rejoined());
    sim.run(8);
    assert!(sim.engines[2].has_rejoined() && sim.engines[2].is_overloaded());
}
