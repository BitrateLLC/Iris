use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use ipnet::IpNet;
use iris_auth::MacAlgorithm;
use iris_types::{InterfaceInfo, NetAddr};

use crate::engine::{Engine, Export, InterfaceConfig, Output, Role, Settings, State};
use crate::packet::*;
use crate::thrift::{Struct, Value};

/// Nodes and links between them. Link 0 is interface 1 at both ends.
struct Sim {
    engines: Vec<Engine>,
    /// The nodes there, and whether it works
    links: Vec<(Vec<usize>, bool)>,
    now: Instant,
    /// How many descriptions of what is below have been sent
    flooded: usize,
}

fn settings(node: usize, role: Role) -> Settings {
    let interface = InterfaceConfig {
        pattern: "e*".into(),
        metric: 1,
        bandwidth: 100,
        passive: false,
        bfd: None,
    };
    Settings {
        system: node as u64 + 1,
        hostname: Some(format!("r{node}")),
        role,
        pod: 0,
        overload: false,
        flood_reduction: true,
        discard: true,
        holdtime: 3,
        lifetime: 604_800,
        ipv4: true,
        ipv6: true,
        interfaces: vec![interface],
        auth: Vec::new(),
        origin_auth: Vec::new(),
    }
}

fn own(node: usize, is_v6: bool) -> IpNet {
    let text = match is_v6 {
        true => format!("2001:db8:{node}::/48"),
        false => format!("10.9.{node}.0/24"),
    };
    text.parse().unwrap()
}

impl Sim {
    fn new(all: Vec<Settings>, links: &[&[usize]]) -> Self {
        let now = Instant::now();
        let mut sim = Self {
            engines: all.into_iter().map(|s| Engine::new(s, now)).collect(),
            links: links.iter().map(|l| (l.to_vec(), true)).collect(),
            now,
            flooded: 0,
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
                metric: 1,
                tag: Some(node as u64 + 100),
            };
            self.engines[node].set_export(NetAddr::from(own(node, is_v6)), Some(export));
        }
    }

    fn connect(&mut self) {
        for node in 0..self.engines.len() {
            let own = self.links.iter().enumerate();
            let own = own.filter(|(_, (ends, up))| *up && ends.contains(&node));
            let interfaces = own.map(|(link, _)| InterfaceInfo {
                index: link as u32 + 1,
                name: format!("e{link}"),
                up: true,
                carrier: true,
                mtu: 1500,
                addrs: vec![
                    match format!("10.0.{link}.{}/24", node + 1).parse().unwrap() {
                        IpNet::V4(net) => NetAddr::V4(net),
                        IpNet::V6(net) => NetAddr::V6(net),
                    },
                    match format!("fe80::{link}:{:x}/64", node + 1).parse().unwrap() {
                        IpNet::V4(net) => NetAddr::V4(net),
                        IpNet::V6(net) => NetAddr::V6(net),
                    },
                ],
                ..InterfaceInfo::default()
            });
            let interfaces: Vec<_> = interfaces.collect();
            self.engines[node].set_interfaces(&interfaces, self.now);
        }
    }

    fn run(&mut self, seconds: u64) {
        for _ in 0..seconds * 10 {
            self.now += Duration::from_millis(100);
            for engine in &mut self.engines {
                engine.tick(self.now);
            }
            for _ in 0..4 {
                self.deliver();
                self.engines.iter_mut().for_each(Engine::poll);
            }
        }
    }

    fn deliver(&mut self) {
        for from in 0..self.engines.len() {
            for output in self.engines[from].take_outputs() {
                let Output::Send {
                    index,
                    is_lie,
                    source,
                    destination,
                    data,
                } = output
                else {
                    continue;
                };
                assert!(data.len() <= 1452, "{}", data.len());
                assert_eq!(destination.ip().is_multicast(), is_lie);
                let keys = &self.engines[from].settings.auth;
                self.flooded += usize::from(open(keys, &data).unwrap().lifetime.is_some());
                let (ends, up) = &self.links[index as usize - 1];
                for to in ends.iter().filter(|to| *up && **to != from) {
                    self.engines[*to].receive(index, source, 1, is_lie, &data, self.now);
                }
            }
        }
    }

    fn set_link(&mut self, link: usize, up: bool) {
        self.links[link].1 = up;
        self.connect();
    }

    fn levels(&self) -> Vec<Option<u8>> {
        self.engines.iter().map(|e| e.ztp.level()).collect()
    }

    /// The nodes that the route goes to next, and the share of each
    fn next(&self, node: usize, to: &str) -> Option<Vec<(usize, u8)>> {
        let route = self.engines[node].routes.get(&to.parse().unwrap())?;
        let hops = route.hops.iter().map(|hop| {
            let last = match hop.gateway.unwrap() {
                IpAddr::V4(ip) => ip.octets()[3].into(),
                IpAddr::V6(ip) => ip.segments()[7],
            };
            (usize::from(last) - 1, hop.weight)
        });
        let mut hops: Vec<_> = hops.collect();
        hops.sort_unstable();
        Some(hops)
    }

    /// Follows a packet, choosing the way at random. `None` if it gets lost.
    fn follow(&self, from: usize, to: usize, is_v6: bool, seed: usize) -> Option<usize> {
        let target = own(to, is_v6);
        let mut node = from;
        for steps in 0..10 {
            if node == to {
                return Some(steps);
            }
            let routes = self.engines[node].routes.iter();
            let (net, _) = routes
                .filter(|(net, _)| net.contains(&target))
                .max_by_key(|(net, _)| net.prefix_len())?;
            let hops = self.next(node, &net.to_string())?;
            node = hops.get((seed + steps) % hops.len().max(1))?.0;
        }
        None
    }

    /// Nothing gets lost between any of these, whichever way it goes.
    fn check(&self, nodes: impl Iterator<Item = usize> + Clone) {
        for from in nodes.clone() {
            for to in nodes.clone().filter(|to| *to != from) {
                for seed in 0..4 {
                    for is_v6 in [false, true] {
                        let steps = self.follow(from, to, is_v6, seed);
                        assert!(steps.is_some(), "{from} -> {to} ({seed}, {is_v6})");
                    }
                }
            }
        }
    }
}

/// 0 and 1 at the top, then 2 to 5, and 6 to 9 at the bottom. There are two pods.
const FABRIC: [&[usize]; 16] = [
    &[0, 2],
    &[0, 3],
    &[0, 4],
    &[0, 5],
    &[1, 2],
    &[1, 3],
    &[1, 4],
    &[1, 5],
    &[2, 6],
    &[2, 7],
    &[3, 6],
    &[3, 7],
    &[4, 8],
    &[4, 9],
    &[5, 8],
    &[5, 9],
];

fn fabric(change: impl Fn(&mut Settings)) -> Vec<Settings> {
    let all = (0..10).map(|node| {
        let role = if node < 2 { Role::Top } else { Role::Auto };
        let mut settings = settings(node, role);
        change(&mut settings);
        settings
    });
    all.collect()
}

fn key(id: u32) -> Key {
    Key {
        id,
        algorithm: MacAlgorithm::HmacSha256,
        secret: format!("secret {id}"),
    }
}

#[test]
fn rfc9692_packets() {
    let id = TieId {
        direction: Direction::North,
        origin: 0x1234,
        kind: kind::PREFIX,
        number: 3,
    };
    let attributes = Attributes {
        tags: BTreeSet::from([1, u64::MAX]),
        clock: Some(Clock {
            seconds: 5,
            nanoseconds: 6,
            transaction: Some(7),
        }),
        is_loopback: true,
        is_attached: false,
        link: Some(8),
        ..Attributes::new(9)
    };
    let prefixes = [
        (own(1, false), attributes.clone()),
        (own(1, true), attributes),
        ("0.0.0.0/0".parse().unwrap(), Attributes::new(1)),
    ];
    let packet = Packet {
        sender: 0x1234,
        level: Some(24),
        body: Body::Tie(Tie {
            id,
            seq: 99,
            lifetime: Some(600),
            element: Element::Prefixes(prefixes.into()),
        }),
    };
    let data = packet.write();
    assert_eq!(Packet::read(&data), Some(packet));
    for len in 0..data.len() {
        assert_eq!(Packet::read(&data[..len]), None);
    }
    // Fields that nobody knows are skipped, however they look.
    let Some(Value::Struct(header)) = Struct::parse(&data).unwrap().get(1).cloned() else {
        panic!("no header");
    };
    let odd = Value::Map(vec![(Value::I16(1), Value::Set(vec![Value::Bool(true)]))]);
    let header = Value::Struct(header.with(99, odd));
    let mut newer = Vec::new();
    Struct::parse(&data)
        .unwrap()
        .with(1, header)
        .write(&mut newer);
    assert_eq!(Packet::read(&newer), Packet::read(&data));

    let nonces = Nonces {
        local: 1,
        remote: 2,
    };
    let (inner, outer) = ([key(5)], [key(6), key(7)]);
    let raw = seal_origin(&inner, &data);
    let sealed = seal(&outer, 3, nonces, Some(500), &raw);
    let opened = open(&outer, &sealed).unwrap();
    assert_eq!((opened.nonces, opened.lifetime), (nonces, Some(500)));
    assert_eq!(open_origin(&inner, opened.data), Ok(&data[..]));
    // Whoever does not care can still read it.
    assert_eq!(open(&[], &sealed).unwrap(), opened);
    assert!(open_origin(&[key(6)], opened.data).is_err());
    assert!(open(&outer[1..], &sealed).is_err());
    for byte in 0..sealed.len() {
        let mut changed = sealed.clone();
        changed[byte] ^= 1;
        // Nobody looks at the number and what is reserved.
        assert_eq!(open(&outer, &changed).is_ok(), (2..5).contains(&byte));
    }
}

#[test]
fn rfc9692_fabric() {
    let secure = |s: &mut Settings| {
        s.auth = vec![key(1)];
        s.origin_auth = vec![key(2)];
        if s.system > 6 {
            s.role = Role::Leaf;
        }
    };
    let changes: [&dyn Fn(&mut Settings); 2] = [&|_| {}, &secure];
    for (n, change) in changes.iter().enumerate() {
        let mut sim = Sim::new(fabric(change), &FABRIC);
        sim.run(12);
        let bottom = if n == 0 { Some(22) } else { Some(0) };
        let mut levels = vec![Some(24); 2];
        levels.extend([Some(23); 4]);
        levels.extend([bottom; 4]);
        assert_eq!(sim.levels(), levels);
        sim.check(2..10);
        // Those at the bottom only know a way up.
        assert_eq!(sim.next(6, "0.0.0.0/0"), Some(vec![(2, 1), (3, 1)]));
        assert_eq!(sim.next(6, "::/0"), Some(vec![(2, 1), (3, 1)]));
        assert_eq!(sim.next(6, "10.9.7.0/24"), None);
        // The top knows everything below, and drops the rest.
        assert_eq!(sim.next(0, "10.9.6.0/24"), Some(vec![(2, 1), (3, 1)]));
        assert_eq!(sim.next(0, "0.0.0.0/0"), Some(vec![]));
        let route = &sim.engines[0].routes[&own(6, true)];
        assert_eq!((route.metric, route.tag, route.from), (3, Some(106), 7));

        // 2 cannot reach 6 any more, so 3 says that it can.
        sim.set_link(8, false);
        sim.run(8);
        sim.check(2..10);
        assert_eq!(sim.next(7, "10.9.6.0/24"), Some(vec![(3, 1)]));
        assert_eq!(sim.next(7, "0.0.0.0/0"), Some(vec![(2, 1), (3, 1)]));
        assert_eq!(sim.next(8, "10.9.6.0/24"), None);
        sim.set_link(8, true);
        sim.run(8);
        assert_eq!(sim.next(7, "10.9.6.0/24"), None);

        // 2 has no way up, and does not say that it has one.
        sim.set_link(0, false);
        sim.set_link(4, false);
        sim.run(8);
        sim.check(6..10);
        assert_eq!(sim.next(6, "0.0.0.0/0"), Some(vec![(3, 1)]));
        sim.set_link(0, true);
        sim.set_link(4, true);
        sim.run(8);
        sim.check(2..10);
    }
}

#[test]
fn floods_little_but_to_everybody() {
    let count = |is_on: bool| {
        // Four above each, and four above those
        let mut all: Vec<Settings> = (0..4).map(|n| settings(n, Role::Top)).collect();
        all.extend((4..12).map(|n| settings(n, Role::Auto)));
        all.iter_mut().for_each(|s| s.flood_reduction = is_on);
        let mut links: Vec<Vec<usize>> = Vec::new();
        for spine in 4..8 {
            links.extend((0..4).chain(8..12).map(|other| vec![spine, other]));
        }
        let links: Vec<&[usize]> = links.iter().map(|l| &l[..]).collect();
        let mut sim = Sim::new(all, &links);
        sim.run(12);
        sim.check(4..12);
        // Everybody at the top knows the same, even if somebody changes.
        sim.flooded = 0;
        for _ in 0..3 {
            sim.engines[8].set_export(NetAddr::from(own(8, false)), None);
            sim.run(5);
            assert!((0..4).all(|top| sim.next(top, "10.9.8.0/24").is_none()));
            sim.announce(8);
            sim.run(5);
            assert!((0..4).all(|top| sim.next(top, "10.9.8.0/24").unwrap().len() == 4));
        }
        let repeaters = sim.engines[8].links.values().filter(|l| l.is_repeater);
        assert_eq!(repeaters.count(), if is_on { 2 } else { 4 });
        sim.flooded
    };
    // Four go up from the bottom, and then four from each that passes them on.
    let changes = 6;
    assert_eq!(count(false), changes * (4 + 4 * 4));
    assert_eq!(count(true), changes * (4 + 2 * 4));
}

#[test]
fn takes_over_after_a_restart() {
    let mut sim = Sim::new(fabric(|_| {}), &FABRIC);
    sim.run(12);
    for _ in 0..3 {
        sim.engines[6].set_export(NetAddr::from(own(6, false)), None);
        sim.run(2);
        sim.announce(6);
        sim.run(2);
    }
    // 6 starts again with less, and 2 and 3 as well, so that only the top still knows 6.
    for node in [2, 3, 6] {
        let mut new = settings(node, Role::Auto);
        // Nothing here has numbers as high as those from before.
        new.hostname = None;
        sim.engines[node] = Engine::new(new, sim.now);
        if node != 6 {
            sim.announce(node);
        }
    }
    let other = "10.9.99.0/24".parse::<IpNet>().unwrap();
    let export = Export {
        metric: 1,
        tag: None,
    };
    sim.engines[6].set_export(NetAddr::from(other), Some(export));
    sim.connect();
    sim.run(20);
    for top in 0..2 {
        assert_eq!(sim.next(top, "10.9.99.0/24").unwrap().len(), 2);
        assert_eq!(sim.next(top, "10.9.6.0/24"), None);
    }
    sim.engines[6].goodbye();
    sim.deliver();
    assert!(sim.engines[2].neighbor_count() < 4);
}

#[test]
fn rfc9692_negative_disaggregation() {
    // Two planes: 0 and 1 are connected to 4 and 6, and 2 and 3 to 5 and 7. The rings are 0-2
    // and 1-3. 8 and 9 are below 4 and 5, and 10 below 6 and 7.
    let links: [&[usize]; 16] = [
        &[0, 4],
        &[0, 6],
        &[1, 4],
        &[1, 6],
        &[2, 5],
        &[2, 7],
        &[3, 5],
        &[3, 7],
        &[0, 2],
        &[1, 3],
        &[4, 8],
        &[5, 8],
        &[4, 9],
        &[5, 9],
        &[6, 10],
        &[7, 10],
    ];
    let role = |n| if n < 4 { Role::Top } else { Role::Auto };
    let all: Vec<Settings> = (0..11).map(|n| settings(n, role(n))).collect();
    let mut sim = Sim::new(all, &links);
    sim.run(12);
    sim.check(8..11);
    assert_eq!(sim.next(10, "0.0.0.0/0"), Some(vec![(6, 1), (7, 1)]));
    assert_eq!(sim.next(10, "10.9.8.0/24"), None);
    // The first plane loses 8, which 10 has to know.
    sim.set_link(10, false);
    sim.run(12);
    assert_eq!(sim.next(6, "10.9.8.0/24"), Some(vec![]));
    assert_eq!(sim.next(10, "10.9.8.0/24"), Some(vec![(7, 1)]));
    assert_eq!(sim.next(10, "10.9.9.0/24"), None);
    sim.check(8..11);
    sim.set_link(10, true);
    sim.run(12);
    assert_eq!(sim.next(10, "10.9.8.0/24"), None);
}

#[test]
fn rfc9692_bandwidth() {
    // The example in 6.8.7.1: a link from 2 to 0 is missing, and one of two from 2 to 3.
    let all = [Role::Top, Role::Auto, Role::Auto, Role::Auto];
    let mut all: Vec<Settings> = (0..4).map(|n| settings(n, all[n])).collect();
    all[3].role = Role::Leaf;
    let links: [&[usize]; 7] = [
        &[0, 1],
        &[0, 1],
        &[0, 2],
        &[1, 3],
        &[1, 3],
        &[2, 3],
        &[2, 3],
    ];
    for s in &mut all {
        let mut slow = s.interfaces[0].clone();
        slow.bandwidth = 10;
        slow.pattern = "e*".into();
        s.interfaces[0].pattern = "e0".into();
        for link in ["e1", "e2"] {
            let mut fast = s.interfaces[0].clone();
            fast.pattern = link.into();
            s.interfaces.push(fast);
        }
        s.interfaces.push(slow);
    }
    let mut sim = Sim::new(all, &links);
    sim.set_link(5, false);
    sim.run(12);
    // 200 + 20 against 100 + 10 is twice as much, but over two links.
    let shares = vec![(1, 1), (1, 1), (2, 1)];
    assert_eq!(sim.next(3, "0.0.0.0/0"), Some(shares));
    sim.set_link(5, true);
    sim.set_link(0, false);
    sim.run(5);
    // 100 + 20 is as good on both sides.
    let shares = vec![(1, 1), (1, 1), (2, 1), (2, 1)];
    assert_eq!(sim.next(3, "0.0.0.0/0"), Some(shares));
    sim.set_link(3, false);
    sim.set_link(2, false);
    sim.run(5);
    sim.set_link(2, true);
    sim.set_link(0, true);
    sim.run(5);
    // 200 + 10 against 100 + 20
    assert_eq!(sim.next(3, "0.0.0.0/0"), Some(vec![(1, 4), (2, 1), (2, 1)]));
}

#[test]
fn leaves_help_each_other() {
    // 0 at the top, 1 and 2 below, and 3 and 4 at the bottom with a link between them
    let links: [&[usize]; 6] = [&[0, 1], &[0, 2], &[1, 3], &[2, 4], &[3, 4], &[1, 2]];
    let roles = [Role::Top, Role::Auto, Role::Auto, Role::LeafToLeaf];
    let role = |n: usize| *roles.get(n).unwrap_or(&Role::LeafToLeaf);
    let all: Vec<Settings> = (0..5).map(|n| settings(n, role(n))).collect();
    let mut sim = Sim::new(all, &links);
    sim.run(12);
    assert_eq!(sim.levels(), [24, 23, 23, 0, 0].map(Some));
    assert_eq!(sim.next(3, "10.9.4.0/24"), Some(vec![(4, 1)]));
    assert_eq!(sim.next(3, "0.0.0.0/0"), Some(vec![(1, 1)]));
    sim.check(1..5);
    // What has lost its way up goes over the link between 1 and 2.
    sim.set_link(0, false);
    sim.run(8);
    assert_eq!(sim.next(1, "0.0.0.0/0"), Some(vec![(2, 1)]));
    sim.check(1..5);
}

#[test]
fn only_talks_to_those_that_fit() {
    let up = |sim: &Sim| -> Vec<usize> { sim.engines.iter().map(Engine::neighbor_count).collect() };
    // Three nodes on one link
    let three = || (0..3).map(|n| settings(n, Role::Level(n as u8 + 1)));
    let mut all: Vec<Settings> = three().collect();
    all[2].role = Role::Level(2);
    let mut sim = Sim::new(all, &[&[0, 1, 2]]);
    sim.run(10);
    assert_eq!(up(&sim), [0; 3]);
    let state = |sim: &Sim| sim.engines[0].links[&1].state;
    assert!(matches!(state(&sim), State::Crowded(_)));
    sim.links[0].0.pop();
    sim.connect();
    sim.run(20);
    assert_eq!(up(&sim), [1, 1, 0]);

    // Levels that are too far apart, which others hear about
    let mut sim = Sim::new(three().collect(), &[&[0, 1], &[0, 2]]);
    sim.run(10);
    assert_eq!(up(&sim), [1, 1, 0]);
    assert!(sim.engines[0].links[&2].is_miscabled);

    // Other keys, and none at all
    let mut two: Vec<Settings> = three().take(2).collect();
    two[0].auth = vec![key(1), key(2)];
    two[1].auth = vec![key(2), key(1)];
    let mut sim = Sim::new(two.clone(), &[&[0, 1]]);
    sim.run(10);
    assert_eq!(up(&sim), [1, 1]);
    // Numbers against old packets change from time to time.
    sim.run(700);
    assert_eq!(up(&sim), [1, 1]);
    for keys in [vec![], vec![key(3)]] {
        two[1].auth = keys;
        let mut sim = Sim::new(two.clone(), &[&[0, 1]]);
        sim.run(10);
        assert_eq!(up(&sim)[0], 0);
    }
    // What comes from the origin has to be right as well.
    two[0].auth.clear();
    two[1].auth.clear();
    two[0].origin_auth = vec![key(1)];
    let mut sim = Sim::new(two, &[&[0, 1]]);
    sim.run(10);
    assert_eq!(sim.next(0, "0.0.0.0/0"), None);
    assert!(sim.next(1, "10.9.0.0/24").is_some());
}

#[test]
fn ipv4_over_ipv6() {
    let two = (0..2).map(|n| settings(n, Role::Level(n as u8)));
    let mut sim = Sim::new(two.collect(), &[&[0, 1]]);
    let info = |node: u8| InterfaceInfo {
        index: 1,
        name: "e0".into(),
        up: true,
        carrier: true,
        mtu: 1500,
        addrs: vec![NetAddr::V6(format!("fe80::{node}/64").parse().unwrap())],
        ..InterfaceInfo::default()
    };
    for node in 0..2 {
        sim.engines[node].set_interfaces(&[info(node as u8 + 1)], sim.now);
    }
    sim.run(10);
    let route = &sim.engines[1].routes[&own(0, false)];
    assert_eq!(route.hops[0].gateway, Some("fe80::1".parse().unwrap()));
}

#[test]
fn spreads_over_many_ties() {
    let mut two: Vec<Settings> = (0..2).map(|n| settings(n, Role::Level(n as u8))).collect();
    // There is nothing in small parts that could not be sent.
    two[0].lifetime = 700;
    let mut sim = Sim::new(two, &[&[0, 1]]);
    let net = |n: u32| {
        let ip = Ipv4Addr::from((11 << 24) | n << 8);
        NetAddr::from(IpNet::new(ip.into(), 24).unwrap())
    };
    let export = |metric| Export { metric, tag: None };
    for n in 0..5000 {
        sim.engines[0].set_export(net(n), Some(export(n + 1)));
    }
    sim.run(30);
    let count = |sim: &Sim| sim.engines[1].routes.len();
    // Our own two and the default routes to nowhere
    assert_eq!(count(&sim), 5004);
    // One change is one packet.
    sim.flooded = 0;
    sim.engines[0].set_export(net(2500), None);
    sim.run(3);
    assert_eq!((count(&sim), sim.flooded), (5003, 1));
    for n in 0..4900 {
        sim.engines[0].set_export(net(n), None);
    }
    // Long enough for everything old to be gone, and for the rest to be renewed
    sim.run(900);
    assert_eq!(count(&sim), 104);
    assert!(sim.engines[1].db.len() < 40, "{}", sim.engines[1].db.len());
}
