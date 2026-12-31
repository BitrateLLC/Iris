use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use iris_sys::internet_checksum;
use iris_types::{InterfaceInfo, NetAddr};

use crate::engine::{Engine, Output};
use crate::groups::QuerierSettings;
use crate::packet::{self, Message};
use crate::tree::{InterfaceSettings, Settings, TUNNEL, Way};

/// Routers on networks: router `n` has the address 10.0.`network`.`n + 1` there. The networks
/// have the interface index `network + 1` everywhere. Hosts have addresses from 100 on.
struct Sim {
    engines: Vec<Engine>,
    networks: Vec<Vec<usize>>,
    /// What the kernel of each router has: where packets come from and go to
    kernels: Vec<Kernel>,
    /// Metrics to change the usual way between routers
    costs: BTreeMap<(usize, usize), u32>,
    now: Instant,
    /// How often each router got a packet from a network that it does not want
    astray: Vec<usize>,
    /// The networks where a packet has been
    seen: Vec<usize>,
    count: u64,
    /// What hosts have said last about a group: a report of the current state has a kind that is
    /// 2 less than that of a change.
    hosts: BTreeMap<(usize, IpAddr), (u8, Vec<IpAddr>)>,
}

type Kernel = BTreeMap<(IpAddr, IpAddr), (u32, BTreeSet<u32>)>;

const POINT: usize = 2;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn address(network: usize, router: usize) -> IpAddr {
    ip(&format!("10.0.{network}.{}", router + 1))
}

/// A host in a network
fn host(network: usize) -> IpAddr {
    ip(&format!("10.0.{network}.100"))
}

fn report(kind: u8, group: IpAddr, sources: &[IpAddr]) -> Vec<u8> {
    let mut out = vec![0x22, 0, 0, 0, 0, 0, 0, 1, kind, 0, 0, sources.len() as u8];
    for address in [&[group], sources].concat() {
        match address {
            IpAddr::V4(a) => out.extend(a.octets()),
            IpAddr::V6(a) => out.extend(a.octets()),
        }
    }
    let sum = internet_checksum(&[&out]);
    out[2..4].copy_from_slice(&sum.to_be_bytes());
    out
}

impl Sim {
    /// The rendezvous point is the address of router 2 in network `point`.
    fn new(count: usize, networks: &[&[usize]], point: usize, is_direct: bool) -> Self {
        let querier = QuerierSettings {
            version: 3,
            query_interval: Duration::from_secs(30),
            response_interval: Duration::from_secs(5),
            robustness: 2,
            last_member_interval: Duration::from_secs(1),
        };
        let cfg = Settings {
            is_v6: false,
            interfaces: vec![InterfaceSettings {
                pattern: "*".into(),
                priority: 1,
                hello_interval: 30,
                passive: false,
                querier: Some(querier),
            }],
            points: vec![("224.0.0.0/4".parse().unwrap(), address(point, POINT))],
            source_specific: vec!["232.0.0.0/8".parse().unwrap()],
            join_interval: Duration::from_secs(60),
            keepalive: Duration::from_secs(210),
            is_direct,
            register_source: None,
        };
        let mut sim = Self {
            engines: (0..count).map(|_| Engine::new(cfg.clone())).collect(),
            networks: networks.iter().map(|n| n.to_vec()).collect(),
            kernels: vec![BTreeMap::new(); count],
            costs: BTreeMap::new(),
            now: Instant::now(),
            astray: vec![0; count],
            seen: Vec::new(),
            count: 0,
            hosts: BTreeMap::new(),
        };
        sim.connect();
        sim.run(3);
        sim
    }

    fn connect(&mut self) {
        for (router, engine) in self.engines.iter_mut().enumerate() {
            let own = self.networks.iter().enumerate();
            let own = own.filter(|(_, routers)| routers.contains(&router));
            let own = own.map(|(network, _)| InterfaceInfo {
                index: network as u32 + 1,
                name: format!("e{network}"),
                up: true,
                carrier: true,
                addrs: vec![NetAddr::V4(
                    format!("{}/24", address(network, router)).parse().unwrap(),
                )],
                ..InterfaceInfo::default()
            });
            engine.set_interfaces(&own.collect::<Vec<_>>(), self.now);
        }
    }

    /// The way from a router to a network, and its length
    fn way(&self, from: usize, to: IpAddr) -> Option<Way> {
        let IpAddr::V4(to) = to else { return None };
        let network = usize::from(to.octets()[2]);
        let mut known = BTreeMap::from([(from, (0, None))]);
        loop {
            let mut best: Option<(u32, usize, (u32, IpAddr))> = None;
            for (router, (cost, first)) in &known {
                for (n, routers) in self.networks.iter().enumerate() {
                    if !routers.contains(router) {
                        continue;
                    }
                    if n == network && known.len() > 1 {
                        let (index, neighbor) = first.or_else(|| Some((0, to.into())))?;
                        if best.is_none_or(|b| *cost < b.0) {
                            return Some(Way {
                                interface: index,
                                neighbor: Some(neighbor),
                                preference: 100,
                                metric: *cost + 10,
                            });
                        }
                    }
                    for next in routers.iter().filter(|r| !known.contains_key(r)) {
                        let step = self.costs.get(&(*router, *next)).unwrap_or(&10);
                        let hop = first.unwrap_or((n as u32 + 1, address(n, *next)));
                        if best.is_none_or(|b| cost + step < b.0) {
                            best = Some((cost + step, *next, hop));
                        }
                    }
                }
            }
            let (cost, router, hop) = best?;
            known.insert(router, (cost, Some(hop)));
            // All others there have the same cost at least.
            if self.networks[network].contains(&router) {
                return Some(Way {
                    interface: hop.0,
                    neighbor: Some(hop.1),
                    preference: 100,
                    metric: cost + 10,
                });
            }
        }
    }

    fn deliver(&mut self) -> bool {
        let mut is_busy = false;
        for router in 0..self.engines.len() {
            for address in self.engines[router].take_missing() {
                let way = self.way(router, address);
                self.engines[router].set_way(address, way);
            }
            for output in self.engines[router].take_outputs() {
                is_busy = true;
                match output {
                    Output::Send {
                        interface: 0,
                        source,
                        destination,
                        data,
                    } => {
                        let all = 0..self.engines.len();
                        let owns = |r: &usize| self.engines[*r].net.own.contains(&destination);
                        let to = all.clone().find(owns).expect("nobody has this address");
                        let message = Message::read(&data, source, destination);
                        self.engines[to].receive(1, source, destination, &data, self.now);
                        // The kernel opens it.
                        if let Some(Message::Register {
                            is_null: false,
                            packet,
                        }) = message
                        {
                            let (source, group) = packet::pair_of(&packet).unwrap();
                            self.forward(to, TUNNEL, source, group);
                        }
                    }
                    Output::Send {
                        interface,
                        source,
                        destination,
                        data,
                    } => {
                        for to in self.networks[interface as usize - 1].clone() {
                            if to != router {
                                self.engines[to].receive(
                                    interface,
                                    source,
                                    destination,
                                    &data,
                                    self.now,
                                );
                            }
                        }
                    }
                    Output::Ask {
                        interface,
                        source,
                        data,
                        ..
                    } => {
                        for to in self.networks[interface as usize - 1].clone() {
                            if to != router {
                                self.engines[to].receive_groups(interface, source, &data, self.now);
                            }
                        }
                    }
                    Output::Route {
                        source,
                        group,
                        from,
                        to,
                    } => _ = self.kernels[router].insert((source, group), (from, to)),
                    Output::Forget { source, group } => {
                        assert!(self.kernels[router].remove(&(source, group)).is_some());
                    }
                }
            }
        }
        is_busy
    }

    fn settle(&mut self) {
        for _ in 0..50 {
            if !self.deliver() {
                return;
            }
        }
        panic!("they do not stop to talk");
    }

    fn run(&mut self, seconds: u64) {
        for step in 0..seconds * 5 {
            if step % 50 == 49 {
                for ((network, group), (kind, sources)) in self.hosts.clone() {
                    self.report(network, kind - 2, group, &sources);
                }
            }
            self.now += Duration::from_millis(200);
            for engine in &mut self.engines {
                engine.tick(self.now);
            }
            self.settle();
        }
    }

    /// What a kernel does with a packet
    fn forward(&mut self, router: usize, from: u32, source: IpAddr, group: IpAddr) {
        for _ in 0..2 {
            match self.kernels[router].get(&(source, group)) {
                Some((expected, to)) if *expected == from => {
                    for to in to.clone() {
                        if to == TUNNEL {
                            let packet = packet::null_packet(source, group);
                            self.engines[router].encapsulate(source, group, packet);
                            self.settle();
                        } else {
                            self.arrive(to as usize - 1, Some(router), source, group);
                        }
                    }
                    self.count += 1;
                    let count = self.count;
                    let engine = &mut self.engines[router];
                    engine.set_packets(source, group, count, self.now);
                    self.settle();
                    return;
                }
                is_known => {
                    self.astray[router] += usize::from(is_known.is_some());
                    self.engines[router].data(source, group, from, self.now);
                    self.settle();
                }
            }
        }
    }

    /// A packet is on a network.
    fn arrive(&mut self, network: usize, sender: Option<usize>, source: IpAddr, group: IpAddr) {
        assert!(self.seen.len() < 20, "it goes around");
        self.seen.push(network);
        for router in self.networks[network].clone() {
            if Some(router) != sender {
                self.forward(router, network as u32 + 1, source, group);
            }
        }
    }

    /// Sends a packet and returns the networks that it was in, without the first.
    fn send(&mut self, network: usize, group: IpAddr) -> Vec<usize> {
        self.seen.clear();
        self.arrive(network, None, host(network), group);
        let mut seen = std::mem::take(&mut self.seen);
        seen.remove(0);
        seen.sort_unstable();
        seen
    }

    fn tell(&mut self, network: usize, kind: u8, group: IpAddr, sources: &[IpAddr]) {
        let state = (kind, sources.to_vec());
        self.hosts.insert((network, group), state);
        self.report(network, kind, group, sources);
    }

    fn report(&mut self, network: usize, kind: u8, group: IpAddr, sources: &[IpAddr]) {
        let data = report(kind, group, sources);
        for router in self.networks[network].clone() {
            let engine = &mut self.engines[router];
            engine.receive_groups(network as u32 + 1, host(network), &data, self.now);
        }
        self.settle();
    }
}

const TO_IN: u8 = 3;
const TO_EX: u8 = 4;

/// Source - 0 - 1 - 2 (rendezvous point) - 3 - receivers, and 1 - 3 is shorter.
fn line(is_direct: bool) -> Sim {
    let networks: [&[usize]; 6] = [&[0], &[0, 1], &[1, 2], &[2, 3], &[1, 3], &[3]];
    Sim::new(4, &networks, 2, is_direct)
}

#[test]
fn rfc7761_shared_and_shortest_trees() {
    let group = ip("239.1.1.1");
    let mut sim = line(true);
    sim.tell(5, TO_EX, group, &[]);
    sim.run(1);
    // The first packet comes by way of the rendezvous point.
    assert!(sim.send(0, group).contains(&5));
    sim.run(3);
    sim.send(0, group);
    sim.run(3);
    // The others go the shortest way, and nowhere else.
    assert_eq!(sim.send(0, group), [1, 4, 5]);
    // After a while, it has to be told again that nobody needs these registers.
    for _ in 0..10 {
        sim.run(30);
        assert_eq!(sim.send(0, group), [1, 4, 5]);
    }
    // Another source, while the group is joined already
    assert!(sim.send(2, group).contains(&5));
    sim.run(3);
    sim.send(2, group);
    sim.run(3);
    assert_eq!(sim.send(2, group), [3, 5]);
    assert!(sim.astray.iter().sum::<usize>() < 10, "{:?}", sim.astray);
    // Nobody wants it any longer.
    sim.tell(5, TO_IN, group, &[]);
    sim.run(10);
    assert_eq!(sim.send(0, group), Vec::<usize>::new());
    sim.run(500);
    assert!(sim.kernels.iter().all(BTreeMap::is_empty));
    assert!(sim.engines.iter().all(|e| e.group_count() == 0));
}

#[test]
fn rfc7761_shared_tree_only() {
    let group = ip("239.1.1.1");
    let mut sim = line(false);
    sim.tell(5, TO_EX, group, &[host(1)]);
    sim.run(1);
    for _ in 0..5 {
        assert_eq!(sim.send(0, group), [3, 5]);
        sim.run(20);
    }
    // They do not want this one.
    let seen = sim.send(1, group);
    assert!(!seen.contains(&5), "{seen:?}");
}

#[test]
fn source_specific_groups() {
    let group = ip("232.1.1.1");
    let mut sim = line(true);
    sim.tell(5, TO_EX, group, &[]);
    sim.tell(3, TO_IN, group, &[host(0)]);
    sim.run(3);
    sim.send(0, group);
    assert_eq!(sim.send(0, group).iter().filter(|n| **n == 3).count(), 1);
    sim.tell(5, TO_IN, group, &[host(0)]);
    sim.run(3);
    sim.send(0, group);
    assert!(sim.send(0, group).contains(&5));
    assert!(!sim.send(1, group).contains(&5));
}

#[test]
fn rfc7761_asserts() {
    // 0 is at the source. 1 and 3 both lead to a network with receivers and router 4.
    let networks: [&[usize]; 6] = [&[0], &[0, 1], &[0, 3], &[1, 3, 4], &[0, 2], &[4]];
    let mut sim = Sim::new(5, &networks, 4, true);
    let group = ip("239.1.1.1");
    // 4 takes the way by 1 and somebody there takes the one by 3, as if they did not agree.
    sim.tell(5, TO_EX, group, &[]);
    sim.tell(3, TO_EX, group, &[]);
    sim.run(3);
    for _ in 0..4 {
        sim.send(0, group);
        sim.run(4);
    }
    for _ in 0..12 {
        let seen = sim.send(0, group);
        // Only one of them forwards.
        assert_eq!(seen.iter().filter(|n| **n == 3).count(), 1, "{seen:?}");
        assert!(seen.contains(&5), "{seen:?}");
        sim.run(20);
    }
    // The one that does it goes away.
    let forwarders = [1, 3].map(|r| {
        let route = sim.kernels[r].get(&(host(0), group));
        route.is_some_and(|(_, to)| to.contains(&4))
    });
    let gone = if forwarders[0] { 1 } else { 3 };
    for n in &mut sim.networks {
        n.retain(|r| *r != gone);
    }
    sim.connect();
    for router in 0..5 {
        for network in 0..6 {
            for address in [host(network), address(4, POINT)] {
                if router != gone && sim.engines[router].uses_way(address) {
                    let way = sim.way(router, address);
                    sim.engines[router].set_way(address, way);
                }
            }
        }
    }
    sim.run(120);
    sim.send(0, group);
    sim.run(5);
    let seen = sim.send(0, group);
    assert!(seen.contains(&5) && seen.contains(&3), "{seen:?}");
}

#[test]
fn neighbors_cannot_ask_for_any_number_of_groups() {
    let mut sim = line(false);
    let (from, to) = (address(1, 1), address(1, 0));
    // Router 0 has heard of 1.
    sim.run(5);
    let engine = &mut sim.engines[0];
    for part in 0..200u32 {
        let groups = (0..100).map(|n| packet::GroupWants {
            group: std::net::Ipv4Addr::from(0xe100_0000 + part * 100 + n).into(),
            joins: vec![packet::Want::All(address(POINT, POINT))],
            prunes: Vec::new(),
        });
        let wants = Message::JoinPrune(packet::JoinPrune {
            upstream: to,
            holdtime: 210,
            groups: groups.collect(),
        });
        let destination = ip("224.0.0.13");
        let data = wants.write(from, destination);
        engine.receive(2, from, destination, &data, sim.now);
    }
    assert_eq!(sim.engines[0].group_count(), 16384);
}

#[test]
fn elects_a_router_for_hosts() {
    // 0 and 1 are both at the receivers, the rendezvous point is behind them.
    let networks: [&[usize]; 3] = [&[0, 1], &[0, 1, 2], &[2]];
    let mut sim = Sim::new(3, &networks, 2, true);
    let group = ip("239.1.1.1");
    sim.tell(0, TO_EX, group, &[]);
    sim.run(2);
    assert_eq!(sim.send(2, group), [0, 1]);
    // The other one takes over.
    sim.engines[1].stop();
    sim.networks[0] = vec![0];
    sim.networks[1] = vec![0, 2];
    sim.settle();
    sim.connect();
    sim.run(5);
    sim.send(2, group);
    sim.run(5);
    assert_eq!(sim.send(2, group), [0, 1]);
}

#[test]
fn sources_of_others() {
    let group = ip("239.1.1.1");
    let mut sim = line(true);
    sim.tell(3, TO_EX, group, &[]);
    sim.run(2);
    // The rendezvous point hears from a friend that there is a source.
    let until = sim.now + Duration::from_secs(100);
    sim.engines[POINT].announce(host(4), group, Some(until));
    sim.run(2);
    let joined = |sim: &Sim, router: usize| sim.engines[router].details(sim.now)[3].rows.len();
    assert!(joined(&sim, 1) > 0);
    sim.run(200);
    let known: Vec<_> = sim.engines[POINT].local_sources().collect();
    assert!(known.is_empty());
    sim.send(0, group);
    sim.run(2);
    let known: Vec<_> = sim.engines[POINT].local_sources().collect();
    assert_eq!(known, [(host(0), group)]);
}
