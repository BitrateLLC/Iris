use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use ipnet::IpNet;

use crate::engine::{Engine, Output, Settings, Way};
use crate::packet::{Kind, Message};

/// Node 1 is the server of the others. Each has a network 10.<n>.0.0/16 behind it.
struct Net {
    nodes: Vec<Engine>,
    kernels: Vec<BTreeMap<IpAddr, Ipv4Addr>>,
    /// Where the packets of nodes behind a NAT come from
    nat: BTreeMap<usize, Ipv4Addr>,
    /// Where 10.9.0.0/16 is
    moved: usize,
    heard: Vec<(usize, usize, Kind)>,
    start: Instant,
    now: Instant,
}

fn inside(n: usize) -> IpAddr {
    Ipv4Addr::new(172, 16, 0, n as u8).into()
}

fn outside(n: usize) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, n as u8)
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

impl Net {
    fn new(count: usize, change: impl Fn(usize, &mut Settings)) -> Self {
        let now = Instant::now();
        let nodes = (1..=count).map(|n| {
            let mut cfg = Settings {
                name: n.to_string(),
                is_v6: false,
                servers: vec![(inside(1), outside(1))],
                peers: Vec::new(),
                holding_time: 300,
                password: Some("secret".into()),
                is_unique: false,
                takes_shortcuts: true,
                gives_shortcuts: false,
            };
            if n == 1 {
                cfg.servers.clear();
            }
            change(n, &mut cfg);
            let mut engine = Engine::new(cfg, 100 * n as u32, now);
            engine.set_addresses(Some(inside(n)), Some(outside(n)), 1400, now);
            engine
        });
        Self {
            nodes: nodes.collect(),
            kernels: vec![BTreeMap::new(); count],
            nat: BTreeMap::new(),
            moved: 3,
            heard: Vec::new(),
            start: now,
            now,
        }
    }

    fn way(&self, node: usize, to: IpAddr) -> Way {
        let IpAddr::V4(v4) = to else {
            return Way::Nowhere;
        };
        let owner = match v4.octets() {
            [172, _, _, n] => return Way::Beyond(inside(n.into())),
            [10, 9, ..] => self.moved,
            [10, n, ..] => n.into(),
            _ => return Way::Nowhere,
        };
        if owner == node {
            Way::Here(IpNet::new(to, 16).unwrap().trunc())
        } else {
            Way::Beyond(inside(if node == 1 { owner } else { 1 }))
        }
    }

    fn settle(&mut self) {
        loop {
            let mut sent = Vec::new();
            for n in 0..self.nodes.len() {
                for output in self.nodes[n].take_outputs() {
                    match output {
                        Output::Send(to, data) => {
                            let from = self.nat.get(&(n + 1)).copied();
                            sent.push((n + 1, from.unwrap_or(outside(n + 1)), to, data));
                        }
                        Output::Bind(ip, Some(to)) => {
                            self.kernels[n].insert(ip, to);
                        }
                        Output::Bind(ip, None) => {
                            self.kernels[n].remove(&ip);
                        }
                    }
                }
            }
            if sent.is_empty() {
                return;
            }
            for (sender, from, to, data) in sent {
                let hidden = self.nat.iter().find(|(_, ip)| **ip == to);
                let to = hidden.map_or(usize::from(to.octets()[3]), |(n, _)| *n);
                let message = Message::read(&data).expect("valid");
                self.heard.push((sender, to, message.kind));
                let way = self.way(to, message.target());
                if let Some(node) = self.nodes.get_mut(to - 1) {
                    node.receive(from, message, way, self.now);
                }
            }
        }
    }

    fn run(&mut self, seconds: u64) {
        for _ in 0..seconds {
            self.now += Duration::from_secs(1);
            for node in &mut self.nodes {
                node.tick(self.now);
            }
            self.settle();
        }
    }

    fn wants(&mut self, node: usize, to: IpAddr) {
        self.nodes[node - 1].wanted(to, self.now);
        self.settle();
    }

    /// The server sees a packet that goes back into the tunnel.
    fn hairpin(&mut self, source: &str, destination: &str) {
        let mut packet = vec![0x45; 12];
        for text in [source, destination] {
            packet.extend(text.parse::<Ipv4Addr>().unwrap().octets());
        }
        let back = self.way(1, ip(source));
        self.nodes[0].hairpin(&packet, back, self.now);
        self.settle();
    }

    fn shortcut(&self, node: usize, net: &str) -> Option<IpAddr> {
        let routes = self.nodes[node - 1].routes();
        routes.get(&net.parse().unwrap()).copied().flatten()
    }

    fn count(&self, kind: Kind) -> usize {
        self.heard.iter().filter(|(_, _, k)| *k == kind).count()
    }
}

#[test]
fn rfc2332_registration_and_resolution() {
    let mut net = Net::new(4, |_, _| {});
    net.run(2);
    for n in 2..5 {
        assert_eq!(net.kernels[0][&inside(n)], outside(n));
        assert_eq!(net.kernels[n - 1][&inside(1)], outside(1));
    }
    // The server knows that by itself.
    net.wants(2, inside(3));
    assert_eq!(net.kernels[1][&inside(3)], outside(3));
    assert_eq!(net.count(Kind::ResolutionRequest), 1);
    // Nobody has that, and it is not asked for all the time.
    for _ in 0..20 {
        net.run(1);
        net.wants(2, inside(77));
    }
    assert_eq!(net.count(Kind::ResolutionRequest), 2);

    // Without its client, everybody has to forget it.
    net.nodes[2].stop();
    net.settle();
    net.run(2);
    assert!(!net.kernels[0].contains_key(&inside(3)));
    assert!(!net.kernels[1].contains_key(&inside(3)));
    assert_eq!(net.count(Kind::Error), 0);

    // One that says nothing any longer is gone after a while.
    net.nodes.truncate(3);
    net.run(310);
    assert!(!net.kernels[0].contains_key(&inside(4)));
    assert!(net.kernels[0].contains_key(&inside(2)));
}

#[test]
fn rfc2332_shortcuts() {
    let mut net = Net::new(3, |_, _| {});
    net.nat.insert(3, Ipv4Addr::new(198, 51, 100, 9));
    net.run(2);
    net.hairpin("10.2.0.1", "10.3.0.1");
    // The request goes through the server to the other router, which answers by itself.
    assert_eq!(net.shortcut(2, "10.3.0.0/16"), Some(inside(3)));
    assert_eq!(net.kernels[1][&inside(3)], Ipv4Addr::new(198, 51, 100, 9));
    // That one knows the way back as well.
    assert_eq!(net.kernels[2][&inside(2)], outside(2));
    // The same again for more packets
    net.hairpin("10.2.0.1", "10.3.0.1");
    assert_eq!(net.count(Kind::Indication), 1);

    // As long as it is used, it stays. It is gone some time after that.
    for _ in 0..20 {
        net.run(30);
        net.wants(2, inside(3));
        assert!(net.shortcut(2, "10.3.0.0/16").is_some());
    }
    net.run(600);
    assert_eq!(net.shortcut(2, "10.3.0.0/16"), None);
    assert!(!net.kernels[1].contains_key(&inside(3)));

    // A network that moves away
    net.hairpin("10.2.0.1", "10.9.0.1");
    assert_eq!(net.shortcut(2, "10.9.0.0/16"), Some(inside(3)));
    net.moved = 1;
    for n in 1..=3 {
        for target in net.nodes[n - 1].answered() {
            let way = net.way(n, target);
            net.nodes[n - 1].set_way(target, way);
        }
    }
    net.run(1);
    // The new one is the server itself.
    assert_eq!(net.shortcut(2, "10.9.0.0/16"), Some(inside(1)));
    // It goes through the server.
    assert_eq!(net.count(Kind::PurgeReply), 2);
    assert!(net.now > net.start);
}

#[test]
fn rfc2332_refusals() {
    // One with another password, and two with the same address
    let mut net = Net::new(4, |n, cfg| {
        cfg.is_unique = true;
        if n == 2 {
            cfg.password = None;
        }
    });
    let now = net.now;
    net.run(1);
    net.nodes[3].set_addresses(Some(inside(3)), Some(outside(4)), 1400, now);
    net.run(5);
    assert!(!net.kernels[0].contains_key(&inside(2)));
    assert_eq!(net.kernels[0][&inside(3)], outside(3));
    assert!(net.count(Kind::Error) > 0);

    // Two servers that believe that the other one knows more
    let mut net = Net::new(3, |n, cfg| {
        if n == 2 {
            cfg.servers.clear();
            cfg.peers = vec![(inside(1), outside(1)), (inside(3), outside(3))];
        }
    });
    net.nodes[0] = {
        let cfg = Settings {
            name: "1".into(),
            is_v6: false,
            servers: Vec::new(),
            peers: vec![(inside(2), outside(2))],
            holding_time: 300,
            password: Some("secret".into()),
            is_unique: false,
            takes_shortcuts: true,
            gives_shortcuts: true,
        };
        let mut engine = Engine::new(cfg, 0, now);
        engine.set_addresses(Some(inside(1)), Some(outside(1)), 1400, now);
        engine
    };
    net.run(1);
    // Node 1 sends it to node 2, and that one back.
    net.wants(3, ip("10.2.0.1"));
    net.heard.clear();
    let mut message = Message::new(
        Kind::ResolutionRequest,
        1,
        outside(3),
        inside(3),
        ip("10.7.0.1"),
    );
    let password = [&[0, 0, 0, 1], &b"secret"[..]].concat();
    message.extensions = vec![crate::packet::Extension::new(7, true, password)];
    net.nodes[0].receive(outside(3), message, Way::Beyond(inside(2)), now);
    let sent = net.nodes[0].take_outputs();
    let [Output::Send(to, data)] = &sent[..] else {
        panic!("{sent:?}");
    };
    assert_eq!(*to, outside(2));
    let message = Message::read(data).unwrap();
    net.nodes[1].receive(outside(1), message, Way::Beyond(inside(1)), now);
    net.settle();
    // Node 1 passes the complaint on to the one who has asked.
    let errors = net.heard.iter().filter(|(_, _, kind)| *kind == Kind::Error);
    let errors: Vec<_> = errors.map(|(from, to, _)| (*from, *to)).collect();
    assert_eq!(errors, [(2, 1), (1, 3)]);
}
