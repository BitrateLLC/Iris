use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use iris_core::{
    Binding, Candidate, CandidateId, Computation, Constraints, PathStep, PolicyEntry, PolicyKey,
    PolicyOrigin, SegmentKind, SegmentList, Segments, TeEnd, TeNetwork, TunnelState,
};

use crate::client::Client;
use crate::controller::{Controller, Wanted};
use crate::lsp::{self, Abilities, Lsp, Operation, Route, Setup, Sr, Target};
use crate::packet::{ERROR, Kind, Message, OPEN, Object, Open, ROUTE};
use crate::tests::{ip, network};

const CLIENT: &str = "9.9.9.1";
const SERVERS: [&str; 2] = ["9.9.9.8", "9.9.9.9"];

/// The network of the other tests with labels and SRv6 segments
fn labeled() -> TeNetwork {
    let mut network = TeNetwork::clone(&network()[0]);
    let segments = &mut network.segments;
    for link in &network.links {
        let TeEnd::Router(to) = link.to else { continue };
        segments.add_link(TeEnd::Router(link.from), link.to, link.metric);
        let numbers = [link.from, to].map(|id| u32::from(id.octets()[3]));
        let label = 100 * numbers[0] + numbers[1];
        segments.labels.insert((link.from, to), label);
    }
    for router in network.routers.keys() {
        let number = router.octets()[3];
        segments.blocks.insert(*router, vec![(16_000, 100)]);
        segments.routers.insert(*router, number.into());
        let sid = format!("fc00:{number}::1").parse().unwrap();
        segments.router_sids.insert(*router, sid);
    }
    network
}

/// A client and its servers, whose messages are read and written as on a connection
struct Sim {
    client: Client,
    servers: Vec<(IpAddr, Controller)>,
    network: TeNetwork,
    now: Instant,
    /// The errors that somebody has sent
    errors: Vec<(u8, u8)>,
}

fn pass(message: &Message) -> Message {
    let bytes = message.write();
    let read = Message::read(bytes[1], &bytes[4..]).unwrap();
    assert_eq!(read, *message);
    read
}

fn code(message: &Message) -> (u8, u8) {
    let body = &message.find(ERROR).unwrap().body;
    (body[2], body[3])
}

impl Sim {
    fn new(wanted: Vec<Wanted>) -> Self {
        let servers = SERVERS.map(ip);
        Self {
            client: Client::new(servers.to_vec(), ip(CLIENT), true),
            servers: servers
                .map(|ip| (ip, Controller::new(wanted.clone())))
                .into(),
            network: labeled(),
            now: Instant::now(),
            errors: Vec::new(),
        }
    }

    fn connect(&mut self, index: usize) {
        let open = Open {
            keepalive: 1,
            dead: 4,
            number: 1,
            abilities: Abilities::own(true),
        };
        let open = pass(&Message::new(Kind::Open, vec![open.object()]));
        let abilities = Open::read(open.find(OPEN).unwrap()).unwrap().abilities;
        assert_eq!(abilities, Abilities::own(true));
        let (address, server) = &mut self.servers[index];
        server.up(ip(CLIENT), abilities.clone());
        self.client.up(*address, abilities, self.now);
        self.run();
    }

    fn disconnect(&mut self, index: usize) {
        let (address, server) = &mut self.servers[index];
        server.down(ip(CLIENT));
        self.client.down(*address, self.now);
        self.run();
    }

    /// Passes messages on until there are no more.
    fn run(&mut self) {
        let networks = [Arc::new(self.network.clone())];
        let own = networks[0].seen_from(ip(CLIENT)).unwrap();
        self.client.networks = vec![Arc::new(own)];
        for round in 0.. {
            assert!(round < 20, "no end");
            let mut is_quiet = true;
            for (to, message) in self.client.take_messages() {
                is_quiet = false;
                let message = pass(&message);
                let (_, server) = self.servers.iter_mut().find(|(ip, _)| *ip == to).unwrap();
                match message.kind {
                    Ok(Kind::Error) => {
                        self.errors.push(code(&message));
                        server.failed(ip(CLIENT), &message, self.now);
                    }
                    _ => server.report(ip(CLIENT), &message).unwrap(),
                }
            }
            for (address, server) in &mut self.servers {
                server.compute(&networks, self.now);
                for (_, message) in server.take_messages() {
                    is_quiet = false;
                    let message = pass(&message);
                    match message.kind {
                        Ok(Kind::Error) => self.errors.push(code(&message)),
                        _ => self.client.receive(*address, &message, self.now),
                    }
                }
            }
            if is_quiet {
                return;
            }
        }
    }

    fn wait(&mut self, seconds: u64) {
        for _ in 0..seconds {
            self.now += Duration::from_secs(1);
            self.client.tick(self.now);
            self.run();
        }
    }

    /// Does what servers want, and tells about it.
    fn follow(&mut self) {
        let orders = self.client.orders();
        let mut states = BTreeMap::new();
        if let Some(order) = orders.changed.get(&("rsvp".into(), "a".into())) {
            states.insert(("rsvp".into(), "a".into()), tunnel(&order.path, true));
        }
        for (name, order) in &orders.created {
            states.insert(("rsvp".into(), name.clone()), tunnel(&order.path, false));
        }
        self.client.set_tunnels(&states, self.now);
        self.run();
    }

    /// Takes the link between two routers away.
    fn cut(&mut self, a: u8, b: u8) {
        let ends = [a, b].map(|n| [9, 9, 9, n].into());
        self.network.links.retain(|link| {
            let TeEnd::Router(to) = link.to else {
                return true;
            };
            ![(link.from, to), (to, link.from)].contains(&(ends[0], ends[1]))
        });
        let is_cut = |(from, to, _): &(TeEnd, TeEnd, u32)| {
            let ends = ends.map(TeEnd::Router);
            [(from, to), (to, from)].contains(&(&ends[0], &ends[1]))
        };
        self.network.segments.links.retain(|link| !is_cut(link));
        self.run();
    }
}

fn tunnel(path: &[PathStep], is_delegated: bool) -> TunnelState {
    TunnelState {
        from: ip(CLIENT),
        to: ip("9.9.9.4"),
        number: (1, u16::from(!path.is_empty())),
        is_up: !path.is_empty(),
        problem: None,
        wanted: Constraints {
            bandwidth: 60.0,
            priority: 7,
            ..Constraints::default()
        },
        hold: 7,
        path: path.to_vec(),
        is_delegated,
    }
}

fn addresses(path: &[PathStep]) -> Vec<String> {
    path.iter().map(|step| step.address.to_string()).collect()
}

const OVER_2: [&str; 2] = ["10.0.12.2", "10.0.24.4"];
const OVER_3: [&str; 2] = ["10.0.13.3", "10.0.34.4"];

#[test]
fn rfc8231_servers_move_tunnels() {
    let mut sim = Sim::new(Vec::new());
    let name = ("rsvp".to_string(), "a".to_string());
    let states = BTreeMap::from([(name.clone(), tunnel(&[], true))]);
    sim.client.set_tunnels(&states, sim.now);
    sim.connect(0);
    sim.connect(1);
    let path = |sim: &Sim| {
        let orders = sim.client.orders();
        let order = orders.changed.get(&name);
        order.map(|order| addresses(&order.path))
    };
    let two = |hops: [&str; 2]| Some(hops.map(String::from).to_vec());
    assert_eq!(path(&sim), two(OVER_2));
    sim.follow();
    // Both know it, but only one can change it.
    for (_, server) in &sim.servers {
        let rows = server.rows();
        assert_eq!((&*rows[0][2], &*rows[0][5]), ("a", "in use"));
        assert_eq!(rows[0][4], OVER_2.join(" "));
    }
    assert_eq!(sim.servers[0].1.rows()[0][6], "this server");
    assert_eq!(sim.servers[1].1.rows()[0][6], "-");
    sim.wait(10);
    sim.cut(2, 4);
    assert_eq!(path(&sim), two(OVER_3));
    sim.follow();
    assert_eq!(sim.servers[1].1.rows()[0][4], OVER_3.join(" "));

    // The other one gets it after a while, and it stays as it is.
    sim.disconnect(0);
    sim.wait(25);
    assert_eq!(sim.client.rows()[0][6], "-");
    sim.wait(10);
    assert_eq!(sim.client.rows()[0][6], SERVERS[1]);
    assert_eq!(path(&sim), two(OVER_3));
    sim.disconnect(1);
    sim.wait(50);
    assert_eq!(path(&sim), two(OVER_3));
    sim.wait(15);
    assert_eq!(path(&sim), None);
    assert_eq!(sim.errors, []);

    // It is gone.
    sim.connect(1);
    sim.client.set_tunnels(&BTreeMap::new(), sim.now);
    sim.run();
    assert!(sim.servers[1].1.rows().is_empty());
}

fn wanted(name: &str, setup: Setup) -> Wanted {
    Wanted {
        name: name.into(),
        client: ip(CLIENT),
        from: None,
        to: ip("9.9.9.4"),
        setup,
        wanted: Constraints {
            priority: 7,
            ..Constraints::default()
        },
        hold: 7,
        via: vec![ip("9.9.9.3")],
        color: (setup != Setup::Rsvp).then_some(7),
        preference: None,
    }
}

#[test]
fn rfc8281_servers_create_lsps() {
    let wanted = vec![
        wanted("r", Setup::Rsvp),
        wanted("l", Setup::Labels),
        wanted("s", Setup::Srv6),
    ];
    let mut sim = Sim::new(wanted.clone());
    sim.servers[1].1 = Controller::new(Vec::new());
    sim.connect(0);
    sim.connect(1);
    let orders = sim.client.orders();
    assert_eq!(addresses(&orders.created["r"].path), OVER_3);
    let all: Vec<_> = orders.candidates.into_iter().collect();
    let segments: Vec<_> = all
        .iter()
        .map(|(_, c)| c.lists[0].segments.clone())
        .collect();
    let sids = ["fc00:3::1", "fc00:4::1"].map(|sid| ip_v6(sid).into());
    let both = [
        // Router 3 takes the shortest path from there on.
        Segments::Labels(vec![16_003, 16_004]),
        Segments::Sids(sids.into()),
    ];
    assert!(both.iter().all(|s| segments.contains(s)), "{segments:?}");
    let ((key, id), _) = &all[0];
    assert_eq!((key.color, key.endpoint), (7, ip("9.9.9.4")));
    assert_eq!(id.origin, PolicyOrigin::Pcep);
    sim.follow();
    assert_eq!(sim.servers[1].1.rows().len(), 3);

    // A server that comes back takes them again, and nobody creates them twice.
    sim.disconnect(0);
    sim.wait(40);
    sim.servers[0].1 = Controller::new(wanted);
    sim.connect(0);
    sim.wait(100);
    assert_eq!(sim.client.rows().len(), 3);
    assert_eq!(sim.client.rows()[0][6], SERVERS[0]);
    // It does not want them any more.
    sim.disconnect(0);
    sim.servers[0].1 = Controller::new(Vec::new());
    sim.connect(0);
    assert_eq!(sim.client.rows().len(), 3);
    sim.wait(70);
    assert!(sim.client.rows().is_empty());
    assert!(sim.servers[1].1.rows().is_empty());
    assert_eq!(sim.errors, []);
}

fn ip_v6(s: &str) -> std::net::Ipv6Addr {
    s.parse().unwrap()
}

#[test]
fn rfc8664_servers_find_paths_for_policies() {
    let mut sim = Sim::new(Vec::new());
    let id = CandidateId {
        origin: PolicyOrigin::Config,
        originator: (0, ip("0.0.0.0")),
        discriminator: 1,
    };
    let key = PolicyKey {
        color: 5,
        endpoint: ip("9.9.9.4"),
    };
    let entry = |lists: Vec<SegmentList>| PolicyEntry {
        key,
        id: id.clone(),
        binding: Some(Binding::Label(900)),
        is_valid: !lists.is_empty(),
        is_active: !lists.is_empty(),
        candidate: Candidate {
            name: Some("west/a".into()),
            preference: 100,
            binding: Binding::Any,
            binding_only: false,
            drop_if_invalid: false,
            lists,
            computed: Some(Computation {
                kind: SegmentKind::Labels,
                exclude: [2].into(),
                include_any: [].into(),
                include_all: [].into(),
            }),
        },
    };
    sim.client.set_policies(&[entry(Vec::new())], sim.now);
    sim.connect(0);
    let lists = sim.client.orders().segments[&(key, id.clone())].clone();
    let expected = Segments::Labels(vec![16_003, 16_004]);
    assert_eq!(lists[0].segments, expected);
    sim.client.set_policies(&[entry(lists)], sim.now);
    sim.run();
    let row = &sim.servers[0].1.rows()[0];
    assert_eq!(
        row[2..6],
        ["west/a", "color 5 to 9.9.9.4", "16003 16004", "in use"]
    );
    assert_eq!(sim.errors, []);
}

#[test]
fn servers_get_errors() {
    let mut sim = Sim::new(Vec::new());
    let states = BTreeMap::from([(("rsvp".into(), "a".into()), tunnel(&[], false))]);
    sim.client.set_tunnels(&states, sim.now);
    sim.connect(0);
    let step = |last| PathStep {
        address: ip(last),
        loose: false,
    };
    let lsp = Lsp {
        operation_id: Some(5),
        id: 1,
        is_delegated: true,
        is_wanted: true,
        name: Some("a".into()),
        ends: Some(lsp::Ends {
            from: ip(CLIENT),
            to: ip("9.9.9.4"),
            lsp: 0,
            tunnel: 0,
        }),
        route: Some(Route::Steps(vec![step("9.9.9.2")])),
        ..Lsp::default()
    };
    let mut check = |kind, lsp: &Lsp| {
        let message = pass(&Message::new(kind, lsp.write(kind)));
        sim.client.receive(ip(SERVERS[0]), &message, sim.now);
        let all = sim.client.take_messages();
        let error = all.iter().find(|(_, m)| m.kind == Ok(Kind::Error));
        error.map(|(_, message)| (code(message), lsp::read_error(message).0))
    };
    let with = |change: fn(&mut Lsp)| {
        let mut lsp = lsp.clone();
        change(&mut lsp);
        lsp
    };
    let expect = |kind, value| Some(((kind, value), vec![5]));
    assert_eq!(check(Kind::Update, &lsp), expect(19, 1));
    assert_eq!(check(Kind::Update, &with(|l| l.id = 9)), expect(19, 3));
    assert_eq!(check(Kind::Update, &with(|l| l.route = None)), expect(6, 9));
    let new = with(|l| l.id = 0);
    assert_eq!(check(Kind::Initiate, &new), expect(23, 1));
    assert_eq!(check(Kind::Initiate, &lsp), expect(19, 9));
    assert_eq!(
        check(Kind::Initiate, &with(|l| (l.id, l.name) = (0, None))),
        expect(10, 8)
    );
    let unknown = with(|l| {
        (l.id, l.name) = (0, Some("b".into()));
        l.setup = Setup::Labels;
        l.route = Some(Route::Labels(vec![Sr::Label(100), Sr::Index(5000)]));
    });
    assert_eq!(check(Kind::Initiate, &unknown), expect(10, 17));
    let resolved = with(|l| {
        (l.id, l.name) = (0, Some("b".into()));
        l.setup = Setup::Labels;
        l.route = Some(Route::Labels(vec![Sr::Label(16_002), Sr::Index(4)]));
    });
    assert_eq!(check(Kind::Initiate, &resolved), None);
    let candidate = sim.client.orders().candidates.into_values().next().unwrap();
    assert_eq!(
        candidate.lists[0].segments,
        Segments::Labels(vec![16_002, 16_004])
    );
}

#[test]
fn rfc8664_and_rfc9603_routes() {
    // A label with a router, an index with a link, and a router alone
    let all = [
        &[36, 12, 0x10, 1, 0x3, 0xe8, 0x20, 0, 9, 9, 9, 2][..],
        &[36, 16, 0x30, 0, 0, 0, 0, 7, 10, 0, 12, 1, 10, 0, 12, 2],
        &[36, 8, 0x10, 4, 9, 9, 9, 4],
    ];
    let route = Route::read(&all.concat(), Setup::Labels).unwrap();
    let expected = [
        Sr::Label(16_002),
        Sr::Index(7),
        Sr::Target(Target::Router(ip("9.9.9.4"))),
    ];
    assert_eq!(route, Route::Labels(expected.into()));
    for (bytes, problem) in [
        (&[36, 8, 0, 9, 0, 0, 0x10, 0][..], (10, 2)),
        (&[36, 8, 0, 12, 0, 0, 0, 0], (10, 6)),
        (&[36, 12, 0x90, 1, 1, 0, 0, 0, 0, 0, 0, 0], (10, 13)),
        (&[1, 8, 9, 9, 9, 2, 32, 0], (10, 5)),
        (&[36, 12, 0, 9], (10, 11)),
    ] {
        assert_eq!(Route::read(bytes, Setup::Labels), Err(problem));
    }
    let sid = |structure| iris_types::csid::Segment {
        address: ip_v6("fc00:1::1"),
        kind: structure,
    };
    let structure = iris_types::csid::SidStructure {
        block: 32,
        node: 16,
        function: 16,
        argument: 0,
    };
    let route = Route::Sids(vec![sid(None), sid(Some((1, structure)))]);
    let object = route.write();
    assert_eq!((object.class, object.body.len()), (ROUTE, 24 + 32));
    assert_eq!(Route::read(&object.body, Setup::Srv6), Ok(route));
}

#[test]
fn garbage_does_no_harm() {
    let part = lsp::PolicyPart {
        key: PolicyKey {
            color: 1,
            endpoint: ip("fc00::1"),
        },
        headend: ip(CLIENT),
        id: CandidateId {
            origin: PolicyOrigin::Bgp,
            originator: (65_001, ip("9.9.9.1")),
            discriminator: 3,
        },
        policy_name: Some("p".into()),
        name: Some("path".into()),
        preference: Some(5),
    };
    let lsp = Lsp {
        operation_id: Some(1),
        setup: Setup::Labels,
        id: 7,
        is_delegated: true,
        operation: Operation::Active,
        name: Some("name".into()),
        problem: Some(4),
        binding: Some(Binding::Sid(ip_v6("fc00::7"))),
        policy: Some(part),
        route: Some(Route::Labels(vec![Sr::Label(20), Sr::Label(30)])),
        hold: 7,
        wanted: Constraints {
            bandwidth: 5.0,
            priority: 7,
            ..Constraints::default()
        },
        ..Lsp::default()
    };
    let message = Message::new(Kind::Report, lsp.write(Kind::Report));
    assert_eq!(lsp::read(&pass(&message)), [Ok(lsp)]);
    let bytes = message.write();
    for at in 4..bytes.len() {
        for value in [0, 1, 0x7f, 0xff] {
            let mut bytes = bytes.clone();
            bytes[at] = value;
            for kind in [10, 11, 12] {
                if let Some(message) = Message::read(kind, &bytes[4..]) {
                    lsp::read(&message);
                }
            }
        }
    }
    let open = Open {
        keepalive: 1,
        dead: 4,
        number: 1,
        abilities: Abilities::own(true),
    };
    let body = open.object().body;
    for at in 4..body.len() {
        let mut body = body.clone();
        body[at] ^= 0xff;
        let _ = Open::read(&Object::new(OPEN, body.clone()));
        let _ = Open::read(&Object::new(OPEN, &body[..at]));
    }
}
