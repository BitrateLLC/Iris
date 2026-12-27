use iris_core::{IrisDaemon, VXLAN};
use iris_sys::KernelBackend;
use iris_sys::bridge::{EntryKind, EthernetLink, Membership, NeighborEntry};
use iris_sys::memory::MemoryKernelBackend;
use iris_types::{AddrFamily, Esi, Mac, Nexthop, OverlayInfo, Stream};

use super::*;

const HOST: [u8; 6] = [2, 0, 0, 0, 0, 1];
const HERE: &str = "10.0.0.5";

fn links() -> Ethernet {
    let link = |index, name: &str, controller, kind| EthernetLink {
        index,
        name: name.into(),
        up: true,
        has_carrier: true,
        mac: Some([2, 9, 9, 9, 9, index as u8]),
        controller,
        kind,
    };
    let vxlan = |vni| LinkKind::Vxlan {
        vni,
        local: HERE.parse().ok(),
        port: 4789,
        learns: false,
    };
    let vlan = LinkKind::Vlan { parent: 2, id: 10 };
    Ethernet {
        links: vec![
            link(1, "red", None, LinkKind::Other),
            link(2, "br0", None, LinkKind::Bridge),
            link(3, "br0.10", Some(1), vlan),
            link(4, "vx100", Some(2), vxlan(100)),
            link(5, "host", Some(2), LinkKind::Other),
            // Of a VRF, and one that nobody wants
            link(6, "vx900", Some(2), vxlan(900)),
            link(7, "other", Some(2), vxlan(101)),
        ],
        ..Ethernet::default()
    }
}

fn seen(mac: [u8; 6], vlan: u16) -> FdbEntry {
    FdbEntry {
        port: 5,
        mac,
        vlan: Some(vlan),
        remote: None,
        others: Vec::new(),
        kind: EntryKind::Learned,
    }
}

struct Net {
    d: IrisDaemon,
    kernel: Arc<MemoryKernelBackend>,
}

impl Net {
    async fn new() -> Self {
        Self::with(|_| {}).await
    }

    async fn with(change: impl FnOnce(&mut EvpnConfig)) -> Self {
        let kernel = Arc::new(MemoryKernelBackend::new());
        kernel.change_ethernet(|e| *e = links());
        let d = IrisDaemon::new(HERE.parse().unwrap(), kernel.clone());
        d.create_table("main4", AddrFamily::Ipv4).await.unwrap();
        let gateway = VrfGateway {
            vni: 900,
            mac: [2, 7, 7, 7, 7, 7],
            targets: [target(65001, 900)].into(),
        };
        d.overlay().set_gateway("red", Some(gateway));
        let network = NetworkConfig {
            vlan: Some(10),
            ..NetworkConfig::default()
        };
        let mut cfg = EvpnConfig {
            name: "e".into(),
            table: "main4".into(),
            interfaces: vec!["vx*".into()],
            asn: Some(65001),
            networks: [(100, network)].into(),
            advertise_gateway: false,
            proxy: false,
            without_tunnels: false,
            segments: BTreeMap::new(),
        };
        change(&mut cfg);
        d.spawn_protocol(Box::new(EvpnProtocol::new(cfg)))
            .await
            .unwrap();
        Self { d, kernel }
    }

    /// Another router says that it has a host, or that it no longer has.
    fn say(&self, router: &str, mac: [u8; 6], ip: Option<&str>, mobility: Option<u64>) {
        let ip = ip.map(|ip| ip.parse().unwrap());
        let info = OverlayInfo {
            labels: vec![100],
            ..OverlayInfo::default()
        };
        let mut communities = vec![target(65001, 100), VXLAN];
        communities.extend(mobility.map(|m| 6 << 56 | m));
        let route = OverlayRoute::own(router, router.parse().unwrap(), &communities, info);
        self.d.overlay().update(key(router, mac, ip), route);
    }

    /// Another router says something with these communities and labels.
    fn tell(&self, router: &str, key: OverlayKey, more: &[u64], info: OverlayInfo) {
        let mut communities = vec![target(65001, 100)];
        communities.extend(more);
        let route = OverlayRoute::own(router, router.parse().unwrap(), &communities, info);
        self.d.overlay().update(key, route);
    }

    /// Waits until some text about the network is what it should be.
    async fn expect(&self, show: impl Fn(&Ethernet, &IrisDaemon) -> Vec<String>, want: &[&str]) {
        let mut shown = Vec::new();
        for _ in 0..150 {
            shown = show(&self.kernel.ethernet().await.unwrap(), &self.d);
            shown.sort();
            if shown == want {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("{shown:?} instead of {want:?}");
    }
}

fn key(router: &str, mac: [u8; 6], ip: Option<IpAddr>) -> OverlayKey {
    OverlayKey::Mac {
        rd: Rd::of_router(router.parse().unwrap(), 1),
        tag: 0,
        mac: Mac(mac),
        ip,
    }
}

/// Which hosts the kernel sends to which other routers
fn elsewhere(eth: &Ethernet, _: &IrisDaemon) -> Vec<String> {
    let all = eth.fdb.iter().filter(|e| e.kind == EntryKind::Foreign);
    let fdb = all.map(|e| {
        let routers = e.remote.iter().chain(&e.others);
        let routers: Vec<_> = routers.map(ToString::to_string).collect();
        let to = match routers.is_empty() {
            true => format!("port {}", e.port),
            false => routers.join(" "),
        };
        format!("{} {:?} {to}", e.mac[5], e.vlan)
    });
    let neighbors = eth.neighbors.iter().filter(|n| n.is_foreign);
    fdb.chain(neighbors.map(|n| format!("{} is {} on {}", n.ip, n.mac[5], n.link)))
        .collect()
}

/// What this router says about hosts
fn told(_: &Ethernet, d: &IrisDaemon) -> Vec<String> {
    let ours = d.overlay().find(|key, route| {
        &*route.route.source.proto_name == "e" && matches!(key, OverlayKey::Mac { .. })
    });
    let shown = ours.iter().map(|(key, route)| {
        let OverlayKey::Mac { mac, ip, .. } = key else {
            unreachable!();
        };
        let ip = ip.map_or("-".into(), |ip| ip.to_string());
        let (is_static, moves) = route.mobility();
        let labels = &route.info.labels;
        format!("{} {ip} {labels:?} {is_static} {moves}", mac.0[5])
    });
    shown.collect()
}

#[tokio::test]
async fn rfc7432_hosts_are_told_and_found() {
    let net = Net::new().await;
    // Others get packets for everybody, as long as they want them.
    let ours = || {
        let all = net
            .d
            .overlay()
            .find(|key, _| matches!(key, OverlayKey::Multicast { .. }));
        all.iter()
            .map(|(key, r)| format!("{key} {:?}", r.attribute(22).unwrap()))
            .collect()
    };
    let multicast = "10.0.0.5:100 multicast 10.0.0.5 [0, 6, 0, 0, 100, 10, 0, 0, 5]";
    net.expect(|_, _| ours(), &[multicast]).await;
    assert!(net.d.overlay().is_wanted(target(65001, 100)));
    assert!(!net.d.overlay().is_wanted(target(65001, 900)));

    // A host is here once it has sent something. It is not in another VLAN.
    net.kernel.change_ethernet(|e| {
        e.fdb.extend([seen(HOST, 10), seen([2, 0, 0, 0, 0, 2], 20)]);
        e.neighbors.push(NeighborEntry {
            link: 3,
            ip: "10.1.1.1".parse().unwrap(),
            mac: HOST,
            is_foreign: false,
        });
    });
    let both = ["1 - [100] false 0", "1 10.1.1.1 [100, 900] false 0"];
    net.expect(told, &both).await;

    // Hosts elsewhere, and the router of one of them
    let route = OverlayRoute::own(
        "10.0.0.6",
        "10.0.0.6".parse().unwrap(),
        &[target(65001, 100)],
        OverlayInfo::default(),
    );
    let everybody = OverlayKey::Multicast {
        rd: Rd(6),
        tag: 0,
        router: "10.0.0.6".parse().unwrap(),
    };
    net.d.overlay().update(everybody.clone(), route);
    let other = [2, 0, 0, 0, 0, 3];
    net.say("10.0.0.6", other, Some("10.1.1.3"), None);
    let found = [
        "0 None 10.0.0.6",
        "10.1.1.3 is 3 on 3",
        "3 Some(10) 10.0.0.6",
    ];
    net.expect(elsewhere, &found).await;
    let known = key("10.0.0.6", other, "10.1.1.3".parse().ok());
    net.d.overlay().withdraw(&known, "10.0.0.6");
    net.d.overlay().withdraw(&everybody, "10.0.0.6");
    net.expect(elsewhere, &[]).await;

    net.kernel.change_ethernet(|e| e.fdb.clear());
    net.expect(told, &[]).await;
}

#[tokio::test]
async fn rfc7432_hosts_move() {
    let net = Net::new().await;
    let comes_here = || {
        net.kernel.change_ethernet(|e| {
            e.fdb.retain(|old| old.mac != HOST);
            e.fdb.push(seen(HOST, 10));
        });
    };
    comes_here();
    net.expect(told, &["1 - [100] false 0"]).await;
    // Another router has it now, and later it comes back.
    net.say("10.0.0.6", HOST, None, Some(1));
    net.expect(told, &[]).await;
    net.expect(elsewhere, &["1 Some(10) 10.0.0.6"]).await;
    comes_here();
    net.expect(told, &["1 - [100] false 2"]).await;
    net.expect(elsewhere, &[]).await;

    // Both say the same: the lower address wins, whoever says it.
    net.say("10.0.0.6", HOST, None, Some(2));
    net.expect(told, &["1 - [100] false 2"]).await;
    net.say("10.0.0.4", HOST, None, Some(2));
    net.expect(elsewhere, &["1 Some(10) 10.0.0.4"]).await;
    net.expect(told, &[]).await;

    // It cannot come here if it must not move.
    net.d.overlay().release_all("10.0.0.6");
    net.say("10.0.0.4", HOST, None, Some(1 << 40));
    comes_here();
    net.expect(elsewhere, &["1 Some(10) 10.0.0.4"]).await;
    net.expect(told, &[]).await;

    // Two of a kind: after a few times it stays where it is.
    for round in 1..5 {
        net.say("10.0.0.4", HOST, None, Some(round * 10));
        net.expect(elsewhere, &["1 Some(10) 10.0.0.4"]).await;
        comes_here();
        let own = format!("1 - [100] false {}", round * 10 + 1);
        net.expect(told, &[&own]).await;
    }
    net.say("10.0.0.4", HOST, None, Some(90));
    net.expect(elsewhere, &["1 Some(10) 10.0.0.4"]).await;
    comes_here();
    net.expect(elsewhere, &["1 Some(10) 10.0.0.4"]).await;
    net.expect(told, &[]).await;

    net.d.shutdown().await;
    net.expect(elsewhere, &[]).await;
}

const ESI: Esi = Esi([0, 1, 1, 1, 1, 1, 1, 0, 0, 1]);
const OTHER_ESI: Esi = Esi([0, 2, 2, 2, 2, 2, 2, 0, 0, 2]);

fn on_link(cfg: &mut EvpnConfig) {
    let segment = SegmentConfig {
        esi: ESI,
        single_active: false,
        election: Election::Preference(7),
    };
    cfg.segments.insert("host".into(), segment);
}

impl Net {
    /// Another router is on a link, as if it used VXLAN or, with a label, MPLS.
    fn join(&self, router: &str, esi: Esi, preference: u64, label: u64) {
        let ip = router.parse().unwrap();
        let rd = Rd::of_router(router.parse().unwrap(), 1);
        let info = |label| OverlayInfo {
            labels: vec![label],
            ..OverlayInfo::default()
        };
        let member = OverlayKey::EthernetSegment {
            rd,
            esi,
            router: ip,
        };
        let election = 0x0606_0200 << 32 | preference;
        self.tell(router, member, &[esi.target(), election], info(0));
        let all = OverlayKey::EthernetAd {
            rd,
            esi,
            tag: u32::MAX,
        };
        self.tell(router, all, &[0x0601 << 48 | label << 4], info(0));
        let network = OverlayKey::EthernetAd { rd, esi, tag: 0 };
        self.tell(router, network, &[], info(100));
    }

    /// The route of a host behind a link
    fn say_on_link(&self, router: &str, mac: [u8; 6], esi: Esi) {
        let info = OverlayInfo {
            esi,
            labels: vec![100],
            ..OverlayInfo::default()
        };
        self.tell(router, key(router, mac, None), &[], info);
    }

    async fn filters(&self, want: BridgeFilter) {
        for _ in 0..300 {
            if self.kernel.bridge_filter() == want {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("{:?} instead of {want:?}", self.kernel.bridge_filter());
    }
}

/// What this router says about links
fn told_on_link(_: &Ethernet, d: &IrisDaemon) -> Vec<String> {
    let ours = d
        .overlay()
        .find(|_, route| &*route.route.source.proto_name == "e");
    let shown = ours.iter().filter_map(|(key, route)| match key {
        OverlayKey::EthernetAd { tag, .. } => Some(format!("access {tag:x}")),
        OverlayKey::EthernetSegment { .. } => Some("member".into()),
        OverlayKey::Mac { mac, .. } => Some(format!("host {} {}", mac.0[5], route.info.esi == ESI)),
        _ => None,
    });
    shown.collect()
}

#[tokio::test]
async fn rfc7432_links_are_shared() {
    let net = Net::with(on_link).await;
    let ours = ["access 0", "access ffffffff", "member"];
    net.expect(told_on_link, &ours).await;
    assert!(net.d.overlay().is_wanted(ESI.target()));
    net.kernel.change_ethernet(|e| e.fdb.push(seen(HOST, 10)));
    let with_host = ["access 0", "access ffffffff", "host 1 true", "member"];
    net.expect(told_on_link, &with_host).await;

    // The other router on the link has seen the same host and another one.
    let other = [2, 0, 0, 0, 0, 2];
    net.join("10.0.0.6", ESI, 5, 0);
    net.say_on_link("10.0.0.6", HOST, ESI);
    net.say_on_link("10.0.0.6", other, ESI);
    net.expect(elsewhere, &["2 Some(10) port 5"]).await;
    net.expect(told_on_link, &with_host).await;

    // A host behind a link elsewhere can be reached through all routers there.
    let far = [2, 0, 0, 0, 0, 3];
    net.say_on_link("10.0.0.7", far, OTHER_ESI);
    net.join("10.0.0.7", OTHER_ESI, 1, 0);
    net.join("10.0.0.8", OTHER_ESI, 1, 0);
    let both = ["2 Some(10) port 5", "3 Some(10) 10.0.0.7 10.0.0.8"];
    net.expect(elsewhere, &both).await;
    net.d.overlay().release_all("10.0.0.8");
    let one = ["2 Some(10) port 5", "3 Some(10) 10.0.0.7"];
    net.expect(elsewhere, &one).await;

    // This router sends packets for everybody to the link, but not those from the other one.
    let mut filter = BridgeFilter {
        marks: [(("10.0.0.6".parse().unwrap(), 4789), ROUTER_MARKS)].into(),
        marked: [(ROUTER_MARKS, 5)].into(),
        ..BridgeFilter::default()
    };
    net.filters(filter.clone()).await;
    net.join("10.0.0.6", ESI, 9, 0);
    filter.blocked.insert((4, 5, false));
    net.filters(filter).await;

    // Without the link the other router is the way.
    net.kernel.change_ethernet(|e| {
        e.links[4].has_carrier = false;
        e.fdb.retain(|entry| entry.kind == EntryKind::Foreign);
    });
    net.expect(told_on_link, &[]).await;
    let one = [
        "1 Some(10) 10.0.0.6",
        "2 Some(10) 10.0.0.6",
        "3 Some(10) 10.0.0.7",
    ];
    net.expect(elsewhere, &one).await;
    net.filters(BridgeFilter::default()).await;
}

fn stream(source: Option<&str>, group: &str) -> Stream {
    Stream {
        source: source.map(|s| s.parse().unwrap()),
        group: group.parse().ok(),
    }
}

fn joined(port: u32, stream: Stream) -> Membership {
    Membership {
        bridge: 2,
        port,
        vlan: Some(10),
        stream,
        has_sources: false,
        ends_in: Duration::from_secs(200),
    }
}

/// Which streams this router wants
fn told_streams(_: &Ethernet, d: &IrisDaemon) -> Vec<String> {
    let ours = d
        .overlay()
        .find(|_, route| &*route.route.source.proto_name == "e");
    let shown = ours.iter().filter_map(|(key, _)| match key {
        OverlayKey::Listener { stream, .. } => Some(format!("wants {stream}")),
        OverlayKey::SegmentListener {
            stream, is_leaving, ..
        } => Some(format!("link {stream} {is_leaving}")),
        _ => None,
    });
    shown.collect()
}

fn delivered(eth: &Ethernet, _: &IrisDaemon) -> Vec<String> {
    let all = eth.multicast.iter().map(|e| {
        let to = e.remote.map_or("-".into(), |r| r.to_string());
        format!("{} {} {} {to}", e.link, e.port, e.stream)
    });
    all.collect()
}

#[tokio::test]
async fn rfc9251_streams_go_where_they_are_wanted() {
    let net = Net::with(|cfg| {
        on_link(cfg);
        cfg.proxy = true;
    })
    .await;
    let group = stream(None, "239.1.1.1");
    let one = stream(Some("10.1.1.9"), "232.1.1.1");
    net.kernel.change_ethernet(|e| {
        let other = joined(4, stream(None, "239.9.9.9"));
        e.memberships = vec![joined(5, group), other];
    });
    // Only the leader for the link tells everybody.
    let on_link = ["link (*, 239.1.1.1) false"];
    net.expect(told_streams, &on_link).await;
    let ours = ["link (*, 239.1.1.1) false", "wants (*, 239.1.1.1)"];
    // The time that others have to say that they are on the link, too
    tokio::time::sleep(Duration::from_secs(3)).await;
    net.expect(told_streams, &ours).await;

    // One router wants a stream, one only says what it does not want, one says nothing.
    let rd = Rd(6);
    let everybody = |router: &str, more: &[u64]| {
        let key = OverlayKey::Multicast {
            rd,
            tag: 0,
            router: router.parse().unwrap(),
        };
        net.tell(router, key, more, OverlayInfo::default());
    };
    let both = multicast::proxy_community(3);
    everybody("10.0.0.6", &[both]);
    everybody("10.0.0.7", &[both]);
    let router = "10.0.0.6".parse().unwrap();
    let info = OverlayInfo {
        flags: 4,
        ..OverlayInfo::default()
    };
    let wants = OverlayKey::Listener {
        rd,
        tag: 0,
        stream: one,
        router,
    };
    net.tell("10.0.0.6", wants, &[], info.clone());
    let only = [
        "2 4 (10.1.1.9, 232.1.1.1) -",
        "4 4 (10.1.1.9, 232.1.1.1) 10.0.0.6",
    ];
    net.expect(delivered, &only).await;
    assert_eq!(net.kernel.router_ports(), [(4, Some(false))].into());
    everybody("10.0.0.8", &[]);
    let more = [
        "2 4 (10.1.1.9, 232.1.1.1) -",
        "4 4 (*, 0.0.0.0) 10.0.0.8",
        "4 4 (*, ::) 10.0.0.8",
        "4 4 (10.1.1.9, 232.1.1.1) 10.0.0.6",
        "4 4 (10.1.1.9, 232.1.1.1) 10.0.0.8",
    ];
    net.expect(delivered, &more).await;
    assert_eq!(net.kernel.router_ports(), [(4, Some(true))].into());
    net.d.overlay().release_all("10.0.0.8");

    // Somebody has told the other router on the link that they want another stream.
    let about = 0x060a << 48 | target(65001, 100) & 0xffff_ffff_ffff;
    let from_link = |stream, is_leaving, info: &OverlayInfo| {
        let key = OverlayKey::SegmentListener {
            rd,
            esi: ESI,
            tag: 0,
            stream,
            router,
            is_leaving,
        };
        net.tell("10.0.0.6", key, &[ESI.target(), about], info.clone());
    };
    from_link(one, false, &info);
    let with_link = [only[0], "2 5 (10.1.1.9, 232.1.1.1) -", only[1]];
    net.expect(delivered, &with_link).await;
    let all = [
        "link (*, 239.1.1.1) false",
        "wants (*, 239.1.1.1)",
        "wants (10.1.1.9, 232.1.1.1)",
    ];
    net.expect(told_streams, &all).await;

    // Nobody wants the first one any more.
    net.kernel.change_ethernet(|e| e.memberships.clear());
    let left = ["link (*, 239.1.1.1) true", "wants (10.1.1.9, 232.1.1.1)"];
    net.expect(told_streams, &left).await;

    net.d.shutdown().await;
    net.expect(delivered, &[]).await;
    assert_eq!(net.kernel.router_ports(), [(4, None)].into());
}

#[tokio::test]
async fn rfc7432_frames_have_labels() {
    let net = Net::with(|cfg| {
        on_link(cfg);
        cfg.networks.get_mut(&100).unwrap().mpls = Some("cable".into());
    })
    .await;
    net.d.labels().await.accept_on("test", vec!["core".into()]);
    let hop = Nexthop {
        gateway: "10.9.9.9".parse().ok(),
        interface: Some("core".into()),
        labels: vec![200],
        ..Nexthop::default()
    };
    let table = net.d.tables().get("main4").await.unwrap();
    let source = iris_types::RouteSourceId::new("test", 0);
    let dest = iris_types::RouteDest::Unicast(vec![hop].into());
    let attrs = iris_types::RouteAttrs::new(100, iris_types::RouteSource::Static, dest);
    let to = "10.0.0.6/32".parse().unwrap();
    let route = iris_types::RouteEntry::new(to, source, Arc::new(attrs));
    let channel = table
        .attach_channel(ChannelConfig::new("test"))
        .await
        .unwrap();
    channel.update(route).await.unwrap();
    net.kernel.change_ethernet(|e| {
        let mut cable = e.links[4].clone();
        (cable.index, cable.name) = (8, "cable".into());
        cable.kind = LinkKind::Veth { peer: 9 };
        let mut core = cable.clone();
        (core.index, core.name, core.controller) = (10, "core".into(), None);
        core.kind = LinkKind::Other;
        e.links.extend([cable, core]);
        e.neighbors.push(NeighborEntry {
            link: 10,
            ip: "10.9.9.9".parse().unwrap(),
            mac: [4; 6],
            is_foreign: false,
        });
    });
    net.join("10.0.0.6", ESI, 5, 88);
    net.expect(told_on_link, &["access 0", "access ffffffff", "member"])
        .await;
    let info = OverlayInfo {
        labels: vec![77 << 4],
        ..OverlayInfo::default()
    };
    let rd = Rd(6);
    let router = "10.0.0.6".parse().unwrap();
    net.tell("10.0.0.6", key("10.0.0.6", HOST, None), &[], info.clone());
    let everybody = OverlayKey::Multicast { rd, tag: 0, router };
    let communities = [target(65001, 100)];
    let mut route = OverlayRoute::own("10.0.0.6", router, &communities, info);
    let tunnel = vec![0, 6, 0, 4, 0xe0, 10, 0, 0, 6];
    route.attributes.push((22, tunnel));
    net.d.overlay().update(everybody, route);
    net.expect(elsewhere, &["1 Some(10) port 8"]).await;

    let mut ports = LabelPorts::default();
    for _ in 0..150 {
        ports = net.kernel.label_ports();
        if ports.ports.first().is_some_and(|p| !p.everybody.is_empty()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(ports.uplinks, [10].into());
    let port = &ports.ports[0];
    let labels = |ways: &[iris_sys::bridge::LabelWay]| {
        let all = ways.iter().map(|w| (w.gateway[0], w.labels.clone()));
        all.collect::<Vec<_>>()
    };
    assert_eq!((port.port, port.peer), (8, 9));
    assert_eq!(port.hosts[&HOST].labels, [200, 77]);
    assert_eq!(labels(&port.everybody), [(4, vec![200, 78])]);
    assert_eq!(labels(&port.from_port["host"]), [(4, vec![200, 78, 88])]);
    assert_eq!(
        port.marks.values().copied().collect::<Vec<_>>(),
        [SEGMENT_MARKS]
    );
    let marked = net.kernel.bridge_filter().marked;
    assert_eq!(marked, [(SEGMENT_MARKS, 5)].into());
}
