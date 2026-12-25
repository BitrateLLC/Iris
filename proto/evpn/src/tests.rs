use iris_core::{IrisDaemon, VXLAN};
use iris_sys::KernelBackend;
use iris_sys::bridge::{EntryKind, EthernetLink, NeighborEntry};
use iris_sys::memory::MemoryKernelBackend;
use iris_types::{AddrFamily, Mac, OverlayInfo};

use super::*;

const HOST: [u8; 6] = [2, 0, 0, 0, 0, 1];
const HERE: &str = "10.0.0.5";

fn links() -> Ethernet {
    let link = |index, name: &str, controller, kind| EthernetLink {
        index,
        name: name.into(),
        up: true,
        mac: Some([2, 9, 9, 9, 9, index as u8]),
        controller,
        kind,
    };
    let vxlan = |vni| LinkKind::Vxlan {
        vni,
        local: HERE.parse().ok(),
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
        kind: EntryKind::Learned,
    }
}

struct Net {
    d: IrisDaemon,
    kernel: Arc<MemoryKernelBackend>,
}

impl Net {
    async fn new() -> Self {
        let kernel = Arc::new(MemoryKernelBackend::new());
        kernel.change_ethernet(|e| *e = links());
        let d = IrisDaemon::new(HERE.parse().unwrap(), kernel.clone());
        d.create_table("master4", AddrFamily::Ipv4).await.unwrap();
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
        let cfg = EvpnConfig {
            name: "e".into(),
            table: "master4".into(),
            interfaces: vec!["vx*".into()],
            asn: Some(65001),
            networks: [(100, network)].into(),
            advertise_gateway: false,
        };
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
    let fdb = all.map(|e| format!("{} {:?} {}", e.mac[5], e.vlan, e.remote.unwrap()));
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
