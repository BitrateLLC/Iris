use std::sync::Arc;

use iris_core::InVrf;
use iris_core::IrisDaemon;
use iris_rib::RoutingTableHandle;
use iris_sys::memory::MemoryKernelBackend;
use iris_types::InterfaceInfo;

use super::*;

const TARGET: u64 = 2 << 48 | 65001 << 32;

fn interface(name: &str, table: Option<u32>) -> InterfaceInfo {
    InterfaceInfo {
        name: name.into(),
        up: true,
        vrf: table.map(|_| name.into()),
        vrf_table: table,
        ..InterfaceInfo::default()
    }
}

async fn start(d: &IrisDaemon, vrf: &str, number: u64, import: &[u64]) -> RoutingTableHandle {
    let table = d.create_table(vrf, AddrFamily::Ipv4).await.unwrap();
    let cfg = L3vpnConfig {
        name: format!("vpn-{vrf}"),
        rd: Rd(65001 << 32 | number),
        import_targets: import.iter().map(|n| TARGET | n).collect(),
        export_targets: [TARGET | number].into(),
        sid: None,
        vxlan: None,
        without_tunnels: false,
        channels: vec![ChannelSettings::new(vrf, AddrFamily::Ipv4, 100)],
    };
    let protocol = InVrf {
        protocol: Box::new(L3vpnProtocol::new(cfg)),
        vrf: Vrf::Named(vrf.into()),
    };
    d.spawn_protocol(Box::new(protocol)).await.unwrap();
    table
}

/// Adds a route to a table, or to the others' routes into VPNs.
fn route(net: &str, dest: Nexthop, metric: Option<u32>) -> RouteEntry {
    let dest = RouteDest::Unicast(vec![dest].into());
    let mut attrs = RouteAttrs::new(150, RouteSource::Static, dest);
    attrs.igp_metric = metric;
    let source = RouteSourceId::new("other", 0);
    RouteEntry::new(net.parse().unwrap(), source, Arc::new(attrs))
}

fn hop(via: &str, labels: &[u32]) -> Nexthop {
    Nexthop {
        gateway: Some(via.parse().unwrap()),
        interface: Some("eth0".into()),
        onlink: true,
        labels: labels.to_vec(),
        ..Nexthop::default()
    }
}

async fn expect(table: &RoutingTableHandle, want: &[(&str, String)]) {
    let mut shown = Vec::new();
    for _ in 0..100 {
        let all = table.query_routes(None).await.unwrap();
        shown = all
            .iter()
            .flat_map(|p| &p.routes)
            .collect::<Vec<_>>()
            .iter()
            .map(|r| (r.prefix.to_string(), r.attrs.dest.to_string()))
            .collect();
        let want: Vec<_> = want
            .iter()
            .map(|(n, d)| (n.to_string(), d.clone()))
            .collect();
        if shown == want {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("{shown:?} instead of {want:?}");
}

#[tokio::test]
async fn rfc4364_routes_of_vrfs_come_and_go() {
    let kernel = Arc::new(MemoryKernelBackend::new());
    kernel.set_interfaces(vec![
        interface("eth0", None),
        interface("red", Some(10)),
        interface("blue", Some(20)),
    ]);
    let d = IrisDaemon::new("10.0.0.1".parse().unwrap(), kernel);
    let main = d.create_table("main4", AddrFamily::Ipv4).await.unwrap();
    let red = start(&d, "red", 1, &[1, 2, 7]).await;
    let blue = start(&d, "blue", 2, &[2]).await;

    // One VRF of this router imports what the other one exports.
    let ce = blue
        .attach_channel(ChannelConfig::new("other"))
        .await
        .unwrap();
    ce.update(route("10.2.0.0/16", Nexthop::dev("eth9"), None))
        .await
        .unwrap();
    let local = ("10.2.0.0/16", Nexthop::dev("blue").to_string());
    expect(&red, std::slice::from_ref(&local)).await;
    let list = d.overlay().list();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].route, "65001:2 10.2.0.0/16");
    assert_eq!(list[0].targets, ["(rt, 65001, 2)"]);
    let label = list[0].labels[0];
    let known = d.labels().await.list();
    let entry = known.iter().find(|l| l.label == label).unwrap();
    assert_eq!(entry.hops, Some(vec![Nexthop::dev("blue")]));
    assert_eq!(d.vrf_targets().table_of(TARGET | 7), Some(10));

    // From another router: usable as soon as something leads there without looking into packets
    let say = |number: u64, target: u64, label: u32| {
        let mut entry = route("0.0.0.0/0", Nexthop::dev("eth0"), None);
        let attrs = entry.attrs_mut();
        let next_hop = ExtAttrValue::Ip("10.0.0.9".parse().unwrap());
        attrs.ext_attrs.insert(ExtAttrKey::BgpNextHop, next_hop);
        attrs.set_ext_communities([ExtCommunity::Plain(TARGET | target)]);
        let info = OverlayInfo {
            labels: vec![label],
            ..OverlayInfo::default()
        };
        let key = OverlayKey::Vpn {
            rd: Rd(number),
            net: "10.7.0.0/16".parse().unwrap(),
        };
        let route = OverlayRoute {
            route: entry,
            info,
            attributes: Vec::new(),
        };
        d.overlay().update(key.clone(), route);
        key
    };
    let key = say(5, 7, 700);
    say(6, 6, 600);
    let core = main
        .attach_channel(ChannelConfig::new("other"))
        .await
        .unwrap();
    core.update(route("10.0.0.0/24", hop("10.1.1.1", &[]), Some(5)))
        .await
        .unwrap();
    expect(&red, std::slice::from_ref(&local)).await;
    core.update(route("10.0.0.0/24", hop("10.1.1.1", &[33]), Some(5)))
        .await
        .unwrap();
    let remote = |labels| ("10.7.0.0/16", hop("10.1.1.1", labels).to_string());
    expect(&red, &[local.clone(), remote(&[33, 700])]).await;
    let list = red.query_routes(None).await.unwrap();
    assert_eq!(list[1].routes[0].attrs.igp_metric, Some(5));
    core.update(route("10.0.0.0/24", hop("10.1.1.1", &[34]), Some(5)))
        .await
        .unwrap();
    expect(&red, &[local.clone(), remote(&[34, 700])]).await;
    // The own import is not exported again.
    assert_eq!(d.overlay().list().len(), 3);
    d.overlay().withdraw(&key, "other");
    expect(&red, std::slice::from_ref(&local)).await;
    ce.withdraw(
        "10.2.0.0/16".parse().unwrap(),
        RouteSourceId::new("other", 0),
    )
    .await
    .unwrap();
    expect(&red, &[]).await;
    d.stop_protocol("vpn-red").await.unwrap();
    assert_eq!(d.vrf_targets().table_of(TARGET | 7), None);
}

#[tokio::test]
async fn rfc9136_vpns_over_vxlan() {
    use iris_sys::KernelBackend;
    use iris_sys::bridge::{Ethernet, EthernetLink, LinkKind};
    use iris_types::Mac;

    let kernel = Arc::new(MemoryKernelBackend::new());
    kernel.set_interfaces(vec![interface("eth0", None), interface("red", Some(10))]);
    let link = |index, name: &str, controller, kind| EthernetLink {
        index,
        name: name.into(),
        up: true,
        has_carrier: true,
        mac: Some([2, 0, 0, 0, 0, index as u8]),
        controller,
        kind,
    };
    let vxlan = LinkKind::Vxlan {
        vni: 900,
        local: "10.0.0.1".parse().ok(),
        learns: false,
        port: 4789,
    };
    let d = IrisDaemon::new("10.0.0.1".parse().unwrap(), kernel.clone());
    let main = d.create_table("main4", AddrFamily::Ipv4).await.unwrap();
    let table = d.create_table("red", AddrFamily::Ipv4).await.unwrap();
    let cfg = L3vpnConfig {
        name: "vpn".into(),
        rd: Rd(1),
        import_targets: [TARGET].into(),
        export_targets: [TARGET].into(),
        sid: None,
        vxlan: Some("vx900".into()),
        without_tunnels: false,
        channels: vec![ChannelSettings::new("red", AddrFamily::Ipv4, 100)],
    };
    let protocol = InVrf {
        protocol: Box::new(L3vpnProtocol::new(cfg)),
        vrf: Vrf::Named("red".into()),
    };
    d.spawn_protocol(Box::new(protocol)).await.unwrap();
    let other = ChannelConfig::new("other");
    let ce = table.attach_channel(other).await.unwrap();
    ce.update(route("10.2.0.0/16", Nexthop::dev("eth9"), None))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(d.overlay().list().is_empty(), "there is no tunnel yet");

    // The devices appear.
    kernel.change_ethernet(|e| {
        e.links = vec![
            link(1, "red", None, LinkKind::Other),
            link(2, "br900", Some(1), LinkKind::Bridge),
            link(3, "vx900", Some(2), vxlan),
        ];
    });
    let mut list = Vec::new();
    for _ in 0..400 {
        list = d.overlay().list();
        if !list.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(list[0].route, "0:1 prefix 10.2.0.0/16");
    assert_eq!(list[0].labels, [900]);
    assert_eq!(list[0].next_hop, "10.0.0.1".parse().ok());
    assert_eq!(d.overlay().gateway("red").unwrap().mac, [2, 0, 0, 0, 0, 2]);

    // Networks and hosts of another router
    let say = |key: OverlayKey, labels: &[u32], mac: u64| {
        let info = OverlayInfo {
            labels: labels.to_vec(),
            ..OverlayInfo::default()
        };
        let communities = [TARGET, iris_core::VXLAN, 0x0603 << 48 | mac];
        let next_hop = "10.0.0.9".parse().unwrap();
        let route = OverlayRoute::own("a", next_hop, &communities, info);
        d.overlay().update(key, route);
    };
    let net = "10.7.0.0/16".parse().unwrap();
    let prefix = OverlayKey::Prefix {
        rd: Rd(9),
        tag: 0,
        net,
    };
    say(prefix.clone(), &[900], 0x99);
    let host = |ip: &str| OverlayKey::Mac {
        rd: Rd(9),
        tag: 0,
        mac: Mac([1; 6]),
        ip: ip.parse().ok(),
    };
    say(host("10.2.0.7"), &[100, 900], 0x99);
    say(host("10.2.0.8"), &[100], 0x99);
    let ospf = main
        .attach_channel(ChannelConfig::new("ospf"))
        .await
        .unwrap();
    ospf.update(route("10.0.0.9/32", hop("10.0.0.2", &[]), Some(5)))
        .await
        .unwrap();
    let into = Nexthop {
        gateway: "10.0.0.9".parse().ok(),
        interface: Some("br900".into()),
        onlink: true,
        ..Nexthop::default()
    };
    let into = into.to_string();
    let local = ("10.2.0.0/16", Nexthop::dev("eth9").to_string());
    let want = [
        local.clone(),
        ("10.2.0.7/32", into.clone()),
        ("10.7.0.0/16", into.clone()),
    ];
    expect(&table, &want).await;
    // The host gets another MAC address: for a while, there are both.
    let new = OverlayKey::Mac {
        rd: Rd(9),
        tag: 0,
        mac: Mac([2; 6]),
        ip: "10.2.0.7".parse().ok(),
    };
    say(new, &[100, 900], 0x99);
    tokio::time::sleep(Duration::from_millis(50)).await;
    d.overlay().withdraw(&host("10.2.0.7"), "a");
    tokio::time::sleep(Duration::from_millis(50)).await;
    expect(&table, &want).await;

    let shown = |e: &Ethernet| {
        let fdb = e.fdb.iter().map(|f| (f.port, f.mac[5], f.remote));
        (fdb.collect::<Vec<_>>(), e.neighbors.len())
    };
    let to = "10.0.0.9".parse().ok();
    let eth = kernel.ethernet().await.unwrap();
    assert_eq!(shown(&eth), (vec![(3, 0x99, to)], 2));

    d.overlay().release_all("a");
    expect(&table, &[local]).await;
    for _ in 0..50 {
        if kernel.ethernet().await.unwrap().fdb.is_empty() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the tunnel is still there");
}
