//! Labels with a common index, VPN labels that change on the way, and what stays after a loss.

use iris_core::OverlayRoute;
use iris_types::te::{LastHop, PrefixSid, SegmentRouting};
use iris_types::{OverlayFamily, OverlayInfo, OverlayKey};

use super::*;
use crate::packet::{COMM_NO_LLGR, SAFI_FLOW_SPEC};

fn vpn_key(net: &str) -> OverlayKey {
    OverlayKey::Vpn {
        rd: "65001:1".parse().unwrap(),
        net: net.parse().unwrap(),
    }
}

/// Waits until `shown` returns `want`.
async fn expect<T: PartialEq + std::fmt::Debug>(shown: impl Fn() -> T, want: T) {
    for _ in 0..100 {
        if shown() == want {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{:?} instead of {want:?}", shown());
}

fn labels(route: &RouteEntry) -> Vec<u32> {
    match &route.attrs.dest {
        RouteDest::Unicast(hops) => hops[0].labels.clone(),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn rfc8669_routers_use_the_label_of_the_index() {
    let ports = [free_port(LO), free_port(LO), free_port(LO)];
    let ((d1, t1), (d2, t2), (d3, t3), (d4, t4)) = (
        daemon(1).await,
        daemon(2).await,
        daemon(3).await,
        daemon(4).await,
    );
    let pfx = inject(&t1, "s1", "192.0.2.1/32", static_attrs(200)).await;
    let other = inject(&t1, "s1", "192.0.2.2/32", static_attrs(200)).await;
    let with = |cfg: BgpPeerConfig, first: u32, own: bool| {
        let sid = PrefixSid {
            prefix: "192.0.2.1/32".parse().unwrap(),
            index: 7,
            algorithm: 0,
            last_hop: LastHop::Pop,
        };
        BgpPeerConfig {
            labeled: true,
            segment_routing: Some(SegmentRouting {
                global_block: first..=first + 99,
                prefix_sids: if own { vec![sid] } else { Vec::new() },
            }),
            ..cfg
        }
    };
    let plain = |cfg: BgpPeerConfig| BgpPeerConfig {
        labeled: true,
        ..cfg
    };
    spawn(&d1, with(passive(65101, 65102, LO, ports[0]), 20_000, true)).await;
    spawn(&d2, with(peer(65102, 65101, LO, ports[0]), 30_000, false)).await;
    spawn(
        &d2,
        with(passive(65102, 65103, LO, ports[1]), 30_000, false),
    )
    .await;
    // This neighbor is not in the domain.
    spawn(&d2, plain(passive(65102, 65104, LO, ports[2]))).await;
    spawn(&d3, with(peer(65103, 65102, LO, ports[1]), 40_000, false)).await;
    spawn(&d4, plain(peer(65104, 65102, LO, ports[2]))).await;
    let index = |route: &RouteEntry| crate::srv6::received_index(route);

    assert_eq!(index(&wait_paths(&t2, pfx, 1).await[0]), Some(7));
    let last = &wait_paths(&t3, pfx, 1).await[0];
    assert_eq!((index(last), labels(last)), (Some(7), vec![30_007]));
    let last = &wait_paths(&t3, other, 1).await[0];
    assert_eq!(index(last), None);
    assert!(!(30_000..=30_099).contains(&labels(last)[0]));
    let outside = &wait_paths(&t4, pfx, 1).await[0];
    assert_eq!(index(outside), None);
    for d in [d1, d2, d3, d4] {
        d.shutdown().await;
    }
}

#[tokio::test]
async fn rfc4364_option_b_routers_change_vpn_labels() {
    let ports = [free_port(LO), free_port(LO)];
    let ((a, _), (b, _), (c, _)) = (daemon(1).await, daemon(2).await, daemon(3).await);
    for (d, cfg, is_next_hop) in [
        (&a, passive(65101, 65102, LO, ports[0]), false),
        (&b, peer(65102, 65101, LO, ports[0]), false),
        (&b, passive(65102, 65103, LO, ports[1]), true),
        (&c, peer(65103, 65102, LO, ports[1]), false),
    ] {
        let cfg = BgpPeerConfig {
            overlays: vec![OverlayFamily::Vpn4],
            vpn_next_hop_self: is_next_hop,
            ..cfg
        };
        spawn(d, cfg).await;
    }
    let route = |label: u32| {
        let info = OverlayInfo {
            labels: vec![label],
            ..Default::default()
        };
        OverlayRoute::own("vpn", "10.0.0.1".parse().unwrap(), &[], info)
    };
    let nets = ["10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16"].map(vpn_key);
    for (key, label) in nets.iter().zip([100, 100, 300]) {
        a.overlay().update(key.clone(), route(label));
    }
    expect(|| c.overlay().list().len(), 3).await;
    let label = |key: &OverlayKey| c.overlay().get(key)[0].info.labels.clone();
    let list = b.labels().await.list();
    let purposes = ["label 100 of 10.0.0.1", "label 300 of 10.0.0.1"];
    let [first, second] = purposes.map(|p| {
        let entry = list.iter().find(|e| e.purpose == p);
        vec![entry.unwrap_or_else(|| panic!("no {p} in {list:?}")).label]
    });
    assert_eq!(list.len(), 2);
    assert_eq!(nets.each_ref().map(label), [first.clone(), first, second]);
    for d in [a, b, c] {
        d.shutdown().await;
    }
}

/// The first route stays, the second one does not want to be a last resort.
#[tokio::test]
async fn rfc4724_vpn_routes_and_flow_rules_survive_a_restart() {
    let port = free_port(LO);
    let (d, _) = daemon(1).await;
    let cfg = BgpPeerConfig {
        graceful_restart: GracefulRestart::On,
        long_lived_gr: GracefulRestart::On,
        overlays: vec![OverlayFamily::Vpn4],
        flow_spec: FlowSpecMode::Unchecked,
        ..passive(65001, 65002, LO, port)
    };
    spawn(&d, cfg).await;
    let (vpn_afi, vpn_safi) = OverlayFamily::Vpn4.afi_safi();
    let families = [(AFI_IPV4, SAFI_FLOW_SPEC), (vpn_afi, vpn_safi)];
    let caps = || {
        let mut caps = vec![
            BgpCapability::Multiprotocol {
                afi: AFI_IPV4,
                safi: SAFI_UNICAST,
            },
            BgpCapability::GracefulRestart {
                restart_time: 1,
                notification: false,
                restarting: false,
                afis: families.map(|(afi, safi)| (afi, safi, true)).into(),
            },
            BgpCapability::LongLivedGracefulRestart(
                families.map(|(afi, safi)| (afi, safi, true, 2)).into(),
            ),
        ];
        caps.extend(families.map(|(afi, safi)| BgpCapability::Multiprotocol { afi, safi }));
        caps
    };
    let update = |reach: PathAttribute, more: Vec<PathAttribute>| {
        let mut attributes = vec![
            reach,
            PathAttribute::Origin(BgpOrigin::Igp),
            PathAttribute::AsPath(vec![AsPathSegment::AsSequence(vec![65002])]),
        ];
        attributes.extend(more);
        BgpMessage::Update(UpdateMessage {
            attributes,
            ..Default::default()
        })
    };
    let nets = ["10.1.0.0/16", "10.2.0.0/16"];
    let vpn = |net: &str, more| {
        let info = OverlayInfo {
            labels: vec![100],
            ..Default::default()
        };
        let reach = PathAttribute::OverlayReach {
            family: OverlayFamily::Vpn4,
            next_hop: "192.0.2.9".parse().unwrap(),
            routes: vec![(vpn_key(net), info)],
        };
        update(reach, more)
    };
    let flow = |net: &str| {
        let prefix = FlowPart::Destination(net.parse().unwrap());
        let rule = FlowRule::new(false, vec![prefix]).unwrap();
        let reach = PathAttribute::FlowReach {
            v6: false,
            rules: vec![rule],
        };
        update(reach, Vec::new())
    };
    let shown = || (d.overlay().list().len(), d.flows().list().len());
    let has_stale = || {
        let routes = d.overlay().get(&vpn_key(nets[0]));
        routes
            .iter()
            .any(|r| iris_rib::best_path::is_llgr_stale(&r.route))
    };

    let (mut s, open) = establish_with(port, 2, caps()).await;
    for (afi, safi) in families {
        assert!(open.graceful_restart_time_of(afi, safi).is_some());
    }
    let no_llgr = vec![PathAttribute::Communities(vec![COMM_NO_LLGR])];
    for message in [
        vpn(nets[0], Vec::new()),
        vpn(nets[1], no_llgr.clone()),
        flow(nets[0]),
        flow(nets[1]),
    ] {
        write_message(&mut s, &message, true).await.unwrap();
    }
    expect(shown, (2, 2)).await;

    // It comes back in time, but without some of them.
    drop(s);
    let (mut s, _) = establish_with(port, 2, caps()).await;
    assert_eq!(shown(), (2, 2));
    let ends = [
        PathAttribute::FlowUnreach {
            v6: false,
            rules: Vec::new(),
        },
        PathAttribute::OverlayUnreach {
            family: OverlayFamily::Vpn4,
            routes: Vec::new(),
        },
    ];
    let mut messages = vec![vpn(nets[0], Vec::new()), flow(nets[0])];
    messages.extend(ends.map(|end| {
        BgpMessage::Update(UpdateMessage {
            attributes: vec![end],
            ..Default::default()
        })
    }));
    for message in messages {
        write_message(&mut s, &message, true).await.unwrap();
    }
    expect(shown, (1, 1)).await;
    assert!(!has_stale());

    // It does not come back: first a last resort, then nothing.
    write_message(&mut s, &vpn(nets[1], no_llgr), true)
        .await
        .unwrap();
    expect(shown, (2, 1)).await;
    drop(s);
    expect(|| (shown(), has_stale()), ((1, 1), true)).await;
    expect(shown, (0, 0)).await;
    d.shutdown().await;
}
