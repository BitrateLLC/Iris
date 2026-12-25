use std::sync::Arc;

use iris_core::IrisDaemon;
use iris_sys::memory::MemoryKernelBackend;
use iris_types::{AddrFamily, ExtCommunity, RouteAttrs, RouteDest};

use super::*;

const END: &str = "10.0.0.9";

fn path(discriminator: u32, preference: u32, lists: &[(u32, &[u32])]) -> PathConfig {
    let lists = lists.iter().map(|(weight, labels)| SegmentList {
        weight: *weight,
        segments: Segments::Labels(labels.to_vec()),
    });
    PathConfig {
        key: PolicyKey {
            color: 7,
            endpoint: END.parse().unwrap(),
        },
        discriminator,
        candidate: Candidate {
            name: None,
            preference,
            binding: Binding::Label(900),
            binding_only: false,
            drop_if_invalid: false,
            lists: lists.collect(),
            computed: None,
        },
        headends: Vec::new(),
    }
}

/// The way of a route with the color of the policy
fn way(d: &IrisDaemon) -> String {
    let mut attrs = RouteAttrs::new(1, RouteSource::Bgp, RouteDest::Blackhole);
    attrs.set_ext_communities([ExtCommunity::Plain(0x030b << 48 | 7)]);
    let policy = d.policies().steer(&attrs, END.parse().unwrap());
    policy.map_or("none".into(), |p| p.dest().to_string())
}

async fn expect(d: &IrisDaemon, want: &str) {
    for _ in 0..150 {
        if way(d) == want {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("{} instead of {want}", way(d));
}

fn hop(via: &str, labels: &[u32]) -> Nexthop {
    Nexthop {
        gateway: via.parse().ok(),
        interface: Some("eth0".into()),
        labels: labels.to_vec(),
        ..Nexthop::default()
    }
}

fn dest(hops: &[(&str, &[u32], u8)]) -> String {
    let hops = hops.iter().map(|(via, labels, weight)| Nexthop {
        weight: *weight,
        onlink: true,
        ..hop(via, labels)
    });
    RouteDest::Unicast(hops.collect()).to_string()
}

#[tokio::test]
async fn rfc9256_the_best_valid_path_is_used() {
    let d = IrisDaemon::new(
        "10.0.0.1".parse().unwrap(),
        Arc::new(MemoryKernelBackend::new()),
    );
    d.create_table("master4", AddrFamily::Ipv4).await.unwrap();
    let mut dropping = path(3, 1, &[(1, &[999])]);
    dropping.candidate.drop_if_invalid = true;
    let cfg = SrPolicyConfig {
        name: "p".into(),
        table: "master4".into(),
        paths: vec![
            path(1, 100, &[(1, &[101, 5])]),
            path(2, 200, &[(1, &[102, 5]), (3, &[103])]),
            dropping,
        ],
    };
    d.spawn_protocol(Box::new(SrPolicyProtocol::new(cfg)))
        .await
        .unwrap();
    let labels = d.labels().await.clone();
    let set = |label, hops| assert!(labels.set("ospf", label, "a segment", hops));

    // Nothing leads to any segment, and one path wants nothing rather than something else.
    expect(&d, "blackhole").await;
    // A segment of the neighbor itself, whose label is no longer needed there
    set(101, Some(vec![hop("10.1.0.2", &[])]));
    let first = [("10.1.0.2", &[5][..], 1)];
    expect(&d, &dest(&first)).await;
    let binding = labels.list().into_iter().find(|l| l.label == 900).unwrap();
    assert_eq!(binding.hops.unwrap()[0].labels, [5]);
    // The other path is better as soon as one of its lists is good, then with both.
    set(103, Some(vec![hop("10.3.0.2", &[103])]));
    expect(&d, &dest(&[("10.3.0.2", &[103], 1)])).await;
    set(102, Some(vec![hop("10.2.0.2", &[102])]));
    let both = [("10.2.0.2", &[102, 5][..], 1), ("10.3.0.2", &[103][..], 3)];
    expect(&d, &dest(&both)).await;

    // BGP has something even better, but not for this router.
    let say = |router: &str, preference: u32| {
        let candidate = path(9, preference, &[(1, &[101, 6])]).candidate;
        let router: Ipv4Addr = router.parse().unwrap();
        let target = 0x0102 << 48 | u64::from(u32::from(router)) << 16;
        let from = "10.0.0.8".parse().unwrap();
        let mut route = OverlayRoute::own("bgp", from, &[target], OverlayInfo::default());
        route.route.attrs_mut().source = RouteSource::Bgp;
        route.attributes = vec![(encoding::TUNNEL, encoding::write(&candidate))];
        let key = OverlayKey::Policy {
            distinguisher: 1,
            color: 7,
            endpoint: END.parse().unwrap(),
        };
        d.overlay().update(key, route);
    };
    say("10.0.0.2", 300);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(way(&d), dest(&both));
    say("10.0.0.1", 300);
    expect(&d, &dest(&[("10.1.0.2", &[6], 1)])).await;
    // With the same preference, the configuration counts more.
    say("10.0.0.1", 200);
    expect(&d, &dest(&both)).await;
    let list = d.policies().list();
    let shown: Vec<_> = list
        .iter()
        .map(|e| (e.id.discriminator, e.is_valid, e.is_active))
        .collect();
    let want = [
        (2, true, true),
        (1, true, false),
        (1, true, false),
        (3, false, false),
    ];
    assert_eq!(shown, want);

    d.stop_protocol("p").await.unwrap();
    assert_eq!(way(&d), "none");
    assert!(labels.list().iter().all(|l| l.label != 900));
}

#[test]
fn weights_fit_into_a_byte() {
    let two = vec![hop("10.0.0.1", &[]), hop("10.0.0.2", &[])];
    let one = vec![hop("10.0.0.3", &[])];
    let weights =
        |all: &[(u32, Vec<Nexthop>)]| -> Vec<u8> { scale(all).iter().map(|h| h.weight).collect() };
    assert_eq!(weights(&[(1, one.clone()), (3, one.clone())]), [1, 3]);
    assert_eq!(weights(&[(1, two), (1, one.clone())]), [127, 127, 255]);
    assert_eq!(weights(&[(1, one.clone()), (100_000, one)]), [1, 255]);
}
