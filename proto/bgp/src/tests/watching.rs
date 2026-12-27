//! Those who watch a session see what comes and goes.

use std::collections::BTreeMap;

use iris_core::{WatchReceiver, WatchRequest};
use iris_filter::RejectAllFilter;

use super::*;

/// The routes as told up to the End-of-RIB: the MED and the path of each
async fn told(watching: &mut WatchReceiver, is_sent: bool) -> BTreeMap<String, String> {
    let mut routes = BTreeMap::new();
    loop {
        let told = timeout(Duration::from_secs(4), watching.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!((told.is_sent, told.is_legacy), (is_sent, false));
        let message = read_message(&mut told.message.as_slice(), true).await;
        let Ok(BgpMessage::Update(update)) = message else {
            panic!("not an UPDATE")
        };
        if update == UpdateMessage::default() {
            return routes;
        }
        for prefix in &update.withdrawn_routes {
            assert!(routes.remove(&prefix.to_string()).is_some());
        }
        let text = update.attributes.iter().filter_map(|a| match a {
            PathAttribute::Med(med) => Some(format!("{med}")),
            PathAttribute::AsPath(path) => Some(format!("{path:?}")),
            _ => None,
        });
        let text = text.collect::<Vec<_>>().join(" ");
        for prefix in &update.nlri {
            routes.insert(prefix.to_string(), text.clone());
        }
    }
}

#[tokio::test]
async fn rfc8671_watchers_see_both_directions() {
    let port = free_port(LO);
    let (d, t) = daemon(1).await;
    let watch = |received| {
        d.bgp_sessions().watchers.watch(WatchRequest {
            table: "main4".into(),
            received,
            sent: !received,
        })
    };
    let (mut early_in, mut early_out) = (watch(true), watch(false));
    let cfg = BgpPeerConfig {
        in_filter: Arc::new(RejectAllFilter),
        ..passive(65001, 65002, LO, port)
    };
    inject(&t, "s1", "203.0.113.0/24", static_attrs(200)).await;
    spawn(&d, cfg).await;
    let mut s = establish(port, 2).await;
    for i in 0..3 {
        let net = format!("192.0.{i}.0/24").parse().unwrap();
        write_message(&mut s, &announce(net, i), true)
            .await
            .unwrap();
    }
    let gone = UpdateMessage {
        withdrawn_routes: vec!["192.0.1.0/24".parse().unwrap()],
        ..UpdateMessage::default()
    };
    for update in [gone, UpdateMessage::default()] {
        write_message(&mut s, &BgpMessage::Update(update), true)
            .await
            .unwrap();
    }
    let received = told(&mut early_in, false).await;
    let expected = |i: u32| {
        (
            format!("192.0.{i}.0/24"),
            format!("[AsSequence([65002])] {i}"),
        )
    };
    assert_eq!(received, BTreeMap::from([expected(0), expected(2)]));
    let sent = told(&mut early_out, true).await;
    let ours = (
        "203.0.113.0/24".to_string(),
        "[AsSequence([65001])]".to_string(),
    );
    assert_eq!(sent, BTreeMap::from([ours]));

    // Those who come later are told the same.
    let (mut late_in, mut late_out) = (watch(true), watch(false));
    assert_eq!(told(&mut late_in, false).await, received);
    assert_eq!(told(&mut late_out, true).await, sent);
}

/// More routes than one request to the table brings
#[tokio::test]
async fn late_watchers_see_all_routes_of_both_families() {
    let port = free_port(LO);
    let (d, t) = daemon(1).await;
    let t6 = d.create_table("main6", AddrFamily::Ipv6).await.unwrap();
    let mut channels = Vec::new();
    for (table, count) in [(&t, 600), (&t6, 300)] {
        let ch = table.attach_channel(ChannelConfig::new("s")).await.unwrap();
        for i in 0..count {
            let net = match table.family() {
                AddrFamily::Ipv4 => format!("10.{}.{}.0/24", i / 256, i % 256),
                AddrFamily::Ipv6 => format!("2001:db8:{i:x}::/48"),
            };
            let source = RouteSourceId::new("s", 0);
            let route = RouteEntry::new(net.parse().unwrap(), source, Arc::new(static_attrs(200)));
            ch.update(route).await.unwrap();
        }
        channels.push(ch);
    }
    let cfg = BgpPeerConfig {
        secondary_table: Some("main6".into()),
        secondary_family: Some(AddrFamily::Ipv6),
        secondary_local_addr: Some("2001:db8::1".parse().unwrap()),
        ..passive(65001, 65002, LO, port)
    };
    spawn(&d, cfg).await;
    let both = [AFI_IPV4, AFI_IPV6].map(|afi| BgpCapability::Multiprotocol { afi, safi: 1 });
    let (mut s, _) = establish_with(port, 2, both.into()).await;
    let mut ends = 0;
    while ends < 2 {
        ends += match recv(&mut s).await {
            BgpMessage::Update(update) => u32::from(update.is_end_of_rib()),
            _ => 0,
        };
    }
    let watch = |table: &str| {
        d.bgp_sessions().watchers.watch(WatchRequest {
            table: table.into(),
            received: false,
            sent: true,
        })
    };
    // Two for the same one, at the same time
    let watching = [
        (watch("main4"), 600),
        (watch("main4"), 600),
        (watch("main6"), 300),
    ];
    for (mut watching, expected) in watching {
        let mut prefixes = std::collections::BTreeSet::new();
        loop {
            let told = timeout(Duration::from_secs(4), watching.recv())
                .await
                .unwrap()
                .unwrap();
            let message = read_message(&mut told.message.as_slice(), true).await;
            let Ok(BgpMessage::Update(update)) = message else {
                panic!("not an UPDATE")
            };
            if update.is_end_of_rib() {
                break;
            }
            prefixes.extend(update.nlri.iter().map(ToString::to_string));
            for attribute in &update.attributes {
                if let PathAttribute::MpReachNlri { nlri, .. } = attribute {
                    prefixes.extend(nlri.iter().map(ToString::to_string));
                }
            }
        }
        assert_eq!(prefixes.len(), expected);
    }
    d.shutdown().await;
}
