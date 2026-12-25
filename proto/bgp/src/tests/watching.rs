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
            table: "master4".into(),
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
