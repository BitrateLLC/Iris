//! Signed paths between routers (RFC 8205)

use iris_auth::router_key::{EXAMPLE_KEY, RouterKey};
use iris_filter::{DslFilter, FilterAction};
use iris_types::RouterKeyRecord;

use super::*;
use crate::secure::Bgpsec;

fn state(route: &RouteEntry) -> Option<bool> {
    match route.attrs.ext_attrs.get(&ExtAttrKey::BgpsecValid) {
        Some(ExtAttrValue::Bool(valid)) => Some(*valid),
        _ => None,
    }
}

fn path(route: &RouteEntry) -> Vec<u32> {
    match route.attrs.ext_attrs.get(&ExtAttrKey::BgpAsPath) {
        Some(ExtAttrValue::AsPath(path)) => path.iter().flat_map(|s| s.asns()).copied().collect(),
        _ => panic!("no path"),
    }
}

/// Waits until the only path for `prefix` is signed as expected.
async fn wait_state(table: &RoutingTableHandle, prefix: NetAddr, wanted: Option<bool>) {
    for _ in 0..500 {
        if state(&wait_paths(table, prefix, 1).await[0]) == wanted {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{prefix} did not become {wanted:?}");
}

/// AS 1 – AS 2 – AS 3 with two routers – AS 4, which knows nothing about signatures
#[tokio::test]
async fn rfc8205_paths_are_signed_on_their_way() {
    let key = RouterKey::from_pem(EXAMPLE_KEY).unwrap();
    let record = |asn| RouterKeyRecord {
        asn,
        id: key.id(),
        key: key.public_der(),
    };
    let secure = |cfg: BgpPeerConfig| BgpPeerConfig {
        bgpsec: Some(Bgpsec {
            key: Some(key.clone()),
            ..Bgpsec::default()
        }),
        ..cfg
    };
    let ports: Vec<u16> = (0..4).map(|_| free_port(LO)).collect();
    let (d1, t1) = daemon(1).await;
    let (d2, t2) = daemon(2).await;
    let (d3, t3) = daemon(3).await;
    let (d4, t4) = daemon(4).await;
    let (d5, t5) = daemon(5).await;
    for d in [&d2, &d3, &d4] {
        let keys = [1, 2, 3].map(record);
        d.router_keys().replace_source("test", keys);
    }
    let prepend = "if net = 192.0.2.0/24 then bgp_path.prepend(1); accept;";
    let prepend = DslFilter::compile("f", prepend, FilterAction::Reject, None).unwrap();
    let first = BgpPeerConfig {
        out_filter: Arc::new(prepend),
        ..peer(1, 2, LO, ports[0])
    };
    let only_valid = "if bgpsec_check() != BGPSEC_VALID then reject; accept;";
    let only_valid = DslFilter::compile("f", only_valid, FilterAction::Reject, None).unwrap();
    let last = BgpPeerConfig {
        in_filter: Arc::new(only_valid),
        ..peer(3, 3, LO, ports[2])
    };
    spawn(&d1, secure(first)).await;
    spawn(&d2, secure(passive(2, 1, LO, ports[0]))).await;
    spawn(&d2, secure(peer(2, 3, LO, ports[1]))).await;
    spawn(&d3, secure(passive(3, 2, LO, ports[1]))).await;
    spawn(&d3, secure(passive(3, 3, LO, ports[2]))).await;
    spawn(&d4, secure(last)).await;
    spawn(&d4, secure(peer(3, 5, LO, ports[3]))).await;
    spawn(&d5, passive(5, 3, LO, ports[3])).await;

    let twice = inject(&t1, "s", "192.0.2.0/24", static_attrs(200)).await;
    let own = inject(&t2, "s", "198.51.100.0/24", static_attrs(200)).await;
    // What came without signatures does not get any.
    let mut foreign = static_attrs(100);
    foreign.source = RouteSource::Bgp;
    foreign.dest = RouteDest::Blackhole;
    let sequence = AsPathSegment::AsSequence(vec![9]);
    foreign
        .ext_attrs
        .insert(ExtAttrKey::BgpAsPath, ExtAttrValue::AsPath(vec![sequence]));
    foreign
        .ext_attrs
        .insert(ExtAttrKey::BgpIsEbgp, ExtAttrValue::Bool(true));
    let unsigned = inject(&t2, "s2", "203.0.113.0/24", foreign).await;

    for table in [&t2, &t3, &t4] {
        wait_state(table, twice, Some(true)).await;
    }
    wait_state(&t4, own, Some(true)).await;
    wait_state(&t3, unsigned, None).await;
    assert_eq!(path(&wait_paths(&t4, twice, 1).await[0]), [2, 1, 1]);
    assert!(wait_paths(&t4, unsigned, 0).await.is_empty());
    let plain = wait_paths(&t5, twice, 1).await;
    assert_eq!(
        (state(&plain[0]), path(&plain[0])),
        (None, vec![3, 2, 1, 1])
    );

    // Without the key of AS 1, nobody can tell whether it was that.
    d3.router_keys().replace_source("test", [2, 3].map(record));
    wait_state(&t3, twice, Some(false)).await;
    wait_state(&t3, own, Some(true)).await;
    d4.router_keys().replace_source("test", [2, 3].map(record));
    wait_paths(&t4, twice, 0).await;
    wait_paths(&t5, twice, 0).await;
    wait_paths(&t5, own, 1).await;
    for d in [d1, d2, d3, d4, d5] {
        d.shutdown().await;
    }
}
