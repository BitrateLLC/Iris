//! What a session does with paths, communities and messages that need special care

use iris_filter::{DslFilter, FilterAction};
use iris_types::{Ipv6ExtCommunity, RoaRecord, RoaTable, link_bandwidth_community};

use super::*;
use crate::packet::ATTR_IPV6_EXT_COMMUNITIES;

/// Announces `prefix` with a path and further attributes.
fn announce_with(prefix: &str, path: Vec<AsPathSegment>, more: Vec<PathAttribute>) -> BgpMessage {
    let mut attributes = vec![
        PathAttribute::Origin(BgpOrigin::Igp),
        PathAttribute::AsPath(path),
        PathAttribute::NextHop(Ipv4Addr::new(127, 0, 0, 9)),
    ];
    attributes.extend(more);
    BgpMessage::Update(UpdateMessage {
        attributes,
        nlri: vec![prefix.parse().unwrap()],
        ..UpdateMessage::default()
    })
}

fn seq(path: &[u32]) -> Vec<AsPathSegment> {
    vec![AsPathSegment::AsSequence(path.to_vec())]
}

/// The next message that is not just a sign of life
async fn next(s: &mut TcpStream) -> BgpMessage {
    loop {
        match recv(s).await {
            BgpMessage::Keepalive => {}
            other => return other,
        }
    }
}

#[tokio::test]
async fn rfc9324_new_roas_ask_the_neighbor_for_nothing() {
    let port = free_port(LO);
    let (d, t) = daemon(1).await;
    let roas: RoaTable = d.roa_table();
    let drop_invalid = "if roa_check() == ROA_INVALID then reject; accept;";
    let filter =
        DslFilter::compile("f", drop_invalid, FilterAction::Reject, Some(roas.clone())).unwrap();
    let cfg = BgpPeerConfig {
        rpki_reload: true,
        in_filter: Arc::new(filter),
        ..passive(65001, 65002, LO, port)
    };
    spawn(&d, cfg).await;
    let mut s = establish(port, 2).await;
    let prefix: NetAddr = "192.0.2.0/24".parse().unwrap();
    let route = announce_with("192.0.2.0/24", seq(&[65002]), Vec::new());
    write_message(&mut s, &route, true).await.unwrap();
    wait_paths(&t, prefix, 1).await;

    let roa = |asn| RoaRecord {
        prefix,
        max_len: 24,
        asn,
    };
    roas.replace_source("test", vec![roa(65009)]);
    wait_paths(&t, prefix, 0).await;
    roas.replace_source("test", vec![roa(65002)]);
    wait_paths(&t, prefix, 1).await;
    // All that arrived in the meantime
    let more = timeout(Duration::from_millis(100), async {
        loop {
            let message = next(&mut s).await;
            assert!(!matches!(message, BgpMessage::RouteRefresh { .. }));
        }
    });
    assert!(more.await.is_err());
}

#[tokio::test]
async fn rfc9774_as_sets_need_permission() {
    let port = free_port(LO);
    for allow_as_sets in [false, true] {
        let (d, t) = daemon(1).await;
        let cfg = BgpPeerConfig {
            allow_as_sets,
            ..passive(65001, 65002, LO, port)
        };
        spawn(&d, cfg).await;
        let mut s = establish(port, 2).await;
        let plain = announce_with("192.0.2.0/24", seq(&[65002]), Vec::new());
        write_message(&mut s, &plain, true).await.unwrap();
        wait_paths(&t, "192.0.2.0/24".parse().unwrap(), 1).await;
        let mut path = seq(&[65002]);
        path.push(AsPathSegment::AsSet(vec![65010, 65011]));
        // Replaces a route that was fine.
        let with_set = announce_with("192.0.2.0/24", path.clone(), Vec::new());
        write_message(&mut s, &with_set, true).await.unwrap();
        let other = announce_with("198.51.100.0/24", seq(&[65002]), Vec::new());
        write_message(&mut s, &other, true).await.unwrap();
        wait_paths(&t, "198.51.100.0/24".parse().unwrap(), 1).await;
        let kept = usize::from(allow_as_sets);
        wait_paths(&t, "192.0.2.0/24".parse().unwrap(), kept).await;

        let mut attrs = static_attrs(200);
        attrs
            .ext_attrs
            .insert(ExtAttrKey::BgpAsPath, ExtAttrValue::AsPath(path));
        inject(&t, "aggregate", "203.0.113.0/24", attrs).await;
        inject(&t, "static", "203.0.114.0/24", static_attrs(200)).await;
        let mut sent = Vec::new();
        while !sent.contains(&"203.0.114.0/24".parse().unwrap()) {
            if let BgpMessage::Update(update) = next(&mut s).await {
                sent.extend(update.nlri);
            }
        }
        let is_sent = sent.contains(&"203.0.113.0/24".parse().unwrap());
        assert_eq!(is_sent, allow_as_sets);
        d.shutdown().await;
    }
}

#[tokio::test]
async fn rfc7705_the_previous_as_is_a_fallback() {
    // (own AS, neighbor's AS as configured here, AS that the neighbor insists on and its own)
    for (peer_as, expected, neighbor) in [(65002, 65009, 65002), (65001, 65009, 65009)] {
        let port = free_port(LO);
        let (d1, t1) = daemon(1).await;
        let (d2, t2) = daemon(2).await;
        let route = inject(&t1, "s1", "192.0.2.0/24", static_attrs(200)).await;
        let cfg = BgpPeerConfig {
            previous_as: Some(65009),
            ..peer(65001, peer_as, LO, port)
        };
        spawn(&d2, passive(neighbor, expected, LO, port)).await;
        spawn(&d1, cfg).await;
        let got = wait_paths(&t2, route, 1).await;
        let path = got[0].attrs.ext_attrs.get(&ExtAttrKey::BgpAsPath);
        let external = neighbor != expected;
        let path_wanted = if external { seq(&[65009]) } else { Vec::new() };
        assert_eq!(path, Some(&ExtAttrValue::AsPath(path_wanted)));
        let is_ebgp = got[0].attrs.ext_attrs.get(&ExtAttrKey::BgpIsEbgp);
        assert_eq!(is_ebgp, Some(&ExtAttrValue::Bool(external)));

        let back = inject(&t2, "s2", "198.51.100.0/24", static_attrs(200)).await;
        let got = wait_paths(&t1, back, 1).await;
        let is_ebgp = got[0].attrs.ext_attrs.get(&ExtAttrKey::BgpIsEbgp);
        assert_eq!(is_ebgp, Some(&ExtAttrValue::Bool(external)));
        d1.shutdown().await;
        d2.shutdown().await;
    }
}

#[tokio::test]
async fn rfc6608_the_error_names_the_state() {
    let port = free_port(LO);
    let (d, _t) = daemon(1).await;
    spawn(&d, passive(65001, 65002, LO, port)).await;
    let update = BgpMessage::Update(UpdateMessage::default());
    for (opens, first, want) in [(0, update.clone(), 1), (1, update, 2), (2, open(2), 3)] {
        let mut s = if opens == 2 {
            establish(port, 2).await
        } else {
            let mut s = timeout(Duration::from_secs(4), async {
                loop {
                    if let Ok(s) = TcpStream::connect((LO, port)).await {
                        return s;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            assert!(matches!(recv(&mut s).await, BgpMessage::Open(_)));
            if opens == 1 {
                write_message(&mut s, &open(2), true).await.unwrap();
                assert_eq!(recv(&mut s).await, BgpMessage::Keepalive);
            }
            s
        };
        write_message(&mut s, &first, true).await.unwrap();
        let error = loop {
            if let BgpMessage::Notification(n) = next(&mut s).await {
                break (n.code, n.subcode);
            }
        };
        assert_eq!(error, (5, want));
    }
}

#[tokio::test]
async fn communities_stay_or_go_by_their_kind() {
    let port = free_port(LO);
    let (d, t) = daemon(1).await;
    spawn(&d, passive(65001, 65002, LO, port)).await;
    let mut s = establish(port, 2).await;
    let target = Ipv6ExtCommunity::new(2, "2001:db8::1".parse().unwrap(), 7);
    let more = vec![
        PathAttribute::ExtCommunities(vec![link_bandwidth_community(65002, 1e6, true)]),
        PathAttribute::Ipv6ExtCommunities(vec![target]),
    ];
    let route = announce_with("192.0.2.0/24", seq(&[65002]), more);
    write_message(&mut s, &route, true).await.unwrap();
    let got = wait_paths(&t, "192.0.2.0/24".parse().unwrap(), 1).await;
    assert_eq!(got[0].attrs.link_bandwidth(), Some(1e6));
    assert_eq!(got[0].attrs.ipv6_ext_communities(), [target]);

    // Half a community takes the route away.
    let mut raw = encode_message(&route, true).unwrap();
    let at = raw
        .windows(3)
        .position(|w| w[1..] == [ATTR_IPV6_EXT_COMMUNITIES, 20])
        .unwrap();
    raw[at + 2] = 10;
    raw.drain(at + 3..at + 13);
    let len = (raw.len() as u16).to_be_bytes();
    raw[16..18].copy_from_slice(&len);
    let attributes = u16::from_be_bytes([raw[21], raw[22]]) - 10;
    raw[21..23].copy_from_slice(&attributes.to_be_bytes());
    s.write_all(&raw).await.unwrap();
    wait_paths(&t, "192.0.2.0/24".parse().unwrap(), 0).await;

    let mut attrs = static_attrs(200);
    let own = Ipv6ExtCommunity {
        kind: 0x40,
        ..target
    };
    attrs.set_ext_communities([
        iris_types::ExtCommunity::Plain(link_bandwidth_community(65001, 2e6, false)),
        iris_types::ExtCommunity::Ipv6(own),
        iris_types::ExtCommunity::Ipv6(target),
    ]);
    inject(&t, "s1", "203.0.113.0/24", attrs).await;
    let sent = loop {
        match next(&mut s).await {
            BgpMessage::Update(update) if !update.nlri.is_empty() => break update.attributes,
            _ => {}
        }
    };
    assert!(sent.contains(&PathAttribute::Ipv6ExtCommunities(vec![target])));
    assert!(
        !sent
            .iter()
            .any(|a| matches!(a, PathAttribute::ExtCommunities(_)))
    );
}
