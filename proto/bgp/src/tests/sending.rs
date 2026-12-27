//! What a neighbor gets to hear of the routes in the table.

use iris_rib::ChannelHandle;

use super::*;
use crate::packet::{BgpCodecOpts, RR_SUBTYPE_NORMAL, read_message_opts};

const NET: &str = "192.0.2.0/24";

fn source(name: &str) -> RouteSourceId {
    RouteSourceId::new(name, 0)
}

async fn update(ch: &ChannelHandle, name: &str, net: &str, med: u32) {
    let mut attrs = static_attrs(200);
    attrs
        .ext_attrs
        .insert(ExtAttrKey::BgpMed, ExtAttrValue::U32(med));
    let route = RouteEntry::new(net.parse().unwrap(), source(name), Arc::new(attrs));
    ch.update(route).await.unwrap();
}

/// What comes until the end of the RIB or until there were so many changes: "+" or "-" with the
/// prefix, and the ID of the path if there is one
async fn hear(s: &mut TcpStream, add_path: bool, count: usize) -> Vec<String> {
    let mut all = Vec::new();
    while all.len() < count {
        let opts = BgpCodecOpts::new(true, add_path);
        let message = timeout(Duration::from_secs(4), read_message_opts(s, opts)).await;
        let BgpMessage::Update(update) = message.expect("no message").unwrap() else {
            continue;
        };
        if update.is_end_of_rib() {
            all.push("end".to_string());
            break;
        }
        let gone = (&update.withdrawn_routes, &update.withdrawn_path_ids, "-");
        for (nets, ids, sign) in [gone, (&update.nlri, &update.nlri_path_ids, "+")] {
            all.extend(nets.iter().enumerate().map(|(i, net)| match ids.get(i) {
                Some(id) => format!("{sign}{net}#{id}"),
                None => format!("{sign}{net}"),
            }));
        }
    }
    all.sort();
    all
}

fn refresh() -> BgpMessage {
    BgpMessage::RouteRefresh {
        afi: AFI_IPV4,
        subtype: RR_SUBTYPE_NORMAL,
        safi: SAFI_UNICAST,
    }
}

#[tokio::test]
async fn rfc7911_paths_keep_their_numbers_and_each_session_starts_anew() {
    let port = free_port(LO);
    let (d, t) = daemon(1).await;
    let ch = t.attach_channel(ChannelConfig::new("s")).await.unwrap();
    for (name, med) in [("a", 1), ("b", 2)] {
        update(&ch, name, NET, med).await;
    }
    let cfg = BgpPeerConfig {
        add_path_tx: true,
        ..passive(65001, 65002, LO, port)
    };
    spawn(&d, cfg).await;
    let caps = || {
        let receive = 1;
        vec![
            BgpCapability::RouteRefresh,
            BgpCapability::AddPath(vec![(AFI_IPV4, SAFI_UNICAST, receive)]),
        ]
    };
    let (mut s, _) = establish_with(port, 2, caps()).await;
    let first = hear(&mut s, true, 9).await;
    assert_eq!(
        first,
        [format!("+{NET}#1"), format!("+{NET}#2"), "end".into()]
    );
    update(&ch, "a", NET, 3).await;
    assert_eq!(hear(&mut s, true, 1).await, [format!("+{NET}#1")]);
    ch.withdraw(NET.parse().unwrap(), source("a"))
        .await
        .unwrap();
    assert_eq!(hear(&mut s, true, 1).await, [format!("-{NET}#1")]);
    update(&ch, "c", NET, 4).await;
    assert_eq!(hear(&mut s, true, 1).await, [format!("+{NET}#3")]);
    write_message(&mut s, &refresh(), true).await.unwrap();
    let again = [format!("+{NET}#2"), format!("+{NET}#3"), "end".into()];
    assert_eq!(hear(&mut s, true, 9).await, again);

    // What goes while there is no session is never heard of.
    drop(s);
    tokio::time::sleep(Duration::from_millis(100)).await;
    ch.withdraw(NET.parse().unwrap(), source("b"))
        .await
        .unwrap();
    let (mut s, _) = establish_with(port, 2, caps()).await;
    assert_eq!(
        hear(&mut s, true, 9).await,
        [format!("+{NET}#3"), "end".into()]
    );
    // This one only takes the best path.
    drop(s);
    tokio::time::sleep(Duration::from_millis(100)).await;
    update(&ch, "a", NET, 5).await;
    let (mut s, _) = establish_with(port, 2, vec![BgpCapability::RouteRefresh]).await;
    assert_eq!(
        hear(&mut s, false, 9).await,
        [format!("+{NET}"), "end".into()]
    );
    for name in ["a", "c"] {
        ch.withdraw(NET.parse().unwrap(), source(name))
            .await
            .unwrap();
    }
    let gone = hear(&mut s, false, 1).await;
    let gone = if gone == [format!("+{NET}")] {
        hear(&mut s, false, 1).await
    } else {
        gone
    };
    assert_eq!(gone, [format!("-{NET}")]);
    d.shutdown().await;
}

/// Changes and refreshes in any order leave the neighbor with what is in the table.
#[tokio::test]
async fn refreshes_among_changes_leave_the_right_routes() {
    let port = free_port(LO);
    let (d, t) = daemon(1).await;
    let ch = t.attach_channel(ChannelConfig::new("s")).await.unwrap();
    let net = |i: u32| format!("10.0.{}.0/24", i % 50);
    spawn(&d, passive(65001, 65002, LO, port)).await;
    let (mut s, _) = establish_with(port, 2, vec![BgpCapability::RouteRefresh]).await;
    assert_eq!(hear(&mut s, false, 9).await, ["end"]);
    let (mut expected, mut has) = (
        std::collections::BTreeSet::new(),
        std::collections::BTreeSet::new(),
    );
    for i in 0..2000u32 {
        let net = net(i.wrapping_mul(2_654_435_761) >> 7);
        if i % 3 == 0 {
            ch.withdraw(net.parse().unwrap(), source("s"))
                .await
                .unwrap();
            expected.remove(&net);
        } else {
            update(&ch, "s", &net, i).await;
            expected.insert(net);
        }
        if i % 400 == 0 {
            write_message(&mut s, &refresh(), true).await.unwrap();
        }
    }
    // A last one, after everything else
    update(&ch, "s", NET, 0).await;
    expected.insert(NET.to_string());
    while !has.contains(NET) {
        for change in hear(&mut s, false, 1).await {
            match change.split_at(1) {
                ("+", net) => _ = has.insert(net.to_string()),
                ("-", net) => assert!(has.remove(net), "{net} is not there"),
                _ => {}
            }
        }
    }
    assert_eq!(has, expected);
    d.shutdown().await;
}
