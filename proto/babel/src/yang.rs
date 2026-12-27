//! The state of Babel as `ietf-babel` (RFC 9647) puts it.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::SystemTime;

use iris_core::date_and_time;
use serde_json::{Value, json};

use crate::router::Router;

/// The type `binary` (RFC 7951, 6.6) of a router ID
fn router_id(id: u64) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    // 11 digits of 6 bits, with two spare bits at the end
    let bits = u128::from(id) << 2;
    let digits = (0..11)
        .rev()
        .map(|n| DIGITS[(bits >> (6 * n) & 63) as usize]);
    digits.chain(*b"=").map(char::from).collect()
}

fn centiseconds(seconds: u16) -> u16 {
    seconds.saturating_mul(100)
}

pub(crate) fn state(router: &Router, since: SystemTime) -> Value {
    let cfg = &router.cfg;
    // Neighbors belong to interfaces there, so those without one do not show up.
    let mut interfaces: BTreeMap<&str, BTreeMap<String, Value>> = BTreeMap::new();
    for interface in router.interfaces.values() {
        interfaces.entry(&interface.name).or_default();
    }
    for (endpoint, peer) in &router.neighbors {
        let (Some(interface), link) = (&peer.interface, &peer.link) else {
            continue;
        };
        let expected = link.last_hello_seqno.map(|n| json!(n.wrapping_add(1)));
        let address = endpoint.ip().to_string();
        let neighbor = json!({
            "neighbor-address": address,
            // The latest one is in the highest bit there.
            "hello-mcast-history": format!("{:04x}", link.hello_history.reverse_bits()),
            "txcost": link.txcost,
            "exp-mcast-hello-seqno": expected.unwrap_or_else(|| "null".into()),
            "rxcost": link.rxcost(),
            "cost": link.link_cost(),
        });
        interfaces
            .entry(interface)
            .or_default()
            .insert(address, neighbor);
    }
    let known = |peer: &SocketAddr| {
        let neighbor = router.neighbors.get(peer);
        neighbor.is_some_and(|n| n.interface.is_some())
    };
    let mac = !cfg.auth.keys.is_empty();
    let interfaces = interfaces.into_iter().map(|(name, neighbors)| {
        let mut used = router.interfaces.values();
        let seqno = used.find(|i| i.name == *name).map(|i| i.hello_seqno);
        json!({
            "reference": name,
            "metric-algorithm": "ietf-babel:etx",
            // Some go to a neighbor on its own, but without the flag of unicast Hellos.
            "mcast-hello-seqno": seqno.unwrap_or(router.hello_seqno),
            "mcast-hello-interval": centiseconds(cfg.hello_interval_secs),
            "update-interval": centiseconds(cfg.update_interval_secs),
            "mac-enable": mac,
            "mac-verify": mac && !cfg.auth.permissive,
            "statistics": { "discontinuity-time": date_and_time(since) },
            "neighbor-objects": neighbors.into_values().collect::<Vec<_>>(),
        })
    });
    // The prefix is the key, which leaves no room for those that depend on the source.
    let plain = router
        .learned
        .values()
        .filter(|r| r.prefix.source().is_none());
    let routes = plain.map(|route| {
        let mut out = json!({
            "prefix": route.prefix.to_string(),
            "router-id": router_id(route.router_id),
            "received-metric": route.adv_metric,
            "calculated-metric": route.metric,
            "seqno": route.seqno,
            "next-hop": route.nexthop,
            "feasible": true,
            "selected": true,
        });
        if known(&route.peer_endpoint) {
            out["neighbor"] = route.peer_endpoint.ip().to_string().into();
        }
        out
    });
    json!({
        "version": concat!("iris ", env!("CARGO_PKG_VERSION")),
        "enable": true,
        "router-id": router_id(router.own_id),
        "seqno": router.seqno,
        "constants": { "udp-port": cfg.bind_addr.port() },
        "interfaces": interfaces.collect::<Vec<_>>(),
        "routes": routes.collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::router_id;

    #[test]
    fn router_ids_are_base64() {
        assert_eq!(router_id(0x0001_0203_0405_0607), "AAECAwQFBgc=");
        assert_eq!(router_id(u64::MAX), "//////////8=");
    }
}
