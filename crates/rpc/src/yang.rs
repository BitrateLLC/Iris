//! The state of the router in the terms of standard YANG modules, as JSON (RFC 7951): interfaces
//! (RFC 8343, RFC 8344), protocols and routing tables (RFC 8349), Babel (RFC 9647), OSPF
//! (RFC 9129) and BFD (RFC 9314).
//!
//! What these cannot express is in `docs/yang/iris-routing.yang`.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::SystemTime;

use iris_core::{BfdSessionSnapshot, IrisDaemon, MainTables, ProtoStatus, date_and_time};
use iris_rib::PrefixRoutes;
use iris_types::{
    AddrFamily, InterfaceInfo, NetAddr, Nexthop, ProtoClass, RouteDest, RouteEntry, RouteSource,
};
use serde_json::{Map, Value, json};

const V4: &str = "ietf-ipv4-unicast-routing";
const V6: &str = "ietf-ipv6-unicast-routing";

/// The state with the routes of all tables, or of just one.
pub(crate) async fn state(
    daemon: &IrisDaemon,
    table: Option<&str>,
    with_routes: bool,
) -> Result<Value, String> {
    let interfaces = daemon.list_interfaces().await.map_err(|e| e.to_string())?;
    let families = daemon.list_tables().await.into_iter();
    let families: BTreeMap<_, _> = families.map(|t| (t.name, t.family)).collect();
    let routes = if with_routes {
        let routes = daemon.query_routes(table, None, None).await;
        routes.map_err(|e| e.to_string())?
    } else {
        families.keys().map(|t| (t.clone(), Vec::new())).collect()
    };
    let mut protocols = Vec::new();
    let mut bfd = Some(bfd(&daemon.bfd().list_sessions(), &interfaces));
    for status in daemon.list_protocols().await {
        let details = match status.class {
            // All instances share the list. What is in VRFs has no place here.
            ProtoClass::Bfd => bfd.take(),
            _ => daemon.state_queries().ask(&status.name).await,
        };
        protocols.push(protocol(&status, details));
    }
    let (router_id, started) = (daemon.router_id(), daemon.started_at());
    let main = daemon.tables().main();
    let render = move || {
        render(
            router_id,
            started,
            &interfaces,
            protocols,
            &families,
            &routes,
            &main,
        )
    };
    // This takes a while for a large table.
    let rendered = tokio::task::spawn_blocking(render).await;
    rendered.map_err(|e| e.to_string())
}

fn protocol(status: &ProtoStatus, details: Option<Value>) -> Value {
    let mut out = Map::new();
    out.insert("type".into(), class_identity(status.class).into());
    out.insert("name".into(), status.name.as_str().into());
    let module = match status.class {
        ProtoClass::Babel => "ietf-babel:babel",
        ProtoClass::Ospf => "ietf-ospf:ospf",
        ProtoClass::Bfd => "ietf-bfd:bfd",
        _ => return out.into(),
    };
    if let Some(mut details) = details {
        if status.class == ProtoClass::Ospf {
            out.insert("type".into(), details["type"].take());
            details = details["ospf"].take();
        }
        out.insert(module.into(), details.take());
    }
    out.into()
}

/// Sessions over a single hop belong to an interface, others to a source address.
fn bfd(sessions: &[BfdSessionSnapshot], interfaces: &[InterfaceInfo]) -> Value {
    const MULTIHOP: u16 = 4784;
    let sessions = sessions.iter().filter(|s| s.vrf.is_none());
    let (far, near): (Vec<_>, Vec<_>) = sessions.partition(|s| s.peer.port() == MULTIHOP);
    let summary = |sessions: &[&BfdSessionSnapshot]| {
        let count = |state: &str| sessions.iter().filter(|s| s.state == state).count();
        let (up, disabled) = (count("Up"), count("AdminDown"));
        json!({
            "number-of-sessions": sessions.len(),
            "number-of-sessions-up": up,
            "number-of-sessions-down": sessions.len() - up - disabled,
            "number-of-sessions-admin-down": disabled,
        })
    };
    let mut list = Vec::new();
    for session in &near {
        let ip = session.peer.ip();
        let on_link = |net: &NetAddr| net.contains_ip(ip);
        let interface = interfaces.iter().find(|i| match session.peer {
            SocketAddr::V6(peer) if peer.scope_id() != 0 => i.index == peer.scope_id(),
            _ => i.addrs.iter().any(on_link),
        });
        // It must name one.
        let Some(interface) = interface else { continue };
        let mut out = bfd_session(session);
        let path = "ietf-bfd-types:path-ip-sh";
        out.insert("interface".into(), interface.name.as_str().into());
        out.insert("dest-addr".into(), json!(ip));
        out.insert("path-type".into(), path.into());
        bfd_settings(session, &mut out);
        list.push(Value::Object(out));
    }
    let mut groups = Vec::new();
    for session in &far {
        // The one that the kernel would choose
        let any: IpAddr = match session.peer {
            SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
            SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
        };
        let source = std::net::UdpSocket::bind((any, 0)).and_then(|socket| {
            socket.connect(session.peer)?;
            socket.local_addr()
        });
        let Ok(source) = source else { continue };
        let mut one = bfd_session(session);
        one.insert("path-type".into(), "ietf-bfd-types:path-ip-mh".into());
        let mut group = Map::new();
        group.insert("source-addr".into(), json!(source.ip()));
        group.insert("dest-addr".into(), json!(session.peer.ip()));
        // Packets may have come through any number of routers.
        group.insert("rx-ttl".into(), 1.into());
        group.insert("sessions".into(), json!([one]));
        bfd_settings(session, &mut group);
        groups.push(Value::Object(group));
    }
    let all: Vec<_> = near.iter().chain(&far).copied().collect();
    json!({
        "summary": summary(&all),
        "ietf-bfd-ip-sh:ip-sh": {
            "summary": summary(&near),
            "sessions": { "session": list },
        },
        "ietf-bfd-ip-mh:ip-mh": {
            "summary": summary(&far),
            "session-groups": { "session-group": groups },
        },
    })
}

fn bfd_settings(session: &BfdSessionSnapshot, out: &mut Map<String, Value>) {
    out.insert("local-multiplier".into(), session.multiplier.into());
    let interval = |ms: u32| Value::from(ms.saturating_mul(1000));
    out.insert(
        "desired-min-tx-interval".into(),
        interval(session.min_tx_ms),
    );
    out.insert(
        "required-min-rx-interval".into(),
        interval(session.min_rx_ms),
    );
}

fn bfd_session(session: &BfdSessionSnapshot) -> Map<String, Value> {
    let state = |name: &str| match name {
        "AdminDown" => "adminDown",
        "Init" => "init",
        "Up" => "up",
        _ => "down",
    };
    let details = &session.details;
    let mut out = Map::new();
    out.insert("ip-encapsulation".into(), true.into());
    if session.local_disc != 0 {
        out.insert("local-discriminator".into(), session.local_disc.into());
    }
    if session.remote_disc != 0 {
        out.insert("remote-discriminator".into(), session.remote_disc.into());
        out.insert("remote-multiplier".into(), details.remote_multiplier.into());
    }
    out.insert("dest-port".into(), session.peer.port().into());
    let mode = match details.demand {
        true => "demand-without-echo",
        false => "async-without-echo",
    };
    const DIAGNOSTICS: [&str; 10] = [
        "none",
        "control-expiry",
        "echo-failed",
        "neighbor-down",
        "forwarding-reset",
        "path-down",
        "concatenated-path-down",
        "admin-down",
        "reverse-concatenated-path-down",
        "mis-connectivity-defect",
    ];
    let mut running = json!({
        "local-state": state(&session.state),
        "remote-state": state(&details.remote_state),
        "detection-mode": mode,
        "negotiated-tx-interval": details.tx_us,
        "negotiated-rx-interval": details.rx_us,
        "detection-time": details.detection_us,
    });
    if let Some(diagnostic) = DIAGNOSTICS.get(usize::from(details.diag)) {
        running["local-diagnostic"] = (*diagnostic).into();
    }
    out.insert("session-running".into(), running);
    out
}

fn class_identity(class: ProtoClass) -> &'static str {
    match class {
        ProtoClass::Static => "ietf-routing:static",
        ProtoClass::Direct => "ietf-routing:direct",
        ProtoClass::Babel => "ietf-babel:babel",
        ProtoClass::Kernel => "iris-routing:kernel",
        ProtoClass::Pipe => "iris-routing:pipe",
        ProtoClass::Bgp => "iris-routing:bgp",
        ProtoClass::Ospf => "ietf-ospf:ospf",
        ProtoClass::Bfd => "ietf-bfd-types:bfdv1",
        ProtoClass::Rpki => "iris-routing:rpki",
        ProtoClass::Mrt => "iris-routing:mrt",
        ProtoClass::Bmp => "iris-routing:bmp",
        ProtoClass::Aggregator => "iris-routing:aggregate",
        ProtoClass::Vrrp => "iris-routing:vrrp",
        ProtoClass::Radv => "iris-routing:radv",
        ProtoClass::Ldp => "iris-routing:ldp",
        ProtoClass::Flowspec => "iris-routing:flowspec",
        ProtoClass::L3vpn => "iris-routing:l3vpn",
        ProtoClass::Evpn => "iris-routing:evpn",
        ProtoClass::Srpolicy => "iris-routing:sr-policy",
        ProtoClass::Rsvp => "iris-routing:rsvp",
        ProtoClass::Pcep => "iris-routing:pcep",
        ProtoClass::Rip => "iris-routing:rip",
        ProtoClass::Isis => "iris-routing:isis",
        ProtoClass::Pim => "iris-routing:pim",
        ProtoClass::Msdp => "iris-routing:msdp",
        ProtoClass::Nhrp => "iris-routing:nhrp",
        ProtoClass::Rift => "iris-routing:rift",
        ProtoClass::Device => "iris-routing:device",
    }
}

fn source_identity(source: RouteSource) -> &'static str {
    match source {
        RouteSource::Static => "ietf-routing:static",
        RouteSource::Direct => "ietf-routing:direct",
        RouteSource::Babel => "ietf-babel:babel",
        RouteSource::Kernel => "iris-routing:kernel",
        RouteSource::Pipe => "iris-routing:pipe",
        RouteSource::Bgp => "iris-routing:bgp",
        RouteSource::Ospf => "ietf-ospf:ospf",
        RouteSource::Aggregated => "iris-routing:aggregate",
        RouteSource::Rsvp => "iris-routing:rsvp",
        RouteSource::Rip => "iris-routing:rip",
        RouteSource::Isis => "iris-routing:isis",
        RouteSource::Nhrp => "iris-routing:nhrp",
        RouteSource::Rift => "iris-routing:rift",
    }
}

fn render(
    router_id: Ipv4Addr,
    started: SystemTime,
    interfaces: &[InterfaceInfo],
    protocols: Vec<Value>,
    families: &BTreeMap<String, AddrFamily>,
    routes: &BTreeMap<String, Vec<PrefixRoutes>>,
    main: &MainTables,
) -> Value {
    let names: Vec<&str> = interfaces.iter().map(|i| i.name.as_str()).collect();
    let ribs = routes.iter().map(|(table, prefixes)| {
        let family = match families.get(table) {
            Some(AddrFamily::Ipv6) => format!("{V6}:ipv6-unicast"),
            _ => format!("{V4}:ipv4-unicast"),
        };
        let routes = prefixes.iter().flat_map(|p| {
            // The best route comes first.
            let valid = p.routes.iter().filter(|r| r.is_valid()).enumerate();
            valid.map(|(n, r)| route(r, n == 0))
        });
        json!({
            "name": table,
            "address-family": family,
            "default-rib": main.has(table),
            "routes": { "route": routes.collect::<Vec<_>>() },
        })
    });
    json!({
        "ietf-interfaces:interfaces": {
            "interface": interfaces.iter().map(|i| interface(i, started)).collect::<Vec<_>>(),
        },
        "ietf-routing:routing": {
            "router-id": router_id,
            "interfaces": { "interface": names },
            "control-plane-protocols": { "control-plane-protocol": protocols },
            "ribs": { "rib": ribs.collect::<Vec<_>>() },
        },
    })
}

fn interface(info: &InterfaceInfo, started: SystemTime) -> Value {
    let kind = if info.loopback {
        "softwareLoopback"
    } else {
        "other"
    };
    let up = info.up && (info.carrier || info.loopback);
    let mut out = Map::new();
    out.insert("name".into(), info.name.as_str().into());
    out.insert("type".into(), format!("iana-if-type:{kind}").into());
    out.insert("enabled".into(), info.up.into());
    out.insert("oper-status".into(), if up { "up" } else { "down" }.into());
    // There are no counters here, but the time since when they count is mandatory.
    let statistics = json!({ "discontinuity-time": date_and_time(started) });
    out.insert("statistics".into(), statistics);
    for (family, key) in [
        (AddrFamily::Ipv4, "ietf-ip:ipv4"),
        (AddrFamily::Ipv6, "ietf-ip:ipv6"),
    ] {
        let mut addresses: BTreeMap<String, u8> = BTreeMap::new();
        for address in info.addrs.iter().filter(|a| a.family() == family) {
            let (ip, len) = match address {
                NetAddr::V4(net) => (net.addr().to_string(), net.prefix_len()),
                NetAddr::V6(net) | NetAddr::V6From(net, _) => {
                    (net.addr().to_string(), net.prefix_len())
                }
            };
            addresses.insert(ip, len);
        }
        if !addresses.is_empty() {
            let list = addresses.into_iter();
            let list = list.map(|(ip, len)| json!({ "ip": ip, "prefix-length": len }));
            out.insert(key.into(), json!({ "address": list.collect::<Vec<_>>() }));
        }
    }
    out.into()
}

fn route(route: &RouteEntry, best: bool) -> Value {
    let module = match route.prefix {
        NetAddr::V4(_) => V4,
        NetAddr::V6(_) | NetAddr::V6From(..) => V6,
    };
    let prefix = match route.prefix {
        NetAddr::V4(net) => net.to_string(),
        NetAddr::V6(net) | NetAddr::V6From(net, _) => net.to_string(),
    };
    let next_hop = match &route.attrs.dest {
        RouteDest::Unicast(hops) => match &hops[..] {
            [hop] => Value::Object(next_hop(hop, module, "next-hop-address")),
            hops => {
                let hops = hops.iter().map(|hop| next_hop(hop, module, "address"));
                json!({ "next-hop-list": { "next-hop": hops.collect::<Vec<_>>() } })
            }
        },
        RouteDest::Blackhole => json!({ "special-next-hop": "blackhole" }),
        RouteDest::Unreachable => json!({ "special-next-hop": "unreachable" }),
        RouteDest::Prohibit => json!({ "special-next-hop": "prohibit" }),
    };
    let mut out = Map::new();
    out.insert(format!("{module}:destination-prefix"), prefix.into());
    if let Some(source) = route.prefix.source() {
        let source = source.to_string();
        out.insert("iris-routing:source-prefix".into(), source.into());
    }
    out.insert("next-hop".into(), next_hop);
    let source = source_identity(route.attrs.source);
    out.insert("source-protocol".into(), source.into());
    let name = route.source.proto_name.as_str();
    out.insert("iris-routing:protocol-name".into(), name.into());
    let preference = route.attrs.preference;
    out.insert("iris-routing:preference".into(), preference.into());
    if best {
        // The type `empty` (RFC 7951, 6.9)
        out.insert("active".into(), json!([null]));
    }
    let updated = date_and_time(route.last_modified);
    out.insert("last-updated".into(), updated.into());
    out.into()
}

fn next_hop(hop: &Nexthop, module: &str, address: &str) -> Map<String, Value> {
    let mut out = Map::new();
    if let Some(interface) = &hop.interface {
        out.insert("outgoing-interface".into(), interface.as_str().into());
    }
    if let Some(gateway) = hop.gateway {
        let key = if gateway.is_ipv6() && module == V4 {
            "iris-routing:gateway".into()
        } else {
            format!("{module}:{address}")
        };
        let gateway = match gateway {
            IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(gateway, IpAddr::V4),
            IpAddr::V4(_) => gateway,
        };
        out.insert(key, gateway.to_string().into());
    }
    if !hop.labels.is_empty() {
        out.insert("iris-routing:label".into(), json!(hop.labels));
    }
    if !hop.segments.is_empty() {
        out.insert("iris-routing:segment".into(), json!(hop.segments));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_types::{RouteAttrs, RouteSourceId};
    use std::sync::Arc;
    use std::time::UNIX_EPOCH;

    #[test]
    fn routes_have_standard_names_where_there_are_any() {
        let attrs = RouteAttrs::new(
            100,
            RouteSource::Bgp,
            RouteDest::Unicast(
                vec![Nexthop {
                    segments: vec!["fc00::1".parse().unwrap()],
                    ..Nexthop::via_dev("fe80::1".parse().unwrap(), "eth0")
                }]
                .into(),
            ),
        );
        let mut entry = RouteEntry::new(
            "10.0.0.0/8".parse().unwrap(),
            RouteSourceId::new("up", 0),
            Arc::new(attrs),
        );
        entry.last_modified = UNIX_EPOCH;
        assert_eq!(
            route(&entry, true),
            json!({
                "ietf-ipv4-unicast-routing:destination-prefix": "10.0.0.0/8",
                "next-hop": {
                    "outgoing-interface": "eth0",
                    "iris-routing:gateway": "fe80::1",
                    "iris-routing:segment": ["fc00::1"],
                },
                "source-protocol": "iris-routing:bgp",
                "iris-routing:protocol-name": "up",
                "iris-routing:preference": 100,
                "active": [null],
                "last-updated": "1970-01-01T00:00:00Z",
            })
        );
    }
}
