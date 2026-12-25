//! The state of OSPF as `ietf-ospf` (RFC 9129) puts it.
//!
//! LSAs come with their headers and as they are on the wire, but not decoded.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

use serde_json::{Map, Value, json};

use crate::AreaKind;
use crate::db::{Entry, Scope};
use crate::engine::{Engine, Interface, LinkKind, Neighbor, Role, State};
use crate::packet::{LsaKey, Version};
use crate::spf::{Route, RouteKind};

fn seconds_until(at: Instant, now: Instant) -> u64 {
    at.saturating_duration_since(now).as_secs()
}

/// The type of the protocol and its state
pub(crate) fn state(engine: &Engine) -> Value {
    let v2 = engine.cfg.version == Version::V2;
    let mut areas = Vec::new();
    for area in &engine.cfg.areas {
        let interfaces = engine.interfaces.values().filter(|i| i.area == area.id);
        // Virtual links belong to the backbone. They would have to be listed with their transit
        // area, which is not done.
        let real = interfaces.filter(|i| !matches!(i.kind, LinkKind::Virtual));
        let kind = match area.kind {
            AreaKind::Normal => "normal-area",
            AreaKind::Stub => "stub-area",
            AreaKind::Nssa => "nssa-area",
        };
        let mut out = Map::new();
        out.insert("area-id".into(), json!(area.id));
        out.insert("area-type".into(), format!("ietf-ospf:{kind}").into());
        if area.kind != AreaKind::Normal {
            out.insert("summary".into(), area.summary.into());
        }
        let real: Vec<Value> = real.map(|i| interface(engine, i)).collect();
        out.insert("interfaces".into(), json!({ "interface": real }));
        let database = database(engine, Scope::Area(area.id), "area");
        out.insert("database".into(), database);
        let lsas = count(engine, Scope::Area(area.id));
        out.insert(
            "statistics".into(),
            json!({ "area-scope-lsa-count": lsas.0, "area-scope-lsa-cksum-sum": lsas.1 }),
        );
        areas.push(Value::Object(out));
    }
    let routes = engine.tables.routes.iter().map(|(prefix, route)| {
        let mut out = local_route(route);
        out.insert("prefix".into(), prefix.to_string().into());
        Value::Object(out)
    });
    let family = match engine.cfg.version {
        Version::V2 | Version::V3Ipv4 => "ipv4",
        Version::V3 => "ipv6",
    };
    let lsas = count(engine, Scope::As);
    let mut out = json!({
        "router-id": engine.router,
        "areas": { "area": areas },
        "local-rib": { "route": routes.collect::<Vec<_>>() },
        "database": database(engine, Scope::As, "as"),
        "statistics": {
            "as-scope-lsa-count": lsas.0,
            "as-scope-lsa-chksum-sum": lsas.1,
        },
    });
    if !v2 {
        out["address-family"] = family.into();
    }
    if engine.cfg.fast_reroute {
        out["fast-reroute"] = json!({ "lfa": {} });
        let total = engine.tables.routes.len();
        let safe = engine.protected_routes();
        out["statistics"]["protection-statistics"] = json!([{
            "frr-protection-method": "LFA, remote LFA and TI-LFA",
            "address-family-stats": [{
                "address-family": family,
                "total-routes": total,
                "protected-routes": safe,
                "unprotected-routes": total - safe,
            }],
        }]);
    }
    let kind = if v2 { "ospfv2" } else { "ospfv3" };
    json!({ "type": format!("ietf-ospf:{kind}"), "ospf": out })
}

fn local_route(route: &Route) -> Map<String, Value> {
    let kind = match (route.kind, route.area) {
        (RouteKind::Intra, _) => "intra-area",
        (RouteKind::Inter, _) => "inter-area",
        (RouteKind::External1, None) => "external-1",
        (RouteKind::External2, None) => "external-2",
        (RouteKind::External1, Some(_)) => "nssa-1",
        (RouteKind::External2, Some(_)) => "nssa-2",
    };
    let metric = match route.kind {
        RouteKind::External2 => route.cost2,
        _ => route.cost,
    };
    let hops = route.hops.iter().map(|hop| {
        let mut out = Map::new();
        out.insert("outgoing-interface".into(), hop.interface.as_ref().into());
        if let Some(gateway) = hop.gateway {
            out.insert("next-hop".into(), json!(gateway));
        }
        Value::Object(out)
    });
    let mut out = Map::new();
    let hops: Vec<Value> = hops.collect();
    out.insert("next-hops".into(), json!({ "next-hop": hops }));
    out.insert("metric".into(), metric.into());
    out.insert("route-type".into(), kind.into());
    if !matches!(route.kind, RouteKind::Intra | RouteKind::Inter) {
        out.insert("route-tag".into(), route.tag.into());
    }
    out
}

/// The router with this address or ID, as `dr` of an interface has it
fn designated(engine: &Engine, interface: &Interface, id: Ipv4Addr) -> Option<(Ipv4Addr, IpAddr)> {
    if id.is_unspecified() {
        return None;
    }
    let v2 = engine.cfg.version == Version::V2;
    let is_it = |router: Ipv4Addr, address: IpAddr| {
        if v2 {
            address == IpAddr::V4(id)
        } else {
            router == id
        }
    };
    let own = interface.address.map(|address| (engine.router, address));
    let others = interface.neighbors.iter().map(|(id, n)| (*id, n.address));
    own.into_iter().chain(others).find(|(r, a)| is_it(*r, *a))
}

fn interface(engine: &Engine, interface: &Interface) -> Value {
    let cfg = &interface.cfg;
    let kind = match interface.kind {
        LinkKind::Broadcast => Some("broadcast"),
        LinkKind::NonBroadcast => Some("non-broadcast"),
        LinkKind::PointToPoint => Some("point-to-point"),
        LinkKind::PointToMultipoint => Some("point-to-multipoint"),
        _ => None,
    };
    let shared = matches!(interface.kind, LinkKind::Broadcast | LinkKind::NonBroadcast);
    let state = match (interface.kind, interface.role) {
        (LinkKind::Loopback, _) => "loopback",
        _ if !shared => "point-to-point",
        (_, Role::Waiting(_)) => "waiting",
        (_, Role::Other) => "dr-other",
        (_, Role::Backup) => "bdr",
        (_, Role::Designated) => "dr",
    };
    let mut out = Map::new();
    out.insert("name".into(), interface.name.as_ref().into());
    if let Some(kind) = kind {
        out.insert("interface-type".into(), kind.into());
        out.insert("hello-interval".into(), cfg.hello_interval.into());
        if let Ok(dead) = u16::try_from(cfg.dead_interval) {
            out.insert("dead-interval".into(), dead.into());
        }
        if shared {
            out.insert("priority".into(), cfg.priority.into());
        }
    }
    out.insert("passive".into(), cfg.passive.into());
    out.insert("cost".into(), cfg.cost.into());
    out.insert("enabled".into(), true.into());
    out.insert("state".into(), state.into());
    if let Role::Waiting(until) = interface.role
        && shared
    {
        let wait = seconds_until(until, engine.now);
        out.insert("wait-timer".into(), wait.into());
    }
    for (name, id) in [("dr", interface.dr), ("bdr", interface.bdr)] {
        if let Some((router, address)) = designated(engine, interface, id) {
            out.insert(format!("{name}-router-id"), json!(router));
            out.insert(format!("{name}-ip-addr"), json!(address));
        }
    }
    let neighbors = interface.neighbors.iter();
    let neighbors = neighbors.map(|(id, n)| neighbor(engine, interface, *id, n));
    let neighbors: Vec<Value> = neighbors.collect();
    out.insert("neighbors".into(), json!({ "neighbor": neighbors }));
    let scope = Scope::Link(interface.index);
    out.insert("database".into(), database(engine, scope, "link"));
    Value::Object(out)
}

fn neighbor(engine: &Engine, interface: &Interface, id: Ipv4Addr, neighbor: &Neighbor) -> Value {
    let state = match neighbor.state {
        State::Init => "init",
        State::TwoWay => "2-way",
        State::ExStart => "exstart",
        State::Exchange => "exchange",
        State::Loading => "loading",
        State::Full => "full",
    };
    let dead = neighbor.gone_at(interface.cfg.dead_interval);
    let mut out = json!({
        "neighbor-router-id": id,
        "address": neighbor.address,
        "state": state,
        "statistics": { "nbr-retrans-qlen": neighbor.unacked.len() },
    });
    let dead = seconds_until(dead, engine.now);
    if let Ok(dead) = u16::try_from(dead) {
        out["dead-timer"] = dead.into();
    }
    for (name, id) in [("dr", interface.dr), ("bdr", interface.bdr)] {
        if let Some((router, address)) = designated(engine, interface, id) {
            out[format!("{name}-router-id")] = json!(router);
            out[format!("{name}-ip-addr")] = json!(address);
        }
    }
    out
}

fn count(engine: &Engine, scope: Scope) -> (usize, u32) {
    let all = engine.db.map.iter().filter(|((s, _), _)| *s == scope);
    all.fold((0, 0), |(count, sum), (_, entry)| {
        let checksum = u32::from(entry.lsa.header.checksum);
        (count + 1, sum.wrapping_add(checksum))
    })
}

/// The LSAs of a scope, by type
fn database(engine: &Engine, scope: Scope, name: &str) -> Value {
    let version = engine.cfg.version;
    let mut types: BTreeMap<u16, Vec<Value>> = BTreeMap::new();
    for ((s, key), entry) in &engine.db.map {
        if *s == scope {
            let lsas = types.entry(key.kind).or_default();
            lsas.push(lsa(engine, version, key, entry));
        }
    }
    let types = types.into_iter().map(|(kind, lsas)| {
        json!({
            "lsa-type": kind,
            format!("{name}-scope-lsas"): { format!("{name}-scope-lsa"): lsas },
        })
    });
    json!({ format!("{name}-scope-lsa-type"): types.collect::<Vec<_>>() })
}

fn lsa(engine: &Engine, version: Version, key: &LsaKey, entry: &Entry) -> Value {
    let v2 = version == Version::V2;
    let id = |quad: bool| match quad {
        true => json!(key.id),
        false => json!(key.id.to_bits()),
    };
    let header = entry.header(engine.now);
    let mut raw = Vec::new();
    header.write(version, &mut raw);
    raw.extend_from_slice(&entry.lsa.body);
    let mut hex = String::with_capacity(raw.len() * 3);
    for (i, byte) in raw.iter().enumerate() {
        let colon = if i == 0 { "" } else { ":" };
        let _ = write!(hex, "{colon}{byte:02x}");
    }
    let shown = json!({
        "lsa-id": id(v2),
        "age": header.age & !crate::packet::DO_NOT_AGE,
        "type": format!("ietf-ospf:{}", type_name(version, key.kind)),
        "adv-router": key.router,
        "seq-num": header.seq as u32,
        "checksum": format!("0x{:04x}", header.checksum),
        "length": header.length,
    });
    let mut out = json!({
        "lsa-id": id(v2),
        "adv-router": key.router,
        "decode-completed": false,
        "raw-data": hex,
    });
    // The module demands a link for traffic engineering in all opaque LSAs, whatever they are
    // for, so that only the raw data of others is valid.
    if !(v2 && matches!(key.kind, 9..=11)) {
        out[if v2 { "ospfv2" } else { "ospfv3" }] = json!({ "header": shown });
    }
    out
}

fn type_name(version: Version, kind: u16) -> &'static str {
    match version {
        Version::V2 => match kind {
            1 => "ospfv2-router-lsa",
            2 => "ospfv2-network-lsa",
            3 => "ospfv2-network-summary-lsa",
            4 => "ospfv2-asbr-summary-lsa",
            5 => "ospfv2-as-external-lsa",
            7 => "ospfv2-nssa-lsa",
            9 => "ospfv2-link-scope-opaque-lsa",
            10 => "ospfv2-area-scope-opaque-lsa",
            11 => "ospfv2-as-scope-opaque-lsa",
            _ => "ospfv2-unknown-lsa-type",
        },
        Version::V3 | Version::V3Ipv4 => match kind & 0x1fff {
            1 => "ospfv3-router-lsa",
            2 => "ospfv3-network-lsa",
            3 => "ospfv3-inter-area-prefix-lsa",
            4 => "ospfv3-inter-area-router-lsa",
            5 => "ospfv3-as-external-lsa",
            7 => "ospfv3-nssa-lsa",
            8 => "ospfv3-link-lsa",
            9 => "ospfv3-intra-area-prefix-lsa",
            12 => "ospfv3-router-information-lsa",
            _ => "ospfv3-unknown-lsa-type",
        },
    }
}
