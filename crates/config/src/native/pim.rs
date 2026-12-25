use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use iris_auth::TcpAuth;
use iris_types::{AddrFamily, NetAddr};

use super::{Args, Block, Result, password};
use crate::more::{Msdp, MsdpPeer, PimInterface, PimSettings, Querier};
use crate::syntax::Body;

/// A block, or nothing at all if the options are the usual ones
fn options(a: Args<'_>, what: String) -> Result<Option<Block<'_>>> {
    if matches!(a.stmt.body, Body::Block(_)) {
        a.block(what).map(Some)
    } else {
        a.done().map(|()| None)
    }
}

fn querier(b: &mut Block<'_>, is_v6: bool) -> Result<Option<Querier>> {
    let (key, other) = if is_v6 {
        ("mld", "igmp")
    } else {
        ("igmp", "mld")
    };
    if b.stmts.iter().any(|s| s.key() == other) {
        return Err(b.err(format!(
            "`{other}` is for the other IP version, use `{key}`"
        )));
    }
    let Some(mut a) = b.take(key)? else {
        return Ok(None);
    };
    if a.eat("off") {
        a.done()?;
        return Ok(None);
    }
    let mut out = Querier::new(is_v6);
    let Some(mut b) = options(a, format!("{} {key}", b.what))? else {
        return Ok(Some(out));
    };
    let newest = u64::from(out.version);
    if let Some(version) = b.get("version", |a| a.num(newest - 1..=newest))? {
        out.version = version;
    }
    if let Some(time) = b.get("query-interval", |a| a.secs(2..=31744))? {
        out.query_interval = time;
    }
    if let Some(time) = b.get("response-interval", |a| a.secs(1..=3174))? {
        out.response_interval = time;
    }
    if let Some(count) = b.get("robustness", |a| a.num(1..=7))? {
        out.robustness = count;
    }
    if let Some(time) = b.get("last-member-interval", |a| a.secs(1..=25))? {
        out.last_member_interval = time;
    }
    if out.response_interval >= out.query_interval {
        return Err(b.err("`response-interval` must be shorter than `query-interval`"));
    }
    b.finish()?;
    Ok(Some(out))
}

fn is_groups(net: &NetAddr) -> bool {
    match net {
        NetAddr::V4(net) => net.prefix_len() >= 4 && net.addr().is_multicast(),
        NetAddr::V6(net) => net.prefix_len() >= 8 && net.addr().is_multicast(),
        _ => false,
    }
}

fn groups(b: &mut Block<'_>, key: &'static str, is_v6: bool) -> Result<Vec<NetAddr>> {
    let mut all = Vec::new();
    for mut a in b.take_all(key) {
        while a.peek().is_some() {
            let net = a.prefix()?;
            if !is_groups(&net) || matches!(net, NetAddr::V6(_)) != is_v6 {
                return Err(a.err(format!("{net} is no range of multicast groups here")));
            }
            all.push(net);
        }
        a.done()?;
    }
    Ok(all)
}

fn msdp(mut b: Block<'_>) -> Result<Msdp> {
    let what = "an IPv4 address";
    let address: Option<Ipv4Addr> = b.get("address", |a| a.parse(what))?;
    let address = address.ok_or_else(|| b.err("needs `address <address of this router>;`"))?;
    let mut peers = Vec::new();
    let mut known = BTreeSet::from([address]);
    for mut a in b.take_all("peer") {
        let address: Ipv4Addr = a.parse(what)?;
        if !known.insert(address) {
            return Err(a.err(format!("peer {address} is there twice or this router")));
        }
        let mut peer = MsdpPeer {
            address,
            mesh_group: None,
            is_default: false,
            auth: TcpAuth::None,
        };
        if let Some(mut p) = options(a, format!("msdp peer {address}"))? {
            peer.mesh_group = p.get("mesh-group", |a| {
                a.word("the name of a mesh group").map(String::from)
            })?;
            peer.is_default = p.flag("default", false)?;
            if let Some(password) = p.get("password", |a| password(a, 80))? {
                peer.auth = TcpAuth::Md5(password);
            }
            p.finish()?;
        }
        peers.push(peer);
    }
    if peers.is_empty() {
        return Err(b.err("needs `peer <address>;`"));
    }
    let originator = b.get("originator", |a| a.parse(what))?;
    b.finish()?;
    Ok(Msdp {
        address,
        originator,
        peers,
    })
}

pub(super) fn pim(b: &mut Block<'_>, families: &[AddrFamily]) -> Result<PimSettings> {
    let &[family] = families else {
        return Err(b.err("needs either `ipv4;` or `ipv6;`, and another `pim` for the other"));
    };
    let is_v6 = family == AddrFamily::Ipv6;
    let mut points = Vec::new();
    for mut a in b.take_all("rendezvous-point") {
        let address = a.ip()?;
        if address.is_ipv6() != is_v6 || address.is_multicast() {
            return Err(a.err(format!("{address} cannot be a rendezvous point here")));
        }
        let mut ranges = Vec::new();
        if let Some(mut p) = options(a, format!("rendezvous-point {address}"))? {
            ranges = groups(&mut p, "group", is_v6)?;
            p.finish()?;
        }
        points.push((address, ranges));
    }
    let mut interfaces = Vec::new();
    for mut a in b.take_all("interface") {
        let pattern: String = a.word("the name of an interface")?.into();
        let mut i = PimInterface::new(pattern);
        if let Some(mut b) = options(a, format!("interface {}", i.pattern))? {
            if let Some(priority) = b.get("dr-priority", |a| a.num(0..=u64::from(u32::MAX)))? {
                i.priority = priority;
            }
            if let Some(time) = b.get("hello-interval", |a| a.secs(1..=18000))? {
                i.hello_interval = time;
            }
            i.passive = b.flag("passive", false)?;
            i.querier = querier(&mut b, is_v6)?;
            b.finish()?;
        }
        interfaces.push(i);
    }
    if interfaces.is_empty() {
        return Err(b.err("needs `interface <name>;`"));
    }
    let msdp = match b.take("msdp")? {
        Some(a) if is_v6 => return Err(a.err("MSDP is only for IPv4")),
        Some(a) => Some(msdp(a.block("msdp".into())?)?),
        None => None,
    };
    let register_source = b.get("register-source", |a| a.ip())?;
    if register_source.is_some_and(|a| a.is_ipv6() != is_v6) {
        return Err(b.err("`register-source` is of the other IP version"));
    }
    Ok(PimSettings {
        points,
        source_specific: groups(b, "source-specific", is_v6)?,
        interfaces,
        shortest_path: b.flag("shortest-path", true)?,
        join_interval: b.get("join-interval", |a| a.secs(1..=18000))?.unwrap_or(60),
        keepalive: b.get("keepalive", |a| a.secs(10..=65535))?.unwrap_or(210),
        register_source,
        msdp,
    })
}
