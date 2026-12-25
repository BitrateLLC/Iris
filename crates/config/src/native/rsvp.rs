use iris_types::NetAddr;

use super::{Args, Block, Result, te};
use crate::more::{RsvpHop, RsvpProtection, RsvpSettings, RsvpTunnel};

const ADDRESS: &str = "an IPv4 address";
const SECONDS: std::ops::RangeInclusive<u64> = 1..=3600;

fn hops(a: &mut Args<'_>) -> Result<Vec<RsvpHop>> {
    let mut out = Vec::new();
    while a.peek().is_some() {
        out.push(RsvpHop {
            loose: a.eat("loose"),
            address: a.parse(ADDRESS)?,
        });
    }
    Ok(out)
}

fn protection(a: &mut Args<'_>) -> Result<RsvpProtection> {
    let mut out = RsvpProtection {
        node: false,
        bandwidth: false,
    };
    while a.peek().is_some() {
        if a.eat("node") {
            out.node = true;
        } else if a.eat("bandwidth") {
            out.bandwidth = true;
        } else {
            return Err(a.err("takes `node` and `bandwidth`"));
        }
    }
    Ok(out)
}

fn tunnel(a: Args<'_>, name: &str) -> Result<RsvpTunnel> {
    let mut b = a.block(format!("tunnel {name}"))?;
    let to = b.get("to", |a| a.parse(ADDRESS))?;
    let (setup, hold) = te::priorities(&mut b)?;
    let mut routes = Vec::new();
    for mut a in b.take_all("route") {
        while a.peek().is_some() {
            match a.prefix()? {
                NetAddr::V4(net) => routes.push(net),
                _ => return Err(a.err("only IPv4 packets can go through a tunnel")),
            }
        }
        a.done()?;
    }
    let groups = te::link_groups(&mut b)?;
    let out = RsvpTunnel {
        name: name.into(),
        to: to.ok_or_else(|| b.err("needs `to <address>;`"))?,
        bandwidth: b.get("bandwidth", |a| a.num(te::BANDWIDTH))?.unwrap_or(0),
        setup,
        hold,
        path: b.get("path", hops)?.unwrap_or_default(),
        ask: b.flag("pce", false)?,
        exclude: groups.exclude,
        include_any: groups.include_any,
        include_all: groups.include_all,
        protection: b.get("fast-reroute", protection)?,
        routes,
    };
    if out.ask && !out.path.is_empty() {
        return Err(b.err("takes either `path` or `pce`, not both"));
    }
    b.finish()?;
    Ok(out)
}

pub(super) fn rsvp(b: &mut Block<'_>) -> Result<RsvpSettings> {
    let mut interfaces = Vec::new();
    for mut a in b.take_all("interface") {
        let pattern: String = a.word("the name of an interface")?.into();
        let bandwidth = match a.stmt.body {
            crate::syntax::Body::Block(_) => {
                let mut i = a.block(format!("interface {pattern}"))?;
                let bandwidth = i.get("bandwidth", |a| a.num(te::BANDWIDTH))?;
                i.finish()?;
                bandwidth
            }
            _ => {
                a.done()?;
                None
            }
        };
        interfaces.push((pattern, bandwidth));
    }
    if interfaces.is_empty() {
        return Err(b.err("needs `interface <name>;`"));
    }
    let mut tunnels: Vec<RsvpTunnel> = Vec::new();
    for mut a in b.take_all("tunnel") {
        let name = a.word("a name for the tunnel")?;
        if tunnels.iter().any(|t| t.name == name) {
            return Err(a.err(format!("tunnel {name} is there twice")));
        }
        tunnels.push(tunnel(a, name)?);
    }
    Ok(RsvpSettings {
        address: b.get("address", |a| a.parse(ADDRESS))?,
        interfaces,
        refresh: b.get("refresh", |a| a.secs(SECONDS))?.unwrap_or(30),
        hello: b.get("hello", |a| a.secs(SECONDS))?,
        refresh_reduction: b.flag("refresh-reduction", true)?,
        node_hello: b.get("node-hello", |a| a.secs(SECONDS))?.unwrap_or(9),
        tunnels,
    })
}
