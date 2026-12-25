use iris_types::NetAddr;
use iris_types::te::Groups;

use super::{Args, Block, Result, te};
use crate::more::{RsvpHop, RsvpSettings, RsvpTunnel};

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

fn tunnel(a: Args<'_>, name: &str) -> Result<RsvpTunnel> {
    let mut b = a.block(format!("tunnel {name}"))?;
    let to = b.get("to", |a| a.parse(ADDRESS))?;
    let priorities = b.get("priority", |a| {
        let setup = a.num(0..=7)?;
        // It must not lose to those that it could take the bandwidth from.
        let hold = match a.peek() {
            Some(_) => a.num(0..=u64::from(setup))?,
            None => setup,
        };
        Ok((setup, hold))
    })?;
    let (setup, hold) = priorities.unwrap_or((7, 7));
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
    let out = RsvpTunnel {
        name: name.into(),
        to: to.ok_or_else(|| b.err("needs `to <address>;`"))?,
        bandwidth: b.get("bandwidth", |a| a.num(te::BANDWIDTH))?.unwrap_or(0),
        setup,
        hold,
        path: b.get("path", hops)?.unwrap_or_default(),
        ask: b.flag("pce", false)?,
        exclude: te::groups(&mut b, "exclude")?,
        include_any: te::groups(&mut b, "include-any")?,
        include_all: te::groups(&mut b, "include-all")?,
        routes,
    };
    let has_far = |groups: &Groups| groups.iter().any(|group| *group > 31);
    if has_far(&out.exclude) || has_far(&out.include_any) || has_far(&out.include_all) {
        return Err(b.err("can only go by the groups 0 to 31"));
    }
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
        tunnels,
    })
}
