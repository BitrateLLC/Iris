use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use super::{Args, Block, Result, password};
use crate::more::NhrpSettings;

/// An address in the tunnel, and where that is on the outside
fn neighbor(
    mut a: Args<'_>,
    is_v6: bool,
    known: &mut BTreeSet<IpAddr>,
) -> Result<(IpAddr, Ipv4Addr)> {
    let inside = a.ip()?;
    if inside.is_ipv6() != is_v6 {
        return Err(a.err(format!("{inside} is of the other IP version")));
    }
    if !known.insert(inside) {
        return Err(a.err(format!("{inside} is there twice")));
    }
    if !a.eat("at") {
        return Err(a.err("needs `at <address on the outside>`"));
    }
    let outside = a.parse("the IPv4 address on the outside of the tunnel")?;
    a.done()?;
    Ok((inside, outside))
}

pub(super) fn nhrp(b: &mut Block<'_>, is_v6: bool) -> Result<NhrpSettings> {
    let interface = b.get("interface", |a| a.word("the name of a tunnel"))?;
    let interface = interface.ok_or_else(|| b.err("needs `interface <tunnel>;`"))?;
    let mut known = BTreeSet::new();
    let mut all = |b: &mut Block<'_>, key| -> Result<Vec<_>> {
        let all = b.take_all(key).into_iter();
        all.map(|a| neighbor(a, is_v6, &mut known)).collect()
    };
    Ok(NhrpSettings {
        interface: interface.into(),
        servers: all(b, "server")?,
        peers: all(b, "peer")?,
        source: b.get("source", |a| a.parse("an IPv4 address"))?,
        holding_time: b
            .get("holding-time", |a| a.secs(10..=65535))?
            .unwrap_or(NhrpSettings::HOLDING_TIME),
        // The limit of Cisco
        password: b.get("password", |a| password(a, 8))?,
        unique: b.flag("unique", false)?,
        shortcut: b.flag("shortcut", true)?,
        redirect: b.flag("redirect", false)?,
    })
}
