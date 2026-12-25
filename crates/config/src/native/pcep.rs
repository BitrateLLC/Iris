use std::collections::BTreeSet;

use iris_auth::TcpAuth;

use super::{Args, Block, Result, password, te};
use crate::more::{PcepLsp, PcepLspKind, PcepSettings};
use crate::syntax::Body;

/// The password of a neighbor in its block, if there is one
pub(super) fn auth(a: Args<'_>, what: String) -> Result<TcpAuth> {
    if !matches!(a.stmt.body, Body::Block(_)) {
        a.done()?;
        return Ok(TcpAuth::None);
    }
    let mut b = a.block(what)?;
    let auth = b.get("password", |a| password(a, 80))?;
    b.finish()?;
    Ok(auth.map_or(TcpAuth::None, TcpAuth::Md5))
}

fn lsp(a: Args<'_>, name: &str) -> Result<PcepLsp> {
    let mut b = a.block(format!("initiate {name}"))?;
    let client = b.get("client", |a| a.ip())?;
    let to = b.get("to", |a| a.ip())?;
    let kind = b.get("kind", |a| {
        const WANT: &str = "`rsvp`, `labels` or `srv6`";
        match a.word(WANT)? {
            "rsvp" => Ok(PcepLspKind::Rsvp),
            "labels" => Ok(PcepLspKind::Labels),
            "srv6" => Ok(PcepLspKind::Srv6),
            word => Err(a.invalid(word, WANT)),
        }
    })?;
    let (setup, hold) = te::priorities(&mut b)?;
    let via = b.get("via", |a| {
        let mut out = Vec::new();
        while a.peek().is_some() {
            out.push(a.ip()?);
        }
        Ok(out)
    })?;
    let out = PcepLsp {
        name: name.into(),
        client: client.ok_or_else(|| b.err("needs `client <address>;`"))?,
        from: b.get("from", |a| a.ip())?,
        to: to.ok_or_else(|| b.err("needs `to <address>;`"))?,
        kind: kind.unwrap_or_default(),
        bandwidth: b.get("bandwidth", |a| a.num(te::BANDWIDTH))?.unwrap_or(0),
        setup,
        hold,
        groups: te::link_groups(&mut b)?,
        via: via.unwrap_or_default(),
        color: b.get("color", |a| a.num(1..=u64::from(u32::MAX)))?,
        preference: b.get("preference", |a| a.num(0..=u64::from(u32::MAX)))?,
    };
    if out.kind == PcepLspKind::Rsvp {
        if out.color.is_some() || out.preference.is_some() {
            return Err(b.err("`color` and `preference` are for `kind labels` and `kind srv6`"));
        }
        if !out.to.is_ipv4() {
            return Err(b.err("RSVP only has LSPs for IPv4"));
        }
    }
    if out.preference.is_some() && out.color.is_none() {
        return Err(b.err("`preference` needs `color`"));
    }
    b.finish()?;
    Ok(out)
}

pub(super) fn pcep(b: &mut Block<'_>) -> Result<PcepSettings> {
    let mut out = PcepSettings {
        address: b.get("address", |a| a.ip())?,
        keepalive: b.get("keepalive", |a| a.secs(1..=63))?.unwrap_or(30),
        servers: Vec::new(),
        clients: Vec::new(),
        accept_initiated: b.flag("accept-initiated", false)?,
        lsps: Vec::new(),
    };
    let mut known = BTreeSet::new();
    for mut a in b.take_all("server") {
        let address = a.ip()?;
        if !known.insert(address) {
            return Err(a.err(format!("server {address} is there twice")));
        }
        let auth = auth(a, format!("server {address}"))?;
        out.servers.push((address, auth));
    }
    let mut known = BTreeSet::new();
    for mut a in b.take_all("client") {
        let net = a.prefix()?;
        if !known.insert(net) {
            return Err(a.err(format!("client {net} is there twice")));
        }
        let auth = auth(a, format!("client {net}"))?;
        out.clients.push((net, auth));
    }
    for mut a in b.take_all("initiate") {
        let name = a.word("a name for the LSP")?;
        if out.lsps.iter().any(|lsp| lsp.name == name) {
            return Err(a.err(format!("LSP {name} is there twice")));
        }
        let lsp = lsp(a, name)?;
        out.lsps.push(lsp);
    }
    if out.servers.is_empty() && out.accept_initiated {
        return Err(b.err("`accept-initiated` is for the LSPs of a `server <address>;`"));
    }
    if out.clients.is_empty() && !out.lsps.is_empty() {
        return Err(b.err("`initiate` needs a `client <address or prefix>;`"));
    }
    if out.servers.is_empty() && out.clients.is_empty() {
        return Err(b.err("needs a `server <address>;` or a `client <address or prefix>;`"));
    }
    Ok(out)
}
