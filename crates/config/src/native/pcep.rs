use std::collections::BTreeSet;

use iris_auth::TcpAuth;

use super::{Args, Block, Result, password};
use crate::more::PcepSettings;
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

pub(super) fn pcep(b: &mut Block<'_>) -> Result<PcepSettings> {
    let mut out = PcepSettings {
        address: b.get("address", |a| a.ip())?,
        keepalive: b.get("keepalive", |a| a.secs(1..=63))?.unwrap_or(30),
        servers: Vec::new(),
        clients: Vec::new(),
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
    if out.servers.is_empty() && out.clients.is_empty() {
        return Err(b.err("needs a `server <address>;` or a `client <address or prefix>;`"));
    }
    Ok(out)
}
