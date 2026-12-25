use std::fmt::Display;

use iris_auth::TcpAuth;

use super::{Writer, quote};
use crate::more::PcepSettings;

/// A neighbor, with a block for its password if it has one
pub(super) fn neighbor(w: &mut Writer, key: &str, address: impl Display, auth: &TcpAuth) {
    match auth {
        TcpAuth::Md5(password) => w.block(&format!("{key} {address}"), |w| {
            w.line(format!("password {}", quote(password)));
        }),
        _ => w.line(format!("{key} {address}")),
    }
}

pub(super) fn pcep(w: &mut Writer, c: &PcepSettings) {
    w.some("address", c.address);
    w.opt("keepalive", c.keepalive, 30);
    for (address, auth) in &c.servers {
        neighbor(w, "server", address, auth);
    }
    for (net, auth) in &c.clients {
        neighbor(w, "client", net, auth);
    }
}
