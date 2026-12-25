use std::fmt::Display;

use iris_auth::TcpAuth;

use super::{Writer, quote, te, word};
use crate::more::{PcepLspKind, PcepSettings};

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
    w.flag("accept-initiated", c.accept_initiated);
    for lsp in &c.lsps {
        w.block(&format!("initiate {}", word(&lsp.name)), |w| {
            w.line(format!("client {}", lsp.client));
            w.some("from", lsp.from);
            w.line(format!("to {}", lsp.to));
            match lsp.kind {
                PcepLspKind::Rsvp => {}
                PcepLspKind::Labels => w.line("kind labels"),
                PcepLspKind::Srv6 => w.line("kind srv6"),
            }
            w.opt("bandwidth", lsp.bandwidth, 0);
            if (lsp.setup, lsp.hold) != (7, 7) {
                w.line(format!("priority {} {}", lsp.setup, lsp.hold));
            }
            te::link_groups(w, &lsp.groups);
            te::list(w, "via", &lsp.via);
            w.some("color", lsp.color);
            w.some("preference", lsp.preference);
        });
    }
}
