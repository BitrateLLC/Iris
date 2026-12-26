//! Starts PCEP.

use std::net::Ipv4Addr;

use iris_config::more::{MoreProtoConfig, PcepLsp, PcepLspKind, PcepSettings};
use iris_core::{Constraints, Protocol};
use iris_pcep::{PcepConfig, PcepProtocol, Setup, Wanted};

use super::bandwidth;

pub fn build(cfg: &MoreProtoConfig, c: &PcepSettings, router_id: Ipv4Addr) -> Box<dyn Protocol> {
    let name = cfg.name.clone();
    Box::new(PcepProtocol::new(PcepConfig {
        name,
        table: cfg.table().into(),
        address: c.address,
        servers: c.servers.clone(),
        clients: c.clients.clone(),
        keepalive: c.keepalive,
        router_id,
        accept_initiated: c.accept_initiated,
        wanted: c.lsps.iter().map(pcep_lsp).collect(),
    }))
}

fn pcep_lsp(lsp: &PcepLsp) -> Wanted {
    Wanted {
        name: lsp.name.clone(),
        client: lsp.client,
        from: lsp.from,
        to: lsp.to,
        setup: match lsp.kind {
            PcepLspKind::Rsvp => Setup::Rsvp,
            PcepLspKind::Labels => Setup::Labels,
            PcepLspKind::Srv6 => Setup::Srv6,
        },
        wanted: Constraints {
            bandwidth: bandwidth(lsp.bandwidth),
            priority: lsp.setup,
            exclude: lsp.groups.exclude.clone(),
            include_any: lsp.groups.include_any.clone(),
            include_all: lsp.groups.include_all.clone(),
            avoid: Vec::new(),
        },
        hold: lsp.hold,
        via: lsp.via.clone(),
        color: lsp.color,
        preference: lsp.preference,
    }
}
