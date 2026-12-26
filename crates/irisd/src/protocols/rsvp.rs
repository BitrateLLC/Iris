//! Starts RSVP-TE.

use std::net::Ipv4Addr;
use std::time::Duration;

use iris_config::more::{MoreProtoConfig, RsvpSettings};
use iris_core::{ChannelSettings, Protocol};
use iris_rsvp::{ProtectionConfig, RsvpConfig, RsvpProtocol, Settings, Step, TunnelConfig};

use super::bandwidth;

pub fn build(
    cfg: &MoreProtoConfig,
    c: &RsvpSettings,
    mut channels: Vec<ChannelSettings>,
    router_id: Ipv4Addr,
) -> Box<dyn Protocol> {
    let name = cfg.name.clone();
    Box::new(RsvpProtocol::new(RsvpConfig {
        name,
        settings: rsvp(c, router_id),
        channel: channels.remove(0),
    }))
}

fn rsvp(c: &RsvpSettings, router_id: Ipv4Addr) -> Settings {
    let tunnels = c.tunnels.iter().map(|t| TunnelConfig {
        name: t.name.clone(),
        to: t.to,
        bandwidth: bandwidth(t.bandwidth),
        setup: t.setup,
        hold: t.hold,
        path: t
            .path
            .iter()
            .map(|hop| Step {
                address: hop.address,
                len: 32,
                loose: hop.loose,
            })
            .collect(),
        ask: t.ask,
        exclude: t.exclude.clone(),
        include_any: t.include_any.clone(),
        include_all: t.include_all.clone(),
        protection: t.protection.map(|p| ProtectionConfig {
            node: p.node,
            bandwidth: p.bandwidth,
        }),
        routes: t.routes.clone(),
    });
    let interfaces = c.interfaces.iter();
    Settings {
        address: c.address.unwrap_or(router_id),
        interfaces: interfaces
            .map(|(pattern, limit)| (pattern.clone(), limit.map(bandwidth)))
            .collect(),
        refresh: Duration::from_secs(c.refresh.into()),
        hello: c.hello.map(|s| Duration::from_secs(s.into())),
        reduce: c.refresh_reduction,
        node_hello: Duration::from_secs(c.node_hello.into()),
        tunnels: tunnels.collect(),
    }
}
