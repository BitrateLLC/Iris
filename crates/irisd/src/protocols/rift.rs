//! Starts RIFT.

use std::net::Ipv4Addr;

use iris_config::more::{MoreProtoConfig, RiftKey, RiftLevel, RiftSettings};
use iris_core::{ChannelSettings, Protocol};
use iris_rift::{
    InterfaceConfig as RiftInterface, Key, RiftConfig, RiftProtocol, Role, Settings as RiftEngine,
};
use iris_types::AddrFamily;

pub fn build(
    cfg: &MoreProtoConfig,
    c: &RiftSettings,
    channels: Vec<ChannelSettings>,
    router_id: Ipv4Addr,
) -> Box<dyn Protocol> {
    let name = cfg.name.clone();
    Box::new(RiftProtocol::new(RiftConfig {
        name,
        settings: rift(c, &channels, router_id),
        channels,
    }))
}

fn rift(c: &RiftSettings, channels: &[ChannelSettings], router_id: Ipv4Addr) -> RiftEngine {
    let has = |family| channels.iter().any(|c| c.family == family);
    let keys = |all: &[RiftKey]| {
        let all = all.iter().map(|k| Key {
            id: k.id,
            algorithm: k.algorithm,
            secret: k.key.clone(),
        });
        all.collect()
    };
    let interfaces = c.interfaces.iter().map(|i| RiftInterface {
        pattern: i.pattern.clone(),
        metric: i.metric,
        bandwidth: i.bandwidth,
        passive: i.passive,
        bfd: i.bfd,
    });
    RiftEngine {
        system: c.system.unwrap_or(u32::from(router_id).into()),
        hostname: c.hostname.clone(),
        role: match c.level {
            RiftLevel::Auto => Role::Auto,
            RiftLevel::Leaf => Role::Leaf,
            RiftLevel::LeafToLeaf => Role::LeafToLeaf,
            RiftLevel::Top => Role::Top,
            RiftLevel::Number(level) => Role::Level(level),
        },
        pod: c.pod,
        overload: c.overload,
        flood_reduction: c.flood_reduction,
        discard: c.discard,
        holdtime: c.holding_time,
        lifetime: c.lifetime,
        ipv4: has(AddrFamily::Ipv4),
        ipv6: has(AddrFamily::Ipv6),
        interfaces: interfaces.collect(),
        auth: keys(&c.auth),
        origin_auth: keys(&c.origin_auth),
    }
}
