//! Starts NHRP.

use iris_config::more::{MoreProtoConfig, NhrpSettings};
use iris_core::{ChannelSettings, Protocol};
use iris_nhrp::{NhrpConfig, NhrpProtocol, Settings as NhrpEngine};
use iris_types::AddrFamily;

pub fn build(
    cfg: &MoreProtoConfig,
    c: &NhrpSettings,
    mut channels: Vec<ChannelSettings>,
) -> Box<dyn Protocol> {
    let name = cfg.name.clone();
    let channel = channels.remove(0);
    Box::new(NhrpProtocol::new(NhrpConfig {
        interface: c.interface.clone(),
        source: c.source,
        settings: NhrpEngine {
            name: name.clone(),
            is_v6: channel.family == AddrFamily::Ipv6,
            servers: c.servers.clone(),
            peers: c.peers.clone(),
            holding_time: c.holding_time,
            password: c.password.clone(),
            is_unique: c.unique,
            takes_shortcuts: c.shortcut,
            gives_shortcuts: c.redirect,
        },
        name,
        channel,
    }))
}
