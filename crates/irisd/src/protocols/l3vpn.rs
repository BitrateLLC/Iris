//! Starts the VPN routes of a VRF.

use iris_config::more::{L3vpnSettings, MoreProtoConfig};
use iris_core::{ChannelSettings, Protocol};
use iris_l3vpn::{L3vpnConfig, L3vpnProtocol};

pub fn build(
    cfg: &MoreProtoConfig,
    c: &L3vpnSettings,
    channels: Vec<ChannelSettings>,
) -> Box<dyn Protocol> {
    let name = cfg.name.clone();
    Box::new(L3vpnProtocol::new(L3vpnConfig {
        name,
        rd: c.rd,
        import_targets: c.import_targets.clone(),
        export_targets: c.export_targets.clone(),
        sid: c.sid.clone(),
        vxlan: c.vxlan.clone(),
        without_tunnels: c.without_tunnels,
        channels,
    }))
}
