//! Starts VRRP.

use iris_config::VrrpProtoConfig;
use iris_core::Protocol;
use iris_vrrp::{VrrpConfig, VrrpProtocol};

pub fn build(v: &VrrpProtoConfig) -> Box<dyn Protocol> {
    Box::new(VrrpProtocol::new(VrrpConfig {
        name: v.name.clone(),
        table: v.table.clone(),
        interface: v.interface.clone(),
        vrid: v.vrid,
        addresses: v.addresses.clone(),
        priority: v.priority,
        interval: (v.interval_ms / 10) as u16,
        preempt: v.preempt,
        version: v.version,
    }))
}
