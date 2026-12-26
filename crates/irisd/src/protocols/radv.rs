//! Starts router advertisements.

use iris_config::RadvProtoConfig;
use iris_core::Protocol;
use iris_radv::{RadvConfig, RadvProtocol};

pub fn build(r: &RadvProtoConfig) -> Box<dyn Protocol> {
    Box::new(RadvProtocol::new(RadvConfig {
        name: r.name.clone(),
        table: r.table.clone(),
        interfaces: r.interfaces.clone(),
    }))
}
