//! Starts flow specifications.

use iris_config::FlowspecProtoConfig;
use iris_core::Protocol;
use iris_flow::{FlowConfig, FlowProtocol};

pub fn build(f: &FlowspecProtoConfig) -> Box<dyn Protocol> {
    Box::new(FlowProtocol::new(FlowConfig {
        name: f.name.clone(),
        table: f.table.clone(),
        rules: f.rules.clone(),
        nftables: f.nftables,
    }))
}
