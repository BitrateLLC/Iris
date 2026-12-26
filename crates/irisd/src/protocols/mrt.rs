//! Starts snapshots in the format MRT.

use std::path::PathBuf;

use iris_config::{IrisConfig, MrtProtoConfig, ProtocolConfig};
use iris_core::Protocol;
use iris_mrt::{MrtConfig, MrtProtocol};

pub fn build(cfg: &IrisConfig, m: &MrtProtoConfig) -> Box<dyn Protocol> {
    let inferred_as = m.local_as.or_else(|| {
        cfg.protocols.iter().find_map(|p| match p {
            ProtocolConfig::Bgp(b) => Some(b.local_as),
            _ => None,
        })
    });
    Box::new(MrtProtocol::new(MrtConfig {
        name: m.name.clone(),
        table: m.table.clone(),
        filename: PathBuf::from(&m.filename),
        period_secs: m.period_secs,
        local_as: inferred_as,
    }))
}
