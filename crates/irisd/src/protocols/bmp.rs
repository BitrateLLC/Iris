//! Starts BMP.

use std::time::Duration;

use iris_bmp::{BmpConfig, BmpProtocol};
use iris_config::BmpProtoConfig;
use iris_core::Protocol;

pub fn build(b: &BmpProtoConfig) -> Box<dyn Protocol> {
    Box::new(BmpProtocol::new(BmpConfig {
        name: b.name.clone(),
        table: b.table.clone(),
        collector: b.collector,
        sys_name: b.sys_name.clone(),
        local_as: b.local_as,
        loc_rib: b.loc_rib,
        adj_rib_in: b.adj_rib_in,
        adj_rib_out: b.adj_rib_out,
        statistics_interval: b.statistics_interval.map(Duration::from_secs),
    }))
}
