//! Starts BFD.

use std::time::Duration;

use iris_bfd::{BfdConfig, BfdNeighborConfig, BfdProtocol};
use iris_config::BfdProtoConfig;
use iris_core::Protocol;

pub fn build(b: &BfdProtoConfig) -> Box<dyn Protocol> {
    let neighbors = b
        .neighbors
        .iter()
        .map(|n| BfdNeighborConfig {
            peer_addr: n.peer_addr,
            min_tx_ms: n.timers.min_tx_ms,
            min_rx_ms: n.timers.min_rx_ms,
            multiplier: n.timers.multiplier,
            auth: n.auth.clone(),
            demand: n.demand_secs.map(|s| Duration::from_secs(s.into())),
            echo: n.echo,
            interface: n.interface.clone(),
        })
        .collect();
    Box::new(BfdProtocol::new(BfdConfig {
        name: b.name.clone(),
        table: b.table.clone(),
        bind_addr: b.bind_addr,
        neighbors,
        auth: b.auth.clone(),
        demand: b.demand_secs.map(|s| Duration::from_secs(s.into())),
    }))
}
