//! Starts Babel.

use anyhow::{Context, Result};
use iris_babel::{BabelChannel, BabelConfig, BabelInterfaceConfig, BabelPeerConfig, BabelProtocol};
use iris_config::{BabelProtoConfig, IrisConfig};
use iris_core::{IrisDaemon, Protocol};

pub async fn build(
    daemon: &IrisDaemon,
    cfg: &IrisConfig,
    b: &BabelProtoConfig,
) -> Result<Box<dyn Protocol>> {
    let roa = Some(daemon.roa_table());
    let mut channels = Vec::new();
    for c in std::iter::once(&b.channel).chain(&b.second) {
        let table = daemon.get_table(&c.table).await;
        let table = table.with_context(|| format!("unknown table '{}'", c.table))?;
        channels.push(BabelChannel {
            table: c.table.clone(),
            family: table.family(),
            preference: c.preference,
            in_filter: cfg.build_filter(c.import_filter.as_deref(), roa.clone())?,
            out_filter: cfg.build_export_filter(c.export_filter.as_deref(), roa.clone())?,
        });
    }
    let peers = b.peers.iter().map(|p| BabelPeerConfig {
        endpoint: p.endpoint,
        gateway: p.gateway,
        interface: p.interface.clone(),
        rxcost: p.rxcost,
        delay_cost: p.delay_cost,
    });
    let interfaces = b.interfaces.iter().map(|i| BabelInterfaceConfig {
        pattern: i.pattern.clone(),
        rxcost: i.rxcost,
        delay_cost: i.delay_cost,
    });
    Ok(Box::new(BabelProtocol::new(BabelConfig {
        name: b.name.clone(),
        bind_addr: b.bind_addr,
        hello_interval_secs: b.hello_interval_secs,
        update_interval_secs: b.update_interval_secs,
        channel: channels.remove(0),
        second: channels.pop(),
        peers: peers.collect(),
        interfaces: interfaces.collect(),
        auth: b.auth.clone(),
    })))
}
