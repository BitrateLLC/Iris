//! Starts LDP.

use anyhow::{Context, Result};
use iris_config::{IrisConfig, LdpProtoConfig};
use iris_core::{IrisDaemon, Protocol};
use iris_ldp::{LdpConfig, LdpProtocol};

pub async fn build(
    daemon: &IrisDaemon,
    cfg: &IrisConfig,
    l: &LdpProtoConfig,
) -> Result<Box<dyn Protocol>> {
    let roa = Some(daemon.roa_table());
    let mut families = Vec::new();
    for ch in &l.channels {
        let table = daemon
            .get_table(&ch.table)
            .await
            .with_context(|| format!("unknown table '{}'", ch.table))?;
        let filter = ch.export_filter.as_deref();
        families.push(iris_ldp::FamilyConfig {
            family: table.family(),
            table: ch.table.clone(),
            filter: cfg.build_filter(filter, roa.clone())?,
            transport: ch.transport_address,
        });
    }
    let interfaces = l.interfaces.iter().map(|i| iris_ldp::InterfaceConfig {
        name: i.name.clone(),
        hello_interval: i.hello_interval,
        hold_time: i.hold_time,
    });
    Ok(Box::new(LdpProtocol::new(LdpConfig {
        name: l.name.clone(),
        families,
        interfaces: interfaces.collect(),
        keep_alive: l.keepalive_time,
        prefer_ipv4: l.prefer_ipv4,
        targeted: l.targeted,
        passwords: l.passwords.clone(),
    })))
}
