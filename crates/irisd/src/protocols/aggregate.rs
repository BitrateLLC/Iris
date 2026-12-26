//! Starts summary routes.

use std::str::FromStr;

use anyhow::Result;
use iris_aggregator::{AggregateRule, AggregatorConfig, AggregatorProtocol};
use iris_config::{AggregatorProtoConfig, IrisConfig};
use iris_core::{IrisDaemon, Protocol};
use iris_types::NetAddr;

pub fn build(
    daemon: &IrisDaemon,
    cfg: &IrisConfig,
    a: &AggregatorProtoConfig,
) -> Result<Box<dyn Protocol>> {
    let roa = Some(daemon.roa_table());
    let in_filter = cfg.build_filter(a.import_filter.as_deref(), roa.clone())?;
    let out_filter = cfg.build_export_filter(a.export_filter.as_deref(), roa)?;
    let mut summaries = Vec::with_capacity(a.summaries.len());
    for s in &a.summaries {
        summaries.push(AggregateRule {
            summary_prefix: NetAddr::from_str(&s.prefix)?,
            preference: s.preference,
            as_set: s.as_set,
            summary_only: s.summary_only,
            min_contributors: s.min_contributors,
        });
    }
    Ok(Box::new(AggregatorProtocol::new(AggregatorConfig {
        name: a.name.clone(),
        table: a.table.clone(),
        default_preference: a.preference,
        local_as: a.local_as,
        summaries,
        in_filter,
        out_filter,
    })))
}
