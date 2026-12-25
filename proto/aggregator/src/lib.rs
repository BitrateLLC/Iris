//! Route Aggregator protocol (analogous to BIRD's `proto/aggregator`).
//!
//! Monitors contributing more-specific routes inside a routing table and automatically
//! originates (or withdraws) configured summary aggregate prefixes, optionally
//! synthesizing an RFC 4271 `AS_SET`.
//!
//! Note on `summary_only`: enabling `summary_only` marks the originated aggregate with
//! `ATOMIC_AGGREGATE` and tracks/reports suppressed contributor prefixes in protocol status;
//! actual export suppression of more-specific contributors to external peers is configured
//! via protocol export filters (since routes remain owned by their originating channels).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::SystemTime;

use async_trait::async_trait;
use iris_core::{ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext};
use iris_filter::RouteFilter;
use iris_rib::{ChannelConfig, RouteEvent};
use iris_types::{
    AsPathSegment, ExtAttrKey, ExtAttrValue, NetAddr, ProtoClass, RouteAttrs, RouteDest,
    RouteEntry, RouteSource, RouteSourceId,
};
use tokio::sync::mpsc;
use tracing::{debug, info};

/// Well-known RFC 1997 communities that MUST be preserved on aggregation to prevent route leaks.
const PRESERVED_WELL_KNOWN_COMMS: [(u16, u16); 3] = [
    (0xFFFF, 0xFF01), // NO_EXPORT
    (0xFFFF, 0xFF02), // NO_ADVERTISE
    (0xFFFF, 0xFF03), // NO_EXPORT_SUBCONFED
];

/// RFC 4271 §9.2.2.2 BGP AS_PATH aggregation: preserves longest common leading `AS_SEQUENCE`
/// across all contributing BGP paths and unions all remaining ASNs into a trailing `AS_SET`.
fn aggregate_as_paths(paths: &[Vec<AsPathSegment>]) -> Vec<AsPathSegment> {
    if paths.is_empty() {
        return Vec::new();
    }
    // RFC 5065 §5.2 forbids confederation members in an AS_SET.
    let paths: Vec<Vec<&AsPathSegment>> = paths
        .iter()
        .map(|segs| segs.iter().filter(|s| !s.is_confed()).collect())
        .collect();
    // Extract leading AS_SEQUENCE from each contributor
    let leading_seqs: Vec<&[u32]> = paths
        .iter()
        .map(|segs| match segs.first() {
            Some(AsPathSegment::AsSequence(v)) => v.as_slice(),
            _ => &[],
        })
        .collect();
    let min_lead = leading_seqs.iter().map(|s| s.len()).min().unwrap_or(0);
    let mut common_len = 0usize;
    while common_len < min_lead {
        let candidate = leading_seqs[0][common_len];
        if leading_seqs.iter().all(|s| s[common_len] == candidate) {
            common_len += 1;
        } else {
            break;
        }
    }

    let mut out = Vec::new();
    if common_len > 0 {
        out.push(AsPathSegment::AsSequence(
            leading_seqs[0][..common_len].to_vec(),
        ));
    }

    let mut remainder = BTreeSet::new();
    for segs in &paths {
        for (idx, seg) in segs.iter().enumerate() {
            let start = match seg {
                AsPathSegment::AsSequence(_) if idx == 0 => common_len,
                _ => 0,
            };
            remainder.extend(&seg.asns()[start..]);
        }
    }
    if !remainder.is_empty() {
        out.push(AsPathSegment::AsSet(remainder.into_iter().collect()));
    }
    out
}

#[derive(Debug, Clone)]
pub struct AggregateRule {
    pub summary_prefix: NetAddr,
    pub preference: Option<u16>,
    /// Merge ASNs from all contributing BGP routes into an RFC 4271 `AS_SET`.
    pub as_set: bool,
    /// Track contributing more-specifics as suppressed (`ATOMIC_AGGREGATE` + summary-only flag).
    pub summary_only: bool,
    /// Minimum number of contributing routes required to originate the summary (default 1).
    pub min_contributors: usize,
}

#[derive(Clone)]
pub struct AggregatorConfig {
    pub name: String,
    pub table: String,
    pub default_preference: u16,
    /// Optional local ASN for RFC 4271 `AGGREGATOR` attribute (omitted if `None` or `Some(0)`).
    pub local_as: Option<u32>,
    pub summaries: Vec<AggregateRule>,
    pub in_filter: Arc<dyn RouteFilter>,
    pub out_filter: Arc<dyn RouteFilter>,
}

pub struct AggregatorProtocol {
    cfg: AggregatorConfig,
}

impl AggregatorProtocol {
    pub fn new(cfg: AggregatorConfig) -> Self {
        Self { cfg }
    }

    /// AGG-1: Incrementally recomputes ONLY the specified summary rule indices using their
    /// maintained contributor sets instead of rescanning the entire RIB on every route change!
    async fn recompute_rules(
        &self,
        ctx: &ProtocolContext,
        rule_indices: impl IntoIterator<Item = usize>,
        contributors: &HashMap<NetAddr, RouteEntry>,
        rule_contributors: &[HashSet<NetAddr>],
        active_summaries: &mut HashMap<NetAddr, RouteEntry>,
        suppressed_by_rule: &mut [HashSet<NetAddr>],
    ) -> anyhow::Result<()> {
        let source_id = RouteSourceId::new(self.cfg.name.clone(), 0);

        for idx in rule_indices {
            let rule = &self.cfg.summaries[idx];
            let matching: Vec<(NetAddr, &RouteEntry)> = rule_contributors[idx]
                .iter()
                .filter_map(|pfx| contributors.get(pfx).map(|e| (*pfx, e)))
                .collect();

            suppressed_by_rule[idx].clear();

            if matching.len() >= rule.min_contributors.max(1) {
                let pref = rule.preference.unwrap_or(self.cfg.default_preference);
                let mut attrs = RouteAttrs::new(pref, RouteSource::Aggregated, RouteDest::Blackhole);

                if rule.summary_only {
                    for (pfx, _) in &matching {
                        suppressed_by_rule[idx].insert(*pfx);
                    }
                }

                // RFC 4271 §9.2.2.2: propagate worst ORIGIN (Incomplete=2 > EGP=1 > IGP=0),
                // contributor ATOMIC_AGGREGATE, and restrictive well-known communities.
                let mut worst_origin: u32 = 0;
                let mut any_atomic_aggregate = false;
                let mut preserved_comms: Vec<(u16, u16)> = Vec::new();
                let mut contributor_paths: Vec<Vec<AsPathSegment>> = Vec::new();

                for (_, r) in &matching {
                    if let Some(ExtAttrValue::U32(orig)) =
                        r.attrs.ext_attrs.get(&ExtAttrKey::BgpOrigin)
                    {
                        worst_origin = worst_origin.max(*orig);
                    }
                    if matches!(
                        r.attrs.ext_attrs.get(&ExtAttrKey::BgpAtomicAggregate),
                        Some(ExtAttrValue::Bool(true))
                    ) {
                        any_atomic_aggregate = true;
                    }
                    if let Some(ExtAttrValue::Communities(comms)) =
                        r.attrs.ext_attrs.get(&ExtAttrKey::BgpCommunity)
                    {
                        for &wk in &PRESERVED_WELL_KNOWN_COMMS {
                            if comms.contains(&wk) && !preserved_comms.contains(&wk) {
                                preserved_comms.push(wk);
                            }
                        }
                    }
                    if let Some(ExtAttrValue::AsPath(segs)) =
                        r.attrs.ext_attrs.get(&ExtAttrKey::BgpAsPath)
                    {
                        contributor_paths.push(segs.clone());
                    }
                }

                attrs
                    .ext_attrs
                    .insert(ExtAttrKey::BgpOrigin, ExtAttrValue::U32(worst_origin));
                if !preserved_comms.is_empty() {
                    attrs.ext_attrs.insert(
                        ExtAttrKey::BgpCommunity,
                        ExtAttrValue::Communities(preserved_comms),
                    );
                }

                if rule.as_set {
                    let agg_path = aggregate_as_paths(&contributor_paths);
                    if !agg_path.is_empty() {
                        attrs
                            .ext_attrs
                            .insert(ExtAttrKey::BgpAsPath, ExtAttrValue::AsPath(agg_path));
                    }
                } else {
                    // RFC 4271 §5.1.6: set ATOMIC_AGGREGATE when AS_PATH info is omitted
                    any_atomic_aggregate = true;
                }
                if any_atomic_aggregate || rule.summary_only {
                    attrs.ext_attrs.insert(
                        ExtAttrKey::BgpAtomicAggregate,
                        ExtAttrValue::Bool(true),
                    );
                }
                // RFC 4271 §5.1.7: attach AGGREGATOR only when a valid non-zero local ASN is configured
                if let Some(asn) = self.cfg.local_as.filter(|&a| a != 0) {
                    attrs.ext_attrs.insert(
                        ExtAttrKey::BgpAggregator,
                        ExtAttrValue::Aggregator(asn, ctx.router_id),
                    );
                }

                let shared = ctx.interner.intern(attrs);
                let entry = RouteEntry::new(rule.summary_prefix, source_id.clone(), shared);
                let needs_update = match active_summaries.get(&rule.summary_prefix) {
                    Some(prev) => prev.attrs != entry.attrs,
                    None => true,
                };
                if needs_update {
                    ctx.channel.update(entry.clone()).await?;
                    active_summaries.insert(rule.summary_prefix, entry);
                    debug!(
                        protocol = %self.cfg.name,
                        summary = %rule.summary_prefix,
                        contributors = matching.len(),
                        "originated aggregate route"
                    );
                }
            } else if active_summaries.remove(&rule.summary_prefix).is_some() {
                ctx.channel
                    .withdraw(rule.summary_prefix, source_id.clone())
                    .await?;
                debug!(
                    protocol = %self.cfg.name,
                    summary = %rule.summary_prefix,
                    "withdrew aggregate route"
                );
            }
        }
        Ok(())
    }
}

#[async_trait]
impl Protocol for AggregatorProtocol {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Aggregator
    }

    fn table_name(&self) -> &str {
        &self.cfg.table
    }

    fn channel_config(&self) -> ChannelConfig {
        ChannelConfig {
            name: self.cfg.name.clone(),
            in_filter: Arc::clone(&self.cfg.in_filter),
            out_filter: Arc::clone(&self.cfg.out_filter),
            export_enabled: true,
            ..ChannelConfig::new(self.cfg.name.clone())
        }
    }

    async fn run(
        self: Box<Self>,
        mut ctx: ProtocolContext,
        mut cmd_rx: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        let since = SystemTime::now();
        let mut contributors: HashMap<NetAddr, RouteEntry> = HashMap::new();
        let mut rule_contributors: Vec<HashSet<NetAddr>> =
            vec![HashSet::new(); self.cfg.summaries.len()];
        let mut suppressed_by_rule: Vec<HashSet<NetAddr>> =
            vec![HashSet::new(); self.cfg.summaries.len()];
        let mut active_summaries: HashMap<NetAddr, RouteEntry> = HashMap::new();
        let mut feeding = false;
        let mut dirty_rules: HashSet<usize> = HashSet::new();

        info!(
            protocol = %self.cfg.name,
            table = %self.cfg.table,
            rules = self.cfg.summaries.len(),
            "route aggregator started"
        );

        loop {
            tokio::select! {
                _ = ctx.cancel.cancelled() => {
                    debug!(protocol = %self.cfg.name, "aggregator cancelled");
                    break;
                }
                ev = ctx.channel.recv_event() => {
                    let Some(ev) = ev else { break; };
                    match ev {
                        RouteEvent::ImportLimit => {}
                        RouteEvent::FeedBegin => {
                            feeding = true;
                        }
                        RouteEvent::RouteChanged { prefix, new, .. } => {
                            let mut affected = Vec::new();
                            match new {
                                Some(route) => {
                                    // Never aggregate our own generated summary routes
                                    if route.source.proto_name != self.cfg.name {
                                        for (idx, rule) in self.cfg.summaries.iter().enumerate() {
                                            if rule.summary_prefix.contains_net(&prefix)
                                                && prefix != rule.summary_prefix
                                            {
                                                rule_contributors[idx].insert(prefix);
                                                affected.push(idx);
                                            }
                                        }
                                        if !affected.is_empty() {
                                            contributors.insert(prefix, route);
                                        }
                                    }
                                }
                                None => {
                                    if contributors.remove(&prefix).is_some() {
                                        for (idx, set) in rule_contributors.iter_mut().enumerate() {
                                            if set.remove(&prefix) {
                                                affected.push(idx);
                                            }
                                        }
                                    }
                                }
                            }
                            if !affected.is_empty() {
                                if feeding {
                                    dirty_rules.extend(affected);
                                } else {
                                    let _ = self
                                        .recompute_rules(
                                            &ctx,
                                            affected,
                                            &contributors,
                                            &rule_contributors,
                                            &mut active_summaries,
                                            &mut suppressed_by_rule,
                                        )
                                        .await;
                                }
                            }
                        }
                        RouteEvent::FeedEnd => {
                            feeding = false;
                            let to_recompute: Vec<usize> = if dirty_rules.is_empty() {
                                (0..self.cfg.summaries.len()).collect()
                            } else {
                                dirty_rules.drain().collect()
                            };
                            let _ = self
                                .recompute_rules(
                                    &ctx,
                                    to_recompute,
                                    &contributors,
                                    &rule_contributors,
                                    &mut active_summaries,
                                    &mut suppressed_by_rule,
                                )
                                .await;
                        }
                    }
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(ProtoCmd::GetStatus(reply)) => {
                            let total_suppressed: usize =
                                suppressed_by_rule.iter().map(HashSet::len).sum();
                            let _ = reply.send(ProtoStatus {
                                name: self.cfg.name.clone(),
                                class: ProtoClass::Aggregator,
                                table: self.cfg.table.clone(),
                                state: ProtoState::Up,
                                info: format!(
                                    "{}/{} summaries active (suppressed:{total_suppressed})",
                                    active_summaries.len(),
                                    self.cfg.summaries.len(),
                                ),
                                since,
                            });
                        }
                        Some(ProtoCmd::Reload(reply)) => {
                            let res = self
                                .recompute_rules(
                                    &ctx,
                                    0..self.cfg.summaries.len(),
                                    &contributors,
                                    &rule_contributors,
                                    &mut active_summaries,
                                    &mut suppressed_by_rule,
                                )
                                .await
                                .map_err(|e| e.to_string());
                            let _ = reply.send(res);
                        }
                        Some(ProtoCmd::Shutdown) | None => break,
                    }
                }
            }
        }

        let _ = ctx.channel.detach().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_core::IrisDaemon;
    use iris_filter::AcceptAllFilter;
    use iris_sys::memory::MemoryKernelBackend;
    use iris_types::AddrFamily;
    use std::net::Ipv4Addr;
    use std::str::FromStr;
    use std::time::Duration;

    #[tokio::test]
    async fn originates_and_withdraws_summary_with_as_set() {
        let daemon = IrisDaemon::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Arc::new(MemoryKernelBackend::new()),
        );
        let table = daemon
            .create_table("master4", AddrFamily::Ipv4)
            .await
            .unwrap();

        let summary = NetAddr::from_str("10.10.0.0/16").unwrap();
        let agg = AggregatorProtocol::new(AggregatorConfig {
            name: "agg4".into(),
            table: "master4".into(),
            default_preference: 190,
            local_as: Some(65000),
            summaries: vec![AggregateRule {
                summary_prefix: summary,
                preference: None,
                as_set: true,
                summary_only: false,
                min_contributors: 1,
            }],
            in_filter: Arc::new(AcceptAllFilter),
            out_filter: Arc::new(AcceptAllFilter),
        });
        daemon.spawn_protocol(Box::new(agg)).await.unwrap();

        let ch = table
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("bgp1")
            })
            .await
            .unwrap();

        let c1 = NetAddr::from_str("10.10.1.0/24").unwrap();
        let mut a1 = RouteAttrs::new(100, RouteSource::Bgp, RouteDest::Blackhole);
        a1.ext_attrs.insert(
            ExtAttrKey::BgpAsPath,
            ExtAttrValue::AsPath(vec![AsPathSegment::AsSequence(vec![65001, 65010])]),
        );
        a1.ext_attrs
            .insert(ExtAttrKey::BgpOrigin, ExtAttrValue::U32(0));
        a1.ext_attrs.insert(
            ExtAttrKey::BgpCommunity,
            ExtAttrValue::Communities(vec![(0xFFFF, 0xFF01)]), // NO_EXPORT
        );
        ch.update(RouteEntry::new(
            c1,
            RouteSourceId::new("bgp1", 0),
            Arc::new(a1),
        ))
        .await
        .unwrap();

        let c2 = NetAddr::from_str("10.10.2.0/24").unwrap();
        let mut a2 = RouteAttrs::new(100, RouteSource::Bgp, RouteDest::Blackhole);
        a2.ext_attrs.insert(
            ExtAttrKey::BgpAsPath,
            ExtAttrValue::AsPath(vec![AsPathSegment::AsSequence(vec![65001, 65020])]),
        );
        a2.ext_attrs
            .insert(ExtAttrKey::BgpOrigin, ExtAttrValue::U32(2)); // Incomplete > IGP
        ch.update(RouteEntry::new(
            c2,
            RouteSourceId::new("bgp1", 0),
            Arc::new(a2),
        ))
        .await
        .unwrap();

        tokio::time::sleep(Duration::from_millis(80)).await;
        let agg_routes = table.query_routes(Some(summary)).await.unwrap();
        assert_eq!(agg_routes.len(), 1);
        assert_eq!(agg_routes[0].routes[0].attrs.source, RouteSource::Aggregated);
        // Preserves common leading AS_SEQUENCE [65001] and unions remainder into AS_SET [65010, 65020]
        assert_eq!(
            agg_routes[0].routes[0]
                .attrs
                .ext_attrs
                .get(&ExtAttrKey::BgpAsPath),
            Some(&ExtAttrValue::AsPath(vec![
                AsPathSegment::AsSequence(vec![65001]),
                AsPathSegment::AsSet(vec![65010, 65020]),
            ]))
        );
        // Worst ORIGIN (Incomplete=2) and NO_EXPORT community preserved
        assert_eq!(
            agg_routes[0].routes[0]
                .attrs
                .ext_attrs
                .get(&ExtAttrKey::BgpOrigin),
            Some(&ExtAttrValue::U32(2))
        );
        assert_eq!(
            agg_routes[0].routes[0]
                .attrs
                .ext_attrs
                .get(&ExtAttrKey::BgpCommunity),
            Some(&ExtAttrValue::Communities(vec![(0xFFFF, 0xFF01)]))
        );

        // Withdraw both contributors -> summary automatically withdrawn
        ch.withdraw(c1, RouteSourceId::new("bgp1", 0)).await.unwrap();
        ch.withdraw(c2, RouteSourceId::new("bgp1", 0)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(table.query_routes(Some(summary)).await.unwrap().is_empty());

        daemon.shutdown().await;
    }
}
