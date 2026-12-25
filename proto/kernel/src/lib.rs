//! Kernel FIB synchronization protocol (analogous to BIRD's `sysdep/unix/krt.c`).
//!
//! Features:
//! - Installs/replaces/deletes optimal RIB routes in Linux kernel tagged with `RTPROT_IRIS`
//! - Handles metric changes safely via delete-then-add (preventing duplicate Linux kernel routes)
//! - Deletes previously installed `RTPROT_IRIS` route if optimal path reverts to a learned kernel route
//! - Supports periodic kernel table reconciliation (`scan_interval`) + real-time Netlink route events

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use iris_core::{ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext};
use iris_filter::RouteFilter;
use iris_rib::{ChannelConfig, ExportMode, RouteEvent};
use iris_sys::{KRT_DEFAULT_METRIC, KernelRoute, RTPROT_IRIS};
use iris_types::{
    AddrFamily, NetAddr, ProtoClass, RouteAttrs, RouteDest, RouteEntry, RouteSource, RouteSourceId,
};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

const DEFAULT_SCAN_SECS: u64 = 20;
/// Linux kernel default IPv6 user route priority (`IP6_RT_PRIO_USER = 1024`) when RTA_PRIORITY is unset.
const IPV6_DEFAULT_METRIC: u32 = 1024;
/// Linux `RTPROT_KERNEL` (2) connected routes managed by `direct`, never learned as foreign kernel routes.
const RTPROT_KERNEL: u8 = 2;

/// KRT-1: Linux omits `RTA_PRIORITY` when IPv4 metric is 0, and defaults IPv6 metric to 1024.
fn metrics_match(family: AddrFamily, actual: Option<u32>, expected: Option<u32>) -> bool {
    let norm = |m: Option<u32>| match (family, m) {
        (AddrFamily::Ipv4, None) => 0,
        (AddrFamily::Ipv6, None) => IPV6_DEFAULT_METRIC,
        (_, Some(v)) => v,
    };
    norm(actual) == norm(expected)
}

/// KRT-2: When comparing expected static/BGP nexthops against kernel readback, Linux automatically
/// resolves `oif` even when the route was installed with only `gateway` (`interface: None`).
fn dests_match(actual: &RouteDest, expected: &RouteDest) -> bool {
    match (actual, expected) {
        (RouteDest::Unicast(a), RouteDest::Unicast(e)) if a.len() == e.len() => {
            a.iter().zip(e.iter()).all(|(ah, eh)| {
                ah.gateway == eh.gateway
                    && ah.weight == eh.weight
                    && (eh.interface.is_none() || ah.interface == eh.interface)
            })
        }
        _ => actual == expected,
    }
}

/// Whether an interface address (which keeps its host bits) is `ip`.
fn has_addr(addr: &NetAddr, ip: IpAddr) -> bool {
    match (addr, ip) {
        (NetAddr::V4(net), IpAddr::V4(ip)) => net.addr() == ip,
        (NetAddr::V6(net), IpAddr::V6(ip)) => net.addr() == ip,
        _ => false,
    }
}

fn needs_delete_before_replace(prefix: NetAddr, prev: &KernelRoute, next: &KernelRoute) -> bool {
    if !metrics_match(prefix.family(), prev.metric, next.metric) {
        return true;
    }
    if prefix.family() == AddrFamily::Ipv6 {
        if std::mem::discriminant(&prev.dest) != std::mem::discriminant(&next.dest) {
            return true;
        }
        // Linux IPv6 NLM_F_REPLACE fails or duplicates when toggling single-hop <-> ECMP multipath
        if let (
            iris_types::RouteDest::Unicast(a),
            iris_types::RouteDest::Unicast(b),
        ) = (&prev.dest, &next.dest)
            && (a.len() > 1) != (b.len() > 1) {
                return true;
            }
    }
    false
}

pub struct KernelProtocol {
    name: String,
    table: String,
    family: AddrFamily,
    kernel_table: u32,
    preference: u16,
    metric: u32,
    scan_time_secs: u64,
    learn: bool,
    persist: bool,
    ecmp_limit: Option<usize>,
    preferred_source: Option<IpAddr>,
    in_filter: Arc<dyn RouteFilter>,
    out_filter: Arc<dyn RouteFilter>,
}

impl KernelProtocol {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: impl Into<String>,
        table: impl Into<String>,
        family: AddrFamily,
        kernel_table: u32,
        preference: u16,
        learn: bool,
        persist: bool,
        ecmp_limit: Option<usize>,
        in_filter: Arc<dyn RouteFilter>,
        out_filter: Arc<dyn RouteFilter>,
    ) -> Self {
        Self {
            name: name.into(),
            table: table.into(),
            family,
            kernel_table,
            preference,
            metric: KRT_DEFAULT_METRIC,
            scan_time_secs: DEFAULT_SCAN_SECS,
            learn,
            persist,
            ecmp_limit,
            preferred_source: None,
            in_filter,
            out_filter,
        }
    }

    pub fn with_metric(mut self, metric: u32) -> Self {
        self.metric = metric;
        self
    }

    pub fn with_scan_time_secs(mut self, secs: u64) -> Self {
        self.scan_time_secs = secs.max(1);
        self
    }

    /// Makes this host use `addr` as its own address for traffic that follows the routes.
    pub fn with_preferred_source(mut self, addr: Option<IpAddr>) -> Self {
        self.preferred_source = addr;
        self
    }

    /// Whether no interface has the preferred source, in which case Linux refuses the routes.
    async fn is_source_missing(&self, ctx: &ProtocolContext, was_missing: bool) -> bool {
        let Some(src) = self.preferred_source else {
            return false;
        };
        let Ok(ifaces) = ctx.list_interfaces().await else {
            return was_missing;
        };
        let missing = !ifaces.is_empty()
            && !ifaces
                .iter()
                .any(|ifi| ifi.up && ifi.addrs.iter().any(|a| has_addr(a, src)));
        if missing && !was_missing {
            warn!(protocol = %self.name, %src, "no interface has the preferred source address; the kernel refuses the routes until one does");
        } else if was_missing && !missing {
            info!(protocol = %self.name, %src, "an interface has the preferred source address now");
        }
        missing
    }

    /// Scans the OS routing table: imports foreign routes (when `learn = true`), reconciles
    /// missing/drifted Iris-owned routes, and when `purge_orphans` is `true` (after initial
    /// `FeedEnd`), deletes stale `RTPROT_IRIS` routes left behind by an earlier crash.
    async fn scan_and_reconcile(
        &self,
        ctx: &ProtocolContext,
        installed: &HashMap<NetAddr, KernelRoute>,
        purge_orphans: bool,
    ) -> anyhow::Result<usize> {
        let kroutes = ctx
            .kernel
            .list_routes(self.family, self.kernel_table)
            .await?;

        let mut iris_in_kernel: HashMap<NetAddr, Vec<&KernelRoute>> = HashMap::new();
        let mut imported = 0usize;

        if self.learn {
            ctx.channel.begin_refresh().await?;
        }
        for kr in &kroutes {
            if kr.protocol == RTPROT_IRIS {
                iris_in_kernel.entry(kr.prefix).or_default().push(kr);
                continue;
            }
            if self.learn && kr.protocol != RTPROT_KERNEL {
                let mut attrs = RouteAttrs::new(self.preference, RouteSource::Kernel, kr.dest.clone());
                attrs.igp_metric = kr.metric;
                let path_id = (u64::from(kr.protocol) << 32) | u64::from(kr.metric.unwrap_or(0));
                let entry = RouteEntry::new(
                    kr.prefix,
                    RouteSourceId::new(self.name.clone(), path_id),
                    ctx.interner.intern(attrs),
                );
                ctx.channel.update(entry).await?;
                imported += 1;
            }
        }
        if self.learn {
            ctx.channel.end_refresh().await?;
        }

        // Reconcile: re-install any expected Iris route missing or drifted in kernel.
        // Also remove any duplicate-metric RTPROT_IRIS entries for the same prefix.
        for (pfx, expected) in installed {
            match iris_in_kernel.get(pfx) {
                Some(actuals) => {
                    let mut exact_match = false;
                    let mut stale_to_delete = Vec::new();
                    for actual in actuals {
                        if !exact_match
                            && dests_match(&actual.dest, &expected.dest)
                            && metrics_match(pfx.family(), actual.metric, expected.metric)
                            && actual.pref_src == expected.pref_src
                        {
                            exact_match = true;
                        } else {
                            stale_to_delete.push(*actual);
                        }
                    }
                    for stale in stale_to_delete {
                        if !exact_match
                            && !needs_delete_before_replace(*pfx, stale, expected)
                        {
                            // Single drifted route that can be replaced in-place
                            continue;
                        }
                        let _ = ctx
                            .kernel
                            .delete_route(self.kernel_table, *pfx, stale.metric)
                            .await;
                    }
                    if !exact_match {
                        debug!(protocol = %self.name, prefix = %pfx, "reconciling drifted Iris kernel route");
                        let _ = ctx.kernel.replace_route(expected).await;
                    }
                }
                None => {
                    debug!(protocol = %self.name, prefix = %pfx, "re-installing missing Iris kernel route");
                    let _ = ctx.kernel.replace_route(expected).await;
                }
            }
        }

        // Purge orphaned RTPROT_IRIS routes left in OS kernel from a previous ungraceful exit
        if purge_orphans {
            for (pfx, actuals) in &iris_in_kernel {
                if !installed.contains_key(pfx) {
                    for actual in actuals {
                        debug!(protocol = %self.name, prefix = %pfx, metric = ?actual.metric, "purging orphaned RTPROT_IRIS kernel route");
                        let _ = ctx
                            .kernel
                            .delete_route(self.kernel_table, *pfx, actual.metric)
                            .await;
                    }
                }
            }
        }

        Ok(imported)
    }
}

#[async_trait]
impl Protocol for KernelProtocol {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Kernel
    }

    fn table_name(&self) -> &str {
        &self.table
    }

    fn channel_config(&self) -> ChannelConfig {
        let export_mode = match self.ecmp_limit {
            Some(max) if max > 1 => ExportMode::Merged { max_nexthops: max },
            _ => ExportMode::Optimal,
        };
        ChannelConfig {
            name: self.name.clone(),
            in_filter: Arc::clone(&self.in_filter),
            out_filter: Arc::clone(&self.out_filter),
            export_enabled: true,
            export_mode,
            source_specific: true,
            tunnels: true,
            ..ChannelConfig::new(self.name.clone())
        }
    }

    async fn run(
        self: Box<Self>,
        mut ctx: ProtocolContext,
        mut cmd_rx: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        let since = SystemTime::now();
        let mut installed: HashMap<NetAddr, KernelRoute> = HashMap::new();
        // Those of them that the kernel did not take
        let mut refused: HashSet<NetAddr> = HashSet::new();
        // The routes of an earlier process, as far as nobody has asked for others yet
        let mut inherited: HashSet<NetAddr> = HashSet::new();
        let mut initial_feed_done = false;
        let mut source_missing = self.is_source_missing(&ctx, false).await;

        if self.learn {
            match self.scan_and_reconcile(&ctx, &installed, false).await {
                Ok(n) => info!(protocol = %self.name, learned = n, "initial kernel route scan complete"),
                Err(e) => warn!(protocol = %self.name, error = %e, "initial kernel route scan failed"),
            }
        }

        let mut scan_tick = tokio::time::interval(Duration::from_secs(self.scan_time_secs));
        scan_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        scan_tick.tick().await;

        let mut rt_events = ctx.kernel.subscribe_route_events();
        let mut if_events = ctx.kernel.subscribe_interface_events();

        while ctx.restart.is_recovering() {
            tokio::select! {
                () = ctx.restart.recovered() => {}
                () = ctx.cancel.cancelled() => break,
                cmd = cmd_rx.recv() => match cmd {
                    Some(ProtoCmd::GetStatus(reply)) => {
                        let missing = ctx.restart.waiting_for().join(", ");
                        let _ = reply.send(ProtoStatus {
                            name: self.name.clone(),
                            class: ProtoClass::Kernel,
                            table: self.table.clone(),
                            state: ProtoState::Start,
                            info: format!("graceful restart: waiting for {missing}"),
                            since,
                        });
                    }
                    Some(ProtoCmd::Reload(reply)) => {
                        let _ = reply.send(Ok(()));
                    }
                    Some(ProtoCmd::Shutdown) | None => break,
                },
            }
        }
        if let Ok(old) = ctx.kernel.list_routes(self.family, self.kernel_table).await {
            let ours = old.into_iter().filter(|r| r.protocol == RTPROT_IRIS);
            installed.extend(ours.map(|r| (r.prefix, r)));
            inherited.extend(installed.keys().copied());
        }

        // After the initial feed, once no more routes come in for a moment
        let mut sweep_old_routes = false;
        loop {
            let sweep = async {
                if sweep_old_routes {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                } else {
                    std::future::pending().await
                }
            };
            let nl_fut = async {
                match rt_events.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending::<Option<()>>().await,
                }
            };
            let if_fut = async {
                match if_events.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending::<Option<()>>().await,
                }
            };

            tokio::select! {
                _ = ctx.cancel.cancelled() => {
                    debug!(protocol = %self.name, "cancelled");
                    break;
                }
                () = sweep => {
                    sweep_old_routes = false;
                    initial_feed_done = true;
                    installed.retain(|prefix, _| !inherited.contains(prefix));
                    inherited.clear();
                    if let Err(err) = self.scan_and_reconcile(&ctx, &installed, true).await {
                        debug!(protocol = %self.name, error = %err, "cannot remove the routes of an earlier process");
                    }
                }
                ev = nl_fut => {
                    if ev.is_some() {
                        // Drain coalesced burst of external Netlink notifications before scanning once
                        if let Some(ref mut rx) = rt_events {
                            while rx.try_recv().is_ok() {}
                        }
                        // KRT-8: Always reconcile on kernel route events (even with learn=false)
                        // so routes flushed by an interface flap are re-installed immediately.
                        let _ = self.scan_and_reconcile(&ctx, &installed, initial_feed_done).await;
                    } else {
                        rt_events = None;
                    }
                }
                ev = if_fut => {
                    if ev.is_some() {
                        if let Some(ref mut rx) = if_events {
                            while rx.try_recv().is_ok() {}
                        }
                        source_missing = self.is_source_missing(&ctx, source_missing).await;
                        let _ = self.scan_and_reconcile(&ctx, &installed, initial_feed_done).await;
                    } else {
                        if_events = None;
                    }
                }
                _ = scan_tick.tick() => {
                    if let Err(err) = self.scan_and_reconcile(&ctx, &installed, initial_feed_done).await {
                        debug!(protocol = %self.name, error = %err, "periodic kernel scan failed");
                    }
                }
                event = ctx.channel.recv_event() => {
                    let Some(ev) = event else {
                        break;
                    };
                    if ctx.restart.is_leaving() {
                        // The other protocols end, too, but their routes stay.
                        break;
                    }
                    match ev {
                        RouteEvent::ImportLimit => {}
                        RouteEvent::FeedBegin => {
                            debug!(protocol = %self.name, "kernel export feed started");
                        }
                        RouteEvent::FeedEnd => {
                            sweep_old_routes = true;
                            debug!(protocol = %self.name, installed = installed.len(), "kernel export feed finished");
                        }
                        RouteEvent::RouteChanged { prefix, new, .. } => {
                            inherited.remove(&prefix);
                            match new {
                                // KRT-7: Only suppress exporting routes learned by THIS kernel
                                // protocol instance (`bird/sysdep/unix/krt.c:942`), allowing
                                // cross-table export between distinct kernel protocols.
                                Some(route) if route.source.proto_name == self.name => {
                                    // Optimal route reverted to our own learned kernel route: remove our RTPROT_IRIS copy!
                                    if let Some(prev) = installed.remove(&prefix)
                                        && let Err(err) = ctx
                                            .kernel
                                            .delete_route(self.kernel_table, prefix, prev.metric)
                                            .await
                                        {
                                            warn!(protocol = %self.name, %prefix, error = %err, "failed removing superseded Iris route from kernel");
                                        }
                                }
                                Some(route) => {
                                    // P0-1 / KRT-6: Use fixed configured kernel metric (default 32,
                                    // matching BIRD2) so Iris routes never overwrite `proto kernel`
                                    // metric-0 connected routes and never flap on IGP cost changes.
                                    let dest = route.attrs.dest.clone();
                                    // A route that discards packets has no use for a source.
                                    let pref_src = self
                                        .preferred_source
                                        .filter(|_| matches!(dest, RouteDest::Unicast(_)));
                                    let kroute = KernelRoute {
                                        table_id: self.kernel_table,
                                        prefix,
                                        dest,
                                        protocol: RTPROT_IRIS,
                                        metric: Some(self.metric),
                                        pref_src,
                                    };
                                    // Often, only the metric of a routing protocol has changed.
                                    if installed.get(&prefix) == Some(&kroute)
                                        && !refused.contains(&prefix)
                                    {
                                        continue;
                                    }
                                    // Linux treats (prefix, priority) as distinct keys: delete old route if metric
                                    // or IPv6 route type / ECMP shape changed.
                                    if let Some(prev) = installed.get(&prefix)
                                        && needs_delete_before_replace(prefix, prev, &kroute) {
                                            let _ = ctx
                                                .kernel
                                                .delete_route(self.kernel_table, prefix, prev.metric)
                                                .await;
                                        }
                                    // KRT-4: Track desired state even if initial netlink call fails
                                    // transiently so periodic/event reconciliation installs the latest
                                    // route instead of reverting to an older cached entry.
                                    match ctx.kernel.replace_route(&kroute).await {
                                        Ok(()) => {
                                            refused.remove(&prefix);
                                        }
                                        Err(err) => {
                                            refused.insert(prefix);
                                            if !source_missing {
                                                warn!(protocol = %self.name, %prefix, error = %err, "failed installing route into kernel (will retry on reconcile)");
                                            }
                                        }
                                    }
                                    installed.insert(prefix, kroute);
                                }
                                None => {
                                    refused.remove(&prefix);
                                    if let Some(prev) = installed.remove(&prefix)
                                        && let Err(err) = ctx
                                            .kernel
                                            .delete_route(self.kernel_table, prefix, prev.metric)
                                            .await
                                        {
                                            warn!(protocol = %self.name, %prefix, error = %err, "failed deleting route from kernel");
                                        }
                                }
                            }
                        }
                    }
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(ProtoCmd::GetStatus(reply)) => {
                            let _ = reply.send(ProtoStatus {
                                name: self.name.clone(),
                                class: ProtoClass::Kernel,
                                table: self.table.clone(),
                                state: ProtoState::Up,
                                info: match self.preferred_source {
                                    Some(src) if source_missing => format!(
                                        "table {} (waiting to install {} routes: no interface has {src})",
                                        self.kernel_table,
                                        installed.len()
                                    ),
                                    _ => format!(
                                        "table {} ({} routes installed)",
                                        self.kernel_table,
                                        installed.len()
                                    ),
                                },
                                since,
                            });
                        }
                        Some(ProtoCmd::Reload(reply)) => {
                            let res = self
                                .scan_and_reconcile(&ctx, &installed, initial_feed_done)
                                .await
                                .map(|_| ())
                                .map_err(|e| e.to_string());
                            let _ = reply.send(res);
                        }
                        Some(ProtoCmd::Shutdown) | None => break,
                    }
                }
            }
        }

        if !self.persist && !ctx.restart.is_leaving() && !installed.is_empty() {
            info!(
                protocol = %self.name,
                count = installed.len(),
                "flushing Iris-installed kernel routes on shutdown"
            );
            for (prefix, kr) in installed {
                if let Err(err) = ctx
                    .kernel
                    .delete_route(self.kernel_table, prefix, kr.metric)
                    .await
                {
                    warn!(protocol = %self.name, %prefix, error = %err, "failed removing route during cleanup");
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
    use iris_sys::{KernelBackend, memory::MemoryKernelBackend};
    use iris_types::{Nexthop, RouteDest};
    use std::net::Ipv4Addr;
    use std::str::FromStr;

    #[tokio::test]
    async fn syncs_rib_routes_to_kernel_and_cleans_up_on_shutdown() {
        let backend = Arc::new(MemoryKernelBackend::new());
        let daemon = IrisDaemon::new(Ipv4Addr::new(10, 0, 0, 1), backend.clone());

        let table = daemon
            .create_table("master4", AddrFamily::Ipv4)
            .await
            .unwrap();

        let kproto = KernelProtocol::new(
            "kernel4",
            "master4",
            AddrFamily::Ipv4,
            254,
            10,
            false,
            false,
            Some(4),
            Arc::new(AcceptAllFilter),
            Arc::new(AcceptAllFilter),
        )
        .with_preferred_source(Some(Ipv4Addr::new(10, 0, 0, 1).into()));
        daemon.spawn_protocol(Box::new(kproto)).await.unwrap();

        let ch = table
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("test_src")
            })
            .await
            .unwrap();
        let pfx = NetAddr::from_str("10.20.0.0/16").unwrap();
        let attrs = Arc::new(RouteAttrs::new(
            200,
            RouteSource::Static,
            RouteDest::Unicast(vec![Nexthop::via("192.168.1.1".parse().unwrap())]),
        ));
        ch.update(RouteEntry::new(
            pfx,
            RouteSourceId::new("test_src", 0),
            attrs,
        ))
        .await
        .unwrap();

        tokio::time::sleep(Duration::from_millis(50)).await;
        let installed = backend.snapshot_routes();
        assert_eq!(installed.len(), 1);
        assert_eq!(installed[0].prefix, pfx);
        assert_eq!(installed[0].protocol, RTPROT_IRIS);
        assert_eq!(installed[0].pref_src, Some("10.0.0.1".parse().unwrap()));

        // A route that lost its source, as when Linux drops the address, is put right.
        backend
            .replace_route(&KernelRoute {
                pref_src: None,
                ..installed[0].clone()
            })
            .await
            .unwrap();
        daemon.reload_protocol("kernel4").await.unwrap();
        assert_eq!(backend.snapshot_routes(), installed);

        daemon.shutdown().await;
        assert!(backend.snapshot_routes().is_empty());
    }
}
