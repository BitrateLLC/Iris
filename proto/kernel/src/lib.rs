//! Kernel FIB synchronization protocol (analogous to BIRD's `sysdep/unix/krt.c`).
//!
//! Features:
//! - Installs/replaces/deletes optimal RIB routes in Linux kernel tagged with `RTPROT_IRIS`
//! - Handles metric changes safely via delete-then-add (preventing duplicate Linux kernel routes)
//! - Deletes previously installed `RTPROT_IRIS` route if optimal path reverts to a learned kernel route
//! - Supports periodic kernel table reconciliation (`scan_interval`) + real-time Netlink route events

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use iris_core::{ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext};
use iris_filter::RouteFilter;
use iris_rib::{ChannelConfig, ExportMode, RouteEvent};
use iris_sys::{KernelRoute, RTPROT_IRIS};
use iris_types::{
    AddrFamily, NetAddr, ProtoClass, RouteAttrs, RouteEntry, RouteSource, RouteSourceId,
};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

const DEFAULT_SCAN_SECS: u64 = 30;

pub struct KernelProtocol {
    name: String,
    table: String,
    family: AddrFamily,
    kernel_table: u32,
    preference: u16,
    learn: bool,
    persist: bool,
    ecmp_limit: Option<usize>,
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
            learn,
            persist,
            ecmp_limit,
            in_filter,
            out_filter,
        }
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

        let mut iris_in_kernel: HashMap<NetAddr, &KernelRoute> = HashMap::new();
        let mut imported = 0usize;

        if self.learn {
            ctx.channel.begin_refresh().await?;
        }
        for kr in &kroutes {
            if kr.protocol == RTPROT_IRIS {
                iris_in_kernel.insert(kr.prefix, kr);
                continue;
            }
            if self.learn {
                let mut attrs = RouteAttrs::new(self.preference, RouteSource::Kernel, kr.dest.clone());
                attrs.igp_metric = kr.metric;
                let entry = RouteEntry::new(
                    kr.prefix,
                    RouteSourceId::new(self.name.clone(), u64::from(kr.protocol)),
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
        // If metric (or IPv6 route type) drifted, delete the old kernel entry first to avoid duplicate routes.
        for (pfx, expected) in installed {
            match iris_in_kernel.get(pfx) {
                Some(actual)
                    if actual.dest == expected.dest && actual.metric == expected.metric => {}
                Some(actual) => {
                    debug!(protocol = %self.name, prefix = %pfx, "reconciling drifted Iris kernel route");
                    if actual.metric != expected.metric
                        || (pfx.family() == AddrFamily::Ipv6
                            && std::mem::discriminant(&actual.dest)
                                != std::mem::discriminant(&expected.dest))
                    {
                        let _ = ctx
                            .kernel
                            .delete_route(self.kernel_table, *pfx, actual.metric)
                            .await;
                    }
                    let _ = ctx.kernel.replace_route(expected).await;
                }
                None => {
                    debug!(protocol = %self.name, prefix = %pfx, "re-installing missing Iris kernel route");
                    let _ = ctx.kernel.replace_route(expected).await;
                }
            }
        }

        // Purge orphaned RTPROT_IRIS routes left in OS kernel from a previous ungraceful exit
        if purge_orphans {
            for (pfx, actual) in &iris_in_kernel {
                if !installed.contains_key(pfx) {
                    debug!(protocol = %self.name, prefix = %pfx, "purging orphaned RTPROT_IRIS kernel route");
                    let _ = ctx
                        .kernel
                        .delete_route(self.kernel_table, *pfx, actual.metric)
                        .await;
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
        let mut initial_feed_done = false;

        if self.learn {
            match self.scan_and_reconcile(&ctx, &installed, false).await {
                Ok(n) => info!(protocol = %self.name, learned = n, "initial kernel route scan complete"),
                Err(e) => warn!(protocol = %self.name, error = %e, "initial kernel route scan failed"),
            }
        }

        let mut scan_tick = tokio::time::interval(Duration::from_secs(DEFAULT_SCAN_SECS));
        scan_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        scan_tick.tick().await;

        let mut rt_events = ctx.kernel.subscribe_route_events();

        loop {
            let nl_fut = async {
                match rt_events.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending::<Option<()>>().await,
                }
            };

            tokio::select! {
                _ = ctx.cancel.cancelled() => {
                    debug!(protocol = %self.name, "cancelled");
                    break;
                }
                ev = nl_fut => {
                    if ev.is_some() {
                        // Drain coalesced burst of external Netlink notifications before scanning once
                        if let Some(ref mut rx) = rt_events {
                            while rx.try_recv().is_ok() {}
                        }
                        if self.learn {
                            let _ = self.scan_and_reconcile(&ctx, &installed, initial_feed_done).await;
                        }
                    } else {
                        rt_events = None;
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
                    match ev {
                        RouteEvent::FeedBegin => {
                            debug!(protocol = %self.name, "kernel export feed started");
                        }
                        RouteEvent::FeedEnd => {
                            initial_feed_done = true;
                            debug!(protocol = %self.name, installed = installed.len(), "kernel export feed finished");
                            // Clean up any orphaned RTPROT_IRIS routes left from an earlier crash
                            if let Err(err) = self.scan_and_reconcile(&ctx, &installed, true).await {
                                debug!(protocol = %self.name, error = %err, "post-feed kernel orphan cleanup failed");
                            }
                        }
                        RouteEvent::RouteChanged { prefix, new, .. } => {
                            match new {
                                Some(route) if route.attrs.source == RouteSource::Kernel => {
                                    // Optimal route reverted to a learned kernel route: remove our RTPROT_IRIS copy!
                                    if let Some(prev) = installed.remove(&prefix) {
                                        if let Err(err) = ctx
                                            .kernel
                                            .delete_route(self.kernel_table, prefix, prev.metric)
                                            .await
                                        {
                                            warn!(protocol = %self.name, %prefix, error = %err, "failed removing superseded Iris route from kernel");
                                        }
                                    }
                                }
                                Some(route) => {
                                    let kroute = KernelRoute {
                                        table_id: self.kernel_table,
                                        prefix,
                                        dest: route.attrs.dest.clone(),
                                        protocol: RTPROT_IRIS,
                                        metric: route.attrs.igp_metric,
                                    };
                                    // Linux treats (prefix, priority) as distinct keys: delete old route if metric changed
                                    if let Some(prev) = installed.get(&prefix) {
                                        if prev.metric != kroute.metric
                                            || (prefix.family() == AddrFamily::Ipv6
                                                && std::mem::discriminant(&prev.dest)
                                                    != std::mem::discriminant(&kroute.dest))
                                        {
                                            let _ = ctx
                                                .kernel
                                                .delete_route(self.kernel_table, prefix, prev.metric)
                                                .await;
                                        }
                                    }
                                    match ctx.kernel.replace_route(&kroute).await {
                                        Ok(()) => {
                                            installed.insert(prefix, kroute);
                                        }
                                        Err(err) => {
                                            warn!(protocol = %self.name, %prefix, error = %err, "failed installing route into kernel");
                                        }
                                    }
                                }
                                None => {
                                    if let Some(prev) = installed.remove(&prefix) {
                                        if let Err(err) = ctx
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
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(ProtoCmd::GetStatus(reply)) => {
                            let _ = reply.send(ProtoStatus {
                                name: self.name.clone(),
                                class: ProtoClass::Kernel,
                                table: self.table.clone(),
                                state: ProtoState::Up,
                                info: format!(
                                    "table {} ({} routes installed)",
                                    self.kernel_table,
                                    installed.len()
                                ),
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

        if !self.persist && !installed.is_empty() {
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
    use iris_sys::memory::MemoryKernelBackend;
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
        );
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

        daemon.shutdown().await;
        assert!(backend.snapshot_routes().is_empty());
    }
}
