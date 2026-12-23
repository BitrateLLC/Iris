//! Static routing protocol (analogous to BIRD's `proto/static`).

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use iris_core::{ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext};
use iris_filter::RouteFilter;
use iris_rib::{ChannelConfig, ChannelLimit};
use iris_types::{
    InterfaceInfo, NetAddr, ProtoClass, RouteAttrs, RouteDest, RouteEntry, RouteSource,
    RouteSourceId,
};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

#[derive(Debug, Clone)]
pub struct StaticRouteSpec {
    pub prefix: NetAddr,
    pub dest: RouteDest,
    pub preference: Option<u16>,
}

pub struct StaticProtocol {
    name: String,
    table: String,
    default_preference: u16,
    in_filter: Arc<dyn RouteFilter>,
    keep_filtered: bool,
    import_limit: Option<ChannelLimit>,
    routes: Vec<StaticRouteSpec>,
}

/// DEV-1 / BIRD2 `static`: Validates whether a static route destination is reachable via active OS interfaces.
/// When `ifaces` is empty (e.g. unpopulated in-memory dry-run backend), routes pass through unmodified.
fn resolve_static_dest(dest: &RouteDest, ifaces: &[InterfaceInfo]) -> Option<RouteDest> {
    if ifaces.is_empty() {
        return Some(dest.clone());
    }
    match dest {
        RouteDest::Blackhole | RouteDest::Unreachable | RouteDest::Prohibit => Some(dest.clone()),
        RouteDest::Unicast(nhs) => {
            let mut active = Vec::with_capacity(nhs.len());
            for nh in nhs {
                let reachable = match (&nh.gateway, &nh.interface) {
                    (Some(gw), Some(ifname)) => ifaces.iter().any(|ifi| {
                        ifi.up
                            && ifi.name == *ifname
                            && (nh.onlink
                                || gw.is_loopback()
                                || ifi.addrs.iter().any(|a| a.contains_ip(*gw)))
                    }),
                    (Some(gw), None) => {
                        gw.is_loopback()
                            || ifaces.iter().any(|ifi| {
                                ifi.up && ifi.addrs.iter().any(|a| a.contains_ip(*gw))
                            })
                    }
                    (None, Some(ifname)) => {
                        ifaces.iter().any(|ifi| ifi.up && ifi.name == *ifname)
                    }
                    (None, None) => false,
                };
                if reachable {
                    active.push(nh.clone());
                }
            }
            if active.is_empty() {
                None
            } else {
                Some(RouteDest::Unicast(active))
            }
        }
    }
}

impl StaticProtocol {
    pub fn new(
        name: impl Into<String>,
        table: impl Into<String>,
        default_preference: u16,
        in_filter: Arc<dyn RouteFilter>,
        routes: Vec<StaticRouteSpec>,
    ) -> Self {
        Self {
            name: name.into(),
            table: table.into(),
            default_preference,
            in_filter,
            keep_filtered: false,
            import_limit: None,
            routes,
        }
    }

    pub fn with_keep_filtered(mut self, keep_filtered: bool) -> Self {
        self.keep_filtered = keep_filtered;
        self
    }

    pub fn with_import_limit(mut self, import_limit: Option<ChannelLimit>) -> Self {
        self.import_limit = import_limit;
        self
    }

    async fn announce_all(&self, ctx: &ProtocolContext) -> anyhow::Result<usize> {
        // REV-27: Never silently fall back to empty interface list on Netlink error (which would
        // bypass gateway reachability checks and install unreachable static routes!).
        let mut ifaces_opt = None;
        for attempt in 0..4u32 {
            match ctx.kernel.list_interfaces().await {
                Ok(list) => {
                    ifaces_opt = Some(list);
                    break;
                }
                Err(err) => {
                    warn!(
                        protocol = %self.name,
                        attempt,
                        error = %err,
                        "static protocol failed querying OS interfaces"
                    );
                    if attempt < 3 {
                        tokio::time::sleep(Duration::from_millis(50 * u64::from(attempt + 1)))
                            .await;
                    }
                }
            }
        }
        let Some(ifaces) = ifaces_opt else {
            anyhow::bail!(
                "static '{}' could not query OS interfaces after retries; skipping route sync",
                self.name
            );
        };
        ctx.channel.begin_refresh().await?;
        let mut active_count = 0usize;
        for (idx, spec) in self.routes.iter().enumerate() {
            let Some(resolved_dest) = resolve_static_dest(&spec.dest, &ifaces) else {
                debug!(
                    protocol = %self.name,
                    prefix = %spec.prefix,
                    "DEV-1: skipping static route with unreachable gateway/down interface"
                );
                continue;
            };
            let pref = spec.preference.unwrap_or(self.default_preference);
            let attrs = ctx.interner.intern(RouteAttrs::new(
                pref,
                RouteSource::Static,
                resolved_dest,
            ));
            // DEV-2: Distinct path_id per configured route entry so multiple static routes for
            // the same prefix coexist in the RIB (matching BIRD2) instead of overwriting each other!
            let entry = RouteEntry::new(
                spec.prefix,
                RouteSourceId::new(self.name.clone(), idx as u64),
                attrs,
            );
            ctx.channel.update(entry).await?;
            active_count += 1;
        }
        ctx.channel.end_refresh().await?;
        Ok(active_count)
    }
}

#[async_trait]
impl Protocol for StaticProtocol {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Static
    }

    fn table_name(&self) -> &str {
        &self.table
    }

    fn channel_config(&self) -> ChannelConfig {
        ChannelConfig {
            name: self.name.clone(),
            in_filter: Arc::clone(&self.in_filter),
            export_enabled: false,
            keep_filtered: self.keep_filtered,
            import_limit: self.import_limit,
            ..ChannelConfig::new(self.name.clone())
        }
    }

    async fn run(
        self: Box<Self>,
        ctx: ProtocolContext,
        mut cmd_rx: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        let since = SystemTime::now();
        let mut active_count = self.announce_all(&ctx).await?;
        info!(
            protocol = %self.name,
            table = %self.table,
            active = active_count,
            configured = self.routes.len(),
            "announced static routes"
        );

        let mut iface_events = ctx.kernel.subscribe_interface_events();
        let mut rescan_tick = tokio::time::interval(Duration::from_secs(5));
        rescan_tick.tick().await;

        loop {
            let poll_fallback = iface_events.is_none();
            let iface_fut = async {
                match iface_events.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = ctx.cancel.cancelled() => {
                    debug!(protocol = %self.name, "cancelled, detaching channel");
                    break;
                }
                ev = iface_fut => {
                    if ev.is_some() {
                        if let Ok(cnt) = self.announce_all(&ctx).await {
                            active_count = cnt;
                        }
                    } else {
                        iface_events = None;
                    }
                }
                _ = rescan_tick.tick(), if poll_fallback => {
                    if let Ok(cnt) = self.announce_all(&ctx).await {
                        active_count = cnt;
                    }
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(ProtoCmd::GetStatus(reply)) => {
                            let _ = reply.send(ProtoStatus {
                                name: self.name.clone(),
                                class: ProtoClass::Static,
                                table: self.table.clone(),
                                state: ProtoState::Up,
                                info: format!("{active_count}/{} static routes active", self.routes.len()),
                                since,
                            });
                        }
                        Some(ProtoCmd::Reload(reply)) => {
                            let res = self.announce_all(&ctx).await.map(|cnt| {
                                active_count = cnt;
                            }).map_err(|e| e.to_string());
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
    use iris_types::{AddrFamily, Nexthop};
    use std::net::{IpAddr, Ipv4Addr};
    use std::str::FromStr;

    #[tokio::test]
    async fn dev1_and_dev2_static_gateway_reachability_and_duplicate_prefix_retention() {
        let kernel = Arc::new(MemoryKernelBackend::new());
        kernel.set_interfaces(vec![InterfaceInfo {
            index: 2,
            name: "eth0".into(),
            up: true,
            mtu: 1500,
            carrier: true,
            addrs: vec![NetAddr::from_str("10.0.1.1/24").unwrap()],
            peer_addrs: Vec::new(),
        }]);

        let daemon = IrisDaemon::new(Ipv4Addr::new(10, 0, 0, 1), kernel.clone());
        let tbl = daemon
            .create_table("master4", AddrFamily::Ipv4)
            .await
            .unwrap();

        let pfx = NetAddr::from_str("198.51.100.0/24").unwrap();
        let unreachable_pfx = NetAddr::from_str("203.0.113.0/24").unwrap();
        let proto = StaticProtocol::new(
            "static4",
            "master4",
            200,
            Arc::new(AcceptAllFilter),
            vec![
                // DEV-2: Two distinct static routes for the same prefix -> both retained!
                StaticRouteSpec {
                    prefix: pfx,
                    dest: RouteDest::Unicast(vec![Nexthop::via(IpAddr::V4(Ipv4Addr::new(
                        10, 0, 1, 2,
                    )))]),
                    preference: Some(200),
                },
                StaticRouteSpec {
                    prefix: pfx,
                    dest: RouteDest::Unicast(vec![Nexthop::via(IpAddr::V4(Ipv4Addr::new(
                        10, 0, 1, 3,
                    )))]),
                    preference: Some(180),
                },
                // DEV-1: Gateway 172.16.99.1 is NOT on any connected subnet -> must not be announced!
                StaticRouteSpec {
                    prefix: unreachable_pfx,
                    dest: RouteDest::Unicast(vec![Nexthop::via(IpAddr::V4(Ipv4Addr::new(
                        172, 16, 99, 1,
                    )))]),
                    preference: None,
                },
            ],
        );

        daemon.spawn_protocol(Box::new(proto)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;

        let routes = tbl.query_routes(Some(pfx)).await.unwrap();
        assert_eq!(
            routes[0].routes.len(),
            2,
            "DEV-2: both static routes for the same prefix must be retained"
        );
        assert!(
            tbl.query_routes(Some(unreachable_pfx))
                .await
                .unwrap()
                .is_empty(),
            "DEV-1: static route with off-subnet gateway must not be announced"
        );

        // Bring eth0 down -> reload withdraws reachable static routes immediately
        kernel.set_interfaces(vec![InterfaceInfo {
            index: 2,
            name: "eth0".into(),
            up: false,
            mtu: 1500,
            carrier: true,
            addrs: vec![NetAddr::from_str("10.0.1.1/24").unwrap()],
            peer_addrs: Vec::new(),
        }]);
        daemon.reload_protocol("static4").await.unwrap();
        assert!(
            tbl.query_routes(Some(pfx)).await.unwrap().is_empty(),
            "DEV-1: static routes must be withdrawn when interface goes down"
        );

        daemon.shutdown().await;
    }
}
