//! Direct interface route protocol.
//!
//! Discovers active OS network interfaces and imports directly connected subnet routes
//! into a routing table, automatically withdrawing routes when interfaces go down.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use iris_core::{ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext};
use iris_filter::RouteFilter;
use iris_rib::ChannelConfig;
use iris_types::{
    AddrFamily, Nexthop, ProtoClass, RouteAttrs, RouteDest, RouteEntry, RouteSource, RouteSourceId,
    VIRTUAL_LINK_V4, VIRTUAL_LINK_V6,
};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

pub struct DirectProtocol {
    name: String,
    table: String,
    family: AddrFamily,
    preference: u16,
    scan_interval: Duration,
    /// Optional include glob patterns (e.g. `["eth*", "ens*"]`). Empty means include all.
    interfaces: Vec<String>,
    /// Optional exclude glob patterns (e.g. `["lo", "docker*"]`).
    exclude: Vec<String>,
    in_filter: Arc<dyn RouteFilter>,
}

impl DirectProtocol {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: impl Into<String>,
        table: impl Into<String>,
        family: AddrFamily,
        preference: u16,
        scan_interval: Duration,
        interfaces: Vec<String>,
        exclude: Vec<String>,
        in_filter: Arc<dyn RouteFilter>,
    ) -> Self {
        Self {
            name: name.into(),
            table: table.into(),
            family,
            preference,
            scan_interval,
            interfaces,
            exclude,
            in_filter,
        }
    }

    fn iface_allowed(&self, ifname: &str) -> bool {
        if self
            .exclude
            .iter()
            .any(|pat| iris_types::interface_matches(pat, ifname))
        {
            return false;
        }
        if self.interfaces.is_empty() {
            // Virtual addresses move between routers, so they are only imported on request.
            return !ifname.starts_with(VIRTUAL_LINK_V4) && !ifname.starts_with(VIRTUAL_LINK_V6);
        }
        self.interfaces
            .iter()
            .any(|pat| iris_types::interface_matches(pat, ifname))
    }

    async fn scan_interfaces(&self, ctx: &ProtocolContext) -> anyhow::Result<usize> {
        let ifaces = ctx.list_interfaces().await?;
        ctx.channel.begin_refresh().await?;

        let mut count = 0usize;
        for iface in ifaces {
            if !iface.up || !self.iface_allowed(&iface.name) {
                continue;
            }
            for addr in iface.addrs {
                if addr.family() != self.family {
                    continue;
                }
                // DEV-3: Skip loopback (127.0.0.0/8, ::1/128) and IPv6
                // link-local (fe80::/10) addresses while importing non-loopback addresses on `lo`.
                match addr {
                    iris_types::NetAddr::V4(v4) if v4.network().is_loopback() => continue,
                    iris_types::NetAddr::V6(v6)
                        if v6.network().is_loopback()
                            || (v6.network().segments()[0] & 0xffc0) == 0xfe80 =>
                    {
                        continue;
                    }
                    _ => {}
                }
                let mut raw_attrs = RouteAttrs::new(
                    self.preference,
                    RouteSource::Direct,
                    RouteDest::Unicast(vec![Nexthop::dev(iface.name.clone())].into()),
                );
                let local_ip = match addr {
                    iris_types::NetAddr::V4(v4) => std::net::IpAddr::V4(v4.addr()),
                    iris_types::NetAddr::V6(v6) | iris_types::NetAddr::V6From(v6, _) => {
                        std::net::IpAddr::V6(v6.addr())
                    }
                };
                // REV-17: Only mark `from = Some(local_ip)` for OUR OWN local interface addresses,
                // NOT for P2P peer addresses (`iface.peer_addrs`), so HostCache accepts P2P peers as next-hops!
                if !iface.peer_addrs.contains(&addr) {
                    raw_attrs.from = Some(local_ip);
                }
                let attrs = ctx.interner.intern(raw_attrs);
                let entry = RouteEntry::new(
                    addr.trunc(),
                    RouteSourceId::new(self.name.clone(), u64::from(iface.index)),
                    attrs,
                );
                ctx.channel.update(entry).await?;
                count += 1;
            }
        }

        ctx.channel.end_refresh().await?;
        Ok(count)
    }
}

#[async_trait]
impl Protocol for DirectProtocol {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Direct
    }

    fn table_name(&self) -> &str {
        &self.table
    }

    fn channel_config(&self) -> ChannelConfig {
        ChannelConfig {
            name: self.name.clone(),
            in_filter: Arc::clone(&self.in_filter),
            export_enabled: false,
            ..ChannelConfig::new(self.name.clone())
        }
    }

    async fn run(
        self: Box<Self>,
        ctx: ProtocolContext,
        mut cmd_rx: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        let since = SystemTime::now();
        let mut last_count = match self.scan_interfaces(&ctx).await {
            Ok(n) => {
                info!(protocol = %self.name, table = %self.table, routes = n, "initial direct interface scan complete");
                n
            }
            Err(err) => {
                warn!(protocol = %self.name, error = %err, "initial direct interface scan failed");
                0
            }
        };

        let mut ticker = tokio::time::interval(self.scan_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;

        let mut if_events = ctx.kernel.subscribe_interface_events();

        loop {
            let nl_fut = async {
                match if_events.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending::<Option<()>>().await,
                }
            };

            tokio::select! {
                _ = ctx.cancel.cancelled() => {
                    debug!(protocol = %self.name, "cancelled, detaching channel");
                    break;
                }
                ev = nl_fut => {
                    if ev.is_some() {
                        debug!(protocol = %self.name, "Netlink link/addr event -> rescanning interfaces");
                        match self.scan_interfaces(&ctx).await {
                            Ok(n) => last_count = n,
                            Err(err) => warn!(protocol = %self.name, error = %err, "event-triggered interface scan failed"),
                        }
                    } else {
                        if_events = None;
                    }
                }
                _ = ticker.tick() => {
                    match self.scan_interfaces(&ctx).await {
                        Ok(n) => last_count = n,
                        Err(err) => warn!(protocol = %self.name, error = %err, "periodic interface scan failed"),
                    }
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(ProtoCmd::GetStatus(reply)) => {
                            let _ = reply.send(ProtoStatus {
                                name: self.name.clone(),
                                class: ProtoClass::Direct,
                                table: self.table.clone(),
                                state: ProtoState::Up,
                                info: format!("{last_count} connected subnets"),
                                since,
                            });
                        }
                        Some(ProtoCmd::Reload(reply)) => {
                            let res = match self.scan_interfaces(&ctx).await {
                                Ok(n) => {
                                    last_count = n;
                                    Ok(())
                                }
                                Err(e) => Err(e.to_string()),
                            };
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
    use iris_types::{InterfaceInfo, NetAddr};
    use std::net::Ipv4Addr;
    use std::str::FromStr;

    #[tokio::test]
    async fn imports_connected_subnets_with_interface_filters() {
        let backend = Arc::new(MemoryKernelBackend::with_interfaces(vec![
            InterfaceInfo {
                index: 1,
                name: "lo".into(),
                up: true,
                mtu: 65536,
                carrier: true,
                addrs: vec![NetAddr::from_str("127.0.0.1/8").unwrap()],
                ..Default::default()
            },
            InterfaceInfo {
                index: 2,
                name: "eth0".into(),
                up: true,
                mtu: 1500,
                carrier: true,
                addrs: vec![
                    NetAddr::from_str("10.0.1.5/24").unwrap(),
                    NetAddr::from_str("2001:db8::5/64").unwrap(),
                ],
                ..Default::default()
            },
            InterfaceInfo {
                index: 3,
                name: "eth1".into(),
                up: false,
                mtu: 1500,
                carrier: true,
                addrs: vec![NetAddr::from_str("10.0.2.5/24").unwrap()],
                ..Default::default()
            },
        ]));

        let daemon = IrisDaemon::new(Ipv4Addr::new(10, 0, 0, 1), backend);
        let table = daemon
            .create_table("main4", AddrFamily::Ipv4)
            .await
            .unwrap();

        let direct = DirectProtocol::new(
            "direct4",
            "main4",
            AddrFamily::Ipv4,
            240,
            Duration::from_secs(30),
            vec!["eth*".into()],
            vec!["lo".into()],
            Arc::new(AcceptAllFilter),
        );
        daemon.spawn_protocol(Box::new(direct)).await.unwrap();

        tokio::time::sleep(Duration::from_millis(50)).await;
        let routes = table.query_routes(None).await.unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].prefix, NetAddr::from_str("10.0.1.0/24").unwrap());
        assert_eq!(
            routes[0].routes[0].attrs.dest,
            RouteDest::Unicast(vec![Nexthop::dev("eth0")].into())
        );

        daemon.shutdown().await;
    }
}
