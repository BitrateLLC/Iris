//! Transparent / Opaque Inter-table Pipe protocol.
//!
//! Features:
//! - Transparent mode (`ExportMode::All`) mirrors ALL valid paths (including backups) across tables
//! - Preserves original `RouteSourceId` so downstream filters can match original `proto`
//! - Tracks visited routing tables via `ExtAttrKey::PipeTrace` to prevent multi-table cycles (e.g. A<->B<->C<->A)
//! - Properly withdraws previously forwarded routes on source changes or withdrawals (zero ghosts)

use std::collections::HashSet;
use std::sync::Arc;
use std::time::SystemTime;

use anyhow::Context;
use async_trait::async_trait;
use iris_core::{ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext};
use iris_filter::{AcceptAllFilter, RouteFilter};
use iris_rib::{AttrInterner, ChannelConfig, ExportMode, RouteEvent};
use iris_types::{ExtAttrKey, ExtAttrValue, NetAddr, ProtoClass, RouteEntry, RouteSourceId};
use tokio::sync::mpsc;
use tracing::{debug, info};

pub struct PipeProtocol {
    name: String,
    table: String,
    peer_table: String,
    transparent: bool,
    export_filter: Arc<dyn RouteFilter>,
    import_filter: Arc<dyn RouteFilter>,
}

impl PipeProtocol {
    pub fn new(
        name: impl Into<String>,
        table: impl Into<String>,
        peer_table: impl Into<String>,
        import_filter: Arc<dyn RouteFilter>,
        export_filter: Arc<dyn RouteFilter>,
    ) -> Self {
        Self {
            name: name.into(),
            table: table.into(),
            peer_table: peer_table.into(),
            transparent: true,
            import_filter,
            export_filter,
        }
    }

    pub fn with_transparent(mut self, transparent: bool) -> Self {
        self.transparent = transparent;
        self
    }

    fn export_mode(&self) -> ExportMode {
        if self.transparent {
            ExportMode::All
        } else {
            ExportMode::Optimal
        }
    }
}

/// Checks if `route` has already traversed `dst_table` (preventing 2-table and N-table pipe loops).
fn trace_contains(route: &RouteEntry, dst_table: &str) -> bool {
    match route.attrs.ext_attrs.get(&ExtAttrKey::PipeTrace) {
        Some(ExtAttrValue::StringList(tables)) => tables.iter().any(|t| t == dst_table),
        _ => false,
    }
}

/// Clones `route` transparently while appending `src_table` to its `PipeTrace` and interning attrs.
fn tag_forwarded(route: &RouteEntry, src_table: &str, interner: &AttrInterner) -> RouteEntry {
    let mut forwarded = route.clone();
    let attrs = forwarded.attrs_mut();
    match attrs.ext_attrs.get_mut(&ExtAttrKey::PipeTrace) {
        Some(ExtAttrValue::StringList(tables)) => {
            if !tables.iter().any(|t| t == src_table) {
                tables.push(src_table.to_string());
            }
        }
        _ => {
            attrs.ext_attrs.insert(
                ExtAttrKey::PipeTrace,
                ExtAttrValue::StringList(vec![src_table.to_string()]),
            );
        }
    }
    forwarded.attrs = interner.intern_arc(forwarded.attrs);
    forwarded
}

#[async_trait]
impl Protocol for PipeProtocol {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Pipe
    }

    fn table_name(&self) -> &str {
        &self.table
    }

    fn referenced_tables(&self) -> Vec<String> {
        vec![self.table.clone(), self.peer_table.clone()]
    }

    fn channel_config(&self) -> ChannelConfig {
        ChannelConfig {
            name: format!("{}:main", self.name),
            in_filter: Arc::new(AcceptAllFilter),
            out_filter: Arc::clone(&self.export_filter),
            export_enabled: true,
            export_mode: self.export_mode(),
            source_specific: true,
            tunnels: false,
            ..ChannelConfig::new(format!("{}:main", self.name))
        }
    }

    async fn run(
        self: Box<Self>,
        mut ctx: ProtocolContext,
        mut cmd_rx: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        let since = SystemTime::now();
        let main_handle =
            ctx.tables.get(&self.table).await.with_context(|| {
                format!("pipe '{}' table '{}' not found", self.name, self.table)
            })?;
        let peer_handle = ctx.tables.get(&self.peer_table).await.with_context(|| {
            format!(
                "pipe '{}' peer_table '{}' not found",
                self.name, self.peer_table
            )
        })?;
        if main_handle.family() != peer_handle.family() {
            anyhow::bail!(
                "pipe '{}' table family mismatch: {} ({}) vs {} ({})",
                self.name,
                self.table,
                main_handle.family(),
                self.peer_table,
                peer_handle.family()
            );
        }

        let mut peer_channel = peer_handle
            .attach_channel(ChannelConfig {
                name: format!("{}:peer", self.name),
                in_filter: Arc::new(AcceptAllFilter),
                out_filter: Arc::clone(&self.import_filter),
                export_enabled: true,
                export_mode: self.export_mode(),
                source_specific: true,
                tunnels: false,
                ..ChannelConfig::new(format!("{}:peer", self.name))
            })
            .await?;

        // Track exact `(prefix, RouteSourceId)` pairs forwarded in each direction
        let mut forwarded_to_peer: HashSet<(NetAddr, RouteSourceId)> = HashSet::new();
        let mut forwarded_to_main: HashSet<(NetAddr, RouteSourceId)> = HashSet::new();

        info!(
            protocol = %self.name,
            main = %self.table,
            peer = %self.peer_table,
            transparent = self.transparent,
            "pipe connected"
        );

        loop {
            tokio::select! {
                _ = ctx.cancel.cancelled() => {
                    debug!(protocol = %self.name, "cancelled");
                    break;
                }
                ev = ctx.channel.recv_event() => {
                    let Some(ev) = ev else { break; };
                    if let RouteEvent::RouteChanged { prefix, new, old } = ev {
                        // In opaque mode (or if source changed for a key), withdraw superseded old source first
                        if let Some(old_rt) = old {
                            let same_source = new.as_ref().is_some_and(|n| {
                                n.source == old_rt.source && !trace_contains(n, &self.peer_table)
                            });
                            if !same_source && forwarded_to_peer.remove(&(prefix, old_rt.source)) {
                                let _ = peer_channel.withdraw(prefix, old_rt.source).await;
                            }
                        }
                        if let Some(route) = new {
                            if !trace_contains(&route, &self.peer_table) {
                                let forwarded = tag_forwarded(&route, &self.table, &ctx.interner);
                                if peer_channel.update(forwarded).await.is_ok() {
                                    forwarded_to_peer.insert((prefix, route.source));
                                }
                            } else if forwarded_to_peer.remove(&(prefix, route.source)) {
                                let _ = peer_channel.withdraw(prefix, route.source).await;
                            }
                        }
                    }
                }
                ev = peer_channel.recv_event() => {
                    let Some(ev) = ev else { break; };
                    if let RouteEvent::RouteChanged { prefix, new, old } = ev {
                        if let Some(old_rt) = old {
                            let same_source = new.as_ref().is_some_and(|n| {
                                n.source == old_rt.source && !trace_contains(n, &self.table)
                            });
                            if !same_source && forwarded_to_main.remove(&(prefix, old_rt.source)) {
                                let _ = ctx.channel.withdraw(prefix, old_rt.source).await;
                            }
                        }
                        if let Some(route) = new {
                            if !trace_contains(&route, &self.table) {
                                let forwarded = tag_forwarded(&route, &self.peer_table, &ctx.interner);
                                if ctx.channel.update(forwarded).await.is_ok() {
                                    forwarded_to_main.insert((prefix, route.source));
                                }
                            } else if forwarded_to_main.remove(&(prefix, route.source)) {
                                let _ = ctx.channel.withdraw(prefix, route.source).await;
                            }
                        }
                    }
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(ProtoCmd::GetStatus(reply)) => {
                            let _ = reply.send(ProtoStatus {
                                name: self.name.clone(),
                                class: ProtoClass::Pipe,
                                table: format!("{} <-> {}", self.table, self.peer_table),
                                state: ProtoState::Up,
                                info: format!(
                                    "{} ->peer:{}, ->main:{}",
                                    if self.transparent { "transparent" } else { "opaque" },
                                    forwarded_to_peer.len(),
                                    forwarded_to_main.len()
                                ),
                                since,
                            });
                        }
                        Some(ProtoCmd::Reload(reply)) => {
                            let _ = reply.send(Ok(()));
                        }
                        Some(ProtoCmd::Shutdown) | None => break,
                    }
                }
            }
        }

        let _ = peer_channel.detach().await;
        let _ = ctx.channel.detach().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_core::IrisDaemon;
    use iris_sys::memory::MemoryKernelBackend;
    use iris_types::{AddrFamily, RouteAttrs, RouteDest, RouteSource};
    use std::net::Ipv4Addr;
    use std::str::FromStr;
    use std::time::Duration;

    #[tokio::test]
    async fn transparent_pipe_mirrors_backup_paths_and_prevents_three_table_cycles() {
        let daemon = IrisDaemon::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Arc::new(MemoryKernelBackend::new()),
        );
        let t_a = daemon
            .create_table("tab_a", AddrFamily::Ipv4)
            .await
            .unwrap();
        let t_b = daemon
            .create_table("tab_b", AddrFamily::Ipv4)
            .await
            .unwrap();
        let t_c = daemon
            .create_table("tab_c", AddrFamily::Ipv4)
            .await
            .unwrap();

        // Form a 3-table transparent ring: A <-> B <-> C <-> A
        for (name, l, r) in [
            ("p_ab", "tab_a", "tab_b"),
            ("p_bc", "tab_b", "tab_c"),
            ("p_ca", "tab_c", "tab_a"),
        ] {
            daemon
                .spawn_protocol(Box::new(PipeProtocol::new(
                    name,
                    l,
                    r,
                    Arc::new(AcceptAllFilter),
                    Arc::new(AcceptAllFilter),
                )))
                .await
                .unwrap();
        }

        let ch_a = t_a
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("src_a")
            })
            .await
            .unwrap();
        let pfx = NetAddr::from_str("10.1.0.0/16").unwrap();
        ch_a.update(RouteEntry::new(
            pfx,
            RouteSourceId::new("src_a", 0),
            Arc::new(RouteAttrs::new(
                100,
                RouteSource::Static,
                RouteDest::Blackhole,
            )),
        ))
        .await
        .unwrap();

        tokio::time::sleep(Duration::from_millis(100)).await;
        for t in [&t_a, &t_b, &t_c] {
            let rs = t.query_routes(Some(pfx)).await.unwrap();
            assert_eq!(rs.len(), 1);
            assert_eq!(rs[0].routes[0].source.proto_name, "src_a");
        }

        // Inject higher-pref route in B -> transparent pipe keeps src_a as backup alongside src_b!
        let ch_b = t_b
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("src_b")
            })
            .await
            .unwrap();
        ch_b.update(RouteEntry::new(
            pfx,
            RouteSourceId::new("src_b", 0),
            Arc::new(RouteAttrs::new(
                200,
                RouteSource::Static,
                RouteDest::Blackhole,
            )),
        ))
        .await
        .unwrap();

        tokio::time::sleep(Duration::from_millis(100)).await;
        let in_b = t_b.query_routes(Some(pfx)).await.unwrap();
        assert_eq!(in_b[0].routes[0].source.proto_name, "src_b");
        assert!(
            in_b[0]
                .routes
                .iter()
                .any(|r| r.source.proto_name == "src_a")
        );

        // Withdrawing src_a from A must cleanly withdraw it from B and C (zero ghosts)
        ch_a.withdraw(pfx, RouteSourceId::new("src_a", 0))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        for t in [&t_a, &t_b, &t_c] {
            let rs = t.query_routes(Some(pfx)).await.unwrap();
            assert_eq!(rs[0].routes[0].source.proto_name, "src_b");
            assert!(!rs[0].routes.iter().any(|r| r.source.proto_name == "src_a"));
        }

        daemon.shutdown().await;
    }

    #[tokio::test]
    async fn opaque_pipe_withdraws_superseded_route_without_ghosts() {
        let daemon = IrisDaemon::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Arc::new(MemoryKernelBackend::new()),
        );
        let t_a = daemon
            .create_table("tab_a", AddrFamily::Ipv4)
            .await
            .unwrap();
        let t_b = daemon
            .create_table("tab_b", AddrFamily::Ipv4)
            .await
            .unwrap();

        daemon
            .spawn_protocol(Box::new(
                PipeProtocol::new(
                    "p_ab",
                    "tab_a",
                    "tab_b",
                    Arc::new(AcceptAllFilter),
                    Arc::new(AcceptAllFilter),
                )
                .with_transparent(false),
            ))
            .await
            .unwrap();

        let ch_a = t_a
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("src_a")
            })
            .await
            .unwrap();
        let pfx = NetAddr::from_str("10.2.0.0/16").unwrap();
        ch_a.update(RouteEntry::new(
            pfx,
            RouteSourceId::new("src_a", 0),
            Arc::new(RouteAttrs::new(
                100,
                RouteSource::Static,
                RouteDest::Blackhole,
            )),
        ))
        .await
        .unwrap();

        tokio::time::sleep(Duration::from_millis(80)).await;
        let ch_b = t_b
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("src_b")
            })
            .await
            .unwrap();
        ch_b.update(RouteEntry::new(
            pfx,
            RouteSourceId::new("src_b", 0),
            Arc::new(RouteAttrs::new(
                200,
                RouteSource::Static,
                RouteDest::Blackhole,
            )),
        ))
        .await
        .unwrap();

        tokio::time::sleep(Duration::from_millis(80)).await;
        let in_b = t_b.query_routes(Some(pfx)).await.unwrap();
        assert_eq!(in_b[0].routes[0].source.proto_name, "src_b");
        assert!(
            !in_b[0]
                .routes
                .iter()
                .any(|r| r.source.proto_name == "src_a")
        );

        daemon.shutdown().await;
    }
}
