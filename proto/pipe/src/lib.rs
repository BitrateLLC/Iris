//! Transparent Inter-table Pipe protocol (analogous to BIRD's `proto/pipe`).
//!
//! Features:
//! - Preserves original `RouteSourceId` so downstream filters can match original `proto`
//! - Tracks visited routing tables via `ExtAttrKey::PipeTrace` to prevent multi-table cycles (e.g. A<->B<->C<->A)
//! - Properly withdraws previously forwarded routes if optimal route switches to one coming from the peer table

use std::collections::HashMap;
use std::sync::Arc;
use std::time::SystemTime;

use anyhow::Context;
use async_trait::async_trait;
use iris_core::{ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext};
use iris_filter::{AcceptAllFilter, RouteFilter};
use iris_rib::{ChannelConfig, RouteEvent};
use iris_types::{ExtAttrKey, ExtAttrValue, NetAddr, ProtoClass, RouteEntry, RouteSourceId};
use tokio::sync::mpsc;
use tracing::{debug, info};

pub struct PipeProtocol {
    name: String,
    table: String,
    peer_table: String,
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
            import_filter,
            export_filter,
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

/// Clones `route` transparently while appending `src_table` to its `PipeTrace`.
fn tag_forwarded(route: &RouteEntry, src_table: &str) -> RouteEntry {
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
            ..ChannelConfig::new(format!("{}:main", self.name))
        }
    }

    async fn run(
        self: Box<Self>,
        mut ctx: ProtocolContext,
        mut cmd_rx: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        let since = SystemTime::now();
        let peer_handle = ctx
            .tables
            .get(&self.peer_table)
            .await
            .with_context(|| {
                format!(
                    "pipe '{}' peer_table '{}' not found",
                    self.name, self.peer_table
                )
            })?;

        let mut peer_channel = peer_handle
            .attach_channel(ChannelConfig {
                name: format!("{}:peer", self.name),
                in_filter: Arc::new(AcceptAllFilter),
                out_filter: Arc::clone(&self.import_filter),
                export_enabled: true,
                ..ChannelConfig::new(format!("{}:peer", self.name))
            })
            .await?;

        // Track exact `RouteSourceId` forwarded per prefix so source changes/withdraws never leave ghosts
        let mut forwarded_to_peer: HashMap<NetAddr, RouteSourceId> = HashMap::new();
        let mut forwarded_to_main: HashMap<NetAddr, RouteSourceId> = HashMap::new();

        info!(
            protocol = %self.name,
            main = %self.table,
            peer = %self.peer_table,
            "transparent pipe connected"
        );

        loop {
            tokio::select! {
                _ = ctx.cancel.cancelled() => {
                    debug!(protocol = %self.name, "cancelled");
                    break;
                }
                ev = ctx.channel.recv_event() => {
                    let Some(ev) = ev else { break; };
                    if let RouteEvent::RouteChanged { prefix, new, .. } = ev {
                        match new {
                            Some(route) if !trace_contains(&route, &self.peer_table) => {
                                // If optimal route changed source, withdraw old source in peer first
                                if let Some(prev_src) = forwarded_to_peer.get(&prefix) {
                                    if *prev_src != route.source {
                                        let _ = peer_channel.withdraw(prefix, prev_src.clone()).await;
                                    }
                                }
                                let forwarded = tag_forwarded(&route, &self.table);
                                if peer_channel.update(forwarded).await.is_ok() {
                                    forwarded_to_peer.insert(prefix, route.source);
                                }
                            }
                            _ => {
                                // Either withdrawn OR optimal route came from peer_table:
                                // MUST withdraw any previously forwarded route in peer_table to avoid ghosts!
                                if let Some(prev_src) = forwarded_to_peer.remove(&prefix) {
                                    let _ = peer_channel.withdraw(prefix, prev_src).await;
                                }
                            }
                        }
                    }
                }
                ev = peer_channel.recv_event() => {
                    let Some(ev) = ev else { break; };
                    if let RouteEvent::RouteChanged { prefix, new, .. } = ev {
                        match new {
                            Some(route) if !trace_contains(&route, &self.table) => {
                                if let Some(prev_src) = forwarded_to_main.get(&prefix) {
                                    if *prev_src != route.source {
                                        let _ = ctx.channel.withdraw(prefix, prev_src.clone()).await;
                                    }
                                }
                                let forwarded = tag_forwarded(&route, &self.peer_table);
                                if ctx.channel.update(forwarded).await.is_ok() {
                                    forwarded_to_main.insert(prefix, route.source);
                                }
                            }
                            _ => {
                                if let Some(prev_src) = forwarded_to_main.remove(&prefix) {
                                    let _ = ctx.channel.withdraw(prefix, prev_src).await;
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
                                class: ProtoClass::Pipe,
                                table: format!("{} <-> {}", self.table, self.peer_table),
                                state: ProtoState::Up,
                                info: format!(
                                    "->peer:{}, ->main:{}",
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
    async fn transparent_pipe_prevents_ghosts_and_three_table_cycles() {
        let daemon = IrisDaemon::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Arc::new(MemoryKernelBackend::new()),
        );
        let t_a = daemon.create_table("tab_a", AddrFamily::Ipv4).await.unwrap();
        let t_b = daemon.create_table("tab_b", AddrFamily::Ipv4).await.unwrap();
        let t_c = daemon.create_table("tab_c", AddrFamily::Ipv4).await.unwrap();

        // Form a 3-table ring: A <-> B <-> C <-> A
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
            Arc::new(RouteAttrs::new(100, RouteSource::Static, RouteDest::Blackhole)),
        ))
        .await
        .unwrap();

        tokio::time::sleep(Duration::from_millis(100)).await;
        // All 3 tables converge cleanly with original source name preserved
        for t in [&t_a, &t_b, &t_c] {
            let rs = t.query_routes(Some(pfx)).await.unwrap();
            assert_eq!(rs.len(), 1);
            assert_eq!(rs[0].routes[0].source.proto_name, "src_a");
        }

        // Inject higher-pref route in B -> must withdraw old forwarded copy from B without ghost!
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
            Arc::new(RouteAttrs::new(200, RouteSource::Static, RouteDest::Blackhole)),
        ))
        .await
        .unwrap();

        tokio::time::sleep(Duration::from_millis(100)).await;
        let in_b = t_b.query_routes(Some(pfx)).await.unwrap();
        assert_eq!(in_b[0].routes[0].source.proto_name, "src_b");
        // src_a ghost should have been withdrawn from tab_b once tab_a's best became src_b
        assert!(!in_b[0].routes.iter().any(|r| r.source.proto_name == "src_a"));

        daemon.shutdown().await;
    }
}
