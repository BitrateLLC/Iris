//! Static routing protocol (analogous to BIRD's `proto/static`).

use std::sync::Arc;
use std::time::SystemTime;

use async_trait::async_trait;
use iris_core::{ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext};
use iris_filter::RouteFilter;
use iris_rib::ChannelConfig;
use iris_types::{
    NetAddr, ProtoClass, RouteAttrs, RouteDest, RouteEntry, RouteSource, RouteSourceId,
};
use tokio::sync::mpsc;
use tracing::{debug, info};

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
    routes: Vec<StaticRouteSpec>,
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
            routes,
        }
    }

    async fn announce_all(&self, ctx: &ProtocolContext) -> anyhow::Result<()> {
        ctx.channel.begin_refresh().await?;
        for spec in &self.routes {
            let pref = spec.preference.unwrap_or(self.default_preference);
            let attrs = ctx.interner.intern(RouteAttrs::new(
                pref,
                RouteSource::Static,
                spec.dest.clone(),
            ));
            let entry =
                RouteEntry::new(spec.prefix, RouteSourceId::new(self.name.clone(), 0), attrs);
            ctx.channel.update(entry).await?;
        }
        ctx.channel.end_refresh().await?;
        Ok(())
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
            ..ChannelConfig::new(self.name.clone())
        }
    }

    async fn run(
        self: Box<Self>,
        ctx: ProtocolContext,
        mut cmd_rx: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        let since = SystemTime::now();
        self.announce_all(&ctx).await?;
        info!(
            protocol = %self.name,
            table = %self.table,
            count = self.routes.len(),
            "announced static routes"
        );

        loop {
            tokio::select! {
                _ = ctx.cancel.cancelled() => {
                    debug!(protocol = %self.name, "cancelled, detaching channel");
                    break;
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(ProtoCmd::GetStatus(reply)) => {
                            let _ = reply.send(ProtoStatus {
                                name: self.name.clone(),
                                class: ProtoClass::Static,
                                table: self.table.clone(),
                                state: ProtoState::Up,
                                info: format!("{} static routes", self.routes.len()),
                                since,
                            });
                        }
                        Some(ProtoCmd::Reload(reply)) => {
                            let res = self.announce_all(&ctx).await.map_err(|e| e.to_string());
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
