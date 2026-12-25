use async_trait::async_trait;
use iris_rib::ChannelConfig;
use iris_types::{ProtoClass, Vrf};
use tokio::sync::mpsc;

use crate::{ProtoCmd, Protocol, ProtocolContext};

/// A protocol that is limited to a VRF
pub struct InVrf {
    pub protocol: Box<dyn Protocol>,
    pub vrf: Vrf,
}

#[async_trait]
impl Protocol for InVrf {
    fn name(&self) -> &str {
        self.protocol.name()
    }

    fn proto_class(&self) -> ProtoClass {
        self.protocol.proto_class()
    }

    fn table_name(&self) -> &str {
        self.protocol.table_name()
    }

    fn learns_routes_again(&self) -> bool {
        self.protocol.learns_routes_again()
    }

    fn vrf(&self) -> Vrf {
        self.vrf.clone()
    }

    fn referenced_tables(&self) -> Vec<String> {
        self.protocol.referenced_tables()
    }

    fn channel_config(&self) -> ChannelConfig {
        self.protocol.channel_config()
    }

    async fn run(
        self: Box<Self>,
        ctx: ProtocolContext,
        cmd_rx: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        self.protocol.run(ctx, cmd_rx).await
    }
}
