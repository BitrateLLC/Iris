//! What protocols with a channel for each address family have in common

use std::sync::Arc;

use anyhow::Context;
use iris_filter::RouteFilter;
use iris_rib::{ChannelConfig, ChannelHandle, RouteEvent};
use iris_types::AddrFamily;

use crate::ProtocolContext;

/// How a protocol exchanges routes with a table
#[derive(Clone)]
pub struct ChannelSettings {
    pub table: String,
    pub family: AddrFamily,
    pub preference: u16,
    pub in_filter: Arc<dyn RouteFilter>,
    pub out_filter: Arc<dyn RouteFilter>,
}

impl ChannelSettings {
    /// One that lets everything pass
    pub fn new(table: &str, family: AddrFamily, preference: u16) -> Self {
        Self {
            table: table.into(),
            family,
            preference,
            in_filter: Arc::new(iris_filter::AcceptAllFilter),
            out_filter: Arc::new(iris_filter::AcceptAllFilter),
        }
    }

    pub fn config(&self, protocol: &str, is_second: bool) -> ChannelConfig {
        let suffix = if is_second { ":sec" } else { "" };
        ChannelConfig {
            in_filter: Arc::clone(&self.in_filter),
            out_filter: Arc::clone(&self.out_filter),
            ..ChannelConfig::new(format!("{protocol}{suffix}"))
        }
    }
}

/// Opens the channel of the second family, if there is one.
pub async fn second_channel(
    ctx: &ProtocolContext,
    protocol: &str,
    channels: &[ChannelSettings],
) -> anyhow::Result<Option<ChannelHandle>> {
    let Some(channel) = channels.get(1) else {
        return Ok(None);
    };
    let table = ctx.tables.get(&channel.table).await;
    let table = table.with_context(|| format!("unknown table '{}'", channel.table))?;
    let handle = table.attach_channel(channel.config(protocol, true)).await?;
    Ok(Some(handle))
}

/// The next event, and which channel it is from. `None`: the table is gone.
pub async fn next_event(
    first: &ChannelHandle,
    second: &Option<ChannelHandle>,
) -> (usize, Option<RouteEvent>) {
    let other = async {
        match second {
            Some(second) => second.next_event().await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        event = first.next_event() => (0, event),
        event = other => (1, event),
    }
}
