//! The ways to other routers, for protocols whose routes lead to these through a tunnel.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Duration;

use iris_rib::{RoutingTableHandle, TableChangeEvent};
use iris_types::{Nexthop, RouteDest};
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;
use tokio::time::Instant;

use crate::{IMPLICIT_NULL, ProtocolContext, TableRegistry};

/// How long to wait for more changes
const SETTLE: Duration = Duration::from_millis(100);

/// How to get to a router
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Way {
    /// With the labels on the way
    pub hops: Vec<Nexthop>,
    pub metric: u32,
    /// All hops have labels or are that router itself, so that whatever is in the packets is
    /// left alone on the way.
    pub is_tunnel: bool,
}

struct Unicast {
    table: RoutingTableHandle,
    changes: broadcast::Receiver<TableChangeEvent>,
}

impl Unicast {
    async fn open(tables: &TableRegistry, name: &str) -> Option<Self> {
        let table = tables.get(name).await?;
        Some(Self {
            changes: table.subscribe_changes(),
            table,
        })
    }
}

pub struct NextHops {
    /// For IPv4 and IPv6
    tables: [Option<Unicast>; 2],
    known: BTreeMap<IpAddr, Option<Way>>,
    /// When to look at them again, because something has changed
    due: Option<Instant>,
}

async fn next_change(unicast: &mut Option<Unicast>) {
    let Some(unicast) = unicast else {
        return std::future::pending().await;
    };
    if let Err(RecvError::Closed) = unicast.changes.recv().await {
        std::future::pending().await
    }
}

impl NextHops {
    /// Looks them up in the main tables.
    pub async fn open(ctx: &ProtocolContext) -> Self {
        Self::of_main(&ctx.tables).await
    }

    pub(crate) async fn of_main(registry: &TableRegistry) -> Self {
        let mut tables = [None, None];
        for (i, name) in ["master4", "master6"].into_iter().enumerate() {
            tables[i] = Unicast::open(registry, name).await;
        }
        Self::new(tables)
    }

    /// Looks them up in a table, which only has routes for one IP version.
    pub async fn of_table(ctx: &ProtocolContext, name: &str, is_v6: bool) -> Self {
        let mut tables = [None, None];
        tables[usize::from(is_v6)] = Unicast::open(&ctx.tables, name).await;
        Self::new(tables)
    }

    fn new(tables: [Option<Unicast>; 2]) -> Self {
        Self {
            tables,
            known: BTreeMap::new(),
            due: None,
        }
    }

    async fn look_up(&self, router: IpAddr) -> Option<Way> {
        let table = &self.tables[usize::from(router.is_ipv6())].as_ref()?.table;
        let found = table.resolve_tunnel(router).await.ok()?;
        let RouteDest::Unicast(mut hops) = found.dest else {
            return None;
        };
        let mut is_tunnel = true;
        for hop in &mut hops {
            // They are used in VRFs, where the kernel does not know the links.
            hop.onlink = hop.gateway.is_some() && hop.interface.is_some();
            let is_direct = hop.gateway.is_none_or(|gateway| gateway == router);
            is_tunnel &= is_direct || !hop.labels.is_empty();
            hop.labels.retain(|l| *l != IMPLICIT_NULL);
        }
        (!hops.is_empty()).then(|| Way {
            hops,
            metric: found.igp_metric.unwrap_or(0),
            is_tunnel,
        })
    }

    pub async fn way(&mut self, router: IpAddr) -> Option<Way> {
        if let Some(way) = self.known.get(&router) {
            return way.clone();
        }
        let way = self.look_up(router).await;
        self.known.insert(router, way.clone());
        way
    }

    /// Waits until some way may have changed.
    pub async fn changed(&mut self) {
        let due = if let Some(due) = self.due {
            due
        } else {
            let [v4, v6] = &mut self.tables;
            tokio::select! {
                () = next_change(v4) => {}
                () = next_change(v6) => {}
            }
            // The caller may give up during the pause and come back. The pause must not begin
            // again then, or it never ends for somebody who is busy.
            *self.due.insert(Instant::now() + SETTLE)
        };
        tokio::time::sleep_until(due).await;
        for unicast in self.tables.iter_mut().flatten() {
            while !matches!(
                unicast.changes.try_recv(),
                Err(broadcast::error::TryRecvError::Empty | broadcast::error::TryRecvError::Closed)
            ) {}
        }
    }

    /// Looks at all ways again and returns the routers whose way has changed.
    pub async fn refresh(&mut self) -> BTreeSet<IpAddr> {
        self.due = None;
        let mut changed = BTreeSet::new();
        for (router, old) in std::mem::take(&mut self.known) {
            let new = self.look_up(router).await;
            if new != old {
                changed.insert(router);
            }
            self.known.insert(router, new);
        }
        changed
    }

    /// Forgets those that nobody needs any more.
    pub fn retain(&mut self, is_needed: impl Fn(IpAddr) -> bool) {
        self.known.retain(|router, _| is_needed(*router));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use iris_types::AddrFamily;

    use super::*;

    #[tokio::test]
    async fn changes_are_seen_by_those_who_are_busy() {
        let table = iris_rib::spawn_routing_table("t", AddrFamily::Ipv4, Arc::default());
        let changes = table.subscribe_changes();
        let unicast = Unicast {
            table: table.clone(),
            changes,
        };
        let mut next_hops = NextHops::new([Some(unicast), None]);
        let hop = Nexthop::via("10.0.0.2".parse().unwrap());
        let tunnel = vec![(hop, vec![100])];
        let prefix = "192.0.2.1/32".parse().unwrap();
        table.set_tunnel(prefix, tunnel).await.unwrap();
        // Something else happens all the time, more often than the pause is long.
        for _ in 0..50 {
            tokio::select! {
                () = next_hops.changed() => return,
                () = tokio::time::sleep(SETTLE / 5) => {}
            }
        }
        panic!("the change is never seen");
    }
}
