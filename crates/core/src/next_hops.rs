//! The ways to other routers, for protocols whose routes lead to these through a tunnel.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Duration;

use iris_rib::{RoutingTableHandle, TableChangeEvent};
use iris_types::{Nexthop, RouteDest};
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;

use crate::ProtocolContext;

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
    async fn open(ctx: &ProtocolContext, name: &str) -> Option<Self> {
        let table = ctx.tables.get(name).await?;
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
    /// Something has changed since the last time that somebody looked.
    is_stale: bool,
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
        let mut tables = [None, None];
        for (i, name) in ["master4", "master6"].into_iter().enumerate() {
            tables[i] = Unicast::open(ctx, name).await;
        }
        Self::new(tables)
    }

    /// Looks them up in a table, which only has routes for one IP version.
    pub async fn of_table(ctx: &ProtocolContext, name: &str, is_v6: bool) -> Self {
        let mut tables = [None, None];
        tables[usize::from(is_v6)] = Unicast::open(ctx, name).await;
        Self::new(tables)
    }

    fn new(tables: [Option<Unicast>; 2]) -> Self {
        Self {
            tables,
            known: BTreeMap::new(),
            is_stale: false,
        }
    }

    async fn look_up(&self, router: IpAddr) -> Option<Way> {
        let table = &self.tables[usize::from(router.is_ipv6())].as_ref()?.table;
        let found = table.resolve_nexthop(router).await.ok()?;
        let RouteDest::Unicast(mut hops) = found.dest else {
            return None;
        };
        let mut is_tunnel = true;
        for hop in &mut hops {
            // They are used in VRFs, where the kernel does not know the links.
            hop.onlink = hop.gateway.is_some() && hop.interface.is_some();
            let is_direct = hop.gateway.is_none_or(|gateway| gateway == router);
            is_tunnel &= is_direct || !hop.labels.is_empty();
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
        if !self.is_stale {
            let [v4, v6] = &mut self.tables;
            tokio::select! {
                () = next_change(v4) => {}
                () = next_change(v6) => {}
            }
            // The caller may give up during the pause.
            self.is_stale = true;
        }
        tokio::time::sleep(SETTLE).await;
        for unicast in self.tables.iter_mut().flatten() {
            while !matches!(
                unicast.changes.try_recv(),
                Err(broadcast::error::TryRecvError::Empty | broadcast::error::TryRecvError::Closed)
            ) {}
        }
    }

    /// Looks at all ways again and returns the routers whose way has changed.
    pub async fn refresh(&mut self) -> BTreeSet<IpAddr> {
        self.is_stale = false;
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
