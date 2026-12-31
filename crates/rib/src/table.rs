//! Actor-driven Routing Table backed by `PrefixTrie`, `HostCache`, and deadlock-free coalescing mailboxes.
//!
//! Key concurrency guarantees:
//! - Initial feed NEVER deadlocks regardless of table size (uses non-blocking per-channel `ExportMailbox`).
//! - Slow consumers (e.g. disconnected BMP collectors or busy Pipes) NEVER block `RoutingTableActor`.
//! - Dropping a `ChannelHandle` automatically triggers `DetachChannel` to flush all imported routes.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ipnet::{Ipv4Net, Ipv6Net};
use iris_filter::{AcceptAllFilter, FilterAction, Memo, RouteFilter};
use iris_types::{
    AddrFamily, BareRoute, ExtAttrKey, ExtAttrValue, NetAddr, Nexthop, OneOrMore, PrefixMap,
    ProtoName, RouteAttrs, RouteDest, RouteEntry, RouteSource, RouteSourceId,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::runtime::{Handle, RuntimeFlavor};
use tokio::sync::{broadcast, mpsc, oneshot};
use tracing::{debug, trace, warn};

use crate::best_path::{is_ecmp_equal, sort_prefix_routes};
use crate::hostcache::{HostCache, HostEntry, resolve_tunnel};
use crate::intern::{AttrInterner, Recent};
use crate::mailbox::{Delta, Export, KEPT_CHANGES, Mailbox, PathChange, Ready, RouteEvent};
use crate::memory;
use crate::session::{Extent, Gone, Session, Ticks};
use crate::stored::{Origins, Stored, StoredRoute};
use crate::trie::PrefixTrie;

#[derive(Debug, Error)]
pub enum RibError {
    #[error("routing table '{0}' is closed")]
    TableClosed(String),
    #[error("prefix family mismatch: table expects {expected}, got {got}")]
    FamilyMismatch {
        expected: AddrFamily,
        got: AddrFamily,
    },
    #[error("channel {0} not found")]
    UnknownChannel(ChannelId),
}

pub type ChannelId = u32;

/// Controls whether a channel receives only the single optimal route (`RA_OPTIMAL`),
/// ECMP-merged equal-cost paths (`RA_MERGED`), or all valid paths per source (`RA_ANY`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportMode {
    Optimal,
    Merged {
        max_nexthops: usize,
    },
    All,
    /// For a session with a neighbor, which only gets routes from [`ChannelHandle::start_export`]
    /// until [`ChannelHandle::stop_export`], as [`Export`]. Nobody keeps the routes that it has got:
    /// the table only knows which ones those are, and may announce one again that is the same.
    Session,
}

/// What to do about routes beyond a limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LimitAction {
    /// Only write it to the log.
    Warn,
    /// Leave out the routes that are too many.
    Block,
    /// End the session, and try again later.
    Restart,
    /// End the session until somebody restarts the protocol.
    Disable,
}

impl LimitAction {
    /// Whether the limit ends the session.
    pub fn is_fatal(self) -> bool {
        matches!(self, Self::Restart | Self::Disable)
    }
}

/// Prefix count limit on a RIB channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelLimit {
    pub max_routes: usize,
    pub action: LimitAction,
}

/// Optional protocol-level pre-export predicate evaluated BEFORE `out_filter`
/// (e.g. the `NO_EXPORT` / `NO_ADVERTISE` check on BGP-sourced routes, BGP-15).
pub type ExportPreFilter = Arc<dyn Fn(ProtoName, &RouteAttrs) -> bool + Send + Sync>;

/// Configuration for attaching a protocol channel to a routing table.
pub struct ChannelConfig {
    pub name: String,
    pub in_filter: Arc<dyn RouteFilter>,
    pub out_filter: Arc<dyn RouteFilter>,
    pub export_pre_filter: Option<ExportPreFilter>,
    pub export_enabled: bool,
    pub export_mode: ExportMode,
    pub keep_filtered: bool,
    pub import_limit: Option<ChannelLimit>,
    /// Also export routes that are only for packets from some prefix.
    pub source_specific: bool,
    /// Export the labels of [`RoutingTableHandle::set_tunnel`] along with the routes.
    pub tunnels: bool,
}

/// The MPLS labels that lead over some next hops of a route: its gateway, and what to push. That
/// is nothing if the tunnel ends at the gateway.
pub type Tunnel = Vec<(Nexthop, Vec<u32>)>;

/// Which labels lead to which destinations, as learned by LDP. Only those who forward packets
/// see them: the routes themselves stay as they are, and so do the filters that match them.
#[derive(Debug, Default)]
pub struct Tunnels(HashMap<NetAddr, Tunnel>);

impl Tunnels {
    /// Sets the labels for `prefix` on `hop`, instead of those that it had when they were chosen.
    pub(crate) fn apply(&self, prefix: &NetAddr, hop: &mut Nexthop) {
        if !hop.segments.is_empty() {
            return;
        }
        if let Some(labels) = self.labels(prefix, hop) {
            hop.labels.clone_from(labels);
        }
    }

    fn labels(&self, prefix: &NetAddr, hop: &Nexthop) -> Option<&Vec<u32>> {
        let same = |(h, _): &&(Nexthop, Vec<u32>)| {
            h.gateway == hop.gateway && h.interface == hop.interface && h.labels == hop.labels
        };
        self.0
            .get(prefix)?
            .iter()
            .find(same)
            .map(|(_, labels)| labels)
    }

    /// Whether the gateway itself is the end of the tunnel, so that no label is needed
    pub(crate) fn ends_at(&self, prefix: &NetAddr, hop: &Nexthop) -> bool {
        self.labels(prefix, hop).is_some_and(Vec::is_empty)
    }

    fn apply_to(&self, route: &mut RouteEntry) {
        if route.attrs.source != RouteSource::Bgp
            && self.0.contains_key(&route.prefix)
            && let prefix = route.prefix
            && let RouteDest::Unicast(hops) = &mut route.attrs_mut().dest
        {
            for hop in hops {
                self.apply(&prefix, hop);
            }
        }
    }
}

impl ChannelConfig {
    /// Whether routes to this prefix are exported at all.
    fn wants(&self, prefix: &NetAddr) -> bool {
        self.export_enabled && (self.source_specific || prefix.source().is_none())
    }

    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            in_filter: Arc::new(AcceptAllFilter),
            out_filter: Arc::new(AcceptAllFilter),
            export_pre_filter: None,
            export_enabled: true,
            export_mode: ExportMode::Optimal,
            keep_filtered: false,
            import_limit: None,
            source_specific: false,
            tunnels: false,
        }
    }
}

/// Broadcast notification emitted whenever a prefix in the routing table mutates.
///
/// Carries the mutating channel/protocol metadata so subscribers (such as BGP NHU) can filter out
/// self-originated or BGP-only churn without triggering O(N^2) recursive-resolution storms.
#[derive(Debug, Clone)]
pub struct TableChangeEvent {
    pub prefix: NetAddr,
    pub source_proto: Option<ProtoName>,
    pub source_type: Option<RouteSource>,
    /// `true` if this route change invalidated at least one entry in `HostCache` (REV-4).
    pub hostcache_invalidated: bool,
}

/// Summary statistics for a routing table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TableStats {
    pub name: String,
    pub family: AddrFamily,
    pub prefix_count: usize,
    pub route_count: usize,
    pub channel_count: usize,
    pub interned_attrs: usize,
    pub hostcache_entries: usize,
}

/// Snapshot of routes for a single prefix (best route is first).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrefixRoutes {
    pub prefix: NetAddr,
    pub routes: Vec<RouteEntry>,
}

/// Handle held by a protocol instance to exchange routes with one routing table.
pub struct ChannelHandle {
    pub id: ChannelId,
    pub table_name: String,
    cmd_tx: mpsc::Sender<TableCmd>,
    mailbox: Arc<Mailbox>,
    detached: bool,
}

/// What a protocol has to say about a route
#[derive(Debug, Clone)]
// Nearly all of them are new routes.
#[allow(clippy::large_enum_variant)]
pub enum RouteChange {
    Update(RouteEntry),
    Withdraw(NetAddr, RouteSourceId),
}

impl ChannelHandle {
    async fn send(&self, cmd: TableCmd) -> Result<(), RibError> {
        let sent = self.cmd_tx.send(cmd).await;
        sent.map_err(|_| RibError::TableClosed(self.table_name.clone()))
    }

    pub async fn update(&self, route: RouteEntry) -> Result<(), RibError> {
        self.send(TableCmd::Change(self.id, RouteChange::Update(route)))
            .await
    }

    pub async fn withdraw(&self, prefix: NetAddr, source: RouteSourceId) -> Result<(), RibError> {
        self.send(TableCmd::Change(
            self.id,
            RouteChange::Withdraw(prefix, source),
        ))
        .await
    }

    /// Several changes at once, which costs far less than one by one.
    pub async fn change(&self, changes: Vec<RouteChange>) -> Result<(), RibError> {
        if changes.is_empty() {
            return Ok(());
        }
        self.send(TableCmd::Changes(self.id, changes)).await
    }

    /// Marks all routes imported by this channel as `stale`.
    pub async fn begin_refresh(&self) -> Result<(), RibError> {
        self.cmd_tx
            .send(TableCmd::BeginRefresh {
                channel_id: self.id,
            })
            .await
            .map_err(|_| RibError::TableClosed(self.table_name.clone()))
    }

    /// Sweeps any remaining `stale` routes from this channel.
    pub async fn end_refresh(&self) -> Result<(), RibError> {
        self.cmd_tx
            .send(TableCmd::EndRefresh {
                channel_id: self.id,
            })
            .await
            .map_err(|_| RibError::TableClosed(self.table_name.clone()))
    }

    /// Atomically flushes all routes currently imported by this channel in one actor turn (REV-40).
    pub async fn flush_routes(&self) -> Result<(), RibError> {
        self.cmd_tx
            .send(TableCmd::FlushChannel {
                channel_id: self.id,
            })
            .await
            .map_err(|_| RibError::TableClosed(self.table_name.clone()))
    }

    /// Waits until the table has dealt with everything that anybody told it before. What came of it
    /// for this channel can be received then.
    pub async fn sync(&self) -> Result<(), RibError> {
        let (done, is_done) = oneshot::channel();
        self.send(TableCmd::Sync(done)).await?;
        is_done
            .await
            .map_err(|_| RibError::TableClosed(self.table_name.clone()))
    }

    /// Receive the next export event from the routing table.
    pub async fn recv_event(&mut self) -> Option<RouteEvent> {
        self.mailbox.recv().await
    }

    /// The same for whoever shares the channel. Only one can wait at a time.
    pub async fn next_event(&self) -> Option<RouteEvent> {
        self.mailbox.recv().await
    }

    /// Begins to export routes to a session, which has none yet. The first ones wait when this
    /// returns. The neighbor gets all paths with `is_several`, otherwise only the best one of each
    /// prefix. Routes with the same attributes come after each other, unless with `in_order`.
    pub async fn start_export(&self, is_several: bool, in_order: bool) -> Result<(), RibError> {
        let (done, is_done) = oneshot::channel();
        let start = TableCmd::StartExport {
            channel_id: self.id,
            is_several,
            in_order,
            done,
        };
        self.send(start).await?;
        is_done
            .await
            .map_err(|_| RibError::TableClosed(self.table_name.clone()))
    }

    /// Exports up to `limit` prefixes again, after a certain one or from the first one on.
    pub async fn export_again(&self, after: Option<NetAddr>, limit: usize) -> Result<(), RibError> {
        self.send(TableCmd::ExportAgain {
            channel_id: self.id,
            after,
            limit,
        })
        .await
    }

    /// The end of the session. What still waits for it is gone.
    pub async fn stop_export(&self) -> Result<(), RibError> {
        self.send(TableCmd::StopExport {
            channel_id: self.id,
        })
        .await
    }

    /// Waits for something that a session has to deal with, for exports only with `wants_exports`.
    pub async fn wait(&self, wants_exports: bool) -> Ready {
        self.mailbox.wait(wants_exports).await
    }

    /// Exports that wait for a session: up to `routes` new routes among up to `changes` changes
    pub fn take_exports(&self, routes: usize, changes: usize) -> Option<Export> {
        self.mailbox.take_paths(routes, changes)
    }

    /// Explicitly detach channel and trigger automatic route flush (`CS_FLUSHING -> CS_DOWN`).
    pub async fn detach(mut self) -> Result<(), RibError> {
        self.detached = true;
        self.mailbox.close_receiver();
        self.cmd_tx
            .send(TableCmd::DetachChannel {
                channel_id: self.id,
            })
            .await
            .map_err(|_| RibError::TableClosed(self.table_name.clone()))
    }
}

impl Drop for ChannelHandle {
    fn drop(&mut self) {
        self.mailbox.close_receiver();
        if !self.detached {
            let cmd = TableCmd::DetachChannel {
                channel_id: self.id,
            };
            // RIB-8: Never silently drop DetachChannel if the bounded table queue is temporarily full
            if let Err(mpsc::error::TrySendError::Full(cmd)) = self.cmd_tx.try_send(cmd)
                && let Ok(handle) = tokio::runtime::Handle::try_current()
            {
                let tx = self.cmd_tx.clone();
                handle.spawn(async move {
                    let _ = tx.send(cmd).await;
                });
            }
        }
    }
}

/// Cloneable handle to control and query a running `RoutingTable` actor.
#[derive(Clone)]
pub struct RoutingTableHandle {
    name: String,
    family: AddrFamily,
    cmd_tx: mpsc::Sender<TableCmd>,
    change_tx: broadcast::Sender<TableChangeEvent>,
}

impl RoutingTableHandle {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn family(&self) -> AddrFamily {
        self.family
    }

    /// Subscribes to prefix change notifications (used by BGP/HostCache reactive NHU).
    pub fn subscribe_changes(&self) -> broadcast::Receiver<TableChangeEvent> {
        self.change_tx.subscribe()
    }

    pub async fn attach_channel(&self, config: ChannelConfig) -> Result<ChannelHandle, RibError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(TableCmd::AttachChannel { config, reply_tx })
            .await
            .map_err(|_| RibError::TableClosed(self.name.clone()))?;
        reply_rx
            .await
            .map_err(|_| RibError::TableClosed(self.name.clone()))
    }

    pub async fn query_routes(
        &self,
        prefix: Option<NetAddr>,
    ) -> Result<Vec<PrefixRoutes>, RibError> {
        let Some(prefix) = prefix else {
            return self.walk(None).all().await;
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(TableCmd::QueryRoutes { prefix, reply_tx })
            .await
            .map_err(|_| RibError::TableClosed(self.name.clone()))?;
        reply_rx
            .await
            .map_err(|_| RibError::TableClosed(self.name.clone()))
    }

    /// Queries all prefixes contained within `supernet` (`show route in <prefix>`).
    pub async fn query_subnets(&self, supernet: NetAddr) -> Result<Vec<PrefixRoutes>, RibError> {
        self.walk(Some(supernet)).all().await
    }

    /// Goes through the routes of the table, or of the part inside a prefix, a few at a time.
    /// Changes that come in meanwhile may or may not be included.
    pub fn walk(&self, within: Option<NetAddr>) -> RouteWalk {
        RouteWalk {
            table: self.clone(),
            within,
            after: None,
            is_done: false,
        }
    }

    /// O(W) Longest Prefix Match lookup via `PrefixTrie`.
    pub async fn lookup_lpm(&self, ip: IpAddr) -> Result<Option<RouteEntry>, RibError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(TableCmd::LookupLpm { ip, reply_tx })
            .await
            .map_err(|_| RibError::TableClosed(self.name.clone()))?;
        reply_rx
            .await
            .map_err(|_| RibError::TableClosed(self.name.clone()))
    }

    /// Recursive next-hop resolution through this table's `HostCache`.
    pub async fn resolve_nexthop(&self, target: IpAddr) -> Result<HostEntry, RibError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(TableCmd::ResolveNexthop { target, reply_tx })
            .await
            .map_err(|_| RibError::TableClosed(self.name.clone()))?;
        reply_rx
            .await
            .map_err(|_| RibError::TableClosed(self.name.clone()))
    }

    /// The way to another router for what goes there in a tunnel, which may begin with the label
    /// of a BGP route. The label 3 stands for a tunnel that ends at the next router.
    pub async fn resolve_tunnel(&self, target: IpAddr) -> Result<HostEntry, RibError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(TableCmd::ResolveTunnel { target, reply_tx })
            .await
            .map_err(|_| RibError::TableClosed(self.name.clone()))?;
        reply_rx
            .await
            .map_err(|_| RibError::TableClosed(self.name.clone()))
    }

    /// Sets the labels for the next hops to `prefix`; an empty list removes them.
    pub async fn set_tunnel(&self, prefix: NetAddr, tunnel: Tunnel) -> Result<(), RibError> {
        self.cmd_tx
            .send(TableCmd::SetTunnel { prefix, tunnel })
            .await
            .map_err(|_| RibError::TableClosed(self.name.clone()))
    }

    pub async fn stats(&self) -> Result<TableStats, RibError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(TableCmd::Stats { reply_tx })
            .await
            .map_err(|_| RibError::TableClosed(self.name.clone()))?;
        reply_rx
            .await
            .map_err(|_| RibError::TableClosed(self.name.clone()))
    }

    /// Atomically swaps `in_filter` and/or `out_filter` on an attached channel without detaching it
    /// (hitless filter reload).
    pub async fn update_channel_filters(
        &self,
        channel_name: impl Into<String>,
        in_filter: Option<Arc<dyn RouteFilter>>,
        out_filter: Option<Arc<dyn RouteFilter>>,
    ) -> Result<bool, RibError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(TableCmd::UpdateFilters {
                channel_name: channel_name.into(),
                in_filter,
                out_filter,
                reply_tx,
            })
            .await
            .map_err(|_| RibError::TableClosed(self.name.clone()))?;
        reply_rx
            .await
            .map_err(|_| RibError::TableClosed(self.name.clone()))
    }

    /// The filters that a channel has now, which may no longer be those that it began with.
    pub async fn channel_filters(&self, channel_name: &str) -> Option<ChannelFilters> {
        let (reply_tx, reply_rx) = oneshot::channel();
        let channel_name = channel_name.to_string();
        let cmd = TableCmd::GetFilters {
            channel_name,
            reply_tx,
        };
        self.cmd_tx.send(cmd).await.ok()?;
        reply_rx.await.ok()?
    }

    pub async fn shutdown(&self) {
        let _ = self.cmd_tx.send(TableCmd::Shutdown).await;
    }
}

/// For import and for export
pub type ChannelFilters = (Arc<dyn RouteFilter>, Arc<dyn RouteFilter>);

enum TableCmd {
    AttachChannel {
        config: ChannelConfig,
        reply_tx: oneshot::Sender<ChannelHandle>,
    },
    DetachChannel {
        channel_id: ChannelId,
    },
    Change(ChannelId, RouteChange),
    Changes(ChannelId, Vec<RouteChange>),
    BeginRefresh {
        channel_id: ChannelId,
    },
    EndRefresh {
        channel_id: ChannelId,
    },
    FlushChannel {
        channel_id: ChannelId,
    },
    QueryRoutes {
        prefix: NetAddr,
        reply_tx: oneshot::Sender<Vec<PrefixRoutes>>,
    },
    QueryPage {
        within: Option<NetAddr>,
        after: Option<NetAddr>,
        reply_tx: oneshot::Sender<Vec<PrefixRoutes>>,
    },
    LookupLpm {
        ip: IpAddr,
        reply_tx: oneshot::Sender<Option<RouteEntry>>,
    },
    ResolveTunnel {
        target: IpAddr,
        reply_tx: oneshot::Sender<HostEntry>,
    },
    ResolveNexthop {
        target: IpAddr,
        reply_tx: oneshot::Sender<HostEntry>,
    },
    SetTunnel {
        prefix: NetAddr,
        tunnel: Tunnel,
    },
    StartExport {
        channel_id: ChannelId,
        is_several: bool,
        in_order: bool,
        done: oneshot::Sender<()>,
    },
    ExportAgain {
        channel_id: ChannelId,
        after: Option<NetAddr>,
        limit: usize,
    },
    StopExport {
        channel_id: ChannelId,
    },
    Sync(oneshot::Sender<()>),
    Stats {
        reply_tx: oneshot::Sender<TableStats>,
    },
    UpdateFilters {
        channel_name: String,
        in_filter: Option<Arc<dyn RouteFilter>>,
        out_filter: Option<Arc<dyn RouteFilter>>,
        reply_tx: oneshot::Sender<bool>,
    },
    GetFilters {
        channel_name: String,
        reply_tx: oneshot::Sender<Option<ChannelFilters>>,
    },
    Shutdown,
}

/// RIB-4: Reject loopback (`127/8`, `::1/128`) and multicast
/// (`224/4`, `ff00::/8`) prefixes learned from dynamic routing protocols.
fn is_valid_dynamic_prefix(prefix: NetAddr, source: RouteSource) -> bool {
    if !matches!(
        source,
        RouteSource::Bgp
            | RouteSource::Ospf
            | RouteSource::Babel
            | RouteSource::Rip
            | RouteSource::Isis
            | RouteSource::Rift
            | RouteSource::Nhrp
    ) {
        return true;
    }
    match prefix.trunc() {
        NetAddr::V4(v4) => {
            let net = v4.network();
            let octets = net.octets();
            if v4.prefix_len() >= 8 && octets[0] == 127 {
                return false;
            }
            if v4.prefix_len() >= 4 && (octets[0] & 0xF0) == 0xE0 {
                return false;
            }
            true
        }
        NetAddr::V6(v6) | NetAddr::V6From(v6, _) => {
            let net = v6.network();
            if v6.prefix_len() == 128 && net.is_loopback() {
                return false;
            }
            if v6.prefix_len() >= 8 && net.segments()[0] >> 8 == 0xFF {
                return false;
            }
            true
        }
    }
}

struct AttachedChannel {
    config: ChannelConfig,
    mailbox: Arc<Mailbox>,
    /// For [`ExportMode::Session`]
    session: Option<Session>,
    /// The routes that the channel has
    exported: PrefixMap<OneOrMore<BareRoute>>,
    /// Changes for the mailbox, which gets them all at once
    outbox: Vec<Delta>,
    imported_count: usize,
    origins: Origins,
    epoch: Epoch,
    /// When it was last said in the log that these are too many.
    limit_logged: Option<Instant>,
    /// Attributes of the last route as the protocol gave them, after the import filter and after
    /// the export filter
    given: Recent,
    imported: Recent,
    selected: Recent,
}

impl AttachedChannel {
    /// Puts into the outbox what changes for the channel with the current `routes` for a prefix.
    /// `selected` is only there to save memory allocations.
    fn export(
        &mut self,
        prefix: NetAddr,
        routes: &[StoredRoute],
        interner: &AttrInterner,
        tunnels: &Tunnels,
        selected: &mut Vec<RouteEntry>,
    ) {
        if !self.config.wants(&prefix) {
            return;
        }
        selected.clear();
        select_routes(
            prefix,
            routes,
            &self.config,
            tunnels,
            &mut self.selected,
            interner,
            selected,
        );
        let old = if selected.is_empty() {
            self.exported.remove(&(prefix, ()))
        } else {
            let routes = selected.iter().cloned().map(BareRoute::from).collect();
            self.exported.insert((prefix, ()), routes)
        };
        let old = old.as_deref().unwrap_or_default();
        // Which of the routes for the prefix, if there can be several
        let is_all = self.config.export_mode == ExportMode::All;
        let which = |source: RouteSourceId| is_all.then_some(source);
        for new in &*selected {
            let source = which(new.source);
            let old = old.iter().find(|old| which(old.source()) == source);
            if old.is_none_or(|old| old.source() != new.source || old.attrs != new.attrs) {
                self.outbox.push(Delta {
                    prefix,
                    source,
                    old: old.cloned(),
                    new: Some(new.clone().into()),
                });
            }
        }
        for old in old {
            let source = which(old.source());
            if !selected.iter().any(|new| which(new.source) == source) {
                self.outbox.push(Delta {
                    prefix,
                    source,
                    old: Some(old.clone()),
                    new: None,
                });
            }
        }
    }
}

/// Spawns a new `RoutingTable` actor task on the Tokio runtime and returns its handle.
pub fn spawn_routing_table(
    name: impl Into<String>,
    family: AddrFamily,
    interner: Arc<AttrInterner>,
) -> RoutingTableHandle {
    let name = name.into();
    let (cmd_tx, cmd_rx) = mpsc::channel(2048);
    let (change_tx, _) = broadcast::channel(1024);
    let handle = RoutingTableHandle {
        name: name.clone(),
        family,
        cmd_tx: cmd_tx.clone(),
        change_tx: change_tx.clone(),
    };

    let actor = RoutingTableActor {
        name,
        family,
        cmd_tx,
        outside: Outside {
            channels: HashMap::new(),
            hostcache: HostCache::new(),
            tunnels: Tunnels::default(),
            interner,
            change_tx,
            selected: Vec::new(),
        },
        next_channel_id: 1,
        trie: PrefixTrie::new(),
        flush_jobs: VecDeque::new(),
    };

    let runtime = Handle::current();
    if runtime.runtime_flavor() == RuntimeFlavor::CurrentThread {
        runtime.spawn(actor.run(cmd_rx));
    } else {
        // Tokio would often run it in the thread of whoever has just sent something, and that only
        // once the sender has nothing more to do.
        let thread = std::thread::Builder::new().name(format!("table {}", handle.name));
        // Filters run in it.
        let thread = thread.stack_size(iris_filter::dsl::STACK_SIZE);
        let thread = thread.spawn(move || runtime.block_on(actor.run(cmd_rx)));
        thread.expect("no thread for a routing table");
    }
    handle
}

/// REV-41: Prefixes visited per actor turn while flushing a channel's routes, so a large flush
/// (BGP session down, channel detach) never blocks other table commands for long.
const FLUSH_CHUNK_PREFIXES: usize = 1024;
/// So many routes at once leave behind a lot of memory.
const MANY_ROUTES: usize = 50_000;
/// How many prefixes a query gets at once
const PAGE_PREFIXES: usize = 1000;
/// Commands that are handled in one go. Channels get to know the changes afterwards.
const CMD_BATCH: usize = 256;

/// How often the routes of a channel were flushed until it imported this one. It starts at 0 again
/// after the highest number, but not before the routes from then are gone.
type Epoch = u8;

/// REV-41: An in-progress, incremental flush of the routes that a channel imported until some point
struct FlushJob {
    channel_id: ChannelId,
    /// Only the routes of this one stay.
    current: Option<Epoch>,
    /// How many flushes before this one did not finish
    unfinished: u8,
    /// The last prefix that was visited
    after: Option<NetAddr>,
    /// How many prefixes had routes to remove
    count: usize,
}

/// See [`RoutingTableHandle::walk`].
pub struct RouteWalk {
    table: RoutingTableHandle,
    within: Option<NetAddr>,
    after: Option<NetAddr>,
    is_done: bool,
}

impl RouteWalk {
    /// The next routes; `None` after the last ones.
    pub async fn next(&mut self) -> Result<Option<Vec<PrefixRoutes>>, RibError> {
        if self.is_done {
            return Ok(None);
        }
        let closed = |_| RibError::TableClosed(self.table.name.clone());
        let (reply_tx, reply_rx) = oneshot::channel();
        let cmd = TableCmd::QueryPage {
            within: self.within,
            after: self.after,
            reply_tx,
        };
        self.table.cmd_tx.send(cmd).await.map_err(|_| closed(()))?;
        let page = reply_rx.await.map_err(|_| closed(()))?;
        self.after = page.last().map(|p| p.prefix);
        self.is_done = page.len() < PAGE_PREFIXES;
        Ok(Some(page).filter(|p| !p.is_empty()))
    }

    async fn all(mut self) -> Result<Vec<PrefixRoutes>, RibError> {
        let mut all = Vec::new();
        while let Some(page) = self.next().await? {
            all.extend(page);
        }
        Ok(all)
    }
}

fn all_routes((prefix, stored): (NetAddr, &Stored)) -> PrefixRoutes {
    PrefixRoutes {
        prefix,
        routes: stored.routes.iter().map(|r| r.bare().at(prefix)).collect(),
    }
}

struct RoutingTableActor {
    name: String,
    family: AddrFamily,
    cmd_tx: mpsc::Sender<TableCmd>,
    next_channel_id: ChannelId,
    /// In boxes, because the trie also has nodes without a value.
    trie: PrefixTrie<Stored>,
    /// REV-41: Channel flushes still in progress, processed in bounded chunks.
    flush_jobs: VecDeque<FlushJob>,
    outside: Outside,
}

/// Everything that depends on the routes of a table
struct Outside {
    channels: HashMap<ChannelId, AttachedChannel>,
    hostcache: HostCache,
    tunnels: Tunnels,
    interner: Arc<AttrInterner>,
    change_tx: broadcast::Sender<TableChangeEvent>,
    /// See [`AttachedChannel::export`].
    selected: Vec<RouteEntry>,
}

impl Outside {
    /// The table now has these routes for a prefix, after a change by the given protocol. Those in
    /// `gone` are no longer there.
    fn changed(
        &mut self,
        prefix: NetAddr,
        stored: &mut Stored,
        best: Best,
        gone: &[Gone],
        source_proto: Option<ProtoName>,
        source_type: Option<RouteSource>,
    ) {
        let hostcache_invalidated = self.hostcache.invalidate_prefix(prefix);
        if self.change_tx.receiver_count() > 0 {
            let _ = self.change_tx.send(TableChangeEvent {
                prefix,
                source_proto,
                source_type,
                hostcache_invalidated,
            });
        }
        for channel in self.channels.values_mut() {
            if channel.config.export_mode == ExportMode::Session {
                if let Some(session) = &mut channel.session
                    && (session.is_several || best == Best::Changed)
                    && channel.config.wants(&prefix)
                {
                    let how = (&channel.config, &*self.interner, &mut channel.selected);
                    session.export(prefix, stored, gone, Extent::Changed, how);
                }
            } else if best != Best::Same || channel.config.export_mode != ExportMode::Optimal {
                let routes = &stored.routes;
                channel.export(
                    prefix,
                    routes,
                    &self.interner,
                    &self.tunnels,
                    &mut self.selected,
                );
            }
        }
        stored
            .routes
            .iter_mut()
            .for_each(|route| route.set_changed(false));
    }

    /// Removes those routes for a prefix, and returns whether there were any.
    fn remove_where(
        &mut self,
        prefix: NetAddr,
        stored: &mut Stored,
        predicate: impl Fn(&StoredRoute) -> bool,
    ) -> bool {
        let list = &mut stored.routes;
        let best = best_id(list);
        let is_several = |channel: &AttachedChannel| {
            channel
                .session
                .as_ref()
                .is_some_and(|session| session.is_several)
        };
        let is_several = self.channels.values().any(is_several);
        let mut gone = Vec::new();
        // The protocol of the first one, and the kind of protocol if it is the same for all
        let mut removed: Option<(ProtoName, Option<RouteSource>)> = None;
        list.retain(|r| {
            if !predicate(r) {
                return true;
            }
            if r.is_valid()
                && let Some(channel) = self.channels.get_mut(&r.channel_id())
            {
                channel.imported_count = channel.imported_count.saturating_sub(1);
            }
            if is_several {
                gone.push(Gone {
                    path: r.path,
                    told: r.told,
                });
            }
            let kind = Some(r.attrs.source);
            match &mut removed {
                None => removed = Some((r.source().proto_name, kind)),
                Some((_, all)) if *all != kind => *all = None,
                Some(_) => {}
            }
            false
        });
        let Some((source_proto, source_type)) = removed else {
            return false;
        };
        sort_prefix_routes(list, |r| r.into());
        // Only less routes, so that no other attributes can have got the address of the old ones.
        let best = Best::since(best, list);
        self.changed(prefix, stored, best, &gone, Some(source_proto), source_type);
        true
    }
}

impl RoutingTableActor {
    fn is_v4(&self) -> bool {
        self.family == AddrFamily::Ipv4
    }

    async fn run(mut self, mut cmd_rx: mpsc::Receiver<TableCmd>) {
        debug!(table = %self.name, family = %self.family, "routing table started");
        let mut cmds = Vec::with_capacity(CMD_BATCH);
        loop {
            if self.flush_jobs.is_empty() {
                if cmd_rx.recv_many(&mut cmds, CMD_BATCH).await == 0 {
                    break;
                }
            } else {
                // REV-41: A flush is in progress. Serve some already-queued commands, then flush
                // one bounded chunk of prefixes and yield, so queries and other protocols'
                // updates are never stuck behind a whole-table flush.
                while cmds.len() < CMD_BATCH
                    && let Ok(cmd) = cmd_rx.try_recv()
                {
                    cmds.push(cmd);
                }
            }
            let shutdown = cmds.drain(..).any(|cmd| self.handle_cmd(cmd));
            self.deliver();
            if shutdown {
                break;
            }
            if !self.flush_jobs.is_empty() {
                self.flush_step(FLUSH_CHUNK_PREFIXES);
                self.deliver();
                tokio::task::yield_now().await;
            }
        }
    }

    /// Gives the channels the changes that have gathered.
    fn deliver(&mut self) {
        let mut dead = Vec::new();
        for (&id, channel) in &mut self.outside.channels {
            for recent in [
                &mut channel.given,
                &mut channel.imported,
                &mut channel.selected,
            ] {
                recent.clear();
            }
            let mut is_there = true;
            if !channel.outbox.is_empty() {
                is_there = channel.mailbox.push_all(&mut channel.outbox);
                channel.outbox.shrink_to(KEPT_CHANGES);
            }
            if let Some(Session { outbox, .. }) = &mut channel.session
                && !outbox.is_empty()
            {
                is_there = channel.mailbox.push_paths(outbox);
                outbox.shrink_to(KEPT_CHANGES);
            }
            if !is_there {
                dead.push(id);
            }
        }
        // Properly flush all imported routes from any dead channel (zero zombie routes!)
        for id in dead {
            self.handle_detach(id);
        }
    }

    /// Handles one table command. Returns `true` when the actor must stop.
    fn handle_cmd(&mut self, cmd: TableCmd) -> bool {
        if !matches!(cmd, TableCmd::Change(..) | TableCmd::Changes(..)) {
            // Who gets an answer may count on what came before.
            self.deliver();
        }
        {
            match cmd {
                TableCmd::AttachChannel { config, reply_tx } => {
                    let handle = self.handle_attach(config);
                    let _ = reply_tx.send(handle);
                }
                TableCmd::DetachChannel { channel_id } => {
                    self.handle_detach(channel_id);
                }
                TableCmd::Change(channel_id, change) => self.handle_change(channel_id, change),
                TableCmd::Changes(channel_id, changes) => {
                    for change in changes {
                        self.handle_change(channel_id, change);
                    }
                }
                TableCmd::BeginRefresh { channel_id } => {
                    self.handle_begin_refresh(channel_id);
                }
                TableCmd::EndRefresh { channel_id } => {
                    self.handle_end_refresh(channel_id);
                }
                TableCmd::FlushChannel { channel_id } => {
                    self.handle_flush_channel(channel_id);
                }
                TableCmd::QueryRoutes { prefix, reply_tx } => {
                    let _ = reply_tx.send(self.handle_query(prefix));
                }
                TableCmd::QueryPage {
                    within,
                    after,
                    reply_tx,
                } => {
                    let _ = reply_tx.send(self.handle_page(within, after));
                }
                TableCmd::LookupLpm { ip, reply_tx } => {
                    let _ = reply_tx.send(self.handle_lpm(ip));
                }
                TableCmd::ResolveTunnel { target, reply_tx } => {
                    let _ = reply_tx.send(resolve_tunnel(
                        target,
                        &self.trie,
                        best_attrs,
                        &self.outside.tunnels,
                    ));
                }
                TableCmd::ResolveNexthop { target, reply_tx } => {
                    // RIB-2: Enforce address-family match so IPv6 targets never match IPv4 default routes
                    let entry = if target.is_ipv4() == self.is_v4() {
                        self.outside.hostcache.resolve_with(
                            target,
                            &self.trie,
                            best_attrs,
                            &self.outside.tunnels,
                        )
                    } else {
                        HostEntry {
                            target,
                            resolving_prefix: None,
                            resolving_prefixes: Vec::new(),
                            visited_ips: vec![target],
                            dest: RouteDest::Unreachable,
                            igp_metric: None,
                        }
                    };
                    let _ = reply_tx.send(entry);
                }
                TableCmd::SetTunnel { prefix, tunnel } => {
                    let old = if tunnel.is_empty() {
                        self.outside.tunnels.0.remove(&prefix)
                    } else {
                        self.outside.tunnels.0.insert(prefix, tunnel.clone())
                    };
                    if old.unwrap_or_default() != tunnel {
                        let nothing = &mut Stored::default();
                        let stored = self.trie.get_mut(&prefix).unwrap_or(nothing);
                        self.outside
                            .changed(prefix, stored, Best::Labels, &[], None, None);
                    }
                }
                TableCmd::StartExport {
                    channel_id,
                    is_several,
                    in_order,
                    done,
                } => {
                    self.start_export(channel_id, is_several, in_order);
                    let _ = done.send(());
                }
                TableCmd::ExportAgain {
                    channel_id,
                    after,
                    limit,
                } => {
                    self.export_all(channel_id, Extent::All, after, limit, false);
                }
                TableCmd::StopExport { channel_id } => {
                    if let Some(channel) = self.outside.channels.get_mut(&channel_id) {
                        channel.session = None;
                        channel.mailbox.clear_paths();
                    }
                }
                TableCmd::Sync(done) => {
                    self.deliver();
                    let _ = done.send(());
                }
                TableCmd::Stats { reply_tx } => {
                    let mut route_count = 0;
                    self.trie
                        .for_each(|_, stored| route_count += stored.routes.len());
                    let stats = TableStats {
                        name: self.name.clone(),
                        family: self.family,
                        prefix_count: self.trie.len(),
                        route_count,
                        channel_count: self.outside.channels.len(),
                        interned_attrs: self.outside.interner.live_count(),
                        hostcache_entries: self.outside.hostcache.len(),
                    };
                    let _ = reply_tx.send(stats);
                }
                TableCmd::UpdateFilters {
                    channel_name,
                    in_filter,
                    out_filter,
                    reply_tx,
                } => {
                    let ok = self.handle_update_filters(&channel_name, in_filter, out_filter);
                    self.deliver();
                    let _ = reply_tx.send(ok);
                }
                TableCmd::GetFilters {
                    channel_name,
                    reply_tx,
                } => {
                    let mut channels = self.outside.channels.values().map(|ch| &ch.config);
                    let config = channels.find(|c| c.name == channel_name);
                    let filters =
                        config.map(|c| (Arc::clone(&c.in_filter), Arc::clone(&c.out_filter)));
                    let _ = reply_tx.send(filters);
                }
                TableCmd::Shutdown => {
                    debug!(table = %self.name, "routing table shutting down");
                    // REV-41: Finish pending flushes so remaining channels still receive the
                    // withdrawals before their mailboxes close (same outcome as a synchronous flush).
                    while !self.flush_jobs.is_empty() {
                        self.flush_step(usize::MAX);
                    }
                    self.deliver();
                    for ch in self.outside.channels.values() {
                        ch.mailbox.close_sender();
                    }
                    return true;
                }
            }
        }
        false
    }

    fn handle_attach(&mut self, config: ChannelConfig) -> ChannelHandle {
        let id = self.next_channel_id;
        self.next_channel_id += 1;

        let mailbox = Mailbox::new();
        let has_feed = config.export_enabled && config.export_mode != ExportMode::Session;
        let chan_name = config.name.clone();

        let mut channel = AttachedChannel {
            config,
            mailbox: Arc::clone(&mailbox),
            session: None,
            exported: PrefixMap::default(),
            outbox: Vec::new(),
            imported_count: 0,
            origins: Origins::new(id),
            epoch: 0,
            limit_logged: None,
            given: Recent::default(),
            imported: Recent::default(),
            selected: Recent::default(),
        };

        // Non-blocking initial route feed (never blocks regardless of prefix count)
        if has_feed {
            let mut feed = Vec::new();
            let Outside {
                interner,
                tunnels,
                selected,
                ..
            } = &mut self.outside;
            self.trie.for_each(|prefix, stored| {
                if !channel.config.wants(&prefix) {
                    return;
                }
                selected.clear();
                let recent = &mut channel.selected;
                let (routes, config) = (&stored.routes, &channel.config);
                select_routes(prefix, routes, config, tunnels, recent, interner, selected);
                if selected.is_empty() {
                    return;
                }
                let routes: OneOrMore<_> = selected.drain(..).map(BareRoute::from).collect();
                feed.extend(routes.iter().map(|route| (prefix, route.clone())));
                channel.exported.insert((prefix, ()), routes);
            });
            channel.mailbox.feed(feed);
        }

        self.outside.channels.insert(id, channel);
        debug!(table = %self.name, channel = %chan_name, id, "channel attached");

        ChannelHandle {
            id,
            table_name: self.name.clone(),
            cmd_tx: self.cmd_tx.clone(),
            mailbox,
            detached: false,
        }
    }

    fn start_export(&mut self, channel_id: ChannelId, is_several: bool, in_order: bool) {
        let bits = if is_several {
            Session::SEVERAL_BITS
        } else {
            Session::BEST_BITS
        };
        let sessions = self
            .outside
            .channels
            .iter()
            .filter(|(id, _)| **id != channel_id);
        let used = sessions.filter_map(|(_, channel)| match channel.session.as_ref()? {
            Session {
                ticks: Ticks::Bit(bit),
                is_several: s,
                ..
            } if *s == is_several => Some(*bit),
            _ => None,
        });
        let ticks = Ticks::new(used, bits);
        let Some(channel) = self.outside.channels.get_mut(&channel_id) else {
            return;
        };
        channel.mailbox.clear_paths();
        channel.session = Some(Session {
            ticks,
            is_several,
            outbox: Vec::new(),
        });
        self.export_all(channel_id, Extent::First, None, usize::MAX, !in_order);
    }

    /// Exports up to `limit` prefixes to a session, those with the same attributes after each other
    /// if they are to be sorted.
    fn export_all(
        &mut self,
        channel_id: ChannelId,
        extent: Extent<'_>,
        after: Option<NetAddr>,
        limit: usize,
        is_sorted: bool,
    ) {
        let Outside {
            channels, interner, ..
        } = &mut self.outside;
        let Some(channel) = channels.get_mut(&channel_id) else {
            return;
        };
        let Some(session) = &mut channel.session else {
            return;
        };
        let (config, selected) = (&channel.config, &mut channel.selected);
        let last = self.trie.retain_page(after, limit, |prefix, stored| {
            if config.wants(&prefix) {
                session.export(prefix, stored, &[], extent, (config, interner, selected));
            }
            true
        });
        let mut paths = std::mem::take(&mut session.outbox);
        if is_sorted {
            let address = |change: &PathChange| {
                change
                    .new
                    .as_ref()
                    .map(|route| Arc::as_ptr(&route.attrs).addr())
            };
            paths.sort_by_cached_key(address);
        }
        channel.mailbox.feed_paths(paths, last);
    }

    fn handle_flush_channel(&mut self, channel_id: ChannelId) {
        let Some(channel) = self.outside.channels.get_mut(&channel_id) else {
            return;
        };
        channel.epoch = channel.epoch.wrapping_add(1);
        let current = channel.epoch;
        self.start_flush(channel_id, Some(current));
    }

    fn handle_detach(&mut self, channel_id: ChannelId) {
        let Some(ch) = self.outside.channels.remove(&channel_id) else {
            return;
        };
        ch.mailbox.close_sender();
        debug!(table = %self.name, channel = %ch.config.name, id = channel_id, "channel detaching, flushing imported routes");
        self.start_flush(channel_id, None);
    }

    /// REV-41: Queues an incremental flush of every route imported by `channel_id`.
    /// The routes are removed in `FLUSH_CHUNK_PREFIXES` steps by `flush_step`, interleaved
    /// with other table commands, instead of in one long actor turn. A route that the channel
    /// imports again meanwhile stays.
    fn start_flush(&mut self, channel_id: ChannelId, current: Option<Epoch>) {
        // A new flush of the same channel supersedes the old job: it begins anew.
        let is_same = |job: &FlushJob| job.channel_id == channel_id;
        let old = self.flush_jobs.iter().find(|job| is_same(job));
        let mut unfinished = old.map_or(0, |job| job.unfinished + 1);
        if unfinished == Epoch::MAX {
            // Soon the oldest routes could not be told from new ones any more.
            while self.flush_jobs.iter().any(is_same) {
                self.flush_step(usize::MAX);
            }
            unfinished = 0;
        }
        self.flush_jobs.retain(|job| !is_same(job));
        debug!(table = %self.name, id = channel_id, "REV-41: incremental channel flush started");
        self.flush_jobs.push_back(FlushJob {
            channel_id,
            current,
            unfinished,
            after: None,
            count: 0,
        });
    }

    /// The prefix that contains all others of the table
    fn everything(&self) -> NetAddr {
        match self.family {
            AddrFamily::Ipv4 => NetAddr::V4(Ipv4Net::default()),
            AddrFamily::Ipv6 => NetAddr::V6(Ipv6Net::default()),
        }
    }

    /// REV-41: Goes on with the first flush for up to `budget` prefixes.
    fn flush_step(&mut self, budget: usize) {
        let Some(job) = self.flush_jobs.front_mut() else {
            return;
        };
        let (id, current) = (job.channel_id, job.current);
        let is_flushed = |r: &StoredRoute| r.channel_id() == id && Some(r.epoch) != current;
        let outside = &mut self.outside;
        job.after = self.trie.retain_page(job.after, budget, |prefix, stored| {
            job.count += usize::from(outside.remove_where(prefix, stored, is_flushed));
            !stored.routes.is_empty()
        });
        if job.after.is_none() {
            let count = job.count;
            self.flush_jobs.pop_front();
            self.outside.interner.prune_dead();
            if count >= MANY_ROUTES {
                memory::release_soon();
            }
        }
    }

    fn handle_change(&mut self, channel_id: ChannelId, change: RouteChange) {
        match change {
            RouteChange::Update(route) => self.handle_update(channel_id, route),
            RouteChange::Withdraw(prefix, source) => {
                self.handle_withdraw(channel_id, prefix, source);
            }
        }
    }

    fn handle_update(&mut self, channel_id: ChannelId, mut route: RouteEntry) {
        if route.prefix.family() != self.family {
            warn!(
                table = %self.name,
                expected = %self.family,
                got = %route.prefix.family(),
                "ignoring route with mismatched address family"
            );
            return;
        }

        route.prefix = route.prefix.trunc();
        route.flags.stale = false;
        let prefix = route.prefix;

        let Some(channel) = self.outside.channels.get_mut(&channel_id) else {
            return;
        };

        // RIB-4: Validate dynamic routing protocol prefixes (reject loopback/multicast)
        if !is_valid_dynamic_prefix(prefix, route.attrs.source) {
            debug!(
                table = %self.name,
                %prefix,
                source = %route.attrs.source,
                "RIB-4: rejecting invalid dynamic prefix (loopback/multicast)"
            );
            return;
        }

        // CFG-2: Snapshot pre-filter attributes before `in_filter` mutates them
        let interner = &self.outside.interner;
        let given = channel.given.intern(interner, route.attrs);
        route.attrs = Arc::clone(&given);
        let keep_filtered = channel.config.keep_filtered;
        let memo = &mut channel.imported.memo;
        match channel.config.in_filter.evaluate_next(&mut route, memo) {
            FilterAction::Accept => {
                route.flags.filtered = false;
                finalize_imported_bgp_flags(&mut route);
            }
            FilterAction::Reject if keep_filtered => route.flags.filtered = true,
            FilterAction::Reject => {
                self.handle_withdraw(channel_id, prefix, route.source);
                return;
            }
        }
        if !Arc::ptr_eq(&route.attrs, &given) {
            route.attrs = channel.imported.intern(interner, route.attrs);
        }
        let is_changed = keep_filtered || !Arc::ptr_eq(&route.attrs, &given);
        let raw_attrs = is_changed.then_some(given);

        let stored = self.trie.entry_or_default(prefix);
        let list = &mut stored.routes;
        let best = best_id(list);
        let new_path = free_path(list);
        let origin = channel.origins.of(&route.source);
        let mut existing = list.iter_mut().find(|r| r.is_from(origin, &route.source));
        // RIB-7: If an identical route from the same channel & source already exists,
        // clear its stale flag and exit without re-sorting, resetting timestamps, invalidating
        // hostcache, or triggering downstream NHU/export churn!
        if let Some(existing) = &mut existing
            && existing.attrs == route.attrs
            && existing.is_valid() == route.is_valid()
            && existing.raw_attrs == raw_attrs
        {
            existing.set_stale(false);
            existing.epoch = channel.epoch;
            return;
        }

        let was_valid = existing.as_ref().is_some_and(|r| r.is_valid());
        let is_valid = route.is_valid();
        if is_valid
            && !was_valid
            && let Some(lim) = channel.config.import_limit
            && channel.imported_count >= lim.max_routes
        {
            const LOG_INTERVAL: Duration = Duration::from_secs(60);
            if channel
                .limit_logged
                .is_none_or(|at| at.elapsed() >= LOG_INTERVAL)
            {
                channel.limit_logged = Some(Instant::now());
                warn!(
                    table = %self.name,
                    channel = %channel.config.name,
                    %prefix,
                    max = lim.max_routes,
                    action = ?lim.action,
                    "more routes than the import limit allows"
                );
            }
            if lim.action.is_fatal() {
                channel.mailbox.report_import_limit();
            }
            if lim.action != LimitAction::Warn {
                if list.is_empty() {
                    self.trie.remove(&prefix);
                }
                return;
            }
        }
        channel.imported_count += usize::from(is_valid);
        channel.imported_count = channel
            .imported_count
            .saturating_sub(usize::from(was_valid));

        let (source_proto, source_type) = (route.source.proto_name, route.attrs.source);
        let mut new = StoredRoute::new(origin, route, raw_attrs, channel.epoch);
        (new.path, new.told) = match &existing {
            Some(existing) => (existing.path, existing.told),
            None => (new_path, 0),
        };
        // The attributes are still needed to compare their address.
        let _replaced = match existing {
            Some(existing) => Some(std::mem::replace(existing, new)),
            None => {
                list.push(new);
                None
            }
        };
        sort_prefix_routes(list, |r| r.into());
        trace!(table = %self.name, %prefix, "route updated");
        let best = Best::since(best, list);
        self.outside.changed(
            prefix,
            stored,
            best,
            &[],
            Some(source_proto),
            Some(source_type),
        );
    }

    fn handle_withdraw(&mut self, channel_id: ChannelId, prefix: NetAddr, source: RouteSourceId) {
        let prefix = prefix.trunc();
        let Some(stored) = self.trie.get_mut(&prefix) else {
            return;
        };
        let Some(channel) = self.outside.channels.get_mut(&channel_id) else {
            return;
        };
        let origin = channel.origins.of(&source);
        self.outside
            .remove_where(prefix, stored, |r| r.is_from(origin, &source));
        if stored.routes.is_empty() {
            self.trie.remove(&prefix);
        }
    }

    fn handle_begin_refresh(&mut self, channel_id: ChannelId) {
        // RIB-1: Marking routes `stale` does NOT change best-path ordering, so we must NOT
        // re-sort, invalidate hostcache, or broadcast churn during periodic scans or GR start.
        self.trie.for_each_mut(|_, stored| {
            for route in stored
                .routes
                .iter_mut()
                .filter(|r| r.channel_id() == channel_id)
            {
                route.set_stale(true);
            }
        });
    }

    fn handle_end_refresh(&mut self, channel_id: ChannelId) {
        let is_stale = |r: &StoredRoute| r.channel_id() == channel_id && r.flags().stale;
        let outside = &mut self.outside;
        self.trie.retain_page(None, usize::MAX, |prefix, stored| {
            outside.remove_where(prefix, stored, is_stale);
            !stored.routes.is_empty()
        });
        self.outside.interner.prune_dead();
    }

    fn handle_update_filters(
        &mut self,
        channel_name: &str,
        in_filter: Option<Arc<dyn RouteFilter>>,
        out_filter: Option<Arc<dyn RouteFilter>>,
    ) -> bool {
        let Some((&chan_id, _)) = self
            .outside
            .channels
            .iter()
            .find(|(_, ch)| ch.config.name == channel_name)
        else {
            return false;
        };

        let in_changed = in_filter.is_some();
        let out_changed = out_filter.is_some();
        let mut old_out_filter = None;
        if let Some(ch) = self.outside.channels.get_mut(&chan_id) {
            // What the old filters have done
            ch.imported.clear();
            ch.selected.clear();
            if let Some(f) = in_filter {
                ch.config.in_filter = f;
            }
            if let Some(f) = out_filter {
                old_out_filter = Some(std::mem::replace(&mut ch.config.out_filter, f));
            }
        }

        // Re-evaluate all stored routes imported by this channel when `in_filter` changed
        if in_changed {
            let (in_filter_arc, keep_filtered) = {
                let ch = &self.outside.channels[&chan_id];
                (Arc::clone(&ch.config.in_filter), ch.config.keep_filtered)
            };
            let mut new_valid_count = 0usize;
            let outside = &mut self.outside;

            self.trie.retain_page(None, usize::MAX, |prefix, stored| {
                let list = &mut stored.routes;
                // With the attributes, so that no others can get their address
                let _best_route = best_valid_route(list).map(StoredRoute::bare);
                let best = best_id(list);
                let mut source = None;
                for route in list.iter_mut().filter(|r| r.channel_id() == chan_id) {
                    // CFG-2: Re-evaluate the new filter against the original pre-filter attributes!
                    let given = route.raw_attrs.as_ref().unwrap_or(&route.attrs);
                    let given = Arc::clone(given);
                    let mut candidate = route.bare().at(prefix);
                    candidate.attrs = Arc::clone(&given);
                    match in_filter_arc.evaluate(&mut candidate) {
                        FilterAction::Accept => {
                            candidate.flags.filtered = false;
                            finalize_imported_bgp_flags(&mut candidate);
                            candidate.attrs = outside.interner.intern_arc(candidate.attrs);
                            new_valid_count += 1;
                            let is_changed = !Arc::ptr_eq(&candidate.attrs, &given);
                            route.raw_attrs = (keep_filtered || is_changed).then_some(given);
                            if !route.is_valid() || route.attrs != candidate.attrs {
                                source =
                                    Some((candidate.source.proto_name, candidate.attrs.source));
                                route.attrs = candidate.attrs;
                                route.set_filtered(false);
                                route.set_changed(true);
                            }
                        }
                        FilterAction::Reject => {
                            route.raw_attrs = Some(given);
                            if !keep_filtered || route.is_valid() {
                                source = Some((route.source().proto_name, route.attrs.source));
                                route.set_changed(true);
                            }
                            route.set_filtered(true);
                        }
                    }
                }
                let Some((source_proto, source_type)) = source else {
                    return true;
                };
                let mut gone = Vec::new();
                if !keep_filtered {
                    list.retain(|r| {
                        let stays = r.channel_id() != chan_id || r.is_valid();
                        if !stays {
                            gone.push(Gone {
                                path: r.path,
                                told: r.told,
                            });
                        }
                        stays
                    });
                }
                sort_prefix_routes(list, |r| r.into());
                let best = Best::since(best, list);
                outside.changed(
                    prefix,
                    stored,
                    best,
                    &gone,
                    Some(source_proto),
                    Some(source_type),
                );
                !stored.routes.is_empty()
            });

            if let Some(ch) = self.outside.channels.get_mut(&chan_id) {
                ch.imported_count = new_valid_count;
            }
            self.outside.interner.prune_dead();
        }

        // Re-evaluate all exported prefixes for this channel when `out_filter` changed
        if let Some(old) = old_out_filter {
            let Outside {
                channels,
                interner,
                tunnels,
                selected,
                ..
            } = &mut self.outside;
            let channel = channels.get_mut(&chan_id).expect("the channel is there");
            // What a session has got before is not known if the filter may have changed its mind.
            let extent = if old.is_constant() {
                Extent::Unlike(&*old)
            } else {
                Extent::All
            };
            self.trie.for_each_mut(|prefix, stored| {
                if channel.config.export_mode == ExportMode::Session {
                    if let Some(session) = &mut channel.session
                        && channel.config.wants(&prefix)
                    {
                        let how = (&channel.config, &**interner, &mut channel.selected);
                        session.export(prefix, stored, &[], extent, how);
                    }
                } else {
                    channel.export(prefix, &stored.routes, interner, tunnels, selected);
                }
            });
        }

        debug!(
            table = %self.name,
            channel = %channel_name,
            in_changed,
            out_changed,
            "applied hitless channel filter reload"
        );
        true
    }

    fn handle_query(&self, prefix: NetAddr) -> Vec<PrefixRoutes> {
        if prefix.family() != self.family {
            return Vec::new();
        }
        let prefix = prefix.trunc();
        let found = self.trie.get(&prefix).map(|stored| (prefix, stored));
        found.into_iter().map(all_routes).collect()
    }

    fn handle_page(&self, within: Option<NetAddr>, after: Option<NetAddr>) -> Vec<PrefixRoutes> {
        let within = within.unwrap_or_else(|| self.everything());
        if within.family() != self.family {
            return Vec::new();
        }
        let page = self.trie.page(within, after, PAGE_PREFIXES);
        page.into_iter()
            .map(|(prefix, stored)| all_routes((prefix, stored)))
            .collect()
    }

    fn handle_lpm(&self, ip: IpAddr) -> Option<RouteEntry> {
        let is_match_family = matches!(
            (self.family, ip),
            (AddrFamily::Ipv4, IpAddr::V4(_)) | (AddrFamily::Ipv6, IpAddr::V6(_))
        );
        if !is_match_family {
            return None;
        }
        self.trie
            .longest_prefix_match_matching(ip, |stored| best_valid_route(&stored.routes).is_some())
            .and_then(|(prefix, stored)| Some(best_valid_route(&stored.routes)?.bare().at(prefix)))
    }
}

/// REV-10 / REV-11 / REV-29: Normalize internal BGP export helper flags after `in_filter` runs on RIB import:
/// - Clear `BgpNextHopExplicit` and `BgpMedExplicit` so only `out_filter` assignments override
///   eBGP `next_hop_self` or emit MED on regular eBGP.
/// - Record `BgpHasNoExport` on BGP-sourced routes carrying RFC 1997 `NO_EXPORT` / `NO_EXPORT_SUBCONFED`
///   so dynamic `neighbor range` sessions (`peer_as == 0`) still block eBGP leakage once peer AS is known.
fn finalize_imported_bgp_flags(route: &mut RouteEntry) {
    const COMM_NO_EXPORT: (u16, u16) = (65535, 65281);
    const COMM_NO_EXPORT_SUBCONFED: (u16, u16) = (65535, 65283);

    let has_explicit_nh = route
        .attrs
        .ext_attrs
        .contains_key(&ExtAttrKey::BgpNextHopExplicit);
    let has_explicit_med = route
        .attrs
        .ext_attrs
        .contains_key(&ExtAttrKey::BgpMedExplicit);
    let wants_no_export = route.attrs.source == RouteSource::Bgp
        && matches!(
            route.attrs.ext_attrs.get(&ExtAttrKey::BgpCommunity),
            Some(ExtAttrValue::Communities(comms))
                if comms.contains(&COMM_NO_EXPORT) || comms.contains(&COMM_NO_EXPORT_SUBCONFED)
        );
    let has_no_export = matches!(
        route.attrs.ext_attrs.get(&ExtAttrKey::BgpHasNoExport),
        Some(ExtAttrValue::Bool(true))
    );
    if has_explicit_nh || has_explicit_med || wants_no_export != has_no_export {
        let ext = &mut route.attrs_mut().ext_attrs;
        ext.remove(&ExtAttrKey::BgpNextHopExplicit);
        ext.remove(&ExtAttrKey::BgpMedExplicit);
        if wants_no_export {
            ext.insert(ExtAttrKey::BgpHasNoExport, ExtAttrValue::Bool(true));
        } else {
            ext.remove(&ExtAttrKey::BgpHasNoExport);
        }
    }
}

/// What has happened to the best route for a prefix
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Best {
    Same,
    Changed,
    /// Only the labels of [`RoutingTableHandle::set_tunnel`], which neighbors do not get
    Labels,
}

impl Best {
    /// `old` was the [`best_id`].
    fn since(old: Option<(RouteSourceId, *const RouteAttrs)>, list: &[StoredRoute]) -> Self {
        if best_id(list) == old {
            Self::Same
        } else {
            Self::Changed
        }
    }
}

/// A number for a new path that none of the others has
fn free_path(list: &[StoredRoute]) -> u16 {
    let last = list.iter().map(|route| route.path).max().unwrap_or(0);
    let is_free = |path: &u16| list.iter().all(|route| route.path != *path);
    last.checked_add(1)
        .or_else(|| (1..=u16::MAX).find(is_free))
        .unwrap_or(u16::MAX)
}

/// Tells apart the best routes that a prefix has one after the other. The address of the attributes
/// only does as long as somebody has them.
fn best_id(list: &[StoredRoute]) -> Option<(RouteSourceId, *const RouteAttrs)> {
    best_valid_route(list).map(|route| (route.source(), Arc::as_ptr(&route.attrs)))
}

fn best_attrs(stored: &Stored) -> Option<&RouteAttrs> {
    best_valid_route(&stored.routes).map(|route| &*route.attrs)
}

pub(crate) fn best_valid_route(list: &[StoredRoute]) -> Option<&StoredRoute> {
    list.first().filter(|route| route.is_valid())
}

/// Whether a channel exports the route, which the filter may change.
pub(crate) fn passes(
    config: &ChannelConfig,
    filter: &dyn RouteFilter,
    memo: &mut Memo,
    route: &mut RouteEntry,
) -> bool {
    config
        .export_pre_filter
        .as_ref()
        .is_none_or(|pre| pre(route.source.proto_name, &route.attrs))
        && filter.evaluate_next(route, memo) == FilterAction::Accept
}

/// RFC 10005: divides the traffic by the bandwidth of the links, if that is known of all routes.
fn weigh_by_bandwidth(routes: &mut [RouteEntry]) {
    let of_hop = |route: &RouteEntry| match (&route.attrs.dest, route.attrs.link_bandwidth()) {
        (RouteDest::Unicast(hops), Some(bytes)) if bytes > 0.0 => Some(bytes / hops.len() as f32),
        _ => None,
    };
    let bandwidths: Vec<f32> = routes.iter().filter_map(of_hop).collect();
    if routes.len() < 2 || bandwidths.len() != routes.len() {
        return;
    }
    let highest = bandwidths.iter().copied().fold(0.0, f32::max);
    let lowest = bandwidths.iter().copied().fold(highest, f32::min);
    // Small numbers for the usual ratios like 1:10, but no more than fits
    let scale = (10.0 / lowest).min(f32::from(u8::MAX) / highest);
    for (route, bytes) in routes.iter_mut().zip(bandwidths) {
        let weight = (bytes * scale).round().max(1.0) as u8;
        if let RouteDest::Unicast(hops) = &mut route.attrs_mut().dest {
            for hop in hops {
                hop.weight = weight;
            }
        }
    }
}

/// Adds the routes that a channel gets for a prefix to `out`, with shared attributes, and with the
/// labels that lead there if the channel wants them:
/// - `ExportMode::Optimal`: filters the single optimal valid route.
/// - `ExportMode::Merged`: filters EACH equal-cost candidate BEFORE merging nexthops (RIB-6).
/// - `ExportMode::All`: filters every valid candidate independently (Add-Path TX).
fn select_routes(
    prefix: NetAddr,
    list: &[StoredRoute],
    config: &ChannelConfig,
    tunnels: &Tunnels,
    recent: &mut Recent,
    interner: &AttrInterner,
    out: &mut Vec<RouteEntry>,
) {
    let Some(best) = best_valid_route(list) else {
        return;
    };
    let mut push = |mut route: RouteEntry, stored: &StoredRoute, recent: &mut Recent| {
        if config.tunnels {
            tunnels.apply_to(&mut route);
        }
        if !Arc::ptr_eq(&route.attrs, &stored.attrs) {
            let changed = route.attrs;
            route.attrs = recent.intern(interner, changed);
        }
        out.push(route);
    };
    match config.export_mode {
        ExportMode::All => {
            for (i, stored) in list.iter().enumerate() {
                let is_same =
                    |other: &StoredRoute| other.is_valid() && other.source() == stored.source();
                if !stored.is_valid() || list[..i].iter().any(is_same) {
                    continue;
                }
                let mut cand = stored.bare().at(prefix);
                if passes(config, &*config.out_filter, &mut recent.memo, &mut cand) {
                    push(cand, stored, recent);
                }
            }
        }
        ExportMode::Optimal | ExportMode::Session => {
            let mut cand = best.bare().at(prefix);
            if passes(config, &*config.out_filter, &mut recent.memo, &mut cand) {
                push(cand, best, recent);
            }
        }
        ExportMode::Merged { max_nexthops } => {
            let mut accepted: Vec<RouteEntry> = Vec::new();
            for stored in list {
                if !stored.is_valid() {
                    continue;
                }
                if stored.source() != best.source() && !is_ecmp_equal(best, stored) {
                    continue;
                }
                let mut cand = stored.bare().at(prefix);
                if passes(config, &*config.out_filter, &mut recent.memo, &mut cand) {
                    accepted.push(cand);
                }
            }
            weigh_by_bandwidth(&mut accepted);
            let Some(mut primary) = accepted.first().cloned() else {
                return;
            };
            if max_nexthops > 1
                && let iris_types::RouteDest::Unicast(ref base_nhs) = primary.attrs.dest
            {
                let mut merged_nhs = base_nhs.to_vec();
                for extra in accepted.iter().skip(1) {
                    if merged_nhs.len() >= max_nexthops {
                        break;
                    }
                    if let iris_types::RouteDest::Unicast(ref extra_nhs) = extra.attrs.dest {
                        for nh in extra_nhs {
                            if merged_nhs.len() >= max_nexthops {
                                break;
                            }
                            if !merged_nhs.contains(nh) {
                                merged_nhs.push(nh.clone());
                            }
                        }
                    }
                }
                if merged_nhs.len() != base_nhs.len() {
                    primary.attrs_mut().dest = iris_types::RouteDest::Unicast(merged_nhs.into());
                }
            }
            push(primary, best, recent);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tables_have_their_own_threads() {
        let interner = Arc::new(AttrInterner::new());
        let attrs = RouteAttrs::new(100, RouteSource::Static, RouteDest::Blackhole);
        let attrs = Arc::new(attrs);
        for name in ["a", "b"] {
            let table = spawn_routing_table(name, AddrFamily::Ipv4, Arc::clone(&interner));
            let from = table.attach_channel(ChannelConfig::new("from")).await;
            let to = table.attach_channel(ChannelConfig::new("to")).await;
            let (from, mut to) = (from.unwrap(), to.unwrap());
            for i in 0..1000 {
                let net = format!("10.{}.{}.0/24", i / 256, i % 256).parse().unwrap();
                let source = RouteSourceId::new("s", 0);
                let route = RouteEntry::new(net, source, Arc::clone(&attrs));
                from.update(route).await.unwrap();
            }
            let mut count = 0;
            while count < 1000 {
                let event = to.recv_event().await.unwrap();
                count += usize::from(matches!(event, RouteEvent::RouteChanged { .. }));
            }
            // The thread ends with the table.
            table.shutdown().await;
            while to.recv_event().await.is_some() {}
        }
    }

    #[tokio::test]
    async fn labels_of_tunnels_are_for_those_who_forward() {
        let table = spawn_routing_table("t", AddrFamily::Ipv4, Arc::new(AttrInterner::new()));
        let prefix: NetAddr = "192.0.2.1/32".parse().unwrap();
        let attach = |name: &str, tunnels| {
            let config = ChannelConfig {
                tunnels,
                ..ChannelConfig::new(name)
            };
            table.attach_channel(config)
        };
        let mut kernel = attach("kernel", true).await.unwrap();
        let mut other = attach("other", false).await.unwrap();
        let hop = Nexthop::dev("eth0");
        let via = |gateway: &str| Nexthop {
            gateway: Some(gateway.parse().unwrap()),
            onlink: true,
            ..hop.clone()
        };
        let hops = vec![via("10.0.0.1"), via("10.0.0.2")];
        let attrs = RouteAttrs::new(100, RouteSource::Ospf, RouteDest::Unicast(hops.into()));
        let route = RouteEntry::new(prefix, RouteSourceId::new("ospf", 0), Arc::new(attrs));
        other.update(route).await.unwrap();
        let labels = |route: RouteEntry| match &route.attrs.dest {
            RouteDest::Unicast(hops) => hops.iter().map(|h| h.labels.clone()).collect::<Vec<_>>(),
            dest => panic!("{dest:?}"),
        };
        let next = async |ch: &mut ChannelHandle| loop {
            if let Some(RouteEvent::RouteChanged { new, .. }) = ch.recv_event().await {
                return labels(new.unwrap());
            }
        };
        assert_eq!(next(&mut kernel).await, [[0; 0], [0; 0]]);

        let tunnel = vec![(via("10.0.0.2"), vec![100])];
        table.set_tunnel(prefix, tunnel).await.unwrap();
        assert_eq!(next(&mut kernel).await, [vec![], vec![100]]);
        let host = table
            .resolve_nexthop("192.0.2.1".parse().unwrap())
            .await
            .unwrap();
        assert!(matches!(&host.dest, RouteDest::Unicast(hops) if hops[1].labels == [100]));
        let tunnel = vec![(via("10.0.0.2"), vec![])];
        table.set_tunnel(prefix, tunnel).await.unwrap();
        assert_eq!(next(&mut kernel).await, [[0; 0], [0; 0]]);
        let host = table
            .resolve_tunnel("192.0.2.1".parse().unwrap())
            .await
            .unwrap();
        assert!(matches!(&host.dest, RouteDest::Unicast(hops) if hops[1].labels == [3]));
        table.set_tunnel(prefix, Vec::new()).await.unwrap();

        assert_eq!(next(&mut other).await, [[0; 0], [0; 0]]);
        let more = other.mailbox.events();
        assert!(
            !more
                .iter()
                .any(|e| matches!(e, RouteEvent::RouteChanged { .. })),
            "{more:?}"
        );
    }

    /// The numbers for what was imported before a flush are used again after 256 ones, even if none
    /// of them could finish.
    #[tokio::test]
    async fn any_number_of_flushes_removes_old_routes() {
        let table = spawn_routing_table("t", AddrFamily::Ipv4, Arc::new(AttrInterner::new()));
        let channel = table.attach_channel(ChannelConfig::new("c")).await.unwrap();
        let attrs = RouteAttrs::new(1, RouteSource::Static, RouteDest::Blackhole);
        let attrs = Arc::new(attrs);
        let import = |i: u32| {
            let net = Ipv4Net::new((0x0a00_0000 | i << 8).into(), 24).unwrap();
            let source = RouteSourceId::new("c", 0);
            RouteChange::Update(RouteEntry::new(NetAddr::V4(net), source, attrs.clone()))
        };
        // The table gets at most `CMD_BATCH` commands before each step of a flush.
        let many = FLUSH_CHUNK_PREFIXES as u32 * 5;
        for flushes in [1, 254, 255, 256, 257, 600] {
            channel
                .change((0..many).map(import).collect())
                .await
                .unwrap();
            tokio::task::unconstrained(async {
                for _ in 0..flushes {
                    channel.flush_routes().await.unwrap();
                }
            })
            .await;
            channel.change(vec![import(many)]).await.unwrap();
            let everything = "0.0.0.0/0".parse().unwrap();
            let mut left = 0;
            for _ in 0..1000 {
                left = table.query_subnets(everything).await.unwrap().len();
                if left == 1 {
                    break;
                }
            }
            assert_eq!(left, 1, "after {flushes} flushes");
        }
    }

    #[tokio::test]
    async fn only_the_result_of_several_changes_counts() {
        let table = spawn_routing_table("t", AddrFamily::Ipv4, Arc::new(AttrInterner::new()));
        let sender = table
            .attach_channel(ChannelConfig::new("sender"))
            .await
            .unwrap();
        let receiver = table
            .attach_channel(ChannelConfig::new("receiver"))
            .await
            .unwrap();
        let source = RouteSourceId::new("sender", 0);
        let update = |net: &str, preference| {
            let attrs = RouteAttrs::new(preference, RouteSource::Static, RouteDest::Blackhole);
            RouteChange::Update(RouteEntry::new(
                net.parse().unwrap(),
                source,
                Arc::new(attrs),
            ))
        };
        let withdraw = |net: &str| RouteChange::Withdraw(net.parse().unwrap(), source);
        let heard = async |changes| {
            sender.change(changes).await.unwrap();
            sender.sync().await.unwrap();
            let changes = receiver
                .mailbox
                .events()
                .into_iter()
                .filter_map(|event| match event {
                    RouteEvent::RouteChanged { prefix, new, old } => {
                        let preference = |r: Option<RouteEntry>| r.map(|r| r.attrs.preference);
                        Some((prefix.to_string(), preference(old), preference(new)))
                    }
                    _ => None,
                });
            changes.collect::<Vec<_>>()
        };
        let (a, b, c) = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24");
        let changes = vec![
            update(a, 1),
            update(b, 1),
            update(a, 2),
            update(c, 1),
            withdraw(c),
        ];
        let expected = [
            (a.to_string(), None, Some(2)),
            (b.to_string(), None, Some(1)),
        ];
        assert_eq!(heard(changes).await, expected);
        let changes = vec![update(a, 3), withdraw(b), update(a, 2), withdraw(c)];
        assert_eq!(heard(changes).await, [(b.to_string(), Some(1), None)]);
        assert_eq!(heard(vec![]).await, []);
    }

    #[test]
    fn traffic_is_divided_by_bandwidth() {
        let route = |bytes: Option<f32>, hops: usize| {
            let hops = (0..hops).map(|i| Nexthop::dev(format!("eth{i}"))).collect();
            let mut attrs = RouteAttrs::new(100, RouteSource::Bgp, RouteDest::Unicast(hops));
            let community = |b| iris_types::link_bandwidth_community(65000, b, true);
            attrs.set_ext_communities(bytes.map(|b| iris_types::ExtCommunity::Plain(community(b))));
            let source = RouteSourceId::new("bgp", 0);
            RouteEntry::new("192.0.2.0/24".parse().unwrap(), source, Arc::new(attrs))
        };
        let weights = |mut routes: Vec<RouteEntry>| {
            weigh_by_bandwidth(&mut routes);
            let hops = routes.iter().flat_map(|r| match &r.attrs.dest {
                RouteDest::Unicast(hops) => hops.iter().map(|h| h.weight).collect(),
                _ => Vec::new(),
            });
            hops.collect::<Vec<u8>>()
        };
        assert_eq!(
            weights(vec![route(Some(1e9), 1), route(Some(2.5e8), 1)]),
            [40, 10]
        );
        // Two ways to the same router share its bandwidth.
        assert_eq!(
            weights(vec![route(Some(1e9), 2), route(Some(5e8), 1)]),
            [10, 10, 10]
        );
        assert_eq!(
            weights(vec![route(Some(1e12), 1), route(Some(1e6), 1)]),
            [255, 1]
        );
        for other in [None, Some(0.0), Some(-1.0)] {
            assert_eq!(weights(vec![route(Some(1e9), 1), route(other, 1)]), [1, 1]);
        }
    }
}
