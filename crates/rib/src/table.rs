//! Actor-driven Routing Table backed by `PrefixTrie`, `HostCache`, and deadlock-free coalescing mailboxes.
//!
//! Analogous to BIRD's `rtable` + `channel` state machine in `nest/rt-table.c`.
//!
//! Key concurrency guarantees:
//! - Initial feed NEVER deadlocks regardless of table size (uses non-blocking per-channel `ExportMailbox`).
//! - Slow consumers (e.g. disconnected BMP collectors or busy Pipes) NEVER block `RoutingTableActor`.
//! - Dropping a `ChannelHandle` automatically triggers `DetachChannel` to flush all imported routes.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ipnet::{Ipv4Net, Ipv6Net};
use iris_filter::{AcceptAllFilter, FilterAction, RouteFilter};
use iris_types::{
    AddrFamily, ExtAttrKey, ExtAttrValue, NetAddr, Nexthop, RouteAttrs, RouteDest, RouteEntry, RouteSource,
    RouteSourceId,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Notify, broadcast, mpsc, oneshot};
use tracing::{debug, trace, warn};

use crate::best_path::{is_ecmp_equal, sort_prefix_routes};
use crate::hostcache::{HostCache, HostEntry, resolve_tunnel};
use crate::intern::AttrInterner;
use crate::trie::PrefixTrie;

#[derive(Debug, Error)]
pub enum RibError {
    #[error("routing table '{0}' is closed")]
    TableClosed(String),
    #[error("prefix family mismatch: table expects {expected}, got {got}")]
    FamilyMismatch { expected: AddrFamily, got: AddrFamily },
    #[error("channel {0} not found")]
    UnknownChannel(u64),
}

pub type ChannelId = u64;

/// Controls whether a channel receives only the single optimal route (`RA_OPTIMAL`),
/// ECMP-merged equal-cost paths (`RA_MERGED`), or all valid paths per source (`RA_ANY`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportMode {
    Optimal,
    Merged { max_nexthops: usize },
    All,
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

/// Prefix count limit on a RIB channel (analogous to BIRD's `struct channel_limit`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelLimit {
    pub max_routes: usize,
    pub action: LimitAction,
}

/// Optional protocol-level pre-export predicate evaluated BEFORE `out_filter`
/// (e.g. BIRD2's `NO_EXPORT` / `NO_ADVERTISE` check on BGP-sourced routes, BGP-15).
pub type ExportPreFilter = Arc<dyn Fn(&RouteEntry) -> bool + Send + Sync>;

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
        self.0.get(prefix)?.iter().find(same).map(|(_, labels)| labels)
    }

    /// Whether the gateway itself is the end of the tunnel, so that no label is needed
    pub(crate) fn ends_at(&self, prefix: &NetAddr, hop: &Nexthop) -> bool {
        self.labels(prefix, hop).is_some_and(Vec::is_empty)
    }

    fn applied(&self, mut route: RouteEntry, interner: &AttrInterner) -> RouteEntry {
        if route.attrs.source != RouteSource::Bgp
            && self.0.contains_key(&route.prefix)
            && let prefix = route.prefix
            && let RouteDest::Unicast(hops) = &mut route.attrs_mut().dest
        {
            for hop in hops {
                self.apply(&prefix, hop);
            }
            route.attrs = interner.intern_arc(route.attrs);
        }
        route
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
    pub source_proto: Option<String>,
    pub source_type: Option<RouteSource>,
    /// `true` if this route change invalidated at least one entry in `HostCache` (REV-4).
    pub hostcache_invalidated: bool,
}

/// Export event stream delivered from a routing table to an attached protocol channel.
#[derive(Debug, Clone)]
// Nearly all events are changes of routes.
#[allow(clippy::large_enum_variant)]
pub enum RouteEvent {
    /// Signals start of initial table feed (analogous to BIRD's `feed_begin`).
    FeedBegin,
    /// Optimal exported route changed for `prefix`. `new: None` means withdraw.
    RouteChanged {
        prefix: NetAddr,
        new: Option<RouteEntry>,
        old: Option<RouteEntry>,
    },
    /// Signals end of initial table feed (analogous to BIRD's `feed_end`).
    FeedEnd,
    /// The channel has imported so many routes that its session has to end.
    ImportLimit,
}

/// Non-blocking, bounded-memory coalescing export mailbox per attached channel.
///
/// Guarantees that `RoutingTableActor` never blocks on slow consumers or huge initial feeds,
/// while preserving exact `FeedBegin -> ... -> FeedEnd` ordering and coalescing repeated updates
/// to the same prefix into a single pending delta.
type ExportKey = (NetAddr, Option<RouteSourceId>);

#[derive(Default)]
struct ExportMailboxState {
    feed_queue: VecDeque<RouteEvent>,
    /// Coalesced post-feed deltas keyed by `(prefix, optional source)`: `(first_unconsumed_old, latest_new)`.
    dirty_deltas: BTreeMap<ExportKey, (Option<RouteEntry>, Option<RouteEntry>)>,
    dirty_order: VecDeque<ExportKey>,
    import_limit: bool,
    receiver_closed: bool,
    sender_closed: bool,
}

struct ExportMailbox {
    state: Mutex<ExportMailboxState>,
    notify: Notify,
}

impl ExportMailbox {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(ExportMailboxState::default()),
            notify: Notify::new(),
        })
    }

    fn enqueue_feed(&self, events: Vec<RouteEvent>) {
        let mut guard = self.state.lock().expect("mailbox lock poisoned");
        if guard.receiver_closed {
            return;
        }
        guard.feed_queue.extend(events);
        drop(guard);
        self.notify.notify_one();
    }

    /// Pushes a delta non-blockingly. Returns `false` if the receiver has dropped.
    fn push_delta(
        &self,
        key: ExportKey,
        new: Option<RouteEntry>,
        old: Option<RouteEntry>,
    ) -> bool {
        let mut guard = self.state.lock().expect("mailbox lock poisoned");
        if guard.receiver_closed {
            return false;
        }
        if let Some((_, latest_new)) = guard.dirty_deltas.get_mut(&key) {
            *latest_new = new;
        } else {
            guard.dirty_deltas.insert(key.clone(), (old, new));
            guard.dirty_order.push_back(key);
        }
        drop(guard);
        self.notify.notify_one();
        true
    }

    fn report_import_limit(&self) {
        self.state.lock().expect("mailbox lock poisoned").import_limit = true;
        self.notify.notify_one();
    }

    fn close_sender(&self) {
        let mut guard = self.state.lock().expect("mailbox lock poisoned");
        guard.sender_closed = true;
        drop(guard);
        self.notify.notify_one();
    }

    fn close_receiver(&self) {
        let mut guard = self.state.lock().expect("mailbox lock poisoned");
        guard.receiver_closed = true;
        guard.feed_queue.clear();
        guard.dirty_deltas.clear();
        guard.dirty_order.clear();
    }

    /// Non-blockingly drains up to `max` immediately available export events in one lock
    /// acquisition without waiting (REV-40).
    fn try_recv_batch(&self, max: usize, out: &mut Vec<RouteEvent>) {
        if max == 0 {
            return;
        }
        let mut guard = self.state.lock().expect("mailbox lock poisoned");
        while out.len() < max {
            if let Some(ev) = guard.feed_queue.pop_front() {
                out.push(ev);
                continue;
            }
            let mut pushed = false;
            while let Some(key) = guard.dirty_order.pop_front() {
                if let Some((old, new)) = guard.dirty_deltas.remove(&key) {
                    let unchanged = match (&old, &new) {
                        (None, None) => true,
                        (Some(a), Some(b)) => {
                            a.source == b.source && a.attrs == b.attrs && a.flags == b.flags
                        }
                        _ => false,
                    };
                    if unchanged {
                        continue;
                    }
                    out.push(RouteEvent::RouteChanged {
                        prefix: key.0,
                        new,
                        old,
                    });
                    pushed = true;
                    break;
                }
            }
            if !pushed {
                break;
            }
        }
    }

    async fn recv(&self) -> Option<RouteEvent> {
        loop {
            let notified = self.notify.notified();
            {
                let mut guard = self.state.lock().expect("mailbox lock poisoned");
                if std::mem::take(&mut guard.import_limit) {
                    return Some(RouteEvent::ImportLimit);
                }
                if let Some(ev) = guard.feed_queue.pop_front() {
                    return Some(ev);
                }
                while let Some(key) = guard.dirty_order.pop_front() {
                    if let Some((old, new)) = guard.dirty_deltas.remove(&key) {
                        // Skip coalesced no-op deltas (None->None or R1->R2->R1 before consumption)
                        let unchanged = match (&old, &new) {
                            (None, None) => true,
                            (Some(a), Some(b)) => {
                                a.source == b.source && a.attrs == b.attrs && a.flags == b.flags
                            }
                            _ => false,
                        };
                        if unchanged {
                            continue;
                        }
                        return Some(RouteEvent::RouteChanged {
                            prefix: key.0,
                            new,
                            old,
                        });
                    }
                }
                if guard.sender_closed {
                    return None;
                }
            }
            notified.await;
        }
    }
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
    mailbox: Arc<ExportMailbox>,
    detached: bool,
}

impl ChannelHandle {
    pub async fn update(&self, route: RouteEntry) -> Result<(), RibError> {
        self.cmd_tx
            .send(TableCmd::UpdateRoute {
                channel_id: self.id,
                route,
            })
            .await
            .map_err(|_| RibError::TableClosed(self.table_name.clone()))
    }

    pub async fn withdraw(&self, prefix: NetAddr, source: RouteSourceId) -> Result<(), RibError> {
        self.cmd_tx
            .send(TableCmd::WithdrawRoute {
                channel_id: self.id,
                prefix,
                source,
            })
            .await
            .map_err(|_| RibError::TableClosed(self.table_name.clone()))
    }

    /// Marks all routes imported by this channel as `stale` (BIRD `rt_refresh_begin`).
    pub async fn begin_refresh(&self) -> Result<(), RibError> {
        self.cmd_tx
            .send(TableCmd::BeginRefresh {
                channel_id: self.id,
            })
            .await
            .map_err(|_| RibError::TableClosed(self.table_name.clone()))
    }

    /// Sweeps any remaining `stale` routes from this channel (BIRD `rt_refresh_end`).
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

    /// Receive the next export event from the routing table.
    pub async fn recv_event(&mut self) -> Option<RouteEvent> {
        self.mailbox.recv().await
    }

    /// The same for whoever shares the channel. Only one can wait at a time.
    pub async fn next_event(&self) -> Option<RouteEvent> {
        self.mailbox.recv().await
    }

    /// Non-blockingly drains up to `max` immediately ready export events into `out` (REV-40).
    pub fn try_recv_batch(&mut self, max: usize, out: &mut Vec<RouteEvent>) {
        self.mailbox.try_recv_batch(max, out);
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

    pub async fn query_routes(&self, prefix: Option<NetAddr>) -> Result<Vec<PrefixRoutes>, RibError> {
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
    /// (hitless filter reload, analogous to BIRD2 `channel_reconfigure`).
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
    UpdateRoute {
        channel_id: ChannelId,
        route: RouteEntry,
    },
    WithdrawRoute {
        channel_id: ChannelId,
        prefix: NetAddr,
        source: RouteSourceId,
    },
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

struct StoredRoute {
    channel_id: ChannelId,
    entry: RouteEntry,
    /// CFG-2: Pre-filter attributes preserved so hitless `in_filter` reload never double-mutates
    /// (e.g. double `bgp_path.prepend`) when re-evaluating stored routes.
    raw_attrs: Option<Arc<RouteAttrs>>,
}

/// RIB-4 / BIRD2 `rte_validate`: Reject loopback (`127/8`, `::1/128`) and multicast
/// (`224/4`, `ff00::/8`) prefixes learned from dynamic routing protocols.
fn is_valid_dynamic_prefix(prefix: NetAddr, source: RouteSource) -> bool {
    if !matches!(
        source,
        RouteSource::Bgp | RouteSource::Ospf | RouteSource::Babel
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
    mailbox: Arc<ExportMailbox>,
    exported: HashMap<NetAddr, Vec<(Option<RouteSourceId>, RouteEntry)>>,
    imported_count: usize,
    /// When it was last said in the log that these are too many.
    limit_logged: Option<Instant>,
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
        interner,
        cmd_tx,
        change_tx,
        next_channel_id: 1,
        channels: HashMap::new(),
        trie: PrefixTrie::new(),
        hostcache: HostCache::new(),
        tunnels: Tunnels::default(),
        flush_jobs: VecDeque::new(),
    };

    tokio::spawn(actor.run(cmd_rx));
    handle
}

/// REV-41: Prefixes removed per actor turn while flushing a channel's routes, so a large flush
/// (BGP session down, channel detach) never blocks other table commands for long.
/// BIRD's `rt_prune_table()` similarly works in bounded steps and reschedules itself.
const FLUSH_CHUNK_PREFIXES: usize = 1024;
/// How many prefixes a query gets at once
const PAGE_PREFIXES: usize = 1000;
/// REV-41: Queued table commands handled between two flush chunks.
const FLUSH_CMD_BUDGET: usize = 256;

/// REV-41: An in-progress, incremental flush of all routes imported by one channel.
struct FlushJob {
    channel_id: ChannelId,
    /// Prefixes still to visit, in scan order.
    order: VecDeque<NetAddr>,
    /// Prefixes still pending. A prefix leaves this set when it is flushed, either by the
    /// background step or eagerly before a newer command from the same channel touches it.
    pending: HashSet<NetAddr>,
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

fn all_routes((prefix, list): (NetAddr, &Vec<StoredRoute>)) -> PrefixRoutes {
    PrefixRoutes {
        prefix,
        routes: list.iter().map(|r| r.entry.clone()).collect(),
    }
}

struct RoutingTableActor {
    name: String,
    family: AddrFamily,
    interner: Arc<AttrInterner>,
    cmd_tx: mpsc::Sender<TableCmd>,
    change_tx: broadcast::Sender<TableChangeEvent>,
    next_channel_id: ChannelId,
    channels: HashMap<ChannelId, AttachedChannel>,
    trie: PrefixTrie<Vec<StoredRoute>>,
    hostcache: HostCache,
    tunnels: Tunnels,
    /// REV-41: Channel flushes still in progress, processed in bounded chunks.
    flush_jobs: VecDeque<FlushJob>,
}

impl RoutingTableActor {
    fn is_v4(&self) -> bool {
        self.family == AddrFamily::Ipv4
    }

    async fn run(mut self, mut cmd_rx: mpsc::Receiver<TableCmd>) {
        debug!(table = %self.name, family = %self.family, "routing table started");
        loop {
            if self.flush_jobs.is_empty() {
                let Some(cmd) = cmd_rx.recv().await else {
                    break;
                };
                if self.handle_cmd(cmd) {
                    break;
                }
                continue;
            }
            // REV-41: A flush is in progress. Serve up to `FLUSH_CMD_BUDGET` already-queued
            // commands, then remove one bounded chunk of prefixes and yield, so queries and
            // other protocols' updates are never stuck behind a whole-table flush.
            let mut shutdown = false;
            for _ in 0..FLUSH_CMD_BUDGET {
                let Ok(cmd) = cmd_rx.try_recv() else {
                    break;
                };
                if self.handle_cmd(cmd) {
                    shutdown = true;
                    break;
                }
            }
            if shutdown {
                break;
            }
            self.flush_step(FLUSH_CHUNK_PREFIXES);
            tokio::task::yield_now().await;
        }
    }

    /// Handles one table command. Returns `true` when the actor must stop.
    fn handle_cmd(&mut self, cmd: TableCmd) -> bool {
        {
            match cmd {
                TableCmd::AttachChannel { config, reply_tx } => {
                    let handle = self.handle_attach(config);
                    let _ = reply_tx.send(handle);
                }
                TableCmd::DetachChannel { channel_id } => {
                    self.handle_detach(channel_id);
                }
                TableCmd::UpdateRoute { channel_id, route } => {
                    self.handle_update(channel_id, route);
                }
                TableCmd::WithdrawRoute {
                    channel_id,
                    prefix,
                    source,
                } => {
                    self.handle_withdraw(channel_id, prefix, &source);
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
                        |list| best_valid_route(list),
                        &self.tunnels,
                    ));
                }
                TableCmd::ResolveNexthop { target, reply_tx } => {
                    // RIB-2: Enforce address-family match so IPv6 targets never match IPv4 default routes
                    let entry = if target.is_ipv4() == self.is_v4() {
                        self.hostcache
                            .resolve_with(target, &self.trie, |list| best_valid_route(list), &self.tunnels)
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
                        self.tunnels.0.remove(&prefix)
                    } else {
                        self.tunnels.0.insert(prefix, tunnel.clone())
                    };
                    if old.unwrap_or_default() != tunnel {
                        let hostcache_invalidated = self.hostcache.invalidate_prefix(prefix);
                        let _ = self.change_tx.send(TableChangeEvent {
                            prefix,
                            source_proto: None,
                            source_type: None,
                            hostcache_invalidated,
                        });
                        self.notify_prefix_change(prefix);
                    }
                }
                TableCmd::Stats { reply_tx } => {
                    let mut route_count = 0;
                    self.trie.for_each(|list| route_count += list.len());
                    let stats = TableStats {
                        name: self.name.clone(),
                        family: self.family,
                        prefix_count: self.trie.len(),
                        route_count,
                        channel_count: self.channels.len(),
                        interned_attrs: self.interner.live_count(),
                        hostcache_entries: self.hostcache.len(),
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
                    let _ = reply_tx.send(ok);
                }
                TableCmd::GetFilters {
                    channel_name,
                    reply_tx,
                } => {
                    let mut channels = self.channels.values().map(|ch| &ch.config);
                    let config = channels.find(|c| c.name == channel_name);
                    let filters =
                        config.map(|c| (Arc::clone(&c.in_filter), Arc::clone(&c.out_filter)));
                    let _ = reply_tx.send(filters);
                }
                TableCmd::Shutdown => {
                    debug!(table = %self.name, "routing table shutting down");
                    // REV-41: Finish pending flushes so remaining channels still receive the
                    // withdrawals before their mailboxes close (same outcome as a synchronous flush).
                    self.flush_step(usize::MAX);
                    for ch in self.channels.values() {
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

        let mailbox = ExportMailbox::new();
        let export_enabled = config.export_enabled;
        let chan_name = config.name.clone();

        let mut channel = AttachedChannel {
            config,
            mailbox: Arc::clone(&mailbox),
            exported: HashMap::new(),
            imported_count: 0,
            limit_logged: None,
        };

        // Non-blocking initial route feed (never blocks regardless of prefix count)
        if export_enabled {
            let mut feed_events = Vec::with_capacity(self.trie.len() + 2);
            feed_events.push(RouteEvent::FeedBegin);
            let snapshot: Vec<_> = self
                .trie
                .iter(self.is_v4())
                .into_iter()
                .filter(|(prefix, _)| channel.config.wants(prefix))
                .filter_map(|(prefix, routes)| {
                    let accepted =
                        exported_routes(routes, &channel.config, &self.interner, &self.tunnels);
                    if accepted.is_empty() {
                        None
                    } else {
                        Some((prefix, accepted))
                    }
                })
                .collect();

            for (prefix, accepted) in snapshot {
                for (_, candidate) in &accepted {
                    feed_events.push(RouteEvent::RouteChanged {
                        prefix,
                        new: Some(candidate.clone()),
                        old: None,
                    });
                }
                channel.exported.insert(prefix, accepted);
            }
            feed_events.push(RouteEvent::FeedEnd);
            channel.mailbox.enqueue_feed(feed_events);
        }

        self.channels.insert(id, channel);
        debug!(table = %self.name, channel = %chan_name, id, "channel attached");

        ChannelHandle {
            id,
            table_name: self.name.clone(),
            cmd_tx: self.cmd_tx.clone(),
            mailbox,
            detached: false,
        }
    }

    fn handle_flush_channel(&mut self, channel_id: ChannelId) {
        if !self.channels.contains_key(&channel_id) {
            return;
        }
        self.start_flush(channel_id);
    }

    fn handle_detach(&mut self, channel_id: ChannelId) {
        if let Some(ch) = self.channels.remove(&channel_id) {
            ch.mailbox.close_sender();
            debug!(table = %self.name, channel = %ch.config.name, id = channel_id, "channel detaching, flushing imported routes");
        } else {
            return;
        }
        self.start_flush(channel_id);
    }

    /// REV-41: Queues an incremental flush of every route imported by `channel_id`.
    /// The routes are removed in `FLUSH_CHUNK_PREFIXES` steps by `flush_step`, interleaved
    /// with other table commands, instead of in one long actor turn.
    fn start_flush(&mut self, channel_id: ChannelId) {
        let order: VecDeque<NetAddr> = self
            .trie
            .iter(self.is_v4())
            .into_iter()
            .filter_map(|(prefix, list)| {
                if list.iter().any(|r| r.channel_id == channel_id) {
                    Some(prefix)
                } else {
                    None
                }
            })
            .collect();
        // A new flush of the same channel supersedes the old job: the fresh scan covers it.
        self.flush_jobs.retain(|job| job.channel_id != channel_id);
        if order.is_empty() {
            return;
        }
        debug!(table = %self.name, id = channel_id, prefixes = order.len(), "REV-41: incremental channel flush started");
        let pending = order.iter().copied().collect();
        self.flush_jobs.push_back(FlushJob {
            channel_id,
            order,
            pending,
        });
    }

    /// REV-41: Removes up to `budget` pending prefixes from the queued flush jobs.
    fn flush_step(&mut self, budget: usize) {
        let mut done = 0usize;
        while done < budget {
            let Some(job) = self.flush_jobs.front_mut() else {
                break;
            };
            let Some(prefix) = job.order.pop_front() else {
                self.flush_jobs.pop_front();
                self.interner.prune_dead();
                continue;
            };
            if !job.pending.remove(&prefix) {
                // Already flushed eagerly by a newer command from the same channel.
                continue;
            }
            let channel_id = job.channel_id;
            self.remove_where(prefix, |r| r.channel_id == channel_id);
            done += 1;
        }
    }

    /// REV-41: Before a newer command from `channel_id` touches `prefix`, removes the routes of
    /// that channel at `prefix` that are still waiting to be flushed. Each prefix therefore ends
    /// up exactly as if the whole flush had finished before the command, and a route re-imported
    /// after a quick reconnect is never removed by the older flush.
    fn flush_pending_prefix(&mut self, channel_id: ChannelId, prefix: NetAddr) {
        let hit = self
            .flush_jobs
            .iter_mut()
            .any(|job| job.channel_id == channel_id && job.pending.remove(&prefix));
        if hit {
            self.remove_where(prefix, |r| r.channel_id == channel_id);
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
        // REV-41: Apply any still-pending flush of this channel at this prefix first.
        self.flush_pending_prefix(channel_id, route.prefix);

        let Some(channel) = self.channels.get(&channel_id) else {
            return;
        };

        // RIB-4: Validate dynamic routing protocol prefixes (reject loopback/multicast)
        if !is_valid_dynamic_prefix(route.prefix, route.attrs.source) {
            debug!(
                table = %self.name,
                prefix = %route.prefix,
                source = %route.attrs.source,
                "RIB-4: rejecting invalid dynamic prefix (loopback/multicast)"
            );
            return;
        }

        // CFG-2: Snapshot pre-filter attributes before `in_filter` mutates them
        let pre_filter_attrs = self.interner.intern_arc(Arc::clone(&route.attrs));

        let action = channel.config.in_filter.evaluate(&mut route);
        let keep_filtered = channel.config.keep_filtered;
        let import_limit = channel.config.import_limit;
        let current_imported = channel.imported_count;
        let chan_name = channel.config.name.clone();
        match action {
            FilterAction::Accept => {
                route.flags.filtered = false;
                finalize_imported_bgp_flags(&mut route);
            }
            FilterAction::Reject => {
                if keep_filtered {
                    route.flags.filtered = true;
                } else {
                    let prefix = route.prefix;
                    let source = route.source.clone();
                    self.handle_withdraw(channel_id, prefix, &source);
                    return;
                }
            }
        }

        route.attrs = self.interner.intern_arc(route.attrs);
        let raw_attrs_opt = if keep_filtered || !Arc::ptr_eq(&route.attrs, &pre_filter_attrs) {
            Some(pre_filter_attrs)
        } else {
            None
        };

        let prefix = route.prefix;
        // RIB-7 / BIRD2: If an identical route from the same channel & source already exists,
        // clear its stale flag and exit without re-sorting, resetting timestamps, invalidating
        // hostcache, or triggering downstream NHU/export churn!
        if let Some(list) = self.trie.get_mut(&prefix)
            && let Some(existing) = list
                .iter_mut()
                .find(|r| r.channel_id == channel_id && r.entry.source == route.source)
            && existing.entry.attrs == route.attrs
            && existing.entry.flags.filtered == route.flags.filtered
            && existing.raw_attrs == raw_attrs_opt
        {
            existing.entry.flags.stale = false;
            return;
        }

        let existing_valid = self.trie.get(&prefix).and_then(|list| {
            list.iter()
                .find(|r| r.channel_id == channel_id && r.entry.source == route.source)
                .map(|r| r.entry.is_valid())
        });
        let will_increment_imported = route.is_valid() && existing_valid != Some(true);

        if will_increment_imported
            && let Some(lim) = import_limit
            && current_imported >= lim.max_routes
        {
            const LOG_INTERVAL: Duration = Duration::from_secs(60);
            if let Some(ch) = self.channels.get_mut(&channel_id) {
                if ch.limit_logged.is_none_or(|at| at.elapsed() >= LOG_INTERVAL) {
                    ch.limit_logged = Some(Instant::now());
                    warn!(
                        table = %self.name,
                        channel = %chan_name,
                        %prefix,
                        max = lim.max_routes,
                        action = ?lim.action,
                        "more routes than the import limit allows"
                    );
                }
                if lim.action.is_fatal() {
                    ch.mailbox.report_import_limit();
                }
            }
            if lim.action != LimitAction::Warn {
                return;
            }
        }

        let src_proto = route.source.proto_name.clone();
        let src_type = route.attrs.source;
        let new_valid = route.is_valid();
        let list = self.trie.entry_or_default(prefix);

        if let Some(existing) = list
            .iter_mut()
            .find(|r| r.channel_id == channel_id && r.entry.source == route.source)
        {
            let was_valid = existing.entry.is_valid();
            existing.entry = route;
            existing.raw_attrs = raw_attrs_opt;
            if let Some(ch) = self.channels.get_mut(&channel_id) {
                match (was_valid, new_valid) {
                    (false, true) => ch.imported_count += 1,
                    (true, false) => ch.imported_count = ch.imported_count.saturating_sub(1),
                    _ => {}
                }
            }
        } else {
            list.push(StoredRoute {
                channel_id,
                entry: route,
                raw_attrs: raw_attrs_opt,
            });
            if new_valid
                && let Some(ch) = self.channels.get_mut(&channel_id)
            {
                ch.imported_count += 1;
            }
        }

        sort_prefix_routes(list, |r| &r.entry);

        let hostcache_invalidated = self.hostcache.invalidate_prefix(prefix);
        let _ = self.change_tx.send(TableChangeEvent {
            prefix,
            source_proto: Some(src_proto),
            source_type: Some(src_type),
            hostcache_invalidated,
        });
        trace!(table = %self.name, %prefix, "route updated");
        self.notify_prefix_change(prefix);
    }

    fn handle_withdraw(&mut self, channel_id: ChannelId, prefix: NetAddr, source: &RouteSourceId) {
        let prefix = prefix.trunc();
        // REV-41: Apply any still-pending flush of this channel at this prefix first.
        self.flush_pending_prefix(channel_id, prefix);
        self.remove_where(prefix, |r| {
            r.channel_id == channel_id && r.entry.source == *source
        });
    }

    fn handle_begin_refresh(&mut self, channel_id: ChannelId) {
        let is_v4 = self.is_v4();
        // RIB-1 / BIRD2: Marking routes `stale` does NOT change best-path ordering, so we must NOT
        // re-sort, invalidate hostcache, or broadcast churn during periodic scans or GR start.
        for (_, list) in self.trie.iter_mut(is_v4) {
            for r in list.iter_mut() {
                if r.channel_id == channel_id {
                    r.entry.flags.stale = true;
                }
            }
        }
    }

    fn handle_end_refresh(&mut self, channel_id: ChannelId) {
        let stale_prefixes: Vec<NetAddr> = self
            .trie
            .iter(self.is_v4())
            .into_iter()
            .filter_map(|(prefix, list)| {
                if list
                    .iter()
                    .any(|r| r.channel_id == channel_id && r.entry.flags.stale)
                {
                    Some(prefix)
                } else {
                    None
                }
            })
            .collect();

        for prefix in stale_prefixes {
            self.remove_where(prefix, |r| r.channel_id == channel_id && r.entry.flags.stale);
        }
        self.interner.prune_dead();
    }

    fn remove_where<F>(&mut self, prefix: NetAddr, predicate: F)
    where
        F: Fn(&StoredRoute) -> bool,
    {
        let (removed_channels, should_remove_node, removed_proto, removed_type) = {
            let Some(list) = self.trie.get_mut(&prefix) else {
                return;
            };
            let before = list.len();
            let mut removed_channels = Vec::new();
            let mut removed_proto = None;
            let mut removed_type = None;
            list.retain(|r| {
                if predicate(r) {
                    if r.entry.is_valid() {
                        removed_channels.push(r.channel_id);
                    }
                    if removed_proto.is_none() {
                        removed_proto = Some(r.entry.source.proto_name.clone());
                        removed_type = Some(r.entry.attrs.source);
                    } else if removed_type != Some(r.entry.attrs.source) {
                        removed_type = None;
                    }
                    false
                } else {
                    true
                }
            });
            if list.len() == before {
                return;
            }
            if list.is_empty() {
                (removed_channels, true, removed_proto, removed_type)
            } else {
                sort_prefix_routes(list, |r| &r.entry);
                (removed_channels, false, removed_proto, removed_type)
            }
        };

        for ch_id in removed_channels {
            if let Some(ch) = self.channels.get_mut(&ch_id) {
                ch.imported_count = ch.imported_count.saturating_sub(1);
            }
        }

        if should_remove_node {
            self.trie.remove(&prefix);
        }

        let hostcache_invalidated = self.hostcache.invalidate_prefix(prefix);
        let _ = self.change_tx.send(TableChangeEvent {
            prefix,
            source_proto: removed_proto,
            source_type: removed_type,
            hostcache_invalidated,
        });
        self.notify_prefix_change(prefix);
    }

    fn handle_update_filters(
        &mut self,
        channel_name: &str,
        in_filter: Option<Arc<dyn RouteFilter>>,
        out_filter: Option<Arc<dyn RouteFilter>>,
    ) -> bool {
        let Some((&chan_id, _)) = self
            .channels
            .iter()
            .find(|(_, ch)| ch.config.name == channel_name)
        else {
            return false;
        };

        let in_changed = in_filter.is_some();
        let out_changed = out_filter.is_some();
        if let Some(ch) = self.channels.get_mut(&chan_id) {
            if let Some(f) = in_filter {
                ch.config.in_filter = f;
            }
            if let Some(f) = out_filter {
                ch.config.out_filter = f;
            }
        }

        // Re-evaluate all stored routes imported by this channel when `in_filter` changed
        if in_changed {
            let (in_filter_arc, keep_filtered) = {
                let ch = &self.channels[&chan_id];
                (Arc::clone(&ch.config.in_filter), ch.config.keep_filtered)
            };
            let is_v4 = self.is_v4();
            let mut changed_prefixes: Vec<(NetAddr, Option<String>, Option<RouteSource>, bool)> =
                Vec::new();
            let mut new_valid_count = 0usize;

            for (prefix, list) in self.trie.iter_mut(is_v4) {
                let mut touched = false;
                let mut src_proto = None;
                let mut src_type = None;
                let mut i = 0;
                while i < list.len() {
                    if list[i].channel_id == chan_id {
                        let mut candidate = list[i].entry.clone();
                        // CFG-2: Re-evaluate the new filter against the original pre-filter attributes!
                        let orig_attrs = list[i]
                            .raw_attrs
                            .clone()
                            .unwrap_or_else(|| Arc::clone(&list[i].entry.attrs));
                        candidate.attrs = Arc::clone(&orig_attrs);
                        match in_filter_arc.evaluate(&mut candidate) {
                            FilterAction::Accept => {
                                candidate.flags.filtered = false;
                                finalize_imported_bgp_flags(&mut candidate);
                                candidate.attrs = self.interner.intern_arc(candidate.attrs);
                                new_valid_count += 1;
                                if keep_filtered || !Arc::ptr_eq(&candidate.attrs, &orig_attrs) {
                                    list[i].raw_attrs = Some(orig_attrs);
                                } else {
                                    list[i].raw_attrs = None;
                                }
                                if list[i].entry.flags.filtered
                                    || list[i].entry.attrs != candidate.attrs
                                {
                                    src_proto = Some(candidate.source.proto_name.clone());
                                    src_type = Some(candidate.attrs.source);
                                    list[i].entry = candidate;
                                    touched = true;
                                }
                                i += 1;
                            }
                            FilterAction::Reject => {
                                src_proto = Some(list[i].entry.source.proto_name.clone());
                                src_type = Some(list[i].entry.attrs.source);
                                if keep_filtered {
                                    list[i].raw_attrs = Some(orig_attrs);
                                    if !list[i].entry.flags.filtered {
                                        list[i].entry.flags.filtered = true;
                                        touched = true;
                                    }
                                    i += 1;
                                } else {
                                    list.remove(i);
                                    touched = true;
                                }
                            }
                        }
                    } else {
                        i += 1;
                    }
                }
                if touched {
                    if !list.is_empty() {
                        sort_prefix_routes(list, |r| &r.entry);
                    }
                    changed_prefixes.push((prefix, src_proto, src_type, list.is_empty()));
                }
            }

            if let Some(ch) = self.channels.get_mut(&chan_id) {
                ch.imported_count = new_valid_count;
            }
            for (prefix, source_proto, source_type, is_empty) in changed_prefixes {
                if is_empty {
                    self.trie.remove(&prefix);
                }
                let hostcache_invalidated = self.hostcache.invalidate_prefix(prefix);
                let _ = self.change_tx.send(TableChangeEvent {
                    prefix,
                    source_proto,
                    source_type,
                    hostcache_invalidated,
                });
                self.notify_prefix_change(prefix);
            }
            self.interner.prune_dead();
        }

        // Re-evaluate all exported prefixes for this channel when `out_filter` changed (O(n) via HashSet, RIB-5)
        if out_changed {
            let mut all_prefixes: std::collections::HashSet<NetAddr> = self
                .trie
                .iter(self.is_v4())
                .into_iter()
                .map(|(p, _)| p)
                .collect();
            if let Some(ch) = self.channels.get(&chan_id) {
                all_prefixes.extend(ch.exported.keys().copied());
            }
            for prefix in all_prefixes {
                self.notify_prefix_change_for_channel(chan_id, prefix);
            }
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

    fn notify_prefix_change_for_channel(&mut self, chan_id: ChannelId, prefix: NetAddr) {
        let dead = {
            let Some(channel) = self.channels.get_mut(&chan_id) else {
                return;
            };
            if !channel.config.wants(&prefix) {
                return;
            }
            let next_exported = self
                .trie
                .get(&prefix)
                .map(|list| {
                    exported_routes(list, &channel.config, &self.interner, &self.tunnels)
                })
                .unwrap_or_default();
            let prev_exported = channel.exported.get(&prefix).cloned().unwrap_or_default();
            let mut channel_dead = false;
            for (subkey, next_route) in &next_exported {
                let prev_route = prev_exported
                    .iter()
                    .find(|(k, _)| k == subkey)
                    .map(|(_, r)| r.clone());
                let changed = match &prev_route {
                    None => true,
                    Some(prev) => prev.source != next_route.source || prev.attrs != next_route.attrs,
                };
                if changed
                    && !channel.mailbox.push_delta(
                        (prefix, subkey.clone()),
                        Some(next_route.clone()),
                        prev_route,
                    )
                {
                    channel_dead = true;
                    break;
                }
            }
            if !channel_dead {
                for (subkey, prev_route) in &prev_exported {
                    if !next_exported.iter().any(|(k, _)| k == subkey)
                        && !channel.mailbox.push_delta(
                            (prefix, subkey.clone()),
                            None,
                            Some(prev_route.clone()),
                        )
                    {
                        channel_dead = true;
                        break;
                    }
                }
            }
            if next_exported.is_empty() {
                channel.exported.remove(&prefix);
            } else {
                channel.exported.insert(prefix, next_exported);
            }
            channel_dead
        };
        if dead {
            self.handle_detach(chan_id);
        }
    }

    fn notify_prefix_change(&mut self, prefix: NetAddr) {
        let mut dead_channels = Vec::new();

        for (&chan_id, channel) in &mut self.channels {
            if !channel.config.wants(&prefix) {
                continue;
            }

            let next_exported = self
                .trie
                .get(&prefix)
                .map(|list| {
                    exported_routes(list, &channel.config, &self.interner, &self.tunnels)
                })
                .unwrap_or_default();

            let prev_exported = channel.exported.get(&prefix).cloned().unwrap_or_default();

            let mut channel_dead = false;
            // Emit updates / additions for all next_exported subkeys
            for (subkey, next_route) in &next_exported {
                let prev_route = prev_exported
                    .iter()
                    .find(|(k, _)| k == subkey)
                    .map(|(_, r)| r.clone());
                let changed = match &prev_route {
                    None => true,
                    Some(prev) => prev.source != next_route.source || prev.attrs != next_route.attrs,
                };
                if changed
                    && !channel.mailbox.push_delta(
                        (prefix, subkey.clone()),
                        Some(next_route.clone()),
                        prev_route,
                    )
                {
                    channel_dead = true;
                    break;
                }
            }

            // Emit withdrawals for any previously exported subkeys no longer present
            if !channel_dead {
                for (subkey, prev_route) in &prev_exported {
                    if !next_exported.iter().any(|(k, _)| k == subkey)
                        && !channel.mailbox.push_delta(
                            (prefix, subkey.clone()),
                            None,
                            Some(prev_route.clone()),
                        )
                    {
                        channel_dead = true;
                        break;
                    }
                }
            }

            if next_exported.is_empty() {
                channel.exported.remove(&prefix);
            } else {
                channel.exported.insert(prefix, next_exported);
            }

            if channel_dead {
                dead_channels.push(chan_id);
            }
        }

        // Properly flush all imported routes from any dead channel (zero zombie routes!)
        for id in dead_channels {
            self.handle_detach(id);
        }
    }

    fn handle_query(&self, prefix: NetAddr) -> Vec<PrefixRoutes> {
        if prefix.family() != self.family {
            return Vec::new();
        }
        let prefix = prefix.trunc();
        let found = self.trie.get(&prefix).map(|list| (prefix, list));
        found.into_iter().map(all_routes).collect()
    }

    fn handle_page(&self, within: Option<NetAddr>, after: Option<NetAddr>) -> Vec<PrefixRoutes> {
        let within = within.unwrap_or(match self.family {
            AddrFamily::Ipv4 => NetAddr::V4(Ipv4Net::default()),
            AddrFamily::Ipv6 => NetAddr::V6(Ipv6Net::default()),
        });
        if within.family() != self.family {
            return Vec::new();
        }
        let page = self.trie.page(within, after, PAGE_PREFIXES);
        page.into_iter().map(all_routes).collect()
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
            .longest_prefix_match_matching(ip, |list| best_valid_route(list).is_some())
            .and_then(|(_, list)| best_valid_route(list).cloned())
    }
}

/// REV-10 / REV-11 / REV-29: Normalize internal BGP export helper flags after `in_filter` runs on RIB import:
/// - Clear `BgpNextHopExplicit` and `BgpMedExplicit` so only `out_filter` assignments override
///   eBGP `next_hop_self` or emit MED on regular eBGP (matching BIRD2 `attrs.c:2020`).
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

fn best_valid_route(list: &[StoredRoute]) -> Option<&RouteEntry> {
    list.first()
        .map(|r| &r.entry)
        .filter(|entry| entry.is_valid())
}

fn eval_channel_export(config: &ChannelConfig, candidate: &mut RouteEntry) -> bool {
    if let Some(ref pre) = config.export_pre_filter
        && !pre(candidate)
    {
        return false;
    }
    config.out_filter.evaluate(candidate) == FilterAction::Accept
}

/// The routes for a channel, with the labels that lead there if it wants them.
fn exported_routes(
    routes: &[StoredRoute],
    config: &ChannelConfig,
    interner: &AttrInterner,
    tunnels: &Tunnels,
) -> Vec<(Option<RouteSourceId>, RouteEntry)> {
    let mut selected = select_and_filter_export_routes(routes, config, interner);
    if config.tunnels {
        for (_, route) in &mut selected {
            *route = tunnels.applied(route.clone(), interner);
        }
    }
    selected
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

/// Selects and filters export routes for a channel:
/// - `ExportMode::Optimal`: filters the single optimal valid route.
/// - `ExportMode::Merged`: filters EACH equal-cost candidate BEFORE merging nexthops (RIB-6 / BIRD2).
/// - `ExportMode::All`: filters every valid candidate independently (Add-Path TX).
fn select_and_filter_export_routes(
    list: &[StoredRoute],
    config: &ChannelConfig,
    interner: &AttrInterner,
) -> Vec<(Option<RouteSourceId>, RouteEntry)> {
    match config.export_mode {
        ExportMode::All => {
            let mut out: Vec<(Option<RouteSourceId>, RouteEntry)> = Vec::new();
            for stored in list {
                if !stored.entry.is_valid() {
                    continue;
                }
                if out
                    .iter()
                    .any(|(k, _)| k.as_ref() == Some(&stored.entry.source))
                {
                    continue;
                }
                let mut cand = stored.entry.clone();
                if eval_channel_export(config, &mut cand) {
                    cand.attrs = interner.intern_arc(cand.attrs);
                    out.push((Some(cand.source.clone()), cand));
                }
            }
            out
        }
        ExportMode::Optimal => {
            let Some(best) = best_valid_route(list) else {
                return Vec::new();
            };
            let mut cand = best.clone();
            if eval_channel_export(config, &mut cand) {
                cand.attrs = interner.intern_arc(cand.attrs);
                vec![(None, cand)]
            } else {
                Vec::new()
            }
        }
        ExportMode::Merged { max_nexthops } => {
            let Some(best_raw) = best_valid_route(list) else {
                return Vec::new();
            };
            let mut accepted: Vec<RouteEntry> = Vec::new();
            for stored in list {
                if !stored.entry.is_valid() {
                    continue;
                }
                if stored.entry.source != best_raw.source
                    && !is_ecmp_equal(best_raw, &stored.entry)
                {
                    continue;
                }
                let mut cand = stored.entry.clone();
                if eval_channel_export(config, &mut cand) {
                    accepted.push(cand);
                }
            }
            weigh_by_bandwidth(&mut accepted);
            let Some(mut primary) = accepted.first().cloned() else {
                return Vec::new();
            };
            if max_nexthops > 1
                && let iris_types::RouteDest::Unicast(ref base_nhs) = primary.attrs.dest
            {
                let mut merged_nhs = base_nhs.clone();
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
                    primary.attrs_mut().dest = iris_types::RouteDest::Unicast(merged_nhs);
                }
            }
            primary.attrs = interner.intern_arc(primary.attrs);
            vec![(None, primary)]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let attrs = RouteAttrs::new(100, RouteSource::Ospf, RouteDest::Unicast(hops));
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
        let host = table.resolve_nexthop("192.0.2.1".parse().unwrap()).await.unwrap();
        assert!(matches!(&host.dest, RouteDest::Unicast(hops) if hops[1].labels == [100]));
        let tunnel = vec![(via("10.0.0.2"), vec![])];
        table.set_tunnel(prefix, tunnel).await.unwrap();
        assert_eq!(next(&mut kernel).await, [[0; 0], [0; 0]]);
        let host = table.resolve_tunnel("192.0.2.1".parse().unwrap()).await.unwrap();
        assert!(matches!(&host.dest, RouteDest::Unicast(hops) if hops[1].labels == [3]));
        table.set_tunnel(prefix, Vec::new()).await.unwrap();

        assert_eq!(next(&mut other).await, [[0; 0], [0; 0]]);
        let mut more = Vec::new();
        other.try_recv_batch(10, &mut more);
        assert!(!more.iter().any(|e| matches!(e, RouteEvent::RouteChanged { .. })), "{more:?}");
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
        assert_eq!(weights(vec![route(Some(1e9), 1), route(Some(2.5e8), 1)]), [40, 10]);
        // Two ways to the same router share its bandwidth.
        assert_eq!(weights(vec![route(Some(1e9), 2), route(Some(5e8), 1)]), [10, 10, 10]);
        assert_eq!(weights(vec![route(Some(1e12), 1), route(Some(1e6), 1)]), [255, 1]);
        for other in [None, Some(0.0), Some(-1.0)] {
            assert_eq!(weights(vec![route(Some(1e9), 1), route(other, 1)]), [1, 1]);
        }
    }

}
