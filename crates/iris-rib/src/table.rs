//! Actor-driven Routing Table backed by `PrefixTrie`, `HostCache`, and deadlock-free coalescing mailboxes.
//!
//! Analogous to BIRD's `rtable` + `channel` state machine in `nest/rt-table.c`.
//!
//! Key concurrency guarantees:
//! - Initial feed NEVER deadlocks regardless of table size (uses non-blocking per-channel `ExportMailbox`).
//! - Slow consumers (e.g. disconnected BMP collectors or busy Pipes) NEVER block `RoutingTableActor`.
//! - Dropping a `ChannelHandle` automatically triggers `DetachChannel` to flush all imported routes.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use iris_filter::{AcceptAllFilter, FilterAction, RouteFilter};
use iris_types::{AddrFamily, NetAddr, RouteEntry, RouteSource, RouteSourceId};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Notify, broadcast, mpsc, oneshot};
use tracing::{debug, trace, warn};

use crate::best_path::{is_ecmp_equal, sort_prefix_routes};
use crate::hostcache::{HostCache, HostEntry};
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

/// Action taken when a channel exceeds its `import_limit` (analogous to BIRD's `PLA_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LimitAction {
    Warn,
    Block,
}

/// Prefix count limit on a RIB channel (analogous to BIRD's `struct channel_limit`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelLimit {
    pub max_routes: usize,
    pub action: LimitAction,
}

/// Configuration for attaching a protocol channel to a routing table.
pub struct ChannelConfig {
    pub name: String,
    pub in_filter: Arc<dyn RouteFilter>,
    pub out_filter: Arc<dyn RouteFilter>,
    pub export_enabled: bool,
    pub export_mode: ExportMode,
    pub keep_filtered: bool,
    pub import_limit: Option<ChannelLimit>,
}

impl ChannelConfig {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            in_filter: Arc::new(AcceptAllFilter),
            out_filter: Arc::new(AcceptAllFilter),
            export_enabled: true,
            export_mode: ExportMode::Optimal,
            keep_filtered: false,
            import_limit: None,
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
}

/// Export event stream delivered from a routing table to an attached protocol channel.
#[derive(Debug, Clone)]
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

    async fn recv(&self) -> Option<RouteEvent> {
        loop {
            let notified = self.notify.notified();
            {
                let mut guard = self.state.lock().expect("mailbox lock poisoned");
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

    /// Receive the next export event from the routing table.
    pub async fn recv_event(&mut self) -> Option<RouteEvent> {
        self.mailbox.recv().await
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
            let _ = self.cmd_tx.try_send(TableCmd::DetachChannel {
                channel_id: self.id,
            });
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
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(TableCmd::QuerySubnets { supernet, reply_tx })
            .await
            .map_err(|_| RibError::TableClosed(self.name.clone()))?;
        reply_rx
            .await
            .map_err(|_| RibError::TableClosed(self.name.clone()))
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

    pub async fn shutdown(&self) {
        let _ = self.cmd_tx.send(TableCmd::Shutdown).await;
    }
}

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
    QueryRoutes {
        prefix: Option<NetAddr>,
        reply_tx: oneshot::Sender<Vec<PrefixRoutes>>,
    },
    QuerySubnets {
        supernet: NetAddr,
        reply_tx: oneshot::Sender<Vec<PrefixRoutes>>,
    },
    LookupLpm {
        ip: IpAddr,
        reply_tx: oneshot::Sender<Option<RouteEntry>>,
    },
    ResolveNexthop {
        target: IpAddr,
        reply_tx: oneshot::Sender<HostEntry>,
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
    Shutdown,
}

struct StoredRoute {
    channel_id: ChannelId,
    entry: RouteEntry,
}

struct AttachedChannel {
    config: ChannelConfig,
    mailbox: Arc<ExportMailbox>,
    exported: HashMap<NetAddr, Vec<(Option<RouteSourceId>, RouteEntry)>>,
    imported_count: usize,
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
    };

    tokio::spawn(actor.run(cmd_rx));
    handle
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
}

impl RoutingTableActor {
    fn is_v4(&self) -> bool {
        self.family == AddrFamily::Ipv4
    }

    async fn run(mut self, mut cmd_rx: mpsc::Receiver<TableCmd>) {
        debug!(table = %self.name, family = %self.family, "routing table started");
        while let Some(cmd) = cmd_rx.recv().await {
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
                TableCmd::QueryRoutes { prefix, reply_tx } => {
                    let _ = reply_tx.send(self.handle_query(prefix));
                }
                TableCmd::QuerySubnets { supernet, reply_tx } => {
                    let _ = reply_tx.send(self.handle_query_subnets(supernet));
                }
                TableCmd::LookupLpm { ip, reply_tx } => {
                    let _ = reply_tx.send(self.handle_lpm(ip));
                }
                TableCmd::ResolveNexthop { target, reply_tx } => {
                    let entry = self
                        .hostcache
                        .resolve_with(target, &self.trie, |list| best_valid_route(list));
                    let _ = reply_tx.send(entry);
                }
                TableCmd::Stats { reply_tx } => {
                    let route_count = self
                        .trie
                        .iter(self.is_v4())
                        .into_iter()
                        .map(|(_, list)| list.len())
                        .sum();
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
                TableCmd::Shutdown => {
                    debug!(table = %self.name, "routing table shutting down");
                    for ch in self.channels.values() {
                        ch.mailbox.close_sender();
                    }
                    break;
                }
            }
        }
    }

    fn handle_attach(&mut self, config: ChannelConfig) -> ChannelHandle {
        let id = self.next_channel_id;
        self.next_channel_id += 1;

        let mailbox = ExportMailbox::new();
        let export_enabled = config.export_enabled;
        let export_mode = config.export_mode;
        let chan_name = config.name.clone();

        let mut channel = AttachedChannel {
            config,
            mailbox: Arc::clone(&mailbox),
            exported: HashMap::new(),
            imported_count: 0,
        };

        // Non-blocking initial route feed (never blocks regardless of prefix count)
        if export_enabled {
            let mut feed_events = Vec::with_capacity(self.trie.len() + 2);
            feed_events.push(RouteEvent::FeedBegin);
            type PrefixExportSnapshot = (NetAddr, Vec<(Option<RouteSourceId>, RouteEntry)>);
            let snapshot: Vec<PrefixExportSnapshot> = self
                .trie
                .iter(self.is_v4())
                .into_iter()
                .filter_map(|(prefix, routes)| {
                    let selected = select_export_routes(routes, export_mode);
                    if selected.is_empty() {
                        None
                    } else {
                        Some((prefix, selected))
                    }
                })
                .collect();

            for (prefix, candidates) in snapshot {
                let mut accepted = Vec::new();
                for (subkey, mut candidate) in candidates {
                    if channel.config.out_filter.evaluate(&mut candidate) == FilterAction::Accept {
                        candidate.attrs = self.interner.intern_arc(candidate.attrs);
                        accepted.push((subkey, candidate.clone()));
                        feed_events.push(RouteEvent::RouteChanged {
                            prefix,
                            new: Some(candidate),
                            old: None,
                        });
                    }
                }
                if !accepted.is_empty() {
                    channel.exported.insert(prefix, accepted);
                }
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

    fn handle_detach(&mut self, channel_id: ChannelId) {
        if let Some(ch) = self.channels.remove(&channel_id) {
            ch.mailbox.close_sender();
            debug!(table = %self.name, channel = %ch.config.name, id = channel_id, "channel detaching, flushing imported routes");
        } else {
            return;
        }
        let affected_prefixes: Vec<NetAddr> = self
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

        for prefix in affected_prefixes {
            self.remove_where(prefix, |r| r.channel_id == channel_id);
        }
        self.interner.prune_dead();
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

        let Some(channel) = self.channels.get(&channel_id) else {
            return;
        };

        route.prefix = route.prefix.trunc();
        route.flags.stale = false;

        let action = channel.config.in_filter.evaluate(&mut route);
        let keep_filtered = channel.config.keep_filtered;
        let import_limit = channel.config.import_limit;
        let current_imported = channel.imported_count;
        let chan_name = channel.config.name.clone();
        match action {
            FilterAction::Accept => {
                route.flags.filtered = false;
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

        let prefix = route.prefix;
        let existing_valid = self.trie.get(&prefix).and_then(|list| {
            list.iter()
                .find(|r| r.channel_id == channel_id && r.entry.source == route.source)
                .map(|r| r.entry.is_valid())
        });
        let will_increment_imported = route.is_valid() && existing_valid != Some(true);

        if will_increment_imported
            && let Some(lim) = import_limit
                && current_imported >= lim.max_routes {
                    match lim.action {
                        LimitAction::Warn => {
                            warn!(
                                table = %self.name,
                                channel = %chan_name,
                                count = current_imported,
                                max = lim.max_routes,
                                "channel import limit reached (warn)"
                            );
                        }
                        LimitAction::Block => {
                            warn!(
                                table = %self.name,
                                channel = %chan_name,
                                %prefix,
                                max = lim.max_routes,
                                "blocking route: channel import limit exceeded"
                            );
                            return;
                        }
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
            });
            if new_valid
                && let Some(ch) = self.channels.get_mut(&channel_id) {
                    ch.imported_count += 1;
                }
        }

        sort_prefix_routes(list, |r| &r.entry);

        self.hostcache.invalidate_prefix(prefix);
        let _ = self.change_tx.send(TableChangeEvent {
            prefix,
            source_proto: Some(src_proto),
            source_type: Some(src_type),
        });
        trace!(table = %self.name, %prefix, "route updated");
        self.notify_prefix_change(prefix);
    }

    fn handle_withdraw(&mut self, channel_id: ChannelId, prefix: NetAddr, source: &RouteSourceId) {
        let prefix = prefix.trunc();
        self.remove_where(prefix, |r| {
            r.channel_id == channel_id && r.entry.source == *source
        });
    }

    fn handle_begin_refresh(&mut self, channel_id: ChannelId) {
        let is_v4 = self.is_v4();
        let mut changed = Vec::new();
        for (prefix, list) in self.trie.iter_mut(is_v4) {
            let mut touched = false;
            let mut src_proto = None;
            let mut src_type = None;
            for r in list.iter_mut() {
                if r.channel_id == channel_id {
                    r.entry.flags.stale = true;
                    src_proto = Some(r.entry.source.proto_name.clone());
                    src_type = Some(r.entry.attrs.source);
                    touched = true;
                }
            }
            if touched {
                sort_prefix_routes(list, |r| &r.entry);
                changed.push((prefix, src_proto, src_type));
            }
        }
        for (prefix, source_proto, source_type) in changed {
            self.hostcache.invalidate_prefix(prefix);
            let _ = self.change_tx.send(TableChangeEvent {
                prefix,
                source_proto,
                source_type,
            });
            self.notify_prefix_change(prefix);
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

        self.hostcache.invalidate_prefix(prefix);
        let _ = self.change_tx.send(TableChangeEvent {
            prefix,
            source_proto: removed_proto,
            source_type: removed_type,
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
                        match in_filter_arc.evaluate(&mut candidate) {
                            FilterAction::Accept => {
                                candidate.flags.filtered = false;
                                candidate.attrs = self.interner.intern_arc(candidate.attrs);
                                new_valid_count += 1;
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
                self.hostcache.invalidate_prefix(prefix);
                let _ = self.change_tx.send(TableChangeEvent {
                    prefix,
                    source_proto,
                    source_type,
                });
                self.notify_prefix_change(prefix);
            }
            self.interner.prune_dead();
        }

        // Re-evaluate all exported prefixes for this channel when `out_filter` changed
        if out_changed {
            let mut all_prefixes: Vec<NetAddr> = self
                .trie
                .iter(self.is_v4())
                .into_iter()
                .map(|(p, _)| p)
                .collect();
            if let Some(ch) = self.channels.get(&chan_id) {
                for &p in ch.exported.keys() {
                    if !all_prefixes.contains(&p) {
                        all_prefixes.push(p);
                    }
                }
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
            if !channel.config.export_enabled {
                return;
            }
            let selected = self
                .trie
                .get(&prefix)
                .map(|list| select_export_routes(list, channel.config.export_mode))
                .unwrap_or_default();

            let mut next_exported: Vec<(Option<RouteSourceId>, RouteEntry)> = Vec::new();
            for (subkey, mut candidate) in selected {
                if channel.config.out_filter.evaluate(&mut candidate) == FilterAction::Accept {
                    candidate.attrs = self.interner.intern_arc(candidate.attrs);
                    next_exported.push((subkey, candidate));
                }
            }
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
            if !channel.config.export_enabled {
                continue;
            }

            let selected = self
                .trie
                .get(&prefix)
                .map(|list| select_export_routes(list, channel.config.export_mode))
                .unwrap_or_default();

            let mut next_exported: Vec<(Option<RouteSourceId>, RouteEntry)> = Vec::new();
            for (subkey, mut candidate) in selected {
                if channel.config.out_filter.evaluate(&mut candidate) == FilterAction::Accept {
                    candidate.attrs = self.interner.intern_arc(candidate.attrs);
                    next_exported.push((subkey, candidate));
                }
            }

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

    fn handle_query(&self, prefix: Option<NetAddr>) -> Vec<PrefixRoutes> {
        match prefix {
            Some(p) => {
                if p.family() != self.family {
                    return Vec::new();
                }
                let p = p.trunc();
                self.trie
                    .get(&p)
                    .map(|list| {
                        vec![PrefixRoutes {
                            prefix: p,
                            routes: list.iter().map(|r| r.entry.clone()).collect(),
                        }]
                    })
                    .unwrap_or_default()
            }
            None => self
                .trie
                .iter(self.is_v4())
                .into_iter()
                .map(|(p, list)| PrefixRoutes {
                    prefix: p,
                    routes: list.iter().map(|r| r.entry.clone()).collect(),
                })
                .collect(),
        }
    }

    fn handle_query_subnets(&self, supernet: NetAddr) -> Vec<PrefixRoutes> {
        if supernet.family() != self.family {
            return Vec::new();
        }
        self.trie
            .iter_in_prefix(supernet)
            .into_iter()
            .map(|(p, list)| PrefixRoutes {
                prefix: p,
                routes: list.iter().map(|r| r.entry.clone()).collect(),
            })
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
            .longest_prefix_match_matching(ip, |list| best_valid_route(list).is_some())
            .and_then(|(_, list)| best_valid_route(list).cloned())
    }
}

fn best_valid_route(list: &[StoredRoute]) -> Option<&RouteEntry> {
    list.first()
        .map(|r| &r.entry)
        .filter(|entry| entry.is_valid())
}

fn select_export_routes(
    list: &[StoredRoute],
    mode: ExportMode,
) -> Vec<(Option<RouteSourceId>, RouteEntry)> {
    match mode {
        ExportMode::All => {
            let mut out: Vec<(Option<RouteSourceId>, RouteEntry)> = Vec::new();
            for stored in list {
                if !stored.entry.is_valid() {
                    continue;
                }
                // `list` is sorted best-first, so keep the best entry for each unique `RouteSourceId`.
                if !out
                    .iter()
                    .any(|(k, _)| k.as_ref() == Some(&stored.entry.source))
                {
                    out.push((Some(stored.entry.source.clone()), stored.entry.clone()));
                }
            }
            out
        }
        ExportMode::Optimal | ExportMode::Merged { .. } => {
            select_export_route(list, mode)
                .map(|r| vec![(None, r)])
                .unwrap_or_default()
        }
    }
}

fn select_export_route(list: &[StoredRoute], mode: ExportMode) -> Option<RouteEntry> {
    let best = best_valid_route(list)?;
    match mode {
        ExportMode::Optimal | ExportMode::All => Some(best.clone()),
        ExportMode::Merged { max_nexthops } => {
            if max_nexthops <= 1 {
                return Some(best.clone());
            }
            let iris_types::RouteDest::Unicast(ref base_nhs) = best.attrs.dest else {
                return Some(best.clone());
            };
            let mut merged_nhs = base_nhs.clone();
            for cand in list.iter().skip(1) {
                if merged_nhs.len() >= max_nexthops {
                    break;
                }
                if !is_ecmp_equal(best, &cand.entry) {
                    continue;
                }
                if let iris_types::RouteDest::Unicast(ref extra_nhs) = cand.entry.attrs.dest {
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
            if merged_nhs.len() == base_nhs.len() {
                Some(best.clone())
            } else {
                let mut merged = best.clone();
                merged.attrs_mut().dest = iris_types::RouteDest::Unicast(merged_nhs);
                Some(merged)
            }
        }
    }
}
