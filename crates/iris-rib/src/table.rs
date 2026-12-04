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

/// Controls whether a channel receives only the single optimal route (`RA_OPTIMAL`)
/// or ECMP-merged equal-cost paths (`RA_MERGED`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportMode {
    Optimal,
    Merged { max_nexthops: usize },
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
#[derive(Default)]
struct ExportMailboxState {
    feed_queue: VecDeque<RouteEvent>,
    /// Coalesced post-feed deltas keyed by prefix: `(first_unconsumed_old, latest_new)`.
    dirty_deltas: BTreeMap<NetAddr, (Option<RouteEntry>, Option<RouteEntry>)>,
    dirty_order: VecDeque<NetAddr>,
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
        prefix: NetAddr,
        new: Option<RouteEntry>,
        old: Option<RouteEntry>,
    ) -> bool {
        let mut guard = self.state.lock().expect("mailbox lock poisoned");
        if guard.receiver_closed {
            return false;
        }
        if let Some((_, latest_new)) = guard.dirty_deltas.get_mut(&prefix) {
            *latest_new = new;
        } else {
            guard.dirty_deltas.insert(prefix, (old, new));
            guard.dirty_order.push_back(prefix);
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
                while let Some(prefix) = guard.dirty_order.pop_front() {
                    if let Some((old, new)) = guard.dirty_deltas.remove(&prefix) {
                        // Skip coalesced no-op deltas (e.g. added then immediately withdrawn before consumption)
                        if old.is_none() && new.is_none() {
                            continue;
                        }
                        return Some(RouteEvent::RouteChanged { prefix, new, old });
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
    Shutdown,
}

struct StoredRoute {
    channel_id: ChannelId,
    entry: RouteEntry,
}

struct AttachedChannel {
    config: ChannelConfig,
    mailbox: Arc<ExportMailbox>,
    exported: HashMap<NetAddr, RouteEntry>,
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
            let snapshot: Vec<(NetAddr, RouteEntry)> = self
                .trie
                .iter(self.is_v4())
                .into_iter()
                .filter_map(|(prefix, routes)| {
                    select_export_route(routes, export_mode).map(|best| (prefix, best))
                })
                .collect();

            for (prefix, mut candidate) in snapshot {
                if channel.config.out_filter.evaluate(&mut candidate) == FilterAction::Accept {
                    candidate.attrs = self.interner.intern_arc(candidate.attrs);
                    channel.exported.insert(prefix, candidate.clone());
                    feed_events.push(RouteEvent::RouteChanged {
                        prefix,
                        new: Some(candidate),
                        old: None,
                    });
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
        let is_new_entry = !self.trie.get(&prefix).is_some_and(|list| {
            list.iter()
                .any(|r| r.channel_id == channel_id && r.entry.source == route.source)
        });

        if is_new_entry {
            if let Some(lim) = import_limit {
                if current_imported >= lim.max_routes {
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
            }
        }

        let src_proto = route.source.proto_name.clone();
        let src_type = route.attrs.source;
        let list = self.trie.entry_or_default(prefix);

        if let Some(existing) = list
            .iter_mut()
            .find(|r| r.channel_id == channel_id && r.entry.source == route.source)
        {
            existing.entry = route;
        } else {
            list.push(StoredRoute {
                channel_id,
                entry: route,
            });
            if let Some(ch) = self.channels.get_mut(&channel_id) {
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
                    removed_channels.push(r.channel_id);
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

    fn notify_prefix_change(&mut self, prefix: NetAddr) {
        let mut dead_channels = Vec::new();

        for (&chan_id, channel) in &mut self.channels {
            if !channel.config.export_enabled {
                continue;
            }

            let selected = self
                .trie
                .get(&prefix)
                .and_then(|list| select_export_route(list, channel.config.export_mode));

            let prev_exported = channel.exported.get(&prefix).cloned();
            let next_exported = selected.and_then(|mut candidate| {
                if channel.config.out_filter.evaluate(&mut candidate) == FilterAction::Accept {
                    candidate.attrs = self.interner.intern_arc(candidate.attrs);
                    Some(candidate)
                } else {
                    None
                }
            });

            let changed = match (&prev_exported, &next_exported) {
                (None, None) => false,
                (Some(a), Some(b)) => a.source != b.source || a.attrs != b.attrs,
                _ => true,
            };

            if !changed {
                continue;
            }

            match &next_exported {
                Some(r) => {
                    channel.exported.insert(prefix, r.clone());
                }
                None => {
                    channel.exported.remove(&prefix);
                }
            }

            if !channel.mailbox.push_delta(prefix, next_exported, prev_exported) {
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
            .longest_prefix_match(ip)
            .and_then(|(_, list)| best_valid_route(list).cloned())
    }
}

fn best_valid_route(list: &[StoredRoute]) -> Option<&RouteEntry> {
    list.first()
        .map(|r| &r.entry)
        .filter(|entry| entry.is_valid())
}

fn select_export_route(list: &[StoredRoute], mode: ExportMode) -> Option<RouteEntry> {
    let best = best_valid_route(list)?;
    match mode {
        ExportMode::Optimal => Some(best.clone()),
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
