//! Core protocol orchestration, multi-table registry, and hot-reload lifecycle manager.

pub mod backoff;
mod channels;
mod children;
mod cleanup;
mod flows;
mod in_vrf;
mod label_paths;
mod label_switch;
mod labels;
pub mod link_state;
mod live;
mod next_hops;
mod overlay;
mod paths;
mod policies;
pub mod repair;
mod restart;
mod sids;
mod state;
mod te;
mod te_segments;
mod tunnels;
mod vrf_targets;
mod watch_bgp;
mod worker;

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use iris_rib::{
    AttrInterner, ChannelConfig, ChannelHandle, HostEntry, PrefixRoutes, RoutingTableHandle,
    TableStats, spawn_routing_table,
};
use iris_sys::{KernelBackend, SysError};
use iris_types::{
    AddrFamily, BfdTimers, DampingConfig, InterfaceInfo, NetAddr, ProtoClass, RoaTable, RouteEntry,
    RouterKeys, Vrf,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Mutex, OnceCell, RwLock, broadcast, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

pub use backoff::Backoff;
pub use channels::{ChannelSettings, next_event, second_channel};
pub use children::{Child, Children};
pub use flows::{Best, FlowEntry, FlowTable, flow_actions};
pub use in_vrf::InVrf;
pub use label_paths::{LabelPaths, Relays};
pub use label_switch::{LabelSwitch, Lease};
pub use labels::{IMPLICIT_NULL, LabelEntry, LabelTable};
pub use link_state::{LinkStateEntry, LinkStateTable};
pub use live::{LiveOptions, Options};
pub use next_hops::{NextHops, Way};
pub use overlay::{
    OverlayEntry, OverlayRoute, OverlayTable, OverlayWatch, VXLAN, VrfGateway, is_route_target,
    own_target,
};
pub use paths::{PathAnswer, PathQuestion, PathRequest, PathService, PathStep};
pub use policies::{
    ActivePolicy, Binding, Candidate, CandidateId, Computation, PolicyEntry, PolicyKey,
    PolicyOrigin, PolicyTable, SegmentKind, SegmentList, Segments,
};
pub use restart::{GracefulRestart, RestartHold};
pub use sids::SidTable;
pub use state::{DetailQueries, StateQueries, date_and_time};
pub use te::{Bandwidths, Constraints, NOT_RESERVABLE, TeEnd, TeLink, TeNetwork, TeTable};
pub use te_segments::{TeSegments, label_of};
pub use tunnels::{TunnelName, TunnelOrder, TunnelOrders, TunnelState, TunnelTable};
pub use vrf_targets::VrfTargets;
pub use watch_bgp::{
    FamilyCounts, SessionCounts, WatchReceiver, WatchRequest, WatchSender, WatchedUpdate, Watchers,
};
pub use worker::{Identity, Publisher, Section, Worker, jitter, random, work};

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("routing table '{0}' already exists")]
    DuplicateTable(String),
    #[error("routing table '{0}' not found")]
    TableNotFound(String),
    #[error("there is no table for {0} routes")]
    NoMainTable(AddrFamily),
    #[error("routing table '{0}' is still in use by active protocol '{1}'")]
    TableInUse(String, String),
    #[error("protocol '{0}' already exists")]
    DuplicateProtocol(String),
    #[error("protocol '{0}' not found")]
    ProtocolNotFound(String),
    #[error("protocol '{0}' reload failed: {1}")]
    ReloadFailed(String, String),
    #[error("kernel error: {0}")]
    Sys(#[from] iris_sys::SysError),
    #[error("rib error: {0}")]
    Rib(#[from] iris_rib::RibError),
}

/// Protocol lifecycle state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProtoState {
    Down,
    Start,
    Up,
    Stop,
}

impl std::fmt::Display for ProtoState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Down => "down",
            Self::Start => "start",
            Self::Up => "up",
            Self::Stop => "stop",
        };
        write!(f, "{s}")
    }
}

/// Runtime snapshot of a protocol instance (for `irisctl show protocols`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtoStatus {
    pub name: String,
    pub class: ProtoClass,
    pub table: String,
    pub state: ProtoState,
    pub info: String,
    pub since: SystemTime,
}

/// Control messages sent from `IrisDaemon` to a running protocol task.
pub enum ProtoCmd {
    GetStatus(oneshot::Sender<ProtoStatus>),
    Reload(oneshot::Sender<Result<(), String>>),
    Shutdown,
}

/// Shared read-only view of all routing tables (used by multi-table protocols like Pipe & BGP).
#[derive(Clone, Default)]
pub struct TableRegistry {
    inner: Arc<RwLock<BTreeMap<String, RoutingTableHandle>>>,
    main: Arc<watch::Sender<MainTables>>,
}

/// The names of the main tables, which lead to other routers: one for each address family, if there
/// are any tables for it
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MainTables {
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
}

impl MainTables {
    pub fn of(&self, family: AddrFamily) -> Option<&str> {
        match family {
            AddrFamily::Ipv4 => self.ipv4.as_deref(),
            AddrFamily::Ipv6 => self.ipv6.as_deref(),
        }
    }

    fn slot(&mut self, family: AddrFamily) -> &mut Option<String> {
        match family {
            AddrFamily::Ipv4 => &mut self.ipv4,
            AddrFamily::Ipv6 => &mut self.ipv6,
        }
    }

    pub fn has(&self, name: &str) -> bool {
        self.ipv4.as_deref() == Some(name) || self.ipv6.as_deref() == Some(name)
    }
}

impl TableRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn get(&self, name: &str) -> Option<RoutingTableHandle> {
        self.inner.read().await.get(name).cloned()
    }

    pub async fn contains(&self, name: &str) -> bool {
        self.inner.read().await.contains_key(name)
    }

    pub async fn insert(&self, name: String, handle: RoutingTableHandle) -> Result<(), CoreError> {
        let mut guard = self.inner.write().await;
        if guard.contains_key(&name) {
            return Err(CoreError::DuplicateTable(name));
        }
        let family = handle.family();
        guard.insert(name.clone(), handle);
        // The first one, unless `set_main` says something else
        self.main.send_if_modified(|main| {
            let slot = main.slot(family);
            let is_first = slot.is_none();
            slot.get_or_insert(name);
            is_first
        });
        Ok(())
    }

    pub fn main(&self) -> MainTables {
        self.main.borrow().clone()
    }

    /// Tells about other main tables.
    pub fn watch_main(&self) -> watch::Receiver<MainTables> {
        self.main.subscribe()
    }

    pub fn set_main(&self, tables: MainTables) {
        self.main.send_if_modified(|main| {
            let is_new = *main != tables;
            *main = tables;
            is_new
        });
    }

    pub async fn all(&self) -> Vec<(String, RoutingTableHandle)> {
        self.inner
            .read()
            .await
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    pub async fn remove(&self, name: &str) -> Option<RoutingTableHandle> {
        let removed = self.inner.write().await.remove(name)?;
        self.main.send_if_modified(|main| {
            let slot = main.slot(removed.family());
            slot.take_if(|main| main == name).is_some()
        });
        Some(removed)
    }

    pub async fn drain_all(&self) -> Vec<RoutingTableHandle> {
        let mut guard = self.inner.write().await;
        std::mem::take(&mut *guard).into_values().collect()
    }
}

/// Shared BFD liveness event published by `iris-bfd` and subscribed to by BGP/OSPF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BfdEvent {
    pub peer: IpAddr,
    pub up: bool,
}

/// Dynamic BFD session request registered by client protocols (e.g. BGP/OSPF with `bfd on`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BfdSessionRequest {
    pub peer: IpAddr,
    pub port: u16,
    pub timers: BfdTimers,
}

/// Live snapshot of a single BFD session for `irisctl show bfd sessions`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BfdSessionSnapshot {
    pub peer: SocketAddr,
    pub state: String,
    pub local_disc: u32,
    pub remote_disc: u32,
    pub min_tx_ms: u32,
    pub min_rx_ms: u32,
    pub multiplier: u8,
    pub dynamic: bool,
    #[serde(default)]
    pub vrf: Option<String>,
    #[serde(default)]
    pub details: BfdDetails,
}

/// More about a session, for `ietf-bfd` (RFC 9314)
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BfdDetails {
    pub remote_state: String,
    pub diag: u8,
    pub remote_multiplier: u8,
    pub tx_us: u32,
    pub rx_us: u32,
    pub detection_us: u32,
    /// The path is checked with polls only.
    pub demand: bool,
}

/// Daemon-wide BFD liveness & dynamic session registry.
#[derive(Clone)]
pub struct BfdRegistry {
    tx: broadcast::Sender<BfdEvent>,
    requests: Arc<StdMutex<HashMap<(String, IpAddr), BfdSessionRequest>>>,
    /// BFD-2: Monotonic generation watch channel so dynamic BFD request wakeups are never lost.
    req_gen: watch::Sender<u64>,
    /// By the instance that they belong to
    snapshots: Arc<StdMutex<BTreeMap<String, Vec<BfdSessionSnapshot>>>>,
    /// Other VRFs can have the same addresses.
    vrfs: Arc<StdMutex<BTreeMap<String, BfdRegistry>>>,
}

impl Default for BfdRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl BfdRegistry {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(256);
        let (req_gen, _) = watch::channel(0u64);
        Self {
            tx,
            requests: Arc::new(StdMutex::new(HashMap::new())),
            req_gen,
            snapshots: Arc::default(),
            vrfs: Arc::default(),
        }
    }

    /// The one for the sessions in a VRF
    pub fn in_vrf(&self, vrf: &Vrf) -> Self {
        let Some(name) = vrf.device() else {
            return self.clone();
        };
        let mut vrfs = self.vrfs.lock().expect("bfd vrfs lock poisoned");
        vrfs.entry(name.to_string()).or_default().clone()
    }

    pub fn notify(&self, peer: IpAddr, up: bool) {
        let _ = self.tx.send(BfdEvent { peer, up });
    }

    pub fn subscribe(&self) -> broadcast::Receiver<BfdEvent> {
        self.tx.subscribe()
    }

    /// Requests a dynamic BFD session on behalf of `owner` protocol (e.g. BGP or OSPF).
    pub fn request_session(&self, owner: &str, req: BfdSessionRequest) {
        let mut guard = self.requests.lock().expect("bfd requests lock poisoned");
        guard.insert((owner.to_string(), req.peer), req);
        drop(guard);
        self.req_gen.send_modify(|g| *g = g.wrapping_add(1));
    }

    /// Releases all dynamic BFD session requests previously owned by `owner`.
    pub fn release_sessions(&self, owner: &str) {
        let mut guard = self.requests.lock().expect("bfd requests lock poisoned");
        let before = guard.len();
        guard.retain(|(o, _), _| o != owner);
        let changed = guard.len() != before;
        drop(guard);
        if changed {
            self.req_gen.send_modify(|g| *g = g.wrapping_add(1));
        }
    }

    /// Returns merged active dynamic session requests deduplicated by peer IP (choosing
    /// the tightest timers when multiple protocols monitor the same peer).
    pub fn active_requests(&self) -> Vec<BfdSessionRequest> {
        let guard = self.requests.lock().expect("bfd requests lock poisoned");
        let mut merged: HashMap<IpAddr, BfdSessionRequest> = HashMap::new();
        for req in guard.values() {
            merged
                .entry(req.peer)
                .and_modify(|e| {
                    let (timers, other) = (&mut e.timers, req.timers);
                    timers.min_tx_ms = timers.min_tx_ms.min(other.min_tx_ms);
                    timers.min_rx_ms = timers.min_rx_ms.min(other.min_rx_ms);
                    timers.multiplier = timers.multiplier.min(other.multiplier.max(1));
                })
                .or_insert_with(|| req.clone());
        }
        merged.into_values().collect()
    }

    /// Subscribes to the monotonic generation counter of dynamic BFD session requests (BFD-2).
    pub fn subscribe_requests(&self) -> watch::Receiver<u64> {
        self.req_gen.subscribe()
    }

    /// Waits until dynamic BFD session requests change.
    pub async fn wait_requests_changed(&self) {
        let mut rx = self.req_gen.subscribe();
        let _ = rx.changed().await;
    }

    /// Updates the live BFD session snapshot list of one instance (called by `BfdProtocol`).
    pub fn update_snapshots(&self, instance: &str, snaps: Vec<BfdSessionSnapshot>) {
        let mut all = self.snapshots.lock().expect("bfd snapshots lock poisoned");
        all.insert(instance.into(), snaps);
    }

    /// Lists all active BFD sessions for RPC / CLI display.
    pub fn list_sessions(&self) -> Vec<BfdSessionSnapshot> {
        let own = |registry: &Self| {
            let snapshots = registry.snapshots.lock();
            let snapshots = snapshots.expect("bfd snapshots lock poisoned");
            snapshots.values().flatten().cloned().collect::<Vec<_>>()
        };
        let mut all = own(self);
        for (name, registry) in &*self.vrfs.lock().expect("bfd vrfs lock poisoned") {
            all.extend(own(registry).into_iter().map(|session| BfdSessionSnapshot {
                vrf: Some(name.clone()),
                ..session
            }));
        }
        all
    }
}

/// Live BGP session metadata published on Established (used by BMP for real RFC 7854 Peer Up/Down, REV-30).
#[derive(Debug, Clone)]
pub struct BgpSessionInfo {
    pub proto_name: String,
    /// From `BgpSessionRegistry::next_session`: another one each time the session comes up
    pub session: u64,
    pub counts: Arc<SessionCounts>,
    /// The address families that both sides use
    pub families: Vec<AddrFamily>,
    /// What the configuration says about the neighbor
    pub labels: Vec<String>,
    pub local_addr: IpAddr,
    pub local_port: u16,
    pub peer_addr: IpAddr,
    pub peer_port: u16,
    pub local_as: u32,
    pub peer_as: u32,
    pub peer_bgp_id: Ipv4Addr,
    /// Actual wire BGP OPEN message sent by Iris during the handshake.
    pub sent_open: Vec<u8>,
    /// Actual wire BGP OPEN message received from the peer during the handshake.
    pub recv_open: Vec<u8>,
}

/// BGP session lifecycle event published by `iris-bgp` and consumed by `iris-bmp`.
#[derive(Debug, Clone)]
pub enum BgpSessionEvent {
    Up(BgpSessionInfo),
    Down {
        proto_name: String,
        peer_addr: IpAddr,
        peer_bgp_id: Ipv4Addr,
        peer_as: u32,
        /// RFC 7854 §4.9 Peer Down Reason code (e.g. 1=local notify, 3=remote notify, 4=remote close).
        reason: u8,
        /// Optional BGP NOTIFICATION PDU (when reason is 1 or 3).
        notify_pdu: Option<Vec<u8>>,
    },
}

/// Daemon-wide registry of live BGP sessions so BMP monitors true BGP session state (REV-30 / REV-32).
#[derive(Clone)]
pub struct BgpSessionRegistry {
    active: Arc<StdMutex<HashMap<String, BgpSessionInfo>>>,
    ever_seen: Arc<AtomicBool>,
    tx: broadcast::Sender<BgpSessionEvent>,
    sessions: Arc<AtomicU64>,
    /// Those who want to see the messages of the sessions
    pub watchers: Watchers,
}

impl Default for BgpSessionRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl BgpSessionRegistry {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(256);
        Self {
            active: Arc::new(StdMutex::new(HashMap::new())),
            ever_seen: Arc::new(AtomicBool::new(false)),
            tx,
            sessions: Arc::default(),
            watchers: Watchers::default(),
        }
    }

    pub fn next_session(&self) -> u64 {
        self.sessions.fetch_add(1, Ordering::Relaxed)
    }

    /// The session of a protocol, if it is up.
    pub fn get(&self, proto_name: &str) -> Option<BgpSessionInfo> {
        let guard = self.active.lock().expect("bgp sessions lock poisoned");
        guard.get(proto_name).cloned()
    }

    pub fn report_up(&self, info: BgpSessionInfo) {
        self.ever_seen.store(true, Ordering::Release);
        let mut guard = self.active.lock().expect("bgp sessions lock poisoned");
        guard.insert(info.proto_name.clone(), info.clone());
        let _ = self.tx.send(BgpSessionEvent::Up(info));
    }

    pub fn report_down(&self, proto_name: &str, reason: u8, notify_pdu: Option<Vec<u8>>) {
        let mut guard = self.active.lock().expect("bgp sessions lock poisoned");
        if let Some(info) = guard.remove(proto_name) {
            let _ = self.tx.send(BgpSessionEvent::Down {
                proto_name: info.proto_name,
                peer_addr: info.peer_addr,
                peer_bgp_id: info.peer_bgp_id,
                peer_as: info.peer_as,
                reason,
                notify_pdu,
            });
        }
    }

    /// Returns true once at least one real `BgpProtocol` session has reported Up in this daemon.
    pub fn has_ever_seen_sessions(&self) -> bool {
        self.ever_seen.load(Ordering::Acquire)
    }

    /// Atomically snapshots all currently Established BGP sessions and returns a live event receiver.
    pub fn snapshot_and_subscribe(
        &self,
    ) -> (Vec<BgpSessionInfo>, broadcast::Receiver<BgpSessionEvent>) {
        let guard = self.active.lock().expect("bgp sessions lock poisoned");
        let rx = self.tx.subscribe();
        let snap = guard.values().cloned().collect();
        (snap, rx)
    }
}

/// How route flap damping treats a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DampingState {
    /// Flapped recently, but still in use.
    Watched,
    Suppressed,
    /// Would be suppressed without `monitor-only`.
    WouldSuppress,
}

impl std::fmt::Display for DampingState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.pad(match self {
            Self::Watched => "watched",
            Self::Suppressed => "suppressed",
            Self::WouldSuppress => "would suppress",
        })
    }
}

/// A path that flapped recently (for `irisctl show damping`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DampedRoute {
    pub protocol: String,
    pub prefix: NetAddr,
    pub path_id: u32,
    pub penalty: u32,
    pub flaps: u32,
    pub state: DampingState,
    pub reuse_in_secs: Option<u64>,
}

/// Flap history of a running protocol.
pub trait DampingSource: Send + Sync {
    fn damped_routes(&self) -> Vec<DampedRoute>;
    /// Applies new parameters, or turns damping off, without touching the session.
    fn configure(&self, cfg: Option<DampingConfig>);
}

/// The protocols that do route flap damping. Each entry lasts as long as its protocol runs.
#[derive(Clone, Default)]
pub struct DampingRegistry {
    sources: Arc<StdMutex<BTreeMap<String, Weak<dyn DampingSource>>>>,
}

impl DampingRegistry {
    pub fn register(&self, protocol: &str, source: Weak<dyn DampingSource>) {
        let mut sources = self.sources.lock().expect("damping lock poisoned");
        sources.retain(|_, s| s.strong_count() > 0);
        sources.insert(protocol.to_string(), source);
    }

    pub fn list(&self) -> Vec<DampedRoute> {
        let sources: Vec<_> = {
            let sources = self.sources.lock().expect("damping lock poisoned");
            sources.values().filter_map(Weak::upgrade).collect()
        };
        sources.iter().flat_map(|s| s.damped_routes()).collect()
    }

    /// Returns false if the protocol is not running.
    pub fn configure(&self, protocol: &str, cfg: Option<DampingConfig>) -> bool {
        let source = {
            let sources = self.sources.lock().expect("damping lock poisoned");
            sources.get(protocol).and_then(Weak::upgrade)
        };
        source.map(|s| s.configure(cfg)).is_some()
    }
}

/// Runtime context provided to every protocol instance on startup.
pub struct ProtocolContext {
    pub router_id: Ipv4Addr,
    pub interner: Arc<AttrInterner>,
    pub channel: ChannelHandle,
    pub tables: TableRegistry,
    pub roa_table: RoaTable,
    pub router_keys: RouterKeys,
    pub bfd: BfdRegistry,
    pub bgp_sessions: BgpSessionRegistry,
    pub damping: DampingRegistry,
    pub live: LiveOptions,
    pub labels: LabelTable,
    pub label_switch: LabelSwitch,
    pub link_state: LinkStateTable,
    pub flows: FlowTable,
    pub overlay: OverlayTable,
    pub policies: PolicyTable,
    pub te: TeTable,
    pub tunnels: TunnelTable,
    pub vrf_targets: VrfTargets,
    pub sids: SidTable,
    pub state_queries: StateQueries,
    pub details: DetailQueries,
    pub paths: PathService,
    pub children: Children,
    pub restart: GracefulRestart,
    /// For protocols that [take part](Protocol::learns_routes_again): makes the others wait
    /// until this one drops it.
    pub restart_hold: Option<RestartHold>,
    pub kernel: Arc<dyn KernelBackend>,
    pub vrf: Vrf,
    pub cancel: CancellationToken,
}

impl ProtocolContext {
    /// The interfaces that the protocol may use
    pub async fn list_interfaces(&self) -> Result<Vec<InterfaceInfo>, SysError> {
        let mut interfaces = self.kernel.list_interfaces().await?;
        interfaces.retain(|i| self.vrf.has(i));
        Ok(interfaces)
    }
}

/// Trait implemented by every routing protocol crate under `proto/`.
#[async_trait]
pub trait Protocol: Send + 'static {
    fn name(&self) -> &str;
    fn proto_class(&self) -> ProtoClass;
    /// The table that the protocol exchanges routes with, or nothing for one that does not
    fn table_name(&self) -> &str;
    /// All routing table names referenced by this protocol (primary table plus any secondary
    /// tables such as `Pipe.peer_table` or `Bgp.igp_table`), preventing unsafe hot-removal.
    /// Whether a graceful restart of the daemon has to wait for this protocol, which says that it
    /// is done by dropping [`ProtocolContext::restart_hold`].
    fn learns_routes_again(&self) -> bool {
        false
    }

    fn vrf(&self) -> Vrf {
        Vrf::Any
    }

    fn referenced_tables(&self) -> Vec<String> {
        vec![self.table_name().to_string()]
    }
    fn channel_config(&self) -> ChannelConfig;

    async fn run(
        self: Box<Self>,
        ctx: ProtocolContext,
        cmd_rx: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()>;
}

struct RunningProto {
    name: String,
    class: ProtoClass,
    table: String,
    referenced_tables: Vec<String>,
    config_fingerprint: String,
    core_fingerprint: String,
    cancel: CancellationToken,
    cmd_tx: mpsc::Sender<ProtoCmd>,
    handle: JoinHandle<()>,
}

/// Central Iris daemon coordinator owning all routing tables, ROA store, and protocol tasks.
pub struct IrisDaemon {
    router_id: Ipv4Addr,
    started_at: SystemTime,
    interner: Arc<AttrInterner>,
    roa_table: RoaTable,
    router_keys: RouterKeys,
    bfd: BfdRegistry,
    bgp_sessions: BgpSessionRegistry,
    damping: DampingRegistry,
    live: LiveOptions,
    labels: LabelTable,
    label_switch: LabelSwitch,
    /// Brings the labels into the kernel, from the first protocol on.
    label_sync: Mutex<Option<JoinHandle<()>>>,
    sids: SidTable,
    link_state: LinkStateTable,
    flows: FlowTable,
    overlay: OverlayTable,
    policies: PolicyTable,
    te: TeTable,
    tunnels: TunnelTable,
    vrf_targets: VrfTargets,
    state_queries: StateQueries,
    details: DetailQueries,
    paths: PathService,
    children: Children,
    restart: GracefulRestart,
    sid_sync: Mutex<Option<JoinHandle<()>>>,
    kernel: Arc<dyn KernelBackend>,
    cancel: CancellationToken,
    tables: TableRegistry,
    /// In place of a table for protocols that have none, from the first of those on
    no_table: OnceCell<RoutingTableHandle>,
    protocols: Mutex<BTreeMap<String, RunningProto>>,
}

impl IrisDaemon {
    pub fn new(router_id: Ipv4Addr, kernel: Arc<dyn KernelBackend>) -> Self {
        let labels = LabelTable::default();
        Self {
            router_id,
            started_at: SystemTime::now(),
            interner: Arc::new(AttrInterner::new()),
            roa_table: RoaTable::new(),
            router_keys: RouterKeys::default(),
            bfd: BfdRegistry::new(),
            bgp_sessions: BgpSessionRegistry::new(),
            damping: DampingRegistry::default(),
            live: LiveOptions::default(),
            label_switch: LabelSwitch::new(&labels),
            labels,
            label_sync: Mutex::new(None),
            sids: SidTable::default(),
            link_state: LinkStateTable::default(),
            flows: FlowTable::default(),
            overlay: OverlayTable::default(),
            policies: PolicyTable::default(),
            te: TeTable::default(),
            tunnels: TunnelTable::default(),
            vrf_targets: VrfTargets::default(),
            state_queries: StateQueries::default(),
            details: DetailQueries::default(),
            paths: PathService::default(),
            children: Children::default(),
            restart: GracefulRestart::default(),
            sid_sync: Mutex::new(None),
            kernel,
            cancel: CancellationToken::new(),
            tables: TableRegistry::new(),
            no_table: OnceCell::new(),
            protocols: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn bfd(&self) -> BfdRegistry {
        self.bfd.clone()
    }

    pub fn live(&self) -> &LiveOptions {
        &self.live
    }

    pub fn damping(&self) -> &DampingRegistry {
        &self.damping
    }

    /// Starts to bring the MPLS labels into the kernel, if that has not been done yet.
    pub async fn labels(&self) -> &LabelTable {
        let mut task = self.label_sync.lock().await;
        if task.is_none() {
            let sync = self.labels.clone().sync(
                Arc::clone(&self.kernel),
                self.restart.clone(),
                self.cancel.clone(),
            );
            *task = Some(tokio::spawn(sync));
            let switch = self.label_switch.clone();
            tokio::spawn(switch.run(self.tables.clone(), self.cancel.clone()));
        }
        &self.labels
    }

    /// Starts to bring the SRv6 segments into the kernel, if that has not been done yet.
    pub async fn sids(&self) -> &SidTable {
        let mut task = self.sid_sync.lock().await;
        if task.is_none() {
            let sync = self
                .sids
                .clone()
                .sync(Arc::clone(&self.kernel), self.cancel.clone());
            *task = Some(tokio::spawn(sync));
        }
        &self.sids
    }

    pub fn restart(&self) -> &GracefulRestart {
        &self.restart
    }

    pub fn children(&self) -> &Children {
        &self.children
    }

    pub fn details(&self) -> &DetailQueries {
        &self.details
    }

    pub fn state_queries(&self) -> &StateQueries {
        &self.state_queries
    }

    pub fn vrf_targets(&self) -> &VrfTargets {
        &self.vrf_targets
    }

    pub fn overlay(&self) -> &OverlayTable {
        &self.overlay
    }

    pub fn te(&self) -> &TeTable {
        &self.te
    }

    pub fn policies(&self) -> &PolicyTable {
        &self.policies
    }

    pub fn flows(&self) -> &FlowTable {
        &self.flows
    }

    pub fn link_state(&self) -> &LinkStateTable {
        &self.link_state
    }

    pub fn bgp_sessions(&self) -> BgpSessionRegistry {
        self.bgp_sessions.clone()
    }

    pub fn router_id(&self) -> Ipv4Addr {
        self.router_id
    }

    pub fn started_at(&self) -> SystemTime {
        self.started_at
    }

    pub fn cancel_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    pub fn tables(&self) -> TableRegistry {
        self.tables.clone()
    }

    pub fn roa_table(&self) -> RoaTable {
        self.roa_table.clone()
    }

    pub fn router_keys(&self) -> RouterKeys {
        self.router_keys.clone()
    }

    pub fn interner_len(&self) -> usize {
        self.interner.live_count()
    }

    pub async fn create_table(
        &self,
        name: impl Into<String>,
        family: AddrFamily,
    ) -> Result<RoutingTableHandle, CoreError> {
        let name = name.into();
        if self.tables.contains(&name).await {
            return Err(CoreError::DuplicateTable(name));
        }
        let handle = spawn_routing_table(name.clone(), family, Arc::clone(&self.interner));
        if let Err(err) = self.tables.insert(name.clone(), handle.clone()).await {
            // Avoid leaking an orphaned RoutingTableActor on concurrent duplicate creation
            handle.shutdown().await;
            return Err(err);
        }
        info!(table = %name, %family, "created routing table");
        Ok(handle)
    }

    pub async fn list_interfaces(&self) -> Result<Vec<InterfaceInfo>, CoreError> {
        Ok(self.kernel.list_interfaces().await?)
    }

    pub async fn ensure_table(
        &self,
        name: impl Into<String>,
        family: AddrFamily,
    ) -> Result<RoutingTableHandle, CoreError> {
        let name = name.into();
        if let Some(existing) = self.tables.get(&name).await {
            return Ok(existing);
        }
        self.create_table(name, family).await
    }

    pub async fn get_table(&self, name: &str) -> Option<RoutingTableHandle> {
        self.tables.get(name).await
    }

    /// Returns a map of existing table names to their address families.
    pub async fn table_families(&self) -> BTreeMap<String, AddrFamily> {
        self.tables
            .all()
            .await
            .into_iter()
            .map(|(name, handle)| (name, handle.family()))
            .collect()
    }

    /// Shuts down and removes a routing table if no active protocol references it.
    pub async fn remove_table(&self, name: &str) -> Result<bool, CoreError> {
        {
            let protos = self.protocols.lock().await;
            if let Some(p) = protos
                .values()
                .find(|p| p.referenced_tables.iter().any(|t| t == name))
            {
                return Err(CoreError::TableInUse(name.to_string(), p.name.clone()));
            }
        }
        if let Some(handle) = self.tables.remove(name).await {
            handle.shutdown().await;
            info!(table = %name, "removed routing table");
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub async fn spawn_protocol(&self, proto: Box<dyn Protocol>) -> Result<(), CoreError> {
        self.spawn_protocol_with_fingerprint(proto, String::new())
            .await
    }

    /// Spawns a protocol and records config fingerprints for diff-based hot-reconfigure & hitless reload.
    pub async fn spawn_protocol_with_fingerprint(
        &self,
        proto: Box<dyn Protocol>,
        config_fingerprint: String,
    ) -> Result<(), CoreError> {
        self.spawn_protocol_with_fingerprints(proto, config_fingerprint, String::new())
            .await
    }

    pub async fn spawn_protocol_with_fingerprints(
        &self,
        proto: Box<dyn Protocol>,
        config_fingerprint: String,
        core_fingerprint: String,
    ) -> Result<(), CoreError> {
        let name = proto.name().to_string();
        let class = proto.proto_class();
        let table_name = proto.table_name().to_string();
        let referenced_tables = proto.referenced_tables();

        let table = if table_name.is_empty() {
            let spawn =
                async || spawn_routing_table("", AddrFamily::Ipv4, Arc::clone(&self.interner));
            self.no_table.get_or_init(spawn).await.clone()
        } else {
            let table = self.tables.get(&table_name).await;
            table.ok_or_else(|| CoreError::TableNotFound(table_name.clone()))?
        };

        let mut protos = self.protocols.lock().await;
        // CFG-13: Prune any previously crashed/exited task under the same name before re-spawning
        if protos.get(&name).is_some_and(|p| p.handle.is_finished()) {
            protos.remove(&name);
        }
        if protos.contains_key(&name) {
            return Err(CoreError::DuplicateProtocol(name));
        }

        let channel = table.attach_channel(proto.channel_config()).await?;
        let (cmd_tx, cmd_rx) = mpsc::channel(64);
        let proto_cancel = self.cancel.child_token();
        let ctx = ProtocolContext {
            router_id: self.router_id,
            interner: Arc::clone(&self.interner),
            channel,
            tables: self.tables.clone(),
            roa_table: self.roa_table.clone(),
            router_keys: self.router_keys.clone(),
            bfd: self.bfd.in_vrf(&proto.vrf()),
            bgp_sessions: self.bgp_sessions.clone(),
            damping: self.damping.clone(),
            live: self.live.clone(),
            labels: self.labels().await.clone(),
            label_switch: self.label_switch.clone(),
            link_state: self.link_state.clone(),
            flows: self.flows.clone(),
            overlay: self.overlay.clone(),
            policies: self.policies.clone(),
            te: self.te.clone(),
            tunnels: self.tunnels.clone(),
            vrf_targets: self.vrf_targets.clone(),
            sids: self.sids.clone(),
            state_queries: self.state_queries.clone(),
            details: self.details.clone(),
            paths: self.paths.clone(),
            children: self.children.clone(),
            restart: self.restart.clone(),
            restart_hold: proto
                .learns_routes_again()
                .then(|| self.restart.hold(proto.name()))
                .flatten(),
            kernel: Arc::clone(&self.kernel),
            vrf: proto.vrf(),
            cancel: proto_cancel.clone(),
        };

        let handle = tokio::spawn(cleanup::run(proto, ctx, cmd_rx));

        protos.insert(
            name.clone(),
            RunningProto {
                name,
                class,
                table: table_name,
                referenced_tables,
                config_fingerprint,
                core_fingerprint,
                cancel: proto_cancel,
                cmd_tx,
                handle,
            },
        );
        Ok(())
    }

    /// Gracefully stops and removes a single protocol instance (used during hot-reconfigure).
    /// P0-5: Enforces a 5-second join timeout and aborts stuck tasks so reconfigure never deadlocks.
    pub async fn stop_protocol(&self, name: &str) -> Result<(), CoreError> {
        let mut running = {
            let mut guard = self.protocols.lock().await;
            guard
                .remove(name)
                .ok_or_else(|| CoreError::ProtocolNotFound(name.to_string()))?
        };
        info!(protocol = %running.name, "stopping protocol instance");
        running.cancel.cancel();
        let _ = running.cmd_tx.try_send(ProtoCmd::Shutdown);
        // REV-21: Kernel protocol may need to delete 300k+ routes via Netlink on `disable`,
        // so give `ProtoClass::Kernel` a generous 120s cleanup budget instead of aborting at 5s!
        let join_timeout = match running.class {
            ProtoClass::Kernel => Duration::from_secs(120),
            _ => Duration::from_secs(5),
        };
        match tokio::time::timeout(join_timeout, &mut running.handle).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                warn!(protocol = %running.name, error = %err, "failed joining stopped protocol task");
            }
            Err(_) => {
                warn!(
                    protocol = %running.name,
                    timeout_secs = join_timeout.as_secs(),
                    "protocol task did not exit within timeout; aborting"
                );
                running.handle.abort();
                // It cleans up at its next `await`, which must not hit a new one with this name.
                let _ = tokio::time::timeout(Duration::from_secs(1), &mut running.handle).await;
            }
        }
        Ok(())
    }

    /// Sends a soft `Reload` signal to a running protocol instance and propagates errors.
    pub async fn reload_protocol(&self, name: &str) -> Result<(), CoreError> {
        let tx = {
            let guard = self.protocols.lock().await;
            guard
                .get(name)
                .map(|p| p.cmd_tx.clone())
                .or_else(|| self.children.get(name).map(|c| c.cmd_tx))
                .ok_or_else(|| CoreError::ProtocolNotFound(name.to_string()))?
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(ProtoCmd::Reload(reply_tx)).await.map_err(|_| {
            CoreError::ReloadFailed(name.to_string(), "protocol task stopped".into())
        })?;
        match tokio::time::timeout(Duration::from_secs(10), reply_rx).await {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(msg))) => Err(CoreError::ReloadFailed(name.to_string(), msg)),
            Ok(Err(_)) => Err(CoreError::ReloadFailed(
                name.to_string(),
                "protocol dropped reload reply".into(),
            )),
            Err(_) => Err(CoreError::ReloadFailed(
                name.to_string(),
                "reload timed out".into(),
            )),
        }
    }

    /// Returns a map of currently running (live) protocol names to their `(full_fp, core_fp)` fingerprints.
    /// CFG-13: Excludes exited/crashed tasks so `configure` and `enable` recover failed protocols.
    pub async fn protocol_fingerprint_pairs(&self) -> BTreeMap<String, (String, String)> {
        let mut guard = self.protocols.lock().await;
        guard.retain(|_, v| !v.handle.is_finished());
        guard
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    (v.config_fingerprint.clone(), v.core_fingerprint.clone()),
                )
            })
            .collect()
    }

    /// Updates stored fingerprints for a running protocol after a hitless filter reload.
    pub async fn update_protocol_fingerprints(&self, name: &str, full_fp: String, core_fp: String) {
        if let Some(p) = self.protocols.lock().await.get_mut(name) {
            p.config_fingerprint = full_fp;
            p.core_fingerprint = core_fp;
        }
    }

    /// Returns a map of currently running (live) protocol names to their config fingerprints.
    pub async fn protocol_fingerprints(&self) -> BTreeMap<String, String> {
        let mut guard = self.protocols.lock().await;
        guard.retain(|_, v| !v.handle.is_finished());
        guard
            .iter()
            .map(|(k, v)| (k.clone(), v.config_fingerprint.clone()))
            .collect()
    }

    pub async fn list_tables(&self) -> Vec<TableStats> {
        let handles = self.tables.all().await;
        let mut out = Vec::with_capacity(handles.len());
        for (_, h) in handles {
            if let Ok(stats) = h.stats().await {
                out.push(stats);
            }
        }
        out
    }

    pub async fn list_protocols(&self) -> Vec<ProtoStatus> {
        let mut entries: Vec<(String, ProtoClass, String, mpsc::Sender<ProtoCmd>)> = self
            .protocols
            .lock()
            .await
            .values()
            .map(|p| (p.name.clone(), p.class, p.table.clone(), p.cmd_tx.clone()))
            .collect();
        let children = self.children.all().into_iter();
        entries.extend(children.map(|(name, c)| (name, c.class, c.table, c.cmd_tx)));
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut statuses = Vec::with_capacity(entries.len());
        for (name, class, table, tx) in entries {
            let (reply_tx, reply_rx) = oneshot::channel();
            if tokio::time::timeout(
                Duration::from_secs(2),
                tx.send(ProtoCmd::GetStatus(reply_tx)),
            )
            .await
            .is_ok_and(|r| r.is_ok())
                && let Ok(Ok(status)) = tokio::time::timeout(Duration::from_secs(2), reply_rx).await
            {
                statuses.push(status);
                continue;
            }
            statuses.push(ProtoStatus {
                name,
                class,
                table,
                state: ProtoState::Down,
                info: "unresponsive".into(),
                since: self.started_at,
            });
        }
        statuses
    }

    /// The table with that name, or all.
    pub async fn select_tables(
        &self,
        name: Option<&str>,
    ) -> Result<Vec<(String, RoutingTableHandle)>, CoreError> {
        let Some(name) = name else {
            return Ok(self.tables.all().await);
        };
        let table = self.tables.get(name).await;
        let table = table.ok_or_else(|| CoreError::TableNotFound(name.to_string()))?;
        Ok(vec![(name.to_string(), table)])
    }

    pub async fn query_routes(
        &self,
        table_name: Option<&str>,
        prefix: Option<NetAddr>,
        in_subnet: Option<NetAddr>,
    ) -> Result<BTreeMap<String, Vec<PrefixRoutes>>, CoreError> {
        let targets = self.select_tables(table_name).await?;
        let mut out = BTreeMap::new();
        for (name, handle) in targets {
            let routes = if let Some(supernet) = in_subnet {
                handle.query_subnets(supernet).await?
            } else {
                handle.query_routes(prefix).await?
            };
            out.insert(name, routes);
        }
        Ok(out)
    }

    /// The table with this name, or else the main one for the address
    async fn table_for(
        &self,
        name: Option<&str>,
        ip: IpAddr,
    ) -> Result<(String, RoutingTableHandle), CoreError> {
        let name = if let Some(name) = name {
            name.to_string()
        } else {
            let family = match ip {
                IpAddr::V4(_) => AddrFamily::Ipv4,
                IpAddr::V6(_) => AddrFamily::Ipv6,
            };
            let main = self.tables.main();
            main.of(family)
                .ok_or(CoreError::NoMainTable(family))?
                .to_string()
        };
        match self.tables.get(&name).await {
            Some(table) => Ok((name, table)),
            None => Err(CoreError::TableNotFound(name)),
        }
    }

    /// The best route for an address and the name of the table, which is the main one by default
    pub async fn lookup_lpm(
        &self,
        table_name: Option<&str>,
        ip: IpAddr,
    ) -> Result<(String, Option<RouteEntry>), CoreError> {
        let (name, table) = self.table_for(table_name, ip).await?;
        Ok((name, table.lookup_lpm(ip).await?))
    }

    /// Recursive next-hop resolution through `HostCache` (for `irisctl resolve <ip>`).
    pub async fn resolve_nexthop(
        &self,
        table_name: Option<&str>,
        ip: IpAddr,
    ) -> Result<(String, HostEntry), CoreError> {
        let (name, table) = self.table_for(table_name, ip).await?;
        Ok((name, table.resolve_nexthop(ip).await?))
    }

    /// Gracefully stops all protocol tasks and routing table actors.
    pub async fn shutdown(&self) {
        info!("shutting down iris daemon");
        let running: Vec<RunningProto> = {
            let mut guard = self.protocols.lock().await;
            std::mem::take(&mut *guard).into_values().collect()
        };

        // REV-39: Stop non-BMP protocols (especially BGP) before BMP so every BGP session
        // finishes sending its Cease NOTIFICATION and publishing `report_down(...)` before BMP
        // drains its session queue and emits RFC 7854 Termination.
        let (bmp_protos, other_protos): (Vec<_>, Vec<_>) = running
            .into_iter()
            .partition(|p| p.class == ProtoClass::Bmp);

        for proto in &other_protos {
            proto.cancel.cancel();
            let _ = proto.cmd_tx.try_send(ProtoCmd::Shutdown);
        }
        for proto in other_protos {
            if let Err(err) = proto.handle.await {
                warn!(protocol = %proto.name, error = %err, "failed joining protocol task");
            }
        }

        for proto in &bmp_protos {
            proto.cancel.cancel();
            let _ = proto.cmd_tx.try_send(ProtoCmd::Shutdown);
        }
        for proto in bmp_protos {
            if let Err(err) = proto.handle.await {
                warn!(protocol = %proto.name, error = %err, "failed joining protocol task");
            }
        }

        self.cancel.cancel();
        if let Some(task) = self.sid_sync.lock().await.take() {
            let _ = task.await;
        }
        if let Some(task) = self.label_sync.lock().await.take() {
            let _ = task.await;
        }

        let no_table = self.no_table.get().cloned();
        for table in self.tables.drain_all().await.into_iter().chain(no_table) {
            table.shutdown().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_sys::memory::MemoryKernelBackend;

    struct FailingReloadProto;

    #[async_trait]
    impl Protocol for FailingReloadProto {
        fn name(&self) -> &str {
            "fail_proto"
        }
        fn proto_class(&self) -> ProtoClass {
            ProtoClass::Static
        }
        fn table_name(&self) -> &str {
            "main4"
        }
        fn channel_config(&self) -> ChannelConfig {
            ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("fail_proto")
            }
        }
        async fn run(
            self: Box<Self>,
            ctx: ProtocolContext,
            mut cmd_rx: mpsc::Receiver<ProtoCmd>,
        ) -> anyhow::Result<()> {
            while let Some(cmd) = cmd_rx.recv().await {
                match cmd {
                    ProtoCmd::GetStatus(tx) => {
                        let _ = tx.send(ProtoStatus {
                            name: "fail_proto".into(),
                            class: ProtoClass::Static,
                            table: "main4".into(),
                            state: ProtoState::Up,
                            info: "ok".into(),
                            since: SystemTime::now(),
                        });
                    }
                    ProtoCmd::Reload(tx) => {
                        let _ = tx.send(Err("simulated reload failure".into()));
                    }
                    ProtoCmd::Shutdown => break,
                }
            }
            let _ = ctx.channel.detach().await;
            Ok(())
        }
    }

    /// Has something to say, and then ends in one way or another.
    struct Broken {
        panics: bool,
    }

    #[async_trait]
    impl Protocol for Broken {
        fn name(&self) -> &str {
            "broken"
        }
        fn proto_class(&self) -> ProtoClass {
            ProtoClass::Static
        }
        fn table_name(&self) -> &str {
            ""
        }
        fn channel_config(&self) -> ChannelConfig {
            ChannelConfig::new("broken")
        }
        async fn run(
            self: Box<Self>,
            ctx: ProtocolContext,
            _commands: mpsc::Receiver<ProtoCmd>,
        ) -> anyhow::Result<()> {
            ctx.labels.assign("broken", "a test");
            assert!(!self.panics, "it is broken");
            std::future::pending().await
        }
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_stays_behind_after_a_panic_or_an_abort() {
        let kernel = Arc::new(MemoryKernelBackend::new());
        let daemon = IrisDaemon::new(Ipv4Addr::new(10, 0, 0, 1), kernel);
        for panics in [true, false] {
            let broken = Box::new(Broken { panics });
            daemon.spawn_protocol(broken).await.unwrap();
            tokio::time::sleep(Duration::from_millis(1)).await;
            let labels = daemon.labels().await.list();
            assert_eq!(labels.len(), usize::from(!panics));
            // The other one does not listen.
            daemon.stop_protocol("broken").await.unwrap();
            assert!(daemon.labels().await.list().is_empty());
        }
        daemon.shutdown().await;
    }

    #[tokio::test]
    async fn reload_protocol_propagates_error_and_table_in_use_protected() {
        let daemon = IrisDaemon::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Arc::new(MemoryKernelBackend::new()),
        );
        daemon
            .create_table("main4", AddrFamily::Ipv4)
            .await
            .unwrap();
        daemon
            .spawn_protocol(Box::new(FailingReloadProto))
            .await
            .unwrap();

        let err = daemon.reload_protocol("fail_proto").await.unwrap_err();
        assert!(matches!(err, CoreError::ReloadFailed(_, _)));

        let rm_err = daemon.remove_table("main4").await.unwrap_err();
        assert!(matches!(rm_err, CoreError::TableInUse(_, _)));

        daemon.stop_protocol("fail_proto").await.unwrap();
        assert!(daemon.remove_table("main4").await.unwrap());
        daemon.shutdown().await;
    }
}
