//! Core protocol orchestration, multi-table registry, and hot-reload lifecycle manager.
//!
//! Analogous to BIRD's `nest/proto.c`.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use iris_rib::{
    AttrInterner, ChannelConfig, ChannelHandle, HostEntry, PrefixRoutes, RoutingTableHandle,
    TableStats, spawn_routing_table,
};
use iris_sys::KernelBackend;
use iris_types::{AddrFamily, InterfaceInfo, NetAddr, ProtoClass, RoaTable, RouteEntry};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Mutex, Notify, RwLock, broadcast, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("routing table '{0}' already exists")]
    DuplicateTable(String),
    #[error("routing table '{0}' not found")]
    TableNotFound(String),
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

/// Protocol lifecycle state machine (analogous to BIRD's `PS_DOWN/START/UP/STOP`).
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
        guard.insert(name, handle);
        Ok(())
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
        self.inner.write().await.remove(name)
    }

    pub async fn drain_all(&self) -> Vec<RoutingTableHandle> {
        let mut guard = self.inner.write().await;
        std::mem::take(&mut *guard).into_values().collect()
    }
}

/// Shared BFD liveness event published by `iris-proto-bfd` and subscribed to by BGP/OSPF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BfdEvent {
    pub peer: IpAddr,
    pub up: bool,
}

/// Dynamic BFD session request registered by client protocols (e.g. BGP/OSPF with `bfd on`),
/// analogous to BIRD's `bfd_request_session()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BfdSessionRequest {
    pub peer: IpAddr,
    pub port: u16,
    pub min_tx_ms: u32,
    pub min_rx_ms: u32,
    pub multiplier: u8,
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
}

/// Daemon-wide BFD liveness & dynamic session registry (analogous to BIRD's `nest/bfd.h`).
#[derive(Clone)]
pub struct BfdRegistry {
    tx: broadcast::Sender<BfdEvent>,
    requests: Arc<StdMutex<HashMap<(String, IpAddr), BfdSessionRequest>>>,
    req_notify: Arc<Notify>,
    snapshots: Arc<StdMutex<Vec<BfdSessionSnapshot>>>,
}

impl Default for BfdRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl BfdRegistry {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(256);
        Self {
            tx,
            requests: Arc::new(StdMutex::new(HashMap::new())),
            req_notify: Arc::new(Notify::new()),
            snapshots: Arc::new(StdMutex::new(Vec::new())),
        }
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
        self.req_notify.notify_waiters();
    }

    /// Releases all dynamic BFD session requests previously owned by `owner`.
    pub fn release_sessions(&self, owner: &str) {
        let mut guard = self.requests.lock().expect("bfd requests lock poisoned");
        let before = guard.len();
        guard.retain(|(o, _), _| o != owner);
        let changed = guard.len() != before;
        drop(guard);
        if changed {
            self.req_notify.notify_waiters();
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
                    e.min_tx_ms = e.min_tx_ms.min(req.min_tx_ms);
                    e.min_rx_ms = e.min_rx_ms.min(req.min_rx_ms);
                    e.multiplier = e.multiplier.min(req.multiplier.max(1));
                })
                .or_insert_with(|| req.clone());
        }
        merged.into_values().collect()
    }

    /// Waits until dynamic BFD session requests change.
    pub async fn wait_requests_changed(&self) {
        self.req_notify.notified().await;
    }

    /// Updates the live BFD session snapshot list (called by `BfdProtocol`).
    pub fn update_snapshots(&self, snaps: Vec<BfdSessionSnapshot>) {
        *self.snapshots.lock().expect("bfd snapshots lock poisoned") = snaps;
    }

    /// Lists all active BFD sessions for RPC / CLI display.
    pub fn list_sessions(&self) -> Vec<BfdSessionSnapshot> {
        self.snapshots
            .lock()
            .expect("bfd snapshots lock poisoned")
            .clone()
    }
}

/// Runtime context provided to every protocol instance on startup.
pub struct ProtocolContext {
    pub router_id: Ipv4Addr,
    pub interner: Arc<AttrInterner>,
    pub channel: ChannelHandle,
    pub tables: TableRegistry,
    pub roa_table: RoaTable,
    pub bfd: BfdRegistry,
    pub kernel: Arc<dyn KernelBackend>,
    pub cancel: CancellationToken,
}

/// Trait implemented by every routing protocol crate (`iris-proto-*`).
/// Analogous to BIRD's `struct protocol`.
#[async_trait]
pub trait Protocol: Send + 'static {
    fn name(&self) -> &str;
    fn proto_class(&self) -> ProtoClass;
    fn table_name(&self) -> &str;
    /// All routing table names referenced by this protocol (primary table plus any secondary
    /// tables such as `Pipe.peer_table` or `Bgp.igp_table`), preventing unsafe hot-removal.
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
    bfd: BfdRegistry,
    kernel: Arc<dyn KernelBackend>,
    cancel: CancellationToken,
    tables: TableRegistry,
    protocols: Mutex<BTreeMap<String, RunningProto>>,
}

impl IrisDaemon {
    pub fn new(router_id: Ipv4Addr, kernel: Arc<dyn KernelBackend>) -> Self {
        Self {
            router_id,
            started_at: SystemTime::now(),
            interner: Arc::new(AttrInterner::new()),
            roa_table: RoaTable::new(),
            bfd: BfdRegistry::new(),
            kernel,
            cancel: CancellationToken::new(),
            tables: TableRegistry::new(),
            protocols: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn bfd(&self) -> BfdRegistry {
        self.bfd.clone()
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

        let table = self
            .tables
            .get(&table_name)
            .await
            .ok_or_else(|| CoreError::TableNotFound(table_name.clone()))?;

        let mut protos = self.protocols.lock().await;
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
            bfd: self.bfd.clone(),
            kernel: Arc::clone(&self.kernel),
            cancel: proto_cancel.clone(),
        };

        let task_name = name.clone();
        let handle = tokio::spawn(async move {
            info!(protocol = %task_name, %class, "protocol task started");
            if let Err(err) = proto.run(ctx, cmd_rx).await {
                error!(protocol = %task_name, error = %err, "protocol task exited with error");
            } else {
                info!(protocol = %task_name, "protocol task stopped");
            }
        });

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
    pub async fn stop_protocol(&self, name: &str) -> Result<(), CoreError> {
        let running = {
            let mut guard = self.protocols.lock().await;
            guard
                .remove(name)
                .ok_or_else(|| CoreError::ProtocolNotFound(name.to_string()))?
        };
        info!(protocol = %running.name, "stopping protocol instance");
        running.cancel.cancel();
        let _ = running.cmd_tx.send(ProtoCmd::Shutdown).await;
        if let Err(err) = running.handle.await {
            warn!(protocol = %running.name, error = %err, "failed joining stopped protocol task");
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
                .ok_or_else(|| CoreError::ProtocolNotFound(name.to_string()))?
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(ProtoCmd::Reload(reply_tx))
            .await
            .map_err(|_| CoreError::ReloadFailed(name.to_string(), "protocol task stopped".into()))?;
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

    /// Returns a map of currently running protocol names to their `(full_fp, core_fp)` fingerprints.
    pub async fn protocol_fingerprint_pairs(&self) -> BTreeMap<String, (String, String)> {
        self.protocols
            .lock()
            .await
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
    pub async fn update_protocol_fingerprints(
        &self,
        name: &str,
        full_fp: String,
        core_fp: String,
    ) {
        if let Some(p) = self.protocols.lock().await.get_mut(name) {
            p.config_fingerprint = full_fp;
            p.core_fingerprint = core_fp;
        }
    }

    /// Returns a map of currently running protocol names to their config fingerprints.
    pub async fn protocol_fingerprints(&self) -> BTreeMap<String, String> {
        self.protocols
            .lock()
            .await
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
        let entries: Vec<(String, ProtoClass, String, mpsc::Sender<ProtoCmd>)> = self
            .protocols
            .lock()
            .await
            .values()
            .map(|p| (p.name.clone(), p.class, p.table.clone(), p.cmd_tx.clone()))
            .collect();

        let mut statuses = Vec::with_capacity(entries.len());
        for (name, class, table, tx) in entries {
            let (reply_tx, reply_rx) = oneshot::channel();
            if tokio::time::timeout(Duration::from_secs(2), tx.send(ProtoCmd::GetStatus(reply_tx)))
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

    pub async fn query_routes(
        &self,
        table_name: Option<&str>,
        prefix: Option<NetAddr>,
        in_subnet: Option<NetAddr>,
    ) -> Result<BTreeMap<String, Vec<PrefixRoutes>>, CoreError> {
        let targets: Vec<(String, RoutingTableHandle)> = if let Some(name) = table_name {
            let h = self
                .tables
                .get(name)
                .await
                .ok_or_else(|| CoreError::TableNotFound(name.to_string()))?;
            vec![(name.to_string(), h)]
        } else {
            self.tables.all().await
        };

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

    /// LPM lookup across a specific table (or default `master4`/`master6` matching IP family).
    pub async fn lookup_lpm(
        &self,
        table_name: Option<&str>,
        ip: IpAddr,
    ) -> Result<Option<(String, RouteEntry)>, CoreError> {
        let default_name = match ip {
            IpAddr::V4(_) => "master4",
            IpAddr::V6(_) => "master6",
        };
        let target = table_name.unwrap_or(default_name);
        let handle = self
            .tables
            .get(target)
            .await
            .ok_or_else(|| CoreError::TableNotFound(target.to_string()))?;
        let hit = handle.lookup_lpm(ip).await?;
        Ok(hit.map(|r| (target.to_string(), r)))
    }

    /// Recursive next-hop resolution through `HostCache` (for `irisctl resolve <ip>`).
    pub async fn resolve_nexthop(
        &self,
        table_name: Option<&str>,
        ip: IpAddr,
    ) -> Result<(String, HostEntry), CoreError> {
        let default_name = match ip {
            IpAddr::V4(_) => "master4",
            IpAddr::V6(_) => "master6",
        };
        let target = table_name.unwrap_or(default_name);
        let handle = self
            .tables
            .get(target)
            .await
            .ok_or_else(|| CoreError::TableNotFound(target.to_string()))?;
        let entry = handle.resolve_nexthop(ip).await?;
        Ok((target.to_string(), entry))
    }

    /// Gracefully stops all protocol tasks and routing table actors.
    pub async fn shutdown(&self) {
        info!("shutting down iris daemon");
        self.cancel.cancel();

        let running: Vec<RunningProto> = {
            let mut guard = self.protocols.lock().await;
            std::mem::take(&mut *guard).into_values().collect()
        };
        for proto in running {
            proto.cancel.cancel();
            let _ = proto.cmd_tx.send(ProtoCmd::Shutdown).await;
            if let Err(err) = proto.handle.await {
                warn!(protocol = %proto.name, error = %err, "failed joining protocol task");
            }
        }

        for table in self.tables.drain_all().await {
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
            "master4"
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
                            table: "master4".into(),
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

    #[tokio::test]
    async fn reload_protocol_propagates_error_and_table_in_use_protected() {
        let daemon = IrisDaemon::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Arc::new(MemoryKernelBackend::new()),
        );
        daemon.create_table("master4", AddrFamily::Ipv4).await.unwrap();
        daemon
            .spawn_protocol(Box::new(FailingReloadProto))
            .await
            .unwrap();

        let err = daemon.reload_protocol("fail_proto").await.unwrap_err();
        assert!(matches!(err, CoreError::ReloadFailed(_, _)));

        let rm_err = daemon.remove_table("master4").await.unwrap_err();
        assert!(matches!(rm_err, CoreError::TableInUse(_, _)));

        daemon.stop_protocol("fail_proto").await.unwrap();
        assert!(daemon.remove_table("master4").await.unwrap());
        daemon.shutdown().await;
    }
}
