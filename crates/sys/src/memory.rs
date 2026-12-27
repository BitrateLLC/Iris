//! In-memory `KernelBackend` for dry-run execution and unit/integration testing.

use std::collections::BTreeMap;
use std::net::IpAddr;

use std::sync::Mutex;

use async_trait::async_trait;
use ipnet::Ipv6Net;
use iris_types::{AddrFamily, FlowRule, InterfaceInfo, NetAddr, Sid};
use tokio::sync::mpsc;
use tracing::debug;

use crate::bridge::{
    BridgeFilter, EntryKind, Ethernet, FdbEntry, LabelPorts, MdbEntry, NeighborEntry,
};

use crate::{FlowFilter, KernelBackend, KernelRoute, MplsRoute, RTPROT_IRIS, Steering, SysError};

/// Linux kernel keys routes by `(table_id, prefix, metric)` — NOT protocol!
/// Modeling the true kernel key allows tests to detect `P0-1`-style overwrites of
/// `proto kernel` (metric 0) connected routes (P2-10).
type RouteKey = (u32, NetAddr, u32);

fn normalize_metric(prefix: NetAddr, metric: Option<u32>) -> u32 {
    match (prefix.family(), metric) {
        (AddrFamily::Ipv6, None) => 1024,
        (_, None) => 0,
        (_, Some(m)) => m,
    }
}

#[derive(Debug, Default)]
pub struct MemoryKernelBackend {
    interfaces: Mutex<Vec<InterfaceInfo>>,
    routes: Mutex<BTreeMap<RouteKey, KernelRoute>>,
    mpls: Mutex<BTreeMap<u32, MplsRoute>>,
    sids: Mutex<BTreeMap<Ipv6Net, Sid>>,
    flows: Mutex<Option<Vec<FlowFilter>>>,
    steering: Mutex<Vec<Steering>>,
    ethernet: Mutex<Ethernet>,
    ethernet_changes: Mutex<Vec<mpsc::Sender<()>>>,
    frames: Mutex<Vec<(u32, Vec<u8>)>>,
    filter: Mutex<BridgeFilter>,
    label_ports: Mutex<LabelPorts>,
    router_ports: Mutex<BTreeMap<u32, Option<bool>>>,
}

impl MemoryKernelBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_interfaces(interfaces: Vec<InterfaceInfo>) -> Self {
        Self {
            interfaces: Mutex::new(interfaces),
            ..Self::default()
        }
    }

    pub fn set_interfaces(&self, interfaces: Vec<InterfaceInfo>) {
        *self
            .interfaces
            .lock()
            .expect("memory backend lock poisoned") = interfaces;
    }

    /// Seeds a pre-existing kernel route (e.g. `RTPROT_KERNEL` connected subnet) for tests.
    pub fn seed_route(&self, route: KernelRoute) {
        let mut guard = self.routes.lock().expect("memory backend lock poisoned");
        let key = (
            route.table_id,
            route.prefix.trunc(),
            normalize_metric(route.prefix, route.metric),
        );
        guard.insert(key, route);
    }

    pub fn flow_rules(&self) -> Option<Vec<FlowFilter>> {
        let flows = self.flows.lock().expect("memory backend lock poisoned");
        flows.clone()
    }

    pub fn steering(&self) -> Vec<Steering> {
        self.steering
            .lock()
            .expect("memory backend lock poisoned")
            .clone()
    }

    /// Changes who is where, like packets that come in.
    pub fn change_ethernet(&self, change: impl FnOnce(&mut Ethernet)) {
        change(&mut self.ethernet.lock().expect("memory backend lock poisoned"));
        let changes = self.ethernet_changes.lock();
        for listener in changes.expect("memory backend lock poisoned").iter() {
            let _ = listener.try_send(());
        }
    }

    /// The frames that were sent, with their interfaces
    pub fn frames(&self) -> Vec<(u32, Vec<u8>)> {
        self.frames
            .lock()
            .expect("memory backend lock poisoned")
            .clone()
    }

    pub fn bridge_filter(&self) -> BridgeFilter {
        self.filter
            .lock()
            .expect("memory backend lock poisoned")
            .clone()
    }

    pub fn label_ports(&self) -> LabelPorts {
        let ports = self.label_ports.lock();
        ports.expect("memory backend lock poisoned").clone()
    }

    pub fn router_ports(&self) -> BTreeMap<u32, Option<bool>> {
        let ports = self.router_ports.lock();
        ports.expect("memory backend lock poisoned").clone()
    }

    pub fn snapshot_routes(&self) -> Vec<KernelRoute> {
        self.routes
            .lock()
            .expect("memory backend lock poisoned")
            .values()
            .cloned()
            .collect()
    }
}

#[async_trait]
impl KernelBackend for MemoryKernelBackend {
    async fn ethernet(&self) -> Result<Ethernet, SysError> {
        let ethernet = self.ethernet.lock().expect("memory backend lock poisoned");
        Ok(ethernet.clone())
    }

    async fn neighbor_mac(&self, index: u32, ip: IpAddr) -> Result<Option<[u8; 6]>, SysError> {
        let ethernet = self.ethernet.lock().expect("memory backend lock poisoned");
        let mut all = ethernet.neighbors.iter();
        let found = all.find(|n| (n.link, n.ip) == (index, ip));
        Ok(found.map(|n| n.mac))
    }

    async fn set_fdb(&self, entry: &FdbEntry, is_there: bool) -> Result<(), SysError> {
        self.change_ethernet(|e| {
            let is_for_all = entry.mac == FdbEntry::EVERYBODY;
            e.fdb.retain(|old| {
                let is_there = old.vlan == entry.vlan || entry.vlan == FdbEntry::NOT_IN_BRIDGE;
                !(old.mac == entry.mac && is_there) || is_for_all && old.remote != entry.remote
            });
            e.fdb.extend(is_there.then(|| FdbEntry {
                kind: EntryKind::Foreign,
                ..entry.clone()
            }));
        });
        Ok(())
    }

    async fn set_neighbor(&self, entry: &NeighborEntry, is_there: bool) -> Result<(), SysError> {
        self.change_ethernet(|e| {
            e.neighbors
                .retain(|old| (old.link, old.ip) != (entry.link, entry.ip));
            e.neighbors.extend(is_there.then(|| entry.clone()));
        });
        Ok(())
    }

    async fn set_multicast(&self, entry: &MdbEntry, is_there: bool) -> Result<(), SysError> {
        self.change_ethernet(|e| {
            if is_there {
                e.multicast.insert(entry.clone());
            } else {
                e.multicast.remove(entry);
            }
        });
        Ok(())
    }

    async fn set_router_port(&self, port: u32, gets_all: Option<bool>) -> Result<(), SysError> {
        let mut ports = self
            .router_ports
            .lock()
            .expect("memory backend lock poisoned");
        ports.insert(port, gets_all);
        Ok(())
    }

    async fn send_frame(&self, port: u32, frame: &[u8]) -> Result<(), SysError> {
        let mut frames = self.frames.lock().expect("memory backend lock poisoned");
        frames.push((port, frame.to_vec()));
        Ok(())
    }

    async fn filter_bridges(&self, _owner: &str, new: &BridgeFilter) -> Result<(), SysError> {
        *self.filter.lock().expect("memory backend lock poisoned") = new.clone();
        Ok(())
    }

    async fn set_label_ports(&self, new: &LabelPorts) -> Result<(), SysError> {
        *self
            .label_ports
            .lock()
            .expect("memory backend lock poisoned") = new.clone();
        Ok(())
    }

    fn subscribe_neighbor_events(&self) -> Option<mpsc::Receiver<()>> {
        let (tx, rx) = mpsc::channel(1);
        let changes = self.ethernet_changes.lock();
        changes.expect("memory backend lock poisoned").push(tx);
        Some(rx)
    }

    async fn list_interfaces(&self) -> Result<Vec<InterfaceInfo>, SysError> {
        Ok(self
            .interfaces
            .lock()
            .expect("memory backend lock poisoned")
            .clone())
    }

    async fn list_routes(
        &self,
        family: AddrFamily,
        table_id: u32,
    ) -> Result<Vec<KernelRoute>, SysError> {
        let guard = self.routes.lock().expect("memory backend lock poisoned");
        Ok(guard
            .values()
            .filter(|r| r.table_id == table_id && r.prefix.family() == family)
            .cloned()
            .collect())
    }

    async fn replace_route(&self, route: &KernelRoute) -> Result<(), SysError> {
        debug!(
            table_id = route.table_id,
            prefix = %route.prefix,
            dest = %route.dest,
            protocol = route.protocol,
            metric = ?route.metric,
            "[memory-kernel] replace route"
        );
        let mut guard = self.routes.lock().expect("memory backend lock poisoned");
        let key = (
            route.table_id,
            route.prefix.trunc(),
            normalize_metric(route.prefix, route.metric),
        );
        guard.insert(key, route.clone());
        Ok(())
    }

    async fn delete_route(
        &self,
        table_id: u32,
        prefix: NetAddr,
        metric: Option<u32>,
    ) -> Result<(), SysError> {
        debug!(table_id, %prefix, ?metric, "[memory-kernel] delete route");
        let pfx = prefix.trunc();
        let mut guard = self.routes.lock().expect("memory backend lock poisoned");
        if metric.is_some() {
            let key = (table_id, pfx, normalize_metric(pfx, metric));
            if guard.get(&key).is_some_and(|r| r.protocol == RTPROT_IRIS) {
                guard.remove(&key);
            }
        } else {
            guard.retain(|&(tid, p, _), r| {
                !(tid == table_id && p == pfx && r.protocol == RTPROT_IRIS)
            });
        }
        Ok(())
    }

    async fn enable_mpls(&self, _labels: u32, _interfaces: &[String]) -> Result<(), SysError> {
        Ok(())
    }

    async fn list_mpls_routes(&self) -> Result<Vec<MplsRoute>, SysError> {
        let routes = self.mpls.lock().expect("memory backend lock poisoned");
        Ok(routes.values().cloned().collect())
    }

    async fn replace_mpls_route(&self, route: &MplsRoute) -> Result<(), SysError> {
        let mut routes = self.mpls.lock().expect("memory backend lock poisoned");
        routes.insert(route.label, route.clone());
        Ok(())
    }

    async fn delete_mpls_route(&self, label: u32) -> Result<(), SysError> {
        let mut routes = self.mpls.lock().expect("memory backend lock poisoned");
        routes.remove(&label);
        Ok(())
    }

    async fn replace_flow_rules(
        &self,
        rules: Option<Vec<FlowFilter>>,
    ) -> Result<Vec<FlowRule>, SysError> {
        *self.flows.lock().expect("memory backend lock poisoned") = rules;
        Ok(Vec::new())
    }

    async fn set_steering(&self, all: &[Steering]) -> Result<(), SysError> {
        *self.steering.lock().expect("memory backend lock poisoned") = all.to_vec();
        Ok(())
    }

    async fn enable_srv6(&self, _interfaces: &[String], _vrf: bool) -> Result<(), SysError> {
        Ok(())
    }

    async fn list_sids(&self) -> Result<Vec<Ipv6Net>, SysError> {
        let sids = self.sids.lock().expect("memory backend lock poisoned");
        Ok(sids.keys().copied().collect())
    }

    async fn replace_sid(&self, sid: &Sid, _device: &str) -> Result<(), SysError> {
        let mut sids = self.sids.lock().expect("memory backend lock poisoned");
        sids.insert(sid.prefix(), sid.clone());
        Ok(())
    }

    async fn delete_sid(&self, prefix: Ipv6Net) -> Result<(), SysError> {
        let mut sids = self.sids.lock().expect("memory backend lock poisoned");
        sids.remove(&prefix);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_types::{Nexthop, RouteDest};
    use std::net::Ipv4Addr;
    use std::str::FromStr;

    #[tokio::test]
    async fn memory_backend_models_linux_key_overwrite_and_metric_isolation() {
        let backend = MemoryKernelBackend::new();
        let pfx = NetAddr::from_str("10.0.0.0/24").unwrap();
        // Kernel connected route (RTPROT_KERNEL = 2, metric 0)
        backend.seed_route(KernelRoute {
            table_id: 254,
            prefix: pfx,
            dest: RouteDest::Unicast(vec![Nexthop::dev("eth0")].into()),
            protocol: 2,
            metric: Some(0),
            pref_src: None,
        });

        // Installing Iris route at default metric 32 coexists with kernel metric 0 route
        backend
            .replace_route(&KernelRoute {
                table_id: 254,
                prefix: pfx,
                dest: RouteDest::Unicast(
                    vec![Nexthop::via(Ipv4Addr::new(10, 0, 0, 1).into())].into(),
                ),
                protocol: RTPROT_IRIS,
                metric: Some(crate::KRT_DEFAULT_METRIC),
                pref_src: None,
            })
            .await
            .unwrap();
        assert_eq!(backend.snapshot_routes().len(), 2);

        // Deleting Iris route at metric 32 leaves kernel metric 0 route intact
        backend
            .delete_route(254, pfx, Some(crate::KRT_DEFAULT_METRIC))
            .await
            .unwrap();
        let rem = backend.snapshot_routes();
        assert_eq!(rem.len(), 1);
        assert_eq!(rem[0].protocol, 2);

        // Replacing at metric 0 WOULD overwrite the kernel route (reproducing P0-1)
        backend
            .replace_route(&KernelRoute {
                table_id: 254,
                prefix: pfx,
                dest: RouteDest::Unicast(vec![Nexthop::dev("eth0")].into()),
                protocol: RTPROT_IRIS,
                metric: Some(0),
                pref_src: None,
            })
            .await
            .unwrap();
        assert_eq!(backend.snapshot_routes().len(), 1);
        assert_eq!(backend.snapshot_routes()[0].protocol, RTPROT_IRIS);
    }
}
