//! In-memory `KernelBackend` for dry-run execution and unit/integration testing.

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use iris_types::{AddrFamily, InterfaceInfo, NetAddr};
use tracing::debug;

use crate::{KernelBackend, KernelRoute, RTPROT_IRIS, SysError};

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
}

impl MemoryKernelBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_interfaces(interfaces: Vec<InterfaceInfo>) -> Self {
        Self {
            interfaces: Mutex::new(interfaces),
            routes: Mutex::new(BTreeMap::new()),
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
            dest: RouteDest::Unicast(vec![Nexthop::dev("eth0")]),
            protocol: 2,
            metric: Some(0),
        });

        // Installing Iris route at default metric 32 coexists with kernel metric 0 route
        backend
            .replace_route(&KernelRoute {
                table_id: 254,
                prefix: pfx,
                dest: RouteDest::Unicast(vec![Nexthop::via(Ipv4Addr::new(10, 0, 0, 1).into())]),
                protocol: RTPROT_IRIS,
                metric: Some(crate::KRT_DEFAULT_METRIC),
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
                dest: RouteDest::Unicast(vec![Nexthop::dev("eth0")]),
                protocol: RTPROT_IRIS,
                metric: Some(0),
            })
            .await
            .unwrap();
        assert_eq!(backend.snapshot_routes().len(), 1);
        assert_eq!(backend.snapshot_routes()[0].protocol, RTPROT_IRIS);
    }
}
