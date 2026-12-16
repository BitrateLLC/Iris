//! In-memory `KernelBackend` for dry-run execution and unit/integration testing.

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use iris_types::{AddrFamily, InterfaceInfo, NetAddr};
use tracing::debug;

use crate::{KernelBackend, KernelRoute, RTPROT_IRIS, SysError};

type RouteKey = (u32, NetAddr, u8, Option<u32>);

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
        guard.insert(
            (route.table_id, route.prefix.trunc(), route.protocol, route.metric),
            route.clone(),
        );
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
            guard.remove(&(table_id, pfx, RTPROT_IRIS, metric));
        } else {
            guard.retain(|&(tid, p, proto, _), _| {
                !(tid == table_id && p == pfx && proto == RTPROT_IRIS)
            });
        }
        Ok(())
    }
}
