//! In-memory `KernelBackend` for dry-run execution and unit/integration testing.

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use iris_types::{AddrFamily, InterfaceInfo, NetAddr};
use tracing::debug;

use crate::{KernelBackend, KernelRoute, SysError};

#[derive(Debug, Default)]
pub struct MemoryKernelBackend {
    interfaces: Mutex<Vec<InterfaceInfo>>,
    routes: Mutex<BTreeMap<(u32, NetAddr), KernelRoute>>,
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
            "[memory-kernel] replace route"
        );
        let mut guard = self.routes.lock().expect("memory backend lock poisoned");
        guard.insert((route.table_id, route.prefix.trunc()), route.clone());
        Ok(())
    }

    async fn delete_route(
        &self,
        table_id: u32,
        prefix: NetAddr,
        _metric: Option<u32>,
    ) -> Result<(), SysError> {
        debug!(table_id, %prefix, "[memory-kernel] delete route");
        let mut guard = self.routes.lock().expect("memory backend lock poisoned");
        guard.remove(&(table_id, prefix.trunc()));
        Ok(())
    }
}
