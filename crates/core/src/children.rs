//! Protocols that another one starts by itself, such as for each neighbor in a range.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use iris_types::ProtoClass;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::{error, info};

use crate::{CoreError, ProtoCmd, Protocol, ProtocolContext};

#[derive(Debug, Clone)]
pub(crate) struct ChildInfo {
    parent: String,
    pub class: ProtoClass,
    pub table: String,
    pub cmd_tx: mpsc::Sender<ProtoCmd>,
}

/// The running ones, by their names.
#[derive(Debug, Clone, Default)]
pub struct Children(Arc<Mutex<BTreeMap<String, ChildInfo>>>);

impl Children {
    pub fn of(&self, parent: &str) -> Vec<String> {
        let children = self.0.lock().expect("lock poisoned");
        let own = children.iter().filter(|(_, c)| c.parent == parent);
        own.map(|(name, _)| name.clone()).collect()
    }

    pub(crate) fn all(&self) -> Vec<(String, ChildInfo)> {
        let children = self.0.lock().expect("lock poisoned");
        children
            .iter()
            .map(|(n, c)| (n.clone(), c.clone()))
            .collect()
    }

    pub(crate) fn get(&self, name: &str) -> Option<ChildInfo> {
        self.0.lock().expect("lock poisoned").get(name).cloned()
    }
}

/// A protocol that another one has started.
pub struct Child {
    pub cmd_tx: mpsc::Sender<ProtoCmd>,
    pub task: JoinHandle<()>,
}

impl ProtocolContext {
    /// Starts a protocol that ends with this one at the latest.
    pub async fn spawn_child(
        &self,
        parent: &str,
        proto: Box<dyn Protocol>,
    ) -> Result<Child, CoreError> {
        let name = proto.name().to_string();
        let table = proto.table_name().to_string();
        let handle = self.tables.get(&table).await;
        let handle = handle.ok_or_else(|| CoreError::TableNotFound(table.clone()))?;
        let ctx = Self {
            channel: handle.attach_channel(proto.channel_config()).await?,
            cancel: self.cancel.child_token(),
            router_id: self.router_id,
            interner: Arc::clone(&self.interner),
            tables: self.tables.clone(),
            roa_table: self.roa_table.clone(),
            router_keys: self.router_keys.clone(),
            bfd: self.bfd.clone(),
            bgp_sessions: self.bgp_sessions.clone(),
            damping: self.damping.clone(),
            live: self.live.clone(),
            labels: self.labels.clone(),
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
                .then(|| self.restart.hold(&name))
                .flatten(),
            kernel: Arc::clone(&self.kernel),
            vrf: self.vrf.clone(),
        };
        let (cmd_tx, cmd_rx) = mpsc::channel(64);
        let info = ChildInfo {
            parent: parent.to_string(),
            class: proto.proto_class(),
            table,
            cmd_tx: cmd_tx.clone(),
        };
        let children = self.children.clone();
        let mut running = children.0.lock().expect("lock poisoned");
        running.insert(name.clone(), info);
        drop(running);
        let (labels, link_state) = (self.labels.clone(), self.link_state.clone());
        let overlay = self.overlay.clone();
        let (flows, state_queries) = (self.flows.clone(), self.state_queries.clone());
        let task = tokio::spawn(async move {
            info!(protocol = %name, "protocol task started");
            if let Err(error) = proto.run(ctx, cmd_rx).await {
                error!(protocol = %name, %error, "protocol task exited with error");
            }
            labels.release_all(&name);
            link_state.release_all(&name);
            flows.release_all(&name);
            overlay.release_all(&name);
            state_queries.release(&name);
            children.0.lock().expect("lock poisoned").remove(&name);
        });
        Ok(Child { cmd_tx, task })
    }
}
