//! Which routes belong into which VRF (RFC 4364).

use std::collections::BTreeMap;

use tokio::sync::watch;

/// The route targets of the VRFs of this router
#[derive(Clone, Default)]
pub struct VrfTargets(watch::Sender<BTreeMap<String, (Vec<u64>, u32)>>);

impl VrfTargets {
    /// What a protocol imports, and the kernel's number for the table of its VRF
    pub fn set(&self, protocol: &str, targets: Vec<u64>, table_id: u32) {
        self.0.send_if_modified(|all| {
            let new = (targets, table_id);
            all.insert(protocol.into(), new.clone()) != Some(new)
        });
    }

    /// The kernel's table for the VRF with this target
    pub fn table_of(&self, target: u64) -> Option<u32> {
        let all = self.0.borrow();
        let mut all = all.values();
        Some(all.find(|(targets, _)| targets.contains(&target))?.1)
    }

    pub fn subscribe(&self) -> watch::Receiver<BTreeMap<String, (Vec<u64>, u32)>> {
        self.0.subscribe()
    }

    pub fn release_all(&self, protocol: &str) {
        self.0
            .send_if_modified(|all| all.remove(protocol).is_some());
    }
}
