//! What LDP and the protocols that calculate paths have to tell each other.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

use iris_types::interface_matches;
use tokio::sync::watch;

/// The label by which a neighbor (the first address) passes packets on to another router
pub type Relays = HashMap<(IpAddr, IpAddr), u32>;

#[derive(Clone, Default)]
pub struct LabelPaths {
    relays: watch::Sender<Arc<Relays>>,
    /// The routers to exchange labels with although they are no neighbors, by protocol
    /// (RFC 7490)
    targets: watch::Sender<BTreeMap<String, BTreeSet<IpAddr>>>,
    /// The interfaces to neighbors that have sent their labels (RFC 5443), by protocol
    ready: watch::Sender<BTreeMap<String, BTreeSet<String>>>,
    /// The interfaces that others avoid until they are ready, by protocol
    synced: watch::Sender<BTreeMap<String, BTreeSet<String>>>,
}

/// Changes the part of one protocol, which is removed if it is empty.
fn set<T: Default + PartialEq>(all: &watch::Sender<BTreeMap<String, T>>, owner: &str, new: T) {
    all.send_if_modified(|all| {
        if all.get(owner).unwrap_or(&T::default()) == &new {
            return false;
        }
        if new == T::default() {
            all.remove(owner);
        } else {
            all.insert(owner.into(), new);
        }
        true
    });
}

impl LabelPaths {
    pub fn set_relays(&self, relays: Relays) {
        self.relays.send_if_modified(|old| {
            let changed = **old != relays;
            if changed {
                *old = Arc::new(relays);
            }
            changed
        });
    }

    pub fn relays(&self) -> watch::Receiver<Arc<Relays>> {
        self.relays.subscribe()
    }

    pub fn set_targets(&self, owner: &str, targets: BTreeSet<IpAddr>) {
        set(&self.targets, owner, targets);
    }

    pub fn targets(&self) -> watch::Receiver<BTreeMap<String, BTreeSet<IpAddr>>> {
        self.targets.subscribe()
    }

    pub fn set_ready(&self, owner: &str, interfaces: BTreeSet<String>) {
        set(&self.ready, owner, interfaces);
    }

    pub fn ready(&self) -> watch::Receiver<BTreeMap<String, BTreeSet<String>>> {
        self.ready.subscribe()
    }

    /// `interfaces` are names or the start of one and `*`.
    pub fn set_synced(&self, owner: &str, interfaces: BTreeSet<String>) {
        set(&self.synced, owner, interfaces);
    }

    pub fn is_synced(&self, interface: &str) -> bool {
        let synced = self.synced.borrow();
        let mut patterns = synced.values().flatten();
        patterns.any(|p| interface_matches(p, interface))
    }

    /// Forgets everything of a protocol that has ended.
    pub(crate) fn release_all(&self, owner: &str) {
        self.set_targets(owner, BTreeSet::new());
        self.set_ready(owner, BTreeSet::new());
        self.set_synced(owner, BTreeSet::new());
    }
}
