//! The MPLS labels of this router (RFC 3031): who uses which, and what happens to packets that
//! come in with them. Protocols fill the table, and a task brings the kernel in line with it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::RangeInclusive;
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};
use std::time::Duration;

use iris_sys::{KernelBackend, MplsRoute, SysError};
use iris_types::{Nexthop, interface_matches};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::label_paths::LabelPaths;
use crate::restart::GracefulRestart;

/// The top label is removed by the router before the last one (RFC 3032).
pub const IMPLICIT_NULL: u32 = 3;

/// The owner of the labels in the configuration file. No protocol can have such a name.
const CONFIG: &str = "(config)";

/// Interfaces come and go, and other programs may change the kernel's routes.
const CHECK_EVERY: Duration = Duration::from_secs(10);

/// One label (for `irisctl show mpls`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabelEntry {
    pub label: u32,
    pub protocol: String,
    /// What the protocol uses the label for
    pub purpose: String,
    /// `None` while there is no way to go. Without any hops, the packets are for this router.
    pub hops: Option<Vec<Nexthop>>,
}

struct Labels {
    range: RangeInclusive<u32>,
    /// The next one to assign, so that a label is not used again right away.
    next: u32,
    entries: BTreeMap<u32, LabelEntry>,
    /// Labels by owner and by what they were assigned for
    assigned: HashMap<(String, String), u32>,
    /// The other way around
    assigned_for: HashMap<u32, (String, String)>,
    /// Labels that several protocols use for the same thing, and which ones do
    shared: BTreeMap<u32, BTreeSet<String>>,
    /// From the process before this one, and not confirmed by their protocols yet
    adopted: BTreeSet<u32>,
    /// The routes in the configuration file, including those whose label is still in use
    configured: BTreeMap<u32, Vec<Nexthop>>,
    /// Patterns for the interfaces that accept labels, by owner
    interfaces: BTreeMap<String, Vec<String>>,
}

impl Default for Labels {
    fn default() -> Self {
        Self {
            range: 24_000..=65_535,
            next: 24_000,
            entries: BTreeMap::new(),
            assigned: HashMap::new(),
            assigned_for: HashMap::new(),
            configured: BTreeMap::new(),
            interfaces: BTreeMap::new(),
            adopted: BTreeSet::new(),
            shared: BTreeMap::new(),
        }
    }
}

impl Labels {
    fn remove(&mut self, label: u32) {
        self.adopted.remove(&label);
        self.shared.remove(&label);
        self.entries.remove(&label);
        if let Some(key) = self.assigned_for.remove(&label) {
            self.assigned.remove(&key);
        }
        self.add_configured(label);
    }

    /// Returns whether others still use a label that `owner` no longer needs.
    fn leave_to_others(&mut self, owner: &str, label: u32) -> bool {
        let Some(users) = self.shared.get_mut(&label) else {
            return false;
        };
        users.remove(owner);
        let Some(next) = users.first().cloned() else {
            self.shared.remove(&label);
            return false;
        };
        if let Some(entry) = self.entries.get_mut(&label) {
            entry.protocol = next;
        }
        true
    }

    /// Adds the configured route for a label, unless somebody else has the label.
    fn add_configured(&mut self, label: u32) {
        let Some(hops) = self.configured.get(&label) else {
            return;
        };
        if self
            .entries
            .get(&label)
            .is_none_or(|e| e.protocol == CONFIG)
        {
            let entry = LabelEntry {
                label,
                protocol: CONFIG.into(),
                purpose: "configured".into(),
                hops: Some(hops.clone()),
            };
            self.entries.insert(label, entry);
        }
    }
}

#[derive(Clone, Default)]
pub struct LabelTable {
    labels: Arc<StdMutex<Labels>>,
    changes: watch::Sender<()>,
    pub paths: LabelPaths,
}

impl LabelTable {
    fn lock(&self) -> MutexGuard<'_, Labels> {
        self.labels.lock().expect("label table lock poisoned")
    }

    /// Applies the configuration file's `mpls` block.
    pub fn configure(
        &self,
        range: RangeInclusive<u32>,
        interfaces: Vec<String>,
        routes: Vec<MplsRoute>,
    ) {
        let mut labels = self.lock();
        if labels.range != range {
            labels.next = *range.start();
            labels.range = range;
        }
        labels.configured = routes.into_iter().map(|r| (r.label, r.hops)).collect();
        let ours = labels.entries.values().filter(|e| e.protocol == CONFIG);
        for label in ours.map(|e| e.label).collect::<Vec<_>>() {
            labels.remove(label);
        }
        for label in labels.configured.keys().copied().collect::<Vec<_>>() {
            labels.add_configured(label);
            if let Some(user) = labels.entries.get(&label).filter(|e| e.protocol != CONFIG) {
                let protocol = &user.protocol;
                warn!(label, %protocol, "this label is in use; its route has to wait until the protocol releases it, such as after `irisctl restart {protocol}`");
            }
        }
        drop(labels);
        self.accept_on(CONFIG, interfaces);
    }

    /// Accepts labeled packets on the interfaces that match these patterns.
    pub fn accept_on(&self, owner: &str, interfaces: Vec<String>) {
        if interfaces.is_empty() {
            self.lock().interfaces.remove(owner);
        } else {
            self.lock().interfaces.insert(owner.into(), interfaces);
        }
        self.changes.send_replace(());
    }

    /// Whether labeled packets may come in through an interface
    pub fn accepts(&self, interface: &str) -> bool {
        let labels = self.lock();
        let mut patterns = labels.interfaces.values().flatten();
        patterns.any(|p| interface_matches(p, interface))
    }

    /// The label for `purpose`, always the same until it is released. `None` if there are no more.
    pub fn assign(&self, owner: &str, purpose: &str) -> Option<u32> {
        let mut labels = self.lock();
        let key = (owner.to_string(), purpose.to_string());
        if let Some(label) = labels.assigned.get(&key) {
            return Some(*label);
        }
        let (first, last) = (*labels.range.start(), *labels.range.end());
        let from = labels.next.clamp(first, last);
        let free = |l: &u32| !labels.entries.contains_key(l) && !labels.configured.contains_key(l);
        let Some(label) = (from..=last).chain(first..from).find(free) else {
            warn!(owner, "no free MPLS labels");
            return None;
        };
        labels.next = if label == last { first } else { label + 1 };
        labels.assigned.insert(key.clone(), label);
        labels.assigned_for.insert(label, key);
        let entry = LabelEntry {
            label,
            protocol: owner.into(),
            purpose: purpose.into(),
            hops: None,
        };
        labels.entries.insert(label, entry);
        Some(label)
    }

    /// Says where packets with `label` go. Returns false if the label is somebody else's.
    pub fn set(&self, owner: &str, label: u32, purpose: &str, hops: Option<Vec<Nexthop>>) -> bool {
        let entry = LabelEntry {
            label,
            protocol: owner.into(),
            purpose: purpose.into(),
            hops: hops.filter(|h| h.iter().all(|h| h.segments.is_empty())),
        };
        let mut labels = self.lock();
        if labels
            .entries
            .get(&label)
            .is_some_and(|e| e.protocol == owner)
        {
            labels.adopted.remove(&label);
        }
        match labels.entries.get(&label) {
            Some(old) if old.protocol != owner => return false,
            Some(old) if *old == entry => return true,
            _ => {}
        }
        labels.entries.insert(label, entry);
        drop(labels);
        self.changes.send_replace(());
        true
    }

    /// Like [`Self::set`], for a label that others may use for the same `purpose`.
    pub fn share(&self, owner: &str, label: u32, purpose: &str, hops: Vec<Nexthop>) -> bool {
        let mut labels = self.lock();
        let is_shared = labels.shared.contains_key(&label) || labels.adopted.contains(&label);
        let old = labels.entries.get(&label);
        if old.is_some_and(|old| old.purpose != purpose || !is_shared) {
            return false;
        }
        let protocol = old.map_or(owner, |old| &old.protocol).to_string();
        labels.shared.entry(label).or_default().insert(owner.into());
        drop(labels);
        self.set(&protocol, label, purpose, Some(hops))
    }

    pub fn release(&self, owner: &str, label: u32) {
        let mut labels = self.lock();
        if labels.leave_to_others(owner, label) {
            return;
        }
        if labels
            .entries
            .get(&label)
            .is_some_and(|e| e.protocol == owner)
        {
            labels.remove(label);
            drop(labels);
            self.changes.send_replace(());
        }
    }

    /// Forgets everything of a protocol that has ended.
    pub fn release_all(&self, owner: &str) {
        self.paths.release_all(owner);
        let mut labels = self.lock();
        for label in labels.shared.keys().copied().collect::<Vec<_>>() {
            let is_last = labels.shared[&label].iter().all(|user| user == owner);
            if !is_last {
                labels.leave_to_others(owner, label);
            }
        }
        let theirs = labels.entries.values().filter(|e| e.protocol == owner);
        let theirs: Vec<u32> = theirs.map(|e| e.label).collect();
        for label in &theirs {
            labels.remove(*label);
        }
        let accepted = labels.interfaces.remove(owner).is_some();
        let changed = accepted || !theirs.is_empty();
        drop(labels);
        if changed {
            self.changes.send_replace(());
        }
    }

    /// Takes over the labels of the process before this one, so that they go on to mean the same.
    pub fn adopt(&self, entries: Vec<LabelEntry>) {
        let mut labels = self.lock();
        for entry in entries.into_iter().filter(|e| e.protocol != CONFIG) {
            let key = (entry.protocol.clone(), entry.purpose.clone());
            if entry.hops.is_none() || labels.assigned.contains_key(&key) {
                continue;
            }
            labels.assigned.insert(key.clone(), entry.label);
            labels.assigned_for.insert(entry.label, key);
            labels.adopted.insert(entry.label);
            labels.entries.insert(entry.label, entry);
        }
    }

    /// Whether the way that a label leads is still the one from before the restart.
    pub fn is_adopted(&self, label: u32) -> bool {
        self.lock().adopted.contains(&label)
    }

    /// Removes the labels from before the restart that nobody has confirmed.
    fn forget_adopted(&self) {
        let mut labels = self.lock();
        for label in std::mem::take(&mut labels.adopted) {
            labels.remove(label);
        }
        drop(labels);
        self.changes.send_replace(());
    }

    pub fn subscribe(&self) -> watch::Receiver<()> {
        self.changes.subscribe()
    }

    pub fn list(&self) -> Vec<LabelEntry> {
        self.lock().entries.values().cloned().collect()
    }

    /// Keeps the kernel's label routes like this table until `cancel`, then removes them, unless
    /// another process takes over.
    pub(crate) async fn sync(
        self,
        kernel: Arc<dyn KernelBackend>,
        restart: GracefulRestart,
        cancel: CancellationToken,
    ) {
        let mut recovering = restart.is_recovering();
        let mut changes = self.changes.subscribe();
        let mut check = tokio::time::interval(CHECK_EVERY);
        // Nothing is touched for as long as nobody uses labels.
        let mut used = false;
        let mut problem = String::new();
        let mut state = Installed::default();
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                () = restart.recovered(), if recovering => {
                    recovering = false;
                    // The protocols use the end of the recovery to confirm their labels.
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    self.forget_adopted();
                }
                _ = check.tick() => {}
                _ = changes.changed() => {
                    // Usually, there are more to come.
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    changes.mark_unchanged();
                }
            }
            used |= {
                let labels = self.lock();
                !labels.entries.is_empty() || !labels.interfaces.is_empty()
            };
            if !used {
                continue;
            }
            let now = match self.sync_once(kernel.as_ref(), &mut state).await {
                Ok(()) => String::new(),
                Err(e) => e.to_string(),
            };
            if now != problem && !now.is_empty() {
                warn!(error = %now, "cannot install MPLS label routes (will retry)");
            } else if now != problem {
                info!("MPLS label routes are installed");
            }
            problem = now;
        }
        if restart.is_leaving() {
            return;
        }
        if used && let Ok(routes) = kernel.list_mpls_routes().await {
            state.labels.extend(routes.iter().map(|r| r.label));
        }
        for label in state.labels {
            if let Err(e) = kernel.delete_mpls_route(label).await {
                debug!(label, error = %e, "cannot remove a label route");
            }
        }
    }

    async fn sync_once(
        &self,
        kernel: &dyn KernelBackend,
        state: &mut Installed,
    ) -> Result<(), SysError> {
        let (highest, patterns, mut wanted) = {
            let labels = self.lock();
            let highest = labels.entries.keys().next_back().copied().unwrap_or(0);
            let patterns: Vec<String> = labels.interfaces.values().flatten().cloned().collect();
            let wanted: BTreeMap<u32, Vec<Nexthop>> = labels
                .entries
                .values()
                .filter_map(|e| Some((e.label, e.hops.clone()?)))
                .map(|(label, mut hops)| {
                    if state.one_hop_only {
                        hops.truncate(1);
                    }
                    (label, hops)
                })
                .collect();
            (highest.max(*labels.range.end()), patterns, wanted)
        };
        let interfaces = kernel.list_interfaces().await?;
        let accept: Vec<String> = interfaces
            .into_iter()
            .filter(|i| patterns.iter().any(|p| interface_matches(p, &i.name)))
            .map(|i| i.name)
            .collect();
        kernel.enable_mpls(highest + 1, &accept).await?;

        let installed = kernel.list_mpls_routes().await?;
        state.labels.extend(installed.iter().map(|r| r.label));
        let old = state.labels.iter().copied();
        for label in old.filter(|l| !wanted.contains_key(l)).collect::<Vec<_>>() {
            // It may be gone already, along with its interface.
            if let Err(e) = kernel.delete_mpls_route(label).await {
                debug!(label, error = %e, "cannot remove a label route");
            }
            state.labels.remove(&label);
        }
        for route in installed {
            if wanted
                .get(&route.label)
                .is_some_and(|hops| same_way(hops, &route.hops))
            {
                wanted.remove(&route.label);
            }
        }
        let mut result = Ok(());
        let mut several = Vec::new();
        for (label, hops) in wanted {
            let route = MplsRoute { label, hops };
            state.labels.insert(label);
            if route.hops.len() > 1 {
                several.push(label);
            }
            if let Err(e) = kernel.replace_mpls_route(&route).await {
                result = Err(SysError::Netlink(format!("label {label}: {e}")));
            }
        }
        if !several.is_empty() && result.is_ok() {
            // Linux 6.19 accepts such routes, but drops the packets and does not list the hops.
            let now = kernel.list_mpls_routes().await?;
            if several
                .iter()
                .any(|l| now.iter().all(|r| r.label != *l || r.hops.len() < 2))
            {
                warn!(
                    "this kernel cannot spread labeled packets; using one next hop for each label"
                );
                state.one_hop_only = true;
                return Box::pin(self.sync_once(kernel, state)).await;
            }
        }
        result
    }
}

/// What Iris knows about the kernel's label routes.
#[derive(Default)]
struct Installed {
    /// The kernel's own list is not enough: routes whose hops are all gone cannot be read.
    labels: BTreeSet<u32>,
    one_hop_only: bool,
}

/// Whether the kernel's hops are the wanted ones. It fills in interfaces that were left open.
fn same_way(wanted: &[Nexthop], installed: &[Nexthop]) -> bool {
    wanted.len() == installed.len()
        && wanted.iter().zip(installed).all(|(w, i)| {
            w.gateway == i.gateway
                && w.labels == i.labels
                && w.weight == i.weight
                && (w.interface.is_none() || w.interface == i.interface)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_sys::memory::MemoryKernelBackend;

    #[tokio::test]
    async fn labels_are_assigned_installed_and_released() {
        let kernel = Arc::new(MemoryKernelBackend::new());
        let table = LabelTable::default();
        let cancel = CancellationToken::new();
        let task = tokio::spawn(table.clone().sync(
            kernel.clone(),
            GracefulRestart::default(),
            cancel.clone(),
        ));
        let installed = async || {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let routes = kernel.list_mpls_routes().await.unwrap();
            routes.iter().map(|r| r.label).collect::<Vec<_>>()
        };
        let local = |label| MplsRoute {
            label,
            hops: vec![],
        };
        table.configure(30..=31, vec![], vec![local(100), local(101)]);
        assert_eq!(table.assign("a", "x"), Some(30));
        assert_eq!(table.assign("b", "x"), Some(31));
        assert_eq!(table.assign("a", "x"), Some(30), "still the same");
        assert_eq!(table.assign("b", "y"), None, "all in use");
        assert_eq!(installed().await, [100, 101], "the others lead nowhere yet");

        let hop = Nexthop::via("10.0.0.1".parse().unwrap());
        assert!(table.set("a", 30, "x", Some(vec![hop.clone()])));
        assert!(!table.set("b", 30, "x", Some(vec![hop])));
        table.configure(30..=31, vec![], vec![local(101)]);
        assert_eq!(installed().await, [30, 101]);

        table.release_all("a");
        assert_eq!(installed().await, [101]);
        assert_eq!(table.assign("b", "y"), Some(30));
        cancel.cancel();
        task.await.unwrap();
        assert_eq!(installed().await, [0; 0]);
    }

    #[test]
    fn the_configuration_is_no_protocol() {
        let table = LabelTable::default();
        let label = table.assign("mpls", "x").unwrap();
        table.configure(24_000..=24_010, vec![], vec![]);
        let left: Vec<_> = table.list().iter().map(|e| e.label).collect();
        assert_eq!(left, [label]);
    }

    #[test]
    fn configured_routes_wait_for_their_label() {
        let table = LabelTable::default();
        let owners = || {
            let list = table.list().into_iter();
            list.map(|e| (e.label, e.protocol)).collect::<Vec<_>>()
        };
        let route = |label| MplsRoute {
            label,
            hops: vec![],
        };
        table.configure(30..=32, vec![], vec![]);
        assert_eq!(table.assign("a", "x"), Some(30));
        table.configure(30..=32, vec![], vec![route(30), route(31)]);
        assert_eq!(owners(), [(30, "a".into()), (31, CONFIG.into())]);
        assert_eq!(table.assign("b", "x"), Some(32));
        table.release_all("a");
        assert_eq!(table.assign("a", "x"), None, "reserved for the route");
        let ours = |label| (label, CONFIG.to_string());
        assert_eq!(owners(), [ours(30), ours(31), (32, "b".into())]);
        table.configure(30..=32, vec![], vec![]);
        assert_eq!(table.assign("a", "x"), Some(30));
    }

    #[tokio::test]
    async fn labels_survive_a_restart() {
        let hop = Nexthop::via("10.0.0.1".parse().unwrap());
        let old = LabelTable::default();
        for purpose in ["x", "y", "z"] {
            let label = old.assign("ldp", purpose).unwrap();
            old.set("ldp", label, purpose, Some(vec![hop.clone()]));
        }
        let table = LabelTable::default();
        table.adopt(old.list());
        let restart = GracefulRestart::default();
        let hold = restart.begin_recovery();
        let kernel = Arc::new(MemoryKernelBackend::new());
        let cancel = CancellationToken::new();
        let task = tokio::spawn(table.clone().sync(kernel.clone(), restart, cancel.clone()));
        let label = table.assign("ldp", "y").unwrap();
        assert!(old.list()[1].label == label && table.is_adopted(label));
        assert!(table.set("ldp", label, "y", Some(vec![hop])));
        let count = async |ms| {
            tokio::time::sleep(Duration::from_millis(ms)).await;
            kernel.list_mpls_routes().await.unwrap().len()
        };
        assert_eq!(count(100).await, 3);
        drop(hold);
        assert_eq!(count(1200).await, 1);
        cancel.cancel();
        task.await.unwrap();
    }

    #[test]
    fn a_shared_label_goes_with_its_last_user() {
        let table = LabelTable::default();
        let hop = |ip: &str| vec![Nexthop::via(ip.parse().unwrap())];
        assert!(table.share("a", 16_001, "x", hop("10.0.0.1")));
        assert!(table.share("b", 16_001, "x", hop("10.0.0.2")));
        assert!(!table.share("b", 16_001, "y", hop("10.0.0.2")));
        assert!(!table.set("c", 16_001, "x", None));
        assert_eq!(table.list()[0].hops, Some(hop("10.0.0.2")));
        table.release("a", 16_001);
        assert_eq!(table.list()[0].protocol, "b");
        assert!(table.share("a", 16_001, "x", hop("10.0.0.1")));
        table.release_all("b");
        assert_eq!(table.list()[0].protocol, "a");
        table.release_all("a");
        assert_eq!(table.list(), []);
    }

    #[test]
    fn a_released_label_is_no_longer_assigned() {
        let table = LabelTable::default();
        table.configure(30..=31, vec![], vec![]);
        let label = table.assign("a", "x").unwrap();
        // The purpose may change in the meantime.
        table.set("a", label, "withdrawn", None);
        assert_eq!(table.assign("a", "x"), Some(label));
        table.release("a", label);
        assert_eq!(table.list(), []);
        assert_eq!(table.assign("a", "x"), Some(31));
        assert_eq!(table.assign("a", "y"), Some(label));
    }
}
