//! Labels for routes into VPNs that this router passes on with itself as the next hop
//! (RFC 4364 10 b): packets come with one of them, and go on with the label that the route had.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, Weak};
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::TableRegistry;
use crate::labels::LabelTable;
use crate::next_hops::NextHops;

/// No protocol can have such a name.
const OWNER: &str = "(vpn)";
/// Neighbors may use a label for a while after nobody has it any more.
const IDLE: Duration = Duration::from_secs(300);
const CHECK_EVERY: Duration = Duration::from_secs(30);

/// The router that a route leads to, and the labels that it wants to see
type Target = (IpAddr, Vec<u32>);

struct Entry {
    label: u32,
    lease: Weak<Lease>,
    idle_since: Option<Instant>,
}

/// The right to use a label, which stays the same until the last one is gone
pub struct Lease {
    pub label: u32,
    target: Target,
    switch: LabelSwitch,
}

impl std::fmt::Debug for Lease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Lease({})", self.label)
    }
}

impl PartialEq for Lease {
    fn eq(&self, other: &Self) -> bool {
        self.label == other.label
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(entry) = self.switch.lock().get_mut(&self.target)
            && entry.lease.strong_count() == 0
        {
            entry.idle_since = Some(Instant::now());
        }
    }
}

#[derive(Clone, Default)]
pub struct LabelSwitch {
    labels: LabelTable,
    entries: Arc<StdMutex<BTreeMap<Target, Entry>>>,
    changes: watch::Sender<()>,
}

fn purpose((router, labels): &Target) -> String {
    let labels: Vec<_> = labels.iter().map(u32::to_string).collect();
    format!("label {} of {router}", labels.join("/"))
}

impl LabelSwitch {
    pub(crate) fn new(labels: &LabelTable) -> Self {
        Self {
            labels: labels.clone(),
            ..Self::default()
        }
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<Target, Entry>> {
        self.entries.lock().expect("label switch lock poisoned")
    }

    /// The label for packets that go on to `router` with `labels`. `None` if there are no more.
    pub fn lease(&self, router: IpAddr, labels: &[u32]) -> Option<Arc<Lease>> {
        let target = (router, labels.to_vec());
        let mut entries = self.lock();
        if let Some(lease) = entries.get(&target).and_then(|e| e.lease.upgrade()) {
            return Some(lease);
        }
        let label = match entries.get(&target) {
            Some(known) => known.label,
            None => self.labels.assign(OWNER, &purpose(&target))?,
        };
        let lease = Arc::new(Lease {
            label,
            target: target.clone(),
            switch: self.clone(),
        });
        let entry = Entry {
            label,
            lease: Arc::downgrade(&lease),
            idle_since: None,
        };
        entries.insert(target, entry);
        drop(entries);
        self.changes.send_replace(());
        Some(lease)
    }

    fn forget_idle(&self) {
        let is_over = |e: &Entry| e.idle_since.is_some_and(|since| since.elapsed() >= IDLE);
        let over: Vec<_> = self.lock().extract_if(.., |_, e| is_over(e)).collect();
        for (_, entry) in over {
            self.labels.release(OWNER, entry.label);
        }
    }

    /// Keeps the ways of the labels up to date until `cancel`.
    pub(crate) async fn run(self, tables: TableRegistry, cancel: CancellationToken) {
        let mut changes = self.changes.subscribe();
        if self.lock().is_empty() {
            // Most routers never need this.
            tokio::select! {
                () = cancel.cancelled() => return,
                _ = changes.changed() => {}
            }
        }
        let mut next_hops = NextHops::of_main(&tables).await;
        let mut check = tokio::time::interval(CHECK_EVERY);
        loop {
            let targets: Vec<(Target, u32)> = {
                let entries = self.lock();
                let all = entries.iter().map(|(t, e)| (t.clone(), e.label));
                all.collect()
            };
            next_hops.retain(|router| targets.iter().any(|((r, _), _)| *r == router));
            for (target, label) in targets {
                let way = next_hops.way(target.0).await;
                let hops = way.filter(|way| way.is_tunnel).map(|mut way| {
                    for hop in &mut way.hops {
                        hop.labels.extend(&target.1);
                        // The kernel does not take this for labels.
                        hop.onlink = false;
                    }
                    way.hops
                });
                // After a restart, the old way is good until there is a new one.
                if hops.is_some() || !self.labels.is_adopted(label) {
                    self.labels.set(OWNER, label, &purpose(&target), hops);
                }
            }
            tokio::select! {
                () = cancel.cancelled() => return,
                _ = check.tick() => self.forget_idle(),
                _ = changes.changed() => {
                    // Usually, there are more to come.
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    changes.mark_unchanged();
                }
                () = next_hops.changed() => {
                    next_hops.refresh().await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_label_stays_while_somebody_has_it() {
        let labels = LabelTable::default();
        let switch = LabelSwitch::new(&labels);
        let router = "10.0.0.1".parse().unwrap();
        let first = switch.lease(router, &[100]).unwrap();
        let same = switch.lease(router, &[100]).unwrap();
        let other = switch.lease(router, &[101]).unwrap();
        assert!(first == same && first != other);
        let label = first.label;
        drop(first);
        assert!(switch.lock()[&(router, vec![100])].idle_since.is_none());
        drop(same);
        assert!(switch.lock()[&(router, vec![100])].idle_since.is_some());
        // It may still be on its way, so that the same one comes back.
        assert_eq!(switch.lease(router, &[100]).unwrap().label, label);
        switch.forget_idle();
        assert_eq!(labels.list().len(), 2);
    }
}
