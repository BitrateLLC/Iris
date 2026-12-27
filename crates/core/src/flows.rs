//! The flow specifications (RFC 8955) that this router knows: those from the configuration and
//! those of BGP neighbors.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};

use iris_rib::best_path::compare_best_path;
use iris_types::{FlowActions, FlowRule, RouteEntry};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

struct Candidate {
    /// Its prefix means nothing.
    route: RouteEntry,
    /// Whether the neighbor may ask for this (RFC 8955 6).
    is_feasible: bool,
}

/// A rule, for people to read
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowEntry {
    /// Who said so
    pub protocol: String,
    pub rule: String,
    pub actions: String,
    /// It is the best one of those for the same packets.
    pub is_best: bool,
    pub is_feasible: bool,
}

/// What a route to a rule wants to happen
pub fn flow_actions(route: &RouteEntry) -> FlowActions {
    FlowActions::from_communities(&route.attrs.ext_communities())
}

#[derive(Clone, Default)]
pub struct FlowTable {
    /// In the order in which they are applied, for each rule the best one first
    rules: Arc<StdMutex<BTreeMap<FlowRule, Vec<Candidate>>>>,
    changes: watch::Sender<()>,
    /// Protocols whose rules may send packets to any router (RFC 10085 2.1)
    trusted: Arc<StdMutex<BTreeSet<String>>>,
}

/// See [`FlowTable::best`].
pub type Best = (FlowRule, RouteEntry);

impl FlowTable {
    pub fn set_trusted(&self, protocol: &str, is_trusted: bool) {
        let mut trusted = self.trusted.lock().expect("flow lock poisoned");
        if is_trusted {
            trusted.insert(protocol.into());
        } else {
            trusted.remove(protocol);
        }
    }

    pub fn is_trusted(&self, protocol: &str) -> bool {
        self.trusted
            .lock()
            .expect("flow lock poisoned")
            .contains(protocol)
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<FlowRule, Vec<Candidate>>> {
        self.rules.lock().expect("flow lock poisoned")
    }

    /// Adds a rule or replaces what the same protocol said about it.
    pub fn update(&self, rule: FlowRule, route: RouteEntry, is_feasible: bool) {
        let mut rules = self.lock();
        let list = rules.entry(rule).or_default();
        list.retain(|c| c.route.source != route.source);
        list.push(Candidate { route, is_feasible });
        list.sort_by(|a, b| {
            let feasible = b.is_feasible.cmp(&a.is_feasible);
            feasible.then_with(|| compare_best_path(&a.route, &b.route))
        });
        drop(rules);
        self.changes.send_replace(());
    }

    fn retain(
        &self,
        rules: &mut BTreeMap<FlowRule, Vec<Candidate>>,
        rule: Option<&FlowRule>,
        protocol: &str,
    ) {
        let mut changed = false;
        let mut remove = |list: &mut Vec<Candidate>| {
            let len = list.len();
            list.retain(|c| c.route.source.proto_name != protocol);
            changed |= list.len() != len;
            !list.is_empty()
        };
        if let Some(rule) = rule {
            if let Some(list) = rules.get_mut(rule)
                && !remove(list)
            {
                rules.remove(rule);
            }
        } else {
            rules.retain(|_, list| remove(list));
        }
        if changed {
            self.changes.send_replace(());
        }
    }

    pub fn is_feasible(&self, rule: &FlowRule, protocol: &str) -> bool {
        let rules = self.lock();
        let mut list = rules.get(rule).into_iter().flatten();
        list.any(|c| c.is_feasible && c.route.source.proto_name == protocol)
    }

    /// Changes whether a rule may be used.
    pub fn set_feasible(&self, rule: &FlowRule, protocol: &str, is_feasible: bool) {
        let route = {
            let rules = self.lock();
            let list = rules.get(rule).into_iter().flatten();
            let mut changed = list.filter(|c| c.is_feasible != is_feasible);
            changed
                .find(|c| c.route.source.proto_name == protocol)
                .map(|c| c.route.clone())
        };
        if let Some(route) = route {
            self.update(rule.clone(), route, is_feasible);
        }
    }

    pub fn withdraw(&self, rule: &FlowRule, protocol: &str) {
        self.retain(&mut self.lock(), Some(rule), protocol);
    }

    /// Forgets what a protocol has said.
    pub fn release_all(&self, protocol: &str) {
        self.retain(&mut self.lock(), None, protocol);
    }

    pub fn subscribe(&self) -> watch::Receiver<()> {
        self.changes.subscribe()
    }

    /// The rules to apply and to tell others, in their order.
    pub fn best(&self) -> Vec<(FlowRule, RouteEntry)> {
        let rules = self.lock();
        let best = rules.iter().filter_map(|(rule, list)| {
            let first = list.first().filter(|c| c.is_feasible)?;
            Some((rule.clone(), first.route.clone()))
        });
        best.collect()
    }

    pub fn list(&self) -> Vec<FlowEntry> {
        let rules = self.lock();
        let entries = rules.iter().flat_map(|(rule, list)| {
            list.iter().enumerate().map(|(i, c)| FlowEntry {
                protocol: c.route.source.proto_name.to_string(),
                rule: rule.to_string(),
                actions: flow_actions(&c.route).to_string(),
                is_best: i == 0 && c.is_feasible,
                is_feasible: c.is_feasible,
            })
        });
        entries.collect()
    }
}
