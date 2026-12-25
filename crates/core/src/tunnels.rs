//! Tunnels that a path computation server watches and controls (RFC 8231, RFC 8281). The
//! protocol that has them says what they are like, and the one that talks to servers passes on
//! what those want.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};

use tokio::sync::watch;

use crate::{Constraints, PathStep};

/// What a tunnel is like
#[derive(Debug, Clone, PartialEq)]
pub struct TunnelState {
    pub from: IpAddr,
    pub to: IpAddr,
    /// Its number, and that of the LSP that it uses: 0 if there is none
    pub number: (u16, u16),
    pub is_up: bool,
    /// Why it is not up
    pub problem: Option<String>,
    pub wanted: Constraints,
    /// Who may drive it out: those with a lower number
    pub hold: u8,
    pub path: Vec<PathStep>,
    /// Whether a server should control it
    pub is_delegated: bool,
}

/// What a server wants a tunnel to be like
#[derive(Debug, Clone, PartialEq)]
pub struct TunnelOrder {
    pub to: IpAddr,
    /// Without any, there must not be an LSP.
    pub path: Vec<PathStep>,
    pub wanted: Constraints,
    pub hold: u8,
}

/// The protocol that has a tunnel, and the name of the tunnel
pub type TunnelName = (String, String);

/// What servers want from one protocol, by the names of the tunnels
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TunnelOrders {
    pub changed: BTreeMap<String, TunnelOrder>,
    /// Tunnels that are not in the configuration
    pub created: BTreeMap<String, TunnelOrder>,
}

#[derive(Default)]
struct Inner {
    states: BTreeMap<String, BTreeMap<String, TunnelState>>,
    /// By the protocol that talks to servers
    changed: BTreeMap<String, BTreeMap<TunnelName, TunnelOrder>>,
    created: BTreeMap<String, BTreeMap<String, TunnelOrder>>,
}

#[derive(Clone, Default)]
pub struct TunnelTable {
    inner: Arc<StdMutex<Inner>>,
    states: watch::Sender<()>,
    orders: watch::Sender<()>,
}

impl TunnelTable {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().expect("tunnel lock poisoned")
    }

    /// Makes these the only tunnels of a protocol.
    pub fn publish(&self, protocol: &str, all: BTreeMap<String, TunnelState>) {
        let mut inner = self.lock();
        if inner.states.get(protocol) != Some(&all) {
            inner.states.insert(protocol.into(), all);
            drop(inner);
            self.states.send_replace(());
        }
    }

    pub fn states(&self) -> BTreeMap<TunnelName, TunnelState> {
        let inner = self.lock();
        let all = inner.states.iter().flat_map(|(protocol, all)| {
            let name = move |name: &String| (protocol.clone(), name.clone());
            all.iter().map(move |(n, state)| (name(n), state.clone()))
        });
        all.collect()
    }

    pub fn subscribe(&self) -> watch::Receiver<()> {
        self.states.subscribe()
    }

    /// Makes these the only orders from the servers of a protocol.
    pub fn order(
        &self,
        protocol: &str,
        changed: BTreeMap<TunnelName, TunnelOrder>,
        created: BTreeMap<String, TunnelOrder>,
    ) {
        let mut inner = self.lock();
        let is_known = inner.changed.get(protocol).is_none_or(BTreeMap::is_empty)
            && changed.is_empty()
            || inner.changed.get(protocol) == Some(&changed);
        let is_same = inner.created.get(protocol).is_none_or(BTreeMap::is_empty)
            && created.is_empty()
            || inner.created.get(protocol) == Some(&created);
        if is_known && is_same {
            return;
        }
        inner.changed.insert(protocol.into(), changed);
        inner.created.insert(protocol.into(), created);
        drop(inner);
        self.orders.send_replace(());
    }

    /// What servers want from a protocol. New tunnels are for the first one that has any.
    pub fn orders(&self, protocol: &str) -> TunnelOrders {
        let inner = self.lock();
        let all = inner.changed.values().flatten();
        let own = all.filter(|((owner, _), _)| owner == protocol);
        let own = own.map(|((_, name), order)| (name.clone(), order.clone()));
        let is_first = inner.states.keys().next().is_some_and(|p| p == protocol);
        let created = inner.created.values().flatten().filter(|_| is_first);
        TunnelOrders {
            changed: own.collect(),
            created: created
                .map(|(n, order)| (n.clone(), order.clone()))
                .collect(),
        }
    }

    pub fn subscribe_orders(&self) -> watch::Receiver<()> {
        self.orders.subscribe()
    }

    pub fn release(&self, protocol: &str) {
        if self.lock().states.remove(protocol).is_some() {
            self.states.send_replace(());
            // Another one may get the new tunnels now.
            self.orders.send_replace(());
        }
        self.order(protocol, BTreeMap::new(), BTreeMap::new());
    }
}
