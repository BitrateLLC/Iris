//! The routes into virtual networks that this router knows: its own ones and those of BGP
//! neighbors. They are not used by themselves: `l3vpn` and `evpn` take what is for them.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};

use ipnet::Ipv4Net;
use iris_rib::best_path::compare_best_path;
use iris_types::{
    ExtAttrKey, ExtAttrValue, ExtCommunity, NetAddr, OverlayFamily, OverlayInfo, OverlayKey,
    RouteAttrs, RouteDest, RouteEntry, RouteSource, RouteSourceId, format_ext_community,
};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

/// So that the own routes count more than the same from elsewhere
const OWN_PREFERENCE: u16 = 200;

/// Says that a route leads through VXLAN (RFC 9012 4.1).
pub const VXLAN: u64 = 0x030c_0000_0000_0008;

/// How many changes are remembered. Who has missed more looks at everything.
const LOG_LEN: usize = 100_000;

/// A way to what an [`OverlayKey`] stands for
#[derive(Debug, Clone, PartialEq)]
pub struct OverlayRoute {
    /// Its prefix and destination mean nothing.
    pub route: RouteEntry,
    pub info: OverlayInfo,
    /// Attributes that BGP does not understand itself, by their type
    pub attributes: Vec<(u8, Vec<u8>)>,
}

/// Whether a community is a route target (RFC 4360 4)
pub fn is_route_target(community: u64) -> bool {
    // The last one is for the routers on a shared link (RFC 7432 7.6).
    matches!(community >> 48, 0x0002 | 0x0102 | 0x0202 | 0x0602)
}

impl OverlayRoute {
    /// `None`: this router
    pub fn next_hop(&self) -> Option<IpAddr> {
        match self.route.attrs.ext_attrs.get(&ExtAttrKey::BgpNextHop) {
            Some(ExtAttrValue::Ip(ip)) => Some(*ip),
            Some(ExtAttrValue::Ipv4(ip)) => Some((*ip).into()),
            _ => None,
        }
    }

    pub fn communities(&self) -> impl Iterator<Item = u64> {
        let all = self.route.attrs.ext_communities().into_iter();
        all.filter_map(|c| match c {
            ExtCommunity::Plain(c) => Some(c),
            ExtCommunity::Ipv6(_) => None,
        })
    }

    pub fn targets(&self) -> impl Iterator<Item = u64> {
        self.communities().filter(|c| is_route_target(*c))
    }

    /// One of this router
    pub fn own(protocol: &str, next_hop: IpAddr, communities: &[u64], info: OverlayInfo) -> Self {
        let mut attrs = RouteAttrs::new(OWN_PREFERENCE, RouteSource::Static, RouteDest::Blackhole);
        let next_hop = ExtAttrValue::Ip(next_hop);
        attrs.ext_attrs.insert(ExtAttrKey::BgpNextHop, next_hop);
        attrs.set_ext_communities(communities.iter().map(|c| ExtCommunity::Plain(*c)));
        let none = NetAddr::V4(Ipv4Net::default());
        let source = RouteSourceId::new(protocol, 0);
        Self {
            route: RouteEntry::new(none, source, Arc::new(attrs)),
            info,
            attributes: Vec::new(),
        }
    }

    /// Whether it leads through VXLAN (RFC 8365 5.1.3), which routes that say nothing do here
    pub fn is_vxlan(&self) -> bool {
        let mut tunnels = self.communities().filter(|c| c >> 48 == 0x030c).peekable();
        tunnels.peek().is_none() || tunnels.any(|c| c == VXLAN)
    }

    /// Whether it leads through MPLS, as routes that say nothing do (RFC 8365 5.1.3)
    pub fn is_mpls(&self) -> bool {
        const MPLS: u64 = 0x030c_0000_0000_000a;
        let mut tunnels = self.communities().filter(|c| c >> 48 == 0x030c).peekable();
        tunnels.peek().is_none() || tunnels.any(|c| c == MPLS)
    }

    /// Where packets for its VRF go inside of the tunnel (RFC 9135 8.1)
    pub fn router_mac(&self) -> Option<[u8; 6]> {
        let [_, _, mac @ ..] = self
            .communities()
            .find(|c| c >> 48 == 0x0603)?
            .to_be_bytes();
        Some(mac)
    }

    /// How often a MAC address has moved (RFC 7432 7.7), and whether it must not
    pub fn mobility(&self) -> (bool, u32) {
        let mut all = self.communities().filter(|c| c >> 48 == 0x0600);
        all.next()
            .map_or((false, 0), |c| (c >> 40 & 1 == 1, c as u32))
    }

    pub fn attribute(&self, kind: u8) -> Option<&[u8]> {
        let (_, value) = self.attributes.iter().find(|(k, _)| *k == kind)?;
        Some(value)
    }
}

/// A route, for people to read
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverlayEntry {
    pub family: OverlayFamily,
    pub route: String,
    pub protocol: String,
    pub next_hop: Option<IpAddr>,
    pub labels: Vec<u32>,
    pub targets: Vec<String>,
    pub is_best: bool,
}

/// How other routers get into a VRF of this one through VXLAN
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VrfGateway {
    pub vni: u32,
    pub mac: [u8; 6],
    pub targets: BTreeSet<u64>,
}

#[derive(Default)]
struct Inner {
    /// For each key the best one first
    routes: BTreeMap<OverlayKey, Vec<Arc<OverlayRoute>>>,
    /// What has changed last. The end of it is `version`.
    log: VecDeque<OverlayKey>,
    version: u64,
    /// The route targets of virtual networks here, by protocol
    wanted: BTreeMap<String, BTreeSet<u64>>,
    /// By VRF
    gateways: BTreeMap<String, VrfGateway>,
}

impl Inner {
    fn changed(&mut self, key: OverlayKey) {
        if self.log.len() == LOG_LEN {
            self.log.pop_front();
        }
        self.log.push_back(key);
        self.version += 1;
    }

    fn is_wanted(&self, target: u64) -> bool {
        self.wanted.values().any(|all| all.contains(&target))
    }
}

/// The key that says that this router wants a route target. Sessions put the AS into it.
pub fn own_target(target: u64) -> OverlayKey {
    OverlayKey::RouteTarget {
        origin_as: 0,
        target,
        len: 96,
    }
}

#[derive(Clone, Default)]
pub struct OverlayTable {
    inner: Arc<StdMutex<Inner>>,
    changes: watch::Sender<()>,
}

/// The routes of a table that change
pub struct OverlayWatch {
    table: OverlayTable,
    changes: watch::Receiver<()>,
    seen: Option<u64>,
}

impl OverlayWatch {
    /// Waits for new changes since [`Self::take`].
    pub async fn changed(&mut self) {
        if self.changes.changed().await.is_err() {
            std::future::pending().await
        }
    }

    /// What may have changed; `None`: anything.
    pub fn take(&mut self) -> Option<BTreeSet<OverlayKey>> {
        self.changes.mark_unchanged();
        let inner = self.table.lock();
        let seen = self.seen.replace(inner.version)?;
        let new = usize::try_from(inner.version - seen).ok()?;
        let start = inner.log.len().checked_sub(new)?;
        Some(inner.log.range(start..).cloned().collect())
    }
}

/// The order of routes for the same thing: a MAC address is where it was seen last.
fn compare(a: &OverlayRoute, b: &OverlayRoute) -> std::cmp::Ordering {
    let moved = b.mobility().cmp(&a.mobility());
    moved.then_with(|| compare_best_path(&a.route, &b.route))
}

impl OverlayTable {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().expect("overlay lock poisoned")
    }

    /// Adds a route or replaces the one of the same protocol.
    pub fn update(&self, key: OverlayKey, route: OverlayRoute) {
        let mut inner = self.lock();
        let list = inner.routes.entry(key.clone()).or_default();
        if list.iter().any(|r| **r == route) {
            return;
        }
        list.retain(|r| r.route.source != route.route.source);
        list.push(Arc::new(route));
        list.sort_by(|a, b| compare(a, b));
        inner.changed(key);
        drop(inner);
        self.changes.send_replace(());
    }

    pub fn withdraw(&self, key: &OverlayKey, protocol: &str) {
        self.remove(|k| k == key, Some(key), protocol);
    }

    fn remove(&self, which: impl Fn(&OverlayKey) -> bool, one: Option<&OverlayKey>, from: &str) {
        let mut inner = self.lock();
        let is_theirs = |r: &Arc<OverlayRoute>| &*r.route.source.proto_name == from;
        let mut changed = Vec::new();
        if let Some(key) = one {
            let list = inner.routes.get(key).into_iter().flatten();
            changed.extend(list.filter(|r| is_theirs(r)).map(|_| key.clone()).next());
        } else {
            let all = inner.routes.iter().filter(|(key, _)| which(key));
            let theirs = all.filter(|(_, list)| list.iter().any(is_theirs));
            changed.extend(theirs.map(|(key, _)| key.clone()));
        }
        if changed.is_empty() {
            return;
        }
        for key in changed {
            if let Some(list) = inner.routes.get_mut(&key) {
                list.retain(|r| !is_theirs(r));
                if list.is_empty() {
                    inner.routes.remove(&key);
                }
            }
            inner.changed(key);
        }
        drop(inner);
        self.changes.send_replace(());
    }

    /// Forgets what a protocol has said about a family.
    pub fn release_family(&self, family: OverlayFamily, protocol: &str) {
        self.remove(|key| key.family() == family, None, protocol);
    }

    /// Forgets what a protocol has said.
    pub fn release_all(&self, protocol: &str) {
        self.remove(|_| true, None, protocol);
        self.set_wanted(protocol, BTreeSet::new());
    }

    /// Says what a virtual network of this router needs.
    pub fn set_wanted(&self, protocol: &str, targets: BTreeSet<u64>) {
        let mut inner = self.lock();
        let old = inner.wanted.remove(protocol).unwrap_or_default();
        let changed: Vec<u64> = old.symmetric_difference(&targets).copied().collect();
        if !targets.is_empty() {
            inner.wanted.insert(protocol.into(), targets);
        }
        if changed.is_empty() {
            return;
        }
        for target in changed {
            inner.changed(own_target(target));
        }
        drop(inner);
        self.changes.send_replace(());
    }

    pub fn set_gateway(&self, vrf: &str, gateway: Option<VrfGateway>) {
        let mut inner = self.lock();
        let old = match gateway.clone() {
            Some(new) => inner.gateways.insert(vrf.into(), new),
            None => inner.gateways.remove(vrf),
        };
        drop(inner);
        if old != gateway {
            self.changes.send_replace(());
        }
    }

    /// Whether a VXLAN network is only there to connect the parts of a VRF
    pub fn leads_to_vrf(&self, vni: u32) -> bool {
        self.lock().gateways.values().any(|g| g.vni == vni)
    }

    pub fn gateway(&self, vrf: &str) -> Option<VrfGateway> {
        self.lock().gateways.get(vrf).cloned()
    }

    /// Whether some virtual network here needs routes with this target
    pub fn is_wanted(&self, target: u64) -> bool {
        self.lock().is_wanted(target)
    }

    pub fn wanted(&self) -> BTreeSet<u64> {
        self.lock().wanted.values().flatten().copied().collect()
    }

    pub fn watch(&self) -> OverlayWatch {
        OverlayWatch {
            table: self.clone(),
            changes: self.changes.subscribe(),
            seen: None,
        }
    }

    /// All ways to everything that matches
    pub fn find(
        &self,
        which: impl Fn(&OverlayKey, &OverlayRoute) -> bool,
    ) -> Vec<(OverlayKey, Arc<OverlayRoute>)> {
        let inner = self.lock();
        let all = inner.routes.iter();
        let all = all.flat_map(|(key, list)| list.iter().map(move |route| (key, route)));
        let found = all.filter(|(key, route)| which(key, route));
        found.map(|(k, r)| (k.clone(), r.clone())).collect()
    }

    /// All ways, the best one first
    pub fn get(&self, key: &OverlayKey) -> Vec<Arc<OverlayRoute>> {
        self.lock().routes.get(key).cloned().unwrap_or_default()
    }

    pub fn keys(&self, which: impl Fn(&OverlayKey) -> bool) -> Vec<OverlayKey> {
        let inner = self.lock();
        inner.routes.keys().filter(|k| which(k)).cloned().collect()
    }

    /// How many routes a protocol has added, by family
    pub fn count(&self, protocol: &str) -> BTreeMap<OverlayFamily, usize> {
        let mut out = BTreeMap::new();
        for (key, list) in &self.lock().routes {
            let mut names = list.iter().map(|r| &*r.route.source.proto_name);
            if names.any(|name| name == protocol) {
                *out.entry(key.family()).or_default() += 1;
            }
        }
        out
    }

    pub fn list(&self) -> Vec<OverlayEntry> {
        let inner = self.lock();
        let entries = inner.routes.iter().flat_map(|(key, list)| {
            list.iter().enumerate().map(|(i, r)| OverlayEntry {
                family: key.family(),
                route: key.to_string(),
                protocol: r.route.source.proto_name.to_string(),
                next_hop: r.next_hop(),
                labels: r.info.labels.clone(),
                targets: r.targets().map(format_ext_community).collect(),
                is_best: i == 0,
            })
        });
        entries.collect()
    }
}
