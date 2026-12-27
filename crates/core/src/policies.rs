//! Paths with a purpose to other routers, SR policies above all (RFC 9256): BGP routes with their
//! color take them instead of the shortest path.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};

use iris_types::csid::Segment;
use iris_types::te::Groups;
use iris_types::{ExtCommunity, Nexthop, RouteAttrs, RouteDest, as_color};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

/// Which packets a policy is for, and where to
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PolicyKey {
    pub color: u32,
    /// The unspecified address: anywhere
    pub endpoint: IpAddr,
}

impl fmt::Display for PolicyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "color {} to {}", self.color, self.endpoint)
    }
}

/// Who says that there is a path, with the numbers of RFC 9256 2.3
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyOrigin {
    Pcep = 10,
    Bgp = 20,
    Config = 30,
}

/// What tells the paths of a policy apart (RFC 9256 2.6)
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CandidateId {
    pub origin: PolicyOrigin,
    /// An AS and a router in it
    pub originator: (u32, IpAddr),
    pub discriminator: u32,
}

/// Where to go one after the other
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Segments {
    Labels(Vec<u32>),
    Sids(Vec<Segment>),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SegmentList {
    pub weight: u32,
    pub segments: Segments,
}

/// What leads packets into a policy (RFC 9256 6)
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Binding {
    /// Any free label
    #[default]
    Any,
    Label(u32),
    /// An SRv6 segment of this router
    Sid(Ipv6Addr),
}

impl std::fmt::Display for Binding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Any => write!(f, "any"),
            Self::Label(label) => write!(f, "{label}"),
            Self::Sid(sid) => write!(f, "{sid}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SegmentKind {
    Labels,
    Sids,
}

/// What a path computation server should look for
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Computation {
    pub kind: SegmentKind,
    pub exclude: Groups,
    pub include_any: Groups,
    pub include_all: Groups,
}

/// One path that a policy could use
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Candidate {
    pub name: Option<String>,
    pub preference: u32,
    pub binding: Binding,
    /// Not without exactly that label or segment
    pub binding_only: bool,
    pub drop_if_invalid: bool,
    pub lists: Vec<SegmentList>,
    /// A path computation server finds the segments.
    pub computed: Option<Computation>,
}

impl Candidate {
    pub const DEFAULT_PREFERENCE: u32 = 100;
}

/// A policy that can be used
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActivePolicy {
    pub hops: Vec<Nexthop>,
    /// It has no valid path, and nobody must take another one.
    pub is_dropped: bool,
    pub metric: Option<u32>,
}

/// For people to read
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyEntry {
    pub key: PolicyKey,
    pub id: CandidateId,
    pub candidate: Candidate,
    pub binding: Option<Binding>,
    pub is_valid: bool,
    pub is_active: bool,
}

#[derive(Default)]
struct Inner {
    /// What protocols propose, by their names
    candidates: BTreeMap<PolicyKey, BTreeMap<(String, CandidateId), Candidate>>,
    /// By the protocol that has chosen them
    active: BTreeMap<PolicyKey, (String, Arc<ActivePolicy>)>,
    entries: BTreeMap<String, Vec<PolicyEntry>>,
    /// The segments from servers, by the protocol that has got them
    computed: BTreeMap<String, Found>,
}

type Found = BTreeMap<(PolicyKey, CandidateId), Vec<SegmentList>>;

#[derive(Clone, Default)]
pub struct PolicyTable {
    inner: Arc<StdMutex<Inner>>,
    proposals: watch::Sender<()>,
    changes: watch::Sender<()>,
    /// Of anything that people can see
    entries: watch::Sender<()>,
    was_used: Arc<AtomicBool>,
}

/// The colors of a route, the one that counts most first, with the endpoints that will do
fn colors(attrs: &RouteAttrs) -> Vec<(u32, u8)> {
    let mut colors: Vec<(u32, u8)> = attrs
        .ext_communities()
        .into_iter()
        .filter_map(|c| match c {
            ExtCommunity::Plain(c) => as_color(c).map(|(scope, color)| (color, scope)),
            ExtCommunity::Ipv6(_) => None,
        })
        .collect();
    colors.sort_unstable_by(|a, b| b.cmp(a));
    colors
}

impl PolicyTable {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().expect("policy lock poisoned")
    }

    /// Makes these the only candidates of a protocol.
    pub fn propose(&self, protocol: &str, all: BTreeMap<(PolicyKey, CandidateId), Candidate>) {
        let mut inner = self.lock();
        let theirs = |c: &BTreeMap<(String, CandidateId), Candidate>| {
            c.keys().any(|(owner, _)| owner == protocol)
        };
        if all.is_empty() && !inner.candidates.values().any(theirs) {
            return;
        }
        inner.candidates.retain(|_, candidates| {
            candidates.retain(|(owner, _), _| owner != protocol);
            !candidates.is_empty()
        });
        for ((key, id), candidate) in all {
            let candidates = inner.candidates.entry(key).or_default();
            candidates.insert((protocol.into(), id), candidate);
        }
        drop(inner);
        self.proposals.send_replace(());
    }

    /// Makes these the only segments that a protocol has got from servers.
    pub fn set_computed(&self, protocol: &str, all: Found) {
        let mut inner = self.lock();
        let old = inner.computed.insert(protocol.into(), all);
        if old.unwrap_or_default() != inner.computed[protocol] {
            drop(inner);
            self.proposals.send_replace(());
        }
    }

    /// The segments that servers have found for a path
    pub fn computed(&self, key: PolicyKey, id: &CandidateId) -> Option<Vec<SegmentList>> {
        let inner = self.lock();
        let mut all = inner.computed.values();
        all.find_map(|c| c.get(&(key, id.clone())).cloned())
    }

    pub fn proposals(&self) -> watch::Receiver<()> {
        self.proposals.subscribe()
    }

    pub fn candidates(&self) -> BTreeMap<PolicyKey, Vec<(CandidateId, Candidate)>> {
        let inner = self.lock();
        let all = inner.candidates.iter().map(|(key, candidates)| {
            let candidates = candidates
                .iter()
                .map(|((_, id), c)| (id.clone(), c.clone()));
            (*key, candidates.collect())
        });
        all.collect()
    }

    /// Makes these the only policies that a protocol has chosen.
    pub fn set_active(
        &self,
        protocol: &str,
        all: BTreeMap<PolicyKey, ActivePolicy>,
        entries: Vec<PolicyEntry>,
    ) {
        let mut inner = self.lock();
        let old = inner.entries.insert(protocol.into(), entries);
        if old.as_ref() != inner.entries.get(protocol) {
            self.entries.send_replace(());
        }
        let theirs = inner.active.iter().filter(|(_, (p, _))| p == protocol);
        let is_same = theirs.clone().count() == all.len()
            && theirs
                .zip(&all)
                .all(|((k1, (_, old)), (k2, new))| k1 == k2 && **old == *new);
        if is_same {
            return;
        }
        inner.active.retain(|_, (owner, _)| owner != protocol);
        for (key, policy) in all {
            inner
                .active
                .entry(key)
                .or_insert((protocol.into(), Arc::new(policy)));
        }
        drop(inner);
        self.was_used.store(true, Ordering::Relaxed);
        self.changes.send_replace(());
    }

    pub fn subscribe(&self) -> watch::Receiver<()> {
        self.changes.subscribe()
    }

    /// Tells when what [`Self::list`] returns has changed.
    pub fn subscribe_entries(&self) -> watch::Receiver<()> {
        self.entries.subscribe()
    }

    /// Whether there may be routes that take one
    pub fn was_used(&self) -> bool {
        self.was_used.load(Ordering::Relaxed)
    }

    pub fn list(&self) -> Vec<PolicyEntry> {
        self.lock().entries.values().flatten().cloned().collect()
    }

    /// The policy for a route with this next hop (RFC 9256 8.4, 8.8)
    pub fn steer(&self, attrs: &RouteAttrs, next_hop: IpAddr) -> Option<Arc<ActivePolicy>> {
        if !self.was_used() {
            return None;
        }
        let inner = self.lock();
        let get = |color: u32, endpoint: IpAddr| {
            let (_, policy) = inner.active.get(&PolicyKey { color, endpoint })?;
            Some(policy.clone())
        };
        let nowhere: [IpAddr; 2] = [[0; 4].into(), [0; 16].into()];
        colors(attrs).into_iter().find_map(|(color, how)| {
            let exact = get(color, next_hop);
            if exact.is_some() || !matches!(how, 1 | 2) {
                return exact;
            }
            // First those of the same address family
            let is_other = |ip: IpAddr| ip.is_ipv4() != next_hop.is_ipv4();
            let mut families = nowhere;
            families.sort_by_key(|ip| is_other(*ip));
            let any = families.into_iter().find_map(|ip| get(color, ip));
            if any.is_some() || how == 1 {
                return any;
            }
            let same = inner.active.iter().filter(|(key, _)| key.color == color);
            let (_, (_, policy)) = same.min_by_key(|(key, _)| is_other(key.endpoint))?;
            Some(policy.clone())
        })
    }

    pub fn release_all(&self, protocol: &str) {
        self.propose(protocol, BTreeMap::new());
        self.set_computed(protocol, BTreeMap::new());
        let had_entries = self.lock().entries.contains_key(protocol);
        if had_entries {
            self.set_active(protocol, BTreeMap::new(), Vec::new());
            self.lock().entries.remove(protocol);
            self.entries.send_replace(());
        }
    }
}

impl ActivePolicy {
    pub fn dest(&self) -> RouteDest {
        match self.is_dropped {
            true => RouteDest::Blackhole,
            false => RouteDest::Unicast(self.hops.clone().into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use iris_types::{RouteSource, color_community};

    use super::*;

    #[test]
    fn rfc9256_routes_choose_by_color() {
        let table = PolicyTable::default();
        let policy = |metric| ActivePolicy {
            hops: Vec::new(),
            is_dropped: false,
            metric: Some(metric),
        };
        let all = [
            (1, "10.0.0.1", 1),
            (2, "10.0.0.1", 2),
            (3, "0.0.0.0", 3),
            (3, "::", 4),
            (4, "10.0.0.7", 5),
        ];
        let all = all.map(|(color, endpoint, metric)| {
            let endpoint = endpoint.parse().unwrap();
            (PolicyKey { color, endpoint }, policy(metric))
        });
        table.set_active("p", all.into(), Vec::new());
        let steer = |colors: &[(u8, u32)], next_hop: &str| {
            let mut attrs = RouteAttrs::new(1, RouteSource::Bgp, RouteDest::Blackhole);
            let colors = colors.iter().map(|(how, c)| color_community(*how, *c));
            attrs.set_ext_communities(colors.map(ExtCommunity::Plain));
            let found = table.steer(&attrs, next_hop.parse().unwrap());
            found.map(|p| p.metric.unwrap())
        };
        assert_eq!(steer(&[], "10.0.0.1"), None);
        assert_eq!(steer(&[(0, 1)], "10.0.0.1"), Some(1));
        assert_eq!(steer(&[(0, 1)], "10.0.0.2"), None);
        // The highest color that has a policy
        assert_eq!(steer(&[(0, 1), (0, 9), (0, 2)], "10.0.0.1"), Some(2));
        // Policies for anywhere, and those for other routers
        assert_eq!(steer(&[(0, 3)], "10.0.0.1"), None);
        assert_eq!(steer(&[(1, 3)], "10.0.0.1"), Some(3));
        assert_eq!(steer(&[(1, 3)], "fc00::1"), Some(4));
        assert_eq!(steer(&[(1, 4)], "fc00::1"), None);
        assert_eq!(steer(&[(2, 4)], "fc00::1"), Some(5));
        assert_eq!(steer(&[(3, 4)], "fc00::1"), None);
        table.release_all("p");
        assert_eq!(steer(&[(0, 1)], "10.0.0.1"), None);
    }
}
