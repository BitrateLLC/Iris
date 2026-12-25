//! What the routers of a network say about their links for traffic engineering (RFC 3630,
//! RFC 5305), and how much of our own links is still free

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};

use iris_types::te::Groups;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::TeSegments;

/// For the priorities 0 to 7, in bytes per second
pub type Bandwidths = [f32; 8];
/// Of links that RSVP does not use. Segment routing can.
pub const NOT_RESERVABLE: Bandwidths = [-1.0; 8];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TeEnd {
    Router(Ipv4Addr),
    /// With its designated router
    Network(Ipv4Addr),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TeLink {
    pub from: Ipv4Addr,
    pub to: TeEnd,
    /// The addresses of both sides
    pub local: Option<IpAddr>,
    pub remote: Option<IpAddr>,
    pub metric: u32,
    pub free: Bandwidths,
    pub groups: Groups,
}

/// The network as one protocol sees it
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TeNetwork {
    /// This router
    pub own: Option<Ipv4Addr>,
    /// The addresses of the routers, which are always there
    pub routers: BTreeMap<Ipv4Addr, IpAddr>,
    pub links: Vec<TeLink>,
    pub segments: TeSegments,
}

/// What a path has to be like
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Constraints {
    pub bandwidth: f32,
    /// Who may be driven out: those with a higher number
    pub priority: u8,
    pub exclude: Groups,
    pub include_any: Groups,
    pub include_all: Groups,
    /// Addresses of routers or links to stay away from
    pub avoid: Vec<IpAddr>,
}

impl Constraints {
    fn allow(&self, link: &TeLink) -> bool {
        link.free[usize::from(self.priority.min(7))] >= self.bandwidth
            && self.exclude.is_disjoint(&link.groups)
            && (self.include_any.is_empty() || !self.include_any.is_disjoint(&link.groups))
            && self.include_all.is_subset(&link.groups)
            && ![link.local, link.remote]
                .into_iter()
                .flatten()
                .any(|ip| self.avoid.contains(&ip))
    }
}

impl TeNetwork {
    /// The addresses of the routers on the shortest path that fits, each on the side where the
    /// path comes in (RFC 3209 4.3), and the metric.
    pub fn path(&self, to: IpAddr, wanted: &Constraints) -> Option<(Vec<IpAddr>, u32)> {
        let own = self.own?;
        let avoided = |router: &Ipv4Addr| {
            let address = self.routers.get(router);
            address.is_some_and(|ip| wanted.avoid.contains(ip))
        };
        let end = self.owner(to)?;
        let mut links: BTreeMap<TeEnd, Vec<&TeLink>> = BTreeMap::new();
        for link in self.links.iter().filter(|link| wanted.allow(link)) {
            links
                .entry(TeEnd::Router(link.from))
                .or_default()
                .push(link);
        }
        // From a network to its routers, whose own links to it say what address they have
        for link in &self.links {
            if let TeEnd::Network(_) = link.to {
                links.entry(link.to).or_default().push(link);
            }
        }
        let first = TeEnd::Router(own);
        let mut best = BTreeMap::from([(first, (0, 0))]);
        let mut before: BTreeMap<TeEnd, (TeEnd, Option<IpAddr>)> = BTreeMap::new();
        let mut open = BinaryHeap::from([Reverse((0u32, 0u32, first))]);
        while let Some(Reverse((cost, steps, at))) = open.pop() {
            if best.get(&at).is_some_and(|known| *known < (cost, steps)) {
                continue;
            }
            if at == TeEnd::Router(end) {
                break;
            }
            for link in links.get(&at).into_iter().flatten() {
                let (to, address, metric) = match at {
                    TeEnd::Router(_) => (link.to, link.remote, link.metric),
                    TeEnd::Network(_) => (TeEnd::Router(link.from), link.local, 0),
                };
                if let TeEnd::Router(router) = to
                    && avoided(&router)
                {
                    continue;
                }
                let new = (cost.saturating_add(metric), steps + 1);
                if best.get(&to).is_none_or(|old| new < *old) {
                    best.insert(to, new);
                    before.insert(to, (at, address));
                    open.push(Reverse((new.0, new.1, to)));
                }
            }
        }
        let (cost, _) = *best.get(&TeEnd::Router(end))?;
        let mut path = Vec::new();
        let mut at = TeEnd::Router(end);
        while at != first {
            let (previous, address) = before[&at];
            if let TeEnd::Router(router) = at {
                let of_router = || self.routers.get(&router).copied();
                path.push(
                    address
                        .filter(|ip| !ip.is_unspecified())
                        .or_else(of_router)?,
                );
            }
            at = previous;
        }
        path.reverse();
        Some((path, cost))
    }
}

impl TeNetwork {
    /// The router with this address
    pub fn owner(&self, address: IpAddr) -> Option<Ipv4Addr> {
        let mut routers = self.routers.iter();
        let router = routers.find(|(_, ip)| **ip == address);
        let on_link = |link: &TeLink| match link.to {
            _ if link.local == Some(address) => Some(link.from),
            TeEnd::Router(router) if link.remote == Some(address) => Some(router),
            _ => None,
        };
        router
            .map(|(id, _)| *id)
            .or_else(|| self.links.iter().find_map(on_link))
            .or_else(|| self.segments.hosts.get(&address).copied())
    }

    /// The network as another router sees it
    pub fn seen_from(&self, address: IpAddr) -> Option<Self> {
        let own = Some(self.owner(address)?);
        Some(Self {
            own,
            ..self.clone()
        })
    }

    /// The network without what somebody has reserved on a path
    pub fn without(&self, path: &[IpAddr], bandwidth: f32) -> Self {
        let mut out = self.clone();
        // Some of the links may be gone.
        let left = || {
            let links = self.links.iter().enumerate();
            let on_path = links.filter(|(_, l)| l.remote.is_some_and(|ip| path.contains(&ip)));
            on_path.map(|(index, _)| index).collect()
        };
        for link in self.links_on(path).unwrap_or_else(left) {
            let free = &mut out.links[link].free;
            free.iter_mut().for_each(|f| *f += bandwidth);
        }
        out
    }

    /// The links that a path takes, whose routers are given by addresses of theirs
    pub fn links_on(&self, path: &[IpAddr]) -> Option<Vec<usize>> {
        let mut at = self.own?;
        let mut out = Vec::new();
        for address in path {
            let leads_there = |(_, link): &(usize, &TeLink)| match link.to {
                TeEnd::Router(router) => {
                    link.remote == Some(*address) || self.routers.get(&router) == Some(address)
                }
                TeEnd::Network(_) => self.on_network(link.to, *address).is_some(),
            };
            let links = self.links.iter().enumerate();
            let mut links = links
                .filter(|(_, link)| link.from == at)
                .filter(leads_there);
            let (index, link) = links.next()?;
            out.push(index);
            at = match link.to {
                TeEnd::Router(router) => router,
                TeEnd::Network(_) => self.on_network(link.to, *address)?,
            };
        }
        Some(out)
    }

    /// The router that has this address on a network
    pub(crate) fn on_network(&self, network: TeEnd, address: IpAddr) -> Option<Ipv4Addr> {
        let mut links = self.links.iter().filter(|link| link.to == network);
        let is_it = |link: &&TeLink| {
            link.local == Some(address) || self.routers.get(&link.from) == Some(&address)
        };
        links.find(is_it).map(|link| link.from)
    }

    /// The same, if all of them can still be used
    pub fn cost_within(&self, path: &[IpAddr], wanted: &Constraints) -> Option<u32> {
        let links = self.links_on(path)?;
        let is_possible = links.iter().all(|link| wanted.allow(&self.links[*link]));
        self.cost(path).filter(|_| is_possible)
    }

    /// The metric of a path, if all its links are still there
    pub fn cost(&self, path: &[IpAddr]) -> Option<u32> {
        let links = self.links_on(path)?;
        let metrics = links.iter().map(|link| self.links[*link].metric);
        Some(metrics.fold(0, u32::saturating_add))
    }
}

#[derive(Default)]
struct Inner {
    networks: BTreeMap<String, Arc<TeNetwork>>,
    free: BTreeMap<String, Bandwidths>,
}

#[derive(Clone, Default)]
pub struct TeTable {
    inner: Arc<StdMutex<Inner>>,
    networks: watch::Sender<()>,
    free: watch::Sender<()>,
}

impl TeTable {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .expect("traffic engineering lock poisoned")
    }

    pub fn publish(&self, protocol: &str, network: TeNetwork) {
        let mut inner = self.lock();
        if inner
            .networks
            .get(protocol)
            .is_none_or(|old| **old != network)
        {
            inner.networks.insert(protocol.into(), Arc::new(network));
            drop(inner);
            self.networks.send_replace(());
        }
    }

    pub fn networks(&self) -> Vec<Arc<TeNetwork>> {
        self.lock().networks.values().cloned().collect()
    }

    pub fn subscribe(&self) -> watch::Receiver<()> {
        self.networks.subscribe()
    }

    pub fn release(&self, protocol: &str) {
        if self.lock().networks.remove(protocol).is_some() {
            self.networks.send_replace(());
        }
    }

    /// Says how much of our interfaces is not reserved.
    pub fn set_free(&self, free: BTreeMap<String, Bandwidths>) {
        let mut inner = self.lock();
        if inner.free != free {
            inner.free = free;
            drop(inner);
            self.free.send_replace(());
        }
    }

    pub fn free(&self) -> BTreeMap<String, Bandwidths> {
        self.lock().free.clone()
    }

    pub fn subscribe_free(&self) -> watch::Receiver<()> {
        self.free.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_keep_to_their_constraints() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let id = |n: u8| Ipv4Addr::new(9, 9, 9, n);
        // 1 - 2 - 4 costs 2, and 1 - 3 - 4 costs 20. The last links are one network.
        let link = |from: u8, to, local: &str, remote: Option<&str>, metric, free, group| TeLink {
            from: id(from),
            to,
            local: Some(ip(local)),
            remote: remote.map(ip),
            metric,
            free: [free; 8],
            groups: Groups::from([group]),
        };
        let end = |n| TeEnd::Router(id(n));
        let lan = TeEnd::Network(Ipv4Addr::new(10, 0, 9, 4));
        let network = TeNetwork {
            own: Some(id(1)),
            routers: (1..=4)
                .map(|n| (id(n), ip(&format!("9.9.9.{n}"))))
                .collect(),
            links: vec![
                link(1, end(2), "10.0.1.1", Some("10.0.1.2"), 1, 100.0, 1),
                link(1, end(3), "10.0.2.1", Some("10.0.2.3"), 10, 1000.0, 2),
                link(2, lan, "10.0.9.2", None, 1, 100.0, 1),
                link(3, lan, "10.0.9.3", None, 10, 1000.0, 2),
                link(4, lan, "10.0.9.4", None, 1, 0.0, 9),
            ],
            segments: TeSegments::default(),
        };
        let path = |to: &str, wanted: &Constraints| {
            let (path, cost) = network.path(ip(to), wanted)?;
            Some((
                path.iter().map(ToString::to_string).collect::<Vec<_>>(),
                cost,
            ))
        };
        let way = |a: &str, b: &str, cost| Some((vec![a.to_string(), b.to_string()], cost));
        assert_eq!(network.cost(&[ip("10.0.1.2"), ip("10.0.9.4")]), Some(2));
        assert_eq!(network.cost(&[ip("9.9.9.3"), ip("9.9.9.4")]), Some(20));
        assert_eq!(network.cost(&[ip("10.0.9.4")]), None);
        let other = network.seen_from(ip("10.0.9.3")).unwrap();
        let wanted = Constraints::default();
        assert_eq!(
            other.path(ip("9.9.9.2"), &wanted),
            Some((vec![ip("10.0.9.2")], 10))
        );
        let mut wanted = Constraints::default();
        assert_eq!(path("9.9.9.4", &wanted), way("10.0.1.2", "10.0.9.4", 2));
        assert_eq!(path("10.0.9.4", &wanted), way("10.0.1.2", "10.0.9.4", 2));
        assert_eq!(path("9.9.9.7", &wanted), None);
        wanted.avoid = vec![ip("9.9.9.2")];
        assert_eq!(path("9.9.9.4", &wanted), way("10.0.2.3", "10.0.9.4", 20));
        wanted.avoid = vec![ip("10.0.1.1")];
        assert_eq!(path("9.9.9.4", &wanted), way("10.0.2.3", "10.0.9.4", 20));
        wanted.avoid.clear();
        wanted.bandwidth = 500.0;
        assert_eq!(path("9.9.9.4", &wanted), way("10.0.2.3", "10.0.9.4", 20));
        wanted.exclude = [2].into();
        assert_eq!(path("9.9.9.4", &wanted), None);
        wanted.bandwidth = 0.0;
        wanted.include_all = [1].into();
        assert_eq!(path("9.9.9.4", &wanted), way("10.0.1.2", "10.0.9.4", 2));
    }
}
