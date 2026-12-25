//! What is known about groups and their sources, and what follows from it: the state and the
//! macros of RFC 7761. "Shared" is what the RFC calls the RP tree or (S,G,rpt).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use ipnet::IpNet;

use crate::groups::{Querier, QuerierSettings, Wanted};

/// The interface for packets in Register messages, which is no real one
pub const TUNNEL: u32 = 0;

pub type Interfaces = BTreeSet<u32>;

#[derive(Debug, Clone)]
pub struct InterfaceSettings {
    pub pattern: String,
    pub priority: u32,
    pub hello_interval: u16,
    /// There are only hosts.
    pub passive: bool,
    /// For IGMP or MLD
    pub querier: Option<QuerierSettings>,
}

#[derive(Debug, Clone)]
pub struct Settings {
    pub is_v6: bool,
    pub interfaces: Vec<InterfaceSettings>,
    /// The rendezvous points of ranges of groups
    pub points: Vec<(IpNet, IpAddr)>,
    /// Groups where hosts say which sources they want, so that there is no rendezvous point
    pub source_specific: Vec<IpNet>,
    pub join_interval: Duration,
    pub keepalive: Duration,
    /// Go over to the shortest way from the source with the first packet.
    pub is_direct: bool,
    /// Where Register messages come from
    pub register_source: Option<IpAddr>,
}

/// The way to a source or rendezvous point
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Way {
    pub interface: u32,
    /// `None` if it is right there
    pub neighbor: Option<IpAddr>,
    /// Lower is better.
    pub preference: u32,
    pub metric: u32,
}

#[derive(Debug, Clone)]
pub struct Neighbor {
    pub since: Instant,
    /// `None` if it stays for ever
    pub until: Option<Instant>,
    pub priority: Option<u32>,
    pub generation: Option<u32>,
    pub delay: Option<(bool, u16, u16)>,
    pub addresses: Vec<IpAddr>,
}

pub struct Circuit {
    pub name: String,
    pub cfg: InterfaceSettings,
    pub address: IpAddr,
    /// All networks and addresses there
    pub nets: Vec<IpNet>,
    pub neighbors: BTreeMap<IpAddr, Neighbor>,
    pub generation: u32,
    pub next_hello: Instant,
    /// Somebody has come who does not know us yet.
    pub is_new: bool,
    pub querier: Option<Querier>,
}

impl Circuit {
    /// Section 4.3.2
    pub fn designated(&self) -> IpAddr {
        let has_priorities = self.neighbors.values().all(|n| n.priority.is_some());
        let rank = |priority: Option<u32>, address| {
            let priority = priority.filter(|_| has_priorities).unwrap_or(0);
            (priority, address)
        };
        let others = self.neighbors.iter().map(|(a, n)| rank(n.priority, *a));
        let own = rank(Some(self.cfg.priority), self.address);
        others.max().unwrap_or(own).max(own).1
    }

    /// The time for a message to arrive, and the time that others have to object
    pub fn delays(&self) -> (Duration, Duration) {
        let delays = self.neighbors.values().map(|n| n.delay);
        let delays: Option<Vec<_>> = delays.collect();
        let (mut delay, mut interval) = (500, 2500);
        for (_, d, i) in delays.into_iter().flatten() {
            delay = delay.max(d);
            interval = interval.max(i);
        }
        (
            Duration::from_millis(delay.into()),
            Duration::from_millis(interval.into()),
        )
    }

    /// The neighbor that has an address
    pub fn neighbor(&self, address: IpAddr) -> Option<IpAddr> {
        if self.neighbors.contains_key(&address) {
            return Some(address);
        }
        let mut all = self.neighbors.iter();
        let found = all.find(|(_, n)| n.addresses.contains(&address))?;
        Some(*found.0)
    }
}

/// Lower values win, and the higher address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Metric {
    pub is_shared: bool,
    pub preference: u32,
    pub metric: u32,
    pub address: IpAddr,
}

pub const INFINITE: u32 = 0x7fff_ffff;

impl Metric {
    pub fn is_better_than(&self, other: &Self) -> bool {
        let rank = |m: &Self| (m.is_shared, m.preference, m.metric);
        (rank(self), other.address) < (rank(other), self.address)
    }

    pub fn is_infinite(&self) -> bool {
        self.preference == INFINITE
    }
}

/// Who forwards to a network with more than one router that could
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asserted {
    pub metric: Metric,
    pub until: Instant,
    /// We are on the way to the receivers there, not to the source.
    pub is_upstream: bool,
}

/// What neighbors on an interface want
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Joined {
    pub until: Instant,
    /// Somebody has said that they do not want it any more. Others have until then to object.
    pub prune_at: Option<Instant>,
}

/// Neighbors on an interface do not want this source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pruned {
    pub until: Instant,
    pub prune_at: Option<Instant>,
    /// It is over at the end of this message if it does not say so again.
    pub is_ending: bool,
}

/// What we have asked for
#[derive(Debug, Clone, Default)]
pub struct Upstream {
    /// When to ask again, if we want it
    pub next: Option<Instant>,
    /// The interface and neighbor
    pub to: Option<(u32, IpAddr)>,
    pub is_asserted: bool,
}

impl Upstream {
    /// Asks before that time, to be faster than something else.
    pub fn hurry(&mut self, at: Instant) {
        self.next = self.next.map(|next| next.min(at));
    }
}

/// Whether we want a source from the rendezvous point
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Shared {
    #[default]
    NotJoined,
    Pruned,
    NotPruned,
}

/// Whether packets of a source that is right here go to the rendezvous point
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Register {
    #[default]
    No,
    Join,
    /// It does not need them until then.
    Prune(Instant),
    /// We have asked whether that is still so.
    Pending(Instant),
}

#[derive(Debug, Clone, Default)]
pub struct Source {
    pub joins: BTreeMap<u32, Joined>,
    pub prunes: BTreeMap<u32, Pruned>,
    pub up: Upstream,
    pub keepalive: Option<Instant>,
    /// Packets come on the shortest way.
    pub is_direct: bool,
    pub shared: Shared,
    pub shared_at: Option<Instant>,
    /// Somebody else than for the group sends us its packets.
    pub is_shared_apart: bool,
    pub asserts: BTreeMap<u32, Asserted>,
    pub register: Register,
    /// Until when we have heard of it in Register messages
    pub registered: Option<Instant>,
    /// Until when others have announced it (MSDP)
    pub announced: Option<Instant>,
    /// Until when the kernel has a route for it
    pub seen: Option<Instant>,
    pub route: Option<(u32, Interfaces)>,
    pub packets: u64,
}

impl Source {
    pub fn is_idle(&self) -> bool {
        self.joins.is_empty()
            && self.prunes.is_empty()
            && self.up.next.is_none()
            && self.keepalive.is_none()
            && self.asserts.is_empty()
            && self.announced.is_none()
            && self.seen.is_none()
    }
}

#[derive(Debug, Clone, Default)]
pub struct Group {
    pub point: Option<IpAddr>,
    pub joins: BTreeMap<u32, Joined>,
    pub up: Upstream,
    pub asserts: BTreeMap<u32, Asserted>,
    pub sources: BTreeMap<IpAddr, Source>,
}

pub struct Net {
    pub cfg: Settings,
    pub circuits: BTreeMap<u32, Circuit>,
    pub ways: BTreeMap<IpAddr, Option<Way>>,
    /// All addresses of this router
    pub own: BTreeSet<IpAddr>,
}

impl Net {
    pub fn is_source_specific(&self, group: IpAddr) -> bool {
        self.cfg.source_specific.iter().any(|r| r.contains(&group))
    }

    pub fn point_of(&self, group: IpAddr) -> Option<IpAddr> {
        if self.is_source_specific(group) {
            return None;
        }
        let points = self.cfg.points.iter().filter(|(r, _)| r.contains(&group));
        let best = points.max_by_key(|(range, _)| range.prefix_len());
        best.map(|(_, point)| *point)
    }

    /// The interface where an address is on the link
    fn link_of(&self, address: IpAddr) -> Option<u32> {
        let on = |c: &Circuit| c.nets.iter().any(|net| net.contains(&address));
        let mut found = self.circuits.iter().filter(|(_, c)| on(c));
        found.next().map(|(index, _)| *index)
    }

    pub fn is_connected(&self, address: IpAddr) -> bool {
        self.link_of(address).is_some()
    }

    /// Whether somebody has to look for the way to an address
    pub fn needs_way(&self, address: IpAddr) -> bool {
        !self.own.contains(&address) && !self.is_connected(address)
    }

    pub fn way(&self, address: IpAddr) -> Option<Way> {
        if let Some(interface) = self.link_of(address) {
            return Some(Way {
                interface,
                neighbor: None,
                preference: 0,
                metric: 0,
            });
        }
        self.ways.get(&address)?.clone()
    }

    pub fn is_point(&self, g: &Group) -> bool {
        g.point.is_some_and(|point| self.own.contains(&point))
    }

    pub fn point_way(&self, g: &Group) -> Option<Way> {
        if self.is_point(g) {
            return Some(Way {
                interface: TUNNEL,
                neighbor: None,
                preference: 0,
                metric: 0,
            });
        }
        let point = g.point?;
        let mut way = self.way(point)?;
        // It is right there.
        way.neighbor = way.neighbor.or(Some(point));
        Some(way)
    }

    pub fn point_interface(&self, g: &Group) -> Option<u32> {
        self.point_way(g).map(|way| way.interface)
    }

    pub fn source_interface(&self, source: IpAddr) -> Option<u32> {
        self.way(source).map(|way| way.interface)
    }

    fn is_own(&self, interface: u32, address: IpAddr) -> bool {
        self.circuits
            .get(&interface)
            .is_some_and(|c| c.address == address)
    }

    /// Somebody else forwards there.
    fn loser(&self, asserts: &BTreeMap<u32, Asserted>, interface: u32) -> Option<Metric> {
        let state = asserts.get(&interface)?;
        (!self.is_own(interface, state.metric.address)).then_some(state.metric)
    }

    fn is_winner(&self, asserts: &BTreeMap<u32, Asserted>, interface: u32) -> bool {
        let state = asserts.get(&interface);
        state.is_some_and(|s| self.is_own(interface, s.metric.address))
    }

    fn target(&self, way: Option<Way>, asserts: &BTreeMap<u32, Asserted>) -> Option<(u32, IpAddr)> {
        let way = way?;
        if let Some(winner) = self.loser(asserts, way.interface) {
            return Some((way.interface, winner.address));
        }
        let circuit = self.circuits.get(&way.interface)?;
        Some((way.interface, circuit.neighbor(way.neighbor?)?))
    }

    /// RPF'(*,G)
    pub fn shared_target(&self, g: &Group) -> Option<(u32, IpAddr)> {
        self.target(self.point_way(g), &g.asserts)
    }

    /// RPF'(S,G,rpt)
    pub fn shared_source_target(&self, g: &Group, s: &Source) -> Option<(u32, IpAddr)> {
        let interface = self.point_interface(g)?;
        match self.loser(&s.asserts, interface) {
            Some(winner) => Some((interface, winner.address)),
            None => self.shared_target(g),
        }
    }

    /// RPF'(S,G)
    pub fn source_target(&self, source: IpAddr, s: &Source) -> Option<(u32, IpAddr)> {
        self.target(self.way(source), &s.asserts)
    }
}

/// Everything about a group at one moment
pub struct Look<'a> {
    pub net: &'a Net,
    pub group: &'a Group,
    pub local: &'a BTreeMap<u32, Wanted>,
}

impl Look<'_> {
    fn is_designated(&self, interface: u32) -> bool {
        let circuit = self.net.circuits.get(&interface);
        circuit.is_some_and(|c| c.designated() == c.address)
    }

    /// Interfaces with hosts that we have to care for
    fn include(
        &self,
        asserts: &BTreeMap<u32, Asserted>,
        lost: impl Fn(u32) -> bool,
        is_wanted: impl Fn(&Wanted) -> bool,
    ) -> Interfaces {
        let all = self.local.iter().filter(|(i, wanted)| {
            is_wanted(wanted)
                && (self.is_designated(**i) && !lost(**i) || self.net.is_winner(asserts, **i))
        });
        all.map(|(i, _)| *i).collect()
    }

    fn lost_shared(&self, i: u32) -> bool {
        self.net.point_interface(self.group) != Some(i)
            && self.net.loser(&self.group.asserts, i).is_some()
    }

    fn lost_shared_source(&self, source: IpAddr, s: &Source, i: u32) -> bool {
        self.net.point_interface(self.group) != Some(i)
            && !(s.is_direct && self.net.source_interface(source) == Some(i))
            && self.net.loser(&s.asserts, i).is_some()
    }

    fn lost_source(&self, source: IpAddr, s: &Source, i: u32) -> bool {
        self.net.source_interface(source) != Some(i)
            && self
                .net
                .loser(&s.asserts, i)
                .is_some_and(|winner| winner.is_better_than(&self.direct_metric(source, i)))
    }

    /// pim_include(*,G)
    pub fn include_all(&self) -> Interfaces {
        self.include(&self.group.asserts, |i| self.lost_shared(i), |w| w.all)
    }

    /// pim_exclude(S,G)
    pub fn exclude(&self, source: IpAddr) -> Interfaces {
        let is_not = |w: &Wanted| w.all && w.except.contains(&source);
        self.include(&self.group.asserts, |i| self.lost_shared(i), is_not)
    }

    /// pim_include(S,G)
    pub fn include_source(&self, source: IpAddr, s: &Source) -> Interfaces {
        self.include(
            &s.asserts,
            |i| self.lost_source(source, s, i),
            |w| w.sources.contains(&source),
        )
    }

    /// immediate_olist(*,G)
    pub fn immediate_shared(&self) -> Interfaces {
        let mut out = self.include_all();
        out.extend(self.group.joins.keys());
        out.retain(|i| !self.lost_shared(*i));
        out
    }

    fn joins_of(&self, s: &Source) -> Interfaces {
        let mut out: Interfaces = s.joins.keys().copied().collect();
        if s.register == Register::Join {
            out.insert(TUNNEL);
        }
        out
    }

    /// immediate_olist(S,G)
    pub fn immediate_source(&self, source: IpAddr, s: &Source) -> Interfaces {
        let mut out = self.include_source(source, s);
        out.extend(self.joins_of(s));
        out.retain(|i| !self.lost_source(source, s, *i));
        out
    }

    /// Those on the shared tree, before asserts about the source
    fn shared_before(&self, source: IpAddr, s: &Source) -> Interfaces {
        let is_pruned = |i: &u32| {
            let prune = s.prunes.get(i);
            prune.is_some_and(|p| p.prune_at.is_none())
        };
        let joins = self.group.joins.keys().copied();
        let mut out: Interfaces = joins.filter(|i| !is_pruned(i)).collect();
        out.extend(&self.include_all() - &self.exclude(source));
        out.retain(|i| !self.lost_shared(*i));
        out
    }

    /// inherited_olist(S,G,rpt)
    pub fn inherited_shared(&self, source: IpAddr, s: &Source) -> Interfaces {
        let mut out = self.shared_before(source, s);
        out.retain(|i| !self.lost_shared_source(source, s, *i));
        out
    }

    /// inherited_olist(S,G)
    pub fn inherited(&self, source: IpAddr, s: &Source) -> Interfaces {
        let mut out = self.inherited_shared(source, s);
        out.extend(self.joins_of(s));
        out.extend(self.include_source(source, s));
        out.retain(|i| !self.lost_source(source, s, *i));
        out
    }

    /// JoinDesired(*,G)
    pub fn wants_shared(&self) -> bool {
        self.group.point.is_some() && !self.immediate_shared().is_empty()
    }

    /// JoinDesired(S,G). At a rendezvous point, others can say that there is a source (section
    /// 2 of RFC 3618).
    pub fn wants_source(&self, source: IpAddr, s: &Source) -> bool {
        let is_alive =
            s.keepalive.is_some() || s.announced.is_some() && self.net.is_point(self.group);
        !self.immediate_source(source, s).is_empty()
            || is_alive && !self.inherited(source, s).is_empty()
    }

    /// PruneDesired(S,G,rpt), if the group is joined
    pub fn wants_no_shared(&self, source: IpAddr, s: &Source) -> bool {
        self.inherited_shared(source, s).is_empty()
            || s.is_direct
                && self.net.shared_target(self.group) != self.net.source_target(source, s)
    }

    /// Whether to say in a Join(*,G) that it is not about this source (section 4.5.6)
    pub fn is_pruned_from_shared(&self, source: IpAddr, s: &Source) -> bool {
        let shared = self.net.shared_target(self.group);
        if s.is_direct {
            shared != self.net.source_target(source, s)
        } else {
            self.inherited_shared(source, s).is_empty()
                || shared != self.net.shared_source_target(self.group, s)
        }
    }

    /// CouldRegister(S,G)
    pub fn could_register(&self, source: IpAddr, s: &Source) -> bool {
        self.group.point.is_some()
            && !self.net.is_point(self.group)
            && s.keepalive.is_some()
            && self.net.is_connected(source)
            && self
                .net
                .source_interface(source)
                .is_some_and(|i| self.is_designated(i))
    }

    /// Whether packets on an interface tell that the shortest way works (section 4.2.2)
    pub fn is_on_shortest_way(&self, source: IpAddr, s: &Source, from: u32) -> bool {
        let net = self.net;
        if net.source_interface(source) != Some(from) || !self.wants_source(source, s) {
            return false;
        }
        let (direct, shared) = (net.source_target(source, s), net.shared_target(self.group));
        net.is_connected(source)
            || net.point_interface(self.group) != Some(from)
            || self.inherited_shared(source, s).is_empty()
            || direct.is_some() && direct == shared
            || net.loser(&s.asserts, from).is_some()
    }

    /// Hosts here want this source, and we care for them.
    pub fn has_receivers(&self, source: IpAddr, s: &Source) -> bool {
        !(&self.include_all() - &self.exclude(source)).is_empty()
            || !self.include_source(source, s).is_empty()
    }

    fn metric(&self, way: Option<Way>, is_shared: bool, i: u32) -> Metric {
        let address = self.net.circuits.get(&i).map(|c| c.address);
        let (preference, metric) = way.map_or((INFINITE, u32::MAX), |w| (w.preference, w.metric));
        Metric {
            is_shared,
            preference,
            metric,
            address: address.unwrap_or(std::net::Ipv4Addr::UNSPECIFIED.into()),
        }
    }

    /// spt_assert_metric(S,I)
    pub fn direct_metric(&self, source: IpAddr, i: u32) -> Metric {
        self.metric(self.net.way(source), false, i)
    }

    /// my_assert_metric(*,G,I)
    pub fn shared_metric(&self, i: u32) -> Metric {
        let way = self.net.point_way(self.group);
        self.metric(way.filter(|_| self.could_assert_shared(i)), true, i)
    }

    /// my_assert_metric(S,G,I)
    pub fn source_metric(&self, source: IpAddr, s: &Source, i: u32) -> Metric {
        if self.could_assert_source(source, s, i) {
            self.direct_metric(source, i)
        } else {
            self.shared_metric(i)
        }
    }

    pub fn could_assert_shared(&self, i: u32) -> bool {
        (self.group.joins.contains_key(&i) || self.include_all().contains(&i))
            && self.net.point_interface(self.group) != Some(i)
    }

    pub fn could_assert_source(&self, source: IpAddr, s: &Source, i: u32) -> bool {
        s.is_direct
            && self.net.source_interface(source) != Some(i)
            && (self.shared_before(source, s).contains(&i)
                || s.joins.contains_key(&i)
                || self.include_source(source, s).contains(&i))
    }

    fn has_local(
        &self,
        i: u32,
        asserts: &BTreeMap<u32, Asserted>,
        is_wanted: impl Fn(&Wanted) -> bool,
    ) -> bool {
        self.local.get(&i).is_some_and(is_wanted)
            && (self.is_designated(i) || self.net.is_winner(asserts, i))
    }

    /// AssertTrackingDesired(*,G,I)
    pub fn cares_for_shared(&self, i: u32) -> bool {
        self.could_assert_shared(i)
            || self.has_local(i, &self.group.asserts, |w| w.all)
            || self.net.point_interface(self.group) == Some(i) && self.wants_shared()
    }

    /// AssertTrackingDesired(S,G,I)
    pub fn cares_for_source(&self, source: IpAddr, s: &Source, i: u32) -> bool {
        self.shared_before(source, s).contains(&i)
            || s.joins.contains_key(&i)
            || self.has_local(i, &s.asserts, |w| w.sources.contains(&source))
            || self.net.source_interface(source) == Some(i) && self.wants_source(source, s)
            || self.net.point_interface(self.group) == Some(i)
                && !s.is_direct
                && self.wants_shared()
    }

    /// Where packets have to come from and where they go to
    pub fn route(&self, source: IpAddr, s: &Source) -> Option<(u32, Interfaces)> {
        let direct = self.net.source_interface(source);
        let from = if s.is_direct || self.net.is_connected(source) {
            direct
        } else {
            self.net.point_interface(self.group).or(direct)
        }?;
        let mut to = if s.is_direct {
            self.inherited(source, s)
        } else {
            self.inherited_shared(source, s)
        };
        to.remove(&from);
        Some((from, to))
    }
}
