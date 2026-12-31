//! The state machines of RFC 7761, without sockets and clocks

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use ipnet::IpNet;
use iris_core::{Section, jitter, random};

use iris_types::{InterfaceInfo, interface_matches};

use crate::groups::{Querier, Wanted};
use crate::packet::{self, GroupWants, Hello, JoinPrune, Message, Want};
use crate::tree::{
    Asserted, Circuit, Group, INFINITE, Interfaces, Joined, Look, Metric, Neighbor, Net, Pruned,
    Register, Settings, Shared, Source, TUNNEL, Upstream, Way,
};

/// Section 4.11 of RFC 7761
const ASSERT_TIME: Duration = Duration::from_secs(180);
const ASSERT_OVERRIDE: Duration = Duration::from_secs(3);
const REGISTER_SUPPRESSION: Duration = Duration::from_secs(60);
const REGISTER_PROBE: Duration = Duration::from_secs(5);
const POINT_KEEPALIVE: Duration = Duration::from_secs(3 * 60 + 5);
/// The RFC allows up to 5 seconds, but there is no need to let somebody wait for so long.
const TRIGGERED_HELLO: Duration = Duration::from_millis(500);

const FOREVER: Duration = Duration::from_secs(365 * 86400);

/// Hosts can make up as many as they like.
const MAX_SOURCES: usize = 16384;
/// The same for groups
const MAX_GROUPS: usize = 16384;

/// The groups in one message; the rest goes into others.
const MAX_WANTS: usize = 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// PIM. With interface 0, it goes the usual way.
    Send {
        interface: u32,
        source: IpAddr,
        destination: IpAddr,
        data: Vec<u8>,
    },
    /// IGMP or MLD
    Ask {
        interface: u32,
        source: IpAddr,
        destination: IpAddr,
        data: Vec<u8>,
    },
    Route {
        source: IpAddr,
        group: IpAddr,
        from: u32,
        to: Interfaces,
    },
    Forget {
        source: IpAddr,
        group: IpAddr,
    },
}

/// What to tell a neighbor about a group
#[derive(Default)]
struct Wants {
    joins: BTreeSet<Want>,
    prunes: BTreeSet<Want>,
}

type Letters = BTreeMap<(u32, IpAddr), BTreeMap<IpAddr, Wants>>;

pub struct Engine {
    pub net: Net,
    groups: BTreeMap<IpAddr, Group>,
    /// Those where something may follow from a change
    dirty: BTreeSet<IpAddr>,
    missing: BTreeSet<IpAddr>,
    letters: Letters,
    out: Vec<Output>,
}

fn holdtime(seconds: u16) -> Duration {
    match seconds {
        u16::MAX => FOREVER,
        _ => Duration::from_secs(seconds.into()),
    }
}

/// Something between nothing and that
fn up_to(time: Duration) -> Duration {
    jitter(time, 0.0, 1.0)
}

fn all_routers(is_v6: bool) -> IpAddr {
    if is_v6 {
        "ff02::d".parse().expect("valid")
    } else {
        IpAddr::from([224, 0, 0, 13])
    }
}

fn is_over(time: Option<Instant>, now: Instant) -> bool {
    time.is_some_and(|t| t <= now)
}

/// The later one
fn extend(time: &mut Option<Instant>, to: Instant) {
    *time = Some(time.map_or(to, |t| t.max(to)));
}

impl Engine {
    pub fn new(cfg: Settings) -> Self {
        let points: BTreeSet<_> = cfg.points.iter().map(|(_, point)| *point).collect();
        Self {
            net: Net {
                cfg,
                circuits: BTreeMap::new(),
                ways: BTreeMap::new(),
                own: BTreeSet::new(),
            },
            groups: BTreeMap::new(),
            dirty: BTreeSet::new(),
            missing: points,
            letters: Letters::new(),
            out: Vec::new(),
        }
    }

    pub fn take_outputs(&mut self) -> Vec<Output> {
        std::mem::take(&mut self.out)
    }

    /// The addresses for which [`Engine::set_way`] should be called
    pub fn take_missing(&mut self) -> Vec<IpAddr> {
        let missing = std::mem::take(&mut self.missing);
        let missing = missing.into_iter();
        missing.filter(|a| self.net.needs_way(*a)).collect()
    }

    pub fn uses_way(&self, address: IpAddr) -> bool {
        self.net.ways.contains_key(&address)
    }

    /// Everything that needs a way
    pub fn addresses(&self) -> Vec<IpAddr> {
        self.net.ways.keys().copied().collect()
    }

    pub fn set_way(&mut self, address: IpAddr, way: Option<Way>) {
        if self.net.ways.get(&address) != Some(&way) {
            self.net.ways.insert(address, way);
            for (group, g) in &self.groups {
                if g.point == Some(address) || g.sources.contains_key(&address) {
                    self.dirty.insert(*group);
                }
            }
        }
    }

    fn dirty_all(&mut self) {
        self.dirty.extend(self.groups.keys());
    }

    pub fn set_interfaces(&mut self, all: &[InterfaceInfo], now: Instant) {
        let is_v6 = self.net.cfg.is_v6;
        let family = |net: &IpNet| net.addr().is_ipv6() == is_v6;
        let own: BTreeSet<IpAddr> = all
            .iter()
            .flat_map(|i| i.addrs.iter().map(|a| IpNet::from(*a)))
            .filter(family)
            .map(|net| net.addr())
            .collect();
        let mut wanted = BTreeMap::new();
        for i in all.iter().filter(|i| i.up && i.carrier) {
            let settings = self.net.cfg.interfaces.iter();
            let Some(cfg) = settings
                .clone()
                .find(|cfg| interface_matches(&cfg.pattern, &i.name))
            else {
                continue;
            };
            let nets = i.addrs.iter().map(|a| IpNet::from(*a)).filter(family);
            let nets: Vec<IpNet> = nets.collect();
            let is_link_local =
                |a: &IpAddr| matches!(a, IpAddr::V6(a) if a.is_unicast_link_local());
            let mut addresses = nets.iter().map(IpNet::addr);
            if let Some(address) = addresses.find(|a| !is_v6 || is_link_local(a)) {
                wanted.insert(i.index, (i.name.clone(), cfg.clone(), address, nets));
            }
        }
        let is_same = |index: &u32, c: &Circuit| {
            let new = wanted.get(index);
            new.is_some_and(|(name, _, address, _)| *name == c.name && *address == c.address)
        };
        let gone = self.net.circuits.iter().filter(|(i, c)| !is_same(i, c));
        let gone: Vec<u32> = gone.map(|(index, _)| *index).collect();
        for index in &gone {
            self.net.circuits.remove(index);
        }
        for g in self.groups.values_mut() {
            for index in &gone {
                g.joins.remove(index);
                g.asserts.remove(index);
                for s in g.sources.values_mut() {
                    s.joins.remove(index);
                    s.prunes.remove(index);
                    s.asserts.remove(index);
                }
            }
        }
        for (index, (name, cfg, address, nets)) in wanted {
            if let Some(circuit) = self.net.circuits.get_mut(&index) {
                circuit.nets = nets;
                continue;
            }
            let querier = cfg.querier.clone();
            self.net.circuits.insert(
                index,
                Circuit {
                    name,
                    address,
                    nets,
                    neighbors: BTreeMap::new(),
                    generation: random() as u32,
                    next_hello: now + up_to(TRIGGERED_HELLO),
                    is_new: true,
                    querier: querier.map(|q| Querier::new(q, address, now)),
                    cfg,
                },
            );
        }
        self.net.own = own;
        // What was on a link may have moved away from it.
        let sources = self.groups.values().flat_map(|g| g.sources.keys());
        self.missing.extend(sources);
        let points = self.net.cfg.points.iter().map(|(_, point)| *point);
        self.missing.extend(points);
        self.missing.retain(|a| !self.net.ways.contains_key(a));
        self.dirty_all();
        self.settle(now);
    }

    /// Creates the group, unless there are too many.
    fn group(&mut self, group: IpAddr) -> Option<&mut Group> {
        if self.groups.len() >= MAX_GROUPS && !self.groups.contains_key(&group) {
            return None;
        }
        self.dirty.insert(group);
        let point = self.net.point_of(group);
        Some(self.groups.entry(group).or_insert_with(|| Group {
            point,
            ..Group::default()
        }))
    }

    fn source(&mut self, group: IpAddr, source: IpAddr) -> Option<&mut Source> {
        let is_known = |g: &Group| g.sources.contains_key(&source);
        if !self.groups.get(&group).is_some_and(is_known) {
            let count: usize = self.groups.values().map(|g| g.sources.len()).sum();
            let is_odd = source.is_unspecified() || source.is_loopback() || source.is_multicast();
            if is_odd || count >= MAX_SOURCES {
                return None;
            }
            if !self.net.ways.contains_key(&source) {
                self.missing.insert(source);
            }
        }
        Some(self.group(group)?.sources.entry(source).or_default())
    }

    fn local(&self, group: IpAddr) -> BTreeMap<u32, Wanted> {
        let queriers = self.net.circuits.iter();
        let queriers = queriers.filter_map(|(i, c)| Some((*i, c.querier.as_ref()?)));
        let wanted = queriers.map(|(i, q)| (i, q.wanted(group)));
        let mut wanted: BTreeMap<u32, Wanted> = wanted
            .filter(|(_, w)| w.all || !w.sources.is_empty())
            .collect();
        if self.net.is_source_specific(group) {
            wanted.values_mut().for_each(|w| w.all = false);
        }
        wanted
    }

    // Receiving

    pub fn receive_groups(&mut self, interface: u32, from: IpAddr, data: &[u8], now: Instant) {
        if let Some(circuit) = self.net.circuits.get_mut(&interface)
            && let Some(querier) = &mut circuit.querier
        {
            querier.receive(from, data, now);
            self.follow_hosts(interface, now);
            self.settle(now);
        }
    }

    /// Takes over what the hosts want.
    fn follow_hosts(&mut self, interface: u32, now: Instant) {
        let circuit = self.net.circuits.get_mut(&interface);
        let Some(querier) = circuit.and_then(|c| c.querier.as_mut()) else {
            return;
        };
        querier.tick(now);
        let source = querier.address();
        for question in querier.take_questions() {
            self.out.push(Output::Ask {
                interface,
                source,
                destination: question.to,
                data: question.data,
            });
        }
        let changed = querier.take_changed();
        let wanted: Vec<_> = changed.iter().map(|g| (*g, querier.wanted(*g))).collect();
        for (group, wanted) in wanted {
            self.group(group);
            for source in wanted.sources.iter().chain(&wanted.except) {
                self.source(group, *source);
            }
        }
    }

    pub fn receive(&mut self, interface: u32, from: IpAddr, to: IpAddr, data: &[u8], now: Instant) {
        let Some(message) = Message::read(data, from, to) else {
            return;
        };
        match message {
            Message::Register { packet, .. } => self.hear_register(from, to, &packet, now),
            Message::RegisterStop { group, source } => {
                self.hear_register_stop(group, source, now);
            }
            _ => {
                let Some(circuit) = self.net.circuits.get(&interface) else {
                    return;
                };
                if circuit.cfg.passive || from == circuit.address {
                    return;
                }
                let is_known = circuit.neighbors.contains_key(&from);
                match message {
                    Message::Hello(hello) => self.hear_hello(interface, from, hello, now),
                    Message::JoinPrune(m) if is_known => self.hear_wants(interface, &m, now),
                    Message::Assert(m) if is_known => {
                        let metric = Metric {
                            is_shared: m.is_shared,
                            preference: m.preference,
                            metric: m.metric,
                            address: from,
                        };
                        self.hear_assert(interface, m.group, m.source, metric, now);
                    }
                    _ => {}
                }
            }
        }
        self.settle(now);
    }

    fn hear_hello(&mut self, interface: u32, from: IpAddr, hello: Hello, now: Instant) {
        let Some(circuit) = self.net.circuits.get_mut(&interface) else {
            return;
        };
        let old = circuit.neighbors.get(&from);
        if hello.holdtime == Some(0) {
            if old.is_some() {
                self.lose_neighbor(interface, from);
            }
            return;
        }
        let time = holdtime(hello.holdtime.unwrap_or(105));
        let is_restarted = old.is_some_and(|n| n.generation != hello.generation);
        let is_new = old.is_none() || is_restarted;
        let has_changed = old.is_some_and(|n| n.priority != hello.priority);
        let neighbor = Neighbor {
            since: old.map_or(now, |n| if is_restarted { now } else { n.since }),
            until: (time != FOREVER).then_some(now + time),
            priority: hello.priority,
            generation: hello.generation,
            delay: hello.delay,
            addresses: hello.addresses,
        };
        circuit.neighbors.insert(from, neighbor);
        if !is_new && !has_changed {
            return;
        }
        if is_new {
            circuit.next_hello = circuit.next_hello.min(now + up_to(TRIGGERED_HELLO));
            circuit.is_new = true;
        }
        if is_restarted {
            // It has forgotten everything.
            let hurry = now + up_to(circuit.delays().1);
            for g in self.groups.values_mut() {
                let is_winner = |a: &Asserted| a.metric.address == from;
                if g.up.to == Some((interface, from)) {
                    g.up.hurry(hurry);
                }
                if g.asserts.get(&interface).is_some_and(is_winner) {
                    g.asserts.remove(&interface);
                }
                for s in g.sources.values_mut() {
                    if s.up.to == Some((interface, from)) {
                        s.up.hurry(hurry);
                    }
                    if s.asserts.get(&interface).is_some_and(is_winner) {
                        s.asserts.remove(&interface);
                    }
                }
            }
        }
        self.dirty_all();
    }

    fn lose_neighbor(&mut self, interface: u32, address: IpAddr) {
        if let Some(circuit) = self.net.circuits.get_mut(&interface) {
            circuit.neighbors.remove(&address);
        }
        for g in self.groups.values_mut() {
            let is_other =
                |i: &u32, a: &mut Asserted| *i != interface || a.metric.address != address;
            g.asserts.retain(is_other);
            for s in g.sources.values_mut() {
                s.asserts.retain(is_other);
            }
        }
        self.dirty_all();
    }

    /// Sections 4.5.1 to 4.5.3
    fn hear_wants(&mut self, interface: u32, m: &JoinPrune, now: Instant) {
        let Some(circuit) = self.net.circuits.get(&interface) else {
            return;
        };
        if m.upstream != circuit.address && !m.upstream.is_unspecified() {
            self.overhear(interface, m, now);
            return;
        }
        let own = circuit.address;
        let is_alone = circuit.neighbors.len() <= 1;
        let (delay, wait) = circuit.delays();
        let wait = if is_alone {
            Duration::ZERO
        } else {
            delay + wait
        };
        let until = now + holdtime(m.holdtime);
        let join = |joins: &mut BTreeMap<u32, Joined>| {
            let old = joins.get(&interface).map_or(until, |j| j.until.max(until));
            let new = Joined {
                until: old,
                prune_at: None,
            };
            joins.insert(interface, new);
        };
        let prune = |joins: &mut BTreeMap<u32, Joined>| {
            if let Some(joined) = joins.get_mut(&interface) {
                joined.prune_at.get_or_insert(now + wait);
            }
        };
        for wants in &m.groups {
            let is_special = self.net.is_source_specific(wants.group);
            let point = self.net.point_of(wants.group);
            let is_shared = |want: &&Want| !matches!(want, Want::Source(_));
            let mut joins: Vec<&Want> = wants.joins.iter().collect();
            joins.sort();
            for want in joins.iter().filter(|w| !(is_special && is_shared(w))) {
                match want {
                    Want::All(at) if point == Some(*at) => {
                        let Some(g) = self.group(wants.group) else {
                            continue;
                        };
                        join(&mut g.joins);
                        g.asserts.remove(&interface);
                        for (address, s) in &mut g.sources {
                            if let Some(p) = s.prunes.get_mut(&interface) {
                                p.is_ending = true;
                            }
                            // Whoever says this may know that the other router is gone.
                            let is_winner = s.asserts.get(&interface);
                            let is_loser = is_winner.is_some_and(|a| a.metric.address != own);
                            if is_loser && !wants.prunes.contains(&Want::Shared(*address)) {
                                s.asserts.remove(&interface);
                            }
                        }
                    }
                    Want::All(_) => {}
                    Want::Source(source) => {
                        if let Some(s) = self.source(wants.group, *source) {
                            join(&mut s.joins);
                            if s.asserts
                                .get(&interface)
                                .is_some_and(|a| a.metric.address != own)
                            {
                                s.asserts.remove(&interface);
                            }
                        }
                    }
                    Want::Shared(source) => {
                        if let Some(s) = self.source(wants.group, *source) {
                            s.prunes.remove(&interface);
                        }
                    }
                }
            }
            for want in wants
                .prunes
                .iter()
                .filter(|w| !(is_special && is_shared(w)))
            {
                match want {
                    Want::All(_) => {
                        if let Some(g) = self.groups.get_mut(&wants.group) {
                            prune(&mut g.joins);
                            self.dirty.insert(wants.group);
                        }
                    }
                    Want::Source(source) => {
                        if let Some(s) = self.source(wants.group, *source) {
                            prune(&mut s.joins);
                        }
                    }
                    Want::Shared(source) => {
                        if let Some(s) = self.source(wants.group, *source) {
                            let new = Pruned {
                                until,
                                prune_at: (!is_alone).then_some(now + wait),
                                is_ending: false,
                            };
                            let pruned = s.prunes.entry(interface).or_insert(new);
                            pruned.is_ending = false;
                            pruned.until = pruned.until.max(until);
                        }
                    }
                }
            }
            if let Some(g) = self.group(wants.group) {
                for s in g.sources.values_mut() {
                    s.prunes.retain(|_, p| !p.is_ending);
                }
            }
        }
        // Without others who may object, a prune is effective at once.
        self.expire(now);
    }

    /// What others on a network ask of our neighbor there (sections 4.5.4 to 4.5.7)
    fn overhear(&mut self, interface: u32, m: &JoinPrune, now: Instant) {
        let Some(circuit) = self.net.circuits.get(&interface) else {
            return;
        };
        let hurry = now + up_to(circuit.delays().1);
        // We can do without a message if everybody listens to those of others.
        let can_wait = !circuit
            .neighbors
            .values()
            .any(|n| n.delay.is_some_and(|d| d.0));
        let period = self.net.cfg.join_interval;
        let wait = now + jitter(period, 1.1, 1.4).min(holdtime(m.holdtime));
        let to = Some((interface, m.upstream));
        let delay = |up: &mut Upstream| {
            if can_wait {
                up.next = up.next.map(|next| next.max(wait));
            }
        };
        for wants in &m.groups {
            let Some(g) = self.groups.get(&wants.group) else {
                continue;
            };
            let targets = g.sources.iter();
            let targets: Vec<_> = targets
                .map(|(_, s)| self.net.shared_source_target(g, s))
                .collect();
            let Some(g) = self.groups.get_mut(&wants.group) else {
                continue;
            };
            let has = |all: &[Want], what: fn(&Want) -> bool| all.iter().any(what);
            let is_all = |w: &Want| matches!(w, Want::All(_));
            if g.up.to == to {
                if has(&wants.joins, is_all) {
                    delay(&mut g.up);
                }
                if has(&wants.prunes, is_all) {
                    g.up.hurry(hurry);
                }
            }
            for ((address, s), target) in g.sources.iter_mut().zip(targets) {
                let (direct, shared) = (Want::Source(*address), Want::Shared(*address));
                let is_pruned = |want| wants.prunes.contains(&want);
                if s.up.to == to {
                    if wants.joins.contains(&direct) {
                        delay(&mut s.up);
                    }
                    if is_pruned(direct) || is_pruned(shared) || has(&wants.prunes, is_all) {
                        s.up.hurry(hurry);
                    }
                }
                if target == to && s.shared == Shared::NotPruned {
                    if wants.joins.contains(&shared) {
                        s.shared_at = None;
                    }
                    if is_pruned(shared) || is_pruned(direct) {
                        s.shared_at = Some(s.shared_at.map_or(hurry, |t| t.min(hurry)));
                    }
                }
            }
        }
    }

    /// Section 4.6
    fn hear_assert(
        &mut self,
        interface: u32,
        group: IpAddr,
        source: Option<IpAddr>,
        theirs: Metric,
        now: Instant,
    ) {
        let local = self.local(group);
        if let Some(source) = source
            && self.source(group, source).is_some()
        {
            let g = &self.groups[&group];
            let s = &g.sources[&source];
            let look = Look {
                net: &self.net,
                group: g,
                local: &local,
            };
            let mine = look.source_metric(source, s, interface);
            let could = look.could_assert_source(source, s, interface);
            let cares = look.cares_for_source(source, s, interface);
            let old = s.asserts.get(&interface).map(|a| a.metric);
            let is_upstream = self.net.source_interface(source) == Some(interface);
            let new = compare(old, mine, theirs, could, cares, false);
            let was_there = old.is_some();
            if let Verdict::Change(new) = new {
                let is_lost = new.is_some_and(|m| m == theirs);
                let is_first = old.is_none();
                let joined = s.up.next.is_some();
                let s = self.source(group, source).expect("it is there");
                if is_lost && is_first && is_upstream && joined {
                    // Its packets are on that network, so the shortest way works.
                    s.is_direct = true;
                }
                self.set_assert(
                    interface,
                    group,
                    Some(source),
                    new,
                    theirs,
                    is_upstream,
                    now,
                );
                return;
            }
            if was_there {
                return;
            }
        }
        let Some(g) = self.group(group) else {
            return;
        };
        let old = g.asserts.get(&interface).map(|a| a.metric);
        let look = Look {
            net: &self.net,
            group: &self.groups[&group],
            local: &local,
        };
        let mine = look.shared_metric(interface);
        let could = look.could_assert_shared(interface);
        let cares = look.cares_for_shared(interface);
        let is_upstream = self.net.point_interface(&self.groups[&group]) == Some(interface);
        if theirs.is_shared
            && let Verdict::Change(new) = compare(old, mine, theirs, could, cares, true)
        {
            self.set_assert(interface, group, None, new, theirs, is_upstream, now);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn set_assert(
        &mut self,
        interface: u32,
        group: IpAddr,
        source: Option<IpAddr>,
        new: Option<Metric>,
        theirs: Metric,
        is_upstream: bool,
        now: Instant,
    ) {
        let is_mine = new.is_some_and(|m| m != theirs);
        if is_mine && let Some(metric) = new {
            self.send_assert(interface, group, source, metric);
        }
        let time = if is_mine {
            ASSERT_TIME - ASSERT_OVERRIDE
        } else {
            ASSERT_TIME
        };
        let Some(g) = self.group(group) else {
            return;
        };
        let asserts = match source {
            Some(source) => &mut g.sources.entry(source).or_default().asserts,
            None => &mut g.asserts,
        };
        match new {
            Some(metric) => {
                let state = Asserted {
                    metric,
                    until: now + time,
                    is_upstream,
                };
                asserts.insert(interface, state);
            }
            None => _ = asserts.remove(&interface),
        }
    }

    fn send_assert(
        &mut self,
        interface: u32,
        group: IpAddr,
        source: Option<IpAddr>,
        metric: Metric,
    ) {
        let message = Message::Assert(packet::Assert {
            group,
            source,
            is_shared: metric.is_shared,
            preference: metric.preference,
            metric: metric.metric,
        });
        self.send(interface, &message);
    }

    /// Section 4.4.2
    fn hear_register(&mut self, from: IpAddr, to: IpAddr, data: &[u8], now: Instant) {
        let Some((source, group)) = packet::pair_of(data) else {
            return;
        };
        if !self.net.own.contains(&to) {
            return;
        }
        let mut must_stop = true;
        if self.net.point_of(group) == Some(to) {
            let keepalive = self.net.cfg.keepalive;
            let goes_direct = self.net.cfg.is_direct;
            if self.source(group, source).is_none() {
                return;
            }
            let local = self.local(group);
            let g = &self.groups[&group];
            let look = Look {
                net: &self.net,
                group: g,
                local: &local,
            };
            let s = &g.sources[&source];
            let has_no_receivers = look.inherited(source, s).is_empty();
            must_stop = s.is_direct || goes_direct && has_no_receivers;
            let is_direct = s.is_direct;
            let s = self.source(group, source).expect("it is there");
            extend(&mut s.registered, now + POINT_KEEPALIVE);
            if is_direct || goes_direct {
                let time = if must_stop {
                    POINT_KEEPALIVE
                } else {
                    keepalive
                };
                s.keepalive = Some(now + time);
            }
        }
        if must_stop {
            let message = Message::RegisterStop { group, source };
            self.out.push(Output::Send {
                interface: 0,
                source: to,
                destination: from,
                data: message.write(to, from),
            });
        }
    }

    /// Section 4.4.1
    fn hear_register_stop(&mut self, group: IpAddr, source: IpAddr, now: Instant) {
        let time = jitter(REGISTER_SUPPRESSION, 0.5, 1.5) - REGISTER_PROBE;
        let Some(g) = self.groups.get_mut(&group) else {
            return;
        };
        for (address, s) in &mut g.sources {
            let is_meant = *address == source || source.is_unspecified();
            if is_meant && matches!(s.register, Register::Join | Register::Pending(_)) {
                s.register = Register::Prune(now + time);
                self.dirty.insert(group);
            }
        }
    }

    /// A packet that the kernel wants to have sent to the rendezvous point
    pub fn encapsulate(&mut self, source: IpAddr, group: IpAddr, packet: Vec<u8>) {
        let Some(g) = self.groups.get(&group) else {
            return;
        };
        let is_joined = |s: &Source| s.register == Register::Join;
        if g.sources.get(&source).is_some_and(is_joined) {
            self.send_register(g.point, source, false, packet);
        }
    }

    fn send_register(
        &mut self,
        point: Option<IpAddr>,
        source: IpAddr,
        is_null: bool,
        packet: Vec<u8>,
    ) {
        let Some(destination) = point else {
            return;
        };
        let interface = self.net.source_interface(source);
        let circuit = interface.and_then(|i| self.net.circuits.get(&i));
        let is_usable = |a: &IpAddr| !matches!(a, IpAddr::V6(a) if a.is_unicast_link_local());
        let address = self.net.cfg.register_source.or_else(|| {
            let mut all = circuit?.nets.iter().map(IpNet::addr);
            all.find(is_usable)
        });
        if let Some(from) = address {
            let message = Message::Register { is_null, packet };
            self.out.push(Output::Send {
                interface: 0,
                source: from,
                destination,
                data: message.write(from, destination),
            });
        }
    }

    /// Packets have arrived on an interface (section 4.2).
    pub fn data(&mut self, source: IpAddr, group: IpAddr, from: u32, now: Instant) {
        if self.source(group, source).is_none() {
            return;
        }
        let keepalive = now + self.net.cfg.keepalive;
        let local = self.local(group);
        let look = |engine: &Self, f: &dyn Fn(&Look<'_>, &Source) -> bool| {
            let g = &engine.groups[&group];
            let look = Look {
                net: &engine.net,
                group: g,
                local: &local,
            };
            f(&look, &g.sources[&source])
        };
        let is_shortest = self.net.source_interface(source) == Some(from);
        let is_joined = look(self, &|l, s| {
            s.up.next.is_some() && !l.inherited(source, s).is_empty()
        });
        let is_here = self.net.is_connected(source);
        let s = self.source(group, source).expect("it is there");
        s.seen = Some(keepalive);
        if is_shortest && (is_here || is_joined) {
            s.keepalive = Some(keepalive);
        }
        // This may only become possible because of what follows.
        for _ in 0..2 {
            if look(self, &|l, s| l.is_on_shortest_way(source, s, from)) {
                self.source(group, source).expect("it is there").is_direct = true;
            }
            let goes_direct = self.net.cfg.is_direct;
            let should_switch = look(self, &|l, s| {
                let is_shared = l.net.point_interface(l.group) == Some(from) && !s.is_direct;
                goes_direct && is_shared && s.keepalive.is_none() && l.has_receivers(source, s)
            });
            if should_switch {
                self.source(group, source).expect("it is there").keepalive = Some(keepalive);
            }
        }
        self.object(source, group, from, &local, now);
        self.settle(now);
    }

    /// Packets come from an interface that we send them to: somebody else does so as well.
    fn object(
        &mut self,
        source: IpAddr,
        group: IpAddr,
        from: u32,
        local: &BTreeMap<u32, Wanted>,
        now: Instant,
    ) {
        let g = &self.groups[&group];
        let s = &g.sources[&source];
        let look = Look {
            net: &self.net,
            group: g,
            local,
        };
        let is_free = |asserts: &BTreeMap<u32, Asserted>| !asserts.contains_key(&from);
        let (name, metric) = if s.is_direct {
            let could = look.could_assert_source(source, s, from);
            if !could || !is_free(&s.asserts) {
                return;
            }
            (Some(source), look.direct_metric(source, from))
        } else {
            let is_out = look.inherited_shared(source, s).contains(&from);
            if !is_out || !look.could_assert_shared(from) || !is_free(&g.asserts) {
                return;
            }
            (None, look.shared_metric(from))
        };
        let nobody = Metric {
            address: source,
            ..metric
        };
        self.set_assert(from, group, name, Some(metric), nobody, false, now);
    }

    /// How many packets the kernel has forwarded for a route
    pub fn set_packets(&mut self, source: IpAddr, group: IpAddr, packets: u64, now: Instant) {
        let g = self.groups.get_mut(&group);
        let Some(s) = g.and_then(|g| g.sources.get_mut(&source)) else {
            return;
        };
        let is_more = packets > s.packets;
        s.packets = packets;
        if let Some((from, _)) = s.route.clone().filter(|_| is_more) {
            self.data(source, group, from, now);
        }
    }

    pub fn routes(&self) -> impl Iterator<Item = (IpAddr, IpAddr, &(u32, Interfaces))> {
        self.groups.iter().flat_map(|(group, g)| {
            let sources = g.sources.iter();
            sources.filter_map(|(source, s)| Some((*source, *group, s.route.as_ref()?)))
        })
    }

    /// The sources that others should hear of from us, as we are their rendezvous point
    pub fn local_sources(&self) -> impl Iterator<Item = (IpAddr, IpAddr)> {
        let groups = self.groups.iter().filter(|(_, g)| self.net.is_point(g));
        groups.flat_map(|(group, g)| {
            let sources = g.sources.iter().filter(|(address, s)| {
                s.keepalive.is_some()
                    && (s.registered.is_some() || self.net.is_connected(**address))
            });
            sources.map(|(source, _)| (*source, *group))
        })
    }

    /// Somebody else knows this source.
    pub fn announce(&mut self, source: IpAddr, group: IpAddr, until: Option<Instant>) {
        let g = self.groups.get(&group);
        if until.is_none() && !g.is_some_and(|g| g.sources.contains_key(&source)) {
            return;
        }
        if let Some(s) = self.source(group, source) {
            s.announced = until;
        }
    }

    // Time

    pub fn tick(&mut self, now: Instant) {
        let interfaces: Vec<u32> = self.net.circuits.keys().copied().collect();
        for index in interfaces {
            let circuit = &self.net.circuits[&index];
            let neighbors = circuit.neighbors.iter();
            let gone = neighbors.filter(|(_, n)| is_over(n.until, now));
            let gone: Vec<IpAddr> = gone.map(|(address, _)| *address).collect();
            for address in gone {
                self.lose_neighbor(index, address);
            }
            if self.net.circuits[&index].next_hello <= now {
                self.greet(index, None);
            }
            if let Some(circuit) = self.net.circuits.get_mut(&index)
                && circuit.next_hello <= now
            {
                let interval = Duration::from_secs(circuit.cfg.hello_interval.into());
                circuit.next_hello = now + interval;
            }
            self.follow_hosts(index, now);
        }
        self.expire(now);
        self.settle(now);
    }

    fn greet(&mut self, index: u32, holdtime: Option<u16>) {
        let Some(circuit) = self.net.circuits.get_mut(&index) else {
            return;
        };
        circuit.is_new = false;
        if circuit.cfg.passive {
            return;
        }
        let others = circuit.nets.iter().map(IpNet::addr);
        let interval = u32::from(circuit.cfg.hello_interval);
        let hello = Message::Hello(Hello {
            holdtime: Some(holdtime.unwrap_or((interval * 7 / 2).min(0xfffe) as u16)),
            delay: Some((false, 500, 2500)),
            priority: Some(circuit.cfg.priority),
            generation: Some(circuit.generation),
            addresses: others.filter(|a| *a != circuit.address).collect(),
        });
        let (source, destination) = (circuit.address, all_routers(self.net.cfg.is_v6));
        self.out.push(Output::Send {
            interface: index,
            source,
            destination,
            data: hello.write(source, destination),
        });
    }

    fn send(&mut self, interface: u32, message: &Message) {
        let Some(circuit) = self.net.circuits.get(&interface) else {
            return;
        };
        let (source, destination) = (circuit.address, all_routers(self.net.cfg.is_v6));
        if circuit.cfg.passive {
            return;
        }
        // Nobody listens to somebody who has not introduced themself.
        if circuit.is_new {
            self.greet(interface, None);
        }
        self.out.push(Output::Send {
            interface,
            source,
            destination,
            data: message.write(source, destination),
        });
    }

    /// Tells everybody that we go.
    pub fn stop(&mut self) {
        let interfaces: Vec<u32> = self.net.circuits.keys().copied().collect();
        for index in interfaces {
            self.greet(index, Some(0));
        }
    }

    /// Removes what is too old.
    fn expire(&mut self, now: Instant) {
        // The echo of a prune is for those who have not heard the prune itself.
        let mut echoes = Vec::new();
        let mut resend = Vec::new();
        let mut nulls = Vec::new();
        for (group, g) in &mut self.groups {
            let mut is_changed = false;
            let mut check = |joins: &mut BTreeMap<u32, Joined>, want: Option<Want>| {
                joins.retain(|interface, j| {
                    let is_pruned = is_over(j.prune_at, now);
                    if let Some(want) = want.filter(|_| is_pruned) {
                        echoes.push((*interface, *group, want));
                    }
                    let is_gone = is_pruned || j.until <= now;
                    is_changed |= is_gone;
                    !is_gone
                });
            };
            check(&mut g.joins, g.point.map(Want::All));
            for (address, s) in &mut g.sources {
                check(&mut s.joins, Some(Want::Source(*address)));
            }
            let mut check = |asserts: &mut BTreeMap<u32, Asserted>, source: Option<IpAddr>| {
                let over = asserts.iter().filter(|(_, a)| a.until <= now);
                let over: Vec<u32> = over.map(|(i, _)| *i).collect();
                for i in over {
                    let own = circuit_address(&self.net, i);
                    match asserts.get_mut(&i) {
                        // It is still so if we have won.
                        Some(a) if a.metric.address == own => {
                            a.until = now + ASSERT_TIME - ASSERT_OVERRIDE;
                            resend.push((i, *group, source, a.metric));
                        }
                        _ => {
                            asserts.remove(&i);
                            is_changed = true;
                        }
                    }
                }
            };
            check(&mut g.asserts, None);
            for (address, s) in &mut g.sources {
                check(&mut s.asserts, Some(*address));
            }
            is_changed |= is_over(g.up.next, now);
            for (address, s) in &mut g.sources {
                s.prunes.retain(|_, p| {
                    is_changed |= p.until <= now;
                    p.until > now
                });
                for p in s.prunes.values_mut().filter(|p| is_over(p.prune_at, now)) {
                    p.prune_at = None;
                    is_changed = true;
                }
                for time in [
                    &mut s.keepalive,
                    &mut s.registered,
                    &mut s.announced,
                    &mut s.seen,
                ] {
                    if is_over(*time, now) {
                        *time = None;
                        is_changed = true;
                    }
                }
                is_changed |= is_over(s.up.next, now) || is_over(s.shared_at, now);
                match s.register {
                    Register::Prune(until) if until <= now => {
                        s.register = Register::Pending(now + REGISTER_PROBE);
                        nulls.push((g.point, *address, *group));
                    }
                    Register::Pending(until) if until <= now => {
                        s.register = Register::Join;
                        is_changed = true;
                    }
                    _ => {}
                }
            }
            if is_changed {
                self.dirty.insert(*group);
            }
        }
        for (interface, group, want) in echoes {
            let circuit = &self.net.circuits.get(&interface);
            if let Some(own) = circuit.filter(|c| c.neighbors.len() > 1).map(|c| c.address) {
                let letter = self.letters.entry((interface, own)).or_default();
                letter.entry(group).or_default().prunes.insert(want);
            }
        }
        for (interface, group, source, metric) in resend {
            self.send_assert(interface, group, source, metric);
        }
        for (point, source, group) in nulls {
            let packet = packet::null_packet(source, group);
            self.send_register(point, source, true, packet);
        }
    }

    // What follows

    /// Goes through the state machines of all groups that have changed.
    pub fn settle(&mut self, now: Instant) {
        while let Some(group) = self.dirty.pop_first() {
            let local = self.local(group);
            let Some(mut g) = self.groups.remove(&group) else {
                continue;
            };
            g.point = self.net.point_of(group);
            // One state machine can have an effect on another one.
            for _ in 0..8 {
                if !self.step(group, &mut g, &local, now) {
                    break;
                }
            }
            self.set_routes(group, &mut g, &local);
            let is_wanted = !local.is_empty();
            g.sources.retain(|address, s| {
                let is_named = local.values().any(|w| w.sources.contains(address));
                !s.is_idle() || is_named
            });
            let is_idle = g.sources.is_empty() && g.joins.is_empty() && g.asserts.is_empty();
            if !is_idle || is_wanted || g.up.next.is_some() {
                self.groups.insert(group, g);
            }
        }
        self.send_letters();
    }

    /// Returns whether something has changed.
    fn step(
        &mut self,
        group: IpAddr,
        g: &mut Group,
        local: &BTreeMap<u32, Wanted>,
        now: Instant,
    ) -> bool {
        let before = g.clone();
        self.follow_shared(group, g, local, now);
        let sources: Vec<IpAddr> = g.sources.keys().copied().collect();
        for source in sources {
            self.follow_source(group, g, source, local, now);
        }
        // Times do not count: they can always be a bit different.
        let state = |g: &Group| {
            let sources = g.sources.values().map(|s| {
                let asserts: Vec<_> = s.asserts.iter().map(|(i, a)| (*i, a.metric)).collect();
                let register = std::mem::discriminant(&s.register);
                (
                    s.up.to,
                    s.up.next.is_some(),
                    s.is_direct,
                    s.shared,
                    asserts,
                    register,
                )
            });
            let asserts: Vec<_> = g.asserts.iter().map(|(i, a)| (*i, a.metric)).collect();
            (
                g.up.to,
                g.up.next.is_some(),
                asserts,
                sources.collect::<Vec<_>>(),
            )
        };
        state(&before) != state(g)
    }

    fn write(&mut self, to: Option<(u32, IpAddr)>, group: IpAddr, want: Want, is_join: bool) {
        let Some(to) = to else {
            return;
        };
        let letter = self.letters.entry(to).or_default();
        let wants = letter.entry(group).or_default();
        // The last word counts.
        if is_join {
            wants.prunes.remove(&want);
            wants.joins.insert(want);
        } else {
            wants.joins.remove(&want);
            wants.prunes.insert(want);
        }
    }

    /// The upstream state machine, for a group or for a source
    #[allow(clippy::too_many_arguments)]
    fn follow_upstream(
        &mut self,
        up: &mut Upstream,
        group: IpAddr,
        want: Want,
        is_wanted: bool,
        target: Option<(u32, IpAddr)>,
        is_asserted: bool,
        now: Instant,
    ) {
        let period = self.net.cfg.join_interval;
        let was_wanted = up.next.is_some();
        if !is_wanted {
            if was_wanted {
                self.write(up.to, group, want, false);
                *up = Upstream::default();
            }
            return;
        }
        if was_wanted && up.to != target {
            let is_same_link = up.to.map(|t| t.0) == target.map(|t| t.0);
            if is_same_link && (is_asserted || up.is_asserted) && target.is_some() {
                let interface = target.map_or(TUNNEL, |t| t.0);
                let delays = self.net.circuits.get(&interface).map(Circuit::delays);
                up.hurry(now + up_to(delays.unwrap_or_default().1));
            } else {
                self.write(up.to, group, want, false);
                up.next = Some(now);
            }
        }
        up.to = target;
        up.is_asserted = is_asserted;
        if !was_wanted || is_over(up.next, now) {
            self.write(target, group, want, true);
            up.next = Some(now + period);
        }
    }

    fn follow_shared(
        &mut self,
        group: IpAddr,
        g: &mut Group,
        local: &BTreeMap<u32, Wanted>,
        now: Instant,
    ) {
        let look = Look {
            net: &self.net,
            group: g,
            local,
        };
        let is_wanted = look.wants_shared();
        let target = self.net.shared_target(g);
        let interface = self.net.point_interface(g);
        let is_asserted = interface.is_some_and(|i| {
            let own = circuit_address(&self.net, i);
            g.asserts.get(&i).is_some_and(|a| a.metric.address != own)
        });
        let mut over = Vec::new();
        for (i, state) in &g.asserts {
            let own = circuit_address(&self.net, *i);
            let is_over = if state.metric.address == own {
                !look.could_assert_shared(*i)
            } else {
                !look.cares_for_shared(*i)
                    || look.shared_metric(*i).is_better_than(&state.metric)
                    || state.is_upstream && interface != Some(*i)
            };
            if is_over {
                over.push((*i, state.metric.address == own));
            }
        }
        for (i, was_won) in over {
            g.asserts.remove(&i);
            if was_won {
                self.cancel_assert(i, group, None);
            }
        }
        if let Some(point) = g.point.or_else(|| Some(g.up.to?.1)) {
            let mut up = std::mem::take(&mut g.up);
            let want = Want::All(point);
            self.follow_upstream(&mut up, group, want, is_wanted, target, is_asserted, now);
            g.up = up;
        }
    }

    fn cancel_assert(&mut self, interface: u32, group: IpAddr, source: Option<IpAddr>) {
        let nothing = Metric {
            is_shared: true,
            preference: INFINITE,
            metric: u32::MAX,
            address: group,
        };
        self.send_assert(interface, group, source, nothing);
    }

    fn follow_source(
        &mut self,
        group: IpAddr,
        g: &mut Group,
        source: IpAddr,
        local: &BTreeMap<u32, Wanted>,
        now: Instant,
    ) {
        // Everything is computed with the source still in the group.
        let Some(mut s) = g.sources.get(&source).cloned() else {
            return;
        };
        let look = Look {
            net: &self.net,
            group: g,
            local,
        };
        match (look.could_register(source, &s), s.register) {
            (true, Register::No) => s.register = Register::Join,
            (false, _) => s.register = Register::No,
            _ => {}
        }
        let is_wanted = look.wants_source(source, &s);
        let interface = self.net.source_interface(source);
        if !is_wanted {
            s.is_direct = false;
        } else if self.net.is_connected(source) {
            s.is_direct = true;
        }
        let is_loser = |i: Option<u32>, s: &Source| {
            i.is_some_and(|i| {
                let own = circuit_address(&self.net, i);
                s.asserts.get(&i).is_some_and(|a| a.metric.address != own)
            })
        };
        let is_asserted = is_loser(interface, &s);
        let target = self.net.source_target(source, &s);
        let shared_target = self.net.shared_target(g);
        let apart = self.net.shared_source_target(g, &s);
        let is_apart = apart != shared_target;
        let is_joined = look.wants_shared();
        let is_pruned = is_joined && look.wants_no_shared(source, &s);

        let mut over = Vec::new();
        for (i, state) in &s.asserts {
            let own = circuit_address(&self.net, *i);
            let is_over = if state.metric.address == own {
                !look.could_assert_source(source, &s, *i)
            } else {
                !look.cares_for_source(source, &s, *i)
                    || look
                        .source_metric(source, &s, *i)
                        .is_better_than(&state.metric)
                    || state.is_upstream && interface != Some(*i)
            };
            if is_over {
                over.push((*i, state.metric.address == own));
            }
        }
        for (i, was_won) in over {
            s.asserts.remove(&i);
            if was_won {
                self.cancel_assert(i, group, Some(source));
            }
        }

        let mut up = std::mem::take(&mut s.up);
        let want = Want::Source(source);
        self.follow_upstream(&mut up, group, want, is_wanted, target, is_asserted, now);
        s.up = up;

        // Section 4.5.7
        let want = Want::Shared(source);
        match (s.shared, is_joined, is_pruned) {
            (_, false, _) => {
                s.shared = Shared::NotJoined;
                s.shared_at = None;
            }
            (Shared::NotJoined, true, true) => s.shared = Shared::Pruned,
            (Shared::NotJoined, true, false) => s.shared = Shared::NotPruned,
            (Shared::Pruned, true, false) => {
                s.shared = Shared::NotPruned;
                self.write(apart, group, want, true);
            }
            (Shared::NotPruned, true, true) => {
                s.shared = Shared::Pruned;
                s.shared_at = None;
                self.write(apart, group, want, false);
            }
            _ => {}
        }
        if s.shared == Shared::NotPruned {
            if s.is_shared_apart && !is_apart {
                extend(&mut s.shared_at, now);
            }
            if is_over(s.shared_at, now) {
                s.shared_at = None;
                if !is_apart {
                    self.write(apart, group, want, true);
                }
            }
        }
        s.is_shared_apart = is_apart;
        g.sources.insert(source, s);
    }

    fn set_routes(&mut self, group: IpAddr, g: &mut Group, local: &BTreeMap<u32, Wanted>) {
        let mut new = Vec::new();
        for (source, s) in &g.sources {
            let look = Look {
                net: &self.net,
                group: g,
                local,
            };
            let route = look.route(*source, s).filter(|_| s.seen.is_some());
            if route != s.route {
                new.push((*source, route));
            }
        }
        for (source, route) in new {
            self.out.push(match route.clone() {
                Some((from, to)) => Output::Route {
                    source,
                    group,
                    from,
                    to,
                },
                None => Output::Forget { source, group },
            });
            if let Some(s) = g.sources.get_mut(&source) {
                if route.is_none() {
                    s.packets = 0;
                }
                s.route = route;
            }
        }
    }

    fn send_letters(&mut self) {
        for ((interface, upstream), mut groups) in std::mem::take(&mut self.letters) {
            for (group, wants) in &mut groups {
                let is_all = |w: &Want| matches!(w, Want::All(_));
                let Some(g) = self.groups.get(group) else {
                    continue;
                };
                // Everything, but not those that we get from somewhere else or do not want
                if wants.joins.iter().any(is_all) {
                    let local = self.local(*group);
                    let look = Look {
                        net: &self.net,
                        group: g,
                        local: &local,
                    };
                    for (source, s) in &g.sources {
                        if look.is_pruned_from_shared(*source, s) {
                            wants.joins.remove(&Want::Shared(*source));
                            wants.prunes.insert(Want::Shared(*source));
                        }
                    }
                }
            }
            let holdtime = (self.net.cfg.join_interval.as_secs() * 7 / 2).min(0xfffe) as u16;
            let mut message = JoinPrune {
                upstream,
                holdtime,
                groups: Vec::new(),
            };
            let mut count = 0;
            for (group, wants) in groups {
                let wants = GroupWants {
                    group,
                    joins: wants.joins.into_iter().collect(),
                    prunes: wants.prunes.into_iter().collect(),
                };
                let size = wants.joins.len() + wants.prunes.len();
                if count + size > MAX_WANTS && count > 0 {
                    self.send(interface, &Message::JoinPrune(message.clone()));
                    message.groups.clear();
                    count = 0;
                }
                message.groups.push(wants);
                count += size + 1;
            }
            self.send(interface, &Message::JoinPrune(message));
        }
    }

    // Questions

    pub fn neighbor_count(&self) -> usize {
        self.net.circuits.values().map(|c| c.neighbors.len()).sum()
    }

    pub fn group_count(&self) -> usize {
        self.groups.len()
    }

    fn interface_name(&self, index: u32) -> String {
        match self.net.circuits.get(&index) {
            Some(circuit) => circuit.name.clone(),
            None if index == TUNNEL => "register".into(),
            None => index.to_string(),
        }
    }

    pub fn details(&self, now: Instant) -> Vec<Section> {
        let ago = |t: Instant| format!("{}s", now.saturating_duration_since(t).as_secs());
        let left = |t: Instant| format!("{}s", t.saturating_duration_since(now).as_secs());
        let interfaces = self.net.circuits.values().map(|c| {
            let querier = c.querier.as_ref();
            vec![
                c.name.clone(),
                c.address.to_string(),
                c.designated().to_string(),
                querier.map_or("-".into(), |q| {
                    q.other_querier().unwrap_or(q.address()).to_string()
                }),
                querier.map_or(0, |q| q.groups().count()).to_string(),
            ]
        });
        let neighbors = self.net.circuits.values().flat_map(|c| {
            c.neighbors.iter().map(move |(address, n)| {
                vec![
                    address.to_string(),
                    c.name.clone(),
                    n.priority.map_or("-".into(), |p| p.to_string()),
                    ago(n.since),
                    n.until.map_or("never".into(), left),
                ]
            })
        });
        let members = self.net.circuits.values().flat_map(|c| {
            let groups = c.querier.iter().flat_map(Querier::groups);
            groups.map(move |(group, wanted)| {
                let list = |all: &BTreeSet<IpAddr>| {
                    let all: Vec<_> = all.iter().map(ToString::to_string).collect();
                    all.join(" ")
                };
                let what = match (wanted.all, wanted.except.is_empty()) {
                    (true, true) => "all".to_string(),
                    (true, false) => format!("all but {}", list(&wanted.except)),
                    (false, _) => list(&wanted.sources),
                };
                vec![group.to_string(), c.name.clone(), what]
            })
        });
        let names = |all: &Interfaces| {
            let all: Vec<_> = all.iter().map(|i| self.interface_name(*i)).collect();
            if all.is_empty() {
                "-".into()
            } else {
                all.join(" ")
            }
        };
        let neighbor = |to: Option<(u32, IpAddr)>| match to {
            Some((i, address)) => format!("{address} on {}", self.interface_name(i)),
            None => "-".into(),
        };
        let mut trees = Vec::new();
        for (group, g) in &self.groups {
            let local = self.local(*group);
            let look = Look {
                net: &self.net,
                group: g,
                local: &local,
            };
            if g.up.next.is_some() {
                trees.push(vec![
                    group.to_string(),
                    "*".into(),
                    g.point.map_or("-".into(), |p| p.to_string()),
                    "shared".into(),
                    neighbor(g.up.to),
                    names(&look.immediate_shared()),
                ]);
            }
            for (source, s) in &g.sources {
                let (from, to) = s
                    .route
                    .clone()
                    .or_else(|| look.route(*source, s))
                    .unwrap_or_default();
                let is_shared = !s.is_direct && g.point.is_some();
                let mut state = if is_shared { "shared" } else { "shortest" }.to_string();
                match s.register {
                    Register::No => {}
                    Register::Join => state += ", registering",
                    Register::Prune(_) | Register::Pending(_) => state += ", registered",
                }
                if s.announced.is_some() {
                    state += ", announced";
                }
                trees.push(vec![
                    group.to_string(),
                    source.to_string(),
                    self.interface_name(from),
                    state,
                    neighbor(s.up.to),
                    names(&to),
                ]);
            }
        }
        vec![
            Section::new(
                "Interfaces",
                &["Interface", "Address", "DR", "Querier", "Groups"],
                interfaces,
            ),
            Section::new(
                "Neighbors",
                &["Neighbor", "Interface", "Priority", "Since", "Expires"],
                neighbors,
            ),
            Section::new("Hosts", &["Group", "Interface", "Sources"], members),
            Section::new(
                "Trees",
                &["Group", "Source", "From", "State", "Asked", "To"],
                trees,
            ),
        ]
    }
}

fn circuit_address(net: &Net, interface: u32) -> IpAddr {
    let circuit = net.circuits.get(&interface);
    circuit.map_or(std::net::Ipv4Addr::UNSPECIFIED.into(), |c| c.address)
}

enum Verdict {
    Nothing,
    /// Who forwards from now on: we if it is our metric
    Change(Option<Metric>),
}

/// The tables in sections 4.6.1 and 4.6.2
fn compare(
    old: Option<Metric>,
    mine: Metric,
    theirs: Metric,
    could: bool,
    cares: bool,
    is_shared: bool,
) -> Verdict {
    let is_mine = |m: &Metric| m.address == mine.address;
    // A shared one is no better than one that is about the source.
    let is_inferior = could && mine.is_better_than(&theirs);
    let is_acceptable = !theirs.is_infinite() && theirs.is_better_than(&mine);
    let fits = theirs.is_shared == is_shared;
    match old {
        None if is_inferior || could && !is_shared && theirs.is_shared => {
            Verdict::Change(Some(mine))
        }
        None if is_acceptable && fits && cares => Verdict::Change(Some(theirs)),
        Some(winner) if is_mine(&winner) => {
            if is_acceptable {
                Verdict::Change(Some(theirs))
            } else {
                Verdict::Change(Some(mine))
            }
        }
        Some(winner) if winner.address == theirs.address => {
            Verdict::Change((is_acceptable && fits).then_some(theirs))
        }
        Some(winner) if !theirs.is_infinite() && theirs.is_better_than(&winner) => {
            Verdict::Change(Some(theirs))
        }
        _ => Verdict::Nothing,
    }
}
