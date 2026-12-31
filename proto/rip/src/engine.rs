//! What the routers tell each other and which way that leads to

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use ipnet::IpNet;
use iris_auth::RipAuth;
use iris_core::{Section, jitter};
use iris_types::{InterfaceInfo, NetAddr, Nexthop, interface_matches, is_routable};

use crate::packet::{Command, Entry, INFINITY, Message, Proof};

pub const PORT_V4: u16 = 520;
pub const PORT_V6: u16 = 521;

/// How to tell a neighbor about routes that lead through it (RFC 2453 3.4.3)
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SplitHorizon {
    /// Say that there is no way here.
    #[default]
    Poison,
    /// Say nothing.
    Quiet,
    Off,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceSettings {
    pub pattern: String,
    /// What the way through it costs
    pub metric: u8,
    /// Its networks are announced to others, but nobody is talked to there.
    pub passive: bool,
    pub split_horizon: SplitHorizon,
    pub auth: RipAuth,
}

#[derive(Debug, Clone)]
pub struct Settings {
    pub is_v6: bool,
    pub interfaces: Vec<InterfaceSettings>,
    pub update: Duration,
    pub timeout: Duration,
    pub garbage: Duration,
}

/// A route from the table that others get to know
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Export {
    pub metric: u8,
    pub tag: u16,
    pub next_hop: Option<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    pub interface: u32,
    pub source: IpAddr,
    pub destination: SocketAddr,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub metric: u8,
    pub tag: u16,
    pub hops: Vec<Nexthop>,
    pub from: IpAddr,
}

struct Interface {
    name: String,
    settings: InterfaceSettings,
    /// Our address there, which has to be a link-local one for RIPng
    address: IpAddr,
    networks: BTreeSet<IpNet>,
    mtu: u32,
}

/// An interface, and a router there
type Neighbor = (u32, IpAddr);

struct Learned {
    metric: u8,
    tag: u16,
    /// Another router that is better than the neighbor itself
    next_hop: Option<IpAddr>,
    until: Instant,
}

/// What neighbors get to know about a network
struct Announced {
    metric: u8,
    tag: u16,
    /// The interfaces that lead there
    through: BTreeSet<u32>,
    next_hop: Option<IpAddr>,
    changed: bool,
    /// When to forget that it is gone
    forget: Option<Instant>,
}

struct Heard {
    last: Instant,
    proof: Option<Proof>,
    bad: u64,
}

pub struct Engine {
    settings: Settings,
    interfaces: BTreeMap<u32, Interface>,
    learned: BTreeMap<IpNet, BTreeMap<Neighbor, Learned>>,
    exports: BTreeMap<IpNet, Export>,
    announced: BTreeMap<IpNet, Announced>,
    neighbors: BTreeMap<Neighbor, Heard>,
    outputs: Vec<Output>,
    next_update: Instant,
    /// Changes have to wait until then (RFC 2453 3.10.1).
    quiet_until: Instant,
    /// Networks to look at again
    dirty: BTreeSet<IpNet>,
    /// For signatures. It never gets lower, even if this process starts again.
    sequence: u32,
}

fn network(prefix: IpNet) -> NetAddr {
    match prefix {
        IpNet::V4(net) => NetAddr::V4(net),
        IpNet::V6(net) => NetAddr::V6(net),
    }
}

impl Engine {
    pub fn new(settings: Settings, sequence: u32, now: Instant) -> Self {
        Self {
            settings,
            interfaces: BTreeMap::new(),
            learned: BTreeMap::new(),
            exports: BTreeMap::new(),
            announced: BTreeMap::new(),
            neighbors: BTreeMap::new(),
            outputs: Vec::new(),
            next_update: now,
            quiet_until: now,
            dirty: BTreeSet::new(),
            sequence,
        }
    }

    pub fn port(&self) -> u16 {
        if self.settings.is_v6 {
            PORT_V6
        } else {
            PORT_V4
        }
    }

    /// Where all routers of a link listen
    pub fn group(&self) -> IpAddr {
        match self.settings.is_v6 {
            true => IpAddr::from([0xff02, 0, 0, 0, 0, 0, 0, 9]),
            false => IpAddr::from([224, 0, 0, 9]),
        }
    }

    /// The interfaces to listen on
    pub fn listens(&self) -> BTreeSet<u32> {
        let active = self.interfaces.iter().filter(|(_, i)| !i.settings.passive);
        active.map(|(index, _)| *index).collect()
    }

    fn interface(&self, info: &InterfaceInfo) -> Option<Interface> {
        let mut settings = self.settings.interfaces.iter();
        let settings = settings.find(|s| interface_matches(&s.pattern, &info.name))?;
        let is_v6 = self.settings.is_v6;
        let is_own = |a: &IpAddr| match a {
            IpAddr::V4(_) => !is_v6,
            IpAddr::V6(a) => is_v6 && a.is_unicast_link_local(),
        };
        let address = info.own_addresses().find(is_own);
        // Where nobody is talked to, it does not need one.
        let address = address.or(settings.passive.then_some(self.group()))?;
        let networks = info.addrs.iter().filter_map(|a| match a {
            NetAddr::V4(net) if !is_v6 => Some(IpNet::V4(net.trunc())),
            NetAddr::V6(net) if is_v6 => Some(IpNet::V6(net.trunc())),
            _ => None,
        });
        let networks = networks.filter(is_routable);
        let is_usable = info.up && (info.carrier || info.loopback);
        is_usable.then(|| Interface {
            name: info.name.clone(),
            settings: settings.clone(),
            address,
            networks: networks.collect(),
            mtu: info.mtu,
        })
    }

    pub fn set_interfaces(&mut self, all: &[InterfaceInfo], now: Instant) {
        let new: BTreeMap<_, _> = all
            .iter()
            .filter_map(|info| Some((info.index, self.interface(info)?)))
            .collect();
        let old = std::mem::replace(&mut self.interfaces, new);
        let networks = |all: &BTreeMap<u32, Interface>| -> BTreeSet<IpNet> {
            all.values().flat_map(|i| i.networks.clone()).collect()
        };
        let (before, after) = (networks(&old), networks(&self.interfaces));
        self.dirty.extend(before.symmetric_difference(&after));
        for (&index, i) in &old {
            let is_same = self
                .interfaces
                .get(&index)
                .is_some_and(|n| (&n.name, n.address) == (&i.name, i.address));
            if !is_same {
                self.forget(|(interface, _)| interface == index);
            }
        }
        for index in self.listens() {
            if old.get(&index).map(|i| i.address) != Some(self.interfaces[&index].address) {
                self.send(index, None, &Message::request_all());
                self.send_routes(index, None, false);
            }
        }
        self.poll(now);
    }

    /// Drops what neighbors have said.
    fn forget(&mut self, is_gone: impl Fn(Neighbor) -> bool) {
        self.neighbors.retain(|n, _| !is_gone(*n));
        for (prefix, all) in &mut self.learned {
            let before = all.len();
            all.retain(|n, _| !is_gone(*n));
            if all.len() != before {
                self.dirty.insert(*prefix);
            }
        }
    }

    pub fn set_export(&mut self, prefix: NetAddr, export: Option<Export>) {
        let prefix = match prefix {
            NetAddr::V4(net) if !self.settings.is_v6 => IpNet::V4(net),
            NetAddr::V6(net) if self.settings.is_v6 => IpNet::V6(net),
            _ => return,
        };
        let export = export.filter(|_| is_routable(&prefix));
        let before = match export {
            Some(new) => self.exports.insert(prefix, new),
            None => self.exports.remove(&prefix),
        };
        if before.as_ref() != self.exports.get(&prefix) {
            self.dirty.insert(prefix);
        }
    }

    /// The best that neighbors have for a network. If several ways are as good, all of them.
    fn best(&self, prefix: &IpNet) -> Option<(u8, Vec<(Neighbor, &Learned)>)> {
        let all = self.learned.get(prefix)?;
        let metric = all.values().map(|l| l.metric).min()?;
        let best = all.iter().filter(|(_, l)| l.metric == metric);
        (metric < INFINITY).then(|| (metric, best.map(|(n, l)| (*n, l)).collect()))
    }

    /// What there is to say about a network now
    fn current(&self, prefix: &IpNet) -> Option<Announced> {
        let mut own = self.interfaces.iter();
        let connected = own.find(|(_, i)| i.networks.contains(prefix));
        let (metric, tag, through, next_hop) = if let Some((index, i)) = connected {
            (i.settings.metric, 0, [*index].into(), None)
        } else if let Some(export) = self.exports.get(prefix) {
            (export.metric, export.tag, BTreeSet::new(), export.next_hop)
        } else {
            let (metric, best) = self.best(prefix)?;
            let through = best.iter().map(|((index, _), _)| *index).collect();
            (metric, best[0].1.tag, through, None)
        };
        Some(Announced {
            metric,
            tag,
            through,
            next_hop,
            changed: true,
            forget: None,
        })
    }

    fn refresh(&mut self, now: Instant) {
        for prefix in std::mem::take(&mut self.dirty) {
            if self.learned.get(&prefix).is_some_and(BTreeMap::is_empty) {
                self.learned.remove(&prefix);
            }
            let new = self.current(&prefix).filter(|new| new.metric < INFINITY);
            let old = self.announced.get_mut(&prefix);
            match (old, new) {
                (None, None) => {}
                (Some(old), None) => {
                    if old.forget.is_none() {
                        old.metric = INFINITY;
                        old.changed = true;
                        old.forget = Some(now + self.settings.garbage);
                    }
                }
                (old, Some(mut new)) => {
                    if let Some(old) = old {
                        let what = |a: &Announced| {
                            (a.metric, a.tag, a.through.clone(), a.next_hop, a.forget)
                        };
                        new.changed = old.changed || what(old) != what(&new);
                    }
                    self.announced.insert(prefix, new);
                }
            }
        }
    }

    pub fn receive(
        &mut self,
        index: u32,
        source: SocketAddr,
        ttl: u8,
        is_multicast: bool,
        data: &[u8],
        now: Instant,
    ) {
        let Some(interface) = self.interfaces.get(&index) else {
            return;
        };
        let from = source.ip();
        let is_own = self.interfaces.values().any(|i| i.address == from);
        // Nobody else should learn anything, or get us to send something to a third party.
        let is_near = match from {
            IpAddr::V4(_) => interface.networks.iter().any(|net| net.contains(&from)),
            IpAddr::V6(a) => a.is_unicast_link_local() && (!is_multicast || ttl == 255),
        };
        if interface.settings.passive || is_own || !is_near {
            return;
        }
        let auth = &interface.settings.auth;
        let read = match self.settings.is_v6 {
            true => Message::read_v6(data).map(|m| (m, None)),
            false => Message::read_v4(data, auth),
        };
        let neighbor = (index, from);
        let known = self.neighbors.get_mut(&neighbor);
        let is_replayed = |proof: Option<Proof>| {
            let last = known.as_ref().and_then(|k| k.proof);
            matches!((last, proof), (Some(last), Some(new))
                if last.key == new.key && new.sequence < last.sequence && new.sequence != 0)
        };
        let (message, proof) = match read {
            Some((message, proof)) if !is_replayed(proof) => (message, proof),
            _ => {
                if let Some(known) = known {
                    known.bad += 1;
                }
                return;
            }
        };
        match message.command {
            Command::Request => self.answer(index, source, &message),
            // Whoever is on another port only asks questions.
            Command::Response if source.port() == self.port() => {
                let heard = self.neighbors.entry(neighbor).or_insert(Heard {
                    last: now,
                    proof,
                    bad: 0,
                });
                (heard.last, heard.proof) = (now, proof);
                for entry in message.entries {
                    self.learn(neighbor, &entry, now);
                }
            }
            Command::Response => {}
        }
        self.poll(now);
    }

    fn answer(&mut self, index: u32, to: SocketAddr, message: &Message) {
        if message.wants_all {
            self.send_routes(index, Some(to), false);
            return;
        }
        // Somebody wants to know what is in the table, not how to get anywhere.
        let mut entries = message.entries.clone();
        for entry in &mut entries {
            let known = self.announced.get(&entry.prefix);
            entry.metric = known.map_or(INFINITY, |a| a.metric);
            entry.next_hop = None;
        }
        self.send(index, Some(to), &Message::response(entries));
    }

    fn learn(&mut self, neighbor: Neighbor, entry: &Entry, now: Instant) {
        let interface = &self.interfaces[&neighbor.0];
        let metric = (entry.metric + interface.settings.metric).min(INFINITY);
        let is_near = |a: &IpAddr| match a {
            IpAddr::V4(_) => interface.networks.iter().any(|net| net.contains(a)),
            IpAddr::V6(a) => a.is_unicast_link_local(),
        };
        let is_other = |a: &IpAddr| *a != neighbor.1 && *a != interface.address;
        let next_hop = entry.next_hop.filter(|a| is_near(a) && is_other(a));
        let all = self.learned.entry(entry.prefix).or_default();
        if metric == INFINITY {
            all.remove(&neighbor);
        } else {
            let new = Learned {
                metric,
                tag: entry.tag,
                next_hop,
                until: now + self.settings.timeout,
            };
            let old = all.insert(neighbor, new);
            if old.is_some_and(|o| (o.metric, o.tag, o.next_hop) == (metric, entry.tag, next_hop)) {
                return;
            }
        }
        self.dirty.insert(entry.prefix);
    }

    pub fn tick(&mut self, now: Instant) {
        for (prefix, all) in &mut self.learned {
            let before = all.len();
            all.retain(|_, l| l.until > now);
            if all.len() != before {
                self.dirty.insert(*prefix);
            }
        }
        self.neighbors
            .retain(|_, n| n.last + self.settings.timeout > now);
        self.announced
            .retain(|_, a| a.forget.is_none_or(|at| at > now));
        self.poll(now);
        if now >= self.next_update {
            self.next_update = now + jitter(self.settings.update, 0.85, 1.15);
            self.announce(false);
        }
    }

    /// Tells the neighbors about changes, unless it was only just done.
    pub fn poll(&mut self, now: Instant) {
        self.refresh(now);
        if now >= self.quiet_until && self.announced.values().any(|a| a.changed) {
            self.quiet_until = now + jitter(Duration::from_secs(5), 0.2, 1.0);
            self.announce(true);
        }
    }

    fn announce(&mut self, only_changes: bool) {
        for index in self.listens() {
            self.send_routes(index, None, only_changes);
        }
        for announced in self.announced.values_mut() {
            announced.changed = false;
        }
    }

    fn send_routes(&mut self, index: u32, to: Option<SocketAddr>, only_changes: bool) {
        let interface = &self.interfaces[&index];
        let is_near = |a: &IpAddr| match a {
            IpAddr::V4(_) => interface.networks.iter().any(|net| net.contains(a)),
            IpAddr::V6(a) => a.is_unicast_link_local(),
        };
        let mut entries = Vec::new();
        for (prefix, a) in &self.announced {
            if only_changes && !a.changed {
                continue;
            }
            let mut metric = a.metric;
            if a.through.contains(&index) {
                match interface.settings.split_horizon {
                    // They are on it themselves.
                    _ if interface.networks.contains(prefix) => continue,
                    SplitHorizon::Poison => metric = INFINITY,
                    SplitHorizon::Quiet => continue,
                    SplitHorizon::Off => {}
                }
            }
            entries.push(Entry {
                prefix: *prefix,
                tag: a.tag,
                metric,
                next_hop: a.next_hop.filter(is_near),
            });
        }
        if !entries.is_empty() {
            self.send(index, to, &Message::response(entries));
        }
    }

    fn send(&mut self, index: u32, to: Option<SocketAddr>, message: &Message) {
        let interface = &self.interfaces[&index];
        let datagrams = match self.settings.is_v6 {
            // Without the headers of IPv6 and UDP
            true => message.write_v6(interface.mtu.max(1280) as usize - 48),
            false => message.write_v4(&interface.settings.auth, self.sequence),
        };
        let destination = to.unwrap_or(SocketAddr::new(self.group(), self.port()));
        for data in datagrams {
            self.outputs.push(Output {
                interface: index,
                source: interface.address,
                destination,
                data,
            });
        }
    }

    /// The time that signatures have in them
    pub fn set_sequence(&mut self, sequence: u32) {
        self.sequence = self.sequence.max(sequence);
    }

    pub fn take_outputs(&mut self) -> Vec<Output> {
        std::mem::take(&mut self.outputs)
    }

    /// Tells everybody that nothing goes through here any more.
    pub fn stop(&mut self) {
        for announced in self.announced.values_mut() {
            announced.metric = INFINITY;
            announced.through.clear();
        }
        self.announce(false);
    }

    /// What was learned from neighbors
    pub fn routes(&self) -> impl Iterator<Item = (NetAddr, Route)> {
        let own = self.interfaces.values().flat_map(|i| &i.networks);
        let own: BTreeSet<_> = own.collect();
        let others = self.learned.keys().filter(move |p| !own.contains(p));
        others.filter_map(|prefix| {
            let (metric, best) = self.best(prefix)?;
            let hops = best.iter().map(|((index, from), l)| {
                let gateway = l.next_hop.unwrap_or(*from);
                Nexthop::via_dev(gateway, self.interfaces[index].name.clone())
            });
            let mut hops: Vec<_> = hops.collect();
            hops.dedup();
            let route = Route {
                metric,
                tag: best[0].1.tag,
                hops,
                from: best[0].0.1,
            };
            Some((network(*prefix), route))
        })
    }

    pub fn neighbor_count(&self) -> usize {
        self.neighbors.len()
    }

    pub fn details(&self, now: Instant) -> Vec<Section> {
        let interfaces = self.interfaces.values().map(|i| {
            let state = if i.settings.passive {
                "passive"
            } else {
                "active"
            };
            let address = match i.settings.passive {
                true => String::new(),
                false => i.address.to_string(),
            };
            vec![
                i.name.clone(),
                address,
                i.settings.metric.to_string(),
                state.into(),
            ]
        });
        let neighbors = self.neighbors.iter().map(|(neighbor, heard)| {
            let routes = self.learned.values();
            let routes = routes.filter(|all| all.contains_key(neighbor)).count();
            let since = now.saturating_duration_since(heard.last);
            vec![
                neighbor.1.to_string(),
                self.interfaces[&neighbor.0].name.clone(),
                routes.to_string(),
                format!("{}s ago", since.as_secs()),
                heard.bad.to_string(),
            ]
        });
        vec![
            Section::new(
                "Interfaces",
                &["Interface", "Address", "Metric", "State"],
                interfaces,
            ),
            Section::new(
                "Neighbors",
                &["Neighbor", "Interface", "Routes", "Heard", "Bad"],
                neighbors,
            ),
        ]
    }
}
