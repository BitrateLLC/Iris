//! The LSPs that begin here, end here or lead through here, without any input or output of its
//! own

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ipnet::Ipv4Net;
use iris_core::{
    Bandwidths, Constraints, IMPLICIT_NULL, LabelTable, PathAnswer, PathQuestion, PathStep,
    Section, TeEnd, TeNetwork, jitter, random,
};
use iris_sys::raw::Packet;
use iris_types::te::{Groups, write_groups};
use iris_types::{InterfaceInfo, NetAddr, Nexthop, interface_matches};
use tracing::{debug, info, warn};

use crate::packet::{self, *};

/// RFC 2205 3.7: how many refresh messages may get lost, with some room
const KEEP: f64 = 3.5 * 1.5;
/// How soon something new is repeated for the first time. After that, it takes twice as long each
/// time until it is as usual.
const FIRST_REPEAT: Duration = Duration::from_secs(1);
/// How long to wait for a new LSP
const PATIENCE: Duration = Duration::from_secs(20);
/// How long to use the LSP before the current one if packets still come through it
const OLD: Duration = Duration::from_secs(3);
const FIRST_RETRY: Duration = Duration::from_secs(2);
const LAST_RETRY: Duration = Duration::from_secs(60);
/// How long to stay away from a router that had a problem
const AVOID: Duration = Duration::from_secs(60);
/// How often to look for a better path without a reason
const REOPTIMIZE: Duration = Duration::from_secs(1800);
/// RFC 3209 5.3
const HELLOS_TO_LOSE: f64 = 3.5;
/// A path can have so many routers that there is no more space for all of them.
const MAX_RECORD: usize = 1000;

#[derive(Debug, Clone, PartialEq)]
pub struct TunnelConfig {
    pub name: String,
    pub to: Ipv4Addr,
    /// In bytes per second
    pub bandwidth: f32,
    pub setup: u8,
    pub hold: u8,
    /// Routers on the way. Without any, the best path is used.
    pub path: Vec<Step>,
    /// Whether to ask others for a path
    pub ask: bool,
    pub exclude: Groups,
    pub include_any: Groups,
    pub include_all: Groups,
    /// What to send through it, besides packets to its end
    pub routes: Vec<Ipv4Net>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
    pub address: Ipv4Addr,
    /// Patterns, with the bandwidth that LSPs can have there in bytes per second
    pub interfaces: Vec<(String, Option<f32>)>,
    pub refresh: Duration,
    /// How often to check whether neighbors are there
    pub hello: Option<Duration>,
    pub tunnels: Vec<TunnelConfig>,
}

struct Interface {
    name: Arc<str>,
    own: Vec<Ipv4Addr>,
    networks: Vec<Ipv4Net>,
    mtu: u32,
    bandwidth: Option<f32>,
}

type Key = (Session, Sender);

/// When to send something again
#[derive(Clone, Copy)]
struct Timer {
    at: Instant,
    interval: Duration,
}

impl Timer {
    fn now(now: Instant) -> Self {
        Self {
            at: now,
            interval: FIRST_REPEAT,
        }
    }

    fn sent(&mut self, now: Instant, refresh: Duration) {
        let interval = self.interval.min(refresh);
        self.at = now + jitter(interval, 0.5, 1.5);
        self.interval = interval * 2;
    }
}

struct Previous {
    hop: Hop,
    interface: u32,
    expires: Instant,
}

#[derive(Debug, Clone, PartialEq)]
enum Next {
    /// The way there is being looked up.
    Unknown,
    /// This router is the end.
    End,
    Hop {
        interface: u32,
        address: Ipv4Addr,
        route: Option<Vec<Step>>,
        /// It depends on the way to this router in the routing table.
        by: Option<Ipv4Addr>,
    },
    None(Problem),
}

struct Reservation {
    label: u32,
    traffic: Traffic,
    record: Option<Vec<u8>>,
    expires: Instant,
}

struct Lsp {
    /// `None`: it begins here.
    previous: Option<Previous>,
    ttl: u8,
    protocol: u16,
    attributes: Option<Attributes>,
    traffic: Traffic,
    route: Option<Vec<Step>>,
    record: Option<Vec<u8>>,
    others: Vec<Vec<u8>>,
    next: Next,
    /// Ours, for the router before
    label: Option<u32>,
    reservation: Option<Reservation>,
    path_timer: Timer,
    reservation_timer: Timer,
}

impl Lsp {
    fn setup(&self) -> usize {
        self.attributes.as_ref().map_or(4, |a| a.setup).into()
    }

    fn hold(&self) -> usize {
        self.attributes.as_ref().map_or(4, |a| a.hold).into()
    }

    fn has(&self, flag: u8) -> bool {
        self.attributes
            .as_ref()
            .is_some_and(|a| a.flags & flag != 0)
    }

    fn is_next(&self, wanted: Ipv4Addr) -> bool {
        matches!(self.next, Next::Hop { address, .. } if address == wanted)
    }

    fn is_before(&self, wanted: Ipv4Addr) -> bool {
        self.previous
            .as_ref()
            .is_some_and(|p| p.hop.address == wanted)
    }
}

struct Tunnel {
    config: TunnelConfig,
    session: Session,
    current: Option<u16>,
    /// The one that is being set up, and for how long
    new: Option<(u16, Instant)>,
    /// Somebody else is looking for a path.
    is_asking: bool,
    old: Vec<(u16, Instant)>,
    retry_at: Instant,
    retry: Duration,
    avoid: BTreeMap<Ipv4Addr, Instant>,
    problem: Option<String>,
    look_at: Instant,
}

/// What we know about another router next to us (RFC 3209 5)
struct Neighbor {
    interface: u32,
    own: u32,
    other: u32,
    heard: Instant,
    ask_at: Instant,
    is_lost: bool,
}

/// A packet for a neighbor, which may be on its way to somebody else
#[derive(Debug, Clone)]
pub struct Output {
    pub device: Arc<str>,
    pub neighbor: Ipv4Addr,
    pub packet: Packet,
}

/// A way to somewhere that is up
#[derive(Debug, Clone, PartialEq)]
pub struct TunnelRoute {
    pub prefix: Ipv4Net,
    pub hop: Nexthop,
    pub metric: Option<u32>,
}

pub struct Engine {
    cfg: Settings,
    /// Who owns the labels
    name: String,
    labels: LabelTable,
    interfaces: BTreeMap<u32, Interface>,
    addresses: BTreeSet<Ipv4Addr>,
    networks: Vec<Arc<TeNetwork>>,
    /// The next routers on the ways to others, by the routing table
    ways: BTreeMap<Ipv4Addr, Option<(u32, Ipv4Addr)>>,
    wanted_ways: BTreeSet<Ipv4Addr>,
    lsps: BTreeMap<Key, Lsp>,
    tunnels: Vec<Tunnel>,
    neighbors: BTreeMap<Ipv4Addr, Neighbor>,
    outputs: Vec<Output>,
    questions: Vec<(usize, PathQuestion)>,
    next_lsp: u16,
    now: Instant,
}

/// Which links there are, without their bandwidth
fn shape(networks: &[Arc<TeNetwork>]) -> BTreeSet<(Ipv4Addr, TeEnd, Option<IpAddr>)> {
    let links = networks.iter().flat_map(|network| &network.links);
    links.map(|l| (l.from, l.to, l.local)).collect()
}

fn mask(groups: &Groups) -> u32 {
    let bytes = write_groups(groups);
    bytes.first_chunk().map_or(0, |b| u32::from_be_bytes(*b))
}

fn groups(mask: u32) -> Groups {
    (0..32).filter(|bit| mask >> bit & 1 != 0).collect()
}

/// The host addresses on a path, each of which has to be the next one
fn strict(path: &[IpAddr]) -> Vec<Step> {
    let step = |ip: &IpAddr| match ip {
        IpAddr::V4(address) => Some(Step {
            address: *address,
            len: 32,
            loose: false,
        }),
        IpAddr::V6(_) => None,
    };
    path.iter().filter_map(step).collect()
}

fn contains(step: &Step, address: Ipv4Addr) -> bool {
    Ipv4Net::new(step.address, step.len).is_ok_and(|net| net.contains(&address))
}

impl Engine {
    pub fn new(cfg: Settings, name: &str, labels: LabelTable, now: Instant) -> Self {
        let tunnels = (1..).zip(&cfg.tunnels).map(|(number, config)| Tunnel {
            session: Session {
                to: config.to,
                tunnel: number,
                from: cfg.address.into(),
            },
            config: config.clone(),
            current: None,
            new: None,
            is_asking: false,
            old: Vec::new(),
            retry_at: now,
            retry: FIRST_RETRY,
            avoid: BTreeMap::new(),
            problem: None,
            look_at: now + REOPTIMIZE,
        });
        Self {
            tunnels: tunnels.collect(),
            cfg,
            name: name.into(),
            labels,
            interfaces: BTreeMap::new(),
            addresses: BTreeSet::new(),
            networks: Vec::new(),
            ways: BTreeMap::new(),
            wanted_ways: BTreeSet::new(),
            lsps: BTreeMap::new(),
            neighbors: BTreeMap::new(),
            outputs: Vec::new(),
            questions: Vec::new(),
            // Others may still know those of the process before this one.
            next_lsp: random() as u16,
            now,
        }
    }

    pub fn take_outputs(&mut self) -> Vec<Output> {
        std::mem::take(&mut self.outputs)
    }

    /// For paths for our tunnels. [`Self::set_path`] takes the answers.
    pub fn take_questions(&mut self) -> Vec<(usize, PathQuestion)> {
        std::mem::take(&mut self.questions)
    }

    /// The routers whose ways [`Self::set_ways`] should have
    pub fn wanted_ways(&self) -> &BTreeSet<Ipv4Addr> {
        &self.wanted_ways
    }

    pub fn set_interfaces(&mut self, all: &[InterfaceInfo], now: Instant) {
        self.now = now;
        let own = |i: &InterfaceInfo| {
            let all = i.own_addresses().filter_map(|ip| match ip {
                IpAddr::V4(ip) if !ip.is_loopback() => Some(ip),
                _ => None,
            });
            all.collect::<Vec<_>>()
        };
        self.addresses = all.iter().flat_map(own).collect();
        let used = all.iter().filter(|i| i.up && i.carrier && !i.loopback);
        let used = used.filter_map(|i| {
            let mut patterns = self.cfg.interfaces.iter();
            let (_, bandwidth) = patterns.find(|(p, _)| interface_matches(p, &i.name))?;
            let networks = i.addrs.iter().filter_map(|a| match a {
                NetAddr::V4(net) => Some(*net),
                _ => None,
            });
            let interface = Interface {
                name: i.name.as_str().into(),
                own: own(i),
                networks: networks.collect(),
                mtu: i.mtu,
                bandwidth: *bandwidth,
            };
            Some((i.index, interface))
        });
        self.interfaces = used.filter(|(_, i)| !i.own.is_empty()).collect();
        for key in self.keys(|_| true) {
            let lsp = &self.lsps[&key];
            let is_here = |p: &Previous| self.interfaces.contains_key(&p.interface);
            if !lsp.previous.as_ref().is_none_or(is_here) {
                self.remove(key);
            } else if let Next::Hop {
                interface, address, ..
            } = lsp.next
            {
                if self.on_link(address).is_none_or(|i| i != interface) {
                    self.lose_next(key);
                }
            } else {
                self.look_again(key);
            }
        }
    }

    pub fn set_ways(&mut self, ways: BTreeMap<Ipv4Addr, Option<(u32, Ipv4Addr)>>, now: Instant) {
        self.now = now;
        let old = std::mem::replace(&mut self.ways, ways);
        for key in self.keys(|_| true) {
            match self.lsps[&key].next {
                Next::Unknown | Next::None(_) => self.look_again(key),
                Next::Hop { by: Some(by), .. } if old.get(&by) != self.ways.get(&by) => {
                    self.look_again(key);
                }
                _ => {}
            }
        }
    }

    pub fn set_networks(&mut self, networks: Vec<Arc<TeNetwork>>, now: Instant) {
        self.now = now;
        // They say what problems there are, so that there is no need to remember them.
        let is_known = shape(&self.networks) != shape(&networks);
        self.networks = networks;
        for tunnel in &mut self.tunnels {
            if is_known {
                tunnel.avoid.clear();
            }
            tunnel.look_at = now;
            if tunnel.current.is_none() && tunnel.new.is_none() {
                tunnel.retry_at = now;
            }
        }
    }

    fn keys(&self, wanted: impl Fn(&Lsp) -> bool) -> Vec<Key> {
        let all = self.lsps.iter().filter(|(_, lsp)| wanted(lsp));
        all.map(|(key, _)| *key).collect()
    }

    /// The interface that a neighbor is on
    fn on_link(&self, address: Ipv4Addr) -> Option<u32> {
        if self.addresses.contains(&address) {
            return None;
        }
        let is_there = |net: &Ipv4Net| net.contains(&address);
        let mut all = self.interfaces.iter();
        all.find(|(_, i)| i.networks.iter().any(is_there))
            .map(|(index, _)| *index)
    }

    /// Our address towards a neighbor
    fn own_address(&self, interface: u32, neighbor: Ipv4Addr) -> Option<Ipv4Addr> {
        let Interface { own, networks, .. } = self.interfaces.get(&interface)?;
        let near = networks.iter().filter(|net| net.contains(&neighbor));
        let near = near.map(Ipv4Net::addr).find(|ip| own.contains(ip));
        near.or(own.first().copied())
    }

    fn is_lost(&self, address: Ipv4Addr) -> bool {
        self.neighbors.get(&address).is_some_and(|n| n.is_lost)
    }

    // How to go on

    /// The path to a router: strict steps, and whether it is one from the routing table
    fn towards(&mut self, to: Ipv4Addr, wanted: &Constraints) -> Result<Vec<Step>, Option<()>> {
        if self.on_link(to).is_some() && !self.is_lost(to) {
            return Ok(strict(&[to.into()]));
        }
        let mut known = false;
        for network in &self.networks {
            known |= network.own.is_some();
            if let Some((path, _)) = network.path(to.into(), wanted) {
                return Ok(strict(&path));
            }
        }
        if known {
            return Err(Some(()));
        }
        match self.ways.get(&to) {
            Some(Some((_, address))) => Ok(strict(&[(*address).into()])),
            Some(None) => Err(Some(())),
            None => {
                self.wanted_ways.insert(to);
                Err(None)
            }
        }
    }

    /// An address of a neighbor on a link to us, if it is only known by its own address
    fn neighbor_called(&self, address: Ipv4Addr) -> Option<Ipv4Addr> {
        self.networks.iter().find_map(|network| {
            let mut routers = network.routers.iter();
            let (router, _) = routers.find(|(_, ip)| **ip == IpAddr::V4(address))?;
            let links = network
                .links
                .iter()
                .filter(|link| Some(link.from) == network.own && link.to == TeEnd::Router(*router));
            links
                .filter_map(|link| match link.remote? {
                    IpAddr::V4(ip) => Some(ip),
                    IpAddr::V6(_) => None,
                })
                .find(|ip| self.on_link(*ip).is_some())
        })
    }

    fn constraints(&self, key: &Key, lsp: &Lsp) -> Constraints {
        let [exclude, include_any, include_all] = lsp
            .attributes
            .as_ref()
            .and_then(|a| a.affinities)
            .unwrap_or_default()
            .map(groups);
        let mut avoid: Vec<IpAddr> = self
            .neighbors
            .iter()
            .filter(|(_, n)| n.is_lost)
            .map(|(address, _)| (*address).into())
            .collect();
        if let Some(tunnel) = self.tunnels.iter().find(|t| t.session == key.0) {
            avoid.extend(tunnel.avoid.keys().map(|ip| IpAddr::V4(*ip)));
        }
        Constraints {
            bandwidth: lsp.traffic.rate,
            priority: lsp.setup() as u8,
            exclude,
            include_any,
            include_all,
            avoid,
        }
    }

    /// RFC 3209 4.3.4.1: the next router
    fn select(&mut self, key: &Key) -> Next {
        let lsp = &self.lsps[key];
        let own = self.cfg.address;
        let fail = |value| Next::None(Problem::new(own, ROUTING, value));
        let wanted = self.constraints(key, lsp);
        let mut route = lsp.route.clone().unwrap_or_default();
        let is_ours = |step: &Step| self.addresses.iter().any(|a| contains(step, *a));
        if lsp.previous.is_some() && lsp.route.is_some() {
            match route.first() {
                None => return fail(BAD_ROUTE),
                Some(first) if !first.loose && !is_ours(first) => return fail(BAD_FIRST_NODE),
                _ => {}
            }
        }
        let after = route.iter().position(|step| !is_ours(step));
        route.drain(..after.unwrap_or(route.len()));
        let to = key.0.to;
        if self.addresses.contains(&to) {
            return Next::End;
        }
        let (rate, setup) = (lsp.traffic.rate, lsp.setup());
        let mut by = None;
        let first = route.first().copied();
        let steps = match first {
            Some(step) if !step.loose => {
                let is_near = self.on_link(step.address).is_some() && step.len == 32;
                let near = is_near.then_some(step.address);
                let Some(near) = near.or_else(|| self.neighbor_called(step.address)) else {
                    return fail(BAD_STRICT_NODE);
                };
                route[0] = strict(&[near.into()])[0];
                route
            }
            _ => {
                let target = first.map_or(to, |step| step.address);
                let path = match self.towards(target, &wanted) {
                    Ok(path) if !path.is_empty() => path,
                    Err(None) => return Next::Unknown,
                    _ if first.is_some() => return fail(BAD_LOOSE_NODE),
                    _ => return fail(NO_ROUTE),
                };
                let is_far = path.len() == 1 && path[0].address != target;
                if is_far && self.networks.iter().all(|n| n.own.is_none()) {
                    // Only the next router is known: the one after that has to go on.
                    by = Some(target);
                    match first {
                        Some(_) => [path, route].concat(),
                        None => path,
                    }
                } else {
                    [&path[..], route.get(1..).unwrap_or_default()].concat()
                }
            }
        };
        let address = steps[0].address;
        let Some(interface) = self.on_link(address).filter(|_| !self.is_lost(address)) else {
            return fail(if first.is_some() {
                BAD_STRICT_NODE
            } else {
                NO_ROUTE
            });
        };
        if self.free(interface, setup, Some(key.0)) < rate {
            return Next::None(Problem::new(own, ADMISSION, NO_BANDWIDTH));
        }
        // The next router has no use for its own address if there was no route.
        let has_route = lsp_has_route(&self.lsps[key], &steps);
        Next::Hop {
            interface,
            address,
            route: has_route.then_some(steps),
            by,
        }
    }

    /// Selects the next router again.
    fn look_again(&mut self, key: Key) {
        let next = self.select(&key);
        let now = self.now;
        let Some(lsp) = self.lsps.get_mut(&key).filter(|lsp| lsp.next != next) else {
            return;
        };
        let place = |next: &Next| match next {
            Next::Hop {
                interface, address, ..
            } => Some((*interface, *address)),
            _ => None,
        };
        let has_moved = place(&lsp.next) != place(&next);
        let old = std::mem::replace(&mut lsp.next, next.clone());
        lsp.path_timer = Timer::now(now);
        if has_moved {
            if place(&old).is_some() {
                self.send_tear(key, &old);
            }
            self.forget_reservation(key);
        }
        match next {
            Next::None(problem) => self.report(key, problem),
            Next::End => {
                self.lsps.get_mut(&key).expect("exists").reservation_timer = Timer::now(now)
            }
            _ => {}
        }
    }

    // Bandwidth

    /// What the LSPs with at least this priority have on an interface
    fn reserved(&self, interface: u32, priority: usize, without: Option<Session>) -> f32 {
        let mut shared: BTreeMap<Session, f32> = BTreeMap::new();
        let mut sum = 0.0;
        for ((session, _), lsp) in &self.lsps {
            let (Next::Hop { interface: i, .. }, Some(r)) = (&lsp.next, &lsp.reservation) else {
                continue;
            };
            if *i != interface || lsp.hold() > priority || without == Some(*session) {
                continue;
            }
            if lsp.has(SHARED) {
                let most = shared.entry(*session).or_default();
                *most = most.max(r.traffic.rate);
            } else {
                sum += r.traffic.rate;
            }
        }
        sum + shared.values().sum::<f32>()
    }

    fn free(&self, interface: u32, priority: usize, without: Option<Session>) -> f32 {
        let bandwidth = self.interfaces.get(&interface).and_then(|i| i.bandwidth);
        bandwidth.map_or(f32::INFINITY, |all| {
            (all - self.reserved(interface, priority, without)).max(0.0)
        })
    }

    /// What is left for each priority on the interfaces that have a limit
    pub fn bandwidths(&self) -> BTreeMap<String, Bandwidths> {
        let limited = self
            .interfaces
            .iter()
            .filter(|(_, i)| i.bandwidth.is_some());
        limited
            .map(|(index, i)| {
                let free = std::array::from_fn(|priority| self.free(*index, priority, None));
                (i.name.to_string(), free)
            })
            .collect()
    }

    /// Ends the least important LSPs until the others have enough.
    fn preempt(&mut self, interface: u32) {
        while let Some(all) = self.interfaces.get(&interface).and_then(|i| i.bandwidth) {
            // Not because of a rounding error
            if self.reserved(interface, 7, None) <= all * 1.0001 {
                return;
            }
            let there = self.keys(|lsp| {
                let is_there = matches!(lsp.next, Next::Hop { interface: i, .. } if i == interface);
                is_there && lsp.reservation.is_some()
            });
            let Some(key) = there.into_iter().max_by_key(|key| self.lsps[key].hold()) else {
                return;
            };
            info!(protocol = %self.name, lsp = %name_of(&key), "more important LSPs need the bandwidth");
            let problem = Problem::preempted(self.cfg.address);
            let next = std::mem::replace(
                &mut self.lsps.get_mut(&key).expect("exists").next,
                Next::None(problem),
            );
            self.send_tear(key, &next);
            self.forget_reservation(key);
            self.report(key, problem);
        }
    }

    // Messages

    fn send(&mut self, interface: u32, neighbor: Ipv4Addr, message: &Message) {
        let Some(source) = self.own_address(interface, neighbor) else {
            return;
        };
        self.outputs.push(Output {
            device: Arc::clone(&self.interfaces[&interface].name),
            neighbor,
            packet: Packet {
                interface,
                source: source.into(),
                destination: neighbor.into(),
                ttl: message.ttl,
                alert: false,
                data: message.write(),
            },
        });
    }

    /// Sends a message that looks as if it came from the sender and went to the end.
    fn send_through(&mut self, key: &Key, interface: u32, next: Ipv4Addr, message: &Message) {
        let Some(own) = self.interfaces.get(&interface) else {
            return;
        };
        self.outputs.push(Output {
            device: Arc::clone(&own.name),
            neighbor: next,
            packet: Packet {
                interface,
                source: key.1.address.into(),
                destination: key.0.to.into(),
                ttl: message.ttl,
                alert: true,
                data: message.write(),
            },
        });
    }

    fn about(&self, key: &Key, kind: Kind) -> Message {
        let flow = Flow {
            traffic: self.lsps.get(key).map(|lsp| lsp.traffic),
            sender: key.1,
            label: None,
            record: None,
        };
        Message {
            session: Some(key.0),
            flows: vec![flow],
            ttl: 64,
            ..Message::new(kind)
        }
    }

    fn own_hop(&self, interface: u32, neighbor: Ipv4Addr) -> Option<Hop> {
        let address = self.own_address(interface, neighbor)?;
        Some(Hop {
            address,
            link: interface,
        })
    }

    fn send_path(&mut self, key: Key) {
        let lsp = &self.lsps[&key];
        let Next::Hop {
            interface,
            address,
            ref route,
            ..
        } = lsp.next
        else {
            return;
        };
        let Some(hop) = self.own_hop(interface, address) else {
            return;
        };
        let label = lsp.reservation.as_ref().map(|r| r.label);
        let label = label.filter(|_| lsp.has(RECORD_LABELS));
        let record = lsp.record.as_ref().map(|r| record(hop.address, label, r));
        let mut message = self.about(&key, Kind::Path);
        message.flows[0].record = record.filter(|r| r.len() <= MAX_RECORD);
        message.hop = Some(hop);
        message.ttl = lsp.ttl;
        message.refresh = Some(self.cfg.refresh.as_millis() as u32);
        message.route.clone_from(route);
        message.protocol = Some(lsp.protocol);
        message.attributes.clone_from(&lsp.attributes);
        message.others.clone_from(&lsp.others);
        self.send_through(&key, interface, address, &message);
    }

    fn send_tear(&mut self, key: Key, next: &Next) {
        let Next::Hop {
            interface, address, ..
        } = *next
        else {
            return;
        };
        let mut message = self.about(&key, Kind::PathTear);
        message.hop = self.own_hop(interface, address);
        self.send_through(&key, interface, address, &message);
    }

    /// Tells the router before what it can use for an LSP, and all others of the tunnel.
    fn send_reservation(&mut self, key: Key) {
        let lsp = &self.lsps[&key];
        let Some(previous) = &lsp.previous else {
            return;
        };
        let (hop, interface) = (previous.hop, previous.interface);
        let is_shared = lsp.has(SHARED);
        let Some(own) = self.own_hop(interface, hop.address) else {
            return;
        };
        let mut message = Message {
            session: Some(key.0),
            hop: Some(Hop {
                address: own.address,
                link: hop.link,
            }),
            refresh: Some(self.cfg.refresh.as_millis() as u32),
            style: if is_shared {
                SHARED_EXPLICIT
            } else {
                FIXED_FILTER
            },
            ..Message::new(Kind::Resv)
        };
        let (now, refresh) = (self.now, self.cfg.refresh);
        for ((session, sender), lsp) in &mut self.lsps {
            let is_same =
                *session == key.0 && lsp.is_before(hop.address) && lsp.has(SHARED) == is_shared;
            let (label, traffic, after) = match (&lsp.next, &lsp.reservation) {
                _ if !is_same => continue,
                (Next::End, _) => (Some(IMPLICIT_NULL), lsp.traffic, None),
                (_, Some(r)) => (lsp.label, r.traffic, r.record.as_deref()),
                _ => continue,
            };
            let shown = label.filter(|_| lsp.has(RECORD_LABELS));
            let record = lsp.record.as_ref();
            let record = record.map(|_| record_of(own.address, shown, after));
            message.flows.push(Flow {
                traffic: Some(traffic),
                sender: *sender,
                label,
                record: record.filter(|r| r.len() <= MAX_RECORD),
            });
            lsp.reservation_timer.sent(now, refresh);
        }
        if !message.flows.is_empty() {
            self.send(interface, hop.address, &message);
        }
    }

    /// Tells the sender about a problem.
    fn report(&mut self, key: Key, problem: Problem) {
        let Some(lsp) = self.lsps.get(&key) else {
            return;
        };
        match &lsp.previous {
            Some(p) => {
                let (interface, address) = (p.interface, p.hop.address);
                let mut message = self.about(&key, Kind::PathErr);
                message.problem = Some(problem);
                self.send(interface, address, &message);
            }
            None => {
                // What routers say about their bandwidth will soon be right.
                let node = (problem.code == ROUTING).then_some(problem.node);
                self.failed(key, &problem.to_string(), node);
            }
        }
    }

    /// There is nothing to use for an LSP any more. The router before has to know.
    fn forget_reservation(&mut self, key: Key) {
        let Some(lsp) = self.lsps.get_mut(&key) else {
            return;
        };
        let label = lsp.label.take();
        if lsp.reservation.take().is_none() {
            return;
        }
        if let Some(label) = label {
            self.labels.release(&self.name, label);
        }
        let previous = lsp.previous.as_ref().map(|p| (p.interface, p.hop));
        match previous {
            Some((interface, hop)) => {
                let mut message = self.about(&key, Kind::ResvTear);
                message.hop = self.own_hop(interface, hop.address).map(|own| Hop {
                    address: own.address,
                    link: hop.link,
                });
                message.style = FIXED_FILTER;
                self.send(interface, hop.address, &message);
            }
            None => self.failed(key, "the path is gone", None),
        }
    }

    /// Removes an LSP and tells the routers behind.
    fn remove(&mut self, key: Key) {
        let Some(next) = self.lsps.get(&key).map(|lsp| lsp.next.clone()) else {
            return;
        };
        self.send_tear(key, &next);
        if let Some(label) = self.lsps.remove(&key).and_then(|lsp| lsp.label) {
            self.labels.release(&self.name, label);
        }
    }

    /// The next router cannot be reached any more.
    fn lose_next(&mut self, key: Key) {
        let Some(lsp) = self.lsps.get_mut(&key) else {
            return;
        };
        lsp.next = Next::Unknown;
        self.forget_reservation(key);
        if self.lsps.contains_key(&key) {
            self.look_again(key);
        }
    }

    pub fn receive(&mut self, packet: &Packet, now: Instant) {
        self.now = now;
        let IpAddr::V4(source) = packet.source else {
            return;
        };
        if !self.interfaces.contains_key(&packet.interface) {
            return;
        }
        let message = match Message::read(&packet.data) {
            Ok(message) => message,
            Err(problem) => {
                if let Some((message, code, value)) = problem {
                    debug!(protocol = %self.name, %source, code, value, "cannot use a message");
                    self.reject(
                        packet.interface,
                        &message,
                        Problem::new(self.cfg.address, code, value),
                    );
                }
                return;
            }
        };
        let ttl = packet.ttl;
        match message.kind {
            Kind::Path => self.path(packet.interface, ttl, message),
            Kind::Resv => self.reservation(packet.interface, message),
            Kind::PathErr => self.path_error(&message),
            Kind::ResvErr => self.reservation_error(message),
            Kind::PathTear => {
                for key in message_keys(&message) {
                    let lsp = self.lsps.get(&key);
                    let hop = message.hop.map(|hop| hop.address);
                    if lsp.is_some_and(|lsp| hop.is_some_and(|hop| lsp.is_before(hop))) {
                        self.remove(key);
                    }
                }
            }
            Kind::ResvTear => {
                for key in message_keys(&message) {
                    if self.is_next_there(&key, packet.interface) {
                        self.forget_reservation(key);
                    }
                }
            }
            Kind::Hello => self.hello(packet.interface, source, &message),
        }
    }

    fn is_next_there(&self, key: &Key, wanted: u32) -> bool {
        let next = self.lsps.get(key).map(|lsp| &lsp.next);
        matches!(next, Some(Next::Hop { interface, .. }) if *interface == wanted)
    }

    /// Sends an error to whoever sent a message.
    fn reject(&mut self, interface: u32, message: &Message, problem: Problem) {
        let Some(hop) = message.hop else {
            return;
        };
        let kind = match message.kind {
            Kind::Path => Kind::PathErr,
            Kind::Resv => Kind::ResvErr,
            _ => return,
        };
        let mut answer = Message {
            session: message.session,
            style: message.style,
            flows: message.flows.clone(),
            problem: Some(problem),
            ttl: 64,
            ..Message::new(kind)
        };
        if kind == Kind::ResvErr {
            answer.hop = self.own_hop(interface, hop.address);
        }
        self.send(interface, hop.address, &answer);
    }

    fn path(&mut self, interface: u32, ttl: u8, mut message: Message) {
        let (Some(session), Some(hop), Some(refresh), Some(protocol)) = (
            message.session,
            message.hop,
            message.refresh,
            message.protocol,
        ) else {
            return;
        };
        let own = self.cfg.address;
        let Some(Flow {
            traffic: Some(traffic),
            sender,
            record,
            ..
        }) = message.flows.first().cloned()
        else {
            return;
        };
        let key = (session, sender);
        let is_new = !self.lsps.contains_key(&key);
        let is_ours = self.addresses.contains(&sender.address);
        let routers = record.as_deref().map(recorded).unwrap_or_default();
        if is_ours || routers.iter().any(|ip| self.addresses.contains(ip)) {
            self.reject(interface, &message, Problem::new(own, ROUTING, LOOP));
            return;
        }
        if is_new && self.addresses.contains(&session.to) && protocol != packet::IPV4 {
            self.reject(
                interface,
                &message,
                Problem::new(own, ROUTING, BAD_PROTOCOL),
            );
            return;
        }
        if ttl <= 1 {
            return;
        }
        let now = self.now;
        let life = Duration::from_millis(refresh.into()).mul_f64(KEEP);
        let previous = Previous {
            hop,
            interface,
            expires: now + life,
        };
        let mut new = Lsp {
            previous: Some(previous),
            ttl: ttl - 1,
            protocol,
            attributes: message.attributes.take(),
            traffic,
            route: message.route.take(),
            record,
            others: std::mem::take(&mut message.others),
            next: Next::Unknown,
            label: None,
            reservation: None,
            path_timer: Timer::now(now),
            reservation_timer: Timer::now(now),
        };
        let Some(old) = self.lsps.get_mut(&key) else {
            self.lsps.insert(key, new);
            self.look_again(key);
            return;
        };
        let place = |lsp: &Lsp| lsp.previous.as_ref().map(|p| (p.hop, p.interface));
        let (has_moved, is_failed) = (place(old) != place(&new), matches!(old.next, Next::None(_)));
        let is_same = old.route == new.route
            && old.traffic == new.traffic
            && old.attributes == new.attributes
            && old.protocol == new.protocol;
        let is_recorded = old.record != new.record || old.others != new.others;
        new.next = old.next.clone();
        new.label = old.label;
        new.reservation = old.reservation.take();
        new.reservation_timer = old.reservation_timer;
        if is_same && !is_recorded {
            new.path_timer = old.path_timer;
        }
        if has_moved {
            new.reservation_timer = Timer::now(now);
        }
        *old = new;
        if !is_same || is_failed {
            if is_failed {
                // The sender should hear about it again.
                self.lsps.get_mut(&key).expect("exists").next = Next::Unknown;
            }
            self.look_again(key);
        }
    }

    fn reservation(&mut self, interface: u32, message: Message) {
        let (Some(hop), Some(refresh)) = (message.hop, message.refresh) else {
            return;
        };
        let now = self.now;
        let life = Duration::from_millis(refresh.into()).mul_f64(KEEP);
        let Some(session) = message.session else {
            return;
        };
        for flow in &message.flows {
            let key = (session, flow.sender);
            if !self.is_next_there(&key, interface) || self.is_lost(hop.address) {
                continue;
            }
            let routers = flow.record.as_deref().map(recorded).unwrap_or_default();
            if routers.iter().any(|ip| self.addresses.contains(ip)) {
                continue;
            }
            let own = self.cfg.address;
            let error = |code, value| Problem::new(own, code, value);
            let about = Message {
                flows: vec![flow.clone()],
                ..message.clone()
            };
            let label = flow.label.filter(|l| matches!(l, 0 | 3 | 16..=0xf_ffff));
            let (Some(label), Some(traffic)) = (label, flow.traffic) else {
                self.reject(interface, &about, error(ROUTING, BAD_LABEL));
                continue;
            };
            let lsp = &self.lsps[&key];
            let is_new = lsp
                .reservation
                .as_ref()
                .is_none_or(|r| r.traffic != traffic);
            if is_new && self.free(interface, lsp.setup(), Some(session)) < traffic.rate {
                self.reject(interface, &about, error(ADMISSION, NO_BANDWIDTH));
                // The one who made the reservation can do nothing about it.
                self.report(key, error(ADMISSION, NO_BANDWIDTH));
                continue;
            }
            let has_previous = lsp.previous.is_some();
            let mut own_label = lsp.label;
            if has_previous && own_label.is_none() {
                own_label = self.labels.assign(&self.name, &name_of(&key));
                if own_label.is_none() {
                    self.report(key, error(ROUTING, NO_LABEL));
                    continue;
                }
            }
            let lsp = self.lsps.get_mut(&key).expect("was just found");
            let new = Reservation {
                label,
                traffic,
                record: flow.record.clone(),
                expires: now + life,
            };
            let old = lsp.reservation.replace(new);
            lsp.label = own_label;
            let has_changed = old.is_none_or(|old| {
                (old.label, old.traffic) != (label, traffic) || old.record != flow.record
            });
            if !has_changed {
                continue;
            }
            lsp.reservation_timer = Timer::now(now);
            if let (Some(own_label), Some(hop)) = (own_label, self.hop(&key)) {
                let purpose = name_of(&key);
                self.labels
                    .set(&self.name, own_label, &purpose, Some(vec![hop]));
            }
            if !has_previous {
                self.is_up(key);
            }
            self.preempt(interface);
        }
    }

    /// Where packets of an LSP go
    fn hop(&self, key: &Key) -> Option<Nexthop> {
        let lsp = self.lsps.get(key)?;
        let Next::Hop {
            interface, address, ..
        } = lsp.next
        else {
            return None;
        };
        let label = lsp.reservation.as_ref()?.label;
        Some(Nexthop {
            gateway: Some(address.into()),
            interface: Some(self.interfaces.get(&interface)?.name.to_string()),
            labels: if label == IMPLICIT_NULL {
                vec![]
            } else {
                vec![label]
            },
            ..Nexthop::default()
        })
    }

    fn path_error(&mut self, message: &Message) {
        let Some(problem) = message.problem else {
            return;
        };
        for key in message_keys(message) {
            if self.lsps.contains_key(&key) {
                let is_ours = self.lsps[&key].previous.is_none();
                if !(is_ours && problem.is_notification()) {
                    self.report(key, problem);
                }
            }
        }
    }

    /// Goes to those who made the reservation.
    fn reservation_error(&mut self, message: Message) {
        for key in message_keys(&message) {
            let Some(Next::Hop {
                interface, address, ..
            }) = self.lsps.get(&key).map(|lsp| lsp.next.clone())
            else {
                continue;
            };
            let sender = message.flows.iter().filter(|f| f.sender == key.1);
            let answer = Message {
                hop: self.own_hop(interface, address),
                flows: sender.cloned().collect(),
                ttl: 64,
                ..message.clone()
            };
            self.send(interface, address, &answer);
        }
    }

    // Neighbors

    fn hello(&mut self, interface: u32, source: Ipv4Addr, message: &Message) {
        let Some((is_request, other, own)) = message.hello else {
            return;
        };
        if self.on_link(source) != Some(interface) {
            return;
        }
        let now = self.now;
        let neighbor = self.neighbors.entry(source).or_insert_with(|| Neighbor {
            interface,
            own: random() as u32 | 1,
            other: 0,
            heard: now,
            ask_at: now,
            is_lost: false,
        });
        let has_reset = other == 0 || neighbor.other != 0 && other != neighbor.other;
        let is_wrong = !is_request && own != neighbor.own;
        if (has_reset || is_wrong) && neighbor.other != 0 && !neighbor.is_lost {
            self.lose(source, "it has restarted");
        }
        if other == 0 || is_wrong {
            return;
        }
        let neighbor = self.neighbors.get_mut(&source).expect("exists");
        neighbor.heard = now;
        neighbor.other = other;
        neighbor.is_lost = false;
        if is_request {
            // There is no need to ask as well.
            if let Some(interval) = self.cfg.hello {
                neighbor.ask_at = now + interval;
            }
            let answer = Message {
                hello: Some((false, neighbor.own, neighbor.other)),
                ..Message::new(Kind::Hello)
            };
            self.send(interface, source, &answer);
        }
    }

    fn lose(&mut self, address: Ipv4Addr, reason: &str) {
        let now = self.now;
        warn!(protocol = %self.name, neighbor = %address, reason, "lost a neighbor");
        if let Some(neighbor) = self.neighbors.get_mut(&address) {
            neighbor.is_lost = true;
            neighbor.own = random() as u32 | 1;
            neighbor.other = 0;
            neighbor.heard = now;
        }
        for key in self.keys(|lsp| lsp.is_before(address)) {
            self.remove(key);
        }
        for key in self.keys(|lsp| lsp.is_next(address)) {
            self.lose_next(key);
        }
    }

    fn check_neighbors(&mut self) {
        let (now, Some(interval)) = (self.now, self.cfg.hello) else {
            return;
        };
        let mut used = BTreeMap::new();
        for lsp in self.lsps.values() {
            if let Next::Hop {
                interface, address, ..
            } = lsp.next
            {
                used.insert(address, interface);
            }
            if let Some(p) = &lsp.previous {
                used.insert(p.hop.address, p.interface);
            }
        }
        for (address, interface) in &used {
            self.neighbors.entry(*address).or_insert_with(|| Neighbor {
                interface: *interface,
                own: random() as u32 | 1,
                other: 0,
                heard: now,
                ask_at: now,
                is_lost: false,
            });
        }
        let limit = interval.mul_f64(HELLOS_TO_LOSE);
        self.neighbors
            .retain(|address, n| used.contains_key(address) || n.heard + AVOID > now);
        let silent = self.neighbors.iter().filter(|(_, n)| {
            // Not everybody answers.
            !n.is_lost && n.other != 0 && n.heard + limit < now
        });
        for address in silent.map(|(address, _)| *address).collect::<Vec<_>>() {
            self.lose(address, "it does not answer");
        }
        let mut hellos = Vec::new();
        for (address, n) in self.neighbors.iter_mut().filter(|(_, n)| n.ask_at <= now) {
            n.ask_at = now + interval;
            hellos.push((n.interface, *address, (true, n.own, n.other)));
        }
        for (interface, address, hello) in hellos {
            let message = Message {
                hello: Some(hello),
                ..Message::new(Kind::Hello)
            };
            self.send(interface, address, &message);
        }
    }

    // Our own tunnels

    /// Something went wrong with an LSP that begins here.
    fn failed(&mut self, key: Key, problem: &str, node: Option<Ipv4Addr>) {
        let now = self.now;
        let (own, addresses) = (&self.name, &self.addresses);
        let Some(t) = self.tunnels.iter_mut().find(|t| t.session == key.0) else {
            return;
        };
        if let Some(node) = node.filter(|ip| !addresses.contains(ip) && *ip != t.session.to) {
            t.avoid.insert(node, now + AVOID);
        }
        let lsp = key.1.lsp;
        if t.current == Some(lsp) {
            warn!(protocol = %own, tunnel = %t.config.name, problem, "tunnel is down");
            t.current = None;
            t.retry_at = t.retry_at.min(now);
            t.problem = Some(problem.into());
        } else if t.new.is_some_and(|(new, _)| new == lsp) {
            t.new = None;
            if t.problem.as_deref() != Some(problem) {
                warn!(protocol = %own, tunnel = %t.config.name, problem, "cannot set up tunnel");
            }
            t.problem = Some(problem.into());
            t.retry_at = now + jitter(t.retry, 0.8, 1.2);
            t.retry = (t.retry * 2).min(LAST_RETRY);
        }
        self.remove(key);
    }

    fn is_up(&mut self, key: Key) {
        let now = self.now;
        let Some(t) = self.tunnels.iter_mut().find(|t| t.session == key.0) else {
            return;
        };
        if t.new.is_some_and(|(new, _)| new == key.1.lsp) {
            if let Some(old) = t.current.replace(key.1.lsp) {
                t.old.push((old, now + OLD));
            }
            info!(protocol = %self.name, tunnel = %t.config.name, lsp = key.1.lsp, "tunnel is up");
            t.new = None;
            t.problem = None;
            t.retry = FIRST_RETRY;
        }
    }

    fn wanted(&self, t: &Tunnel) -> Constraints {
        Constraints {
            bandwidth: t.config.bandwidth,
            priority: t.config.setup,
            exclude: t.config.exclude.clone(),
            include_any: t.config.include_any.clone(),
            include_all: t.config.include_all.clone(),
            avoid: t.avoid.keys().map(|ip| IpAddr::V4(*ip)).collect(),
        }
    }

    /// The best path for a tunnel and its metric, if the network is known
    fn best(&self, t: &Tunnel) -> Option<(Vec<IpAddr>, u32)> {
        if !t.config.path.is_empty() {
            return None;
        }
        let wanted = self.wanted(t);
        // The new LSP can have the bandwidth of the one before.
        let own = t.current.and_then(|lsp| self.steps(t, lsp));
        let own = own.unwrap_or_default();
        self.networks.iter().find_map(|network| {
            if own.is_empty() || wanted.bandwidth == 0.0 {
                return network.path(t.config.to.into(), &wanted);
            }
            let network = network.without(&own, wanted.bandwidth);
            network.path(t.config.to.into(), &wanted)
        })
    }

    /// The routers on the path of an LSP of ours
    fn steps(&self, t: &Tunnel, lsp: u16) -> Option<Vec<IpAddr>> {
        let sender = Sender {
            address: self.cfg.address,
            lsp,
        };
        let route = self.lsps.get(&(t.session, sender))?.route.as_ref()?;
        Some(route.iter().map(|step| step.address.into()).collect())
    }

    /// Sets up an LSP, or first asks for a path.
    fn start(&mut self, index: usize) {
        let t = &self.tunnels[index];
        if !t.config.ask {
            let path = self.best(t).map(|(path, _)| strict(&path));
            self.start_with(index, path);
            return;
        }
        let existing = t.current.and_then(|lsp| self.steps(t, lsp));
        let question = PathQuestion {
            from: self.cfg.address.into(),
            to: t.config.to.into(),
            wanted: self.wanted(t),
            hold: t.config.hold,
            existing: existing.map(|path| (path, t.config.bandwidth)),
        };
        self.tunnels[index].is_asking = true;
        self.questions.push((index, question));
    }

    /// The answer to one of the questions
    pub fn set_path(&mut self, index: usize, answer: PathAnswer, now: Instant) {
        self.now = now;
        let step = |step: PathStep| match step.address {
            IpAddr::V4(address) => Ok(Step {
                address,
                len: 32,
                loose: step.loose,
            }),
            IpAddr::V6(_) => Err("the path is one for IPv6".to_string()),
        };
        let path = answer.and_then(|path| path.into_iter().map(step).collect::<Result<_, _>>());
        let Some(t) = self.tunnels.get_mut(index) else {
            return;
        };
        t.is_asking = false;
        let path: Vec<Step> = match path {
            Ok(path) => path,
            Err(problem) => {
                if t.current.is_none() {
                    if t.problem.as_ref() != Some(&problem) {
                        warn!(protocol = %self.name, tunnel = %t.config.name, problem, "no path for tunnel");
                    }
                    t.problem = Some(problem);
                    t.retry_at = now + jitter(t.retry, 0.8, 1.2);
                    t.retry = (t.retry * 2).min(LAST_RETRY);
                }
                return;
            }
        };
        let t = &self.tunnels[index];
        let is_new = t.current.is_none_or(|lsp| {
            let sender = Sender {
                address: self.cfg.address,
                lsp,
            };
            let current = self.lsps.get(&(t.session, sender));
            current.is_none_or(|lsp| lsp.route.as_ref() != Some(&path))
        });
        if is_new {
            self.start_with(index, Some(path));
        }
    }

    fn start_with(&mut self, index: usize, path: Option<Vec<Step>>) {
        let now = self.now;
        let t = &self.tunnels[index];
        let c = &t.config;
        let affinities = [&c.exclude, &c.include_any, &c.include_all].map(mask);
        self.next_lsp = self.next_lsp.checked_add(1).unwrap_or(1);
        let sender = Sender {
            address: self.cfg.address,
            lsp: self.next_lsp,
        };
        let lsp = Lsp {
            previous: None,
            ttl: 255,
            protocol: packet::IPV4,
            attributes: Some(Attributes {
                setup: c.setup,
                hold: c.hold,
                flags: SHARED | RECORD_LABELS,
                name: c.name.clone(),
                affinities: (affinities != [0; 3]).then_some(affinities),
            }),
            traffic: Traffic::new(c.bandwidth, 1500),
            route: path.or_else(|| (!c.path.is_empty()).then(|| c.path.clone())),
            record: Some(Vec::new()),
            others: Vec::new(),
            next: Next::Unknown,
            label: None,
            reservation: None,
            path_timer: Timer::now(now),
            reservation_timer: Timer::now(now),
        };
        let key = (t.session, sender);
        self.tunnels[index].new = Some((sender.lsp, now + PATIENCE));
        self.lsps.insert(key, lsp);
        self.look_again(key);
        if let Some(Next::Hop { interface, .. }) = self.lsps.get(&key).map(|lsp| &lsp.next) {
            let mtu = self.interfaces[interface].mtu;
            self.lsps.get_mut(&key).expect("exists").traffic.largest = mtu;
        }
    }

    fn check_tunnels(&mut self) {
        let now = self.now;
        for index in 0..self.tunnels.len() {
            let t = &mut self.tunnels[index];
            t.avoid.retain(|_, until| *until > now);
            let session = t.session;
            let address = self.cfg.address;
            let key = |lsp| (session, Sender { address, lsp });
            let old = t.old.extract_if(.., |(_, until)| *until <= now);
            for (lsp, _) in old.collect::<Vec<_>>() {
                self.remove(key(lsp));
            }
            let t = &self.tunnels[index];
            if let Some((lsp, _)) = t.new.filter(|(_, until)| *until <= now) {
                self.failed(key(lsp), "no answer", None);
            }
            let t = &mut self.tunnels[index];
            if t.new.is_some() || t.is_asking {
                continue;
            }
            if t.current.is_none() {
                if t.retry_at <= now {
                    self.start(index);
                }
            } else if t.look_at <= now {
                t.look_at = now + REOPTIMIZE;
                let t = &self.tunnels[index];
                if t.config.ask || self.can_be_better(t) {
                    self.start(index);
                }
            }
        }
    }

    fn can_be_better(&self, t: &Tunnel) -> bool {
        let Some((path, cost)) = self.best(t) else {
            return false;
        };
        let own = t.current.and_then(|lsp| self.steps(t, lsp));
        let own = own.unwrap_or_default();
        let mut costs = self.networks.iter().map(|network| network.cost(&own));
        own != path && costs.all(|now| now.is_none_or(|now| cost < now))
    }

    /// The routes through the tunnels that are up
    pub fn routes(&self) -> Vec<TunnelRoute> {
        let mut out = Vec::new();
        for t in &self.tunnels {
            let Some(lsp) = t.current else {
                continue;
            };
            let address = self.cfg.address;
            let Some(hop) = self.hop(&(t.session, Sender { address, lsp })) else {
                continue;
            };
            let own = self.steps(t, lsp).unwrap_or_default();
            let metric = self.networks.iter().find_map(|n| n.cost(&own));
            let all = t.config.routes.iter().copied();
            for prefix in all.chain([Ipv4Net::from(t.config.to)]) {
                out.push(TunnelRoute {
                    prefix,
                    hop: hop.clone(),
                    metric,
                });
            }
        }
        out
    }

    pub fn tick(&mut self, now: Instant) {
        self.now = now;
        for key in self.keys(|lsp| lsp.previous.as_ref().is_some_and(|p| p.expires <= now)) {
            self.remove(key);
        }
        for key in self.keys(|lsp| lsp.reservation.as_ref().is_some_and(|r| r.expires <= now)) {
            self.forget_reservation(key);
        }
        self.check_neighbors();
        self.check_tunnels();
        self.poll(now);
    }

    /// Sends what is due.
    pub fn poll(&mut self, now: Instant) {
        self.now = now;
        let refresh = self.cfg.refresh;
        for key in self.keys(|lsp| lsp.path_timer.at <= now) {
            self.send_path(key);
            let lsp = self.lsps.get_mut(&key).expect("exists");
            lsp.path_timer.sent(now, refresh);
        }
        for key in self.keys(|lsp| lsp.reservation_timer.at <= now) {
            // It may have been together with another one.
            let lsp = self.lsps.get_mut(&key).expect("exists");
            if lsp.reservation_timer.at <= now {
                lsp.reservation_timer.sent(now, refresh);
                self.send_reservation(key);
            }
        }
    }

    /// Tells everybody that our LSPs are gone.
    pub fn stop(&mut self) {
        for key in self.keys(|_| true) {
            if self.lsps[&key].previous.is_some() {
                self.forget_reservation(key);
            }
            self.remove(key);
        }
    }

    pub fn counts(&self) -> (usize, usize, usize) {
        let up = self.tunnels.iter().filter(|t| t.current.is_some());
        let through = self.lsps.values().filter(|lsp| lsp.previous.is_some());
        (up.count(), self.tunnels.len(), through.count())
    }

    pub fn details(&self) -> Vec<Section> {
        let rate = |rate: f32| format!("{} Mbit/s", rate / 125_000.0);
        let tunnels = self.tunnels.iter().map(|t| {
            let state = match (t.current, &t.problem) {
                (Some(lsp), _) => format!("up, LSP {lsp}"),
                (None, Some(problem)) => format!("down: {problem}"),
                (None, None) => "starting".into(),
            };
            vec![
                t.config.name.clone(),
                t.config.to.to_string(),
                rate(t.config.bandwidth),
                state,
            ]
        });
        let lsps = self.lsps.iter().map(|((session, sender), lsp)| {
            let label = |label: Option<u32>| label.map_or("-".into(), |l| l.to_string());
            let from = lsp.previous.as_ref().map(|p| p.hop.address.to_string());
            let (to, own) = match &lsp.next {
                Next::Hop { address, .. } => (address.to_string(), lsp.label),
                Next::End => ("here".into(), Some(IMPLICIT_NULL)),
                Next::Unknown => ("?".into(), None),
                Next::None(problem) => (problem.to_string(), None),
            };
            vec![
                format!(
                    "{} tunnel {} LSP {}",
                    sender.address, session.tunnel, sender.lsp
                ),
                session.to.to_string(),
                from.unwrap_or("here".into()),
                label(own),
                to,
                label(lsp.reservation.as_ref().map(|r| r.label)),
                rate(lsp.traffic.rate),
            ]
        });
        let free = self.bandwidths().into_iter().map(|(name, free)| {
            let all = free.map(|f| (f / 125_000.0).to_string());
            vec![name, all.join(" ")]
        });
        let header = [
            "From",
            "To",
            "Router before",
            "Label",
            "Next router",
            "Label",
            "Bandwidth",
        ];
        vec![
            Section::new("Tunnels", &["Name", "To", "Bandwidth", "State"], tunnels),
            Section::new("LSPs", &header, lsps),
            Section::new(
                "Free bandwidth",
                &["Interface", "Mbit/s for the priorities 0 to 7"],
                free,
            ),
        ]
    }

    #[cfg(test)]
    pub(crate) fn lsp_count(&self) -> usize {
        self.lsps.len()
    }
}

fn record_of(own: Ipv4Addr, label: Option<u32>, before: Option<&[u8]>) -> Vec<u8> {
    record(own, label, before.unwrap_or_default())
}

/// Whether to say where the LSP should go
fn lsp_has_route(lsp: &Lsp, steps: &[Step]) -> bool {
    lsp.route.is_some() || steps.len() > 1
}

fn name_of((session, sender): &Key) -> String {
    let (from, tunnel, lsp) = (sender.address, session.tunnel, sender.lsp);
    format!("LSP {lsp} of tunnel {tunnel} from {from} to {}", session.to)
}

fn message_keys(message: &Message) -> Vec<Key> {
    let Some(session) = message.session else {
        return Vec::new();
    };
    let all = message.flows.iter().map(|flow| (session, flow.sender));
    all.collect()
}

/// The prefix of a route for a table
pub fn prefix(net: Ipv4Net) -> NetAddr {
    NetAddr::V4(net)
}
