//! The LSPs that begin here, end here or lead through here, without any input or output of its
//! own

mod protect;
mod reliable;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ipnet::Ipv4Net;
use iris_core::{
    Bandwidths, Constraints, IMPLICIT_NULL, LabelTable, PathAnswer, PathQuestion, PathStep,
    Section, TeEnd, TeNetwork, TunnelOrder, TunnelOrders, TunnelState, jitter, random,
};
use iris_sys::raw::Packet;
use iris_types::te::{Groups, write_groups};
use iris_types::{InterfaceInfo, NetAddr, Nexthop, interface_matches};
use tracing::{debug, info, warn};

use self::protect::{Bypass, Protection};
use self::reliable::{About, Group, How, Reliability, Sent};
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
/// How long to remember a neighbor that no LSP needs
const LONG_SILENCE: Duration = Duration::from_secs(300);
/// A path can have so many routers that there is no more space for all of them.
const MAX_RECORD: usize = 1000;
/// So many routers can check whether we are there.
const MAX_NEIGHBORS: usize = 4096;

/// What an LSP should have in case that something fails
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProtectionConfig {
    /// Ways around the next router, and not only around the link to it
    pub node: bool,
    /// Ways with enough bandwidth
    pub bandwidth: bool,
}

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
    pub protection: Option<ProtectionConfig>,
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
    /// Whether to use RFC 2961 and RFC 8370 with neighbors that know them
    pub reduce: bool,
    /// How often to check whether the routers with their own addresses are there
    pub node_hello: Duration,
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
    life: Duration,
    /// Of the last message
    id: Option<Id>,
    /// Nothing comes from there any more. Somebody else may have a bypass to here.
    is_gone: bool,
    /// It is the beginning of a bypass and not on the link.
    is_far: bool,
    record: Option<Vec<u8>>,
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
    life: Duration,
    /// Of the last message, and who has sent it
    id: Option<Id>,
    from: Ipv4Addr,
}

struct Lsp {
    /// `None`: it begins here.
    previous: Option<Previous>,
    /// Routers with a bypass to here that they use, by the addresses in their messages
    merged: BTreeMap<Ipv4Addr, Previous>,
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
    protection: Option<Protection>,
    path_sent: Option<Sent>,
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
        let is_next = matches!(self.next, Next::Hop { address, .. } if address == wanted);
        is_next && self.in_use().is_none()
    }

    fn is_before(&self, wanted: Ipv4Addr) -> bool {
        self.previous
            .as_ref()
            .is_some_and(|p| p.hop.address == wanted && !p.is_gone)
    }

    /// Where it goes if it does not take a bypass
    fn interface(&self) -> Option<u32> {
        match self.next {
            Next::Hop { interface, .. } if self.in_use().is_none() => Some(interface),
            _ => None,
        }
    }
}

struct Tunnel {
    /// `None` if a server wants it, and nobody here has asked for it
    own: Option<TunnelConfig>,
    /// The same with what a server wants to be different
    config: TunnelConfig,
    /// It is there for LSPs that lose the way to their next router.
    bypass: Option<Bypass>,
    /// A server wants that there is no LSP.
    is_off: bool,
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

impl Tunnel {
    fn new(number: u16, from: Ipv4Addr, config: TunnelConfig, now: Instant) -> Self {
        Self {
            session: Session {
                to: config.to,
                tunnel: number,
                from: from.into(),
            },
            own: None,
            config,
            bypass: None,
            is_off: false,
            current: None,
            new: None,
            is_asking: false,
            old: Vec::new(),
            retry_at: now,
            retry: FIRST_RETRY,
            avoid: BTreeMap::new(),
            problem: None,
            look_at: now + REOPTIMIZE,
        }
    }

    fn lsps(&self) -> impl Iterator<Item = u16> {
        let old = self.old.iter().map(|(lsp, _)| *lsp);
        let new = self.new.map(|(lsp, _)| lsp);
        self.current.into_iter().chain(new).chain(old)
    }

    fn state(&self) -> String {
        match (self.current, &self.problem) {
            (Some(lsp), _) => format!("up, LSP {lsp}"),
            (None, Some(problem)) => format!("down: {problem}"),
            (None, None) => "starting".into(),
        }
    }
}

impl TunnelConfig {
    /// What a server wants it to be like. `None` if it is not for IPv4.
    fn ordered(&self, order: &TunnelOrder) -> Option<Self> {
        let IpAddr::V4(to) = order.to else {
            return None;
        };
        let step = |step: &PathStep| match step.address {
            IpAddr::V4(address) => Some(Step {
                address,
                len: 32,
                loose: step.loose,
            }),
            IpAddr::V6(_) => None,
        };
        let wanted = &order.wanted;
        Some(Self {
            name: self.name.clone(),
            to,
            bandwidth: wanted.bandwidth,
            setup: wanted.priority,
            hold: order.hold.min(wanted.priority),
            path: order.path.iter().map(step).collect::<Option<_>>()?,
            ask: false,
            exclude: wanted.exclude.clone(),
            include_any: wanted.include_any.clone(),
            include_all: wanted.include_all.clone(),
            protection: self.protection,
            routes: self.routes.clone(),
        })
    }
}

/// What we know about another router (RFC 3209 5)
struct Neighbor {
    /// It is known by its own address, and may be far away (RFC 4558).
    is_node: bool,
    /// What it can do, by its last hello
    abilities: u32,
    own: u32,
    other: u32,
    heard: Instant,
    ask_at: Instant,
    is_lost: bool,
}

impl Neighbor {
    fn new(is_node: bool, now: Instant) -> Self {
        Self {
            is_node,
            abilities: 0,
            own: random() as u32 | 1,
            other: 0,
            heard: now,
            ask_at: now,
            is_lost: false,
        }
    }
}

/// A packet for a neighbor, which may be on its way to somebody else
#[derive(Debug, Clone)]
pub struct Output {
    pub device: Arc<str>,
    pub neighbor: Ipv4Addr,
    /// If it goes through a tunnel, the outermost first
    pub labels: Vec<u32>,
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
    /// By the numbers of their sessions
    tunnels: BTreeMap<u16, Tunnel>,
    neighbors: BTreeMap<Ipv4Addr, Neighbor>,
    /// The own addresses of routers by their addresses on links
    nodes: BTreeMap<Ipv4Addr, Ipv4Addr>,
    reliability: Reliability,
    /// Some LSP may need another bypass.
    has_changed: bool,
    outputs: Vec<Output>,
    questions: Vec<(u16, PathQuestion)>,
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
        let tunnels = (1..).zip(&cfg.tunnels).map(|(number, config)| {
            let tunnel = Tunnel::new(number, cfg.address, config.clone(), now);
            let own = Some(config.clone());
            (number, Tunnel { own, ..tunnel })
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
            nodes: BTreeMap::new(),
            reliability: Reliability::new(),
            has_changed: false,
            outputs: Vec::new(),
            questions: Vec::new(),
            // Others may still know those of the process before this one.
            next_lsp: random() as u16,
            now,
        }
    }

    pub fn take_outputs(&mut self) -> Vec<Output> {
        let outputs = std::mem::take(&mut self.outputs);
        self.pack(outputs)
    }

    /// For paths for our tunnels. [`Self::set_path`] takes the answers.
    pub fn take_questions(&mut self) -> Vec<(u16, PathQuestion)> {
        std::mem::take(&mut self.questions)
    }

    /// The routers whose ways [`Self::set_ways`] should have
    pub fn lacks_ways(&self) -> bool {
        let mut wanted = self.wanted_ways.iter();
        wanted.any(|to| !self.ways.contains_key(to))
    }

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
            let is_lost = |p: &Previous| {
                !p.is_gone && !p.is_far && !self.interfaces.contains_key(&p.interface)
            };
            if self.lsps[&key].previous.as_ref().is_some_and(is_lost) {
                self.lose_previous(key, false);
            }
            let Some(lsp) = self.lsps.get(&key).filter(|lsp| lsp.in_use().is_none()) else {
                continue;
            };
            if let Next::Hop {
                interface, address, ..
            } = lsp.next
            {
                if self.on_link(address) != Some(interface) {
                    self.fail_next(key, false);
                }
            } else {
                self.look_again(key);
            }
        }
        self.has_changed = true;
    }

    pub fn set_ways(&mut self, ways: BTreeMap<Ipv4Addr, Option<(u32, Ipv4Addr)>>, now: Instant) {
        self.now = now;
        let old = std::mem::replace(&mut self.ways, ways);
        self.send_held();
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
        for tunnel in self.tunnels.values_mut() {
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
        if let Some(tunnel) = self.tunnels.values().find(|t| t.session == key.0) {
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
        if self.lsps.get(&key).is_none_or(|lsp| lsp.in_use().is_some()) {
            return;
        }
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
                self.send_tear(key, &old, false);
            }
            self.forget_reservation(key);
        }
        match next {
            Next::None(problem) => self.report(key, problem),
            // Without its reservation, the LSP itself may be gone.
            Next::End => {
                if let Some(lsp) = self.lsps.get_mut(&key) {
                    lsp.reservation_timer = Timer::now(now);
                }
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
            let (Some(i), Some(r)) = (lsp.interface(), &lsp.reservation) else {
                continue;
            };
            if i != interface || lsp.hold() > priority || without == Some(*session) {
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
            let there =
                self.keys(|lsp| lsp.interface() == Some(interface) && lsp.reservation.is_some());
            let Some(key) = there.into_iter().max_by_key(|key| self.lsps[key].hold()) else {
                return;
            };
            info!(protocol = %self.name, lsp = %name_of(&key), "more important LSPs need the bandwidth");
            let problem = Problem::preempted(self.cfg.address);
            let next = std::mem::replace(
                &mut self.lsps.get_mut(&key).expect("exists").next,
                Next::None(problem),
            );
            self.send_tear(key, &next, false);
            self.forget_reservation(key);
            self.report(key, problem);
        }
    }

    // Messages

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

    /// The path message for the next router
    fn path_to_next(&self, key: &Key) -> Option<(Ipv4Addr, How, Message)> {
        let lsp = &self.lsps[key];
        if lsp.in_use().is_some() {
            return self.path_around(key);
        }
        let Next::Hop {
            interface,
            address,
            ref route,
            ..
        } = lsp.next
        else {
            return None;
        };
        let hop = self.own_hop(interface, address)?;
        let label = lsp.reservation.as_ref().map(|r| r.label);
        let label = label.filter(|_| lsp.has(RECORD_LABELS));
        let own = self.cfg.address;
        let record = lsp.record.as_ref();
        let record = record.map(|r| record_of(hop.address, own, 0, label, Some(r)));
        let mut message = self.about(key, Kind::Path);
        message.flows[0].record = record.filter(|r| r.len() <= MAX_RECORD);
        message.hop = Some(hop);
        message.ttl = lsp.ttl;
        message.refresh = Some(self.refresh(self.is_path_rare(lsp)).as_millis() as u32);
        message.route.clone_from(route);
        message.protocol = Some(lsp.protocol);
        message.attributes.clone_from(&lsp.attributes);
        message.others = self.others_for_next(lsp);
        Some((address, How::Along(*key, interface), message))
    }

    /// `false` if the neighbor is too busy for it.
    fn send_path(&mut self, key: Key) -> bool {
        let (now, refresh) = (self.now, self.cfg.refresh);
        let Some((to, how, message)) = self.path_to_next(&key) else {
            let lsp = self.lsps.get_mut(&key).expect("exists");
            lsp.path_timer.sent(now, refresh);
            return true;
        };
        let refresh = Duration::from_millis(message.refresh.unwrap_or(0).into());
        let lsp = self.lsps.get_mut(&key).expect("exists");
        let before = lsp.path_sent.take();
        if before
            .as_ref()
            .is_none_or(|sent| !sent.is_same(to, &message))
            && self.is_busy(to, self.node_of(to))
        {
            self.lsps.get_mut(&key).expect("exists").path_sent = before;
            return false;
        }
        let sent = self.repeat(About::Path(key), to, how, message, before);
        let mut timer = self.lsps[&key].path_timer;
        self.schedule(&mut timer, sent.as_ref(), refresh);
        let lsp = self.lsps.get_mut(&key).expect("exists");
        (lsp.path_timer, lsp.path_sent) = (timer, sent);
        true
    }

    /// Tells the routers behind that there is no LSP any more. With `is_conditional`, those
    /// behind a bypass keep it (RFC 9705 4.4).
    fn send_tear(&mut self, key: Key, next: &Next, is_conditional: bool) {
        self.forget_message(About::Path(key));
        let mut message = self.about(&key, Kind::PathTear);
        let lsp = &self.lsps[&key];
        if let Some(p) = lsp.in_use().cloned() {
            let has_arrived = lsp.path_sent.as_ref().is_some_and(|sent| sent.has_arrived);
            if !has_arrived {
                self.tear_far(key, p.target);
            }
            if let Some(hop) = self.bypass_hop(p.bypass) {
                let sender = Sender {
                    address: p.sender,
                    ..key.1
                };
                message.flows[0].sender = sender;
                message.hop = Some(Hop {
                    address: self.cfg.address,
                    link: 0,
                });
                let how = How::Around((key.0, sender), hop);
                self.deliver(About::Other, p.target, how, message);
            }
            return;
        }
        let Next::Hop {
            interface, address, ..
        } = *next
        else {
            return;
        };
        // If somebody behind us uses a bypass, this may go around the end of ours, which waits.
        let target = lsp
            .protection
            .as_ref()
            .filter(|p| p.is_node && lsp.is_repaired());
        if let Some(target) = target.map(|p| p.target) {
            self.tear_far(key, target);
        }
        message.hop = self.own_hop(interface, address);
        message.is_conditional = is_conditional;
        self.deliver(About::Other, address, How::Along(key, interface), message);
    }

    /// The LSPs that are in one message for a router before
    fn members(&self, (session, hop, is_shared): Group) -> Vec<Key> {
        let all = self.lsps.iter().filter(|(key, lsp)| {
            let mut upstreams = lsp.upstreams(key).into_iter();
            key.0 == session
                && lsp.has(SHARED) == is_shared
                && upstreams.any(|(_, h, _)| h.address == hop)
        });
        all.map(|(key, _)| *key).collect()
    }

    /// Tells the routers before what they can use for an LSP, and all others of the tunnel.
    /// `false` if one of them is too busy for it.
    fn send_reservation(&mut self, key: Key) -> bool {
        let lsp = &self.lsps[&key];
        let is_shared = lsp.has(SHARED);
        let hops: BTreeMap<_, _> = lsp
            .upstreams(&key)
            .into_iter()
            .map(|(_, hop, interface)| (hop.address, (hop, interface)))
            .collect();
        let mut is_done = true;
        for (hop, interface) in hops.into_values() {
            is_done &= self.send_reservations((key.0, hop.address, is_shared), hop, interface);
        }
        is_done
    }

    fn send_reservations(&mut self, group: Group, hop: Hop, interface: u32) -> bool {
        let to = hop.address;
        let near = self
            .own_hop(interface, to)
            .filter(|_| self.on_link(to).is_some());
        let own = near.map_or(self.cfg.address, |own| own.address);
        let mut message = Message {
            session: Some(group.0),
            hop: Some(Hop {
                address: own,
                link: hop.link,
            }),
            style: if group.2 {
                SHARED_EXPLICIT
            } else {
                FIXED_FILTER
            },
            ..Message::new(Kind::Resv)
        };
        let mut members = self.members(group);
        let mut is_rare = true;
        members.retain(|key| {
            let lsp = &self.lsps[key];
            let (label, traffic, after) = match (&lsp.next, &lsp.reservation) {
                (Next::End, _) => (Some(IMPLICIT_NULL), lsp.traffic, None),
                (_, Some(r)) => (lsp.label, r.traffic, r.record.as_deref()),
                _ => return false,
            };
            is_rare &= self.is_reservation_rare(lsp, to);
            let shown = label.filter(|_| lsp.has(RECORD_LABELS));
            let node = self.cfg.address;
            let record = lsp.record.as_ref();
            let record = record.map(|_| record_of(own, node, lsp.bypass_flags(), shown, after));
            let record = record.filter(|r| r.len() <= MAX_RECORD);
            for (sender, ..) in lsp
                .upstreams(key)
                .iter()
                .filter(|(_, h, _)| h.address == to)
            {
                message.flows.push(Flow {
                    traffic: Some(traffic),
                    sender: *sender,
                    label,
                    record: record.clone(),
                });
            }
            true
        });
        if message.flows.is_empty() {
            return true;
        }
        let refresh = self.refresh(is_rare);
        message.refresh = Some(refresh.as_millis() as u32);
        let before = self.reliability.groups.remove(&group);
        if before
            .as_ref()
            .is_none_or(|sent| !sent.is_same(to, &message))
            && self.is_busy(to, self.node_of(to))
        {
            self.reliability
                .groups
                .extend(before.map(|sent| (group, sent)));
            return false;
        }
        let sent = self.repeat(About::Reservation(group), to, How::Direct, message, before);
        for key in members {
            let mut timer = self.lsps[&key].reservation_timer;
            self.schedule(&mut timer, sent.as_ref(), refresh);
            self.lsps.get_mut(&key).expect("exists").reservation_timer = timer;
        }
        self.reliability
            .groups
            .extend(sent.map(|sent| (group, sent)));
        true
    }

    /// Tells the sender about a problem.
    fn report(&mut self, key: Key, problem: Problem) {
        let Some(lsp) = self.lsps.get(&key) else {
            return;
        };
        if lsp.previous.is_none() {
            // What routers say about their bandwidth will soon be right.
            let node = (problem.code == ROUTING).then_some(problem.node);
            self.failed(key, &problem.to_string(), node);
            return;
        }
        for (sender, hop, _) in lsp.upstreams(&key) {
            let mut message = self.about(&key, Kind::PathErr);
            message.flows[0].sender = sender;
            message.problem = Some(problem);
            self.deliver(About::Other, hop.address, How::Direct, message);
        }
    }

    /// There is nothing to use for an LSP any more. The router before has to know.
    fn forget_reservation(&mut self, key: Key) {
        let now = self.now;
        let Some(lsp) = self.lsps.get_mut(&key) else {
            return;
        };
        let label = lsp.label.take();
        if lsp.reservation.take().is_none() {
            return;
        }
        lsp.protection = None;
        self.has_changed = true;
        if let Some(label) = label {
            self.labels.release(&self.name, label);
        }
        let lsp = &self.lsps[&key];
        if lsp.previous.is_none() {
            self.failed(key, "the path is gone", None);
            return;
        }
        let is_shared = lsp.has(SHARED);
        for (sender, hop, _) in lsp.upstreams(&key) {
            // The others need a new message without this one.
            let group = (key.0, hop.address, is_shared);
            self.forget_message(About::Reservation(group));
            for other in self.members(group) {
                let other = self.lsps.get_mut(&other).expect("exists");
                other.reservation_timer = Timer::now(now);
            }
            let mut message = self.about(&key, Kind::ResvTear);
            message.flows[0].sender = sender;
            message.hop = Some(Hop {
                address: self.address_for(hop.address),
                link: hop.link,
            });
            message.style = FIXED_FILTER;
            self.deliver(About::Other, hop.address, How::Direct, message);
        }
    }

    /// Removes an LSP and tells the routers behind.
    fn remove(&mut self, key: Key) {
        self.remove_with(key, false);
    }

    fn remove_with(&mut self, key: Key, is_conditional: bool) {
        let Some(next) = self.lsps.get(&key).map(|lsp| lsp.next.clone()) else {
            return;
        };
        self.send_tear(key, &next, is_conditional);
        self.has_changed = true;
        if let Some(label) = self.lsps.remove(&key).and_then(|lsp| lsp.label) {
            self.labels.release(&self.name, label);
        }
    }

    /// The next router cannot be reached any more.
    fn lose_next(&mut self, key: Key) {
        let Some(lsp) = self.lsps.get_mut(&key) else {
            return;
        };
        self.reliability.forget(About::Path(key));
        (lsp.next, lsp.path_sent) = (Next::Unknown, None);
        if let Some(p) = lsp.protection.take() {
            // RFC 9705 4.5.1
            self.tear_far(key, p.target);
        }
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
        // Others look at what goes past them only if it says so.
        let is_ours = |ip| matches!(ip, IpAddr::V4(ip) if self.addresses.contains(&ip));
        if !packet.alert && !is_ours(packet.destination) {
            return;
        }
        let is_bundle = packet.data.get(1) == Some(&packet::BUNDLE);
        for data in packet::unbundle(&packet.data) {
            match Message::read(data) {
                Ok(message) => {
                    let ttl = if is_bundle { message.ttl } else { packet.ttl };
                    self.take(packet.interface, source, ttl, message);
                }
                Err(Some((message, code, value))) => {
                    debug!(protocol = %self.name, %source, code, value, "cannot use a message");
                    let problem = Problem::new(self.cfg.address, code, value);
                    self.reject(&message, problem);
                }
                Err(None) => {}
            }
        }
    }

    fn take(&mut self, interface: u32, source: Ipv4Addr, ttl: u8, message: Message) {
        let from = self.note(source, &message);
        self.acknowledge(from, &message);
        match message.kind {
            Kind::Path => self.path(interface, ttl, message),
            Kind::Resv => self.reservation(interface, message),
            Kind::PathErr => self.path_error(&message),
            Kind::ResvErr => self.reservation_error(message),
            Kind::PathTear => {
                for key in message_keys(&message) {
                    self.torn(key, &message);
                }
            }
            Kind::ResvTear => {
                for key in message_keys(&message) {
                    let Some(key) = self.reserved_key(&key, interface) else {
                        continue;
                    };
                    let old = self.lsps[&key].reservation.as_ref().and_then(|r| r.id);
                    let is_old = |old| message.id.is_some_and(|(new, _)| new.is_older_than(old));
                    if !old.is_some_and(is_old) {
                        self.forget_reservation(key);
                    }
                }
            }
            Kind::Hello => self.hello(interface, source, &message),
            Kind::Ack => {}
            Kind::Summary => self.summary(source, &message),
        }
    }

    /// The LSP that a message from the next router is about, which may be the end of a bypass
    fn reserved_key(&self, key: &Key, wanted: u32) -> Option<Key> {
        match self.lsps.get(key) {
            Some(lsp) => (lsp.interface() == Some(wanted)).then_some(*key),
            None => self.repaired_by(key),
        }
    }

    /// Sends an error to whoever sent a message.
    fn reject(&mut self, message: &Message, problem: Problem) {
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
            answer.hop = Some(Hop {
                address: self.address_for(hop.address),
                ..hop
            });
        }
        self.deliver(About::Other, hop.address, How::Direct, answer);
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
            self.reject(&message, Problem::new(own, ROUTING, LOOP));
            return;
        }
        if is_new && self.addresses.contains(&session.to) && protocol != packet::IPV4 {
            self.reject(&message, Problem::new(own, ROUTING, BAD_PROTOCOL));
            return;
        }
        if ttl <= 1 {
            return;
        }
        let now = self.now;
        let life = Duration::from_millis(refresh.into()).mul_f64(KEEP);
        let id = message.id.map(|(id, _)| id);
        self.learn_node(hop.address, record.as_deref());
        let mut previous = Previous {
            hop,
            interface,
            expires: now + life,
            life,
            id,
            is_gone: false,
            is_far: self.on_link(hop.address).is_none(),
            record: None,
        };
        let Some(old) = self.lsps.get_mut(&key) else {
            if let Some(protected) = self.protected_by(&key) {
                previous.record = record;
                self.merge(protected, sender.address, previous);
                return;
            }
            let new = Lsp {
                previous: Some(previous),
                merged: BTreeMap::new(),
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
                protection: None,
                path_sent: None,
                path_timer: Timer::now(now),
                reservation_timer: Timer::now(now),
            };
            self.lsps.insert(key, new);
            self.look_again(key);
            return;
        };
        let is_failed = matches!(old.next, Next::None(_));
        let known = old.previous.as_mut();
        if let (Some(known), Some(id)) = (known, id)
            && known.hop == hop
            && let Some(last) = known.id
        {
            if id.is_older_than(last) {
                return;
            }
            if id == last && !known.is_gone && !is_failed {
                known.expires = now + life;
                return;
            }
        }
        let place = |p: &Previous| (p.hop, p.interface, p.is_gone);
        let has_moved = old.previous.as_ref().map(place) != Some(place(&previous));
        let is_same = old.route == message.route
            && old.traffic == traffic
            && old.attributes == message.attributes
            && old.protocol == protocol;
        if !is_same || old.record != record || old.others != message.others {
            old.path_timer = Timer::now(now);
        }
        if has_moved {
            old.reservation_timer = Timer::now(now);
        }
        old.previous = Some(previous);
        (old.ttl, old.protocol, old.traffic, old.record) = (ttl - 1, protocol, traffic, record);
        old.attributes = message.attributes.take();
        old.route = message.route.take();
        old.others = std::mem::take(&mut message.others);
        if !is_same || is_failed {
            if is_failed {
                // The sender should hear about it again.
                old.next = Next::Unknown;
            }
            self.look_again(key);
        }
        self.has_changed = true;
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
            let Some(key) = self.reserved_key(&(session, flow.sender), interface) else {
                continue;
            };
            let id = message.id.map(|(id, _)| id);
            let old = self.lsps[&key].reservation.as_ref();
            let last = old.filter(|r| r.from == hop.address).and_then(|r| r.id);
            let is_old = |last| id.is_some_and(|id| id.is_older_than(last));
            if self.is_lost(hop.address) || last.is_some_and(is_old) {
                continue;
            }
            self.learn_node(hop.address, flow.record.as_deref());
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
                self.reject(&about, error(ROUTING, BAD_LABEL));
                continue;
            };
            let lsp = &self.lsps[&key];
            let is_new = lsp
                .reservation
                .as_ref()
                .is_none_or(|r| r.traffic != traffic);
            let is_direct = lsp.in_use().is_none();
            if is_direct
                && is_new
                && self.free(interface, lsp.setup(), Some(session)) < traffic.rate
            {
                self.reject(&about, error(ADMISSION, NO_BANDWIDTH));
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
                life,
                id,
                from: hop.address,
            };
            if let Some(p) = lsp.protection.as_mut().filter(|p| p.in_use) {
                p.label = label;
            }
            let old = lsp.reservation.replace(new);
            lsp.label = own_label;
            let has_changed = old.is_none_or(|old| {
                (old.label, old.traffic) != (label, traffic) || old.record != flow.record
            });
            if !has_changed {
                continue;
            }
            lsp.reservation_timer = Timer::now(now);
            self.has_changed = true;
            self.check_target(key);
            self.set_label(key);
            if !has_previous {
                self.is_up(key);
            }
            self.preempt(interface);
        }
    }

    /// Tells the kernel where packets with our label of an LSP go.
    fn set_label(&mut self, key: Key) {
        let label = self.lsps.get(&key).and_then(|lsp| lsp.label);
        if let (Some(label), Some(hop)) = (label, self.hop(&key)) {
            let purpose = name_of(&key);
            self.labels
                .set(&self.name, label, &purpose, Some(vec![hop]));
        }
    }

    /// Where packets of an LSP go
    fn hop(&self, key: &Key) -> Option<Nexthop> {
        let lsp = self.lsps.get(key)?;
        if let Some(p) = lsp.in_use() {
            return self.hop_around(p);
        }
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
            let is_there = self.lsps.contains_key(&key);
            let Some(key) = is_there.then_some(key).or_else(|| self.repaired_by(&key)) else {
                continue;
            };
            let is_ours = self.lsps[&key].previous.is_none();
            if !(is_ours && problem.is_notification()) {
                self.report(key, problem);
            } else if problem.is_repaired() {
                self.was_repaired(key.0);
            }
        }
    }

    /// Goes to those who made the reservation.
    fn reservation_error(&mut self, message: Message) {
        for key in message_keys(&message) {
            let merged = || self.protected_by(&key);
            let key = self.lsps.contains_key(&key).then_some(key);
            let Some(key) = key.or_else(merged) else {
                continue;
            };
            let Some((to, _, _)) = self.path_to_next(&key) else {
                continue;
            };
            let sender = self.lsps[&key].in_use().map_or(key.1.address, |p| p.sender);
            let mut flows = message.flows.clone();
            flows.retain(|f| f.sender.lsp == key.1.lsp);
            for flow in &mut flows {
                flow.sender.address = sender;
            }
            let answer = Message {
                hop: Some(Hop {
                    address: self.address_for(to),
                    link: 0,
                }),
                flows,
                ttl: 64,
                id: None,
                acks: Vec::new(),
                ..message.clone()
            };
            self.deliver(About::Other, to, How::Direct, answer);
        }
    }

    // Neighbors

    fn hello(&mut self, interface: u32, source: Ipv4Addr, message: &Message) {
        let Some((is_request, other, own)) = message.hello else {
            return;
        };
        let link = self.on_link(source);
        let is_node = link.is_none();
        let is_known = self.neighbors.contains_key(&source);
        let is_too_much = !is_known && self.neighbors.len() >= MAX_NEIGHBORS;
        let is_wanted = link == Some(interface) || is_node && self.cfg.reduce;
        if is_too_much || !is_wanted || self.addresses.contains(&source) {
            return;
        }
        let now = self.now;
        let neighbor = self.neighbors.entry(source);
        let neighbor = neighbor.or_insert_with(|| Neighbor::new(is_node, now));
        let has_reset = other == 0 || neighbor.other != 0 && other != neighbor.other;
        let is_wrong = !is_request && own != neighbor.own;
        if (has_reset || is_wrong) && neighbor.other != 0 && !neighbor.is_lost {
            self.lose(source, "it has restarted", false);
        }
        if other == 0 || is_wrong {
            return;
        }
        let neighbor = self.neighbors.get_mut(&source).expect("exists");
        neighbor.heard = now;
        let is_new = neighbor.other == 0;
        neighbor.other = other;
        neighbor.is_lost = false;
        // RFC 8370 3.1
        let abilities = message
            .capabilities
            .filter(|_| message.reduces)
            .unwrap_or(0);
        let has_changed = std::mem::replace(&mut neighbor.abilities, abilities) != abilities;
        let numbers = (neighbor.own, neighbor.other);
        if is_request {
            // There is no need to ask as well.
            let interval = if is_node {
                Some(self.cfg.node_hello)
            } else {
                self.cfg.hello
            };
            if let Some(interval) = interval {
                neighbor.ask_at = now + interval;
            }
            self.send_hello(source, is_node, (false, numbers.0, numbers.1));
        }
        if has_changed || is_new {
            // Messages may say something else about how often there will be new ones.
            for lsp in self.lsps.values_mut() {
                lsp.path_timer = Timer::now(now);
                lsp.reservation_timer = Timer::now(now);
            }
        }
    }

    fn send_hello(&mut self, to: Ipv4Addr, is_node: bool, hello: (bool, u32, u32)) {
        let message = Message {
            hello: Some(hello),
            capabilities: self.cfg.reduce.then_some(RARE_REFRESH | FLOW_CONTROL),
            ttl: if is_node { protect::FAR } else { 1 },
            ..Message::new(Kind::Hello)
        };
        self.emit(to, &How::Direct, &message);
    }

    /// `is_unknown`: the neighbor may still be there, and has to notice that we have forgotten
    /// its state. If it has restarted, it knows, and a new number would be a restart to it.
    fn lose(&mut self, address: Ipv4Addr, reason: &str, is_unknown: bool) {
        let now = self.now;
        warn!(protocol = %self.name, neighbor = %address, reason, "lost a neighbor");
        if let Some(neighbor) = self.neighbors.get_mut(&address) {
            neighbor.is_lost = true;
            if is_unknown {
                neighbor.own = random() as u32 | 1;
            }
            neighbor.other = 0;
            neighbor.heard = now;
        }
        self.forget_messages_to(address);
        self.has_changed = true;
        if self.neighbors.get(&address).is_some_and(|n| n.is_node) {
            self.lose_node(address);
            return;
        }
        for key in self.keys(|lsp| lsp.is_before(address)) {
            self.lose_previous(key, !is_unknown);
        }
        for key in self.keys(|lsp| lsp.is_next(address)) {
            self.fail_next(key, !is_unknown);
        }
    }

    fn check_neighbors(&mut self) {
        let now = self.now;
        let mut used = BTreeSet::new();
        for lsp in self.lsps.values() {
            let next = match lsp.next {
                Next::Hop { address, .. } => Some(address),
                _ => None,
            };
            let near = next
                .into_iter()
                .chain(lsp.previous.as_ref().map(|p| p.hop.address));
            for address in near {
                if self.cfg.hello.is_some() && self.on_link(address).is_some() {
                    used.insert((address, false));
                }
                used.extend(self.node_of(address).map(|node| (node, true)));
            }
            used.extend(self.far_nodes(lsp).into_iter().map(|node| (node, true)));
        }
        if !self.cfg.reduce {
            used.retain(|(_, is_node)| !is_node);
        }
        // Some routers have no address of their own.
        used.retain(|(address, is_node)| {
            !self.addresses.contains(address) && *is_node == self.on_link(*address).is_none()
        });
        for (address, is_node) in &used {
            let neighbor = self.neighbors.entry(*address);
            neighbor.or_insert_with(|| Neighbor::new(*is_node, now));
        }
        let interval = |n: &Neighbor| match n.is_node {
            true => Some(self.cfg.node_hello),
            false => self.cfg.hello,
        };
        self.neighbors.retain(|address, n| {
            used.contains(&(*address, n.is_node)) || n.heard + AVOID.max(LONG_SILENCE) > now
        });
        let silent = self.neighbors.iter().filter(|(_, n)| {
            // Not everybody answers.
            let limit = interval(n).map(|interval| interval.mul_f64(HELLOS_TO_LOSE));
            !n.is_lost && n.other != 0 && limit.is_some_and(|limit| n.heard + limit < now)
        });
        let silent: Vec<_> = silent.map(|(address, _)| *address).collect();
        let mut hellos = Vec::new();
        for (address, n) in self.neighbors.iter_mut().filter(|(_, n)| n.ask_at <= now) {
            let interval = match n.is_node {
                true => Some(self.cfg.node_hello),
                false => self.cfg.hello,
            };
            if let Some(interval) = interval {
                n.ask_at = now + interval;
                hellos.push(*address);
            }
        }
        for address in silent {
            self.lose(address, "it does not answer", true);
        }
        for address in hellos {
            let n = &self.neighbors[&address];
            self.send_hello(address, n.is_node, (true, n.own, n.other));
        }
    }

    // Our own tunnels

    /// Something went wrong with an LSP that begins here.
    fn failed(&mut self, key: Key, problem: &str, node: Option<Ipv4Addr>) {
        let now = self.now;
        let (own, addresses) = (&self.name, &self.addresses);
        let Some(t) = self.tunnels.values_mut().find(|t| t.session == key.0) else {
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
        self.has_changed = true;
        self.remove(key);
    }

    fn is_up(&mut self, key: Key) {
        let now = self.now;
        let Some(t) = self.tunnels.values_mut().find(|t| t.session == key.0) else {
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
            self.has_changed = true;
            // Those that use a bypass have to follow it.
            for key in self.keys(|lsp| lsp.in_use().is_some()) {
                self.set_label(key);
            }
        }
    }

    fn wanted(&self, t: &Tunnel) -> Constraints {
        let current = t.current.and_then(|lsp| self.own_lsp(t, lsp));
        let failed = current.filter(|lsp| lsp.in_use().is_some());
        let failed = failed.and_then(|lsp| match lsp.next {
            // The others may not have noticed yet.
            Next::Hop { address, .. } => Some(address),
            _ => None,
        });
        let avoid = t.avoid.keys().copied().chain(failed);
        Constraints {
            bandwidth: t.config.bandwidth,
            priority: t.config.setup,
            exclude: t.config.exclude.clone(),
            include_any: t.config.include_any.clone(),
            include_all: t.config.include_all.clone(),
            avoid: avoid.chain(self.avoided_by(t)).map(IpAddr::V4).collect(),
        }
    }

    fn own_lsp(&self, t: &Tunnel, lsp: u16) -> Option<&Lsp> {
        let address = self.cfg.address;
        self.lsps.get(&(t.session, Sender { address, lsp }))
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
        let route = self.own_lsp(t, lsp)?.route.as_ref()?;
        Some(route.iter().map(|step| step.address.into()).collect())
    }

    /// Sets up an LSP, or first asks for a path.
    fn start(&mut self, index: u16) {
        let t = &self.tunnels[&index];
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
        self.tunnels.get_mut(&index).expect("exists").is_asking = true;
        self.questions.push((index, question));
    }

    /// The answer to one of the questions
    pub fn set_path(&mut self, index: u16, answer: PathAnswer, now: Instant) {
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
        let Some(t) = self.tunnels.get_mut(&index) else {
            return;
        };
        t.is_asking = false;
        if t.is_off || !t.config.ask {
            // A server has made up its mind in the meantime.
            return;
        }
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
        let t = &self.tunnels[&index];
        let is_new = t.current.is_none_or(|lsp| {
            let current = self.own_lsp(t, lsp);
            current.is_none_or(|lsp| lsp.route.as_ref() != Some(&path))
        });
        if is_new {
            self.start_with(index, Some(path));
        }
    }

    fn start_with(&mut self, index: u16, path: Option<Vec<Step>>) {
        let now = self.now;
        let t = &self.tunnels[&index];
        let c = &t.config;
        let affinities = [&c.exclude, &c.include_any, &c.include_all].map(mask);
        self.next_lsp = self.next_lsp.checked_add(1).unwrap_or(1);
        let sender = Sender {
            address: self.cfg.address,
            lsp: self.next_lsp,
        };
        let wish = c.protection.unwrap_or_default();
        let flags = [
            (true, SHARED | RECORD_LABELS),
            (c.protection.is_some(), PROTECTED),
            (wish.node, PROTECTED_NODE),
            (wish.bandwidth, PROTECTED_BANDWIDTH),
        ];
        let flags = flags.into_iter().filter(|(is_set, _)| *is_set);
        // RFC 4090 5
        let fast = c.protection.map(|_| FastReroute {
            setup: c.setup,
            hold: c.hold,
            hops: u8::MAX,
            bandwidth: if wish.bandwidth { c.bandwidth } else { 0.0 },
            affinities,
        });
        let lsp = Lsp {
            previous: None,
            merged: BTreeMap::new(),
            ttl: 255,
            protocol: packet::IPV4,
            attributes: Some(Attributes {
                setup: c.setup,
                hold: c.hold,
                flags: flags.fold(0, |all, (_, flag)| all | flag),
                name: c.name.clone(),
                affinities: (affinities != [0; 3]).then_some(affinities),
            }),
            traffic: Traffic::new(c.bandwidth, 1500),
            route: path.or_else(|| (!c.path.is_empty()).then(|| c.path.clone())),
            record: Some(Vec::new()),
            others: fast.iter().map(FastReroute::object).collect(),
            next: Next::Unknown,
            label: None,
            reservation: None,
            protection: None,
            path_sent: None,
            path_timer: Timer::now(now),
            reservation_timer: Timer::now(now),
        };
        let key = (t.session, sender);
        self.tunnels.get_mut(&index).expect("exists").new = Some((sender.lsp, now + PATIENCE));
        self.lsps.insert(key, lsp);
        self.look_again(key);
        if let Some(Next::Hop { interface, .. }) = self.lsps.get(&key).map(|lsp| &lsp.next) {
            let mtu = self.interfaces[interface].mtu;
            self.lsps.get_mut(&key).expect("exists").traffic.largest = mtu;
        }
    }

    /// Removes the LSPs of a tunnel.
    fn end(&mut self, t: &Tunnel) {
        let address = self.cfg.address;
        for lsp in t.lsps() {
            self.remove((t.session, Sender { address, lsp }));
        }
    }

    /// Changes the tunnels as servers want.
    pub fn set_orders(&mut self, orders: &TunnelOrders, now: Instant) {
        self.now = now;
        let address = self.cfg.address;
        let is_known = |t: &Tunnel| {
            t.own.is_some()
                || t.bypass.is_some()
                || orders.created.get(&t.config.name).is_some_and(|order| {
                    let IpAddr::V4(to) = order.to else {
                        return false;
                    };
                    to == t.config.to
                })
        };
        let gone = self.tunnels.extract_if(.., |_, t| !is_known(t));
        for (_, t) in gone.collect::<Vec<_>>() {
            self.end(&t);
        }
        for (name, order) in &orders.created {
            let mut others = self.tunnels.values().filter(|t| t.bypass.is_none());
            if others.any(|t| t.config.name == *name) {
                continue;
            }
            let empty = TunnelConfig {
                name: name.clone(),
                to: Ipv4Addr::UNSPECIFIED,
                bandwidth: 0.0,
                setup: 7,
                hold: 7,
                path: Vec::new(),
                ask: false,
                exclude: Groups::new(),
                include_any: Groups::new(),
                include_all: Groups::new(),
                protection: None,
                routes: Vec::new(),
            };
            let number = (1..=u16::MAX).find(|n| !self.tunnels.contains_key(n));
            if let (Some(config), Some(number)) = (empty.ordered(order), number) {
                let tunnel = Tunnel::new(number, address, config, now);
                self.tunnels.insert(number, tunnel);
            }
        }
        let asked = self.tunnels.iter().filter(|(_, t)| t.bypass.is_none());
        for index in asked.map(|(number, _)| *number).collect::<Vec<_>>() {
            let t = &self.tunnels[&index];
            let name = &t.config.name;
            let order = match &t.own {
                Some(_) => orders.changed.get(name),
                None => orders.created.get(name),
            };
            let base = t.own.as_ref().unwrap_or(&t.config);
            let config = order.and_then(|order| base.ordered(order));
            let is_off = order.is_some_and(|order| order.path.is_empty());
            let config = config.unwrap_or_else(|| base.clone());
            if (&config, is_off) == (&t.config, t.is_off) {
                continue;
            }
            let old: Vec<u16> = match is_off {
                true => t.lsps().collect(),
                false => t.new.iter().map(|(lsp, _)| *lsp).collect(),
            };
            let key = |lsp| (t.session, Sender { address, lsp });
            let old: Vec<Key> = old.into_iter().map(key).collect();
            old.into_iter().for_each(|key| self.remove(key));
            let t = self.tunnels.get_mut(&index).expect("exists");
            (t.config, t.is_off, t.new) = (config, is_off, None);
            (t.retry_at, t.retry, t.problem) = (now, FIRST_RETRY, None);
            t.is_asking = false;
            t.avoid.clear();
            if is_off {
                t.current = None;
                t.old.clear();
            } else if t.current.is_some() {
                self.start(index);
            }
        }
        self.check_tunnels();
    }

    /// What servers should know about the tunnels
    pub fn states(&self) -> BTreeMap<String, TunnelState> {
        let asked = self.tunnels.iter().filter(|(_, t)| t.bypass.is_none());
        let states = asked.map(|(number, t)| {
            let lsp = t.current.or(t.new.map(|(lsp, _)| lsp));
            let path = lsp.and_then(|lsp| {
                let address = self.cfg.address;
                let lsp = self.lsps.get(&(t.session, Sender { address, lsp }))?;
                lsp.route.clone()
            });
            let path = path.unwrap_or_default().into_iter().map(|step| PathStep {
                address: step.address.into(),
                loose: step.loose,
            });
            let mut wanted = self.wanted(t);
            wanted.avoid.clear();
            let state = TunnelState {
                from: self.cfg.address.into(),
                to: t.config.to.into(),
                number: (*number, lsp.unwrap_or(0)),
                is_up: t.current.is_some(),
                problem: t.problem.clone(),
                wanted,
                hold: t.config.hold,
                path: path.collect(),
                is_delegated: t.own.as_ref().is_some_and(|own| own.ask),
            };
            (t.config.name.clone(), state)
        });
        states.collect()
    }

    fn check_tunnels(&mut self) {
        let now = self.now;
        for index in self.tunnels.keys().copied().collect::<Vec<_>>() {
            let t = self.tunnels.get_mut(&index).expect("exists");
            t.avoid.retain(|_, until| *until > now);
            let session = t.session;
            let address = self.cfg.address;
            let key = |lsp| (session, Sender { address, lsp });
            let old = t.old.extract_if(.., |(_, until)| *until <= now);
            for (lsp, _) in old.collect::<Vec<_>>() {
                self.remove(key(lsp));
            }
            let t = &self.tunnels[&index];
            if let Some((lsp, _)) = t.new.filter(|(_, until)| *until <= now) {
                self.failed(key(lsp), "no answer", None);
            }
            let t = self.tunnels.get_mut(&index).expect("exists");
            if t.new.is_some() || t.is_asking || t.is_off {
                continue;
            }
            if t.current.is_none() {
                if t.retry_at <= now {
                    self.start(index);
                }
                continue;
            }
            let t = &self.tunnels[&index];
            let current = t.current.and_then(|lsp| self.own_lsp(t, lsp));
            let is_repaired = current.is_some_and(Lsp::is_repaired);
            // The only path, or the one that is still the best, may work again some time.
            let best = self.best(t).map(|(path, _)| path);
            let own = t.current.and_then(|lsp| self.steps(t, lsp));
            let is_fixed = !t.config.path.is_empty() || best.is_none() || best == own;
            let (look_at, retry_at) = (t.look_at, t.retry_at);
            if is_repaired && is_fixed && !t.config.ask {
                if retry_at <= now {
                    self.start(index);
                }
            } else if look_at <= now {
                let t = self.tunnels.get_mut(&index).expect("exists");
                t.look_at = now + if is_repaired { LAST_RETRY } else { REOPTIMIZE };
                let t = &self.tunnels[&index];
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
        let is_repaired = t.current.and_then(|lsp| self.own_lsp(t, lsp));
        let is_repaired = is_repaired.is_some_and(Lsp::is_repaired);
        own != path && (is_repaired || costs.all(|now| now.is_none_or(|now| cost < now)))
    }

    /// The routes through the tunnels that are up
    pub fn routes(&self) -> Vec<TunnelRoute> {
        let mut out = Vec::new();
        for t in self.tunnels.values().filter(|t| t.bypass.is_none()) {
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
        let is_due = |lsp: &Lsp| {
            let mut all = lsp.previous.iter().chain(lsp.merged.values());
            all.any(|p| p.expires <= now)
        };
        for key in self.keys(is_due) {
            self.check_previous(key);
        }
        for key in self.keys(|lsp| lsp.reservation.as_ref().is_some_and(|r| r.expires <= now)) {
            self.forget_reservation(key);
        }
        let lsps = &self.lsps;
        let groups = &mut self.reliability.groups;
        groups.retain(|(session, ..), _| lsps.keys().any(|(other, _)| other == session));
        self.check_neighbors();
        self.has_changed = true;
        self.check_tunnels();
        self.poll(now);
    }

    /// Sends what is due.
    pub fn poll(&mut self, now: Instant) {
        self.now = now;
        if std::mem::take(&mut self.has_changed) {
            self.protect();
        }
        for key in self.keys(|lsp| lsp.path_timer.at <= now) {
            self.send_path(key);
        }
        for key in self.keys(|lsp| lsp.reservation_timer.at <= now) {
            // It may have been together with another one.
            if self.lsps[&key].reservation_timer.at > now {
                continue;
            }
            if self.send_reservation(key) {
                let lsp = self.lsps.get_mut(&key).expect("exists");
                if lsp.reservation_timer.at <= now {
                    lsp.reservation_timer.sent(now, self.cfg.refresh);
                }
            }
        }
        self.finish_round();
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
        let all = self.tunnels.values().filter(|t| t.bypass.is_none());
        let up = all.clone().filter(|t| t.current.is_some());
        let through = self.lsps.values().filter(|lsp| lsp.previous.is_some());
        (up.count(), all.count(), through.count())
    }

    pub fn details(&self) -> Vec<Section> {
        let tunnels = self.tunnels.values().filter(|t| t.bypass.is_none());
        let tunnels = tunnels.map(|t| {
            let current = t.current.and_then(|lsp| self.own_lsp(t, lsp));
            let bypass = match current {
                Some(lsp) if lsp.is_repaired() => "in use",
                Some(lsp) if lsp.bypass_flags() & HAS_BYPASS != 0 => "ready",
                _ if t.config.protection.is_some() => "none",
                _ => "-",
            };
            vec![
                t.config.name.clone(),
                t.config.to.to_string(),
                rate(t.config.bandwidth),
                t.state(),
                bypass.into(),
            ]
        });
        let lsps = self.lsps.iter().map(|((session, sender), lsp)| {
            let label = |label: Option<u32>| label.map_or("-".into(), |l| l.to_string());
            let from = lsp.previous.as_ref().map(|p| p.hop.address.to_string());
            let (to, own) = match &lsp.next {
                _ if let Some(p) = lsp.in_use() => (format!("{} by a bypass", p.target), lsp.label),
                Next::Hop { address, .. } => (address.to_string(), lsp.label),
                Next::End => ("here".into(), Some(IMPLICIT_NULL)),
                Next::Unknown => ("?".into(), None),
                Next::None(problem) => (problem.to_string(), None),
            };
            let there = lsp.in_use().map(|p| p.label);
            let there = there.or(lsp.reservation.as_ref().map(|r| r.label));
            vec![
                format!(
                    "{} tunnel {} LSP {}",
                    sender.address, session.tunnel, sender.lsp
                ),
                session.to.to_string(),
                from.unwrap_or("here".into()),
                label(own),
                to,
                label(there),
                rate(lsp.traffic.rate),
            ]
        });
        let neighbors = self.neighbors.iter().map(|(address, n)| {
            let state = match (n.other, n.is_lost) {
                (_, true) => "lost",
                (0, _) => "does not answer",
                _ => "there",
            };
            let abilities = [
                (RARE_REFRESH, "refresh-interval"),
                (FLOW_CONTROL, "flow-control"),
            ];
            let abilities = abilities.iter().filter(|(bit, _)| n.abilities & bit != 0);
            let abilities: Vec<_> = abilities.map(|(_, name)| *name).collect();
            let kind = if n.is_node { "router" } else { "link" };
            vec![
                address.to_string(),
                kind.into(),
                state.into(),
                abilities.join(" "),
            ]
        });
        let neighbors = neighbors.collect::<Vec<_>>();
        let neighbor_header = ["Address", "Of a", "State", "Abilities"];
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
        let tunnel_header = ["Name", "To", "Bandwidth", "State", "Bypass"];
        let bypass_header = ["To", "Avoids", "Bandwidth", "State", "LSPs"];
        vec![
            Section::new("Tunnels", &tunnel_header, tunnels),
            Section::new("LSPs", &header, lsps),
            Section::new("Bypasses", &bypass_header, self.bypasses()),
            Section::new("Neighbors", &neighbor_header, neighbors),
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

fn record_of(
    own: Ipv4Addr,
    node: Ipv4Addr,
    flags: u8,
    label: Option<u32>,
    before: Option<&[u8]>,
) -> Vec<u8> {
    record(own, node, flags, label, before.unwrap_or_default())
}

fn rate(rate: f32) -> String {
    format!("{} Mbit/s", rate / 125_000.0)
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
