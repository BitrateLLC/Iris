//! Neighbors and what they tell each other (RFC 9692 6.2, 6.3 and 6.9)

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use ipnet::IpNet;
use iris_core::{Section, jitter, random};
use iris_types::{BfdTimers, InterfaceInfo, NetAddr, Nexthop, interface_matches, is_routable};
use tracing::debug;

use crate::flood::{Content, Queues, Scope, Side, Stored, compare};
use crate::originate::Layout;
use crate::packet::{
    Body, Capabilities, Direction, Element, Key, LEAF, Lie, Nonces, Packet, Place, Tie, TieHeader,
    TieId, kind, open, open_origin, seal,
};
pub use crate::ztp::Role;
use crate::ztp::Ztp;

pub const LIE_PORT: u16 = 914;
pub const TIE_PORT: u16 = 915;
pub const GROUP_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 121);
pub const GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xa1f7);

/// How much longer to wait on a link with several neighbors than for a lost one
const CROWD_FACTOR: u32 = 4;
/// How often neighbors tell each other what they have
const ROUND: Duration = Duration::from_secs(4);
/// The second time comes sooner, as the neighbor may not have been ready for the first one.
const SECOND_ROUND: Duration = Duration::from_millis(1000);
/// How many descriptions go to a neighbor at once
const BURST: usize = 100;
/// The same for one that has too much to do already
const SLOW_BURST: usize = 2;
const NONCE_LIFETIME: Duration = Duration::from_secs(300);
const NONCE_DIFFERENCE: u16 = 5;
/// How long to wait for more changes before looking for routes
const SETTLE: Duration = Duration::from_millis(100);
/// How often to look whether something of ours has to be renewed
const RENEW: Duration = Duration::from_secs(60);
/// How many bytes of a packet are not headers of descriptions, and how long such a header is
const TIDE_FRAME: u32 = 48 + 80 + 100;
const HEADER_LEN: u32 = 60;
/// How long to wait for BFD to come back
const BFD_PATIENCE: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceConfig {
    pub pattern: String,
    pub metric: u32,
    /// In megabits per second
    pub bandwidth: u32,
    /// Its networks are announced, but nobody is talked to there.
    pub passive: bool,
    pub bfd: Option<BfdTimers>,
}

#[derive(Debug, Clone)]
pub struct Settings {
    pub system: u64,
    pub hostname: Option<String>,
    pub role: Role,
    pub pod: u32,
    pub overload: bool,
    pub flood_reduction: bool,
    /// Drop what there is no way for at the top.
    pub discard: bool,
    pub holdtime: u16,
    /// Of what we tell others
    pub lifetime: u32,
    pub ipv4: bool,
    pub ipv6: bool,
    pub interfaces: Vec<InterfaceConfig>,
    /// The first key signs, and all are accepted.
    pub auth: Vec<Key>,
    /// The same for what is passed on
    pub origin_auth: Vec<Key>,
}

/// A route from the table that others get to know
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Export {
    pub metric: u32,
    pub tag: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    Send {
        index: u32,
        /// For greetings, not for descriptions
        is_lie: bool,
        source: IpAddr,
        destination: SocketAddr,
        data: Vec<u8>,
    },
    Watch(IpAddr, BfdTimers),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub metric: u32,
    pub tag: Option<u64>,
    /// Nothing if packets are to be dropped
    pub hops: Vec<Nexthop>,
    /// The node that has it
    pub from: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    OneWay,
    TwoWay,
    ThreeWay,
    /// There are several neighbors. Tries again then.
    Crowded(Instant),
}

pub struct Peer {
    pub system: u64,
    pub level: u8,
    pub side: Side,
    pub lie: Lie,
    /// For IPv4 and IPv6, and until when they are good
    addresses: [Option<(IpAddr, Instant)>; 2],
    nonce: u16,
}

impl Peer {
    pub fn address(&self, is_v6: bool) -> Option<IpAddr> {
        self.addresses[usize::from(is_v6)].map(|(ip, _)| ip)
    }

    /// Whether it counts on us to pass on what we get from it
    fn needs_us(&self) -> bool {
        self.side != Side::South || self.lie.is_repeater
    }
}

pub struct Link {
    pub name: String,
    pub cfg: InterfaceConfig,
    mtu: u32,
    /// Our addresses for IPv4 and IPv6, if we talk to neighbors with it
    own: [Option<IpAddr>; 2],
    pub networks: BTreeSet<IpNet>,
    pub is_loopback: bool,
    pub state: State,
    pub peer: Option<Peer>,
    nonce: u16,
    nonce_since: Instant,
    /// Of packets, for each type
    numbers: [u16; 4],
    next_lie: Instant,
    queues: Queues,
    /// The node above should tell others what it hears from us.
    pub is_repeater: bool,
    /// Why there is no neighbor
    problem: &'static str,
    pub is_miscabled: bool,
    /// BFD has not seen the neighbor. We only wait until then for it.
    bfd_down: Option<Instant>,
}

impl Link {
    /// Whether anything is sent there
    fn is_active(&self) -> bool {
        self.own.iter().any(Option::is_some)
    }

    /// The neighbor, if everything has been agreed on
    pub fn up(&self) -> Option<&Peer> {
        let is_up = self.state == State::ThreeWay;
        self.peer.as_ref().filter(|_| is_up)
    }

    fn change_nonce(&mut self, now: Instant) {
        // 0 means that there is none.
        self.nonce = self.nonce.wrapping_add(1).max(1);
        self.nonce_since = now;
    }

    fn set_state(&mut self, state: State, now: Instant) {
        if state == State::OneWay {
            self.peer = None;
        }
        if self.state != state {
            self.change_nonce(now);
            self.state = state;
            self.queues = Queues::default();
            self.next_lie = now;
        }
    }

    /// Something of what we say about us has changed.
    pub fn greet_soon(&mut self) {
        self.next_lie = self.nonce_since;
    }

    /// How to get to something at the other end
    pub fn hop(&self, is_v6: bool) -> Option<Nexthop> {
        let peer = self.peer.as_ref()?;
        let v6 = peer.address(true);
        let gateway = match (is_v6, peer.address(false)) {
            (false, Some(ip)) => ip,
            // The link has no addresses for IPv4, but IPv4 can still use it.
            (false, None) if peer.lie.forwards_ipv4 => v6?,
            (false, None) => return None,
            (true, _) => v6?,
        };
        let is_near = gateway.is_ipv6() || self.networks.iter().any(|n| n.contains(&gateway));
        Some(Nexthop {
            gateway: Some(gateway),
            interface: Some(self.name.clone()),
            onlink: !is_near,
            ..Nexthop::default()
        })
    }
}

pub struct Engine {
    pub settings: Settings,
    pub now: Instant,
    pub links: BTreeMap<u32, Link>,
    pub ztp: Ztp,
    pub db: BTreeMap<TieId, Stored>,
    pub layout: Layout,
    pub exports: BTreeMap<IpNet, Export>,
    pub routes: BTreeMap<IpNet, Route>,
    /// A number for choosing among equals
    pub random: u64,
    /// Changes with the routes
    generation: u64,
    /// When to look for routes
    due: Option<Instant>,
    next_renewal: Instant,
    outputs: Vec<Output>,
}

/// The number of packets that have been sent, which never is 0
fn next_number(number: &mut u16) -> u16 {
    *number = number.wrapping_add(1).max(1);
    *number
}

impl Engine {
    pub fn new(settings: Settings, now: Instant) -> Self {
        Self {
            ztp: Ztp::new(settings.role),
            settings,
            now,
            links: BTreeMap::new(),
            db: BTreeMap::new(),
            layout: Layout::default(),
            exports: BTreeMap::new(),
            routes: BTreeMap::new(),
            random: random(),
            generation: 0,
            due: Some(now),
            next_renewal: now + RENEW,
            outputs: Vec::new(),
        }
    }

    pub fn take_outputs(&mut self) -> Vec<Output> {
        std::mem::take(&mut self.outputs)
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn is_top(&self) -> bool {
        self.settings.role == Role::Top
    }

    pub fn capabilities(&self) -> Capabilities {
        Capabilities {
            flood_reduction: self.settings.flood_reduction,
            place: self.settings.role.place(),
        }
    }

    /// The interfaces to listen on, for IPv4 and IPv6
    pub fn listens(&self, is_v6: bool) -> BTreeSet<u32> {
        let active = self.links.iter();
        let active = active.filter(|(_, l)| l.own[usize::from(is_v6)].is_some());
        active.map(|(index, _)| *index).collect()
    }

    /// How many neighbors there are
    pub fn neighbor_count(&self) -> usize {
        self.links.values().filter_map(Link::up).count()
    }

    /// Something has changed that routes may depend on.
    pub fn changed(&mut self) {
        self.due.get_or_insert(self.now + SETTLE);
    }

    pub fn set_export(&mut self, prefix: NetAddr, export: Option<Export>) {
        let prefix = IpNet::from(prefix).trunc();
        let before = match export {
            Some(export) => self.exports.insert(prefix, export.clone()) != Some(export),
            None => self.exports.remove(&prefix).is_some(),
        };
        if before {
            self.changed();
        }
    }

    pub fn set_interfaces(&mut self, all: &[InterfaceInfo], now: Instant) {
        self.now = now;
        let mut wanted = BTreeMap::new();
        for info in all.iter().filter(|i| i.up && (i.carrier || i.loopback)) {
            let mut configs = self.settings.interfaces.iter();
            let Some(cfg) = configs.find(|c| interface_matches(&c.pattern, &info.name)) else {
                continue;
            };
            let nets = info.addrs.iter().map(|net| match net {
                NetAddr::V4(net) => Some(IpNet::V4(*net)),
                NetAddr::V6(net) => Some(IpNet::V6(*net)),
                _ => None,
            });
            let nets: Vec<IpNet> = nets.flatten().collect();
            let mut own = [None, None];
            if !cfg.passive && !info.loopback {
                let v4 = nets.iter().find(|n| matches!(n, IpNet::V4(_)));
                if self.settings.ipv4 {
                    own[0] = v4.map(IpNet::addr);
                }
                // IPv4 can do with the addresses of IPv6.
                if self.settings.ipv6 || own[0].is_none() {
                    let mut addresses = nets.iter().map(IpNet::addr);
                    own[1] = addresses
                        .find(|ip| matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local()));
                }
            }
            let networks = nets.iter().map(IpNet::trunc).filter(is_routable);
            wanted.insert(info.index, (info, cfg.clone(), own, networks.collect()));
        }
        let gone = self.links.keys().filter(|i| !wanted.contains_key(i));
        for index in gone.copied().collect::<Vec<_>>() {
            self.ztp.withdraw(index);
            self.links.remove(&index);
        }
        for (index, (info, cfg, own, networks)) in wanted {
            let networks: BTreeSet<IpNet> = networks;
            if let Some(link) = self.links.get_mut(&index)
                && link.name == info.name
            {
                link.networks = networks;
                if link.own != own || link.mtu != info.mtu {
                    link.own = own;
                    link.mtu = info.mtu;
                    // The neighbor may not even know the old address any more.
                    link.set_state(State::OneWay, now);
                    self.ztp.withdraw(index);
                }
                continue;
            }
            let link = Link {
                name: info.name.clone(),
                cfg,
                mtu: info.mtu,
                own,
                networks,
                is_loopback: info.loopback,
                state: State::OneWay,
                peer: None,
                nonce: (random() as u16).max(1),
                nonce_since: now,
                numbers: [0; 4],
                next_lie: now,
                queues: Queues::default(),
                is_repeater: true,
                problem: "",
                is_miscabled: false,
                bfd_down: None,
            };
            self.links.insert(index, link);
        }
        self.changed();
        self.compute_level();
    }

    /// Finds out at which level we are.
    fn compute_level(&mut self) {
        let mut peers = self.links.values().filter_map(Link::up);
        let has_nodes_below = peers.any(|p| p.side == Side::South);
        if !self.ztp.compute(self.now, has_nodes_below) {
            return;
        }
        debug!(level = ?self.ztp.level(), "level has changed");
        for link in self.links.values_mut() {
            if !matches!(link.state, State::TwoWay) {
                link.set_state(State::OneWay, self.now);
            }
            link.next_lie = self.now;
        }
        // What was above may be below now.
        let own = self.settings.system;
        self.db.retain(|id, _| id.origin == own);
        self.changed();
    }

    pub fn scope(&self, link: &Link) -> Option<Scope> {
        let peer = link.up()?;
        Some(Scope {
            own: self.settings.system,
            level: self.ztp.level()?,
            is_top: self.is_top(),
            peer: peer.system,
            side: peer.side,
        })
    }

    pub fn receive(
        &mut self,
        index: u32,
        source: IpAddr,
        ttl: u8,
        is_lie_port: bool,
        data: &[u8],
        now: Instant,
    ) {
        self.now = now;
        if ttl != 1 && ttl != 255 {
            return;
        }
        if let Err(problem) = self.look_into(index, source, is_lie_port, data) {
            debug!(index, %source, problem, "ignored a packet");
        }
    }

    fn look_into(
        &mut self,
        index: u32,
        source: IpAddr,
        is_lie_port: bool,
        data: &[u8],
    ) -> Result<(), &'static str> {
        let link = self.links.get(&index).ok_or("not one of our interfaces")?;
        if link.own[usize::from(source.is_ipv6())].is_none() {
            return Err("not on this interface");
        }
        let packet = open(&self.settings.auth, data)?;
        let is_up = link.state == State::ThreeWay;
        let nonce = packet.nonces.remote;
        let difference = nonce.wrapping_sub(link.nonce);
        let is_fresh = match nonce {
            0 => !is_up || self.settings.auth.is_empty(),
            _ => difference.min(difference.wrapping_neg()) <= NONCE_DIFFERENCE,
        };
        if !is_fresh {
            return Err("answers something old");
        }
        if packet.lifetime.is_none() && is_lie_port {
            let nonce = packet.nonces.local;
            let packet = Packet::read(packet.data).ok_or("malformed")?;
            let Body::Lie(lie) = packet.body else {
                return Err("belongs to the other port");
            };
            self.greet(index, source, packet.sender, packet.level, nonce, lie);
            self.compute_level();
            return Ok(());
        }
        let peer = link.up().ok_or("from somebody who is no neighbor")?;
        let mut addresses = peer.addresses.iter().flatten();
        if !addresses.any(|(ip, _)| *ip == source) {
            return Err("not from the address of the neighbor");
        }
        if let Some(lifetime) = packet.lifetime {
            let object = open_origin(&self.settings.origin_auth, packet.data)?;
            let inner = Packet::read(object).ok_or("malformed")?;
            let level = inner.level.ok_or("without a level")?;
            let Body::Tie(tie) = inner.body else {
                return Err("not a description");
            };
            let raw = packet.data.to_vec();
            self.receive_tie(index, tie, level, lifetime, raw);
            return Ok(());
        }
        let sender = peer.system;
        let packet = Packet::read(packet.data).ok_or("malformed")?;
        if packet.sender != sender {
            return Err("not from the neighbor");
        }
        match packet.body {
            Body::Tide(start, end, headers) => self.receive_tide(index, start, end, headers),
            Body::Tire(headers) => self.receive_tire(index, headers),
            _ => Err("belongs to the other port"),
        }
    }

    /// Whether nodes at these levels can be neighbors
    fn is_acceptable(&self, own: u8, other: u8, place: Option<Place>) -> bool {
        if own == LEAF && other == LEAF {
            let both = Some(Place::LeafToLeaf);
            return self.settings.role.place() == both && place == both;
        }
        if own == LEAF {
            // Leaves only have links to the highest nodes that they can reach.
            let peers = self.links.values().filter_map(Link::up);
            return peers.map(|p| p.level).max() <= Some(other);
        }
        other == LEAF || own.abs_diff(other) <= 1
    }

    /// The neighbor has said hello.
    fn greet(
        &mut self,
        index: u32,
        source: IpAddr,
        system: u64,
        level: Option<u8>,
        nonce: u16,
        lie: Lie,
    ) {
        let (now, own_system) = (self.now, self.settings.system);
        let own_level = self.ztp.level();
        let place = lie.capabilities.place;
        let levels = own_level.zip(level);
        let is_acceptable = levels.is_none_or(|(own, other)| self.is_acceptable(own, other, place));
        let link = self.links.get_mut(&index).expect("checked");
        if matches!(link.state, State::Crowded(_)) {
            return;
        }
        let was_up = link.state == State::ThreeWay;
        let is_v6 = usize::from(source.is_ipv6());
        let until = now + Duration::from_secs(lie.holdtime.into());
        let address = Some((source, until));
        let reset = |link: &mut Link, problem| {
            link.problem = problem;
            link.set_state(State::OneWay, now);
        };
        if system == 0 || system == own_system {
            reset(link, "its system ID is ours");
            self.ztp.withdraw(index);
        } else if lie.mtu != link.mtu {
            reset(link, "it has another MTU");
            self.ztp.withdraw(index);
        } else {
            match level {
                Some(level) if !lie.is_no_offer => self.ztp.offer(index, system, level, until),
                _ => self.ztp.withdraw(index),
            }
            link.is_miscabled = false;
            match (&mut link.peer, level, own_level) {
                (_, Some(_), Some(_)) if !is_acceptable => {
                    reset(link, "its level does not fit");
                    link.is_miscabled = true;
                }
                (_, None, _) | (_, _, None) => reset(link, "no level yet"),
                _ if lie.bfd && link.bfd_down.is_some_and(|until| until > now) => {
                    reset(link, "waiting for BFD");
                }
                (None, Some(level), Some(own)) => {
                    let mut addresses = [None, None];
                    addresses[is_v6] = address;
                    link.peer = Some(Peer {
                        system,
                        level,
                        side: Side::of(own, level),
                        lie,
                        addresses,
                        nonce,
                    });
                    link.problem = "";
                    link.set_state(State::TwoWay, now);
                    link.next_lie = now;
                    self.check(index);
                }
                (Some(peer), Some(level), Some(_)) => {
                    if peer.system != system {
                        self.crowded(index);
                    } else if peer.level != level {
                        reset(link, "its level has changed");
                    } else if peer.addresses[is_v6].is_some_and(|(ip, _)| ip != source) {
                        reset(link, "its address has changed");
                    } else {
                        peer.addresses[is_v6] = address;
                        peer.nonce = nonce;
                        peer.lie = lie;
                        self.check(index);
                    }
                }
            }
        }
        let is_up = self.links[&index].state == State::ThreeWay;
        if was_up != is_up {
            self.changed();
        }
    }

    fn crowded(&mut self, index: u32) {
        let hold = u64::from(self.settings.holdtime) * u64::from(CROWD_FACTOR);
        let link = self.links.get_mut(&index).expect("checked");
        link.problem = "several neighbors";
        link.peer = None;
        link.set_state(
            State::Crowded(self.now + Duration::from_secs(hold)),
            self.now,
        );
    }

    /// Whether the neighbor hears us
    fn check(&mut self, index: u32) {
        let own = self.settings.system;
        let link = self.links.get_mut(&index).expect("checked");
        let peer = link.peer.as_ref().expect("just greeted");
        match peer.lie.neighbor {
            None if link.state == State::ThreeWay => {
                link.set_state(State::TwoWay, self.now);
            }
            None => {}
            Some(us) if us == (own, index) => {
                if link.state == State::ThreeWay {
                    return;
                }
                let watch = link.cfg.bfd.filter(|_| peer.lie.bfd);
                let watch = watch.zip(peer.address(false));
                link.bfd_down = None;
                link.set_state(State::ThreeWay, self.now);
                if let Some((timers, address)) = watch {
                    self.outputs.push(Output::Watch(address, timers));
                }
            }
            Some(_) => self.crowded(index),
        }
    }

    /// A neighbor cannot be reached any more, or can again.
    pub fn set_bfd(&mut self, peer: IpAddr, is_up: bool, now: Instant) {
        self.now = now;
        let mut is_lost = false;
        for link in self.links.values_mut().filter(|l| l.cfg.bfd.is_some()) {
            if is_up {
                link.bfd_down = None;
            } else if link.up().is_some_and(|p| p.address(false) == Some(peer)) {
                link.problem = "BFD does not see it";
                link.set_state(State::OneWay, now);
                link.bfd_down = Some(now + BFD_PATIENCE);
                is_lost = true;
            }
        }
        if is_lost {
            self.changed();
        }
    }

    /// Tells the neighbor on a link that we are here, or that we are leaving.
    fn send_lie(&mut self, index: u32, is_last: bool) {
        let interval = Duration::from_secs((u64::from(self.settings.holdtime) / 3).max(1));
        let (capabilities, now) = (self.capabilities(), self.now);
        let link = self.links.get_mut(&index).expect("one of ours");
        link.next_lie = now + jitter(interval, 0.9, 1.0);
        if matches!(link.state, State::Crowded(_)) {
            return;
        }
        // Somebody who does not hear the neighbor has none.
        let peer = link.peer.as_ref().filter(|_| !is_last);
        let neighbor = peer.map(|p| (p.system, p.lie.link));
        let nonces = Nonces {
            local: link.nonce,
            remote: link.peer.as_ref().map_or(0, |p| p.nonce),
        };
        let packet = Packet {
            sender: self.settings.system,
            level: self.ztp.level(),
            body: Body::Lie(Lie {
                name: self.settings.hostname.clone(),
                link: index,
                flood_port: TIE_PORT,
                mtu: link.mtu,
                bandwidth: link.cfg.bandwidth,
                neighbor,
                pod: self.settings.pod,
                capabilities,
                bfd: link.cfg.bfd.is_some(),
                forwards_ipv4: self.settings.ipv4,
                holdtime: if is_last { 1 } else { self.settings.holdtime },
                is_no_offer: self.ztp.depends_on(index),
                is_repeater: link.is_repeater,
                is_too_quick: false,
            }),
        };
        let number = next_number(&mut link.numbers[0]);
        let data = seal(&self.settings.auth, number, nonces, None, &packet.write());
        for source in link.own.into_iter().flatten() {
            let group = match source {
                IpAddr::V4(_) => GROUP_V4.into(),
                IpAddr::V6(_) => GROUP_V6.into(),
            };
            self.outputs.push(Output::Send {
                index,
                is_lie: true,
                source,
                destination: SocketAddr::new(group, LIE_PORT),
                data: data.clone(),
            });
        }
    }

    /// Greets everybody whose turn it is.
    fn greet_others(&mut self) {
        let now = self.now;
        let due = self.links.iter();
        let due = due.filter(|(_, l)| l.is_active() && l.next_lie <= now);
        // Those who are asked to pass things on hear it before others hear that they need not.
        let mut due: Vec<_> = due.map(|(index, l)| (!l.is_repeater, *index)).collect();
        due.sort_unstable();
        for (_, index) in due {
            self.send_lie(index, false);
        }
    }

    /// Nobody has heard of these neighbors for a while.
    fn expire(&mut self) {
        let now = self.now;
        let mut is_lost = false;
        for link in self.links.values_mut() {
            match link.state {
                State::Crowded(until) if until <= now => link.set_state(State::OneWay, now),
                State::TwoWay | State::ThreeWay => {
                    let mut known = link.peer.iter().flat_map(|p| p.addresses.iter().flatten());
                    if known.any(|(_, until)| *until <= now) {
                        is_lost |= link.state == State::ThreeWay;
                        link.problem = "it has stopped talking to us";
                        link.set_state(State::OneWay, now);
                    }
                }
                _ => {}
            }
            let is_signed = !self.settings.auth.is_empty();
            if is_signed && link.nonce_since + NONCE_LIFETIME <= now {
                link.change_nonce(now);
            }
        }
        if is_lost {
            self.changed();
        }
    }

    pub fn tick(&mut self, now: Instant) {
        self.now = now;
        self.expire();
        self.compute_level();
        let own = self.settings.system;
        let mut lost_others = false;
        self.db.retain(|id, stored| {
            let is_good = stored.until > now;
            lost_others |= !is_good && id.origin != own;
            is_good
        });
        if lost_others {
            self.changed();
        }
        if self.due.is_some_and(|at| at <= now) {
            self.due = None;
            self.next_renewal = now + RENEW;
            if self.compute() {
                self.generation += 1;
            }
        } else if self.next_renewal <= now {
            self.next_renewal = now + RENEW;
            self.changed();
        }
        self.poll();
    }

    /// Sends whatever can go out now.
    pub fn poll(&mut self) {
        self.greet_others();
        self.talk();
    }

    /// Everybody else gets to know right away that we are gone.
    pub fn goodbye(&mut self) {
        let up = self.links.iter().filter(|(_, l)| l.up().is_some());
        for index in up.map(|(index, _)| *index).collect::<Vec<_>>() {
            self.send_lie(index, true);
        }
    }
}

/// Descriptions
impl Engine {
    fn header(&self, id: &TieId) -> Option<TieHeader> {
        Some(self.db.get(id)?.header(*id, self.now))
    }

    /// Puts something in the database, and tells everybody else who should know.
    pub fn store(&mut self, id: TieId, stored: Stored, from: Option<u32>) {
        let is_reduced = stored.left_to_others.is_some();
        self.db.insert(id, stored);
        self.pass_on(&id, from, is_reduced);
    }

    fn pass_on(&mut self, id: &TieId, from: Option<u32>, is_reduced: bool) {
        let header = self.header(id).expect("just stored");
        let level = self.db[id].level;
        let indexes: Vec<u32> = self.links.keys().copied().collect();
        for index in indexes {
            let link = &self.links[&index];
            let Some(scope) = self.scope(link) else {
                continue;
            };
            if Some(index) == from {
                continue;
            }
            let queues = &mut self.links.get_mut(&index).expect("one of ours").queues;
            let is_known = queues.acknowledge.get(id);
            if is_known.is_some_and(|known| compare(known, &header).is_ge()) {
                continue;
            }
            queues.remove(id);
            if !is_reduced && scope.floods(id, level) && scope.peer != id.origin {
                queues.send(header);
            }
        }
    }

    /// The neighbor needs something that we have.
    fn offer(&mut self, index: u32, id: &TieId, is_asked: bool) {
        let Some(scope) = self.scope(&self.links[&index]) else {
            return;
        };
        let (header, now) = (self.header(id), self.now);
        let stored = self.db.get_mut(id).expect("looked up");
        if stored.content.is_none() || stored.until <= now || !scope.floods(id, stored.level) {
            return;
        }
        if let Some(asked) = &mut stored.left_to_others
            && asked.insert(index)
        {
            // Others should do that. If they do not, it asks again.
            return;
        }
        let queues = &mut self.links.get_mut(&index).expect("one of ours").queues;
        if is_asked || !queues.waiting.contains_key(id) {
            queues.send(header.expect("looked up"));
        }
    }

    fn request(&mut self, index: u32, header: TieHeader) {
        let Some(scope) = self.scope(&self.links[&index]) else {
            return;
        };
        if scope.requests(&header.id) {
            let link = self.links.get_mut(&index).expect("one of ours");
            link.queues.request(header);
        }
    }

    /// There is something old of ours in the network.
    fn supersede(&mut self, header: &TieHeader) {
        let known = self.db.get(&header.id).and_then(|s| s.content.as_ref());
        let element = known.map(|content| content.element.clone());
        self.originate(header.id, element, Some(header.seq.wrapping_add(1)));
    }

    fn receive_tide(
        &mut self,
        index: u32,
        start: TieId,
        end: TieId,
        headers: Vec<TieHeader>,
    ) -> Result<(), &'static str> {
        if start > end || !headers.is_sorted_by_key(|h| h.id) {
            let link = self.links.get_mut(&index).expect("checked");
            link.set_state(State::OneWay, self.now);
            self.changed();
            return Err("not in order");
        }
        let side = self.links[&index].up().map(|p| p.side);
        let theirs: BTreeSet<TieId> = headers.iter().map(|h| h.id).collect();
        let missing = self.db.range(start..=end).map(|(id, _)| *id);
        // The start was the end of the last one.
        let missing = missing.filter(|id| !theirs.contains(id) && *id != start);
        let missing: Vec<TieId> = missing.collect();
        for header in headers {
            let is_own = header.id.origin == self.settings.system;
            match self.header(&header.id) {
                None if is_own => self.supersede(&header),
                None => self.request(index, header),
                Some(ours) => match compare(&ours, &header) {
                    Ordering::Less if is_own => self.supersede(&header),
                    Ordering::Less => {
                        if side == Some(Side::North) && header.id.direction == Direction::North {
                            // Its origin has started again and has to find out from below.
                            self.remember(&header);
                        } else {
                            self.request(index, header);
                        }
                    }
                    Ordering::Greater => self.offer(index, &header.id, false),
                    Ordering::Equal => {
                        if self.db[&header.id].content.is_some() {
                            let link = self.links.get_mut(&index).expect("checked");
                            link.queues.remove(&header.id);
                        } else {
                            self.request(index, header);
                        }
                    }
                },
            }
        }
        for id in missing {
            self.offer(index, &id, false);
        }
        Ok(())
    }

    /// Somebody above has a newer version, which we will never get from there.
    fn remember(&mut self, header: &TieHeader) {
        let lifetime = Duration::from_secs(header.lifetime.into());
        let level = self.db[&header.id].level;
        let stored = Stored {
            seq: header.seq,
            until: self.now + lifetime,
            level,
            content: None,
            left_to_others: None,
        };
        self.db.insert(header.id, stored);
        self.changed();
    }

    fn receive_tire(&mut self, index: u32, headers: Vec<TieHeader>) -> Result<(), &'static str> {
        for header in headers {
            let Some(ours) = self.header(&header.id) else {
                continue;
            };
            match compare(&ours, &header) {
                Ordering::Less => self.request(index, header),
                Ordering::Greater => self.offer(index, &header.id, true),
                Ordering::Equal => {
                    let link = self.links.get_mut(&index).expect("checked");
                    link.queues.remove(&header.id);
                }
            }
        }
        Ok(())
    }

    fn receive_tie(&mut self, index: u32, tie: Tie, level: u8, lifetime: u32, raw: Vec<u8>) {
        let header = TieHeader {
            id: tie.id,
            seq: tie.seq,
            lifetime,
        };
        let is_own = tie.id.origin == self.settings.system;
        let is_needed = self.links[&index].up().is_none_or(Peer::needs_us);
        let is_reduced = !is_needed && tie.id.direction == Direction::North;
        let ours = self.header(&tie.id);
        let has_content = |engine: &Self| engine.db[&tie.id].content.is_some();
        let order = ours.as_ref().map(|ours| compare(ours, &header));
        let is_new = match order {
            None | Some(Ordering::Less) => true,
            Some(Ordering::Equal) => !has_content(self),
            Some(Ordering::Greater) => {
                if has_content(self) {
                    self.offer(index, &tie.id, true);
                    return;
                }
                false
            }
        };
        if is_new && is_own {
            self.supersede(&header);
            return;
        }
        if is_new && lifetime > 0 {
            let old = self.db.get(&tie.id).and_then(|s| s.content.as_ref());
            if old.is_none_or(|old| old.element != tie.element) {
                self.changed();
            }
            let stored = Stored {
                seq: tie.seq,
                until: self.now + Duration::from_secs(lifetime.into()),
                level,
                content: Some(Content {
                    raw,
                    element: tie.element,
                }),
                left_to_others: is_reduced.then(BTreeSet::new),
            };
            self.store(tie.id, stored, Some(index));
        } else if !is_reduced
            && let Some(stored) = self.db.get_mut(&tie.id)
            && stored.left_to_others.take().is_some()
        {
            // Now it comes from somebody who counts on us.
            self.pass_on(&tie.id, Some(index), false);
        }
        let link = self.links.get_mut(&index).expect("checked");
        link.queues.acknowledge(header);
    }

    /// Sends a packet that is no greeting.
    fn send_to(&mut self, index: u32, number: usize, lifetime: Option<u32>, data: &[u8]) {
        let link = self.links.get_mut(&index).expect("one of ours");
        let Some(peer) = &link.peer else {
            return;
        };
        let pairs = link.own.iter().zip(&peer.addresses);
        let mut pairs = pairs.filter_map(|(own, peer)| Some(((*own)?, (*peer)?.0)));
        let Some((source, to)) = pairs.next() else {
            return;
        };
        let nonces = Nonces {
            local: link.nonce,
            remote: peer.nonce,
        };
        let destination = SocketAddr::new(to, peer.lie.flood_port);
        let number = next_number(&mut link.numbers[number]);
        self.outputs.push(Output::Send {
            index,
            is_lie: false,
            source,
            destination,
            data: seal(&self.settings.auth, number, nonces, lifetime, data),
        });
    }

    fn send_body(&mut self, index: u32, number: usize, body: Body) {
        let packet = Packet {
            sender: self.settings.system,
            level: self.ztp.level(),
            body,
        };
        self.send_to(index, number, None, &packet.write());
    }

    /// Tells a neighbor what we have.
    fn describe(&mut self, index: u32, scope: Scope, len: usize) {
        let now = self.now;
        let known = self.db.iter().filter(|(id, stored)| {
            let is_good = stored.until > now + Duration::from_secs(1);
            is_good && scope.describes(id, stored.level)
        });
        let headers: Vec<TieHeader> = known.map(|(id, s)| s.header(*id, now)).collect();
        let mut start = TieId::MIN;
        let mut rest = &headers[..];
        loop {
            let (these, others) = rest.split_at(rest.len().min(len));
            let end = match these.last() {
                Some(last) if !others.is_empty() => last.id,
                _ => TieId::MAX,
            };
            self.send_body(index, 1, Body::Tide(start, end, these.to_vec()));
            if others.is_empty() {
                return;
            }
            (start, rest) = (end, others);
        }
    }

    /// Sends what neighbors are waiting for.
    fn talk(&mut self) {
        let now = self.now;
        let indexes: Vec<u32> = self.links.keys().copied().collect();
        for index in indexes {
            let link = &self.links[&index];
            let Some(scope) = self.scope(link) else {
                continue;
            };
            let len = (link.mtu.saturating_sub(TIDE_FRAME) / HEADER_LEN).clamp(4, 500) as usize;
            let is_slow =
                scope.side == Side::North && link.up().is_some_and(|p| p.lie.is_too_quick);
            let link = self.links.get_mut(&index).expect("one of ours");
            link.queues.tick(now);
            if link.queues.next_round.is_none_or(|at| at <= now) {
                let pause = match link.queues.rounds {
                    0 => SECOND_ROUND,
                    _ => jitter(ROUND, 0.9, 1.0),
                };
                link.queues.rounds = link.queues.rounds.saturating_add(1);
                link.queues.next_round = Some(now + pause);
                self.describe(index, scope, len);
            }
            let link = self.links.get_mut(&index).expect("one of ours");
            let mut headers: Vec<TieHeader> = std::mem::take(&mut link.queues.acknowledge)
                .into_values()
                .collect();
            let requests = std::mem::take(&mut link.queues.request).into_values();
            // Without a lifetime, everything else is newer.
            headers.extend(requests.map(|h| TieHeader { lifetime: 0, ..h }));
            for these in headers.chunks(len) {
                self.send_body(index, 2, Body::Tire(these.to_vec()));
            }
            let link = &self.links[&index];
            let send = link.queues.send.iter().copied();
            let (nodes, others): (Vec<_>, Vec<_>) = send.partition(|id| id.kind == kind::NODE);
            let others = others.into_iter();
            let others = others.take(if is_slow { SLOW_BURST } else { BURST });
            for id in nodes.into_iter().chain(others) {
                let link = self.links.get_mut(&index).expect("one of ours");
                link.queues.sent(id, now);
                let known = self.db.get(&id).filter(|s| s.until > now);
                let Some((stored, content)) = known.and_then(|s| Some((s, s.content.as_ref()?)))
                else {
                    link.queues.remove(&id);
                    continue;
                };
                let (lifetime, raw) = (stored.header(id, now).lifetime, content.raw.clone());
                self.send_to(index, 3, Some(lifetime), &raw);
            }
        }
    }
}

/// For `irisctl show details`
impl Engine {
    /// The name of a node if we know it
    fn name_of(&self, system: u64) -> String {
        let names = self.links.values().filter_map(|l| l.peer.as_ref());
        let names = names.filter(|p| p.system == system);
        let mut names = names.filter_map(|p| p.lie.name.clone());
        let own = (system == self.settings.system).then(|| self.settings.hostname.clone());
        let known = own.flatten().or_else(|| names.next()).or_else(|| {
            [Direction::South, Direction::North]
                .into_iter()
                .find_map(|direction| {
                    let id = TieId {
                        direction,
                        origin: system,
                        kind: kind::NODE,
                        number: 1,
                    };
                    match &self.db.get(&id)?.content.as_ref()?.element {
                        Element::Node(node) => node.name.clone(),
                        _ => None,
                    }
                })
        });
        known.unwrap_or_else(|| format!("{system:016x}"))
    }

    pub fn details(&self) -> Vec<Section> {
        let level = |level: Option<u8>| level.map_or("unknown".into(), |l| l.to_string());
        let node = vec![
            format!("{:016x}", self.settings.system),
            level(self.ztp.level()),
            self.db.len().to_string(),
        ];
        let node = Section::new("Node", &["System ID", "Level", "TIEs"], [node]);
        let active = self.links.values().filter(|l| l.is_active());
        let links = active.map(|link| {
            let state = match link.state {
                State::OneWay => "one-way",
                State::TwoWay => "two-way",
                State::ThreeWay => "three-way",
                State::Crowded(_) => "waiting",
            };
            let peer = link.peer.as_ref();
            let side = match peer.map(|p| p.side) {
                None => "",
                Some(Side::North) => "north",
                Some(Side::South) => "south",
                Some(Side::Beside) => "east-west",
            };
            let repeats = match peer {
                Some(p) if p.side == Side::North => link.is_repeater,
                Some(p) if p.side == Side::South => p.lie.is_repeater,
                _ => false,
            };
            vec![
                link.name.clone(),
                state.into(),
                peer.map_or(String::new(), |p| self.name_of(p.system)),
                peer.map_or(String::new(), |p| p.level.to_string()),
                side.into(),
                if repeats { "yes" } else { "" }.into(),
                link.problem.into(),
            ]
        });
        let header = [
            "Interface",
            "State",
            "Neighbor",
            "Level",
            "Direction",
            "Flood repeater",
            "Problem",
        ];
        let links = Section::new("Links", &header, links);
        let ties = self.db.iter().map(|(id, stored)| {
            let direction = match id.direction {
                Direction::South => "south",
                Direction::North => "north",
            };
            let content = stored.content.as_ref().map(|c| match &c.element {
                Element::Node(node) => format!("{} neighbors", node.neighbors.len()),
                Element::Prefixes(all) => format!("{} prefixes", all.len()),
                Element::Other => String::new(),
            });
            vec![
                direction.into(),
                self.name_of(id.origin),
                kind::name(id.kind),
                id.number.to_string(),
                format!("{:x}", stored.seq),
                stored.header(*id, self.now).lifetime.to_string(),
                content.unwrap_or_else(|| "only the header".into()),
            ]
        });
        let header = [
            "Direction",
            "Origin",
            "Type",
            "Number",
            "Sequence",
            "Lifetime",
            "Content",
        ];
        vec![node, links, Section::new("Database", &header, ties)]
    }
}
