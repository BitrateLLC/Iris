//! Neighbors, designated routers and the exchange of LSPs (ISO 10589 7.3 and 8)

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ipnet::{IpNet, Ipv6Net};
use iris_auth::IsisAuth;
use iris_core::{Bandwidths, LabelTable, Relays, backoff::Backoff, jitter};
use iris_types::te::{Algorithms, LinkTe, SegmentRouting};
use iris_types::{
    BfdTimers, InterfaceInfo, NetAddr, Sid, SpfDelay, interface_matches, is_routable,
};

use crate::database::{Database, Stored, Way};
use crate::flex::Plan;
use crate::originate::Bodies;
use crate::packet::{
    self, Area, BASE, Entry, HEAD_LSP, Handshake, Hello, Levels, Lsp, LspId, Mac, Node, Pdu,
    System, TOPOLOGY_MASK, TOPOLOGY_V6, ThreeWay, Tlv, auth_len, read_tlvs, write_lsp, write_purge,
};
use crate::repair::Repairs;
use crate::restart::Restart;
use crate::route::Route;
use crate::spf::{Hop, Network, Path, Start};
use crate::sr::{Announced, SrState};

/// How long to wait with new LSPs for further changes, and after one until the next
const GATHER: Duration = Duration::from_millis(50);
const LSP_INTERVAL: Duration = Duration::from_secs(1);
/// How often a designated router says what LSPs there are
const COMPLETE_INTERVAL: Duration = Duration::from_secs(10);
/// How long a new neighbor has to say what it has before it gets everything
const PATIENCE: Duration = Duration::from_secs(1);
/// What the header of LLC takes in a frame
pub const LLC: usize = 3;
/// How many entries fit into one TLV
const ENTRIES: usize = 15;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MetricStyle {
    /// Up to 24 bits for links, and 32 for paths (RFC 5305)
    #[default]
    Wide,
    /// Up to 63 (RFC 1195)
    Narrow,
    Both,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceConfig {
    pub pattern: String,
    pub levels: Levels,
    /// There is only one neighbor, even if there could be more (RFC 5309).
    pub is_link: bool,
    /// 10 if not set, or 0 for loopback interfaces
    pub metric: Option<u32>,
    pub priority: u8,
    /// Seconds
    pub hello_interval: u16,
    pub multiplier: u8,
    /// Its networks are announced, but there are no neighbors.
    pub passive: bool,
    /// Fill hellos up, so that there are only neighbors if long packets arrive.
    pub padding: bool,
    pub bfd: Option<BfdTimers>,
    pub auth: IsisAuth,
    pub te: LinkTe,
}

#[derive(Debug, Clone)]
pub struct Settings {
    pub areas: Vec<Area>,
    pub system: System,
    pub levels: Levels,
    pub hostname: Option<String>,
    pub ipv4: bool,
    pub ipv6: bool,
    /// Have paths of their own for IPv6 (RFC 5120).
    pub multi_topology: bool,
    pub metric_style: MetricStyle,
    pub interfaces: Vec<InterfaceConfig>,
    /// For everything but hellos, by level
    pub auth: [IsisAuth; 2],
    /// Nothing should go through this router, for as long as it says or for ever.
    pub overload: bool,
    pub overload_at_start: Duration,
    /// Seconds
    pub lifetime: u16,
    pub refresh: u16,
    pub lsp_size: usize,
    /// Which networks of level 2 to announce to level 1
    pub leak: Vec<IpNet>,
    /// An address of the router that does not depend on an interface, to announce links with
    /// their attributes
    pub traffic_engineering: Option<Ipv4Addr>,
    /// The router ID, for what this router says about its abilities
    pub router_id: Ipv4Addr,
    pub segment_routing: Option<SegmentRouting>,
    pub algorithms: Algorithms,
    /// The prefixes for the addresses of our SRv6 segments, and the algorithms that lead to them
    pub locators: Vec<(Ipv6Net, u8)>,
    pub fast_reroute: bool,
    pub spf_delay: SpfDelay,
}

/// A route from the table
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Export {
    pub metric: u32,
    /// The highest one if not set
    pub level: Option<usize>,
    pub tag: Option<u32>,
}

/// The groups of routers on a network
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    Level1,
    Level2,
    All,
}

impl Group {
    pub const ALL: [Self; 3] = [Self::Level1, Self::Level2, Self::All];

    pub fn mac(self) -> Mac {
        match self {
            Self::Level1 => [0x01, 0x80, 0xc2, 0, 0, 0x14],
            Self::Level2 => [0x01, 0x80, 0xc2, 0, 0, 0x15],
            Self::All => [0x09, 0, 0x2b, 0, 0, 0x05],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    Send { index: u32, to: Group, pdu: Vec<u8> },
    Watch(IpAddr, BfdTimers),
}

#[derive(Debug, Clone)]
pub(crate) struct Adjacency {
    pub system: System,
    /// It hears us as well.
    pub is_up: bool,
    /// Those that we have in common
    pub levels: Levels,
    priority: u8,
    /// The network, as it sees it
    pub network: Node,
    /// Its number for a link
    circuit: u32,
    hold: Duration,
    expires: Instant,
    since: Instant,
    pub addresses: Vec<Ipv4Addr>,
    pub address_v6: Option<Ipv6Addr>,
    pub topologies: Vec<u16>,
    /// It was started again, and asked us to wait (RFC 5306).
    pub is_restarting: bool,
    /// It has said that it is about to restart.
    is_planning: bool,
    /// It knows that we are about to restart.
    pub knows_plan: bool,
    /// It asked us not to tell others about it yet.
    pub is_suppressed: bool,
}

/// What a network or link needs for a level. Links only use the first one.
#[derive(Debug, Clone)]
pub(crate) struct Side {
    pub adjacencies: BTreeMap<Mac, Adjacency>,
    /// As its designated router calls it
    pub network: Option<Node>,
    pub next_hello: Instant,
    pub next_complete: Instant,
}

#[derive(Debug, Clone)]
pub(crate) struct Circuit {
    pub index: u32,
    pub name: String,
    pub cfg: InterfaceConfig,
    /// Only of networks is it different for each.
    pub id: u8,
    pub is_lan: bool,
    /// Nobody is talked to.
    pub is_passive: bool,
    mac: Mac,
    mtu: usize,
    pub metric: u32,
    pub addresses: Vec<Ipv4Addr>,
    /// Link-local ones, for neighbors
    link_local: Vec<Ipv6Addr>,
    pub addresses_v6: Vec<Ipv6Addr>,
    pub networks: BTreeSet<IpNet>,
    /// There is no designated router before that.
    elect_at: Instant,
    pub sides: [Side; 2],
    /// PDUs that were broken or not authentic
    bad: u64,
}

impl Circuit {
    fn side(&self, level: usize) -> &Side {
        &self.sides[if self.is_lan { level } else { 0 }]
    }

    pub fn up(&self, level: usize) -> impl Iterator<Item = (Mac, &Adjacency)> {
        let all = self.side(level).adjacencies.iter();
        let up = all.filter(move |(_, a)| a.is_up && a.levels.has(level));
        up.map(|(mac, a)| (*mac, a))
    }

    pub fn network(&self, level: usize) -> Option<Node> {
        self.side(level).network.filter(|_| self.is_lan)
    }

    pub fn adjacency(&self, mac: Mac) -> impl Iterator<Item = &Adjacency> {
        let all = self.sides.iter();
        all.filter_map(move |s| s.adjacencies.get(&mac).filter(|a| a.is_up))
    }

    /// All neighbors, no matter in which level
    pub fn hops(&self) -> BTreeMap<Hop, System> {
        let all = self.sides.iter().flat_map(|s| &s.adjacencies);
        let up = all.filter(|(_, a)| a.is_up);
        let index = self.index;
        up.map(|(mac, a)| (Hop { index, mac: *mac }, a.system))
            .collect()
    }

    fn way(&self) -> Way {
        Way {
            index: self.index,
            is_link: !self.is_lan,
        }
    }

    fn group(&self, level: usize) -> Group {
        match level {
            _ if !self.is_lan => Group::All,
            0 => Group::Level1,
            _ => Group::Level2,
        }
    }
}

pub(crate) struct Level {
    pub db: Database,
    /// What we said last
    own: Bodies,
    /// LSPs in our name that we do not know about, from before we were started, with their numbers
    pub strange: BTreeMap<LspId, u32>,
    /// When to look at our LSPs again
    write_at: Option<Instant>,
    written: Option<Instant>,
    /// When to send each of ours again, even if it is still the same
    refresh_at: BTreeMap<LspId, Instant>,
    pub backoff: Backoff,
    /// From the last calculation
    pub network: Network,
    /// By topology
    pub paths: BTreeMap<u16, BTreeMap<Node, Path>>,
    /// Those by flexible algorithms
    pub flex: BTreeMap<u8, Plan>,
    pub announced: Announced,
}

pub struct Engine {
    pub(crate) cfg: Settings,
    pub(crate) system: System,
    pub(crate) circuits: BTreeMap<u32, Circuit>,
    pub(crate) levels: [Option<Level>; 2],
    pub(crate) exports: BTreeMap<IpNet, Export>,
    pub(crate) routes: BTreeMap<IpNet, Route>,
    /// The ways that labels lead by flexible algorithms
    pub(crate) flex: BTreeMap<u8, BTreeMap<IpNet, Route>>,
    pub(crate) sr: SrState,
    /// The SRv6 segments of this router that belong to its locators
    pub(crate) sids: Vec<Sid>,
    pub(crate) repairs: Repairs,
    /// The labels of LDP that lead to other routers
    pub(crate) relays: Arc<Relays>,
    /// For the labels of segment routing, which belong to `name`
    pub(crate) labels: LabelTable,
    pub(crate) name: String,
    /// What is left of our links, by name
    pub(crate) free: BTreeMap<String, Bandwidths>,
    outputs: Vec<Output>,
    started: Instant,
    pub(crate) now: Instant,
    /// Changes whenever routes or anything else that is calculated does.
    pub(crate) generation: u64,
    pub(crate) restart: Option<Restart>,
    /// This process is about to be replaced by another one.
    pub(crate) is_leaving: bool,
    /// Others should not send anything through this router for so long.
    pub(crate) avoid_until: Option<Instant>,
}

impl Engine {
    pub fn new(cfg: Settings, now: Instant) -> Self {
        let level = |is_there: bool| {
            is_there.then(|| Level {
                db: Database::default(),
                own: Bodies::new(),
                strange: BTreeMap::new(),
                write_at: Some(now),
                written: None,
                refresh_at: BTreeMap::new(),
                backoff: Backoff::new(cfg.spf_delay, now),
                network: Network::new(),
                paths: BTreeMap::new(),
                flex: BTreeMap::new(),
                announced: Announced::default(),
            })
        };
        Self {
            system: cfg.system,
            circuits: BTreeMap::new(),
            levels: [level(cfg.levels.one), level(cfg.levels.two)],
            exports: BTreeMap::new(),
            routes: BTreeMap::new(),
            flex: BTreeMap::new(),
            sr: SrState::default(),
            sids: Vec::new(),
            repairs: Repairs::new(),
            relays: Arc::default(),
            labels: LabelTable::default(),
            restart: None,
            is_leaving: false,
            avoid_until: None,
            name: String::new(),
            free: BTreeMap::new(),
            outputs: Vec::new(),
            started: now,
            now,
            generation: 0,
            cfg,
        }
    }

    /// Says where labels go, and under which name.
    pub fn set_labels(&mut self, name: &str, labels: LabelTable) {
        self.name = name.into();
        self.labels = labels;
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The interfaces to talk on
    pub fn active(&self) -> BTreeSet<u32> {
        let active = self.circuits.values().filter(|c| !c.is_passive);
        active.map(|c| c.index).collect()
    }

    pub(crate) fn is_overloaded(&self) -> bool {
        self.cfg.overload
            || self.now < self.started + self.cfg.overload_at_start
            || self.avoid_until.is_some_and(|at| self.now < at)
    }

    /// Whether level 1 should send us what is for other areas: we know a router in one.
    pub(crate) fn is_attached(&self) -> bool {
        let [Some(_), Some(two)] = &self.levels else {
            return false;
        };
        let reached = two.paths.values().flat_map(BTreeMap::keys);
        let mut said = reached.filter_map(|node| two.network.get(node));
        said.any(|s| !s.areas.is_empty() && !self.is_same_area(&s.areas))
    }

    fn is_same_area(&self, areas: &[Area]) -> bool {
        areas.iter().any(|a| self.cfg.areas.contains(a))
    }

    /// How much fits into an LSP besides its header and signature
    pub(crate) fn space(&self, level: usize) -> usize {
        self.cfg.lsp_size - HEAD_LSP - auth_len(&self.cfg.auth[level])
    }

    /// Writes our LSPs again soon, if they are different then.
    pub(crate) fn write_later(&mut self) {
        for level in self.levels.iter_mut().flatten() {
            let earliest = level.written.map(|at| at + LSP_INTERVAL);
            let at = (self.now + GATHER).max(earliest.unwrap_or(self.now));
            level.write_at.get_or_insert(at);
        }
    }

    fn calculate_later(&mut self, level: usize) {
        if let Some(level) = &mut self.levels[level] {
            level.backoff.event(self.now);
        }
    }

    pub fn set_export(&mut self, prefix: NetAddr, export: Option<Export>) {
        let prefix = match prefix {
            NetAddr::V4(net) if self.cfg.ipv4 => IpNet::V4(net),
            NetAddr::V6(net) if self.cfg.ipv6 => IpNet::V6(net),
            _ => return,
        };
        let before = match export.filter(|_| is_routable(&prefix)) {
            Some(new) => self.exports.insert(prefix, new),
            None => self.exports.remove(&prefix),
        };
        if before.as_ref() != self.exports.get(&prefix) {
            self.write_later();
        }
    }

    /// Says how much of our interfaces is free, by their names.
    pub fn set_free(&mut self, free: BTreeMap<String, Bandwidths>) {
        if self.free != free {
            self.free = free;
            self.write_later();
        }
    }

    fn circuit(&self, info: &InterfaceInfo) -> Option<Circuit> {
        let mut settings = self.cfg.interfaces.iter();
        let cfg = settings.find(|s| interface_matches(&s.pattern, &info.name))?;
        if !info.up || !(info.carrier || info.loopback) {
            return None;
        }
        let own = info.own_addresses();
        let (v6, v4): (Vec<_>, Vec<_>) = own.partition(IpAddr::is_ipv6);
        let v4 = v4.into_iter().filter(|_| self.cfg.ipv4);
        let v4 = v4.filter_map(|a| match a {
            IpAddr::V4(a) if !a.is_loopback() => Some(a),
            _ => None,
        });
        let v6 = v6.into_iter().filter(|_| self.cfg.ipv6);
        let v6 = v6.filter_map(|a| match a {
            IpAddr::V6(a) if !a.is_loopback() => Some(a),
            _ => None,
        });
        let (link_local, addresses_v6) = v6.partition(Ipv6Addr::is_unicast_link_local);
        let networks = info.addrs.iter().filter_map(|a| match a {
            NetAddr::V4(net) if self.cfg.ipv4 => Some(IpNet::V4(net.trunc())),
            NetAddr::V6(net) if self.cfg.ipv6 => Some(IpNet::V6(net.trunc())),
            _ => None,
        });
        let side = Side {
            adjacencies: BTreeMap::new(),
            network: None,
            next_hello: self.now,
            next_complete: self.now,
        };
        let levels = cfg.levels.and(self.cfg.levels);
        let is_passive = cfg.passive || info.loopback || info.mac.is_none() || levels.is_empty();
        let hello = Duration::from_secs(cfg.hello_interval.into());
        Some(Circuit {
            index: info.index,
            name: info.name.clone(),
            cfg: InterfaceConfig {
                levels,
                ..cfg.clone()
            },
            id: 0,
            is_lan: !cfg.is_link && !info.point_to_point,
            is_passive,
            mac: info.mac.unwrap_or_default(),
            mtu: (info.mtu as usize).saturating_sub(LLC),
            metric: cfg.metric.unwrap_or(if info.loopback { 0 } else { 10 }),
            addresses: v4.collect(),
            link_local,
            addresses_v6,
            networks: networks.filter(is_routable).collect(),
            elect_at: self.now + hello * 2,
            sides: [side.clone(), side],
            bad: 0,
        })
    }

    pub fn set_interfaces(&mut self, all: &[InterfaceInfo], now: Instant) {
        self.now = now;
        let mut old = std::mem::take(&mut self.circuits);
        for info in all {
            let Some(mut new) = self.circuit(info) else {
                continue;
            };
            let same = |o: &Circuit| {
                (o.mac, o.is_lan, o.is_passive, &o.name)
                    == (new.mac, new.is_lan, new.is_passive, &new.name)
            };
            if let Some(o) = old.remove(&info.index).filter(same) {
                let is_changed = (&o.addresses, &o.link_local) != (&new.addresses, &new.link_local);
                (new.id, new.elect_at) = (o.id, o.elect_at);
                (new.sides, new.bad) = (o.sides, o.bad);
                if is_changed {
                    // The neighbors need the addresses.
                    new.sides.iter_mut().for_each(|s| s.next_hello = now);
                }
            } else {
                let used: BTreeSet<u8> = self.circuits.values().map(|c| c.id).collect();
                let old: BTreeSet<u8> = old.values().map(|c| c.id).collect();
                let is_free = |id: &u8| !used.contains(id) && !old.contains(id);
                new.id = (1..=255).find(is_free).unwrap_or(0);
                // Networks need one of their own for their name.
                new.is_passive |= new.id == 0 && new.is_lan;
                for level in self.levels.iter_mut().flatten() {
                    level.db.forget(new.index);
                }
            }
            self.circuits.insert(info.index, new);
        }
        for level in self.levels.iter_mut().flatten() {
            let gone = old.keys().filter(|i| !self.circuits.contains_key(i));
            gone.for_each(|index| level.db.forget(*index));
        }
        self.reroute();
        self.write_later();
        self.calculate_later(0);
        self.calculate_later(1);
    }

    /// The interfaces with neighbors that LSPs go to
    fn ways(&self, level: usize) -> Vec<Way> {
        let all = self.circuits.values();
        let all = all.filter(|c| c.up(level).next().is_some());
        all.map(Circuit::way).collect()
    }

    fn send(&mut self, index: u32, level: usize, pdu: Vec<u8>) {
        let to = self.circuits[&index].group(level);
        self.outputs.push(Output::Send { index, to, pdu });
    }

    pub(crate) fn send_hello(
        &mut self,
        index: u32,
        level: usize,
        acknowledge: Option<(System, u16)>,
    ) {
        let circuit = &self.circuits[&index];
        let side = circuit.side(level);
        let mut tlvs = vec![
            Tlv::Areas(self.cfg.areas.clone()),
            Tlv::Protocols(self.protocols()),
        ];
        if !circuit.addresses.is_empty() {
            let some = circuit.addresses.iter().take(63).copied();
            tlvs.push(Tlv::Addresses(some.collect()));
        }
        if !circuit.link_local.is_empty() {
            let some = circuit.link_local.iter().take(15).copied();
            tlvs.push(Tlv::AddressesV6(some.collect()));
        }
        if self.cfg.multi_topology {
            tlvs.push(Tlv::Topologies(vec![BASE, TOPOLOGY_V6]));
        }
        let (mut signal, repeat) = self.signal(circuit, level, acknowledge);
        // One that both plans to restart and wants an answer to that is not there yet.
        let mut up = side.adjacencies.values();
        signal.knows_plan = acknowledge
            .is_some_and(|(to, _)| up.any(|a| a.system == to && a.is_planning && !a.is_restarting));
        tlvs.push(Tlv::Restart(signal));
        if circuit.is_lan {
            tlvs.push(Tlv::Neighbors(side.adjacencies.keys().copied().collect()));
        } else {
            let neighbor = side.adjacencies.values().next();
            tlvs.push(Tlv::ThreeWay(ThreeWay {
                state: match neighbor {
                    None => Handshake::Down,
                    Some(a) if a.is_up => Handshake::Up,
                    Some(_) => Handshake::Initializing,
                },
                circuit: index,
                neighbor: neighbor.map(|a| (a.system, a.circuit)),
            }));
        }
        let cfg = &circuit.cfg;
        let hello = Hello {
            levels: cfg.levels,
            system: self.system,
            hold: self.hold(circuit),
            tlvs,
        };
        let pdu = match circuit.is_lan {
            true => Pdu::Hello {
                level,
                hello,
                priority: cfg.priority,
                network: side.network.unwrap_or(Node {
                    system: self.system,
                    circuit: circuit.id,
                }),
            },
            false => Pdu::HelloLink {
                hello,
                circuit: circuit.id,
            },
        };
        let pad_to = if cfg.padding { circuit.mtu } else { 0 };
        let pdu = pdu.write(&cfg.auth, pad_to);
        if let Some(repeat) = repeat {
            let side = &mut self.circuits.get_mut(&index).expect("it is there").sides[level];
            side.next_hello = side.next_hello.min(self.now + repeat);
        }
        self.send(index, level, pdu);
    }

    /// Says what LSPs there are.
    fn send_complete(&mut self, index: u32, number: usize) {
        let auth = &self.cfg.auth[number];
        let Some(level) = &self.levels[number] else {
            return;
        };
        let entries = level.db.entries(self.now);
        let mut pdus = Vec::new();
        let mut first = LspId::default();
        let mut chunks = entries.chunks(self.entries_in(33, number)).peekable();
        loop {
            let entries = chunks.next().unwrap_or_default().to_vec();
            let last = match (chunks.peek(), entries.last()) {
                (Some(_), Some(entry)) => entry.id,
                _ => LspId::LAST,
            };
            let pdu = Pdu::Complete {
                level: number,
                from: self.system,
                first,
                last,
                entries,
            };
            pdus.push(pdu.write(auth, 0));
            if last == LspId::LAST {
                break;
            }
            first = last.next();
        }
        for pdu in pdus {
            self.send(index, number, pdu);
        }
    }

    /// How many entries a PDU with a header of that length can have
    fn entries_in(&self, head: usize, level: usize) -> usize {
        let space = self.cfg.lsp_size - head - auth_len(&self.cfg.auth[level]);
        (space / (2 + ENTRIES * 16) * ENTRIES).max(1)
    }

    pub fn receive(&mut self, index: u32, mac: Mac, data: &[u8], now: Instant) {
        self.now = now;
        let Some(circuit) = self.circuits.get_mut(&index) else {
            return;
        };
        if circuit.is_passive || mac == circuit.mac {
            return;
        }
        let [one, two] = &self.cfg.auth;
        let Some((pdu, data)) = Pdu::read(data, &circuit.cfg.auth, [one, two]) else {
            circuit.bad += 1;
            return;
        };
        let is_up = |level: usize| circuit.up(level).any(|(m, _)| m == mac);
        match pdu {
            Pdu::Hello {
                level,
                hello,
                priority,
                network,
            } if circuit.is_lan && circuit.cfg.levels.has(level) => {
                self.receive_hello(index, mac, level, &hello, (priority, network));
            }
            Pdu::HelloLink { hello, .. } if !circuit.is_lan => {
                self.receive_hello(index, mac, 0, &hello, (0, Node::default()));
            }
            Pdu::Lsp { level, lsp } if is_up(level) => {
                let way = circuit.way();
                self.receive_lsp(level, way, lsp, data);
            }
            Pdu::Complete {
                level,
                first,
                last,
                entries,
                ..
            } if is_up(level) => {
                let way = circuit.way();
                if let Some(Level { db, .. }) = &mut self.levels[level] {
                    if let Some(restart) = &mut self.restart {
                        let missing = entries.iter().filter(|e| !db.lsps.contains_key(&e.id));
                        missing.for_each(|entry| restart.miss(level, entry));
                        restart.list(index, level, (first, last));
                    }
                    db.compare_range(way, (first, last), &entries, now);
                }
            }
            Pdu::Partial { level, entries, .. } if is_up(level) => {
                let way = circuit.way();
                // On a network, that is the job of its designated router.
                let is_ours = way.is_link
                    || circuit
                        .network(level)
                        .is_some_and(|n| n.system == self.system);
                if let Some(level) = self.levels[level].as_mut().filter(|_| is_ours) {
                    for entry in &entries {
                        level.db.compare_entry(way, entry, now);
                    }
                }
            }
            _ => {}
        }
        self.work();
    }

    /// `lan` is what only hellos on networks have: the priority and the name of the network.
    fn receive_hello(
        &mut self,
        index: u32,
        mac: Mac,
        level: usize,
        hello: &Hello,
        lan: (u8, Node),
    ) {
        let now = self.now;
        if hello.system == self.system {
            return;
        }
        let mut areas = Vec::new();
        let mut heard = Vec::new();
        let mut restart = packet::Restart::default();
        let mut three_way = None;
        let mut new = Adjacency {
            system: hello.system,
            is_up: false,
            levels: hello.levels,
            priority: lan.0,
            network: lan.1,
            circuit: 0,
            hold: Duration::from_secs(hello.hold.into()),
            expires: now + Duration::from_secs(hello.hold.into()),
            since: now,
            addresses: Vec::new(),
            address_v6: None,
            topologies: Vec::new(),
            is_restarting: false,
            is_planning: false,
            knows_plan: false,
            is_suppressed: false,
        };
        for tlv in &hello.tlvs {
            match tlv {
                Tlv::Areas(all) => areas.extend(all.iter().cloned()),
                Tlv::Neighbors(all) => heard.extend(all),
                Tlv::Addresses(all) => new.addresses.extend(all),
                Tlv::AddressesV6(all) => {
                    let mut all = all.iter().filter(|a| a.is_unicast_link_local());
                    new.address_v6 = new.address_v6.or(all.next().copied());
                }
                Tlv::Topologies(all) => {
                    new.topologies.extend(all.iter().map(|t| t & TOPOLOGY_MASK));
                }
                Tlv::Restart(r) => restart = *r,
                Tlv::ThreeWay(t) => three_way = Some(*t),
                _ => {}
            }
        }
        if new.topologies.is_empty() {
            new.topologies.push(BASE);
        }
        new.is_suppressed = restart.suppress;
        new.is_planning = restart.planned;
        let is_same_area = self.is_same_area(&areas);
        let circuit = self.circuits.get_mut(&index).expect("checked before");
        new.levels = match circuit.is_lan {
            true => Levels {
                one: level == 0 && is_same_area,
                two: level == 1,
            },
            false => {
                let mut levels = hello.levels.and(circuit.cfg.levels);
                levels.one &= is_same_area;
                levels
            }
        };
        let side = &mut circuit.sides[level];
        if !circuit.is_lan && side.adjacencies.keys().any(|m| *m != mac) {
            // Somebody else is there now.
            side.adjacencies.clear();
        }
        let old = side
            .adjacencies
            .get(&mac)
            .filter(|a| a.system == new.system);
        if new.levels.is_empty() {
            if side.adjacencies.remove(&mac).is_some() {
                self.lost(index);
            }
            return;
        }
        let mut answer = None;
        let is_acknowledged = self.restart.is_some()
            && restart.acknowledge.is_some_and(|(to, _)| {
                to == self.system || (!circuit.is_lan && to == System::default())
            });
        if let (Some(own), Some((_, seconds))) = (&mut self.restart, restart.acknowledge)
            && is_acknowledged
        {
            own.acknowledged(now, seconds);
        }
        let is_going = restart.request || restart.planned;
        if let Some(old) = old
            && old.is_up
            && is_going
        {
            // Whatever else it says, it is still there (RFC 5306 3.2.1).
            new.is_up = true;
            new.is_restarting = restart.request;
            new.since = old.since;
            if old.is_restarting || old.is_planning {
                new.expires = old.expires;
            }
            if let Some(t) = three_way {
                new.circuit = t.circuit;
            }
        } else {
            new.is_up = match three_way {
                _ if circuit.is_lan => heard.contains(&circuit.mac),
                Some(t) => {
                    if t.neighbor.is_some_and(|n| n != (self.system, index)) {
                        return;
                    }
                    new.circuit = t.circuit;
                    match (old.map(|a| a.is_up), t.state) {
                        (_, Handshake::Down) => false,
                        (_, Handshake::Initializing) => true,
                        (None, Handshake::Up) if is_acknowledged => true,
                        // It does not know yet that we were gone.
                        (None, Handshake::Up) => {
                            side.next_hello = now;
                            return;
                        }
                        (Some(_), Handshake::Up) => true,
                    }
                }
                // It does not know this handshake.
                None => true,
            };
            if let Some(old) = old.filter(|a| a.is_up == new.is_up) {
                new.since = old.since;
            }
        }
        new.knows_plan =
            restart.knows_plan && restart.acknowledge.is_some_and(|(to, _)| to == self.system);
        if is_going {
            let left = new.expires.saturating_duration_since(now).as_secs();
            answer = Some((new.system, left as u16));
        }
        let was_up = old.is_some_and(|a| a.is_up);
        let is_new = old.is_none_or(|a| {
            let what = |a: &Adjacency| {
                (
                    a.is_up,
                    a.levels,
                    a.addresses.clone(),
                    a.address_v6,
                    a.is_suppressed,
                    a.topologies.clone(),
                )
            };
            what(a) != what(&new)
        });
        let is_elected_again =
            is_new || old.is_some_and(|a| (a.priority, a.network) != (new.priority, new.network));
        let (is_up, is_lan) = (new.is_up, circuit.is_lan);
        // It repeats that until it has the whole list.
        let starts_again = new.is_restarting && was_up;
        side.adjacencies.insert(mac, new.clone());
        if is_new && answer.is_none() {
            // The neighbor should learn at once that we hear it.
            side.next_hello = now;
        }
        if is_elected_again && is_lan {
            self.elect(index, level);
        }
        if is_new {
            self.write_later();
            self.calculate_later(0);
            self.calculate_later(1);
        }
        if is_up && !was_up {
            if !is_lan && answer.is_none() {
                // It only listens to the rest once it knows that we hear it.
                self.send_hello(index, level, None);
            }
            self.greet(index, &new);
        }
        if answer.is_some() {
            self.send_hello(index, level, answer);
        }
        if starts_again && (!is_lan || self.is_first_helper(index, level)) {
            for number in (0..2).filter(|n| new.levels.has(*n)) {
                self.send_complete(index, number);
                if let Some(level) = &mut self.levels[number] {
                    level.db.offer_all(index, now + PATIENCE);
                }
            }
        }
    }

    /// Whether it is up to us, of all routers on a network, to help one that was started again
    fn is_first_helper(&self, index: u32, level: usize) -> bool {
        let circuit = &self.circuits[&index];
        let others = circuit.up(level).filter(|(_, a)| !a.is_restarting);
        let best = others.map(|(mac, a)| (a.priority, mac)).max();
        best.is_none_or(|best| best < (circuit.cfg.priority, circuit.mac))
    }

    /// There is a new neighbor.
    fn greet(&mut self, index: u32, adjacency: &Adjacency) {
        let circuit = &self.circuits[&index];
        let is_lan = circuit.is_lan;
        if let Some(timers) = circuit.cfg.bfd {
            // Link-local addresses would need an interface, which sessions do not have.
            if let Some(address) = nearest(circuit, adjacency) {
                self.outputs.push(Output::Watch(address.into(), timers));
            }
        }
        if is_lan {
            return;
        }
        for number in (0..2).filter(|n| adjacency.levels.has(*n)) {
            self.send_complete(index, number);
            if let Some(level) = &mut self.levels[number] {
                level.db.offer_all(index, self.now + PATIENCE);
            }
        }
    }

    /// A neighbor cannot be reached any more, or can again.
    pub fn set_bfd(&mut self, peer: IpAddr, is_up: bool, now: Instant) {
        self.now = now;
        if is_up {
            return;
        }
        let mut hit = Vec::new();
        for circuit in self.circuits.values_mut().filter(|c| c.cfg.bfd.is_some()) {
            for side in &mut circuit.sides {
                let before = side.adjacencies.len();
                side.adjacencies.retain(|_, a| {
                    let is_it = matches!(peer, IpAddr::V4(ip) if a.addresses.contains(&ip));
                    !is_it || !a.is_up || a.is_restarting || a.is_planning
                });
                if side.adjacencies.len() != before {
                    hit.push(circuit.index);
                }
            }
        }
        for index in hit {
            self.lost(index);
        }
        self.work();
    }

    /// Neighbors on an interface are gone.
    fn lost(&mut self, index: u32) {
        let circuit = self.circuits.get_mut(&index).expect("it had neighbors");
        for side in &mut circuit.sides {
            side.next_hello = self.now;
        }
        let circuit = &self.circuits[&index];
        let is_empty = [0, 1].map(|level| circuit.up(level).next().is_none());
        for (level, is_empty) in self.levels.iter_mut().zip(is_empty) {
            if let Some(level) = level.as_mut().filter(|_| is_empty) {
                level.db.forget(index);
            }
        }
        for level in 0..2 {
            self.elect(index, level);
            self.calculate_later(level);
        }
        self.reroute();
        self.write_later();
    }

    /// Finds out who speaks for a network (ISO 10589 8.4.5).
    pub(crate) fn elect(&mut self, index: u32, level: usize) {
        if self.is_syncing() {
            return self.keep_role(index, level);
        }
        let (now, own) = (self.now, self.system);
        let circuit = self.circuits.get_mut(&index).expect("it is there");
        if !circuit.is_lan || circuit.is_passive || now < circuit.elect_at {
            return;
        }
        let neighbors = circuit.up(level).filter(|(_, a)| !a.is_suppressed);
        let best = neighbors.max_by_key(|(mac, a)| (a.priority, *mac));
        let new = match best {
            None => None,
            Some((mac, a)) if (a.priority, mac) > (circuit.cfg.priority, circuit.mac) => {
                // It may not know yet that it is the one.
                Some(a.network).filter(|n| n.system == a.system && n.circuit != 0)
            }
            Some(_) => Some(Node {
                system: own,
                circuit: circuit.id,
            }),
        };
        let side = &mut circuit.sides[level];
        if side.network != new {
            side.network = new;
            side.next_hello = now;
            side.next_complete = now;
            self.write_later();
            self.calculate_later(level);
        }
    }

    fn receive_lsp(&mut self, number: usize, way: Way, lsp: Lsp, data: Vec<u8>) {
        let now = self.now;
        let ways = self.ways(number);
        let Some(level) = &mut self.levels[number] else {
            return;
        };
        let (id, entry) = (lsp.entry.id, lsp.entry);
        if let Some(restart) = &mut self.restart {
            restart.received(number, &lsp);
        }
        // Until a restart is over, those from before are still valid.
        let is_own = id.node.system == self.system && self.restart.is_none();
        let known = level.db.lsps.get(&id);
        let mut order = known.map_or(Ordering::Greater, |own| own.compare(&entry));
        if let Some(known) = known
            && order == Ordering::Equal
            && entry.lifetime != 0
            && known.lsp.entry.checksum != entry.checksum
        {
            // Somebody has started again with the same number, or an LSP was damaged
            // (ISO 10589 7.3.16.2).
            if is_own {
                order = Ordering::Greater;
            } else {
                self.purge(number, id, entry.sequence);
                return;
            }
        }
        match order {
            Ordering::Greater if is_own => {
                let is_live = level.own.contains_key(&id);
                if entry.lifetime == 0 && !is_live {
                    let stored = Stored::new(data, lsp, now);
                    level.db.store(stored, &ways, Some(way), now);
                } else {
                    // It is from before we were started, or somebody has let it expire.
                    level.strange.insert(id, entry.sequence);
                    if way.is_link {
                        level.db.reply(way.index, entry);
                    }
                    self.write_later();
                }
            }
            Ordering::Greater if entry.lifetime == 0 && known.is_none() => {
                // Nobody has to remember what was not there.
                if way.is_link {
                    level.db.reply(way.index, entry);
                }
            }
            Ordering::Greater => {
                let is_different = known.is_none_or(|k| {
                    (k.is_purged(), k.lsp.flags, &k.lsp.tlvs)
                        != (entry.lifetime == 0, lsp.flags, &lsp.tlvs)
                });
                let mut lsp = lsp;
                if entry.lifetime != 0 {
                    // Lifetimes are not signed: do not let anybody shorten them (RFC 7987 3.1).
                    lsp.entry.lifetime = entry.lifetime.max(self.cfg.lifetime);
                }
                let stored = Stored::new(data, lsp, now);
                level.db.store(stored, &ways, Some(way), now);
                if is_different {
                    self.calculate_later(number);
                }
            }
            Ordering::Equal => {
                level.db.is_known(way.index, id);
                if way.is_link {
                    level.db.reply(way.index, entry);
                }
            }
            Ordering::Less => level.db.offer(way.index, id, now),
        }
    }

    /// Tells everybody to forget an LSP.
    fn purge(&mut self, number: usize, id: LspId, sequence: u32) {
        let auth = &self.cfg.auth[number];
        let data = write_purge(number, id, sequence, self.system, auth);
        self.store_own(number, id, sequence, 0, 0, data, Vec::new());
        self.calculate_later(number);
    }

    #[allow(clippy::too_many_arguments)]
    fn store_own(
        &mut self,
        number: usize,
        id: LspId,
        sequence: u32,
        lifetime: u16,
        flags: u8,
        data: Vec<u8>,
        tlvs: Vec<Tlv>,
    ) {
        let ways = self.ways(number);
        let checksum = u16::from_be_bytes([data[24], data[25]]);
        let entry = Entry {
            lifetime,
            id,
            sequence,
            checksum,
        };
        let lsp = Lsp { entry, flags, tlvs };
        if let Some(level) = &mut self.levels[number] {
            let stored = Stored::new(data, lsp, self.now);
            level.db.store(stored, &ways, None, self.now);
        }
    }

    /// Brings our LSPs up to date.
    fn write(&mut self, number: usize) {
        let now = self.now;
        self.label_adjacencies();
        let bodies = self.bodies(number);
        let Some(level) = &mut self.levels[number] else {
            return;
        };
        level.write_at = None;
        level.written = Some(now);
        let strange = std::mem::take(&mut level.strange);
        let before = std::mem::replace(&mut level.own, bodies);
        let sequence = |id: &LspId| {
            let stored = level.db.lsps.get(id).map(|s| s.lsp.entry.sequence);
            stored.max(strange.get(id).copied()).unwrap_or(0)
        };
        let ids: BTreeSet<LspId> = before.keys().chain(strange.keys()).copied().collect();
        let gone = ids.into_iter().filter(|id| !level.own.contains_key(id));
        let gone: Vec<_> = gone.map(|id| (id, sequence(&id))).collect();
        let is_different = |id: &LspId, body| {
            let stored = level.db.lsps.get(id);
            strange.contains_key(id)
                || before.get(id) != Some(body)
                || stored.is_none_or(Stored::is_purged)
        };
        let is_old = |id: &LspId| level.refresh_at.get(id).is_none_or(|at| *at <= now);
        let new = level.own.iter().filter_map(|(id, body)| {
            let is_different = is_different(id, body);
            (is_different || is_old(id)).then(|| {
                let sequence = sequence(id).saturating_add(1);
                (*id, body.clone(), sequence, is_different)
            })
        });
        let new: Vec<_> = new.collect();
        level.refresh_at.retain(|id, _| level.own.contains_key(id));
        let refresh = Duration::from_secs(self.cfg.refresh.into());
        for (id, ..) in &new {
            let at = now + jitter(refresh, 0.75, 1.0);
            level.refresh_at.insert(*id, at);
        }
        for (id, sequence) in gone {
            self.purge(number, id, sequence);
        }
        let is_different = new.iter().any(|(.., is_different)| *is_different);
        for (id, (flags, body), sequence, _) in new {
            let entry = Entry {
                lifetime: self.cfg.lifetime,
                id,
                sequence,
                checksum: 0,
            };
            let data = write_lsp(number, entry, flags, &body, &self.cfg.auth[number]);
            let tlvs = read_tlvs(&body).unwrap_or_default();
            self.store_own(number, id, sequence, entry.lifetime, flags, data, tlvs);
        }
        if is_different {
            self.calculate_later(number);
        }
    }

    /// Does what is due after something has happened.
    fn work(&mut self) {
        let now = self.now;
        for number in 0..2 {
            let ways = self.ways(number);
            let Some(level) = &mut self.levels[number] else {
                continue;
            };
            let due = level.db.due(&ways, now);
            let is_syncing = self.restart.as_ref().is_some_and(|r| !r.is_synced);
            if !is_syncing && level.backoff.is_due(now) {
                self.calculate(number);
            }
            for (index, data) in due {
                self.send(index, number, data);
            }
        }
    }

    fn calculate(&mut self, number: usize) {
        self.run_spf(number);
        self.update_routes();
        self.generation += 1;
        // The routes and the attached bit are for the other level as well, and others have to know
        // whether we can use an algorithm.
        if self.cfg.levels == Levels::BOTH || !self.cfg.algorithms.is_empty() {
            self.write_later();
        }
    }

    /// Where paths begin, for a topology and maybe an algorithm
    pub(crate) fn starts(&self, level: usize, topology: u16, plan: Option<&Plan>) -> Vec<Start> {
        let mut out = Vec::new();
        for circuit in self.circuits.values() {
            let up = circuit.up(level);
            let up = up.filter(|(_, a)| !a.is_suppressed && a.topologies.contains(&topology));
            let up = up.filter(|(_, a)| plan.is_none_or(|p| p.routers.contains(&a.system)));
            let metric = match plan {
                Some(plan) => plan.definition.cost(circuit.metric, &circuit.cfg.te),
                None => Some(circuit.metric),
            };
            let Some(metric) = metric else {
                continue;
            };
            let neighbors = up.map(|(mac, a)| {
                let hop = Hop {
                    index: circuit.index,
                    mac,
                };
                (Node::router(a.system), hop)
            });
            let neighbors: Vec<_> = neighbors.collect();
            let Some((first, _)) = neighbors.first() else {
                continue;
            };
            let to = match circuit.is_lan {
                true => circuit.network(level),
                false => Some(*first),
            };
            if let Some(to) = to {
                out.push(Start {
                    to,
                    metric,
                    index: circuit.index,
                    neighbors,
                });
            }
        }
        out
    }

    pub fn tick(&mut self, now: Instant) {
        self.now = now;
        self.expire();
        self.check_restart();
        let indexes: Vec<u32> = self.active().into_iter().collect();
        for index in indexes {
            for level in 0..2 {
                self.tick_side(index, level);
            }
        }
        let is_overloaded = self.is_overloaded();
        for number in 0..2 {
            let Some(level) = &mut self.levels[number] else {
                continue;
            };
            let is_old = level.refresh_at.values().any(|at| *at <= now);
            let flag = |(flags, _): &(u8, Vec<u8>)| flags & crate::packet::FLAG_OVERLOAD != 0;
            let own = level.own.iter().find(|(id, _)| id.node.circuit == 0);
            let is_other = own.is_some_and(|(_, body)| flag(body) != is_overloaded);
            if self.restart.is_some() {
                continue;
            }
            if is_old || is_other || level.write_at.is_some_and(|at| at <= now) {
                self.write(number);
            }
        }
        self.work();
    }

    /// Forgets neighbors and LSPs that nobody has heard of for too long.
    fn expire(&mut self) {
        let now = self.now;
        let mut hit = Vec::new();
        for circuit in self.circuits.values_mut() {
            for side in &mut circuit.sides {
                let before = side.adjacencies.len();
                side.adjacencies.retain(|_, a| a.expires > now);
                if side.adjacencies.len() != before {
                    hit.push(circuit.index);
                }
            }
        }
        for index in hit {
            self.lost(index);
        }
        for number in 0..2 {
            let Some(level) = &mut self.levels[number] else {
                continue;
            };
            let mut gone = Vec::new();
            for id in level.db.expired(now) {
                if level.own.contains_key(&id) {
                    // It is still right, so others need a new one.
                    level.refresh_at.insert(id, now);
                } else if let Some(stored) = level.db.lsps.get(&id) {
                    gone.push((id, stored.lsp.entry.sequence));
                }
            }
            for (id, sequence) in gone {
                self.purge(number, id, sequence);
            }
        }
    }

    fn tick_side(&mut self, index: u32, level: usize) {
        let now = self.now;
        let is_syncing = self.is_syncing();
        let circuit = self
            .circuits
            .get_mut(&index)
            .expect("one of the active ones");
        let (is_lan, id) = (circuit.is_lan, circuit.id);
        if (is_lan && !circuit.cfg.levels.has(level)) || (!is_lan && level == 1) {
            // Links only have one hello for both.
            self.reply(index, level);
            return;
        }
        let is_ours = circuit.network(level)
            == Some(Node {
                system: self.system,
                circuit: id,
            });
        let interval = Duration::from_secs(circuit.cfg.hello_interval.into());
        let side = &mut circuit.sides[level];
        let says_hello = now >= side.next_hello;
        if says_hello {
            // Others should notice quickly if the designated router is gone.
            let interval = if is_ours { interval / 3 } else { interval };
            side.next_hello = now + jitter(interval, 0.75, 1.0);
        }
        // While restarting, this router does not know yet what there is.
        let is_complete = is_ours && now >= side.next_complete && !is_syncing;
        if is_complete {
            side.next_complete = now + COMPLETE_INTERVAL;
        }
        self.elect(index, level);
        if says_hello {
            self.send_hello(index, level, None);
        }
        if is_complete {
            self.send_complete(index, level);
        }
        self.reply(index, level);
    }

    /// Acknowledges LSPs and asks for others.
    fn reply(&mut self, index: u32, number: usize) {
        let most = self.entries_in(17, number);
        let Some(level) = &mut self.levels[number] else {
            return;
        };
        let entries = level.db.take_replies(index);
        for entries in entries.chunks(most) {
            let pdu = Pdu::Partial {
                level: number,
                from: self.system,
                entries: entries.to_vec(),
            };
            let pdu = pdu.write(&self.cfg.auth[number], 0);
            self.send(index, number, pdu);
        }
    }

    pub fn take_outputs(&mut self) -> Vec<Output> {
        std::mem::take(&mut self.outputs)
    }

    /// Takes everything back that we have said.
    pub fn goodbye(&mut self) {
        for number in 0..2 {
            let Some(level) = &mut self.levels[number] else {
                continue;
            };
            let ids = std::mem::take(&mut level.own).into_keys();
            let all = ids.filter_map(|id| Some((id, level.db.lsps.get(&id)?.lsp.entry.sequence)));
            for (id, sequence) in all.collect::<Vec<_>>() {
                self.purge(number, id, sequence);
            }
        }
        self.work();
    }

    /// How many neighbors there are, and how many of them hear us
    pub fn neighbor_counts(&self) -> (usize, usize) {
        let sides = self.circuits.values().flat_map(|c| &c.sides);
        let mut all = BTreeMap::new();
        for adjacency in sides.flat_map(|s| s.adjacencies.values()) {
            *all.entry(adjacency.system).or_insert(false) |= adjacency.is_up;
        }
        (all.len(), all.values().filter(|up| **up).count())
    }

    /// The name of a router, or its ID if it has not told one
    pub fn name_of(&self, system: System) -> String {
        let mut networks = self.levels.iter().flatten().map(|l| &l.network);
        let name = networks.find_map(|n| n.get(&Node::router(system))?.hostname.clone());
        name.unwrap_or_else(|| crate::packet::system_name(&system))
    }

    pub fn details(&self) -> Vec<iris_core::Section> {
        let interfaces = self.circuits.values().map(|c| {
            let networks = (0..2).filter_map(|level| c.network(level));
            let networks: BTreeSet<String> = networks
                .map(|n| format!("{}.{:02x}", self.name_of(n.system), n.circuit))
                .collect();
            let kind = match (c.is_passive, c.is_lan) {
                (true, _) => "passive",
                (_, true) => "network",
                _ => "link",
            };
            vec![
                c.name.clone(),
                kind.into(),
                c.cfg.levels.to_string(),
                c.metric.to_string(),
                networks.into_iter().collect::<Vec<_>>().join(" "),
                c.bad.to_string(),
            ]
        });
        let mut neighbors = Vec::new();
        for circuit in self.circuits.values() {
            for adjacency in circuit.sides.iter().flat_map(|s| s.adjacencies.values()) {
                let since = self.now.saturating_duration_since(adjacency.since);
                let state = match (adjacency.is_up, adjacency.is_restarting) {
                    (true, false) => "up",
                    (true, true) => "restarting",
                    _ => "starting",
                };
                let left = adjacency.expires.saturating_duration_since(self.now);
                neighbors.push(vec![
                    self.name_of(adjacency.system),
                    circuit.name.clone(),
                    adjacency.levels.to_string(),
                    state.into(),
                    format!("{}s", since.as_secs()),
                    format!("{}/{}s", left.as_secs(), adjacency.hold.as_secs()),
                ]);
            }
        }
        let mut lsps = Vec::new();
        for (number, level) in self.levels.iter().enumerate() {
            for entry in level.iter().flat_map(|l| l.db.entries(self.now)) {
                let node = entry.id.node;
                let name = self.name_of(node.system);
                lsps.push(vec![
                    (number + 1).to_string(),
                    format!("{name}.{:02x}-{:02x}", node.circuit, entry.id.part),
                    entry.sequence.to_string(),
                    format!("0x{:04x}", entry.checksum),
                    format!("{}s", entry.lifetime),
                ]);
            }
        }
        vec![
            iris_core::Section::new(
                "Interfaces",
                &["Interface", "Kind", "Levels", "Metric", "Network", "Bad"],
                interfaces,
            ),
            iris_core::Section::new(
                "Neighbors",
                &[
                    "Neighbor",
                    "Interface",
                    "Levels",
                    "State",
                    "Since",
                    "Expires",
                ],
                neighbors,
            ),
            iris_core::Section::new(
                "LSPs",
                &["Level", "LSP", "Sequence", "Checksum", "Lifetime"],
                lsps,
            ),
        ]
    }

    #[cfg(test)]
    pub(crate) fn is_quiet(&self) -> bool {
        let indexes: Vec<u32> = self.circuits.keys().copied().collect();
        let levels = self.levels.iter().flatten();
        levels
            .into_iter()
            .all(|l| indexes.iter().all(|i| l.db.is_flooded(*i)))
    }
}

/// The address of a neighbor that is on the same network as ours, if there is one
pub(crate) fn nearest(circuit: &Circuit, adjacency: &Adjacency) -> Option<Ipv4Addr> {
    let is_near = |a: &&Ipv4Addr| {
        let mut networks = circuit.networks.iter();
        networks.any(|net| net.contains(&IpAddr::V4(**a)))
    };
    let all = &adjacency.addresses;
    all.iter().find(is_near).or(all.first()).copied()
}
