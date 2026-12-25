//! Neighbors, flooding and the exchange of databases (RFC 2328 8 to 14, RFC 5340 4).
//!
//! The engine does no I/O: it is given packets, interfaces and the time, and hands out packets
//! to send. `originate.rs` has the LSAs that it makes itself.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ipnet::{IpNet, Ipv4Net};
use iris_auth::OspfAuth;
use iris_core::{Backoff, LabelTable, Relays};
use iris_types::{BfdTimers, InterfaceInfo, NetAddr, Sid};
use tracing::{debug, info, warn};

use crate::db::{Db, DbKey, Entry, Scope};
use crate::lsa::{self, Flooding, Kind};
use crate::packet::{
    self, DBD_INIT, DBD_MASTER, DBD_MORE, Dbd, Hello, LSA_HEADER_LEN, Lsa, LsaHeader, LsaKey,
    OPTION_AF, OPTION_AT, OPTION_DC, OPTION_E, OPTION_NP, OPTION_O, OPTION_R, OPTION_V6, Packet,
    Payload, SIGNAL_BFD, Seal, Signal, Version,
};
use crate::repair::Repairs;
use crate::restart::Restart;
use crate::spf::{self, Contender, Tables};
use crate::sr::SrState;
use crate::virtual_link::VirtualEnd;
use crate::{AreaConfig, AreaKind, InterfaceConfig, NetworkType, Settings};

const RETRANSMIT: Duration = Duration::from_secs(5);
/// How soon the same LSA may change again (`MinLSArrival`)
const MIN_ARRIVAL: Duration = Duration::from_secs(1);
const MIN_ORIGINATE: Duration = Duration::from_secs(5);
/// Between two times that our LSAs are brought up to date
const HOLD: Duration = Duration::from_millis(200);
const SCAN: Duration = Duration::from_secs(10);
/// Seconds
const REFRESH_AGE: u16 = 1800;
/// The longest a neighbor may take to restart (RFC 3623 appendix B.1), in seconds
const MAX_GRACE: u32 = 1800;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    Send {
        index: u32,
        to: Destination,
        packet: Vec<u8>,
    },
    /// Join or leave the group of the designated routers.
    DrGroup { index: u32, join: bool },
    /// This neighbor is to be watched with BFD.
    Watch(IpAddr, BfdTimers),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Destination {
    AllRouters,
    DrRouters,
    Address(IpAddr),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum State {
    Init,
    TwoWay,
    ExStart,
    Exchange,
    Loading,
    Full,
}

/// The role on a broadcast network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// Finding out whether there is a designated router.
    Waiting(Instant),
    Other,
    Backup,
    Designated,
}

pub(crate) struct Neighbor {
    pub address: IpAddr,
    /// Version 3
    pub interface_id: u32,
    priority: u8,
    dr: Ipv4Addr,
    bdr: Ipv4Addr,
    pub state: State,
    seen: Instant,
    /// This side leads the exchange of Database Descriptions.
    master: bool,
    dd_seq: u32,
    /// What is still to be described
    summary: VecDeque<DbKey>,
    sent: Option<(Dbd, Instant)>,
    /// Flags, options and number of the last Database Description
    got: Option<(u8, u32, u32)>,
    pub requests: BTreeMap<DbKey, LsaHeader>,
    /// Those of them that were asked for and when
    pub asked: (BTreeSet<DbKey>, Instant),
    pub unacked: BTreeMap<DbKey, Instant>,
    replay: Replay,
    opaque: bool,
    /// What BFD has to reach: the address that traffic goes to
    bfd_address: Option<IpAddr>,
    /// It wants to wait for BFD before we become adjacent, as we do (RFC 9355).
    strict: bool,
    /// The neighbor is restarting: until then it counts as adjacent (RFC 3623).
    grace_until: Option<Instant>,
}

impl Neighbor {
    fn waits_for_bfd(&self, up: &BTreeSet<IpAddr>) -> bool {
        self.strict
            && self
                .bfd_address
                .is_none_or(|address| !up.contains(&address))
    }

    /// Whether it is, or counts as, fully adjacent.
    pub fn is_adjacent(&self) -> bool {
        self.state == State::Full || self.grace_until.is_some()
    }

    /// When it counts as lost if it does not say anything else
    pub fn gone_at(&self, dead_interval: u32) -> Instant {
        self.seen + Duration::from_secs(dead_interval.into())
    }

    fn forget_exchange(&mut self) {
        self.summary.clear();
        self.sent = None;
        self.got = None;
        self.requests.clear();
        self.asked.0.clear();
        self.unacked.clear();
    }
}

/// The last sequence numbers a neighbor sent; RFC 7474 and RFC 7166 count each packet type on
/// its own.
#[derive(Debug, Clone, Copy, Default)]
struct Replay([Option<u64>; 6]);

impl Replay {
    fn accept(&mut self, number: u8, seq: u64, extended: bool) -> bool {
        let last = &mut self.0[if extended { usize::from(number) } else { 0 }];
        let ok = last.is_none_or(|last| if extended { seq > last } else { seq >= last });
        if ok {
            *last = Some(seq);
        }
        ok
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LinkKind {
    Broadcast,
    NonBroadcast,
    PointToPoint,
    PointToMultipoint,
    /// To a router somewhere else
    Virtual,
    /// Nobody to talk to; it is only announced.
    Passive,
    Loopback,
}

pub(crate) struct Interface {
    pub index: u32,
    pub name: Arc<str>,
    pub area: Ipv4Addr,
    pub area_kind: AreaKind,
    pub cfg: InterfaceConfig,
    pub kind: LinkKind,
    pub mtu: u32,
    /// Where our packets come from: in version 3, the link-local address
    pub address: Option<IpAddr>,
    /// The networks to announce, with our addresses. In version 2 the first one belongs to
    /// `address`, unless that has a peer.
    pub networks: Vec<IpNet>,
    pub role: Role,
    pub dr: Ipv4Addr,
    pub bdr: Ipv4Addr,
    hello_at: Instant,
    pub neighbors: BTreeMap<Ipv4Addr, Neighbor>,
    pub to_flood: BTreeSet<DbKey>,
    acks: Vec<LsaHeader>,
    pub virtual_end: Option<VirtualEnd>,
    /// For another area of a link: the index of the real interface (RFC 5185)
    pub real: Option<u32>,
}

impl Interface {
    pub fn new(index: u32, name: &str, area: Ipv4Addr, cfg: InterfaceConfig, now: Instant) -> Self {
        Self {
            index,
            name: name.into(),
            area,
            area_kind: AreaKind::Normal,
            kind: LinkKind::PointToPoint,
            mtu: 0,
            address: None,
            networks: Vec::new(),
            role: if cfg.priority == 0 {
                Role::Other
            } else {
                Role::Waiting(now + Duration::from_secs(cfg.dead_interval.into()))
            },
            cfg,
            dr: Ipv4Addr::UNSPECIFIED,
            bdr: Ipv4Addr::UNSPECIFIED,
            hello_at: now,
            neighbors: BTreeMap::new(),
            to_flood: BTreeSet::new(),
            acks: Vec::new(),
            virtual_end: None,
            real: None,
        }
    }

    /// Our IPv4 address there
    pub fn ipv4_address(&self) -> Option<IpAddr> {
        let mut own = self.networks.iter().map(IpNet::addr);
        own.find(IpAddr::is_ipv4)
    }

    /// The MTU for Database Descriptions
    fn described_mtu(&self) -> u16 {
        match self.kind {
            LinkKind::Virtual => 0,
            _ => self.mtu.min(u16::MAX.into()) as u16,
        }
    }

    /// Whether the routers there choose a designated one.
    pub fn has_dr(&self) -> bool {
        matches!(self.kind, LinkKind::Broadcast | LinkKind::NonBroadcast)
    }

    /// Whether there can only be one neighbor.
    pub fn is_pair(&self) -> bool {
        matches!(self.kind, LinkKind::PointToPoint | LinkKind::Virtual)
    }

    /// The network of `address` (version 2).
    pub fn own_network(&self) -> Option<Ipv4Net> {
        self.networks.iter().find_map(|net| match net {
            IpNet::V4(net) if Some(net.addr().into()) == self.address => Some(*net),
            _ => None,
        })
    }

    pub fn is_active(&self) -> bool {
        matches!(
            self.kind,
            LinkKind::Broadcast
                | LinkKind::NonBroadcast
                | LinkKind::PointToPoint
                | LinkKind::PointToMultipoint
                | LinkKind::Virtual
        )
    }

    /// What Hellos call a router on this network.
    pub fn name_of(&self, router: Ipv4Addr, address: Option<IpAddr>) -> Ipv4Addr {
        match address {
            Some(IpAddr::V4(address)) => address,
            _ => router,
        }
    }

    fn flood_target(&self) -> Destination {
        match (self.has_dr(), self.role) {
            (true, Role::Other | Role::Waiting(_)) => Destination::DrRouters,
            _ => Destination::AllRouters,
        }
    }

    /// Where packets for one neighbor go to. There is only one on a point-to-point link, and
    /// its address may be in another network.
    fn direct(&self, neighbor: &Neighbor) -> Destination {
        match self.kind {
            LinkKind::PointToPoint | LinkKind::Virtual => Destination::AllRouters,
            _ => Destination::Address(neighbor.address),
        }
    }

    fn in_scope(&self, scope: Scope) -> bool {
        match scope {
            Scope::Link(index) => index == self.index,
            Scope::Area(area) => area == self.area,
            // Those of the transit area have them already.
            Scope::As => self.area_kind == AreaKind::Normal && self.kind != LinkKind::Virtual,
        }
    }
}

/// A route from outside that this router announces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Export {
    pub metric: u32,
    pub type2: bool,
    pub tag: u32,
}

pub struct Engine {
    pub(crate) cfg: Settings,
    pub(crate) router: Ipv4Addr,
    pub(crate) now: Instant,
    pub(crate) db: Db,
    pub(crate) interfaces: BTreeMap<u32, Interface>,
    pub(crate) exports: BTreeMap<IpNet, Export>,
    /// The IDs of our LSAs that are about a prefix
    pub(crate) ids: BTreeMap<(Scope, u16), BTreeMap<IpNet, Ipv4Addr>>,
    pub(crate) tables: Tables,
    /// The routes of each flexible algorithm
    pub(crate) flex: Vec<(u8, Tables)>,
    /// How much of our interfaces can be reserved, by their names
    pub(crate) free: BTreeMap<String, iris_core::Bandwidths>,
    /// Address ranges that are announced as a whole
    pub(crate) discard: BTreeSet<IpNet>,
    /// Something changed that LSAs or routes depend on.
    pub(crate) dirty: bool,
    /// `exports` did, which matters for LSAs only.
    exports_changed: bool,
    /// Our LSAs are being made, or the routes calculated.
    calculating: bool,
    /// When our LSAs were brought up to date
    originated: Option<Instant>,
    /// When to calculate the routes
    pub(crate) backoff: Backoff,
    /// The neighbors that BFD can reach
    bfd_up: BTreeSet<IpAddr>,
    /// Some of our LSAs changed too recently to change again before then.
    retry_at: Option<Instant>,
    /// LSAs at their maximum age, which go once everybody knows
    expired: BTreeSet<DbKey>,
    /// Since when the originators of LSAs that do not age are unreachable
    unreachable: BTreeMap<Ipv4Addr, Instant>,
    scanned: Instant,
    /// Changes with every calculation of routes
    pub(crate) generation: u64,
    pub(crate) sr: SrState,
    pub(crate) repairs: Repairs,
    /// What LDP says about ways to other routers
    pub(crate) relays: Arc<Relays>,
    /// The interfaces to neighbors that LDP has labels from
    pub(crate) labeled: BTreeSet<String>,
    /// The SRv6 segments that belong to our locators
    pub(crate) sids: Vec<Sid>,
    /// For the labels of segment routing, which belong to `name`
    pub(crate) labels: LabelTable,
    pub(crate) name: String,
    pub seq: u64,
    /// The last plain number of version 2 on each interface, and one that all have to exceed.
    /// They rise with every packet, since some neighbors want that, but they mostly follow the
    /// clock, so that they also rise when this router starts again.
    plain_seqs: BTreeMap<u32, u64>,
    pub plain_seq_floor: u64,
    out: Vec<Output>,
    /// This process ends, but its LSAs are to stay.
    pub(crate) leaving: bool,
    /// While that takes place, this router makes no LSAs.
    pub(crate) restart: Option<Restart>,
}

/// A virtual link belongs to the backbone, which may have nothing else here.
fn with_backbone(mut cfg: Settings) -> Settings {
    let has_links = cfg.areas.iter().any(|a| !a.virtual_links.is_empty());
    if has_links && cfg.areas.iter().all(|a| a.id != spf::BACKBONE) {
        cfg.areas.insert(0, AreaConfig::new(spf::BACKBONE));
    }
    cfg
}

impl Engine {
    pub fn new(cfg: Settings, router: Ipv4Addr, now: Instant) -> Self {
        // The start time takes the place of a boot count, which would have to be stored.
        let started = unix_time() << 32;
        let backoff = Backoff::new(cfg.spf_delay, now);
        Self {
            db: Db::new(cfg.version),
            cfg: with_backbone(cfg),
            router,
            now,
            interfaces: BTreeMap::new(),
            exports: BTreeMap::new(),
            ids: BTreeMap::new(),
            tables: Tables::default(),
            flex: Vec::new(),
            free: BTreeMap::new(),
            discard: BTreeSet::new(),
            dirty: true,
            exports_changed: false,
            calculating: false,
            originated: None,
            backoff,
            bfd_up: BTreeSet::new(),
            retry_at: None,
            expired: BTreeSet::new(),
            unreachable: BTreeMap::new(),
            scanned: now,
            generation: 0,
            sr: SrState::default(),
            repairs: Repairs::new(),
            relays: Arc::default(),
            labeled: BTreeSet::new(),
            sids: Vec::new(),
            labels: LabelTable::default(),
            name: String::new(),
            seq: started,
            plain_seqs: BTreeMap::new(),
            plain_seq_floor: 0,
            out: Vec::new(),
            leaving: false,
            restart: None,
        }
    }

    /// Says where labels go, and under which name.
    pub fn set_labels(&mut self, name: &str, labels: LabelTable) {
        self.name = name.into();
        self.labels = labels;
    }

    /// Takes the labels of LDP that lead to other routers.
    pub fn set_relays(&mut self, relays: Arc<Relays>, now: Instant) {
        self.now = now;
        self.relays = relays;
        if self.generation > 0 && self.segment_routing().is_none() {
            self.update_backups();
        }
    }

    /// Takes the interfaces on which LDP is ready.
    pub fn set_labeled(&mut self, interfaces: BTreeSet<String>, now: Instant) {
        self.now = now;
        let has_changed = |i: &Interface| {
            i.cfg.ldp_sync && self.labeled.contains(&*i.name) != interfaces.contains(&*i.name)
        };
        self.dirty |= self.interfaces.values().any(has_changed);
        self.labeled = interfaces;
    }

    /// The highest plain sequence number so far
    pub fn plain_seq(&self) -> u64 {
        self.plain_seqs
            .values()
            .fold(self.plain_seq_floor, |a, b| a.max(*b))
    }

    pub fn tables(&self) -> &Tables {
        &self.tables
    }

    pub fn discard(&self) -> &BTreeSet<IpNet> {
        &self.discard
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// How many neighbors there are, and how many of them are done exchanging databases.
    pub fn neighbor_counts(&self) -> (usize, usize) {
        let all = || self.interfaces.values().flat_map(|i| i.neighbors.values());
        (
            all().count(),
            all().filter(|n| n.state == State::Full).count(),
        )
    }

    /// The interfaces to open sockets for
    pub fn real_interfaces(&self) -> impl Iterator<Item = &Interface> {
        self.active_interfaces().filter(|i| i.real.is_none())
    }

    /// The interfaces to send and listen on.
    pub fn active_interfaces(&self) -> impl Iterator<Item = &Interface> {
        self.interfaces.values().filter(|i| i.is_active())
    }

    /// Whether an address is in one of the networks of an interface.
    pub fn is_on_link(&self, index: u32, address: IpAddr) -> bool {
        let interface = self.interfaces.get(&index);
        interface.is_some_and(|i| i.networks.iter().any(|net| net.contains(&address)))
    }

    /// Takes the state of all interfaces of the system.
    pub fn set_interfaces(&mut self, infos: &[InterfaceInfo], now: Instant) {
        self.now = now;
        let mut wanted: BTreeMap<u32, Interface> = BTreeMap::new();
        for info in infos.iter().filter(|i| i.up && i.carrier) {
            if let Some(interface) = self.build_interface(info) {
                let others = self.further_areas(info, &interface);
                wanted.extend(others.into_iter().map(|i| (i.index, i)));
                wanted.insert(info.index, interface);
            }
        }
        let gone: Vec<u32> = self
            .interfaces
            .iter()
            .filter(|(_, old)| old.virtual_end.is_none())
            .filter(|(index, old)| {
                wanted.get(index).is_none_or(|new| {
                    (old.address, old.area, old.kind, &old.name)
                        != (new.address, new.area, new.kind, &new.name)
                        || old.own_network() != new.own_network()
                })
            })
            .map(|(index, _)| *index)
            .collect();
        for index in gone {
            if let Some(old) = self.interfaces.remove(&index) {
                info!(interface = %old.name, "OSPF interface is down or changed");
                self.reroute(|hop| hop.index == index);
                self.dirty = true;
                self.expire_all(|(scope, _)| *scope == Scope::Link(index));
            }
        }
        for (index, new) in wanted {
            match self.interfaces.get_mut(&index) {
                Some(old) => {
                    self.dirty |= old.networks != new.networks;
                    old.networks = new.networks;
                    old.mtu = new.mtu;
                }
                None => {
                    info!(interface = %new.name, area = %new.area, address = ?new.address, "OSPF interface is up");
                    self.interfaces.insert(index, new);
                    self.dirty = true;
                }
            }
        }
    }

    /// The interfaces for further areas of a link, over which only the one neighbor is reachable
    /// that is there already.
    fn further_areas(&self, info: &InterfaceInfo, first: &Interface) -> Vec<Interface> {
        /// Such interfaces have indexes from here on, below those of virtual links.
        const FIRST: u32 = 1 << 30;
        let mut out = Vec::new();
        for (n, area) in (0u32..).zip(&self.cfg.areas) {
            let mut others = area.interfaces.iter().filter(|i| i.multi_area);
            let Some(cfg) = others.find(|i| i.matches(&info.name)) else {
                continue;
            };
            if area.id == first.area || !first.is_active() || n > 0xff || info.index >= 1 << 22 {
                continue;
            }
            let index = FIRST | info.index << 8 | n;
            let mut new = Interface::new(index, &info.name, area.id, cfg.clone(), self.now);
            new.area_kind = area.kind;
            new.mtu = first.mtu;
            new.address = first.address;
            new.real = Some(info.index);
            out.push(new);
        }
        out
    }

    fn build_interface(&self, info: &InterfaceInfo) -> Option<Interface> {
        let (area, cfg) = self.cfg.areas.iter().find_map(|area| {
            let mut own = area.interfaces.iter().filter(|i| !i.multi_area);
            Some((area, own.find(|i| i.matches(&info.name))?))
        })?;
        let v2 = self.cfg.version == Version::V2;
        let v4 = self.cfg.version != Version::V3;
        let mut networks: Vec<IpNet> = Vec::new();
        let mut link_local = None;
        for net in &info.addrs {
            match net {
                NetAddr::V4(net) if v4 && !net.addr().is_loopback() => {
                    networks.push((*net).into());
                }
                NetAddr::V6(net) if !v2 && net.addr().is_unicast_link_local() => {
                    link_local.get_or_insert(IpAddr::from(net.addr()));
                }
                NetAddr::V6(net) if !v4 && !net.addr().is_loopback() => {
                    networks.push((*net).into());
                }
                _ => {}
            }
        }
        let address = if v2 {
            let is_peer = |net: &IpNet| info.peer_addrs.contains(&NetAddr::from(*net));
            let own = info.own_addrs.iter().copied().find(IpAddr::is_ipv4);
            let first = networks.iter().find(|net| !is_peer(net)).map(IpNet::addr);
            first.or(own)
        } else {
            link_local
        };
        // Networks with only one other address (RFC 3021)
        let is_single = v2
            && !networks
                .iter()
                .any(|net| Some(net.addr()) == address && net.prefix_len() < 31);
        let kind = if info.loopback {
            LinkKind::Loopback
        } else if cfg.passive {
            LinkKind::Passive
        } else {
            match cfg.network_type {
                Some(NetworkType::Broadcast) => LinkKind::Broadcast,
                Some(NetworkType::NonBroadcast) => LinkKind::NonBroadcast,
                Some(NetworkType::PointToMultipoint) => LinkKind::PointToMultipoint,
                None if !info.point_to_point && !is_single => LinkKind::Broadcast,
                _ => LinkKind::PointToPoint,
            }
        };
        let mut interface = Interface::new(info.index, &info.name, area.id, cfg.clone(), self.now);
        interface.area_kind = area.kind;
        interface.kind = kind;
        interface.mtu = info.mtu;
        interface.address = address;
        interface.networks = networks;
        (address.is_some() || !interface.is_active()).then_some(interface)
    }

    /// Announces a route from outside, or no longer.
    pub fn set_export(&mut self, prefix: IpNet, export: Option<Export>) {
        self.exports_changed |= match export {
            Some(export) => self.exports.insert(prefix, export) != Some(export),
            None => self.exports.remove(&prefix).is_some(),
        };
    }

    /// Takes new options, of which only costs, `graceful_shutdown`, `stub_router` and `spf_delay`
    /// may differ.
    pub fn reconfigure(&mut self, cfg: Settings, now: Instant) {
        self.now = now;
        self.cfg = with_backbone(cfg);
        self.backoff.delay = self.cfg.spf_delay;
        for interface in self.interfaces.values_mut() {
            let area = self.cfg.areas.iter().find(|a| a.id == interface.area);
            let mut all = area.iter().flat_map(|a| &a.interfaces);
            if interface.virtual_end.is_none()
                && let Some(cfg) = all.find(|i| {
                    i.matches(&interface.name) && i.multi_area == interface.real.is_some()
                })
            {
                interface.cfg = cfg.clone();
            }
        }
        self.dirty = true;
    }

    /// BFD can reach this address, or no longer.
    pub fn set_bfd(&mut self, address: IpAddr, up: bool, now: Instant) {
        self.now = now;
        if !up {
            self.bfd_up.remove(&address);
            return self.neighbor_down(address);
        }
        self.bfd_up.insert(address);
        // Neighbors that waited for this can now read about it.
        let is_it = |n: &Neighbor| n.bfd_address == Some(address);
        let waits = |n: &Neighbor| n.strict && is_it(n) && n.state == State::Init;
        let all = self.interfaces.values();
        let waiting = all.filter(|i| i.neighbors.values().any(waits));
        for index in waiting.map(|i| i.index).collect::<Vec<_>>() {
            self.send_hello(index);
        }
    }

    fn neighbor_down(&mut self, address: IpAddr) {
        let lost = |n: &Neighbor| n.bfd_address == Some(address) && n.grace_until.is_none();
        let found: Vec<_> = self
            .interfaces
            .values()
            .flat_map(|i| i.neighbors.iter().map(|(router, n)| (i.index, *router, n)))
            .filter(|(_, _, n)| lost(n))
            .map(|(index, router, _)| (index, router))
            .collect();
        for (index, router) in found {
            warn!(neighbor = %router, %address, "BFD lost the OSPF neighbor");
            self.remove_neighbor(index, router);
        }
    }

    pub fn receive(&mut self, index: u32, source: IpAddr, data: &[u8], now: Instant) {
        self.now = now;
        let version = self.cfg.version;
        // The area is at the same place in both versions.
        let area = data.get(8..12).and_then(|a| <[u8; 4]>::try_from(a).ok());
        let area = area.map(Ipv4Addr::from);
        let mut others = self.interfaces.values();
        let other = others.find(|i| i.real == Some(index) && Some(i.area) == area);
        let index = other.map_or(index, |i| i.index);
        let Some(interface) = self.interfaces.get_mut(&index) else {
            return;
        };
        // Everything that is sent to this router arrives here, too.
        let is_foreign = |end: VirtualEnd| data.get(4..8) != Some(&end.router.octets());
        if interface.virtual_end.is_some_and(is_foreign) {
            return;
        }
        if !interface.is_active() || interface.address == Some(source) {
            return;
        }
        let name = interface.name.clone();
        let (packet, seq) = match packet::decode(version, data, &interface.cfg.auth, source) {
            Ok(decoded) => decoded,
            Err(error) => {
                debug!(interface = %name, %source, %error, "ignoring OSPF packet");
                return;
            }
        };
        let router = packet.router;
        if router == self.router {
            warn!(interface = %name, %source, %router, "another OSPF router has the same router ID");
            return;
        }
        if packet.area != interface.area || packet.instance != interface.cfg.instance {
            debug!(interface = %name, %source, area = %packet.area, instance = packet.instance, "ignoring OSPF packet for another area or instance");
            return;
        }
        let extended = version != Version::V2
            || matches!(
                interface.cfg.auth,
                OspfAuth::Cryptographic { extended: true, .. }
            );
        if let Some(seq) = seq
            && let Some(neighbor) = interface.neighbors.get_mut(&router)
            && !neighbor
                .replay
                .accept(packet.payload.number(), seq, extended)
        {
            warn!(neighbor = %router, seq, "ignoring repeated OSPF packet");
            return;
        }
        if let Payload::Hello(hello) = packet.payload {
            let signal = packet.signal.filter(|s| s.flags & SIGNAL_BFD != 0);
            let bfd = match version {
                Version::V3Ipv4 => signal.and_then(|s| s.address).map(IpAddr::V4),
                _ => signal.map(|_| source),
            };
            return self.hello(index, router, source, &hello, bfd);
        }
        let Some(neighbor) = interface.neighbors.get(&router) else {
            return;
        };
        if neighbor.address != source {
            debug!(neighbor = %router, %source, "ignoring OSPF packet from another address of a neighbor");
            return;
        }
        let state = neighbor.state;
        match packet.payload {
            Payload::Dbd(dbd) => self.description(index, router, dbd),
            _ if state < State::Exchange => {}
            Payload::Request(keys) => self.requested(index, router, &keys),
            Payload::Update(lsas) => self.updated(index, router, lsas),
            Payload::Ack(headers) => self.acked(index, router, &headers),
            Payload::Hello(_) => {}
        }
    }

    /// Everything that depends on time. To be called about once a second.
    pub fn tick(&mut self, now: Instant) {
        self.now = now;
        let indexes: Vec<u32> = self.interfaces.keys().copied().collect();
        for index in indexes {
            if self.interfaces[&index].is_active() {
                self.tick_interface(index);
            }
        }
        if now.duration_since(self.scanned) >= SCAN {
            self.scanned = now;
            self.scan_ages();
        }
        self.remove_expired();
        if self.retry_at.is_some_and(|at| at <= now) {
            self.retry_at = None;
            self.dirty = true;
        }
        // Virtual links have to come back, too, but nobody else needs routes yet.
        if self.restart.is_some() && self.cfg.areas.iter().any(|a| !a.virtual_links.is_empty()) {
            self.calculate();
        }
        self.check_restart();
    }

    fn tick_interface(&mut self, index: u32) {
        let now = self.now;
        let interface = self.interfaces.get_mut(&index).expect("caller has it");
        if interface.hello_at <= now {
            interface.hello_at = now + Duration::from_secs(interface.cfg.hello_interval.into());
            self.send_hello(index);
        }
        let interface = self.interfaces.get_mut(&index).expect("as above");
        if let Role::Waiting(until) = interface.role
            && interface.has_dr()
            && until <= now
            && self.restart.is_none()
        {
            interface.role = Role::Other;
            self.elect(index);
        }
        let interface = self.interfaces.get_mut(&index).expect("as above");
        let dead = Duration::from_secs(interface.cfg.dead_interval.into());
        let mut lost = Vec::new();
        let mut resend = Vec::new();
        let mut late = Vec::new();
        for (router, n) in &mut interface.neighbors {
            if n.grace_until.is_some_and(|until| until <= now) {
                n.grace_until = None;
                self.dirty |= n.state != State::Full;
                info!(neighbor = %router, "the OSPF neighbor took too long to restart");
            }
            if now.duration_since(n.seen) >= dead {
                if n.grace_until.is_none() {
                    lost.push(*router);
                } else {
                    n.state = State::Init;
                    n.forget_exchange();
                }
                continue;
            }
            if let Some((_, at)) = &mut n.sent
                && n.state != State::Full
                && (n.master || n.state == State::ExStart)
                && now.duration_since(*at) >= RETRANSMIT
            {
                *at = now;
                resend.push(*router);
            }
            if !n.asked.0.is_empty() && now.duration_since(n.asked.1) >= RETRANSMIT {
                n.asked.0.clear();
                late.push(*router);
            }
        }
        for router in lost {
            info!(neighbor = %router, "no more Hellos from the OSPF neighbor");
            self.remove_neighbor(index, router);
        }
        for router in resend {
            self.repeat_description(index, router);
        }
        for router in late {
            self.continue_loading(index, router);
        }
        self.retransmit(index);
    }

    fn retransmit(&mut self, index: u32) {
        let now = self.now;
        let interface = self.interfaces.get_mut(&index).expect("caller has it");
        let mut batches = Vec::new();
        for n in interface.neighbors.values_mut() {
            let mut lsas = Vec::new();
            for (key, sent) in &mut n.unacked {
                if now.duration_since(*sent) >= RETRANSMIT {
                    *sent = now;
                    lsas.extend(self.db.map.get(key).map(|e| e.aged(now)));
                }
            }
            batches.push((n.address, lsas));
        }
        let ptp = interface.is_pair();
        for (address, lsas) in batches {
            let to = if ptp {
                Destination::AllRouters
            } else {
                Destination::Address(address)
            };
            self.send_lsas(index, to, lsas);
        }
    }

    /// Routes from half a database are of no use.
    fn is_ready(&self) -> bool {
        !self.leaving && self.restart.as_ref().is_none_or(|r| r.rejoined())
    }

    /// When [`Self::poll`] has something to do that cannot wait for the next tick.
    pub fn deadline(&self) -> Option<Instant> {
        if !self.is_ready() {
            return None;
        }
        let is_waiting = self.dirty || self.exports_changed;
        let originate = is_waiting.then(|| self.originated.map_or(self.now, |last| last + HOLD));
        [originate, self.backoff.run_at()]
            .into_iter()
            .flatten()
            .min()
    }

    /// Finishes what the other calls started, and returns what to send.
    pub fn poll(&mut self, now: Instant) -> Vec<Output> {
        self.now = now;
        if !self.is_ready() {
            return self.take_output();
        }
        // What this router has to say cannot wait as long as its routes.
        let is_new = self.originated.is_none_or(|last| last + HOLD <= now);
        if (self.dirty || self.exports_changed) && is_new {
            self.originated = Some(now);
            self.calculating = true;
            if std::mem::take(&mut self.dirty) {
                self.backoff.event(now);
                if self.restart.is_none() {
                    self.label_adjacencies();
                    self.originate_topology();
                }
            }
            if std::mem::take(&mut self.exports_changed)
                && self.generation > 0
                && self.restart.is_none()
            {
                self.originate_derived();
            }
            self.calculating = false;
        }
        if self.backoff.is_due(now) {
            self.calculating = true;
            self.calculate();
            if self.restart.is_none() {
                self.label_routes();
                self.originate_derived();
            }
            self.calculating = false;
            self.generation += 1;
        }
        self.take_output()
    }

    pub(crate) fn take_output(&mut self) -> Vec<Output> {
        self.flush();
        std::mem::take(&mut self.out)
    }

    /// Tells the neighbors that this router is about to leave.
    pub fn goodbye(&mut self) -> Vec<Output> {
        let active = self.interfaces.values_mut().filter(|i| i.is_active());
        let indexes = active.map(|i| {
            i.neighbors.clear();
            (i.dr, i.bdr) = (Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED);
            i.index
        });
        for index in indexes.collect::<Vec<_>>() {
            self.send_hello(index);
        }
        std::mem::take(&mut self.out)
    }

    /// The options of Hellos and, in version 3, of LSAs.
    pub(crate) fn options(&self, kind: AreaKind) -> u32 {
        area_options(kind)
            | match self.cfg.version {
                Version::V2 => 0,
                Version::V3 => OPTION_V6 | OPTION_R,
                Version::V3Ipv4 => OPTION_AF | OPTION_R,
            }
    }

    fn packet_options(&self, interface: &Interface, dbd: bool) -> u32 {
        let mut options = self.options(interface.area_kind);
        match self.cfg.version {
            Version::V2 if dbd => options |= OPTION_O,
            _ if matches!(interface.cfg.auth, OspfAuth::Cryptographic { .. }) => {
                options |= OPTION_AT;
            }
            _ => {}
        }
        options
    }

    /// What Hellos and Database Descriptions tell the neighbors in addition
    fn signal(&self, interface: &Interface) -> Option<Signal> {
        let is_strict = interface.cfg.bfd.is_some() && interface.cfg.bfd_strict;
        let address = match interface.ipv4_address() {
            Some(IpAddr::V4(address)) if self.cfg.version == Version::V3Ipv4 => Some(address),
            _ => None,
        };
        is_strict.then_some(Signal {
            flags: SIGNAL_BFD,
            address,
        })
    }

    fn send(&mut self, index: u32, to: Destination, payload: Payload) {
        let interface = &self.interfaces[&index];
        let Some(source) = interface.address else {
            return;
        };
        let to = self.receivers(interface, to, &payload);
        let packet = Packet {
            router: self.router,
            area: interface.area,
            instance: interface.cfg.instance,
            signal: self.signal(interface),
            payload,
        };
        let extended = self.cfg.version != Version::V2
            || matches!(
                interface.cfg.auth,
                OspfAuth::Cryptographic { extended: true, .. }
            );
        let seq = if extended {
            self.seq += 1;
            self.seq
        } else {
            let last = self.plain_seqs.entry(index).or_insert(self.plain_seq_floor);
            *last = unix_time().max(*last + 1);
            *last
        };
        let seal = Seal {
            auth: &interface.cfg.auth,
            seq,
            source,
        };
        let packet = packet::encode(self.cfg.version, &packet, seal);
        let index = interface.real.unwrap_or(index);
        self.out.extend(to.into_iter().map(|to| Output::Send {
            index,
            to,
            packet: packet.clone(),
        }));
    }

    /// Where a packet really goes to: not all links have multicast.
    fn receivers(
        &self,
        interface: &Interface,
        to: Destination,
        payload: &Payload,
    ) -> Vec<Destination> {
        if let Some(end) = interface.virtual_end {
            return vec![Destination::Address(end.address)];
        }
        let is_group = !matches!(to, Destination::Address(_));
        if let Some(real) = interface.real.and_then(|index| self.interfaces.get(&index)) {
            // The neighbor on a link that has several would not know what to do with it.
            if real.is_pair() {
                return vec![Destination::AllRouters];
            }
            let mut others = real.neighbors.values();
            return match (others.next(), others.next()) {
                (Some(one), None) => vec![Destination::Address(one.address)],
                _ => Vec::new(),
            };
        }
        let has_groups = interface.kind != LinkKind::NonBroadcast
            && (interface.kind != LinkKind::PointToMultipoint
                || interface.cfg.neighbors.is_empty());
        if has_groups || !is_group {
            return vec![to];
        }
        let is_hello = matches!(payload, Payload::Hello(_));
        let heard = interface.neighbors.iter().filter(|(router, n)| {
            let name = interface.name_of(**router, Some(n.address));
            let is_special = [interface.dr, interface.bdr].contains(&name);
            is_hello || n.state >= State::Exchange && (to == Destination::AllRouters || is_special)
        });
        let mut all: BTreeSet<IpAddr> = heard.map(|(_, n)| n.address).collect();
        if is_hello {
            all.extend(&interface.cfg.neighbors);
        }
        all.into_iter().map(Destination::Address).collect()
    }

    fn room(&self, index: u32) -> usize {
        let interface = &self.interfaces[&index];
        packet::room(self.cfg.version, &interface.cfg.auth, interface.mtu)
    }

    fn send_lsas(&mut self, index: u32, to: Destination, lsas: Vec<Lsa>) {
        let room = self.room(index);
        let mut batch = Vec::new();
        let mut len = 0;
        for lsa in lsas {
            let size = LSA_HEADER_LEN + lsa.body.len();
            if len + size > room && !batch.is_empty() {
                self.send(index, to, Payload::Update(std::mem::take(&mut batch)));
                len = 0;
            }
            len += size;
            batch.push(lsa);
        }
        if !batch.is_empty() {
            self.send(index, to, Payload::Update(batch));
        }
    }

    fn send_hello(&mut self, index: u32) {
        let interface = &self.interfaces[&index];
        let mask = interface.own_network().map(|net| net.netmask());
        let all = interface.neighbors.iter();
        let heard = all.filter(|(_, n)| n.state != State::Init || !n.waits_for_bfd(&self.bfd_up));
        let hello = Hello {
            mask: mask.unwrap_or(Ipv4Addr::UNSPECIFIED),
            interface_id: index,
            options: self.packet_options(interface, false),
            priority: interface.cfg.priority,
            hello_interval: interface.cfg.hello_interval,
            dead_interval: interface.cfg.dead_interval,
            dr: interface.dr,
            bdr: interface.bdr,
            neighbors: heard.map(|(router, _)| *router).collect(),
        };
        self.send(index, Destination::AllRouters, Payload::Hello(hello));
    }

    fn hello(
        &mut self,
        index: u32,
        router: Ipv4Addr,
        source: IpAddr,
        h: &Hello,
        bfd: Option<IpAddr>,
    ) {
        let now = self.now;
        let interface = self.interfaces.get_mut(&index).expect("caller has it");
        let cfg = &interface.cfg;
        let mismatch = if (h.hello_interval, h.dead_interval)
            != (cfg.hello_interval, cfg.dead_interval)
        {
            Some("other intervals")
        } else if (h.options ^ area_options(interface.area_kind)) & (OPTION_E | OPTION_NP) != 0 {
            Some("another type of area")
        } else if self.cfg.version == Version::V3Ipv4 && h.options & OPTION_AF == 0 {
            Some("no idea of address families")
        } else if interface.kind == LinkKind::NonBroadcast
            && !interface.cfg.neighbors.is_empty()
            && !interface.cfg.neighbors.contains(&source)
        {
            Some("an address that is not configured")
        } else if interface.has_dr()
            && let IpAddr::V4(source) = source
            && interface
                .own_network()
                .is_none_or(|net| net.netmask() != h.mask || !net.contains(&source))
        {
            Some("another network")
        } else {
            None
        };
        if let Some(what) = mismatch {
            debug!(interface = %interface.name, neighbor = %router, "ignoring OSPF Hello with {what}");
            return;
        }

        let is_new = !interface.neighbors.contains_key(&router);
        let name = interface.name_of(router, Some(source));
        let n = interface
            .neighbors
            .entry(router)
            .or_insert_with(|| Neighbor {
                address: source,
                interface_id: h.interface_id,
                priority: h.priority,
                dr: h.dr,
                bdr: h.bdr,
                state: State::Init,
                seen: now,
                master: true,
                dd_seq: u32::from_be_bytes(iris_auth::random()),
                summary: VecDeque::new(),
                sent: None,
                got: None,
                requests: BTreeMap::new(),
                asked: (BTreeSet::new(), now),
                unacked: BTreeMap::new(),
                replay: Replay::default(),
                opaque: false,
                bfd_address: None,
                strict: false,
                grace_until: None,
            });
        n.seen = now;
        if (n.address, n.interface_id) != (source, h.interface_id) {
            (n.address, n.interface_id) = (source, h.interface_id);
            self.dirty = true;
        }
        let mut sees_us = h.neighbors.contains(&self.router);
        if n.state == State::Init {
            let timers = interface.cfg.bfd.filter(|_| interface.cfg.bfd_strict);
            let both = timers.zip(bfd);
            if let Some((timers, address)) = both.filter(|_| !n.strict) {
                info!(neighbor = %router, %address, "waiting for BFD before becoming adjacent");
                n.bfd_address = Some(address);
                self.out.push(Output::Watch(address, timers));
            }
            n.strict = both.is_some();
            sees_us &= !n.waits_for_bfd(&self.bfd_up);
        }
        let role = |n: &Neighbor| (n.priority, n.dr == name, n.bdr == name);
        let before = role(n);
        // A restarting neighbor keeps its role until it knows us again.
        if n.grace_until.is_none() || sees_us {
            (n.priority, n.dr, n.bdr) = (h.priority, h.dr, h.bdr);
        }
        let mut changed = !is_new && role(n) != before;
        if sees_us && n.state == State::Init {
            n.state = State::TwoWay;
            changed = true;
        } else if !sees_us && n.state > State::Init {
            info!(neighbor = %router, "the OSPF neighbor no longer knows us");
            self.dirty |= n.state == State::Full && n.grace_until.is_none();
            n.state = State::Init;
            n.forget_exchange();
            changed = true;
        }
        let none = Ipv4Addr::UNSPECIFIED;
        if self.restart.is_some() && interface.has_dr() {
            // They know who is designated, which may be us.
            if h.dr != none {
                self.designate(index, h.dr, h.bdr);
            }
            if is_new {
                self.send_hello(index);
            }
            return;
        }
        if let Role::Waiting(_) = interface.role {
            // There are designated routers already.
            if sees_us && (h.bdr == name || (h.dr == name && h.bdr == none)) {
                interface.role = Role::Other;
                changed = true;
            } else {
                changed = false;
            }
        }
        if !interface.has_dr() {
            self.adjust_adjacencies(index);
        } else if changed {
            self.elect(index);
        }
        if is_new {
            self.send_hello(index);
        }
    }

    pub(crate) fn elect(&mut self, index: u32) {
        if self.restart.is_some() {
            return;
        }
        let own_router = self.router;
        let interface = self.interfaces.get_mut(&index).expect("caller has it");
        let own = interface.name_of(own_router, interface.address);
        let mut contenders = vec![Contender {
            router: own_router,
            name: own,
            priority: interface.cfg.priority,
            dr: interface.dr,
            bdr: interface.bdr,
        }];
        for (router, n) in &interface.neighbors {
            if n.state >= State::TwoWay || n.grace_until.is_some() {
                contenders.push(Contender {
                    router: *router,
                    name: interface.name_of(*router, Some(n.address)),
                    priority: n.priority,
                    dr: n.dr,
                    bdr: n.bdr,
                });
            }
        }
        let name = |c: Option<Contender>| c.map_or(Ipv4Addr::UNSPECIFIED, |c| c.name);
        let (dr, bdr) = spf::elect(contenders);
        let (dr, bdr) = (name(dr), name(bdr));
        self.designate(index, dr, bdr);
    }

    /// Sets the designated routers of a network, and starts or ends adjacencies accordingly.
    fn designate(&mut self, index: u32, dr: Ipv4Addr, bdr: Ipv4Addr) {
        let own_router = self.router;
        let interface = self.interfaces.get_mut(&index).expect("caller has it");
        let own = interface.name_of(own_router, interface.address);
        let role = if dr == own {
            Role::Designated
        } else if bdr == own {
            Role::Backup
        } else {
            Role::Other
        };
        let is_special = |role| matches!(role, Role::Designated | Role::Backup);
        if is_special(role) != is_special(interface.role) {
            self.out.push(Output::DrGroup {
                index,
                join: is_special(role),
            });
        }
        if (interface.dr, interface.bdr) != (dr, bdr) {
            info!(interface = %interface.name, %dr, %bdr, "designated OSPF routers");
            (interface.dr, interface.bdr) = (dr, bdr);
            self.dirty = true;
        }
        interface.role = role;
        self.adjust_adjacencies(index);
    }

    /// Starts or ends adjacencies (RFC 2328 10.4).
    fn adjust_adjacencies(&mut self, index: u32) {
        let interface = self.interfaces.get_mut(&index).expect("caller has it");
        let everyone =
            !interface.has_dr() || matches!(interface.role, Role::Designated | Role::Backup);
        let special = [interface.dr, interface.bdr];
        let v2 = self.cfg.version == Version::V2;
        let mut start = Vec::new();
        for (router, n) in &mut interface.neighbors {
            let name = match n.address {
                IpAddr::V4(address) if v2 => address,
                _ => *router,
            };
            let wanted = everyone || special.contains(&name);
            if wanted && n.state == State::TwoWay {
                start.push(*router);
            } else if !wanted && n.state > State::TwoWay {
                self.dirty |= n.state == State::Full;
                n.state = State::TwoWay;
                n.forget_exchange();
            }
        }
        for router in start {
            self.start_exchange(index, router);
        }
    }

    fn remove_neighbor(&mut self, index: u32, router: Ipv4Addr) {
        let interface = &self.interfaces[&index];
        if let Some(n) = interface.neighbors.get(&router) {
            let gateway = Some(self.next_hop(interface, router, n));
            self.reroute(|hop| (hop.index, hop.gateway) == (index, gateway));
        }
        let interface = self.interfaces.get_mut(&index).expect("caller has it");
        if let Some(n) = interface.neighbors.remove(&router) {
            self.dirty |= n.is_adjacent();
            if n.state >= State::TwoWay
                && interface.has_dr()
                && !matches!(interface.role, Role::Waiting(_))
            {
                self.elect(index);
            }
        }
    }

    fn neighbor(&mut self, index: u32, router: Ipv4Addr) -> &mut Neighbor {
        let interface = self.interfaces.get_mut(&index).expect("caller has it");
        interface.neighbors.get_mut(&router).expect("as above")
    }

    fn start_exchange(&mut self, index: u32, router: Ipv4Addr) {
        let options = self.packet_options(&self.interfaces[&index], true);
        let mtu = self.interfaces[&index].described_mtu();
        let now = self.now;
        let n = self.neighbor(index, router);
        let was_full = n.state == State::Full && n.grace_until.is_none();
        n.forget_exchange();
        n.state = State::ExStart;
        n.master = true;
        n.dd_seq = n.dd_seq.wrapping_add(1);
        let dbd = Dbd {
            mtu,
            options,
            flags: DBD_INIT | DBD_MORE | DBD_MASTER,
            seq: n.dd_seq,
            headers: Vec::new(),
        };
        n.sent = Some((dbd, now));
        self.dirty |= was_full;
        self.repeat_description(index, router);
    }

    /// Something in the exchange with this neighbor went wrong.
    fn restart_exchange(&mut self, index: u32, router: Ipv4Addr, why: &str) {
        info!(neighbor = %router, "starting over with the OSPF neighbor: {why}");
        self.start_exchange(index, router);
    }

    fn repeat_description(&mut self, index: u32, router: Ipv4Addr) {
        let interface = &self.interfaces[&index];
        let n = &interface.neighbors[&router];
        if let Some((dbd, _)) = &n.sent {
            let (to, dbd) = (interface.direct(n), dbd.clone());
            self.send(index, to, Payload::Dbd(dbd));
        }
    }

    fn send_next_description(&mut self, index: u32, router: Ipv4Addr) {
        let interface = &self.interfaces[&index];
        let signal = self.signal(interface).map_or(0, |_| {
            packet::signal_len(self.cfg.version, &interface.cfg.auth)
        });
        let count = (self.room(index) - signal) / LSA_HEADER_LEN;
        let options = self.packet_options(&self.interfaces[&index], true);
        let now = self.now;
        let interface = self.interfaces.get_mut(&index).expect("caller has it");
        let mtu = interface.described_mtu();
        let n = interface.neighbors.get_mut(&router).expect("as above");
        let mut headers = Vec::new();
        while headers.len() < count
            && let Some(key) = n.summary.pop_front()
        {
            headers.extend(self.db.map.get(&key).map(|e| e.header(now)));
        }
        let more = if n.summary.is_empty() { 0 } else { DBD_MORE };
        let dbd = Dbd {
            mtu,
            options,
            flags: more | if n.master { DBD_MASTER } else { 0 },
            seq: n.dd_seq,
            headers,
        };
        n.sent = Some((dbd, now));
        self.repeat_description(index, router);
    }

    fn description(&mut self, index: u32, router: Ipv4Addr, dbd: Dbd) {
        let mtu = self.interfaces[&index].mtu;
        let (own_router, v2) = (self.router, self.cfg.version == Version::V2);
        let n = self.neighbor(index, router);
        let summary = (dbd.flags, dbd.options, dbd.seq);
        let repeated = n.got == Some(summary);
        let has = |flag| dbd.flags & flag != 0;
        match n.state {
            State::Init | State::TwoWay => return,
            State::ExStart => {
                let init = DBD_INIT | DBD_MORE | DBD_MASTER;
                if dbd.flags == init && dbd.headers.is_empty() && router > own_router {
                    n.master = false;
                    n.dd_seq = dbd.seq;
                } else if !has(DBD_INIT)
                    && !has(DBD_MASTER)
                    && dbd.seq == n.dd_seq
                    && router < own_router
                {
                    n.master = true;
                } else {
                    return;
                }
                n.state = State::Exchange;
                n.opaque = v2 && dbd.options & OPTION_O != 0;
                if u32::from(dbd.mtu) != mtu && dbd.mtu != 0 {
                    warn!(neighbor = %router, theirs = dbd.mtu, ours = mtu, "the OSPF neighbor has another MTU");
                }
                self.fill_summary(index, router);
            }
            _ if repeated => {
                if !n.master {
                    self.repeat_description(index, router);
                }
                return;
            }
            State::Exchange => {
                let expected = if n.master {
                    n.dd_seq
                } else {
                    n.dd_seq.wrapping_add(1)
                };
                let same_options = n.got.is_none_or(|(_, options, _)| options == dbd.options);
                if has(DBD_INIT)
                    || has(DBD_MASTER) == n.master
                    || dbd.seq != expected
                    || !same_options
                {
                    return self.restart_exchange(index, router, "unexpected description");
                }
                n.dd_seq = dbd.seq;
            }
            State::Loading | State::Full => {
                return self.restart_exchange(index, router, "it described its database again");
            }
        }
        self.neighbor(index, router).got = Some(summary);
        self.compare_headers(index, router, &dbd.headers);

        let n = self.neighbor(index, router);
        let done = if n.master {
            // The last thing we sent may already have been the end of our side.
            let sent_all = n.sent.as_ref().is_some_and(|(d, _)| d.flags == DBD_MASTER);
            if !(sent_all && !has(DBD_MORE)) {
                n.dd_seq = n.dd_seq.wrapping_add(1);
                self.send_next_description(index, router);
                false
            } else {
                true
            }
        } else {
            self.send_next_description(index, router);
            let sent = &self.neighbor(index, router).sent;
            !has(DBD_MORE) && sent.as_ref().is_some_and(|(d, _)| d.flags & DBD_MORE == 0)
        };
        if done {
            self.neighbor(index, router).state = State::Loading;
        }
        self.continue_loading(index, router);
    }

    /// Asks for the next LSAs once the last ones are here, or finishes.
    fn continue_loading(&mut self, index: u32, router: Ipv4Addr) {
        let n = self.neighbor(index, router);
        n.asked.0.retain(|key| n.requests.contains_key(key));
        if !n.asked.0.is_empty() {
            return;
        }
        if !n.requests.is_empty() {
            return self.send_requests(index, router);
        }
        if n.state == State::Loading {
            n.state = State::Full;
            n.grace_until = None;
            let address = n.address;
            info!(neighbor = %router, %address, "OSPF neighbor is fully adjacent");
            self.dirty = true;
            let interface = &self.interfaces[&index];
            if let Some(timers) = interface.cfg.bfd {
                let address = self.next_hop(interface, router, &interface.neighbors[&router]);
                self.neighbor(index, router).bfd_address = Some(address);
                self.out.push(Output::Watch(address, timers));
            }
        }
    }

    fn fill_summary(&mut self, index: u32, router: Ipv4Addr) {
        let now = self.now;
        let version = self.cfg.version;
        let interface = self.interfaces.get_mut(&index).expect("caller has it");
        let opaque = interface.neighbors[&router].opaque;
        let keys = self.db.map.iter_mut().filter(|((scope, key), _)| {
            interface.in_scope(*scope) && (opaque || !lsa::is_opaque(version, key.kind))
        });
        let mut summary = VecDeque::new();
        let mut unacked = BTreeMap::new();
        for (key, entry) in keys {
            if entry.header(now).is_max_age() {
                // Repeated until it is acknowledged, which starts at once
                unacked.insert(*key, now.checked_sub(RETRANSMIT).unwrap_or(now));
            } else {
                summary.push_back(*key);
            }
        }
        let n = interface.neighbors.get_mut(&router).expect("as above");
        n.summary = summary;
        n.unacked = unacked;
    }

    /// Where an LSA from this interface belongs; `None` if it must not be here.
    fn scope_of(&self, index: u32, key: &LsaKey) -> Option<Scope> {
        let version = self.cfg.version;
        let interface = &self.interfaces[&index];
        let scope = match lsa::flooding(version, key.kind)? {
            Flooding::Link => Scope::Link(index),
            Flooding::Area => Scope::Area(interface.area),
            Flooding::As => Scope::As,
        };
        let welcome = match Kind::of(version, key) {
            Kind::InterRouter => interface.area_kind == AreaKind::Normal,
            Kind::Nssa => interface.area_kind == AreaKind::Nssa,
            _ => interface.in_scope(scope),
        };
        welcome.then_some(scope)
    }

    fn compare_headers(&mut self, index: u32, router: Ipv4Addr, headers: &[LsaHeader]) {
        for header in headers {
            let Some(scope) = self.scope_of(index, &header.key) else {
                continue;
            };
            let key = (scope, header.key);
            let have = self.db.map.get(&key).map(|e| e.header(self.now));
            if have.is_none_or(|h| header.compare(&h) == Ordering::Greater) {
                self.neighbor(index, router).requests.insert(key, *header);
            }
        }
    }

    fn send_requests(&mut self, index: u32, router: Ipv4Addr) {
        /// Bytes in a request packet for each
        const SIZE: usize = 12;
        let count = self.room(index) / SIZE;
        let now = self.now;
        let interface = self.interfaces.get_mut(&index).expect("caller has it");
        let n = interface.neighbors.get_mut(&router).expect("as above");
        n.asked = (n.requests.keys().take(count).copied().collect(), now);
        let keys: Vec<LsaKey> = n.asked.0.iter().map(|(_, key)| *key).collect();
        if !keys.is_empty() {
            let to = interface.direct(&interface.neighbors[&router]);
            self.send(index, to, Payload::Request(keys));
        }
    }

    fn requested(&mut self, index: u32, router: Ipv4Addr, keys: &[LsaKey]) {
        let mut lsas = Vec::new();
        for key in keys {
            let scope = self.scope_of(index, key);
            match scope.and_then(|scope| self.db.map.get(&(scope, *key))) {
                Some(entry) => lsas.push(entry.aged(self.now)),
                None => return self.restart_exchange(index, router, "it wants an unknown LSA"),
            }
        }
        let interface = &self.interfaces[&index];
        let to = interface.direct(&interface.neighbors[&router]);
        self.send_lsas(index, to, lsas);
    }

    /// Whether some neighbor may still ask for LSAs, so that none must go.
    pub(crate) fn is_exchanging(&self) -> bool {
        let mut all = self.interfaces.values().flat_map(|i| i.neighbors.values());
        all.any(|n| matches!(n.state, State::Exchange | State::Loading))
    }

    /// Whether this neighbor is the designated router or, if that is asked for, its backup.
    fn is_special(&self, index: u32, router: Ipv4Addr, or_backup: bool) -> bool {
        let interface = &self.interfaces[&index];
        let address = interface.neighbors.get(&router).map(|n| n.address);
        let name = interface.name_of(router, address);
        interface.has_dr() && (name == interface.dr || (or_backup && name == interface.bdr))
    }

    /// RFC 2328 13
    fn updated(&mut self, index: u32, router: Ipv4Addr, lsas: Vec<Lsa>) {
        let now = self.now;
        let mut acks = Vec::new();
        let mut send_back = Vec::new();
        for lsa in lsas {
            let header = lsa.header;
            let Some(scope) = self.scope_of(index, &header.key) else {
                debug!(neighbor = %router, ?header, "ignoring LSA of a type that does not belong here");
                continue;
            };
            if !lsa::is_valid(self.cfg.version, &lsa) {
                debug!(neighbor = %router, ?header, "ignoring malformed LSA");
                continue;
            }
            let key = (scope, header.key);
            let have = self.db.map.get(&key);
            let order = have.map_or(Ordering::Greater, |e| header.compare(&e.header(now)));
            if header.is_max_age() && have.is_none() && !self.is_exchanging() {
                acks.push(header);
                continue;
            }
            match order {
                Ordering::Greater => {
                    if have
                        .is_some_and(|e| !e.own && e.flooded && e.arrived_within(MIN_ARRIVAL, now))
                    {
                        continue;
                    }
                    let asked = self.neighbor(index, router).requests.contains_key(&key);
                    self.install(key, lsa, false);
                    if let Some(entry) = self.db.map.get_mut(&key) {
                        entry.flooded = !asked;
                    }
                    let flooded_back = self.flood(key, Some((index, router)));
                    let is_backup = self.interfaces[&index].role == Role::Backup;
                    if !flooded_back && (!is_backup || self.is_special(index, router, false)) {
                        self.queue_ack(index, header);
                    }
                    // Our own LSA from before a restart: replace or remove it.
                    self.dirty |= header.key.router == self.router;
                    self.check_grace(index, &key);
                }
                Ordering::Equal => {
                    let n = self.neighbor(index, router);
                    if n.requests.contains_key(&key) {
                        return self.restart_exchange(index, router, "it sent an old LSA");
                    }
                    if n.unacked.remove(&key).is_none() {
                        acks.push(header);
                    } else if self.interfaces[&index].role == Role::Backup
                        && self.is_special(index, router, false)
                    {
                        self.queue_ack(index, header);
                    }
                }
                Ordering::Less => {
                    let newer = self.db.map[&key].aged(now);
                    if self.neighbor(index, router).requests.contains_key(&key) {
                        return self.restart_exchange(index, router, "it sent an old LSA");
                    }
                    if !(newer.header.is_max_age() && newer.header.seq == packet::MAX_SEQ) {
                        send_back.push(newer);
                    }
                }
            }
        }
        let interface = &self.interfaces[&index];
        let to = interface.direct(&interface.neighbors[&router]);
        for headers in acks.chunks(self.room(index) / LSA_HEADER_LEN) {
            self.send(index, to, Payload::Ack(headers.to_vec()));
        }
        self.send_lsas(index, to, send_back);
        let n = self.neighbor(index, router);
        for header in acks {
            n.requests.retain(|(_, key), _| *key != header.key);
        }
        if n.state >= State::Exchange {
            self.continue_loading(index, router);
        }
    }

    fn queue_ack(&mut self, index: u32, header: LsaHeader) {
        let interface = self.interfaces.get_mut(&index).expect("caller has it");
        interface.acks.push(header);
    }

    fn acked(&mut self, index: u32, router: Ipv4Addr, headers: &[LsaHeader]) {
        for header in headers {
            let Some(scope) = self.scope_of(index, &header.key) else {
                continue;
            };
            let key = (scope, header.key);
            let current = self.db.map.get(&key).map(|e| e.header(self.now));
            if current.is_none_or(|h| h.compare(header) == Ordering::Equal) {
                self.neighbor(index, router).unacked.remove(&key);
            }
        }
    }

    /// Puts an LSA into the database. The caller has to flood it.
    pub(crate) fn install(&mut self, key: DbKey, lsa: Lsa, own: bool) {
        let now = self.now;
        let expired = lsa.header.is_max_age();
        let changed = match self.db.map.get(&key) {
            Some(old) => {
                old.lsa.body != lsa.body
                    || old.lsa.header.options != lsa.header.options
                    || old.lsa.header.is_max_age() != expired
            }
            None => !expired,
        };
        if expired {
            self.expired.insert(key);
        } else {
            self.expired.remove(&key);
        }
        let entry = Entry {
            lsa,
            since: now,
            arrived: now,
            own,
            flooded: false,
            hurried: false,
        };
        self.db.map.insert(key, entry);
        let kind = Kind::of(self.cfg.version, &key.1);
        if changed && !matches!(kind, Kind::Grace | Kind::Other) {
            // What is made of the routes does not change them. But it may change which neighbors
            // are adjacent, and that counts as always.
            self.dirty |= !self.calculating;
            let is_extra = matches!(
                kind,
                Kind::Extension
                    | Kind::RouterInformation
                    | Kind::ExtendedRouter
                    | Kind::ExtendedPrefix
                    | Kind::ExtendedInterPrefix
                    | Kind::ExtendedInterRouter
                    | Kind::TrafficEngineering
                    | Kind::ExtendedExternal
                    | Kind::Locator
                    | Kind::ExternalLocator
            );
            if !is_extra {
                self.stop_helping(key.1.router);
            }
        }
    }

    /// Passes an LSA on (RFC 2328 13.3). `from` is where it came from: the result says whether it
    /// goes back out there, which also acknowledges it.
    pub(crate) fn flood(&mut self, key: DbKey, from: Option<(u32, Ipv4Addr)>) -> bool {
        let now = self.now;
        let opaque = lsa::is_opaque(self.cfg.version, key.1.kind);
        let from_special = from.is_some_and(|(i, r)| self.is_special(i, r, true));
        let Some(entry) = self.db.map.get_mut(&key) else {
            return false;
        };
        let header = entry.header(now);
        let mut back = false;
        let mut answered = Vec::new();
        for interface in self.interfaces.values_mut() {
            if !interface.in_scope(key.0) {
                continue;
            }
            let mut any = false;
            for (router, n) in &mut interface.neighbors {
                if n.state < State::Exchange {
                    continue;
                }
                n.unacked.remove(&key);
                if let Some(wanted) = n.requests.get(&key) {
                    let order = header.compare(wanted);
                    if order == Ordering::Less {
                        continue;
                    }
                    n.requests.remove(&key);
                    answered.push((interface.index, *router));
                    if order == Ordering::Equal {
                        continue;
                    }
                }
                if from == Some((interface.index, *router)) || (opaque && !n.opaque) {
                    continue;
                }
                n.unacked.insert(key, now);
                any = true;
            }
            let received_here = from.is_some_and(|(index, _)| index == interface.index);
            if !any || (received_here && (from_special || interface.role == Role::Backup)) {
                continue;
            }
            entry.flooded = true;
            interface.to_flood.insert(key);
            back |= received_here;
        }
        // That may have been the last thing to wait for, whoever sent it.
        for (index, router) in answered {
            self.continue_loading(index, router);
        }
        back
    }

    /// Sends what was collected for each interface.
    fn flush(&mut self) {
        let indexes: Vec<u32> = self.interfaces.keys().copied().collect();
        for index in indexes {
            let interface = self.interfaces.get_mut(&index).expect("from the list");
            let to = interface.flood_target();
            let acks = std::mem::take(&mut interface.acks);
            let keys = std::mem::take(&mut interface.to_flood);
            if acks.is_empty() && keys.is_empty() {
                continue;
            }
            for headers in acks.chunks(self.room(index) / LSA_HEADER_LEN) {
                self.send(index, to, Payload::Ack(headers.to_vec()));
            }
            let entries = keys.iter().filter_map(|key| self.db.map.get(key));
            let lsas = entries.map(|e| e.aged(self.now)).collect();
            self.send_lsas(index, to, lsas);
        }
    }

    /// Removes our own LSA, or somebody's that is too old, everywhere.
    pub(crate) fn expire(&mut self, key: DbKey) {
        if self.restart.is_some() && key.1.router == self.router {
            return;
        }
        let now = self.now;
        if let Some(entry) = self.db.map.get_mut(&key)
            && !entry.lsa.header.is_max_age()
        {
            entry.expire(now);
            entry.arrived = now;
            self.expired.insert(key);
            self.flood(key, None);
        }
    }

    pub(crate) fn expire_all(&mut self, which: impl Fn(&DbKey) -> bool) {
        let keys: Vec<DbKey> = self.db.map.keys().filter(|k| which(k)).copied().collect();
        for key in keys {
            self.db.map.remove(&key);
            self.expired.remove(&key);
        }
    }

    fn remove_expired(&mut self) {
        if self.expired.is_empty() || self.is_exchanging() {
            return;
        }
        let neighbors = self.interfaces.values().flat_map(|i| i.neighbors.values());
        let waiting: BTreeSet<DbKey> = neighbors
            .flat_map(|n| n.unacked.keys())
            .filter(|key| self.expired.contains(key))
            .copied()
            .collect();
        for key in std::mem::take(&mut self.expired) {
            if waiting.contains(&key) {
                self.expired.insert(key);
            } else {
                self.db.map.remove(&key);
                // We may want to make it anew.
                self.dirty |= key.1.router == self.router;
            }
        }
    }

    /// Refreshes our LSAs and removes those of others that are too old. Those that do not age
    /// stay until their originator has been unreachable for that long, or some router turns out
    /// not to understand them (RFC 1793 2.3 and 2.5).
    fn scan_ages(&mut self) {
        let now = self.now;
        let limit = Duration::from_secs(packet::MAX_AGE.into());
        let v2 = self.cfg.version == Version::V2;
        let mut unwelcome: BTreeSet<Scope> = BTreeSet::new();
        let mut sleepers = BTreeSet::new();
        for ((scope, key), entry) in &self.db.map {
            if v2 && u32::from(entry.lsa.header.options) & OPTION_DC == 0 {
                unwelcome.insert(*scope);
            }
            if entry.lsa.header.do_not_age() {
                sleepers.insert(key.router);
            }
        }
        let reachable = |r: &Ipv4Addr| self.tables.routers.values().any(|t| t.contains_key(r));
        sleepers.retain(|r| !reachable(r));
        self.unreachable.retain(|r, _| sleepers.contains(r));
        for router in sleepers {
            self.unreachable.entry(router).or_insert(now);
        }
        let (mut old, mut refresh) = (Vec::new(), Vec::new());
        for (key, entry) in &self.db.map {
            let header = entry.header(now);
            if entry.lsa.header.is_max_age() {
                continue;
            }
            let gone = || {
                let since = self.unreachable.get(&key.1.router);
                since.is_some_and(|since| now.duration_since(*since) >= limit)
            };
            if header.is_max_age()
                || (header.do_not_age() && (unwelcome.contains(&key.0) || gone()))
            {
                old.push(*key);
            } else if entry.own && header.age >= REFRESH_AGE {
                refresh.push(*key);
            }
        }
        for key in old {
            self.dirty = true;
            self.expire(key);
        }
        for key in refresh {
            self.renew(key);
        }
    }

    /// Makes the next instance of one of our LSAs, with the same content.
    fn renew(&mut self, key: DbKey) {
        let lsa = &self.db.map[&key].lsa;
        if lsa.header.seq == packet::MAX_SEQ {
            return self.expire(key);
        }
        let (options, body) = (lsa.header.options, lsa.body.to_vec());
        let lsa = Lsa::new(self.cfg.version, options, key.1, lsa.header.seq + 1, body);
        self.install(key, lsa, true);
        self.flood(key, None);
    }

    /// Makes one of our LSAs unless it is there already, but not too often.
    pub(crate) fn make(&mut self, key: DbKey, options: u8, body: Vec<u8>) {
        if self.restart.is_some() {
            return;
        }
        let now = self.now;
        let mut hurried = false;
        let seq = match self.db.map.get(&key) {
            None => packet::INITIAL_SEQ,
            Some(old) => {
                let header = &old.lsa.header;
                let same = *old.lsa.body == *body && header.options == options;
                if old.own && same && !header.is_max_age() {
                    return;
                }
                if header.seq == packet::MAX_SEQ {
                    // It has to go before the numbers can start again.
                    return self.expire(key);
                }
                if old.own {
                    // One quick change is fine, such as for the first neighbor after the start.
                    let wait = match (old.hurried, old.flooded) {
                        (true, _) => MIN_ORIGINATE,
                        (false, true) => MIN_ARRIVAL,
                        (false, false) => Duration::ZERO,
                    };
                    let at = old.arrived + wait;
                    if at > now {
                        self.retry_at = Some(self.retry_at.map_or(at, |t| t.min(at)));
                        return;
                    }
                    hurried = old.arrived_within(MIN_ORIGINATE, now) && old.flooded;
                }
                header.seq + 1
            }
        };
        let lsa = Lsa::new(self.cfg.version, options, key.1, seq, body);
        self.install(key, lsa, true);
        self.db.map.get_mut(&key).expect("just made").hurried = hurried;
        self.flood(key, None);
    }

    /// Starts or stops waiting for a neighbor that restarts (RFC 3623 3.1, RFC 5187).
    fn check_grace(&mut self, index: u32, key: &DbKey) {
        if Kind::of(self.cfg.version, &key.1) != Kind::Grace {
            return;
        }
        let now = self.now;
        let lsa = &self.db.map[key].lsa;
        let left = lsa::grace_period(lsa)
            .filter(|_| !lsa.header.is_max_age())
            .map(|(period, _)| period.min(MAX_GRACE))
            .and_then(|period| period.checked_sub(lsa.header.age.into()));
        let interface = self.interfaces.get_mut(&index).expect("caller has it");
        let Some(n) = interface.neighbors.get_mut(&key.1.router) else {
            return;
        };
        match left {
            Some(secs) if n.is_adjacent() => {
                info!(neighbor = %key.1.router, secs, "OSPF neighbor restarts, keeping its routes");
                n.grace_until = Some(now + Duration::from_secs(secs.into()));
            }
            None if n.grace_until.take().is_some() => {
                info!(neighbor = %key.1.router, "OSPF neighbor finished its graceful restart");
                self.dirty |= n.state != State::Full;
            }
            _ => {}
        }
    }

    /// Stops waiting for restarting neighbors, because the topology changed.
    fn stop_helping(&mut self, except: Ipv4Addr) {
        for interface in self.interfaces.values_mut() {
            for (router, n) in &mut interface.neighbors {
                if *router != except && n.grace_until.take().is_some() {
                    info!(neighbor = %router, "topology changed, no longer waiting for the restarting OSPF neighbor");
                    self.dirty |= n.state != State::Full;
                }
            }
        }
    }
}

fn area_options(kind: AreaKind) -> u32 {
    match kind {
        AreaKind::Normal => OPTION_E,
        AreaKind::Stub => 0,
        AreaKind::Nssa => OPTION_NP,
    }
}

fn unix_time() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(1, |d| d.as_secs())
}
