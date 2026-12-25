//! One Ethernet network: who is where in it

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use iris_core::{OverlayRoute, VXLAN, VrfGateway};
use iris_sys::bridge::{EntryKind, Ethernet, FdbEntry, NeighborEntry};
use iris_types::{Esi, Mac, OverlayInfo, OverlayKey, Rd, Stream};

use crate::Routes;
use crate::multicast::{self, IGMP, MLD};
use crate::segment::Shared;

/// RFC 7432 15.1: so many moves in that time mean that there are two of a kind.
const MOVES: usize = 5;
const MOVES_IN: Duration = Duration::from_secs(180);
/// How long such an address is left where it is
const FREEZE: Duration = Duration::from_secs(30 * 60);

/// How packets for everybody get to a router (RFC 6514 5, RFC 7432 11.2)
const PMSI_TUNNEL: u8 = 22;
const INGRESS_REPLICATION: u8 = 6;
/// The address belongs to the router of the network (RFC 7432 7.8).
const DEFAULT_GATEWAY: u64 = 0x030d << 48;

/// A MAC address that is or was here
#[derive(Debug, Default)]
pub struct Host {
    pub is_here: bool,
    is_static: bool,
    /// How often it has moved in total
    sequence: u32,
    /// The shared link that it is behind
    esi: Esi,
    ips: BTreeSet<IpAddr>,
    /// When it came here from elsewhere
    moves: VecDeque<Instant>,
    frozen: Option<Instant>,
}

/// How packets get to other routers
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tunnel {
    /// With the port of UDP
    Vxlan(u16),
    /// The other end of the cable, and the label for packets to this router
    Mpls { peer: u32, label: u32 },
}

pub struct Network {
    pub number: u32,
    pub tunnel: Tunnel,
    pub rd: Rd,
    pub import_targets: BTreeSet<u64>,
    pub export_targets: BTreeSet<u64>,
    pub vlan: Option<u16>,
    /// The VXLAN device, or the end of a cable for MPLS
    pub port: u32,
    /// Ports to links that others share
    pub segments: BTreeMap<u32, Esi>,
    /// Those of them where another router has all traffic
    pub silent: BTreeSet<u32>,
    pub bridge: u32,
    /// The interface with the addresses of this router in the network, and its MAC address
    pub gateway: Option<(u32, Option<[u8; 6]>)>,
    /// Which that interface belongs to
    pub vrf: Option<String>,
    /// The address of this end of the tunnels
    pub local: IpAddr,
    pub hosts: BTreeMap<Mac, Host>,
}

/// Where another router says a MAC address is
struct Place {
    router: IpAddr,
    label: u32,
    esi: Esi,
    is_static: bool,
    sequence: u32,
}

/// What other routers say about a network
pub struct Remote {
    macs: BTreeMap<Mac, Place>,
    ips: BTreeMap<IpAddr, Mac>,
    /// Who wants packets for everybody
    pub routers: BTreeMap<IpAddr, Flood>,
    /// Who has the network on which shared link, with the labels
    links: BTreeMap<(Esi, IpAddr), u32>,
    pub streams: BTreeMap<IpAddr, BTreeSet<Stream>>,
    /// What is wanted on a shared link, according to the others there
    pub on_links: BTreeSet<(Esi, Stream)>,
    /// What maybe nobody wants any more, and how long to wait for somebody to say so in seconds
    pub leaving: BTreeMap<(Esi, Stream), u8>,
}

/// How a router wants packets for everybody
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flood {
    pub label: u32,
    /// The IP versions with which it says what it wants
    pub proxies: u8,
}

/// Where packets for a host go
#[derive(Debug, PartialEq, Eq)]
pub enum Reach {
    Port(u32),
    /// To one of these, with the labels
    Routers(Vec<(IpAddr, u32)>),
}

impl Remote {
    pub fn new(network: &Network, routes: &Routes) -> Self {
        let mut out = Self {
            macs: BTreeMap::new(),
            ips: BTreeMap::new(),
            routers: BTreeMap::new(),
            links: BTreeMap::new(),
            streams: BTreeMap::new(),
            on_links: BTreeSet::new(),
            leaving: BTreeMap::new(),
        };
        // Labels are in the upper bits of their field (RFC 7432 7).
        let label = |raw: Option<&u32>| {
            let raw = raw.copied().unwrap_or(0);
            match network.tunnel {
                Tunnel::Vxlan(_) => raw,
                Tunnel::Mpls { .. } => raw >> 4,
            }
        };
        let mut ips = Vec::new();
        for (key, route) in routes {
            let is_wanted = |t: u64| network.import_targets.contains(&t);
            let router = route.next_hop().filter(|r| *r != network.local);
            let Some(router) = router else {
                continue;
            };
            if let OverlayKey::SegmentListener {
                esi,
                stream,
                is_leaving,
                ..
            } = key
            {
                let mut all = route.communities();
                if !all.any(|c| multicast::network_of(c).is_some_and(is_wanted)) {
                } else if *is_leaving {
                    let time = route.info.response_time;
                    out.leaving.insert((*esi, *stream), time);
                } else {
                    out.on_links.insert((*esi, *stream));
                }
                continue;
            }
            let fits = match network.tunnel {
                Tunnel::Vxlan(_) => route.is_vxlan(),
                Tunnel::Mpls { .. } => route.is_mpls(),
            };
            if !fits || !route.targets().any(is_wanted) {
                continue;
            }
            match key {
                OverlayKey::Mac { mac, ip, .. } => {
                    let (is_static, sequence) = route.mobility();
                    let place = Place {
                        router,
                        label: label(route.info.labels.first()),
                        esi: route.info.esi,
                        is_static,
                        sequence,
                    };
                    let old = out.macs.get(mac);
                    if old.is_none_or(|old| place.rank() > old.rank()) {
                        out.macs.insert(*mac, place);
                    }
                    ips.extend(ip.map(|ip| (ip, *mac, router)));
                }
                OverlayKey::Multicast { router: origin, .. } => {
                    let to = flood_to(route, *origin);
                    let proxies = multicast::proxies_of(route);
                    out.routers.extend(to.map(|(router, raw)| {
                        let label = label(Some(&raw));
                        (router, Flood { label, proxies })
                    }));
                }
                OverlayKey::EthernetAd { esi, tag: 0, .. } => {
                    let label = label(route.info.labels.first());
                    out.links.insert((*esi, router), label);
                }
                OverlayKey::Listener {
                    stream,
                    router: origin,
                    ..
                } => {
                    // Without a version it means nothing (RFC 9251 4.1.2).
                    if route.info.flags & 7 != 0 {
                        out.streams.entry(*origin).or_default().insert(*stream);
                    }
                }
                _ => {}
            }
        }
        for (ip, mac, router) in ips {
            // One that has moved may still be known at its old place.
            let place = out.macs.get(&mac);
            if place.is_some_and(|p| p.router == router || p.esi != Esi::NONE) {
                out.ips.insert(ip, mac);
            }
        }
        out
    }

    /// Whether another router has the network on a shared link
    pub fn has_link(&self, esi: Esi, router: IpAddr) -> bool {
        self.links.contains_key(&(esi, router))
    }

    /// `None` if there is no way, as routers that have lost their link have not taken back
    /// everything yet (RFC 7432 8.2)
    fn reach(&self, place: &Place, network: &Network, shared: &Shared) -> Option<Reach> {
        let esi = place.esi;
        if esi == Esi::NONE {
            return Some(Reach::Routers(vec![(place.router, place.label)]));
        }
        if let Some((port, _)) = network.segments.iter().find(|(_, e)| **e == esi) {
            return Some(Reach::Port(*port));
        }
        let mut is_single = false;
        let mut all = Vec::new();
        for ((_, router), label) in self.links.iter().filter(|((e, _), _)| *e == esi) {
            if let Some(access) = shared.access(esi, *router) {
                is_single |= access.is_single;
                all.push((*router, *label));
            }
        }
        // If only one is left it takes over from the one that had said it.
        if is_single && all.len() > 1 {
            all.retain(|(router, _)| *router == place.router);
        }
        (!all.is_empty()).then_some(Reach::Routers(all))
    }
}

/// Where packets for everybody go and with which label, if the router wants them like this
fn flood_to(route: &OverlayRoute, origin: IpAddr) -> Option<(IpAddr, u32)> {
    let Some(tunnel) = route.attribute(PMSI_TUNNEL) else {
        return Some((route.next_hop().unwrap_or(origin), 0));
    };
    let [_, INGRESS_REPLICATION, a, b, c, to @ ..] = tunnel else {
        return None;
    };
    let v4 = <[u8; 4]>::try_from(to).map(IpAddr::from);
    let to = v4.or_else(|_| <[u8; 16]>::try_from(to).map(IpAddr::from));
    Some((to.ok()?, u32::from_be_bytes([0, *a, *b, *c])))
}

impl Place {
    /// RFC 7432 7.7, 15: who does not move, else who has moved last, else the lowest address
    fn rank(&self) -> (bool, u32, std::cmp::Reverse<IpAddr>) {
        rank(self.is_static, self.sequence, self.router)
    }
}

fn rank(is_static: bool, sequence: u32, router: IpAddr) -> (bool, u32, std::cmp::Reverse<IpAddr>) {
    (is_static, sequence, std::cmp::Reverse(router))
}

fn is_group(mac: [u8; 6]) -> bool {
    mac[0] & 1 == 1
}

impl Network {
    pub fn has_segment(&self, esi: Esi) -> bool {
        self.segments.values().any(|e| *e == esi)
    }

    /// Which hosts are here, and since when. Returns the ones that seem to be there twice.
    pub fn update_hosts(&mut self, eth: &Ethernet, remote: &Remote) -> Vec<(Mac, IpAddr)> {
        let mut here = BTreeMap::new();
        for entry in &eth.fdb {
            let is_static = match entry.kind {
                EntryKind::Learned => false,
                EntryKind::Static => true,
                EntryKind::Own | EntryKind::Foreign => continue,
            };
            let port = eth.link(entry.port);
            if entry.port != self.port
                && port.is_some_and(|p| p.controller == Some(self.bridge))
                && entry.vlan == self.vlan
                && !is_group(entry.mac)
                && !self.silent.contains(&entry.port)
            {
                let esi = self.segments.get(&entry.port).copied();
                here.insert(Mac(entry.mac), (is_static, esi.unwrap_or_default()));
            }
        }
        let mut suspects = Vec::new();
        let mut hosts = std::mem::take(&mut self.hosts);
        for (mac, (is_static, esi)) in &here {
            let host = hosts.entry(*mac).or_default();
            host.is_static = *is_static;
            host.esi = *esi;
            let Some(place) = remote.macs.get(mac) else {
                host.is_here = true;
                continue;
            };
            if place.esi != Esi::NONE && place.esi == *esi {
                // It is behind both (RFC 7432 15).
                host.is_here = true;
                host.sequence = host.sequence.max(place.sequence);
                continue;
            }
            if host.is_here {
                // Somebody else has it too: only one can.
                host.is_here = rank(*is_static, host.sequence, self.local) > place.rank();
                continue;
            }
            // Its packets come in here now.
            if host.frozen.is_some_and(|t| t.elapsed() < FREEZE) || place.is_static && !is_static {
                continue;
            }
            host.frozen = None;
            host.moves.retain(|t| t.elapsed() < MOVES_IN);
            if host.moves.len() >= MOVES {
                host.frozen = Some(Instant::now());
                host.moves.clear();
                suspects.push((*mac, place.router));
                continue;
            }
            host.moves.push_back(Instant::now());
            host.is_here = true;
            host.sequence = match is_static {
                true => 0,
                false => place.sequence.saturating_add(1),
            };
        }
        hosts.retain(|mac, host| {
            if !here.contains_key(mac) {
                host.is_here = false;
                // The number matters only as long as somebody else has the address.
                host.sequence = 0;
            }
            host.ips.clear();
            let has_past = host.moves.iter().any(|t| t.elapsed() < MOVES_IN);
            host.is_here || has_past || host.frozen.is_some_and(|t| t.elapsed() < FREEZE)
        });
        for entry in &eth.neighbors {
            let is_link_local = match entry.ip {
                IpAddr::V4(ip) => ip.is_link_local(),
                IpAddr::V6(ip) => ip.is_unicast_link_local(),
            };
            if Some(entry.link) == self.gateway.map(|g| g.0)
                && !entry.is_foreign
                && !is_link_local
                && let Some(host) = hosts.get_mut(&Mac(entry.mac))
            {
                host.ips.insert(entry.ip);
            }
        }
        self.hosts = hosts;
        suspects
    }

    /// What to tell other routers. `own` are the addresses of this router to tell.
    pub fn routes(
        &self,
        protocol: &str,
        is_proxy: bool,
        vrf: Option<&VrfGateway>,
        own: Option<Vec<IpAddr>>,
    ) -> Vec<(OverlayKey, OverlayRoute)> {
        let rd = self.rd;
        let mut base: Vec<u64> = self.export_targets.iter().copied().collect();
        let number = match self.tunnel {
            Tunnel::Vxlan(_) => {
                base.push(VXLAN);
                self.number
            }
            Tunnel::Mpls { label, .. } => label << 4,
        };
        let mut out = Vec::new();
        for esi in self.segments.values() {
            let info = OverlayInfo {
                labels: vec![number],
                ..OverlayInfo::default()
            };
            let (esi, tag) = (*esi, 0);
            let route = OverlayRoute::own(protocol, self.local, &base, info);
            out.push((OverlayKey::EthernetAd { rd, esi, tag }, route));
        }
        let mut add = |mac: Mac, ip: Option<IpAddr>, esi: Esi, more: &[u64]| {
            let mut communities = base.clone();
            communities.extend(more);
            let mut labels = vec![number];
            // RFC 9135 5.1: how to get to it from other networks of the VRF
            if let (Some(vrf), Some(_)) = (vrf, ip) {
                labels.push(vrf.vni);
                communities.extend(&vrf.targets);
                let [a, b, c, d, e, f] = vrf.mac;
                communities.push(u64::from_be_bytes([6, 3, a, b, c, d, e, f]));
            }
            communities.sort_unstable();
            communities.dedup();
            let info = OverlayInfo {
                esi,
                labels,
                ..OverlayInfo::default()
            };
            let key = OverlayKey::Mac {
                rd,
                tag: 0,
                mac,
                ip,
            };
            let route = OverlayRoute::own(protocol, self.local, &communities, info);
            out.push((key, route));
        };
        for (mac, host) in self.hosts.iter().filter(|(_, h)| h.is_here) {
            let mobility = 6 << 56 | u64::from(host.is_static) << 40 | u64::from(host.sequence);
            let has_mobility = host.is_static || host.sequence > 0;
            let more: &[u64] = if has_mobility { &[mobility] } else { &[] };
            add(*mac, None, host.esi, more);
            for ip in &host.ips {
                add(*mac, Some(*ip), host.esi, more);
            }
        }
        if let (Some(ips), Some((_, Some(mac)))) = (own, self.gateway) {
            for ip in ips {
                add(Mac(mac), Some(ip), Esi::NONE, &[DEFAULT_GATEWAY]);
            }
        }

        let key = OverlayKey::Multicast {
            rd,
            tag: 0,
            router: self.local,
        };
        if is_proxy {
            base.push(multicast::proxy_community(IGMP | MLD));
        }
        let mut route = OverlayRoute::own(protocol, self.local, &base, OverlayInfo::default());
        let [_, a, b, c] = number.to_be_bytes();
        let mut tunnel = vec![0, INGRESS_REPLICATION, a, b, c];
        match self.local {
            IpAddr::V4(ip) => tunnel.extend(ip.octets()),
            IpAddr::V6(ip) => tunnel.extend(ip.octets()),
        }
        route.attributes.push((PMSI_TUNNEL, tunnel));
        out.push((key, route));
        out
    }

    /// What the kernel needs to know about hosts elsewhere. Returns which router frames for them
    /// go to with MPLS, and the label.
    pub fn entries(
        &self,
        remote: &Remote,
        shared: &Shared,
        eth: &Ethernet,
        (fdb, neighbors): (&mut BTreeSet<FdbEntry>, &mut BTreeSet<NeighborEntry>),
    ) -> BTreeMap<[u8; 6], (IpAddr, u32)> {
        let mut labeled = BTreeMap::new();
        let is_here = |mac: &Mac| self.hosts.get(mac).is_some_and(|h| h.is_here);
        let is_own = |mac: [u8; 6]| self.gateway.is_some_and(|g| g.1 == Some(mac));
        for (mac, place) in &remote.macs {
            if is_here(mac) || is_own(mac.0) {
                continue;
            }
            let mut entry = FdbEntry {
                port: self.port,
                mac: mac.0,
                vlan: self.vlan,
                remote: None,
                others: Vec::new(),
                kind: EntryKind::Foreign,
            };
            match (remote.reach(place, self, shared), self.tunnel) {
                (None, _) => continue,
                (Some(Reach::Port(port)), _) => entry.port = port,
                (Some(Reach::Routers(all)), Tunnel::Vxlan(_)) => {
                    let mut all = all.into_iter().map(|(router, _)| router);
                    entry.remote = all.next();
                    entry.others = all.collect();
                }
                (Some(Reach::Routers(all)), Tunnel::Mpls { .. }) => {
                    // Not all hosts behind a shared link use the same router.
                    let sum: usize = mac.0.iter().map(|b| usize::from(*b)).sum();
                    labeled.insert(mac.0, all[sum % all.len()]);
                }
            }
            fdb.insert(entry);
        }
        if let Tunnel::Vxlan(_) = self.tunnel {
            fdb.extend(remote.routers.keys().map(|router| FdbEntry {
                port: self.port,
                mac: FdbEntry::EVERYBODY,
                vlan: None,
                remote: Some(*router),
                others: Vec::new(),
                kind: EntryKind::Foreign,
            }));
        }
        let Some((link, _)) = self.gateway else {
            return labeled;
        };
        for (ip, mac) in &remote.ips {
            let known = eth.neighbors.iter().find(|n| (n.link, n.ip) == (link, *ip));
            // A host that is here has the address now.
            let is_taken = known.is_some_and(|n| !n.is_foreign && is_here(&Mac(n.mac)));
            if !is_taken && !is_own(mac.0) && !is_here(mac) {
                neighbors.insert(NeighborEntry {
                    link,
                    ip: *ip,
                    mac: mac.0,
                    is_foreign: true,
                });
            }
        }
        labeled
    }
}
