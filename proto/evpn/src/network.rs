//! One Ethernet network: who is where in it

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use iris_core::{OverlayRoute, VXLAN, VrfGateway};
use iris_sys::bridge::{EntryKind, Ethernet, FdbEntry, NeighborEntry};
use iris_types::{Mac, OverlayInfo, OverlayKey, Rd};

use crate::Routes;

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
    ips: BTreeSet<IpAddr>,
    /// When it came here from elsewhere
    moves: VecDeque<Instant>,
    frozen: Option<Instant>,
}

pub struct Network {
    pub rd: Rd,
    pub import_targets: BTreeSet<u64>,
    pub export_targets: BTreeSet<u64>,
    pub vlan: Option<u16>,
    /// The VXLAN device
    pub port: u32,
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
    is_static: bool,
    sequence: u32,
}

/// What other routers say about a network
pub struct Remote {
    macs: BTreeMap<Mac, Place>,
    ips: BTreeMap<IpAddr, Mac>,
    routers: BTreeSet<IpAddr>,
}

impl Remote {
    pub fn new(network: &Network, routes: &Routes) -> Self {
        let mut out = Self {
            macs: BTreeMap::new(),
            ips: BTreeMap::new(),
            routers: BTreeSet::new(),
        };
        let mut ips = Vec::new();
        for (key, route) in routes {
            let mut targets = route.targets();
            let router = route.next_hop();
            let (true, Some(router)) = (
                targets.any(|t| network.import_targets.contains(&t)),
                router.filter(|r| *r != network.local),
            ) else {
                continue;
            };
            match key {
                OverlayKey::Mac { mac, ip, .. } => {
                    let (is_static, sequence) = route.mobility();
                    let place = Place {
                        router,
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
                    out.routers.extend(flood_to(route, *origin));
                }
                _ => {}
            }
        }
        for (ip, mac, router) in ips {
            // One that has moved may still be known at its old place.
            if out.macs.get(&mac).is_some_and(|p| p.router == router) {
                out.ips.insert(ip, mac);
            }
        }
        out
    }
}

/// Where packets for everybody go, if the router wants them like this
fn flood_to(route: &OverlayRoute, origin: IpAddr) -> Option<IpAddr> {
    let Some(tunnel) = route.attribute(PMSI_TUNNEL) else {
        return Some(route.next_hop().unwrap_or(origin));
    };
    let [_, INGRESS_REPLICATION, _, _, _, to @ ..] = tunnel else {
        return None;
    };
    let v4 = <[u8; 4]>::try_from(to).map(IpAddr::from);
    v4.or_else(|_| <[u8; 16]>::try_from(to).map(IpAddr::from))
        .ok()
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
            {
                here.insert(Mac(entry.mac), is_static);
            }
        }
        let mut suspects = Vec::new();
        let mut hosts = std::mem::take(&mut self.hosts);
        for (mac, is_static) in &here {
            let host = hosts.entry(*mac).or_default();
            host.is_static = *is_static;
            let Some(place) = remote.macs.get(mac) else {
                host.is_here = true;
                continue;
            };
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
        vni: u32,
        vrf: Option<&VrfGateway>,
        own: Option<Vec<IpAddr>>,
    ) -> Vec<(OverlayKey, OverlayRoute)> {
        let rd = self.rd;
        let mut base: Vec<u64> = self.export_targets.iter().copied().collect();
        base.push(VXLAN);
        let mut out = Vec::new();
        let mut add = |mac: Mac, ip: Option<IpAddr>, more: &[u64]| {
            let mut communities = base.clone();
            communities.extend(more);
            let mut labels = vec![vni];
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
            add(*mac, None, more);
            for ip in &host.ips {
                add(*mac, Some(*ip), more);
            }
        }
        if let (Some(ips), Some((_, Some(mac)))) = (own, self.gateway) {
            for ip in ips {
                add(Mac(mac), Some(ip), &[DEFAULT_GATEWAY]);
            }
        }

        let key = OverlayKey::Multicast {
            rd,
            tag: 0,
            router: self.local,
        };
        let mut route = OverlayRoute::own(protocol, self.local, &base, OverlayInfo::default());
        let [_, a, b, c] = vni.to_be_bytes();
        let mut tunnel = vec![0, INGRESS_REPLICATION, a, b, c];
        match self.local {
            IpAddr::V4(ip) => tunnel.extend(ip.octets()),
            IpAddr::V6(ip) => tunnel.extend(ip.octets()),
        }
        route.attributes.push((PMSI_TUNNEL, tunnel));
        out.push((key, route));
        out
    }

    /// What the kernel needs to know about hosts elsewhere
    pub fn entries(
        &self,
        remote: &Remote,
        eth: &Ethernet,
        fdb: &mut BTreeSet<FdbEntry>,
        neighbors: &mut BTreeSet<NeighborEntry>,
    ) {
        let is_here = |mac: &Mac| self.hosts.get(mac).is_some_and(|h| h.is_here);
        let is_own = |mac: [u8; 6]| self.gateway.is_some_and(|g| g.1 == Some(mac));
        for (mac, place) in &remote.macs {
            if !is_here(mac) && !is_own(mac.0) {
                fdb.insert(FdbEntry {
                    port: self.port,
                    mac: mac.0,
                    vlan: self.vlan,
                    remote: Some(place.router),
                    kind: EntryKind::Foreign,
                });
            }
        }
        fdb.extend(remote.routers.iter().map(|router| FdbEntry {
            port: self.port,
            mac: FdbEntry::EVERYBODY,
            vlan: None,
            remote: Some(*router),
            kind: EntryKind::Foreign,
        }));
        let Some((link, _)) = self.gateway else {
            return;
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
    }
}
