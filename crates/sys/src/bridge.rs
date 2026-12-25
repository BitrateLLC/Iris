//! Ethernet networks inside this router: bridges, the VXLAN devices in them, and who is behind
//! which port.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::{KernelBackend, SysError};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LinkKind {
    Bridge,
    Vxlan {
        vni: u32,
        local: Option<IpAddr>,
        /// It finds out by itself who is where, by looking at packets.
        learns: bool,
    },
    /// Packets of a VLAN on another interface
    Vlan {
        parent: u32,
        id: u16,
    },
    #[default]
    Other,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EthernetLink {
    pub index: u32,
    pub name: String,
    pub up: bool,
    pub mac: Option<[u8; 6]>,
    /// The bridge or VRF that it belongs to
    pub controller: Option<u32>,
    pub kind: LinkKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EntryKind {
    /// An address of this router itself
    Own,
    /// Seen in packets
    Learned,
    /// Set by the administrator
    Static,
    /// Set by a routing daemon
    Foreign,
}

/// Where a MAC address is
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct FdbEntry {
    pub port: u32,
    pub mac: [u8; 6],
    pub vlan: Option<u16>,
    /// The other router, if the port is a VXLAN device
    pub remote: Option<IpAddr>,
    pub kind: EntryKind,
}

impl FdbEntry {
    /// Who gets packets for everybody, once for each router
    pub const EVERYBODY: [u8; 6] = [0; 6];
    /// A `vlan` for something that only the VXLAN device knows about
    pub const NOT_IN_BRIDGE: Option<u16> = Some(0);
}

/// The MAC address for an IP address
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct NeighborEntry {
    pub link: u32,
    pub ip: IpAddr,
    pub mac: [u8; 6],
    pub is_foreign: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ethernet {
    pub links: Vec<EthernetLink>,
    pub fdb: Vec<FdbEntry>,
    pub neighbors: Vec<NeighborEntry>,
}

impl Ethernet {
    pub fn link(&self, index: u32) -> Option<&EthernetLink> {
        self.links.iter().find(|l| l.index == index)
    }

    pub fn link_named(&self, name: &str) -> Option<&EthernetLink> {
        self.links.iter().find(|l| l.name == name)
    }
}

/// How long what is left of an earlier run may stay until it has been learned again
const LEFTOVERS: Duration = Duration::from_secs(60);

/// What a protocol has put into the kernel about hosts and routers elsewhere
pub struct Entries {
    pub fdb: BTreeSet<FdbEntry>,
    pub neighbors: BTreeSet<NeighborEntry>,
    started: Instant,
}

impl Default for Entries {
    fn default() -> Self {
        Self {
            fdb: BTreeSet::new(),
            neighbors: BTreeSet::new(),
            started: Instant::now(),
        }
    }
}

/// What routing daemons have put there. What a bridge knows about a VXLAN device and what that
/// device knows are two entries in the kernel, but one here.
fn foreign(eth: &Ethernet) -> BTreeSet<FdbEntry> {
    let all = || eth.fdb.iter().filter(|e| e.kind == EntryKind::Foreign);
    // A bridge that knows VLANs adds what is for none of them to all of them too.
    let mut in_bridge = BTreeMap::new();
    for e in all().filter(|e| e.remote.is_none()) {
        let vlan = in_bridge.entry((e.port, e.mac)).or_insert(e.vlan);
        *vlan = vlan.and(e.vlan);
    }
    let to_others = all().filter(|e| e.remote.is_some());
    let combined = to_others.map(|e| {
        let vlan = match in_bridge.get(&(e.port, e.mac)) {
            Some(vlan) => *vlan,
            None if e.mac == FdbEntry::EVERYBODY || e.vlan.is_some() => e.vlan,
            // The bridge has forgotten it, or it is somewhere else now.
            None => FdbEntry::NOT_IN_BRIDGE,
        };
        FdbEntry { vlan, ..e.clone() }
    });
    combined.collect()
}

impl Entries {
    /// Makes these the only ones on the given VXLAN devices and for IP addresses on the given
    /// links. Does the rest even if something fails.
    pub async fn set(
        &mut self,
        kernel: &dyn KernelBackend,
        eth: &Ethernet,
        (ports, links): (&BTreeSet<u32>, &BTreeSet<u32>),
        fdb: BTreeSet<FdbEntry>,
        neighbors: BTreeSet<NeighborEntry>,
    ) -> Result<(), SysError> {
        let mut result = Ok(());
        let may_be_left = self.started.elapsed() < LEFTOVERS;
        let there = foreign(eth);
        let place = |e: &FdbEntry| (e.port, e.mac, e.remote);
        let before: BTreeSet<_> = self.fdb.iter().map(place).collect();
        for old in there.iter().filter(|e| !fdb.contains(e)) {
            // Another entry for the same address replaces it.
            let is_replaced = old.mac != FdbEntry::EVERYBODY
                && fdb.iter().any(|e| (e.port, e.mac) == (old.port, old.mac));
            let is_ours = before.contains(&place(old)) || !may_be_left && ports.contains(&old.port);
            if is_ours && !is_replaced {
                result = result.and(kernel.set_fdb(old, false).await);
            }
        }
        for new in fdb.iter().filter(|e| !there.contains(e)) {
            result = result.and(kernel.set_fdb(new, true).await);
        }

        let there = eth.neighbors.iter().filter(|n| n.is_foreign);
        let there: BTreeSet<&NeighborEntry> = there.collect();
        for old in there.iter().filter(|e| !neighbors.contains(e)) {
            let is_replaced = neighbors
                .iter()
                .any(|e| (e.link, e.ip) == (old.link, old.ip));
            let is_ours = self.neighbors.contains(old) || !may_be_left && links.contains(&old.link);
            if is_ours && !is_replaced {
                result = result.and(kernel.set_neighbor(old, false).await);
            }
        }
        for new in neighbors.iter().filter(|e| !there.contains(e)) {
            result = result.and(kernel.set_neighbor(new, true).await);
        }
        (self.fdb, self.neighbors) = (fdb, neighbors);
        result
    }

    /// Removes what this run has added.
    pub async fn clear(&mut self, kernel: &dyn KernelBackend) {
        self.started = Instant::now();
        let none = BTreeSet::new();
        if let Ok(eth) = kernel.ethernet().await {
            let all = (&none, &none);
            let _ = self
                .set(kernel, &eth, all, BTreeSet::new(), BTreeSet::new())
                .await;
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) mod netlink {
    use futures::{StreamExt, TryStreamExt};
    use netlink_packet_core::{
        NLM_F_ACK, NLM_F_APPEND, NLM_F_CREATE, NLM_F_REPLACE, NLM_F_REQUEST, NetlinkMessage,
        NetlinkPayload,
    };
    use netlink_packet_route::link::{InfoData, InfoKind, InfoVlan, InfoVxlan, LinkMessage};
    use netlink_packet_route::link::{LinkAttribute, LinkFlag, LinkInfo};
    use netlink_packet_route::neighbour::{
        NeighbourAddress, NeighbourAttribute, NeighbourFlag, NeighbourMessage, NeighbourState,
    };
    use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
    use rtnetlink::Handle;

    use super::*;

    fn failed(e: &rtnetlink::Error) -> SysError {
        SysError::Netlink(e.to_string())
    }

    fn address(bytes: &[u8]) -> Option<IpAddr> {
        let v4 = <[u8; 4]>::try_from(bytes).map(IpAddr::from);
        v4.or_else(|_| <[u8; 16]>::try_from(bytes).map(IpAddr::from))
            .ok()
    }

    fn vxlan(data: &[InfoVxlan]) -> LinkKind {
        let (mut vni, mut local, mut learns) = (0, None, false);
        for info in data {
            match info {
                InfoVxlan::Id(id) => vni = *id,
                InfoVxlan::Local(ip) | InfoVxlan::Local6(ip) => local = address(ip),
                InfoVxlan::Learning(on) => learns = *on,
                _ => {}
            }
        }
        LinkKind::Vxlan { vni, local, learns }
    }

    fn link(msg: LinkMessage) -> EthernetLink {
        let mut link = EthernetLink {
            index: msg.header.index,
            up: msg.header.flags.contains(&LinkFlag::Up),
            ..EthernetLink::default()
        };
        let (mut parent, mut vlan) = (0, None);
        for attribute in msg.attributes {
            match attribute {
                LinkAttribute::IfName(name) => link.name = name,
                LinkAttribute::Address(mac) => link.mac = mac.try_into().ok(),
                LinkAttribute::Controller(index) => link.controller = Some(index),
                LinkAttribute::Link(index) => parent = index,
                LinkAttribute::LinkInfo(info) => {
                    for i in info {
                        match i {
                            LinkInfo::Kind(InfoKind::Bridge) => link.kind = LinkKind::Bridge,
                            LinkInfo::Data(InfoData::Vxlan(data)) => link.kind = vxlan(&data),
                            LinkInfo::Data(InfoData::Vlan(data)) => {
                                vlan = data.iter().find_map(|v| match v {
                                    InfoVlan::Id(id) => Some(*id),
                                    _ => None,
                                });
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(id) = vlan {
            link.kind = LinkKind::Vlan { parent, id };
        }
        link
    }

    /// What is in one entry of either kind
    #[derive(Default)]
    struct Parts {
        mac: Option<[u8; 6]>,
        ip: Option<IpAddr>,
        vlan: Option<u16>,
    }

    fn parts(msg: &NeighbourMessage) -> Parts {
        let mut parts = Parts::default();
        for attribute in &msg.attributes {
            match attribute {
                NeighbourAttribute::LinkLocalAddress(mac) => {
                    parts.mac = mac.as_slice().try_into().ok();
                }
                NeighbourAttribute::Destination(ip) => {
                    parts.ip = match ip {
                        NeighbourAddress::Inet(ip) => Some((*ip).into()),
                        NeighbourAddress::Inet6(ip) => Some((*ip).into()),
                        NeighbourAddress::Other(bytes) => address(bytes),
                        _ => None,
                    };
                }
                NeighbourAttribute::Vlan(id) => parts.vlan = Some(*id),
                _ => {}
            }
        }
        parts
    }

    async fn dump(
        handle: &Handle,
        family: AddressFamily,
    ) -> Result<Vec<NeighbourMessage>, SysError> {
        let mut request = handle.neighbours().get();
        request.message_mut().header.family = family;
        request
            .execute()
            .try_collect()
            .await
            .map_err(|e| failed(&e))
    }

    pub async fn read(handle: &Handle) -> Result<Ethernet, SysError> {
        let links: Vec<LinkMessage> = handle
            .link()
            .get()
            .execute()
            .try_collect()
            .await
            .map_err(|e| failed(&e))?;
        let mut all = Ethernet {
            links: links.into_iter().map(link).collect(),
            ..Ethernet::default()
        };
        for msg in dump(handle, AddressFamily::Bridge).await? {
            let Parts {
                mac: Some(mac),
                ip,
                vlan,
            } = parts(&msg)
            else {
                continue;
            };
            let kind = if msg.header.flags.contains(&NeighbourFlag::ExtLearned) {
                EntryKind::Foreign
            } else {
                match msg.header.state {
                    NeighbourState::Permanent if ip.is_none() => EntryKind::Own,
                    NeighbourState::Permanent | NeighbourState::Noarp => EntryKind::Static,
                    _ => EntryKind::Learned,
                }
            };
            all.fdb.push(FdbEntry {
                port: msg.header.ifindex,
                mac,
                vlan,
                remote: ip,
                kind,
            });
        }
        for family in [AddressFamily::Inet, AddressFamily::Inet6] {
            for msg in dump(handle, family).await? {
                let is_lost = [NeighbourState::Incomplete, NeighbourState::Failed];
                if let (
                    false,
                    Parts {
                        mac: Some(mac),
                        ip: Some(ip),
                        ..
                    },
                ) = (is_lost.contains(&msg.header.state), parts(&msg))
                {
                    all.neighbors.push(NeighborEntry {
                        link: msg.header.ifindex,
                        ip,
                        mac,
                        is_foreign: msg.header.flags.contains(&NeighbourFlag::ExtLearned),
                    });
                }
            }
        }
        Ok(all)
    }

    /// Adds or deletes something. It is no problem if it is already gone.
    pub(crate) async fn send(
        handle: &Handle,
        msg: NeighbourMessage,
        is_there: bool,
        flags: u16,
    ) -> Result<(), SysError> {
        let msg = if is_there {
            RouteNetlinkMessage::NewNeighbour(msg)
        } else {
            RouteNetlinkMessage::DelNeighbour(msg)
        };
        let mut msg = NetlinkMessage::from(msg);
        msg.header.flags = NLM_F_REQUEST | NLM_F_ACK | flags;
        let mut handle = handle.clone();
        let mut answers = handle.request(msg).map_err(|e| failed(&e))?;
        while let Some(answer) = answers.next().await {
            if let NetlinkPayload::Error(e) = answer.payload
                && let Some(code) = e.code
            {
                // ENOENT, ENODEV
                if !is_there && [-2, -19].contains(&code.get()) {
                    return Ok(());
                }
                return Err(SysError::Netlink(e.to_string()));
            }
        }
        Ok(())
    }

    fn octets(ip: IpAddr) -> Vec<u8> {
        match ip {
            IpAddr::V4(ip) => ip.octets().into(),
            IpAddr::V6(ip) => ip.octets().into(),
        }
    }

    pub async fn set_fdb(handle: &Handle, e: &FdbEntry, is_there: bool) -> Result<(), SysError> {
        let is_for_all = e.mac == FdbEntry::EVERYBODY;
        let mut base = NeighbourMessage::default();
        base.header.family = AddressFamily::Bridge;
        base.header.ifindex = e.port;
        base.header.state = if is_for_all {
            NeighbourState::Permanent
        } else {
            NeighbourState::Reachable
        };
        base.attributes
            .push(NeighbourAttribute::LinkLocalAddress(e.mac.into()));

        // Which port of the bridge it is behind
        if !is_for_all && e.vlan != FdbEntry::NOT_IN_BRIDGE {
            let mut msg = base.clone();
            msg.header.flags = vec![NeighbourFlag::ExtLearned, NeighbourFlag::Controller];
            msg.attributes.extend(e.vlan.map(NeighbourAttribute::Vlan));
            send(handle, msg, is_there, NLM_F_CREATE | NLM_F_REPLACE).await?;
        }
        // Which router the VXLAN device sends it to
        if let Some(remote) = e.remote {
            let mut msg = base;
            msg.header.flags = vec![NeighbourFlag::ExtLearned, NeighbourFlag::Own];
            let to = NeighbourAddress::Other(octets(remote));
            msg.attributes.push(NeighbourAttribute::Destination(to));
            let how = if is_for_all {
                NLM_F_APPEND
            } else {
                NLM_F_REPLACE
            };
            send(handle, msg, is_there, NLM_F_CREATE | how).await?;
        }
        Ok(())
    }

    pub async fn set_neighbor(
        handle: &Handle,
        e: &NeighborEntry,
        is_there: bool,
    ) -> Result<(), SysError> {
        let mut msg = NeighbourMessage::default();
        msg.header.ifindex = e.link;
        msg.header.state = NeighbourState::Noarp;
        msg.header.flags = vec![NeighbourFlag::ExtLearned];
        let ip = match e.ip {
            IpAddr::V4(ip) => {
                msg.header.family = AddressFamily::Inet;
                NeighbourAddress::Inet(ip)
            }
            IpAddr::V6(ip) => {
                msg.header.family = AddressFamily::Inet6;
                NeighbourAddress::Inet6(ip)
            }
        };
        msg.attributes.push(NeighbourAttribute::Destination(ip));
        msg.attributes
            .push(NeighbourAttribute::LinkLocalAddress(e.mac.into()));
        send(handle, msg, is_there, NLM_F_CREATE | NLM_F_REPLACE).await
    }
}
