//! Ethernet networks inside this router: bridges, the VXLAN devices in them, and who is behind
//! which port.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use iris_types::Stream;

use crate::{KernelBackend, SysError};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LinkKind {
    Bridge,
    Vxlan {
        vni: u32,
        local: Option<IpAddr>,
        /// Of UDP
        port: u16,
        /// It finds out by itself who is where, by looking at packets.
        learns: bool,
    },
    /// Packets of a VLAN on another interface
    Vlan {
        parent: u32,
        id: u16,
    },
    /// One end of a cable inside of this router
    Veth {
        peer: u32,
    },
    #[default]
    Other,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EthernetLink {
    pub index: u32,
    pub name: String,
    pub up: bool,
    /// There is something at the other end.
    pub has_carrier: bool,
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
    /// More routers that it can be reached through, in order. Each packet goes to one of them.
    pub others: Vec<IpAddr>,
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

/// Somebody behind a port wants packets for many receivers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Membership {
    pub bridge: u32,
    pub port: u32,
    pub vlan: Option<u16>,
    pub stream: Stream,
    /// Only from some sources. There are entries for these.
    pub has_sources: bool,
    /// When the bridge forgets it if nobody says that they still want it
    pub ends_in: Duration,
}

/// Packets for many receivers that a bridge or a VXLAN device sends somewhere
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct MdbEntry {
    pub link: u32,
    /// Of the bridge. For a VXLAN device it is that itself.
    pub port: u32,
    pub vlan: Option<u16>,
    pub stream: Stream,
    pub remote: Option<IpAddr>,
}

/// Frames that a bridge does not forward although it would by itself
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BridgeFilter {
    /// Packets of these routers to this port of UDP get a mark.
    pub marks: BTreeMap<(IpAddr, u16), u32>,
    /// From one port to another: all frames, or only those for many receivers
    pub blocked: BTreeSet<(u32, u32, bool)>,
    /// Frames for many receivers that have the mark do not leave through the port.
    pub marked: BTreeSet<(u32, u32)>,
}

/// How Ethernet frames get to another router
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelWay {
    pub interface: u32,
    pub source: [u8; 6],
    pub gateway: [u8; 6],
    /// From the top of the stack on
    pub labels: Vec<u32>,
}

/// A network over MPLS. It has one end of a cable in its bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelPort {
    pub port: u32,
    /// The other end of the cable, where frames from other routers are put in
    pub peer: u32,
    /// Of the frames for this router
    pub label: u32,
    pub hosts: BTreeMap<[u8; 6], LabelWay>,
    pub everybody: Vec<LabelWay>,
    /// Like `everybody`, for frames that have come in through this port
    pub from_port: BTreeMap<String, Vec<LabelWay>>,
    /// A label below that of the network says where a frame has come from. It gets this mark.
    pub marks: BTreeMap<u32, u32>,
}

/// All networks over MPLS
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LabelPorts {
    pub ports: Vec<LabelPort>,
    /// Where packets with labels come in
    pub uplinks: BTreeSet<u32>,
}

impl LabelPorts {
    pub fn links(&self) -> BTreeSet<u32> {
        let ports = self.ports.iter().map(|p| p.port);
        ports.chain(self.uplinks.iter().copied()).collect()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ethernet {
    pub links: Vec<EthernetLink>,
    pub fdb: Vec<FdbEntry>,
    pub neighbors: Vec<NeighborEntry>,
    /// What has been learned from the members themselves
    pub memberships: Vec<Membership>,
    /// What Iris has set
    pub multicast: BTreeSet<MdbEntry>,
    /// Ports with a router for many receivers behind them, with their bridges
    pub router_ports: Vec<(u32, u32)>,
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
    let is_vxlan = |port| {
        let link = eth.link(port);
        link.is_none_or(|l| matches!(l.kind, LinkKind::Vxlan { .. }))
    };
    let local: Vec<_> = in_bridge
        .iter()
        .filter(|((port, _), _)| !is_vxlan(*port))
        .map(|((port, mac), vlan)| FdbEntry {
            port: *port,
            mac: *mac,
            vlan: *vlan,
            remote: None,
            others: Vec::new(),
            kind: EntryKind::Foreign,
        })
        .collect();
    let combined = to_others.map(|e| {
        let vlan = match in_bridge.get(&(e.port, e.mac)) {
            Some(vlan) => *vlan,
            None if e.mac == FdbEntry::EVERYBODY || e.vlan.is_some() => e.vlan,
            // The bridge has forgotten it, or it is somewhere else now.
            None => FdbEntry::NOT_IN_BRIDGE,
        };
        FdbEntry { vlan, ..e.clone() }
    });
    combined.chain(local).collect()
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
        let had_groups = self.fdb.iter().chain(&there).any(|e| !e.others.is_empty());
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
            // The kernel says yes, but does nothing, if one router comes after several.
            let is_same = |e: &&FdbEntry| (e.port, e.mac) == (new.port, new.mac);
            if let Some(old) = there.iter().find(is_same)
                && !old.others.is_empty()
                && new.others.is_empty()
            {
                result = result.and(kernel.set_fdb(old, false).await);
            }
            result = result.and(kernel.set_fdb(new, true).await);
        }

        if had_groups && fdb != self.fdb {
            result = result.and(kernel.forget_router_groups().await);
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
        DefaultNla, NLM_F_ACK, NLM_F_APPEND, NLM_F_CREATE, NLM_F_REPLACE, NLM_F_REQUEST,
        NetlinkMessage, NetlinkPayload, Nla,
    };
    use netlink_packet_route::link::{InfoData, InfoKind, InfoVlan, InfoVxlan, LinkMessage};
    use netlink_packet_route::link::{LinkAttribute, LinkFlags, LinkInfo};
    use netlink_packet_route::neighbour::{
        NeighbourAddress, NeighbourAttribute, NeighbourFlags, NeighbourMessage, NeighbourState,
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
        let (mut vni, mut local, mut learns, mut port) = (0, None, false, 4789);
        for info in data {
            match info {
                InfoVxlan::Id(id) => vni = *id,
                InfoVxlan::Local(ip) => local = Some((*ip).into()),
                InfoVxlan::Local6(ip) => local = Some((*ip).into()),
                InfoVxlan::Learning(on) => learns = *on,
                InfoVxlan::Port(number) => port = *number,
                _ => {}
            }
        }
        LinkKind::Vxlan {
            vni,
            local,
            port,
            learns,
        }
    }

    fn link(msg: LinkMessage) -> EthernetLink {
        let mut link = EthernetLink {
            index: msg.header.index,
            up: msg.header.flags.contains(LinkFlags::Up),
            has_carrier: msg.header.flags.contains(LinkFlags::LowerUp),
            ..EthernetLink::default()
        };
        let (mut parent, mut vlan, mut is_veth, mut is_elsewhere) = (0, None, false, false);
        for attribute in msg.attributes {
            match attribute {
                LinkAttribute::IfName(name) => link.name = name,
                LinkAttribute::Address(mac) => link.mac = mac.try_into().ok(),
                LinkAttribute::Controller(index) => link.controller = Some(index),
                LinkAttribute::Link(index) => parent = index,
                LinkAttribute::LinkNetNsId(_) => is_elsewhere = true,
                LinkAttribute::LinkInfo(info) => {
                    for i in info {
                        match i {
                            LinkInfo::Kind(InfoKind::Bridge) => link.kind = LinkKind::Bridge,
                            LinkInfo::Kind(InfoKind::Veth) => is_veth = true,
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
        } else if is_veth && !is_elsewhere {
            link.kind = LinkKind::Veth { peer: parent };
        }
        link
    }

    /// What is in one entry of either kind
    #[derive(Default)]
    struct Parts {
        mac: Option<[u8; 6]>,
        ip: Option<IpAddr>,
        vlan: Option<u16>,
        group: Option<u32>,
    }

    /// `NDA_NH_ID`
    const GROUP: u16 = 13;

    fn parts(msg: &NeighbourMessage) -> Parts {
        let mut parts = Parts::default();
        for attribute in &msg.attributes {
            match attribute {
                NeighbourAttribute::LinkLayerAddress(mac) => {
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
                NeighbourAttribute::Other(other) if other.kind() == GROUP => {
                    let mut value = [0; 4];
                    if other.value_len() == value.len() {
                        other.emit_value(&mut value);
                        parts.group = Some(u32::from_ne_bytes(value));
                    }
                }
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
        // There may be no bridges, or the kernel may not have this.
        let found = tokio::task::spawn_blocking(crate::rtnl::multicast).await;
        if let Ok(Ok(found)) = found {
            all.memberships = found.memberships;
            all.multicast = found.ours;
            all.router_ports = found.router_ports;
        }
        let mut groups = None;
        for msg in dump(handle, AddressFamily::Bridge).await? {
            let Parts {
                mac: Some(mac),
                mut ip,
                vlan,
                group,
            } = parts(&msg)
            else {
                continue;
            };
            let mut others = Vec::new();
            if let Some(group) = group {
                if groups.is_none() {
                    let read = tokio::task::spawn_blocking(crate::rtnl::router_groups).await;
                    groups = Some(read.ok().and_then(Result::ok).unwrap_or_default());
                }
                let members = groups.iter().find_map(|g| g.get(&group));
                let mut members = members.into_iter().flatten().copied();
                ip = members.next();
                others = members.collect();
            }
            let kind = if msg.header.flags.contains(NeighbourFlags::ExtLearned) {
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
                others,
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
                        is_foreign: msg.header.flags.contains(NeighbourFlags::ExtLearned),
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
            .push(NeighbourAttribute::LinkLayerAddress(e.mac.into()));

        // Which port of the bridge it is behind
        if !is_for_all && e.vlan != FdbEntry::NOT_IN_BRIDGE {
            let mut msg = base.clone();
            msg.header.flags = NeighbourFlags::ExtLearned | NeighbourFlags::Controller;
            msg.attributes.extend(e.vlan.map(NeighbourAttribute::Vlan));
            send(handle, msg, is_there, NLM_F_CREATE | NLM_F_REPLACE).await?;
        }
        // Which router the VXLAN device sends it to
        if let Some(remote) = e.remote {
            let mut msg = base;
            msg.header.flags = NeighbourFlags::ExtLearned | NeighbourFlags::Own;
            if !is_there && !is_for_all {
                // There is only one, whether it leads to one router or several.
                return send(handle, msg, false, 0).await;
            }
            let bare = msg.clone();
            if e.others.is_empty() {
                let to = NeighbourAddress::Other(octets(remote));
                msg.attributes.push(NeighbourAttribute::Destination(to));
            } else {
                let all = [remote]
                    .into_iter()
                    .chain(e.others.iter().copied())
                    .collect();
                let group = tokio::task::spawn_blocking(move || crate::rtnl::router_group(&all));
                let group = group.await.map_err(|e| SysError::Netlink(e.to_string()))?;
                let group = group.map_err(|e| SysError::Netlink(format!("next hops: {e}")))?;
                let value = group.to_ne_bytes().to_vec();
                let to = DefaultNla::new(GROUP, value);
                msg.attributes.push(NeighbourAttribute::Other(to));
            }
            if is_for_all {
                return send(handle, msg, is_there, NLM_F_CREATE | NLM_F_APPEND).await;
            }
            let how = NLM_F_CREATE | NLM_F_REPLACE;
            if send(handle, msg.clone(), true, how).await.is_err() {
                // One that leads to one router cannot become one for several, or the other way.
                send(handle, bare, false, 0).await?;
                send(handle, msg, true, how).await?;
            }
        }
        Ok(())
    }

    /// Removes groups of routers that no entry leads to.
    pub async fn forget_router_groups(handle: &Handle) -> Result<(), SysError> {
        let entries = dump(handle, AddressFamily::Bridge).await?;
        let used = entries.iter().filter_map(|msg| parts(msg).group).collect();
        let forget = move || crate::rtnl::forget_router_groups(&used);
        let done = tokio::task::spawn_blocking(forget).await;
        done.map_err(|e| SysError::Netlink(e.to_string()))?
            .map_err(|e| SysError::Netlink(format!("next hops: {e}")))
    }

    pub async fn set_neighbor(
        handle: &Handle,
        e: &NeighborEntry,
        is_there: bool,
    ) -> Result<(), SysError> {
        let mut msg = NeighbourMessage::default();
        msg.header.ifindex = e.link;
        msg.header.state = NeighbourState::Noarp;
        msg.header.flags = NeighbourFlags::ExtLearned;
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
            .push(NeighbourAttribute::LinkLayerAddress(e.mac.into()));
        send(handle, msg, is_there, NLM_F_CREATE | NLM_F_REPLACE).await
    }
}
