//! What the kernel has for Ethernet networks beyond single addresses: groups of routers, who
//! wants which multicast stream, and MPLS below Ethernet. These messages are few, so that each
//! caller has a socket of its own.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::IpAddr;
use std::time::Duration;

use iris_types::Stream;
use netlink_sys::{Socket, SocketAddr};

use crate::bridge::{LabelPort, LabelPorts, LabelWay, MdbEntry, Membership};

const NETLINK_ROUTE: isize = 0;
const HEADER: usize = 16;
const ERROR: u16 = 2;
const DONE: u16 = 3;
const REQUEST: u16 = 1;
const ACK: u16 = 4;
const DUMP: u16 = 0x300;
const EXCLUSIVE: u16 = 0x200;
const CREATE: u16 = 0x400;
const NESTED: u16 = 0x8000;

const SET_LINK: u16 = 19;
const NEW_MDB: u16 = 84;
const DELETE_MDB: u16 = 85;
const GET_MDB: u16 = 86;
const NEW_NEXT_HOP: u16 = 104;
const DELETE_NEXT_HOP: u16 = 105;
const GET_NEXT_HOP: u16 = 106;
const NEW_QDISC: u16 = 36;
const NEW_FILTER: u16 = 44;
const DELETE_FILTER: u16 = 45;
const GET_FILTER: u16 = 46;

const GROUP_MDB: u32 = 26;

const AF_BRIDGE: u8 = 7;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
/// Iris
const PROTOCOL: u8 = 199;

/// Our next hops have numbers from here on.
const FIRST_ID: u32 = 0x4972_0000;
const LAST_ID: u32 = 0x4972_ffff;

/// Netlink attributes in the byte order of this machine
#[derive(Debug, Clone, Default)]
struct Attrs(Vec<u8>);

impl Attrs {
    fn bytes(mut self, kind: u16, value: &[u8]) -> Self {
        self.0.extend((value.len() as u16 + 4).to_ne_bytes());
        self.0.extend(kind.to_ne_bytes());
        self.0.extend(value);
        self.0.resize(self.0.len().next_multiple_of(4), 0);
        self
    }

    fn number(self, kind: u16, value: u32) -> Self {
        self.bytes(kind, &value.to_ne_bytes())
    }

    fn text(self, kind: u16, value: &str) -> Self {
        self.bytes(kind, &[value.as_bytes(), &[0]].concat())
    }

    fn nested(self, kind: u16, inner: &Self) -> Self {
        self.bytes(kind | NESTED, &inner.0)
    }
}

/// The attributes in a message, by kind
fn attributes(mut data: &[u8]) -> Vec<(u16, &[u8])> {
    let mut all = Vec::new();
    while let Some(&[a, b, c, d]) = data.first_chunk() {
        let (len, kind) = (u16::from_ne_bytes([a, b]), u16::from_ne_bytes([c, d]));
        let len = usize::from(len);
        let Some(value) = data.get(4..len) else {
            break;
        };
        all.push((kind & 0x3fff, value));
        data = data.get(len.next_multiple_of(4)..).unwrap_or_default();
    }
    all
}

fn find<'a>(all: &[(u16, &'a [u8])], kind: u16) -> Option<&'a [u8]> {
    all.iter()
        .find(|(k, _)| *k == kind)
        .map(|(_, value)| *value)
}

fn word(data: &[u8]) -> Option<u32> {
    data.first_chunk().map(|b| u32::from_ne_bytes(*b))
}

fn octets(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(ip) => ip.octets().into(),
        IpAddr::V6(ip) => ip.octets().into(),
    }
}

fn address(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => <[u8; 4]>::try_from(bytes).ok().map(IpAddr::from),
        16 => <[u8; 16]>::try_from(bytes).ok().map(IpAddr::from),
        _ => None,
    }
}

struct Rtnl(Socket);

impl Rtnl {
    fn open() -> io::Result<Self> {
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        socket.bind_auto()?;
        socket.connect(&SocketAddr::new(0, 0))?;
        let timeout = Duration::from_secs(5);
        socket2::SockRef::from(&socket).set_read_timeout(Some(timeout))?;
        Ok(Self(socket))
    }

    /// Sends a message and returns the bodies of the answers.
    fn request(
        &self,
        kind: u16,
        flags: u16,
        header: &[u8],
        attrs: &Attrs,
    ) -> io::Result<Vec<Vec<u8>>> {
        let len = HEADER + header.len() + attrs.0.len();
        let mut message = (len as u32).to_ne_bytes().to_vec();
        message.extend(kind.to_ne_bytes());
        message.extend((REQUEST | flags).to_ne_bytes());
        message.extend([0; 8]);
        message.extend(header);
        message.extend(&attrs.0);
        self.0.send(&message, 0)?;
        let mut answers = Vec::new();
        loop {
            let (data, _) = self.0.recv_from_full()?;
            let mut rest = &data[..];
            while let Some(header) = rest.first_chunk::<HEADER>() {
                let len = word(header).unwrap_or(0) as usize;
                let kind = u16::from_ne_bytes([header[4], header[5]]);
                let body = rest.get(HEADER..len).unwrap_or_default();
                match kind {
                    DONE => return Ok(answers),
                    ERROR => {
                        let code = word(body).unwrap_or(0) as i32;
                        return match code {
                            0 => Ok(answers),
                            _ => Err(io::Error::from_raw_os_error(-code)),
                        };
                    }
                    _ => answers.push(body.to_vec()),
                }
                rest = rest
                    .get(len.next_multiple_of(4).max(HEADER)..)
                    .unwrap_or_default();
            }
        }
    }

    fn change(&self, kind: u16, flags: u16, header: &[u8], attrs: &Attrs) -> io::Result<()> {
        self.request(kind, flags | ACK, header, attrs).map(drop)
    }

    /// Like [`Self::change`], but it is fine if there is nothing to delete.
    fn delete(&self, kind: u16, header: &[u8], attrs: &Attrs) -> io::Result<()> {
        match self.change(kind, 0, header, attrs) {
            // ENOENT, ENODEV, EINVAL (no such chain or qdisc)
            Err(e) if [Some(2), Some(19), Some(22)].contains(&e.raw_os_error()) => Ok(()),
            result => result,
        }
    }
}

/// `struct nhmsg`
fn next_hop_header(family: u8) -> [u8; 8] {
    [family, 0, PROTOCOL, 0, 0, 0, 0, 0]
}

/// Our next hops: single routers, and groups of them
#[derive(Debug, Default)]
struct NextHops {
    routers: BTreeMap<u32, IpAddr>,
    groups: BTreeMap<u32, BTreeSet<u32>>,
}

impl NextHops {
    fn read(rtnl: &Rtnl) -> io::Result<Self> {
        let mut found = Self::default();
        for body in rtnl.request(GET_NEXT_HOP, DUMP, &[0; 8], &Attrs::default())? {
            let Some((header, rest)) = body.split_first_chunk::<8>() else {
                continue;
            };
            let all = attributes(rest);
            let id = find(&all, 1).and_then(word).unwrap_or(0);
            if header[2] != PROTOCOL || !(FIRST_ID..=LAST_ID).contains(&id) {
                continue;
            }
            if let Some(ip) = find(&all, 6).and_then(address) {
                found.routers.insert(id, ip);
            } else if let Some(members) = find(&all, 2) {
                let members = members.chunks(8).filter_map(word).collect();
                found.groups.insert(id, members);
            }
        }
        Ok(found)
    }

    fn members(&self, group: u32) -> Option<BTreeSet<IpAddr>> {
        let members = self.groups.get(&group)?.iter();
        members.map(|id| self.routers.get(id).copied()).collect()
    }

    fn free_id(&self) -> io::Result<u32> {
        let is_free = |id: &u32| !self.routers.contains_key(id) && !self.groups.contains_key(id);
        let id = (FIRST_ID..=LAST_ID).find(is_free);
        id.ok_or_else(|| io::ErrorKind::StorageFull.into())
    }
}

/// The groups of routers that Iris has made, by number
pub fn router_groups() -> io::Result<BTreeMap<u32, BTreeSet<IpAddr>>> {
    let all = NextHops::read(&Rtnl::open()?)?;
    let groups = all.groups.keys();
    Ok(groups
        .filter_map(|g| Some((*g, all.members(*g)?)))
        .collect())
}

/// The number of the group with these routers, which is made if there is none.
pub fn router_group(routers: &BTreeSet<IpAddr>) -> io::Result<u32> {
    let rtnl = Rtnl::open()?;
    let mut all = NextHops::read(&rtnl)?;
    let known = all.groups.keys().copied();
    let mut known = known.filter(|id| all.members(*id).as_ref() == Some(routers));
    if let Some(id) = known.next() {
        return Ok(id);
    }
    let fdb = |id: u32| Attrs::default().number(1, id).bytes(11, &[]);
    let mut members = Vec::new();
    for router in routers {
        let known = all.routers.iter().find(|(_, ip)| *ip == router);
        let id = match known {
            Some((id, _)) => *id,
            None => {
                let id = all.free_id()?;
                let header = next_hop_header(if router.is_ipv4() { AF_INET } else { AF_INET6 });
                let attrs = fdb(id).bytes(6, &octets(*router));
                rtnl.change(NEW_NEXT_HOP, CREATE | EXCLUSIVE, &header, &attrs)?;
                all.routers.insert(id, *router);
                id
            }
        };
        members.extend(id.to_ne_bytes());
        members.extend([0; 4]);
    }
    let id = all.free_id()?;
    let attrs = fdb(id).bytes(2, &members);
    rtnl.change(
        NEW_NEXT_HOP,
        CREATE | EXCLUSIVE,
        &next_hop_header(0),
        &attrs,
    )?;
    Ok(id)
}

/// Removes the groups that are not `used`, and routers that are in none.
pub fn forget_router_groups(used: &BTreeSet<u32>) -> io::Result<()> {
    let rtnl = Rtnl::open()?;
    let all = NextHops::read(&rtnl)?;
    let delete = |id: u32| {
        let attrs = Attrs::default().number(1, id);
        rtnl.change(DELETE_NEXT_HOP, 0, &[0; 8], &attrs)
    };
    let mut members = BTreeSet::<u32>::new();
    for (id, routers) in &all.groups {
        if used.contains(id) {
            members.extend(routers);
        } else {
            delete(*id)?;
        }
    }
    for id in all.routers.keys().filter(|id| !members.contains(id)) {
        delete(*id)?;
    }
    Ok(())
}

/// `struct br_mdb_entry`
const MDB_ENTRY: usize = 28;
const FLAG_BLOCKED: u8 = 1 << 3;

fn link_header(link: u32) -> Vec<u8> {
    let mut header = vec![AF_BRIDGE, 0, 0, 0];
    header.extend(link.to_ne_bytes());
    header
}

/// Everything about multicast in bridges and VXLAN devices
#[derive(Debug, Default)]
pub struct Multicast {
    pub memberships: Vec<Membership>,
    /// What Iris has put there
    pub ours: BTreeSet<MdbEntry>,
    /// Ports of bridges behind which there is a multicast router
    pub router_ports: Vec<(u32, u32)>,
}

/// One entry, whose header is for `link`
fn read_entry(link: u32, info: &[u8]) -> Option<(Membership, Option<IpAddr>, u8)> {
    let (entry, rest) = info.split_first_chunk::<MDB_ENTRY>()?;
    let all = attributes(rest);
    let group = match u16::from_be_bytes([entry[24], entry[25]]) {
        0x0800 => address(&entry[8..12])?,
        0x86dd => address(&entry[8..24])?,
        _ => return None,
    };
    let flags = entry[5];
    let vlan = u16::from_ne_bytes([entry[6], entry[7]]);
    let membership = Membership {
        bridge: link,
        port: word(entry)?,
        vlan: Some(vlan).filter(|v| *v != 0),
        stream: Stream {
            source: find(&all, 4).and_then(address),
            group: Some(group),
        },
        // A filter that includes some, instead of excluding
        has_sources: find(&all, 3).is_some_and(|mode| mode.first() == Some(&1)),
        ends_in: Duration::from_millis(u64::from(find(&all, 1).and_then(word).unwrap_or(0)) * 10),
    };
    if flags & FLAG_BLOCKED != 0 {
        return None;
    }
    let protocol = find(&all, 5).and_then(|p| p.first()).copied();
    let remote = find(&all, 6).and_then(address);
    Some((membership, remote, protocol.unwrap_or(0)))
}

pub fn multicast() -> io::Result<Multicast> {
    let mut found = Multicast::default();
    for body in Rtnl::open()?.request(GET_MDB, DUMP, &link_header(0), &Attrs::default())? {
        let Some((header, rest)) = body.split_first_chunk::<8>() else {
            continue;
        };
        let link = word(&header[4..]).unwrap_or(0);
        for (kind, inner) in attributes(rest) {
            if kind == 2 {
                let ports = attributes(inner).into_iter().filter(|(k, _)| *k == 1);
                let ports = ports.filter_map(|(_, port)| Some((link, word(port)?)));
                found.router_ports.extend(ports);
                continue;
            }
            let groups = attributes(inner).into_iter();
            for (_, info) in groups.flat_map(|(_, entry)| attributes(entry)) {
                match read_entry(link, info) {
                    Some((m, remote, PROTOCOL)) => {
                        found.ours.insert(MdbEntry {
                            link,
                            port: m.port,
                            vlan: m.vlan,
                            stream: m.stream,
                            remote,
                        });
                    }
                    Some((membership, None, _)) => found.memberships.push(membership),
                    _ => {}
                }
            }
        }
    }
    Ok(found)
}

pub fn set_mdb(entry: &MdbEntry, is_there: bool) -> io::Result<()> {
    let Some(group) = entry.stream.group else {
        return Ok(());
    };
    let mut data = entry.port.to_ne_bytes().to_vec();
    // Permanent
    data.extend([1, 0]);
    data.extend(entry.vlan.unwrap_or(0).to_ne_bytes());
    data.extend(octets(group));
    data.resize(24, 0);
    data.extend(if group.is_ipv4() {
        [8, 0]
    } else {
        [0x86, 0xdd]
    });
    data.resize(MDB_ENTRY, 0);
    let mut more = Attrs::default();
    if let Some(source) = entry.stream.source {
        more = more.bytes(1, &octets(source));
    }
    if is_there {
        more = more.bytes(4, &[PROTOCOL]);
    }
    if let Some(remote) = entry.remote {
        more = more.bytes(5, &octets(remote));
    }
    let attrs = Attrs::default().bytes(1, &data).nested(2, &more);
    let header = link_header(entry.link);
    let rtnl = Rtnl::open()?;
    if !is_there {
        return rtnl.delete(DELETE_MDB, &header, &attrs);
    }
    match rtnl.change(NEW_MDB, CREATE, &header, &attrs) {
        // It is there already, like one that a host has asked for.
        Err(e) if e.raw_os_error() == Some(17) => Ok(()),
        result => result,
    }
}

/// Tells when somebody wants packets for many receivers, or no longer.
pub fn multicast_changes() -> io::Result<tokio::sync::mpsc::Receiver<()>> {
    let mut socket = Socket::new(NETLINK_ROUTE)?;
    socket.bind_auto()?;
    socket.add_membership(GROUP_MDB)?;
    socket.set_non_blocking(true)?;
    #[allow(deprecated)] // Its replacement needs a recent version of tokio.
    let socket = tokio::io::unix::AsyncFd::new(socket)?;
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    tokio::spawn(async move {
        loop {
            let mut ready = tokio::select! {
                () = tx.closed() => break,
                ready = socket.readable() => match ready {
                    Ok(ready) => ready,
                    Err(_) => break,
                },
            };
            // One that is lost because of too many is a change as well.
            if ready
                .try_io(|s| s.get_ref().recv_from_full().map(drop))
                .is_ok()
            {
                let _ = tx.try_send(());
            }
        }
    });
    Ok(rx)
}

/// Whether a port of a bridge gets all packets for many receivers. If nobody says it, the bridge
/// finds it out by itself.
pub fn set_router_port(port: u32, gets_all: Option<bool>) -> io::Result<()> {
    let mode = match gets_all {
        Some(false) => 0,
        None => 1,
        Some(true) => 2,
    };
    // `struct ifinfomsg`
    let mut header = vec![AF_BRIDGE, 0, 0, 0];
    header.extend(port.to_ne_bytes());
    header.extend([0; 8]);
    let attrs = Attrs::default().nested(12, &Attrs::default().bytes(25, &[mode]));
    Rtnl::open()?.delete(SET_LINK, &header, &attrs)
}

const CLSACT: u32 = 0xffff_fff1;
const INGRESS: u32 = 0xffff_fff2;
const EGRESS: u32 = 0xffff_fff3;
/// The filters of Iris have priorities from here on, which nobody else is likely to use.
const FIRST_PRIORITY: u16 = 0x4900;
const LAST_PRIORITY: u16 = 0x4fff;
const ANY_PROTOCOL: u16 = 3;
const MPLS: u16 = 0x8847;
/// Ethernet inside of something else, `ETH_P_TEB`
const ETHERNET: u16 = 0x6558;

/// What an action does afterwards: go on with the next filter, or with the next action, or end
const CONTINUE: i32 = -1;
const DROP: i32 = 2;
const PIPE: i32 = 3;
const STOLEN: i32 = 4;

/// `struct tcmsg`
fn tc_header(link: u32, parent: u32, handle: u32, priority: u16, protocol: u16) -> Vec<u8> {
    let mut header = vec![0; 4];
    header.extend(link.to_ne_bytes());
    header.extend(handle.to_ne_bytes());
    header.extend(parent.to_ne_bytes());
    header.extend((u32::from(priority) << 16 | u32::from(protocol.to_be())).to_ne_bytes());
    header
}

/// A list of actions, in order
#[derive(Default)]
struct Actions(Attrs, u16);

impl Actions {
    /// `parameters`: what comes after the five numbers that all actions have
    fn add(&mut self, name: &str, then: i32, parameters: &[u32], more: Attrs) {
        let mut general = vec![0; 8];
        general.extend(then.to_ne_bytes());
        general.extend([0; 8]);
        general.extend(parameters.iter().flat_map(|p| p.to_ne_bytes()));
        let options = Attrs::default().bytes(2, &general);
        let options = Attrs([options.0, more.0].concat());
        let action = Attrs::default().text(1, name).nested(2, &options);
        self.1 += 1;
        self.0 = std::mem::take(&mut self.0).nested(self.1, &action);
    }

    /// Puts the packet with its Ethernet header behind labels, and a new header before them.
    fn wrap(&mut self, way: &LabelWay) {
        for (i, label) in way.labels.iter().rev().enumerate() {
            let is_last = i == 0;
            let more = Attrs::default()
                .bytes(4, &MPLS.to_be_bytes())
                .number(5, *label)
                .bytes(7, &[64])
                .bytes(8, &[is_last.into()]);
            // The first one goes before the Ethernet header, the others before that one.
            let push = if is_last { 5 } else { 2 };
            self.add("mpls", PIPE, &[push], more);
        }
        let ends = Attrs::default().bytes(7, &way.gateway);
        self.add("vlan", PIPE, &[5], ends.bytes(8, &way.source));
    }

    fn unwrap(&mut self, labels: usize) {
        self.add("vlan", PIPE, &[4], Attrs::default());
        self.pop(labels);
    }

    fn pop(&mut self, labels: usize) {
        for left in (0..labels).rev() {
            let next = if left == 0 { ETHERNET } else { MPLS };
            let more = Attrs::default().bytes(4, &next.to_be_bytes());
            self.add("mpls", PIPE, &[1], more);
        }
    }

    /// `how`: 1 sends it out, 2 sends out a copy, 3 lets it come in.
    fn send(&mut self, how: u32, link: u32) {
        let then = if how == 2 { PIPE } else { STOLEN };
        self.add("mirred", then, &[how, link], Attrs::default());
    }
}

/// One filter. `keys` are those of the `flower` classifier.
struct Filter {
    link: u32,
    parent: u32,
    priority: u16,
    protocol: u16,
    keys: Attrs,
    actions: Actions,
}

fn has_mac(mac: [u8; 6], mask: [u8; 6]) -> Attrs {
    Attrs::default().bytes(4, &mac).bytes(5, &mask)
}

impl Filter {
    /// Whether it is for the same frames, so that only one of both can be there
    fn has_place_of(&self, other: &Self) -> bool {
        (self.link, self.parent, self.priority) == (other.link, other.parent, other.priority)
            && self.keys.0 == other.keys.0
    }
}

/// Labels from the top of the stack on
fn has_labels(labels: &[u32]) -> Attrs {
    let mut all = Attrs::default();
    for (i, label) in labels.iter().enumerate() {
        let is_last = i + 1 == labels.len();
        let one = Attrs::default()
            .bytes(1, &[i as u8 + 1])
            .bytes(3, &[is_last.into()])
            .number(5, *label);
        all = all.nested(1, &one);
    }
    Attrs::default().nested(99, &all)
}

/// The filters for a network, on its own device and on those where labeled packets come in
fn filters(port: &LabelPort, uplinks: &BTreeSet<u32>) -> Vec<Filter> {
    let mut all = Vec::new();
    let mut add = |link, priority: usize, keys, actions| {
        let (parent, protocol) = match link == port.port {
            true => (EGRESS, ANY_PROTOCOL),
            false => (INGRESS, MPLS),
        };
        let priority = u16::try_from(priority).unwrap_or(u16::MAX);
        let priority = FIRST_PRIORITY.saturating_add(priority).min(LAST_PRIORITY);
        all.push(Filter {
            link,
            parent,
            priority,
            protocol,
            keys,
            actions,
        });
    };
    for (mac, way) in &port.hosts {
        let mut actions = Actions::default();
        actions.wrap(way);
        actions.send(1, way.interface);
        add(port.port, 0, has_mac(*mac, [0xff; 6]), actions);
    }
    // One after the other makes a copy. Those for one port come first and end there.
    let mut priority = 1;
    let to_many = || has_mac([1, 0, 0, 0, 0, 0], [1, 0, 0, 0, 0, 0]);
    let from = |name: &String| Attrs([Attrs::default().text(2, name).0, to_many().0].concat());
    let some = port.from_port.iter().map(|(name, ways)| (Some(name), ways));
    for (name, ways) in some.chain([(None, &port.everybody)]) {
        // Frames for hosts that nobody knows go to everybody, too.
        let keys = || name.map_or_else(Attrs::default, from);
        for way in ways {
            let mut actions = Actions::default();
            actions.wrap(way);
            actions.send(2, way.interface);
            actions.unwrap(way.labels.len());
            actions.add("gact", CONTINUE, &[], Attrs::default());
            add(port.port, priority, keys(), actions);
            priority += 1;
        }
        let mut end = Actions::default();
        end.add("gact", DROP, &[], Attrs::default());
        add(port.port, priority, keys(), end);
        priority += 1;
    }
    for uplink in uplinks {
        let marks = port
            .marks
            .iter()
            .map(|(label, mark)| (Some(*label), Some(*mark)));
        for (segment, mark) in marks.chain([(None, None)]) {
            let labels: Vec<u32> = [port.label].into_iter().chain(segment).collect();
            let mut actions = Actions::default();
            actions.unwrap(labels.len());
            if let Some(mark) = mark {
                actions.add("skbedit", PIPE, &[], Attrs::default().number(5, mark));
            }
            actions.send(1, port.peer);
            // Filters that look at different things need different priorities.
            add(*uplink, labels.len(), has_labels(&labels), actions);
        }
    }
    all
}

/// What the kernel has for networks over MPLS
#[derive(Default)]
pub struct LabelFilters {
    /// With their numbers. No two of them have the same place.
    installed: Vec<(u32, Filter)>,
    links: BTreeSet<u32>,
}

impl LabelFilters {
    /// Makes these the only networks over MPLS. What stays the same is not touched, so that no
    /// packet is lost because of a change elsewhere.
    pub fn set(&mut self, all: &LabelPorts) -> io::Result<()> {
        let rtnl = Rtnl::open()?;
        let mut result = Ok(());
        let links = all.links();
        for link in links.difference(&self.links) {
            let mut header = tc_header(*link, CLSACT, 0xffff_0000, 0, 0);
            header[16..].fill(0);
            let attrs = Attrs::default().text(1, "clsact");
            match rtnl.change(NEW_QDISC, CREATE | EXCLUSIVE, &header, &attrs) {
                Err(e) if e.raw_os_error() == Some(17) => {}
                other => result = result.and(other),
            }
            // An earlier run may have left something.
            for parent in [EGRESS, INGRESS] {
                result = result.and(forget_filters(&rtnl, *link, parent));
            }
        }
        self.links = links;
        let wanted = all.ports.iter().flat_map(|p| filters(p, &all.uplinks));
        let mut wanted: Vec<Filter> = wanted.collect();
        // What comes later has to be there before something leads to it.
        wanted.sort_by_key(|f| std::cmp::Reverse(f.priority));
        let mut old = std::mem::take(&mut self.installed);
        for filter in wanted {
            let known = old.iter().position(|(_, f)| f.has_place_of(&filter));
            let handle = match known {
                Some(at) => {
                    let (handle, known) = old.swap_remove(at);
                    if known.actions.0.0 == filter.actions.0.0 {
                        self.installed.push((handle, filter));
                        continue;
                    }
                    handle
                }
                None => {
                    let all = old.iter().chain(&self.installed);
                    let is_near =
                        |f: &Filter| (f.link, f.priority) == (filter.link, filter.priority);
                    let used = all.filter(|(_, f)| is_near(f)).map(|(handle, _)| *handle);
                    let used: BTreeSet<u32> = used.collect();
                    (1..).find(|n| !used.contains(n)).unwrap_or(1)
                }
            };
            let header = tc_header(
                filter.link,
                filter.parent,
                handle,
                filter.priority,
                filter.protocol,
            );
            let options = filter.keys.clone().nested(3, &filter.actions.0);
            let options = match filter.protocol {
                ANY_PROTOCOL => options,
                protocol => options.bytes(8, &protocol.to_be_bytes()),
            };
            let attrs = Attrs::default().text(1, "flower").nested(2, &options);
            match rtnl.change(NEW_FILTER, CREATE, &header, &attrs) {
                Ok(()) => self.installed.push((handle, filter)),
                Err(e) => result = result.and(Err(e)),
            }
        }
        for (handle, f) in old {
            let header = tc_header(f.link, f.parent, handle, f.priority, f.protocol);
            let attrs = Attrs::default().text(1, "flower");
            result = result.and(rtnl.delete(DELETE_FILTER, &header, &attrs));
        }
        result
    }
}

/// Deletes the filters of Iris in one direction of a link.
fn forget_filters(rtnl: &Rtnl, link: u32, parent: u32) -> io::Result<()> {
    let header = tc_header(link, parent, 0, 0, 0);
    let Ok(all) = rtnl.request(GET_FILTER, DUMP, &header, &Attrs::default()) else {
        // There is no such link, or nothing can be there.
        return Ok(());
    };
    let info = all.iter().filter_map(|body| word(body.get(16..)?));
    let ours = info.filter(|info| {
        let priority = (info >> 16) as u16;
        (FIRST_PRIORITY..=LAST_PRIORITY).contains(&priority)
    });
    for info in ours.collect::<BTreeSet<_>>() {
        let priority = (info >> 16) as u16;
        let protocol = u16::from_be(info as u16);
        let header = tc_header(link, parent, 0, priority, protocol);
        rtnl.delete(DELETE_FILTER, &header, &Attrs::default())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_of_the_kernel_are_understood() {
        let mut info = 5_u32.to_ne_bytes().to_vec();
        info.extend([0, 0]);
        info.extend(10_u16.to_ne_bytes());
        info.extend([232, 1, 1, 1]);
        info.resize(24, 0);
        info.extend([8, 0, 0, 0]);
        let more = Attrs::default().bytes(4, &[10, 0, 0, 9]).bytes(5, &[2]);
        info.extend(more.bytes(6, &[10, 0, 0, 1]).number(1, 100).0);
        let (found, remote, protocol) = read_entry(3, &info).unwrap();
        assert_eq!((found.bridge, found.port, found.vlan), (3, 5, Some(10)));
        assert_eq!(found.stream.to_string(), "(10.0.0.9, 232.1.1.1)");
        assert_eq!(found.ends_in, Duration::from_secs(1));
        assert_eq!((remote, protocol), ("10.0.0.1".parse().ok(), 2));
        info[5] = FLAG_BLOCKED;
        assert!(read_entry(3, &info).is_none());
    }

    #[test]
    fn copies_for_everybody_are_undone_one_by_one() {
        let way = |label| LabelWay {
            interface: 9,
            source: [2; 6],
            gateway: [4; 6],
            labels: vec![100, label],
        };
        let port = LabelPort {
            port: 3,
            peer: 4,
            label: 77,
            hosts: [([2, 0, 0, 0, 0, 1], way(5))].into(),
            everybody: vec![way(5), way(6)],
            from_port: [("ce".to_string(), vec![way(7)])].into(),
            marks: [(88, 1)].into(),
        };
        let all = filters(&port, &[9].into());
        let counts: Vec<_> = all.iter().map(|f| (f.link, f.actions.1)).collect();
        // Two labels, a header and out; the same with a copy, back and on to the next, and the
        // end, for one port and for all others; two labels or one on the way in, with a mark
        let to_many = [(3, 8), (3, 1), (3, 8), (3, 8), (3, 1)];
        assert_eq!(counts[0], (3, 4));
        assert_eq!(counts[1..6], to_many);
        assert_eq!(counts[6..], [(9, 5), (9, 3)]);
        let is_sorted = all[..6].windows(2).all(|w| w[0].priority < w[1].priority);
        assert!(is_sorted);
    }
}
