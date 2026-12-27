//! The topology of the network as BGP-LS describes it (RFC 9552): nodes, links and prefixes, each
//! with attributes. OSPF puts in what it knows, BGP what its neighbors say.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};

use serde::{Deserialize, Serialize};
use tokio::sync::watch;

pub const PROTOCOL_OSPF_V2: u8 = 3;
pub const PROTOCOL_OSPF_V3: u8 = 6;

/// Parts of the names of objects
pub const TLV_LOCAL_NODE: u16 = 256;
pub const TLV_REMOTE_NODE: u16 = 257;
pub const TLV_LINK_IDS: u16 = 258;
pub const TLV_INTERFACE_V4: u16 = 259;
pub const TLV_NEIGHBOR_V4: u16 = 260;
pub const TLV_ROUTE_TYPE: u16 = 264;
pub const TLV_REACHABILITY: u16 = 265;
/// The address of an SRv6 segment (RFC 9514)
const TLV_SID: u16 = 518;
const TLV_AS: u16 = 512;
const TLV_AREA: u16 = 514;
const TLV_ROUTER_ID: u16 = 515;

/// Attributes
pub const TLV_NODE_FLAGS: u16 = 1024;
pub const TLV_SR_CAPABILITIES: u16 = 1034;
pub const TLV_SR_ALGORITHM: u16 = 1035;
pub const TLV_SRV6_CAPABILITIES: u16 = 1038;
pub const TLV_IGP_METRIC: u16 = 1095;
pub const TLV_ADJACENCY_SID: u16 = 1099;
pub const TLV_LAN_ADJACENCY_SID: u16 = 1100;
pub const TLV_END_X: u16 = 1106;
pub const TLV_LAN_END_X: u16 = 1108;
/// Somebody wants to take the link out of service (RFC 8379).
pub const TLV_SHUTDOWN: u16 = 1121;
pub const TLV_IGP_FLAGS: u16 = 1152;
pub const TLV_ROUTE_TAG: u16 = 1153;
pub const TLV_PREFIX_METRIC: u16 = 1155;
pub const TLV_FORWARDING_ADDRESS: u16 = 1156;
pub const TLV_PREFIX_SID: u16 = 1158;
pub const TLV_LOCATOR: u16 = 1162;
pub const TLV_PREFIX_FLAGS: u16 = 1170;
pub const TLV_SID_LABEL: u16 = 1161;
pub const TLV_BEHAVIOR: u16 = 1250;
pub const TLV_SID_STRUCTURE: u16 = 1252;

/// Types and values, in ascending order of the types
pub type Tlvs = Vec<(u16, Vec<u8>)>;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Node {
    /// OSPF: `None` for what belongs to no area
    pub area: Option<Ipv4Addr>,
    /// OSPF: the router ID, for a transit network followed by the address or interface ID of its
    /// designated router
    pub id: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ObjectKind {
    Node,
    Link {
        remote: Node,
        descriptors: Tlvs,
    },
    Prefix {
        v6: bool,
        descriptors: Tlvs,
    },
    /// An SRv6 segment
    Sid(Ipv6Addr),
}

/// Something in the topology of an IGP
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Object {
    pub protocol: u8,
    /// Tells networks apart that have nothing to do with each other.
    pub instance: u64,
    /// The node itself, or the one that has the link or prefix
    pub node: Node,
    pub kind: ObjectKind,
}

pub fn write_tlv(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    out.extend(kind.to_be_bytes());
    out.extend((value.len() as u16).to_be_bytes());
    out.extend(value);
}

pub fn write_tlvs(tlvs: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (kind, value) in tlvs {
        write_tlv(&mut out, *kind, value);
    }
    out
}

/// `None` if a length does not fit.
fn read_tlvs(mut data: &[u8]) -> Option<Vec<(u16, &[u8])>> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let (head, rest) = data.split_first_chunk::<4>()?;
        let len = u16::from_be_bytes([head[2], head[3]]);
        let (value, rest) = rest.split_at_checked(len.into())?;
        out.push((u16::from_be_bytes([head[0], head[1]]), value));
        data = rest;
    }
    Some(out)
}

impl Object {
    /// The NLRI, with the type and length in front.
    fn encode(&self, asn: u32) -> Vec<u8> {
        let node = |node: &Node| {
            let mut tlvs = vec![(TLV_AS, asn.to_be_bytes().to_vec())];
            tlvs.extend(node.area.map(|a| (TLV_AREA, a.octets().to_vec())));
            tlvs.push((TLV_ROUTER_ID, node.id.clone()));
            write_tlvs(&tlvs)
        };
        let mut body = vec![self.protocol];
        body.extend(self.instance.to_be_bytes());
        write_tlv(&mut body, TLV_LOCAL_NODE, &node(&self.node));
        let kind: u16 = match &self.kind {
            ObjectKind::Node => 1,
            ObjectKind::Link {
                remote,
                descriptors,
            } => {
                write_tlv(&mut body, TLV_REMOTE_NODE, &node(remote));
                body.extend(write_tlvs(descriptors));
                2
            }
            ObjectKind::Prefix { v6, descriptors } => {
                body.extend(write_tlvs(descriptors));
                if *v6 { 4 } else { 3 }
            }
            ObjectKind::Sid(sid) => {
                write_tlv(&mut body, TLV_SID, &sid.octets());
                6
            }
        };
        let mut out = Vec::new();
        write_tlv(&mut out, kind, &body);
        out
    }
}

/// Splits the field of an UPDATE that has the NLRIs. `None` if a length does not fit.
pub fn split_nlris(field: &[u8]) -> Option<Vec<Vec<u8>>> {
    let nlris = read_tlvs(field)?.into_iter().map(|(kind, body)| {
        let mut nlri = Vec::new();
        write_tlv(&mut nlri, kind, body);
        nlri
    });
    Some(nlris.collect())
}

/// Whether the parts of an NLRI fit into it and have the right order (RFC 9552, 8.2.2). Those of
/// unknown types are fine.
pub fn is_nlri_valid(nlri: &[u8]) -> bool {
    let kind = nlri.first_chunk().map(|k| u16::from_be_bytes(*k));
    if !matches!(kind, Some(1..=4)) {
        return true;
    }
    let Some(tlvs) = nlri.get(13..).and_then(read_tlvs) else {
        return false;
    };
    let nodes = tlvs
        .iter()
        .filter(|t| matches!(t.0, TLV_LOCAL_NODE | TLV_REMOTE_NODE));
    tlvs.is_sorted()
        && nodes.map(|t| read_tlvs(t.1)).all(|parts| {
            // Each may be there just once.
            parts.is_some_and(|p| p.is_sorted_by(|a, b| a.0 < b.0))
        })
}

pub fn is_attribute_valid(attribute: &[u8]) -> bool {
    read_tlvs(attribute).is_some()
}

fn hex(data: &[u8]) -> String {
    let mut out = String::new();
    for byte in data {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn number(value: &[u8]) -> String {
    match value.len() {
        0 | 9.. => hex(value),
        _ => value
            .iter()
            .fold(0_u64, |n, byte| n << 8 | u64::from(*byte))
            .to_string(),
    }
}

fn address(value: &[u8]) -> String {
    if let Ok(v4) = <[u8; 4]>::try_from(value) {
        Ipv4Addr::from(v4).to_string()
    } else if let Ok(v6) = <[u8; 16]>::try_from(value) {
        Ipv6Addr::from(v6).to_string()
    } else {
        hex(value)
    }
}

fn describe_node(protocol: u8, value: &[u8]) -> String {
    let (mut id, mut area) = ("?".to_string(), String::new());
    for (kind, value) in read_tlvs(value).unwrap_or_default() {
        match (kind, value.len()) {
            (TLV_ROUTER_ID, 8) if protocol == PROTOCOL_OSPF_V3 => {
                id = format!("{}%{}", address(&value[..4]), number(&value[4..]));
            }
            (TLV_ROUTER_ID, 8) => {
                id = format!("{}:{}", address(&value[..4]), address(&value[4..]));
            }
            (TLV_ROUTER_ID, _) => id = address(value),
            (TLV_AREA, _) => area = format!(" area {}", address(value)),
            _ => {}
        }
    }
    id + &area
}

fn describe_reachability(v6: bool, value: &[u8]) -> Option<String> {
    let (len, bytes) = value.split_first()?;
    let mut octets = [0; 16];
    octets.get_mut(..bytes.len())?.copy_from_slice(bytes);
    let ip = if v6 {
        address(&octets)
    } else {
        address(&octets[..4])
    };
    Some(format!("{ip}/{len}"))
}

/// An NLRI for people to read
fn describe_nlri(nlri: &[u8]) -> String {
    let parts = || {
        let kind = u16::from_be_bytes(*nlri.first_chunk()?);
        let protocol = *nlri.get(4)?;
        let instance = u64::from_be_bytes(*nlri.get(5..13)?.first_chunk()?);
        let tlvs = read_tlvs(&nlri[13..])?;
        matches!(kind, 1..=4 | 6).then_some((kind, protocol, instance, tlvs))
    };
    let Some((kind, protocol, instance, tlvs)) = parts() else {
        return hex(nlri);
    };
    let mut out = match protocol {
        1 => "isis-1".to_string(),
        2 => "isis-2".to_string(),
        PROTOCOL_OSPF_V2 => "ospf2".to_string(),
        4 => "direct".to_string(),
        5 => "static".to_string(),
        PROTOCOL_OSPF_V3 => "ospf3".to_string(),
        other => format!("protocol {other}"),
    };
    if instance != 0 {
        let _ = write!(out, " instance {instance}");
    }
    out += match kind {
        1 => " node",
        2 => " link",
        6 => " segment",
        _ => " prefix",
    };
    let v6 = kind == 4;
    // The prefix is what matters most, so it comes before its node.
    let prefix = tlvs.iter().find(|t| t.0 == TLV_REACHABILITY);
    if let Some(prefix) = prefix.and_then(|(_, value)| describe_reachability(v6, value)) {
        let _ = write!(out, " {prefix} at");
    }
    let sid = tlvs.iter().find(|t| t.0 == TLV_SID);
    if let Some((_, sid)) = sid {
        let _ = write!(out, " {} at", address(sid));
    }
    for (kind, value) in tlvs {
        let _ = match kind {
            TLV_SID => Ok(()),
            TLV_LOCAL_NODE => write!(out, " {}", describe_node(protocol, value)),
            TLV_REMOTE_NODE => write!(out, " to {}", describe_node(protocol, value)),
            TLV_LINK_IDS if value.len() == 8 => {
                write!(out, " ids {}/{}", number(&value[..4]), number(&value[4..]))
            }
            TLV_INTERFACE_V4 | 261 => write!(out, " from {}", address(value)),
            TLV_NEIGHBOR_V4 | 262 => write!(out, " via {}", address(value)),
            TLV_ROUTE_TYPE => match value {
                [1] => write!(out, " intra-area"),
                [2] => write!(out, " inter-area"),
                [3 | 4] => write!(out, " external-{}", value[0] - 2),
                [5 | 6] => write!(out, " nssa-{}", value[0] - 4),
                _ => write!(out, " type {}", number(value)),
            },
            TLV_REACHABILITY => Ok(()),
            _ => write!(out, " {kind}:{}", hex(value)),
        };
    }
    out
}

/// What an SRv6 segment does (RFC 8986)
fn behavior(value: &[u8]) -> String {
    let name = match u16::from_be_bytes([value[0], value[1]]) {
        1..=4 | 28..=31 => "end",
        5..=8 | 32..=35 => "end-x",
        16 => "end-dx6",
        17 => "end-dx4",
        18 => "end-dt6",
        19 => "end-dt4",
        20 => "end-dt46",
        other => return format!("behavior {other}"),
    };
    name.into()
}

/// A BGP-LS attribute for people to read
fn describe_attribute(attribute: &[u8]) -> String {
    let words = read_tlvs(attribute).unwrap_or_default();
    let words = words.into_iter().map(|(kind, value)| match kind {
        TLV_NODE_FLAGS => {
            let names = [
                "overload", "attached", "external", "border", "router", "ipv6",
            ];
            let flags = value.first().copied().unwrap_or(0);
            let set = names.iter().enumerate();
            let set = set.filter(|(bit, _)| flags & (0x80 >> bit) != 0);
            set.map(|(_, name)| *name).collect::<Vec<_>>().join(" ")
        }
        1026 => format!("name {}", String::from_utf8_lossy(value).escape_debug()),
        1028..=1031 => format!("router-id {}", address(value)),
        TLV_IGP_METRIC | TLV_PREFIX_METRIC => format!("metric {}", number(value)),
        TLV_ROUTE_TAG => format!("tag {}", number(value)),
        TLV_FORWARDING_ADDRESS => format!("forward {}", address(value)),
        TLV_PREFIX_SID if value.len() > 4 => format!("sid {}", number(&value[4..])),
        TLV_ADJACENCY_SID if value.len() > 4 => format!("label {}", number(&value[4..])),
        TLV_LAN_ADJACENCY_SID if value.len() > 8 => {
            format!("label {} to {}", number(&value[8..]), address(&value[4..8]))
        }
        TLV_SR_CAPABILITIES => {
            let mut out = "labels".to_string();
            let mut rest = value.get(2..).unwrap_or_default();
            while let Some((range, after)) = rest.split_at_checked(10) {
                let first = u32::from_be_bytes([0, range[7], range[8], range[9]]);
                let size = u32::from_be_bytes([0, range[0], range[1], range[2]]);
                let _ = write!(out, " {first}-{}", (first + size).saturating_sub(1));
                rest = after;
            }
            out
        }
        TLV_SR_ALGORITHM => String::new(),
        TLV_SRV6_CAPABILITIES => "srv6".into(),
        TLV_LOCATOR => "locator".into(),
        TLV_BEHAVIOR if value.len() >= 2 => behavior(value),
        TLV_END_X if value.len() >= 22 => {
            format!("{} {}", behavior(value), address(&value[6..22]))
        }
        TLV_LAN_END_X if value.len() >= 26 => {
            let (router, sid) = (address(&value[6..10]), address(&value[10..26]));
            format!("{} {sid} to {router}", behavior(value))
        }
        _ => format!("{kind}:{}", hex(value)),
    });
    words
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Something in the topology, for people to read
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkStateEntry {
    /// Who said so
    pub protocol: String,
    pub object: String,
    pub attributes: String,
}

#[derive(Default)]
struct Topologies {
    /// Of our own IGPs, by the name of the protocol, with their attributes
    own: BTreeMap<String, BTreeMap<Object, Vec<u8>>>,
    /// The NLRIs and attributes of BGP neighbors
    learned: BTreeMap<String, BTreeMap<Vec<u8>, Vec<u8>>>,
}

#[derive(Clone, Default)]
pub struct LinkStateTable {
    topologies: Arc<StdMutex<Topologies>>,
    changes: watch::Sender<()>,
}

impl LinkStateTable {
    fn lock(&self) -> MutexGuard<'_, Topologies> {
        self.topologies.lock().expect("link state lock poisoned")
    }

    /// Replaces all that an IGP has said before.
    pub fn publish(&self, protocol: &str, objects: BTreeMap<Object, Vec<u8>>) {
        let mut topologies = self.lock();
        if topologies.own.get(protocol) != Some(&objects) {
            topologies.own.insert(protocol.into(), objects);
            self.changes.send_replace(());
        }
    }

    /// Forgets what a protocol has said.
    pub fn release_all(&self, protocol: &str) {
        let mut topologies = self.lock();
        topologies.learned.remove(protocol);
        if topologies.own.remove(protocol).is_some() {
            self.changes.send_replace(());
        }
    }

    /// Tells of changes to what our own IGPs say.
    pub fn subscribe(&self) -> watch::Receiver<()> {
        self.changes.subscribe()
    }

    /// The NLRIs of our own IGPs, with their attributes.
    pub fn own(&self, asn: u32) -> BTreeMap<Vec<u8>, Vec<u8>> {
        let topologies = self.lock();
        let objects = topologies.own.values().flatten();
        objects.map(|(o, a)| (o.encode(asn), a.clone())).collect()
    }

    /// Takes an object from a neighbor, or without an attribute removes it.
    pub fn learn(&self, protocol: &str, nlri: Vec<u8>, attribute: Option<Vec<u8>>) {
        let mut topologies = self.lock();
        let objects = topologies.learned.entry(protocol.into()).or_default();
        match attribute {
            Some(attribute) => objects.insert(nlri, attribute),
            None => objects.remove(&nlri),
        };
    }

    pub fn list(&self) -> Vec<LinkStateEntry> {
        let entry = |protocol: &str, nlri: &[u8], attribute: &[u8]| LinkStateEntry {
            protocol: protocol.into(),
            object: describe_nlri(nlri),
            attributes: describe_attribute(attribute),
        };
        let topologies = self.lock();
        let mut out = Vec::new();
        for (protocol, objects) in &topologies.own {
            out.extend(
                objects
                    .iter()
                    .map(|(o, a)| entry(protocol, &o.encode(0), a)),
            );
        }
        for (protocol, objects) in &topologies.learned {
            out.extend(objects.iter().map(|(n, a)| entry(protocol, n, a)));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn objects_have_names_in_the_right_order() {
        let node = |id: &[u8]| Node {
            area: Some(Ipv4Addr::UNSPECIFIED),
            id: id.to_vec(),
        };
        let link = Object {
            protocol: PROTOCOL_OSPF_V2,
            instance: 7,
            node: node(&[192, 0, 2, 1]),
            kind: ObjectKind::Link {
                remote: node(&[192, 0, 2, 2, 198, 51, 100, 2]),
                descriptors: vec![(TLV_INTERFACE_V4, vec![198, 51, 100, 1])],
            },
        };
        let nlri = link.encode(65_001);
        assert!(is_nlri_valid(&nlri));
        assert_eq!(split_nlris(&[&nlri[..], &nlri].concat()).unwrap().len(), 2);
        assert_eq!(split_nlris(&nlri[..nlri.len() - 1]), None);
        assert_eq!(
            nlri[..17],
            [0, 2, 0, 77, 3, 0, 0, 0, 0, 0, 0, 0, 7, 1, 0, 0, 24]
        );

        // The interface address in front of the nodes
        let (rest, address) = nlri.split_at(nlri.len() - 8);
        let swapped = [&rest[..13], address, &rest[13..]].concat();
        assert!(!is_nlri_valid(&swapped));

        let table = LinkStateTable::default();
        let mut attribute = Vec::new();
        write_tlv(&mut attribute, TLV_IGP_METRIC, &[0, 10]);
        table.publish("o", BTreeMap::from([(link, attribute)]));
        let entry = &table.list()[0];
        assert_eq!(
            entry.object,
            "ospf2 instance 7 link 192.0.2.1 area 0.0.0.0 to 192.0.2.2:198.51.100.2 \
             area 0.0.0.0 from 198.51.100.1"
        );
        assert_eq!(entry.attributes, "metric 10");
        table.release_all("o");
        assert!(table.own(1).is_empty());
    }
}
