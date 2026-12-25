//! What is in packets (RFC 9692 7), and the envelope around that (RFC 9692 6.9.3)

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use iris_auth::{MacAlgorithm, equal};

use crate::thrift::{Struct, Value};

const MAGIC: u16 = 0xa1f7;
const MAJOR: u8 = 8;
const MINOR: u16 = 0;
/// In the place of a lifetime if there is none
const NO_LIFETIME: u32 = u32::MAX;

pub const LEAF: u8 = 0;
pub const TOP_OF_FABRIC: u8 = 24;
/// From here on there is no way.
pub const INFINITY: u32 = 0x7fff_ffff;

/// A secret, and what is made with it
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    /// 0 stands for no key.
    pub id: u32,
    pub algorithm: MacAlgorithm,
    pub secret: String,
}

impl Key {
    fn sign(&self, data: &[u8]) -> Vec<u8> {
        self.algorithm.mac(self.secret.as_bytes(), &[data])
    }
}

/// Adds the length of a signature and the signature in front of `data`.
fn signed(key: Option<&Key>, data: &[u8]) -> Vec<u8> {
    let signature = key.map(|key| key.sign(data)).unwrap_or_default();
    let mut out = vec![(signature.len() / 4) as u8];
    out.extend(signature);
    out.extend(data);
    out
}

/// Takes the signature away. Without keys, everything is right.
fn verified<'a>(keys: &[Key], id: u32, data: &'a [u8]) -> Result<&'a [u8], &'static str> {
    let short = "too short";
    let (len, rest) = data.split_first().ok_or(short)?;
    let split = rest.split_at_checked(usize::from(*len) * 4);
    let (signature, data) = split.ok_or(short)?;
    if keys.is_empty() {
        return Ok(data);
    }
    let key = keys.iter().find(|key| key.id == id);
    let key = key.ok_or("signed with another key, or not at all")?;
    match equal(&key.sign(data), signature) {
        true => Ok(data),
        false => Err("wrong signature"),
    }
}

/// A description that only its origin may change, together with its signature
pub fn seal_origin(keys: &[Key], object: &[u8]) -> Vec<u8> {
    let key = keys.first();
    let id = key.map_or(0, |key| key.id).to_be_bytes();
    let mut out = id[1..].to_vec();
    out.extend(signed(key, object));
    out
}

/// What is between two neighbors
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Nonces {
    pub local: u16,
    pub remote: u16,
}

/// `lifetime` is there if `data` comes from [`seal_origin`].
pub fn seal(
    keys: &[Key],
    number: u16,
    nonces: Nonces,
    lifetime: Option<u32>,
    data: &[u8],
) -> Vec<u8> {
    let mut inner = Vec::with_capacity(data.len() + 8);
    inner.extend(nonces.local.to_be_bytes());
    inner.extend(nonces.remote.to_be_bytes());
    inner.extend(lifetime.unwrap_or(NO_LIFETIME).to_be_bytes());
    inner.extend(data);
    let key = keys.first();
    let mut out = Vec::with_capacity(inner.len() + 40);
    out.extend(MAGIC.to_be_bytes());
    out.extend(number.to_be_bytes());
    out.extend([0, MAJOR, key.map_or(0, |key| key.id as u8)]);
    out.extend(signed(key, &inner));
    out
}

/// A packet without its envelope
#[derive(Debug, PartialEq, Eq)]
pub struct Opened<'a> {
    pub nonces: Nonces,
    pub lifetime: Option<u32>,
    /// With the signature of its origin if there is a lifetime
    pub data: &'a [u8],
}

pub fn open<'a>(keys: &[Key], data: &'a [u8]) -> Result<Opened<'a>, &'static str> {
    let ([a, b, _, _, _, major, id], rest) = data.split_first_chunk().ok_or("too short")?;
    if u16::from_be_bytes([*a, *b]) != MAGIC {
        return Err("not RIFT");
    }
    if *major != MAJOR {
        return Err("another major version");
    }
    let inner = verified(keys, (*id).into(), rest)?;
    let ([a, b, c, d, lifetime @ ..], data) = inner.split_first_chunk::<8>().ok_or("too short")?;
    let lifetime = u32::from_be_bytes(*lifetime);
    Ok(Opened {
        nonces: Nonces {
            local: u16::from_be_bytes([*a, *b]),
            remote: u16::from_be_bytes([*c, *d]),
        },
        lifetime: (lifetime != NO_LIFETIME).then_some(lifetime),
        data,
    })
}

/// Takes the envelope of the origin away.
pub fn open_origin<'a>(keys: &[Key], data: &'a [u8]) -> Result<&'a [u8], &'static str> {
    let ([a, b, c], rest) = data.split_first_chunk().ok_or("too short")?;
    verified(keys, u32::from_be_bytes([0, *a, *b, *c]), rest)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub sender: u64,
    /// `None` if it does not know that yet
    pub level: Option<u8>,
    pub body: Body,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    Lie(Lie),
    /// What there is between two of them
    Tide(TieId, TieId, Vec<TieHeader>),
    Tire(Vec<TieHeader>),
    Tie(Tie),
}

/// Where a node says that it belongs
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    Leaf,
    /// It also has links to other leaves.
    LeafToLeaf,
    Top,
}

impl Place {
    fn number(self) -> u32 {
        match self {
            Self::Leaf => 0,
            Self::LeafToLeaf => 1,
            Self::Top => 2,
        }
    }

    fn from_number(number: u32) -> Option<Self> {
        [Self::Leaf, Self::LeafToLeaf, Self::Top]
            .into_iter()
            .find(|p| p.number() == number)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capabilities {
    pub flood_reduction: bool,
    pub place: Option<Place>,
}

/// Link Information Element, a greeting
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lie {
    pub name: Option<String>,
    /// The number that the sender has given the link
    pub link: u32,
    /// Where it wants everything else to go
    pub flood_port: u16,
    pub mtu: u32,
    /// In megabits per second
    pub bandwidth: u32,
    /// Who the sender hears on the link, and what number the link has there
    pub neighbor: Option<(u64, u32)>,
    pub pod: u32,
    pub capabilities: Capabilities,
    pub bfd: bool,
    pub forwards_ipv4: bool,
    pub holdtime: u16,
    /// Its level comes from the receiver.
    pub is_no_offer: bool,
    /// The receiver should tell others what it hears from the sender.
    pub is_repeater: bool,
    pub is_too_quick: bool,
}

const DEFAULT_MTU: u32 = 1400;
pub const DEFAULT_BANDWIDTH: u32 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Direction {
    South = 1,
    North = 2,
}

/// Types of Topology Information Elements
pub mod kind {
    pub const NODE: u32 = 2;
    pub const PREFIX: u32 = 3;
    pub const POSITIVE: u32 = 4;
    pub const NEGATIVE: u32 = 5;
    pub const EXTERNAL: u32 = 8;
    pub const POSITIVE_EXTERNAL: u32 = 9;

    pub fn name(kind: u32) -> String {
        let name = match kind {
            NODE => "node",
            PREFIX => "prefix",
            POSITIVE => "positive disaggregation",
            NEGATIVE => "negative disaggregation",
            6 => "policy-guided prefix",
            7 => "key-value",
            EXTERNAL => "external prefix",
            POSITIVE_EXTERNAL => "positive external disaggregation",
            other => return format!("type {other}"),
        };
        name.into()
    }

    /// Where it is in the union of elements
    pub(super) fn field(kind: u32) -> Option<u16> {
        match kind {
            NODE => Some(1),
            PREFIX => Some(2),
            POSITIVE => Some(3),
            NEGATIVE => Some(5),
            EXTERNAL => Some(6),
            POSITIVE_EXTERNAL => Some(7),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TieId {
    pub direction: Direction,
    pub origin: u64,
    pub kind: u32,
    pub number: u32,
}

impl TieId {
    pub const MIN: Self = Self {
        direction: Direction::South,
        origin: 0,
        kind: 1,
        number: 0,
    };
    pub const MAX: Self = Self {
        direction: Direction::North,
        origin: u64::MAX,
        kind: 10,
        number: u32::MAX,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TieHeader {
    pub id: TieId,
    pub seq: u64,
    /// What is left of it, in seconds
    pub lifetime: u32,
}

/// Topology Information Element, a part of what a node knows
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tie {
    pub id: TieId,
    pub seq: u64,
    pub lifetime: Option<u32>,
    pub element: Element,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Element {
    Node(Node),
    Prefixes(BTreeMap<IpNet, Attributes>),
    /// Only passed on
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub level: u8,
    pub neighbors: BTreeMap<u64, Neighbor>,
    pub capabilities: Capabilities,
    pub overload: bool,
    pub name: Option<String>,
    pub pod: u32,
    /// Links to nodes that cannot be neighbors
    pub miscabled: BTreeSet<u32>,
    /// Others at the top that have links to the same nodes
    pub same_plane: BTreeSet<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbor {
    pub level: u8,
    pub cost: u32,
    /// Of all links together
    pub bandwidth: u32,
    pub links: Vec<Link>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub local: u32,
    pub remote: u32,
    pub name: Option<String>,
}

/// When something was somewhere (RFC 9692 6.8.4)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Clock {
    pub seconds: u64,
    pub nanoseconds: u32,
    pub transaction: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attributes {
    pub metric: u32,
    pub tags: BTreeSet<u64>,
    pub clock: Option<Clock>,
    pub is_loopback: bool,
    /// The way there is good even if the node does not want to be on the way to others.
    pub is_attached: bool,
    pub link: Option<u32>,
}

impl Attributes {
    pub fn new(metric: u32) -> Self {
        Self {
            metric,
            tags: BTreeSet::new(),
            clock: None,
            is_loopback: false,
            is_attached: true,
            link: None,
        }
    }
}

fn text(text: &str) -> Value {
    Value::Binary(text.as_bytes().to_vec())
}

impl Capabilities {
    fn write(self) -> Value {
        let place = self.place.map(|place| Value::I32(place.number()));
        Value::Struct(
            Struct::default()
                .with(1, Value::I16(MINOR))
                .with(2, Value::Bool(self.flood_reduction))
                .with_some(3, place),
        )
    }

    fn read(s: &Struct) -> Self {
        Self {
            flood_reduction: s.bool(2).unwrap_or(true),
            place: s.number(3).and_then(Place::from_number),
        }
    }
}

impl Lie {
    fn write(&self) -> Struct {
        let neighbor = self.neighbor.map(|(system, link)| {
            let s = Struct::default().with(1, Value::I64(system));
            Value::Struct(s.with(2, Value::I32(link)))
        });
        let link = Struct::default()
            .with(1, Value::Bool(self.bfd))
            .with(2, Value::Bool(self.forwards_ipv4));
        Struct::default()
            .with_some(1, self.name.as_deref().map(text))
            .with(2, Value::I32(self.link))
            .with(3, Value::I16(self.flood_port))
            .with(4, Value::I32(self.mtu))
            .with(5, Value::I32(self.bandwidth))
            .with_some(6, neighbor)
            .with(7, Value::I32(self.pod))
            .with(10, self.capabilities.write())
            .with(11, Value::Struct(link))
            .with(12, Value::I16(self.holdtime))
            .with(21, Value::Bool(self.is_no_offer))
            .with(22, Value::Bool(self.is_repeater))
            .with(23, Value::Bool(self.is_too_quick))
    }

    fn read(s: &Struct) -> Option<Self> {
        let neighbor = match s.inner(6) {
            Some(s) => Some((s.number(1)?, s.number(2)?)),
            None => None,
        };
        let link = s.inner(11);
        let link = |id| link.and_then(|s| s.bool(id)).unwrap_or(true);
        Some(Self {
            name: s.text(1),
            link: s.number(2)?,
            flood_port: s.number(3)?,
            mtu: s.number(4).unwrap_or(DEFAULT_MTU),
            bandwidth: s.number(5).unwrap_or(DEFAULT_BANDWIDTH),
            neighbor,
            pod: s.number(7).unwrap_or(0),
            capabilities: Capabilities::read(s.inner(10)?),
            bfd: link(1),
            forwards_ipv4: link(2),
            holdtime: s.number(12)?,
            is_no_offer: s.bool(21).unwrap_or(false),
            is_repeater: s.bool(22).unwrap_or(true),
            is_too_quick: s.bool(23).unwrap_or(false),
        })
    }
}

impl TieId {
    fn write(self) -> Value {
        Value::Struct(
            Struct::default()
                .with(1, Value::I32(self.direction as u32))
                .with(2, Value::I64(self.origin))
                .with(3, Value::I32(self.kind))
                .with(4, Value::I32(self.number)),
        )
    }

    fn read(s: &Struct) -> Option<Self> {
        Some(Self {
            direction: match s.number::<u8>(1)? {
                1 => Direction::South,
                2 => Direction::North,
                _ => return None,
            },
            origin: s.number(2)?,
            kind: s.number(3)?,
            number: s.number(4)?,
        })
    }
}

impl TieHeader {
    fn write(&self) -> Value {
        let header = Struct::default()
            .with(2, self.id.write())
            .with(3, Value::I64(self.seq));
        Value::Struct(
            Struct::default()
                .with(1, Value::Struct(header))
                .with(2, Value::I32(self.lifetime)),
        )
    }

    fn read(value: &Value) -> Option<Self> {
        let s = value.as_struct()?;
        let header = s.inner(1)?;
        Some(Self {
            id: TieId::read(header.inner(2)?)?,
            seq: header.number(3)?,
            lifetime: s.number(2)?,
        })
    }
}

fn read_headers(all: &[Value]) -> Option<Vec<TieHeader>> {
    all.iter().map(TieHeader::read).collect()
}

fn write_prefix(prefix: &IpNet) -> Value {
    let (field, address) = match prefix.addr() {
        IpAddr::V4(ip) => (1, Value::I32(ip.into())),
        IpAddr::V6(ip) => (2, Value::Binary(ip.octets().to_vec())),
    };
    let inner = Struct::default()
        .with(1, address)
        .with(2, Value::Byte(prefix.prefix_len()));
    Value::Struct(Struct::default().with(field, Value::Struct(inner)))
}

fn read_prefix(value: &Value) -> Option<IpNet> {
    let (field, inner) = value.as_struct()?.first()?;
    let inner = inner.as_struct()?;
    let address: IpAddr = match (field, inner.get(1)?) {
        (1, Value::I32(ip)) => Ipv4Addr::from(*ip).into(),
        (2, Value::Binary(ip)) => Ipv6Addr::from(<[u8; 16]>::try_from(&ip[..]).ok()?).into(),
        _ => return None,
    };
    Some(IpNet::new(address, inner.number(2)?).ok()?.trunc())
}

impl Attributes {
    fn write(&self) -> Value {
        let tags = self.tags.iter().map(|tag| Value::I64(*tag));
        let clock = self.clock.map(|clock| {
            let time = Struct::default()
                .with(1, Value::I64(clock.seconds))
                .with(2, Value::I32(clock.nanoseconds));
            let s = Struct::default().with(1, Value::Struct(time));
            Value::Struct(s.with_some(2, clock.transaction.map(Value::Byte)))
        });
        Value::Struct(
            Struct::default()
                .with(2, Value::I32(self.metric))
                .with_some(
                    3,
                    (!self.tags.is_empty()).then(|| Value::Set(tags.collect())),
                )
                .with_some(4, clock)
                .with_some(6, self.is_loopback.then_some(Value::Bool(true)))
                .with_some(7, (!self.is_attached).then_some(Value::Bool(false)))
                .with_some(10, self.link.map(Value::I32)),
        )
    }

    fn read(s: &Struct) -> Option<Self> {
        let clock = s.inner(4).and_then(|s| {
            let time = s.inner(1)?;
            Some(Clock {
                seconds: time.number(1)?,
                nanoseconds: time.number(2).unwrap_or(0),
                transaction: s.number(2),
            })
        });
        Some(Self {
            metric: s.number(2)?,
            tags: s.list(3).iter().filter_map(Value::number).collect(),
            clock,
            is_loopback: s.bool(6).unwrap_or(false),
            is_attached: s.bool(7).unwrap_or(true),
            link: s.number(10),
        })
    }
}

impl Node {
    fn write(&self) -> Struct {
        let link = |link: &Link| {
            Value::Struct(
                Struct::default()
                    .with(1, Value::I32(link.local))
                    .with(2, Value::I32(link.remote))
                    .with_some(11, link.name.as_deref().map(text)),
            )
        };
        let neighbors = self.neighbors.iter().map(|(system, n)| {
            let links = Value::Set(n.links.iter().map(link).collect());
            let s = Struct::default()
                .with(1, Value::Byte(n.level))
                .with(3, Value::I32(n.cost))
                .with(4, links)
                .with(5, Value::I32(n.bandwidth));
            (Value::I64(*system), Value::Struct(s))
        });
        let miscabled = self.miscabled.iter().map(|link| Value::I32(*link));
        let planes = self.same_plane.iter().map(|system| Value::I64(*system));
        let planes = (!self.same_plane.is_empty()).then(|| Value::Set(planes.collect()));
        let flags = Struct::default().with(1, Value::Bool(self.overload));
        Struct::default()
            .with(1, Value::Byte(self.level))
            .with(2, Value::Map(neighbors.collect()))
            .with(3, self.capabilities.write())
            .with(4, Value::Struct(flags))
            .with_some(5, self.name.as_deref().map(text))
            .with(6, Value::I32(self.pod))
            .with(10, Value::Set(miscabled.collect()))
            .with_some(12, planes)
    }

    fn read(s: &Struct) -> Option<Self> {
        let link = |value: &Value| {
            let s = value.as_struct()?;
            Some(Link {
                local: s.number(1)?,
                remote: s.number(2)?,
                name: s.text(11),
            })
        };
        let neighbors = s.map(2).iter().map(|(system, n)| {
            let n = n.as_struct()?;
            let neighbor = Neighbor {
                level: n.number(1)?,
                cost: n.number(3).unwrap_or(1),
                bandwidth: n.number(5).unwrap_or(DEFAULT_BANDWIDTH),
                links: n.list(4).iter().filter_map(link).collect(),
            };
            Some((system.number()?, neighbor))
        });
        let numbers = |id| s.list(id).iter().filter_map(Value::number);
        Some(Self {
            level: s.number(1)?,
            neighbors: neighbors.collect::<Option<_>>()?,
            capabilities: Capabilities::read(s.inner(3)?),
            overload: s.inner(4).and_then(|s| s.bool(1)).unwrap_or(false),
            name: s.text(5),
            pod: s.number(6).unwrap_or(0),
            miscabled: numbers(10).map(|n| n as u32).collect(),
            same_plane: numbers(12).collect(),
        })
    }
}

impl Tie {
    fn write(&self) -> Struct {
        let header = Struct::default()
            .with(2, self.id.write())
            .with(3, Value::I64(self.seq))
            .with_some(12, self.lifetime.map(Value::I32));
        let content = match &self.element {
            Element::Node(node) => node.write(),
            Element::Prefixes(all) => {
                let all = all.iter().map(|(p, a)| (write_prefix(p), a.write()));
                Struct::default().with(1, Value::Map(all.collect()))
            }
            Element::Other => Struct::default(),
        };
        let field = kind::field(self.id.kind).unwrap_or(9);
        let element = Struct::default().with(field, Value::Struct(content));
        Struct::default()
            .with(1, Value::Struct(header))
            .with(2, Value::Struct(element))
    }

    fn read(s: &Struct) -> Option<Self> {
        let header = s.inner(1)?;
        let id = TieId::read(header.inner(2)?)?;
        let element = s.inner(2)?;
        let element = match kind::field(id.kind) {
            None => Element::Other,
            Some(field) if id.kind == kind::NODE => {
                Element::Node(Node::read(element.inner(field)?)?)
            }
            Some(field) => {
                let all = element.inner(field)?.map(1).iter();
                let all =
                    all.map(|(p, a)| Some((read_prefix(p)?, Attributes::read(a.as_struct()?)?)));
                Element::Prefixes(all.collect::<Option<_>>()?)
            }
        };
        Some(Self {
            id,
            seq: header.number(3)?,
            lifetime: header.number(12),
            element,
        })
    }
}

impl Packet {
    pub fn write(&self) -> Vec<u8> {
        let header = Struct::default()
            .with(1, Value::Byte(MAJOR))
            .with(2, Value::I16(MINOR))
            .with(3, Value::I64(self.sender))
            .with_some(4, self.level.map(Value::Byte));
        let headers = |all: &[TieHeader]| all.iter().map(TieHeader::write).collect();
        let (field, content) = match &self.body {
            Body::Lie(lie) => (1, lie.write()),
            Body::Tide(start, end, all) => {
                let s = Struct::default()
                    .with(1, start.write())
                    .with(2, end.write());
                (2, s.with(3, Value::List(headers(all))))
            }
            Body::Tire(all) => (3, Struct::default().with(1, Value::Set(headers(all)))),
            Body::Tie(tie) => (4, tie.write()),
        };
        let content = Struct::default().with(field, Value::Struct(content));
        let mut out = Vec::new();
        Struct::default()
            .with(1, Value::Struct(header))
            .with(2, Value::Struct(content))
            .write(&mut out);
        out
    }

    pub fn read(data: &[u8]) -> Option<Self> {
        let s = Struct::parse(data)?;
        let header = s.inner(1)?;
        if header.number::<u8>(1)? != MAJOR {
            return None;
        }
        let (field, content) = s.inner(2)?.first()?;
        let content = content.as_struct()?;
        let body = match field {
            1 => Body::Lie(Lie::read(content)?),
            2 => Body::Tide(
                TieId::read(content.inner(1)?)?,
                TieId::read(content.inner(2)?)?,
                read_headers(content.list(3))?,
            ),
            3 => Body::Tire(read_headers(content.list(1))?),
            4 => Body::Tie(Tie::read(content)?),
            _ => return None,
        };
        Some(Self {
            sender: header.number(3)?,
            level: header.number(4),
            body,
        })
    }
}
