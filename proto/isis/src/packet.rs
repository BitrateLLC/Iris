//! The PDUs of IS-IS (ISO 10589 9, RFC 1195 5) and what is in them

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use iris_auth::{IsisAuth, equal};
use iris_types::te::SidRange;

pub type System = [u8; 6];
pub type Mac = [u8; 6];
/// The part of an address that all routers of an area have in common
pub type Area = Vec<u8>;

pub fn system_name(system: &System) -> String {
    let [a, b, c, d, e, f] = system;
    format!("{a:02x}{b:02x}.{c:02x}{d:02x}.{e:02x}{f:02x}")
}

/// A router, or a network if `circuit` is not 0: a number that its designated router gave it
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Node {
    pub system: System,
    pub circuit: u8,
}

impl Node {
    pub fn router(system: System) -> Self {
        Self { system, circuit: 0 }
    }

    pub fn bytes(self) -> [u8; 7] {
        let [a, b, c, d, e, f] = self.system;
        [a, b, c, d, e, f, self.circuit]
    }
}

impl fmt::Display for Node {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{:02x}", system_name(&self.system), self.circuit)
    }
}

/// What a node says comes in up to 256 parts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LspId {
    pub node: Node,
    pub part: u8,
}

impl LspId {
    pub const LAST: Self = Self {
        node: Node {
            system: [0xff; 6],
            circuit: 0xff,
        },
        part: 0xff,
    };

    fn bytes(self) -> [u8; 8] {
        let [a, b, c, d, e, f, g] = self.node.bytes();
        [a, b, c, d, e, f, g, self.part]
    }

    /// The one after it
    pub fn next(self) -> Self {
        let next = u64::from_be_bytes(self.bytes()).saturating_add(1);
        let [a, b, c, d, e, f, circuit, part] = next.to_be_bytes();
        let system = [a, b, c, d, e, f];
        Self {
            node: Node { system, circuit },
            part,
        }
    }
}

impl fmt::Display for LspId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{:02x}", self.node, self.part)
    }
}

/// The state of an LSP, as in sequence number PDUs
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub lifetime: u16,
    pub id: LspId,
    pub sequence: u32,
    pub checksum: u16,
}

pub const TLV_AREAS: u8 = 1;
pub const TLV_REACH_NARROW: u8 = 2;
const TLV_NEIGHBORS: u8 = 6;
const TLV_PADDING: u8 = 8;
const TLV_ENTRIES: u8 = 9;
const TLV_AUTH: u8 = 10;
pub const TLV_ORIGINATOR: u8 = 13;
pub const TLV_REACH: u8 = 22;
pub const TLV_REACH_MT: u8 = 222;
pub const TLV_LOCATOR: u8 = 27;
pub const TLV_IP_NARROW: u8 = 128;
pub const TLV_PROTOCOLS: u8 = 129;
pub const TLV_IP_NARROW_EXTERNAL: u8 = 130;
pub const TLV_ADDRESSES: u8 = 132;
pub const TLV_ROUTER_ID: u8 = 134;
pub const TLV_IP: u8 = 135;
pub const TLV_HOSTNAME: u8 = 137;
const TLV_RESTART: u8 = 211;
pub const TLV_TOPOLOGIES: u8 = 229;
pub const TLV_ADDRESSES_V6: u8 = 232;
pub const TLV_IPV6: u8 = 236;
pub const TLV_IPV6_MT: u8 = 237;
pub const TLV_BINDING: u8 = 149;
pub const TLV_RISKS: u8 = 238;
const TLV_THREE_WAY: u8 = 240;
pub const TLV_CAPABILITY: u8 = 242;

/// The numbers of the network protocols (NLPIDs)
pub const IPV4: u8 = 0xcc;
pub const IPV6: u8 = 0x8e;

/// The topology with everything, and that for IPv6 (RFC 5120 7.5)
pub const BASE: u16 = 0;
pub const TOPOLOGY_V6: u16 = 2;

/// A link that must not be used for paths (RFC 5305 3)
pub const UNUSABLE: u32 = 0xff_ffff;
/// The same for networks (RFC 5305 4)
pub const MAX_PATH: u32 = 0xfe00_0000;

/// The index of a prefix (RFC 8667 2.1)
pub const SUB_PREFIX_SID: u8 = 3;

const AUTH_PASSWORD: u8 = 1;
const AUTH_KEYS: u8 = 3;
const AUTH_MD5: u8 = 54;

pub type SubTlv = (u8, Vec<u8>);

pub fn write_sub(out: &mut Vec<u8>, kind: u8, value: &[u8]) {
    out.extend([kind, value.len() as u8]);
    out.extend(value);
}

/// TLVs and sub-TLVs look the same. Stops at the first one that is cut off.
pub fn read_subs(mut data: &[u8]) -> Vec<SubTlv> {
    let mut out = Vec::new();
    while let Some((kind, value, rest)) = split_tlv(data) {
        out.push((kind, value.to_vec()));
        data = rest;
    }
    out
}

fn split_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let ([kind, len], rest) = data.split_first_chunk()?;
    let (value, rest) = rest.split_at_checked(usize::from(*len))?;
    Some((*kind, value, rest))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub to: Node,
    pub metric: u32,
    pub subs: Vec<SubTlv>,
}

impl Lsp {
    /// The nodes that it names as neighbors
    pub fn links(&self) -> impl Iterator<Item = Node> {
        self.tlvs.iter().flat_map(|tlv| {
            let links = match tlv {
                Tlv::Links(_, links) => &links[..],
                _ => &[],
            };
            links.iter().map(|link| link.to)
        })
    }
}

impl Link {
    /// How many bytes sub-TLVs can have, with the topology in front
    pub const SPACE: usize = 255 - 11 - 2;

    pub fn write(&self) -> Vec<u8> {
        let mut out = self.to.bytes().to_vec();
        out.extend(&self.metric.to_be_bytes()[1..]);
        let mut subs = Vec::new();
        for (kind, value) in &self.subs {
            // There can be no more than that.
            if subs.len() + 2 + value.len() <= Self::SPACE {
                write_sub(&mut subs, *kind, value);
            }
        }
        out.push(subs.len() as u8);
        out.extend(subs);
        out
    }

    pub fn write_narrow(&self) -> Vec<u8> {
        let metric = self.metric.min(63) as u8;
        // Delay, expense and errors are not supported.
        let mut out = vec![metric, 0x80, 0x80, 0x80];
        out.extend(self.to.bytes());
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reachable {
    pub prefix: IpNet,
    pub metric: u32,
    /// It was led down from level 2 to level 1.
    pub is_down: bool,
    pub is_external: bool,
    pub subs: Vec<SubTlv>,
}

impl Reachable {
    pub fn write(&self) -> Vec<u8> {
        let mut out = self.metric.to_be_bytes().to_vec();
        let len = self.prefix.prefix_len();
        let bytes = usize::from(len).div_ceil(8);
        let mut subs = Vec::new();
        for (kind, value) in &self.subs {
            // There can be no more than that, with the topology in front.
            if subs.len() + 2 + value.len() <= 255 - 2 - 7 - bytes {
                write_sub(&mut subs, *kind, value);
            }
        }
        let down = u8::from(self.is_down) << 7;
        match self.prefix {
            IpNet::V4(net) => {
                out.push(down | u8::from(!subs.is_empty()) << 6 | len);
                out.extend(&net.network().octets()[..bytes]);
            }
            IpNet::V6(net) => {
                let external = u8::from(self.is_external) << 6;
                out.push(down | external | u8::from(!subs.is_empty()) << 5);
                out.push(len);
                out.extend(&net.network().octets()[..bytes]);
            }
        }
        if !subs.is_empty() {
            out.push(subs.len() as u8);
            out.extend(subs);
        }
        out
    }

    pub fn write_narrow(&self) -> Option<Vec<u8>> {
        let IpNet::V4(net) = self.prefix else {
            return None;
        };
        let metric = self.metric.min(63) as u8 | u8::from(self.is_down) << 7;
        let mut out = vec![metric, 0x80, 0x80, 0x80];
        out.extend(net.network().octets());
        out.extend(net.netmask().octets());
        Some(out)
    }
}

/// The prefix for the addresses of a router's SRv6 segments (RFC 9352 7.1)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Locator {
    pub prefix: Ipv6Net,
    pub metric: u32,
    /// It was led down from level 2 to level 1.
    pub is_down: bool,
    pub algorithm: u8,
    pub subs: Vec<SubTlv>,
}

impl Locator {
    pub fn write(&self) -> Vec<u8> {
        let len = self.prefix.prefix_len();
        let mut out = self.metric.to_be_bytes().to_vec();
        out.extend([u8::from(self.is_down) << 7, self.algorithm, len]);
        out.extend(&self.prefix.network().octets()[..usize::from(len).div_ceil(8)]);
        let mut subs = Vec::new();
        for (kind, value) in &self.subs {
            // There can be no more than that, with the topology in front.
            if out.len() + 1 + subs.len() + 2 + value.len() <= 255 - 2 {
                write_sub(&mut subs, *kind, value);
            }
        }
        out.push(subs.len() as u8);
        out.extend(subs);
        out
    }
}

/// Whether both sides of a link know each other (RFC 5303)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Handshake {
    Up,
    Initializing,
    Down,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreeWay {
    pub state: Handshake,
    pub circuit: u32,
    pub neighbor: Option<(System, u32)>,
}

/// RFC 5306
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Restart {
    pub request: bool,
    /// To whom, and how long the neighbor will wait
    pub acknowledge: Option<(System, u16)>,
    /// The neighbor should not tell others about us yet.
    pub suppress: bool,
    /// The router will restart soon (RFC 8706 3.2.3).
    pub planned: bool,
    /// `acknowledge` is about that.
    pub knows_plan: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tlv {
    Areas(Vec<Area>),
    Neighbors(Vec<Mac>),
    Entries(Vec<Entry>),
    Originator(Vec<System>),
    /// To neighbors in a topology
    Links(u16, Vec<Link>),
    /// To networks in a topology
    Reachable(u16, Vec<Reachable>),
    Protocols(Vec<u8>),
    Addresses(Vec<Ipv4Addr>),
    AddressesV6(Vec<Ipv6Addr>),
    RouterId(Ipv4Addr),
    Hostname(String),
    /// With their flags: the overload and attached bits
    Topologies(Vec<u16>),
    Restart(Restart),
    ThreeWay(ThreeWay),
    Capability(Ipv4Addr, Vec<SubTlv>),
    /// In a topology
    Locators(u16, Vec<Locator>),
    /// The labels of a mapping server (RFC 8667 2.4)
    Binding(SidRange),
    /// The risk groups of a link for applications (RFC 9479 4.3): to whom, the applications,
    /// what tells it apart from others, and the groups
    Risks(Node, Vec<u8>, Vec<SubTlv>, Vec<u32>),
}

pub const TOPOLOGY_OVERLOAD: u16 = 0x8000;
pub const TOPOLOGY_ATTACHED: u16 = 0x4000;
pub const TOPOLOGY_MASK: u16 = 0xfff;

/// Reads fields one after another.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (value, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(value)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn u8(&mut self) -> Option<u8> {
        self.array::<1>().map(|[b]| b)
    }

    fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }

    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }

    fn node(&mut self) -> Option<Node> {
        Some(Node {
            system: self.array()?,
            circuit: self.u8()?,
        })
    }

    fn lsp_id(&mut self) -> Option<LspId> {
        Some(LspId {
            node: self.node()?,
            part: self.u8()?,
        })
    }

    fn all<T>(mut self, read: impl Fn(&mut Self) -> Option<T>) -> Option<Vec<T>> {
        let mut out = Vec::new();
        while !self.0.is_empty() {
            out.push(read(&mut self)?);
        }
        Some(out)
    }

    fn link(&mut self) -> Option<Link> {
        let to = self.node()?;
        let [a, b, c] = self.array()?;
        let len = self.u8()?;
        Some(Link {
            to,
            metric: u32::from_be_bytes([0, a, b, c]),
            subs: read_subs(self.take(len.into())?),
        })
    }

    fn narrow_link(&mut self) -> Option<Link> {
        let [metric, _, _, _] = self.array()?;
        Some(Link {
            to: self.node()?,
            metric: (metric & 0x3f).into(),
            subs: Vec::new(),
        })
    }

    fn narrow_prefix(&mut self, is_external: bool) -> Option<Reachable> {
        let [metric, _, _, _] = self.array()?;
        let (address, mask) = (self.u32()?, self.u32()?);
        let net = Ipv4Net::with_netmask(address.into(), mask.into()).ok()?;
        // The metric of others can have nothing to do with ours (RFC 1195 3.10.2).
        let foreign = u32::from(metric >> 6 & 1) * 0x1_0000;
        Some(Reachable {
            prefix: net.trunc().into(),
            metric: u32::from(metric & 0x3f) + foreign,
            is_down: metric & 0x80 != 0,
            is_external,
            subs: Vec::new(),
        })
    }

    fn prefix(&mut self, is_v6: bool) -> Option<Reachable> {
        let metric = self.u32()?;
        let control = self.u8()?;
        let (len, has_subs) = match is_v6 {
            true => (self.u8()?, control & 0x20 != 0),
            false => (control & 0x3f, control & 0x40 != 0),
        };
        let bytes = self.take(usize::from(len).div_ceil(8))?;
        let prefix: IpNet = if is_v6 {
            let mut address = [0; 16];
            address.get_mut(..bytes.len())?.copy_from_slice(bytes);
            Ipv6Net::new(address.into(), len).ok()?.trunc().into()
        } else {
            let mut address = [0; 4];
            address.get_mut(..bytes.len())?.copy_from_slice(bytes);
            Ipv4Net::new(address.into(), len).ok()?.trunc().into()
        };
        let subs = match has_subs {
            true => {
                let len = self.u8()?;
                read_subs(self.take(len.into())?)
            }
            false => Vec::new(),
        };
        Some(Reachable {
            prefix,
            metric,
            is_down: control & 0x80 != 0,
            is_external: is_v6 && control & 0x40 != 0,
            subs,
        })
    }

    fn locator(&mut self) -> Option<Locator> {
        let metric = self.u32()?;
        let [flags, algorithm, len] = self.array()?;
        let bytes = self.take(usize::from(len).div_ceil(8))?;
        let mut address = [0; 16];
        address.get_mut(..bytes.len())?.copy_from_slice(bytes);
        let subs = self.u8()?;
        Some(Locator {
            prefix: Ipv6Net::new(address.into(), len).ok()?.trunc(),
            metric,
            is_down: flags & 0x80 != 0,
            algorithm,
            subs: read_subs(self.take(subs.into())?),
        })
    }

    fn binding(&mut self) -> Option<SidRange> {
        let [flags, _] = self.array()?;
        let count = self.u16()?;
        let len = self.u8()?;
        let bytes = self.take(usize::from(len).div_ceil(8))?;
        let mut address = [0; 16];
        address.get_mut(..bytes.len())?.copy_from_slice(bytes);
        let first = match flags & 0x80 != 0 {
            true => Ipv6Net::new(address.into(), len).ok()?.trunc().into(),
            false => {
                let address = Ipv4Addr::from(*address.first_chunk::<4>()?);
                Ipv4Net::new(address, len).ok()?.trunc().into()
            }
        };
        let subs = read_subs(self.0);
        let mut sids = subs.iter().filter(|(kind, _)| *kind == SUB_PREFIX_SID);
        // An index for the shortest paths
        let index = sids.find_map(|(_, value)| match value[..] {
            [flags, 0, a, b, c, d] if flags & 0x0c == 0 => Some(u32::from_be_bytes([a, b, c, d])),
            _ => None,
        })?;
        Some(SidRange {
            first,
            count: count.into(),
            index,
        })
    }

    fn risks(&mut self) -> Option<Tlv> {
        let to = self.node()?;
        let [standard, other] = self.array()?;
        let applications = self.take(usize::from(standard & 0x7f))?.to_vec();
        self.take(other.into())?;
        let len = self.u8()?;
        let subs = read_subs(self.take(len.into())?);
        let risks = self.0.as_chunks::<4>().0.iter();
        let risks = risks.map(|risk| u32::from_be_bytes(*risk));
        Some(Tlv::Risks(to, applications, subs, risks.collect()))
    }

    fn entry(&mut self) -> Option<Entry> {
        Some(Entry {
            lifetime: self.u16()?,
            id: self.lsp_id()?,
            sequence: self.u32()?,
            checksum: self.u16()?,
        })
    }
}

impl Tlv {
    /// `None` for what is unknown or broken, which others may understand (ISO 10589 9.3).
    fn read(kind: u8, value: &[u8]) -> Option<Self> {
        let mut r = Reader(value);
        let topology = |r: &mut Reader<'_>| r.u16().map(|t| t & TOPOLOGY_MASK);
        Some(match kind {
            TLV_AREAS => Self::Areas(r.all(|r| {
                let len = r.u8()?;
                r.take(len.into()).map(<[u8]>::to_vec)
            })?),
            TLV_REACH_NARROW => {
                let _virtual = r.u8()?;
                Self::Links(BASE, r.all(Reader::narrow_link)?)
            }
            TLV_NEIGHBORS => Self::Neighbors(r.all(Reader::array)?),
            TLV_ENTRIES => Self::Entries(r.all(Reader::entry)?),
            TLV_ORIGINATOR => {
                let _count = r.u8()?;
                Self::Originator(r.all(Reader::array)?)
            }
            TLV_REACH => Self::Links(BASE, r.all(Reader::link)?),
            TLV_REACH_MT => Self::Links(topology(&mut r)?, r.all(Reader::link)?),
            TLV_IP_NARROW => Self::Reachable(BASE, r.all(|r| r.narrow_prefix(false))?),
            TLV_IP_NARROW_EXTERNAL => Self::Reachable(BASE, r.all(|r| r.narrow_prefix(true))?),
            TLV_IP => Self::Reachable(BASE, r.all(|r| r.prefix(false))?),
            TLV_IPV6 => Self::Reachable(BASE, r.all(|r| r.prefix(true))?),
            TLV_IPV6_MT => Self::Reachable(topology(&mut r)?, r.all(|r| r.prefix(true))?),
            TLV_PROTOCOLS => Self::Protocols(value.to_vec()),
            TLV_ADDRESSES => Self::Addresses(r.all(|r| r.u32().map(Into::into))?),
            TLV_ADDRESSES_V6 => Self::AddressesV6(r.all(|r| r.array::<16>().map(Ipv6Addr::from))?),
            TLV_ROUTER_ID => Self::RouterId(r.u32()?.into()),
            TLV_HOSTNAME => {
                let name = String::from_utf8_lossy(value);
                // It ends up on terminals.
                Self::Hostname(name.chars().filter(|c| !c.is_control()).collect())
            }
            TLV_TOPOLOGIES => Self::Topologies(r.all(Reader::u16)?),
            TLV_RESTART => {
                let flags = r.u8()?;
                let acknowledge = (flags & 0x12 != 0).then(|| {
                    let time = r.u16().unwrap_or(0);
                    (r.array().unwrap_or_default(), time)
                });
                Self::Restart(Restart {
                    request: flags & 1 != 0,
                    acknowledge,
                    suppress: flags & 4 != 0,
                    planned: flags & 8 != 0,
                    knows_plan: flags & 0x10 != 0,
                })
            }
            TLV_THREE_WAY => {
                let state = match r.u8()? {
                    0 => Handshake::Up,
                    1 => Handshake::Initializing,
                    2 => Handshake::Down,
                    _ => return None,
                };
                let circuit = r.u32().unwrap_or(0);
                let system = r.array();
                Self::ThreeWay(ThreeWay {
                    state,
                    circuit,
                    neighbor: system.map(|system| (system, r.u32().unwrap_or(0))),
                })
            }
            TLV_CAPABILITY => {
                let router = r.u32()?.into();
                let _flags = r.u8()?;
                Self::Capability(router, read_subs(r.0))
            }
            TLV_LOCATOR => Self::Locators(topology(&mut r)?, r.all(Reader::locator)?),
            TLV_BINDING => Self::Binding(r.binding()?),
            TLV_RISKS => r.risks()?,
            _ => return None,
        })
    }

    /// Only of those that hellos and sequence number PDUs have; LSPs are put together elsewhere.
    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::Areas(areas) => write_all(out, TLV_AREAS, areas.iter().map(|a| write_area(a))),
            Self::Neighbors(all) => write_all(out, TLV_NEIGHBORS, all.iter().map(|m| m.to_vec())),
            Self::Entries(all) => write_all(
                out,
                TLV_ENTRIES,
                all.iter().map(|e| {
                    let mut out = e.lifetime.to_be_bytes().to_vec();
                    out.extend(e.id.bytes());
                    out.extend(e.sequence.to_be_bytes());
                    out.extend(e.checksum.to_be_bytes());
                    out
                }),
            ),
            Self::Originator(all) => {
                let value = [vec![all.len() as u8], all.concat()].concat();
                write_sub(out, TLV_ORIGINATOR, &value);
            }
            Self::Protocols(all) => write_sub(out, TLV_PROTOCOLS, all),
            Self::Addresses(all) => {
                write_all(out, TLV_ADDRESSES, all.iter().map(|a| a.octets().to_vec()));
            }
            Self::AddressesV6(all) => write_all(
                out,
                TLV_ADDRESSES_V6,
                all.iter().map(|a| a.octets().to_vec()),
            ),
            Self::Topologies(all) => {
                write_all(
                    out,
                    TLV_TOPOLOGIES,
                    all.iter().map(|t| t.to_be_bytes().to_vec()),
                );
            }
            Self::Restart(r) => {
                let mut flags = u8::from(r.request) | u8::from(r.suppress) << 2;
                flags |= u8::from(r.planned) << 3 | u8::from(r.knows_plan) << 4;
                flags |= u8::from(r.acknowledge.is_some() && !r.knows_plan) << 1;
                let mut value = vec![flags];
                if let Some((system, time)) = r.acknowledge {
                    value.extend(time.to_be_bytes());
                    value.extend(system);
                }
                write_sub(out, TLV_RESTART, &value);
            }
            Self::ThreeWay(t) => {
                let mut value = vec![match t.state {
                    Handshake::Up => 0,
                    Handshake::Initializing => 1,
                    Handshake::Down => 2,
                }];
                value.extend(t.circuit.to_be_bytes());
                if let Some((system, circuit)) = t.neighbor {
                    value.extend(system);
                    value.extend(circuit.to_be_bytes());
                }
                write_sub(out, TLV_THREE_WAY, &value);
            }
            Self::Links(..)
            | Self::Reachable(..)
            | Self::RouterId(_)
            | Self::Hostname(_)
            | Self::Capability(..)
            | Self::Locators(..)
            | Self::Binding(_)
            | Self::Risks(..) => debug_assert!(false, "only in LSPs"),
        }
    }
}

pub fn write_area(area: &[u8]) -> Vec<u8> {
    [&[area.len() as u8], area].concat()
}

/// In as many TLVs as it takes
fn write_all(out: &mut Vec<u8>, kind: u8, items: impl Iterator<Item = Vec<u8>>) {
    let mut value: Vec<u8> = Vec::new();
    for item in items {
        if value.len() + item.len() > 255 {
            write_sub(out, kind, &value);
            value.clear();
        }
        value.extend(item);
    }
    if !value.is_empty() {
        write_sub(out, kind, &value);
    }
}

pub fn read_tlvs(mut data: &[u8]) -> Option<Vec<Tlv>> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let (kind, value, rest) = split_tlv(data)?;
        out.extend(Tlv::read(kind, value));
        data = rest;
    }
    Some(out)
}

const KIND_HELLO: [u8; 2] = [15, 16];
const KIND_HELLO_LINK: u8 = 17;
const KIND_LSP: [u8; 2] = [18, 20];
const KIND_COMPLETE: [u8; 2] = [24, 25];
const KIND_PARTIAL: [u8; 2] = [26, 27];

/// The length of the header that all PDUs have
const COMMON: usize = 8;
const HEAD_HELLO: usize = 27;
const HEAD_HELLO_LINK: usize = 20;
pub const HEAD_LSP: usize = 27;
const HEAD_COMPLETE: usize = 33;
const HEAD_PARTIAL: usize = 17;
/// Fields of LSPs that are not signed
const AT_LIFETIME: usize = 10;
/// Where the checksum begins to matter
const AT_ID: usize = 12;
const AT_CHECKSUM: usize = 24;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    pub levels: Levels,
    pub system: System,
    /// In seconds
    pub hold: u16,
    pub tlvs: Vec<Tlv>,
}

/// Which levels somebody takes part in
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Levels {
    pub one: bool,
    pub two: bool,
}

impl Levels {
    pub const BOTH: Self = Self {
        one: true,
        two: true,
    };

    pub fn has(self, level: usize) -> bool {
        if level == 0 { self.one } else { self.two }
    }

    pub fn and(self, other: Self) -> Self {
        Self {
            one: self.one && other.one,
            two: self.two && other.two,
        }
    }

    pub fn is_empty(self) -> bool {
        !self.one && !self.two
    }

    fn bits(self) -> u8 {
        u8::from(self.one) | u8::from(self.two) << 1
    }
}

impl fmt::Display for Levels {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.bits() {
            1 => "1",
            2 => "2",
            _ => "1 2",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lsp {
    pub entry: Entry,
    pub flags: u8,
    pub tlvs: Vec<Tlv>,
}

pub const FLAG_ATTACHED: u8 = 0x08;
pub const FLAG_OVERLOAD: u8 = 0x04;

/// `level` is 0 for level 1 and 1 for level 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pdu {
    /// On a network
    Hello {
        level: usize,
        hello: Hello,
        priority: u8,
        /// The network according to its designated router
        network: Node,
    },
    /// On a link between two
    HelloLink {
        hello: Hello,
        circuit: u8,
    },
    Lsp {
        level: usize,
        lsp: Lsp,
    },
    Complete {
        level: usize,
        from: System,
        first: LspId,
        last: LspId,
        entries: Vec<Entry>,
    },
    Partial {
        level: usize,
        from: System,
        entries: Vec<Entry>,
    },
}

/// Fletcher's checksum of everything from the ID on, for the place at `AT_CHECKSUM`
/// (ISO 8473 annex C)
fn checksum(pdu: &[u8]) -> u16 {
    let data = &pdu[AT_ID..];
    let at = AT_CHECKSUM - AT_ID;
    let (mut c0, mut c1) = (0u32, 0u32);
    for (n, byte) in data.iter().enumerate() {
        let is_checksum = (at..at + 2).contains(&n);
        c0 = (c0 + if is_checksum { 0 } else { u32::from(*byte) }) % 255;
        c1 = (c1 + c0) % 255;
    }
    let after = (data.len() - at - 1) as i64;
    let mut x = (after * i64::from(c0) - i64::from(c1)).rem_euclid(255);
    if x == 0 {
        x = 255;
    }
    let mut y = (510 - i64::from(c0) - x).rem_euclid(255);
    if y == 0 {
        y = 255;
    }
    (x as u16) << 8 | y as u16
}

fn is_checksum_valid(pdu: &[u8]) -> bool {
    let (mut c0, mut c1) = (0u32, 0u32);
    for byte in &pdu[AT_ID..] {
        c0 = (c0 + u32::from(*byte)) % 255;
        c1 = (c1 + c0) % 255;
    }
    c0 == 0 && c1 == 0
}

/// Where the digest of a PDU has its place
fn write_auth(out: &mut Vec<u8>, auth: &IsisAuth) {
    match auth {
        IsisAuth::None => {}
        IsisAuth::Password(password) => {
            write_sub(
                out,
                TLV_AUTH,
                &[&[AUTH_PASSWORD], password.as_bytes()].concat(),
            );
        }
        IsisAuth::Md5(_) => write_sub(out, TLV_AUTH, &[&[AUTH_MD5][..], &[0; 16]].concat()),
        IsisAuth::Keys(keys) => {
            let key = &keys[0];
            let mut value = vec![AUTH_KEYS];
            value.extend(key.id.to_be_bytes());
            value.extend(key.padding());
            write_sub(out, TLV_AUTH, &value);
        }
    }
}

pub fn auth_len(auth: &IsisAuth) -> usize {
    let mut out = Vec::new();
    write_auth(&mut out, auth);
    out.len()
}

/// Puts in the length, and what proves who it is from.
fn finish(mut pdu: Vec<u8>, at_len: usize, head: usize, auth: &IsisAuth) -> Vec<u8> {
    let len = pdu.len() as u16;
    pdu[at_len..at_len + 2].copy_from_slice(&len.to_be_bytes());
    let digest = match auth {
        IsisAuth::None | IsisAuth::Password(_) => return pdu,
        IsisAuth::Md5(key) => (3, iris_auth::hmac_md5(key.as_bytes(), &pdu).to_vec()),
        IsisAuth::Keys(keys) => (5, keys[0].sign(&pdu)),
    };
    let (skip, digest) = digest;
    let at = head + skip;
    pdu[at..at + digest.len()].copy_from_slice(&digest);
    pdu
}

/// Whether a PDU proves to be from somebody who knows the password.
fn is_authentic(pdu: &[u8], head: usize, is_lsp: bool, auth: &IsisAuth) -> bool {
    if *auth == IsisAuth::None {
        // Others may be about to switch it on.
        return true;
    }
    let mut at = head;
    let value = loop {
        let Some((kind, value, _)) = pdu.get(at..).and_then(split_tlv) else {
            return false;
        };
        at += 2;
        if kind == TLV_AUTH {
            break value;
        }
        at += value.len();
    };
    let mut signed = pdu.to_vec();
    if is_lsp {
        signed[AT_LIFETIME..AT_LIFETIME + 2].fill(0);
        signed[AT_CHECKSUM..AT_CHECKSUM + 2].fill(0);
    }
    match (auth, value) {
        (IsisAuth::Password(password), [AUTH_PASSWORD, value @ ..]) => {
            equal(password.as_bytes(), value)
        }
        (IsisAuth::Md5(key), [AUTH_MD5, digest @ ..]) if digest.len() == 16 => {
            signed[at + 1..at + 17].fill(0);
            equal(&iris_auth::hmac_md5(key.as_bytes(), &signed), digest)
        }
        (IsisAuth::Keys(keys), [AUTH_KEYS, a, b, digest @ ..]) => {
            let id = u16::from_be_bytes([*a, *b]);
            keys.iter().filter(|k| k.id == id).any(|key| {
                let padding = key.padding();
                let is_long = padding.len() == digest.len();
                is_long && {
                    signed[at + 3..at + 3 + padding.len()].copy_from_slice(&padding);
                    equal(&key.sign(&signed), digest)
                }
            })
        }
        _ => false,
    }
}

fn head(kind: u8, len: usize) -> Vec<u8> {
    // Version 1, IDs of 6 bytes, and up to 3 areas
    vec![0x83, len as u8, 1, 0, kind, 1, 0, 0]
}

fn write_hello(out: &mut Vec<u8>, hello: &Hello) {
    out.push(hello.levels.bits());
    out.extend(hello.system);
    out.extend(hello.hold.to_be_bytes());
    out.extend([0; 2]);
}

/// A PDU of an LSP, whose content is written already. The lifetime can be changed later.
pub fn write_lsp(level: usize, entry: Entry, flags: u8, body: &[u8], auth: &IsisAuth) -> Vec<u8> {
    let mut out = head(KIND_LSP[level], HEAD_LSP);
    out.extend([0; 4]);
    out.extend(entry.id.bytes());
    out.extend(entry.sequence.to_be_bytes());
    out.extend([0; 2]);
    // The kind of router: level 1, or both
    out.push(flags | if level == 0 { 1 } else { 3 });
    write_auth(&mut out, auth);
    out.extend(body);
    let mut out = finish(out, COMMON, HEAD_LSP, auth);
    let sum = checksum(&out);
    out[AT_CHECKSUM..AT_CHECKSUM + 2].copy_from_slice(&sum.to_be_bytes());
    set_lifetime(&mut out, entry.lifetime);
    out
}

pub fn set_lifetime(lsp: &mut [u8], lifetime: u16) {
    lsp[AT_LIFETIME..AT_LIFETIME + 2].copy_from_slice(&lifetime.to_be_bytes());
}

/// What remains of an LSP that is to be forgotten: who it was from, and who says so (RFC 6232)
pub fn write_purge(level: usize, id: LspId, sequence: u32, by: System, auth: &IsisAuth) -> Vec<u8> {
    let entry = Entry {
        lifetime: 0,
        id,
        sequence,
        checksum: 0,
    };
    let mut body = Vec::new();
    Tlv::Originator(vec![by]).write(&mut body);
    write_lsp(level, entry, 0, &body, auth)
}

impl Pdu {
    /// `pad_to`: the length to fill a hello up to, to find out if such packets arrive.
    pub fn write(&self, auth: &IsisAuth, pad_to: usize) -> Vec<u8> {
        let write_tlvs = |out: &mut Vec<u8>, tlvs: &[Tlv]| {
            write_auth(out, auth);
            for tlv in tlvs {
                tlv.write(out);
            }
            while out.len() + 2 <= pad_to {
                let len = (pad_to - out.len() - 2).min(255);
                write_sub(out, TLV_PADDING, &vec![0; len]);
            }
        };
        match self {
            Self::Hello {
                level,
                hello,
                priority,
                network,
            } => {
                let mut out = head(KIND_HELLO[*level], HEAD_HELLO);
                write_hello(&mut out, hello);
                out.push(*priority);
                out.extend(network.bytes());
                write_tlvs(&mut out, &hello.tlvs);
                finish(out, COMMON + 9, HEAD_HELLO, auth)
            }
            Self::HelloLink { hello, circuit } => {
                let mut out = head(KIND_HELLO_LINK, HEAD_HELLO_LINK);
                write_hello(&mut out, hello);
                out.push(*circuit);
                write_tlvs(&mut out, &hello.tlvs);
                finish(out, COMMON + 9, HEAD_HELLO_LINK, auth)
            }
            Self::Lsp { level, lsp } => {
                let mut body = Vec::new();
                for tlv in &lsp.tlvs {
                    tlv.write(&mut body);
                }
                write_lsp(*level, lsp.entry, lsp.flags, &body, auth)
            }
            Self::Complete {
                level,
                from,
                first,
                last,
                entries,
            } => {
                let mut out = head(KIND_COMPLETE[*level], HEAD_COMPLETE);
                out.extend([0; 2]);
                out.extend(Node::router(*from).bytes());
                out.extend(first.bytes());
                out.extend(last.bytes());
                write_tlvs(&mut out, &[Tlv::Entries(entries.clone())]);
                finish(out, COMMON, HEAD_COMPLETE, auth)
            }
            Self::Partial {
                level,
                from,
                entries,
            } => {
                let mut out = head(KIND_PARTIAL[*level], HEAD_PARTIAL);
                out.extend([0; 2]);
                out.extend(Node::router(*from).bytes());
                write_tlvs(&mut out, &[Tlv::Entries(entries.clone())]);
                finish(out, COMMON, HEAD_PARTIAL, auth)
            }
        }
    }

    /// Reads a PDU. `link` is the authentication for hellos, and `levels` that for the rest.
    /// `None`: it is not for us, broken or not authentic.
    pub fn read(data: &[u8], link: &IsisAuth, levels: [&IsisAuth; 2]) -> Option<(Self, Vec<u8>)> {
        let [0x83, head, 1, 0 | 6, kind, 1, _, 0 | 3] = *data.first_chunk::<COMMON>()? else {
            return None;
        };
        let kind = kind & 0x1f;
        let head = usize::from(head);
        let level_of = |kinds: [u8; 2]| kinds.iter().position(|k| *k == kind);
        let is_hello = kind == KIND_HELLO_LINK || level_of(KIND_HELLO).is_some();
        let at_len = if is_hello { COMMON + 9 } else { COMMON };
        let len = u16::from_be_bytes(*data.get(at_len..)?.first_chunk()?);
        // Short frames have padding.
        let data = data.get(..len.into())?;
        let mut r = Reader(data.get(COMMON..head)?);
        let body = &data[head..];
        let check = |auth, is_lsp| is_authentic(data, head, is_lsp, auth).then_some(());
        let entries = || {
            let tlvs = read_tlvs(body)?.into_iter();
            let all = tlvs.filter_map(|tlv| match tlv {
                Tlv::Entries(all) => Some(all),
                _ => None,
            });
            Some(all.flatten().collect())
        };
        let pdu = if is_hello {
            check(link, false)?;
            let bits = r.u8()?;
            let hello = Hello {
                levels: Levels {
                    one: bits & 1 != 0,
                    two: bits & 2 != 0,
                },
                system: r.array()?,
                hold: r.u16()?,
                tlvs: read_tlvs(body)?,
            };
            r.u16()?;
            match level_of(KIND_HELLO) {
                Some(level) => Self::Hello {
                    level,
                    hello,
                    priority: r.u8()? & 0x7f,
                    network: r.node()?,
                },
                None => Self::HelloLink {
                    hello,
                    circuit: r.u8()?,
                },
            }
        } else if let Some(level) = level_of(KIND_LSP) {
            if head < HEAD_LSP {
                return None;
            }
            check(levels[level], true)?;
            r.u16()?;
            let entry = r.entry()?;
            // Of what is to be forgotten, there may only be the header (ISO 10589 7.3.16.4).
            if entry.lifetime != 0 && !is_checksum_valid(data) {
                return None;
            }
            Self::Lsp {
                level,
                lsp: Lsp {
                    entry,
                    flags: r.u8()?,
                    tlvs: read_tlvs(body)?,
                },
            }
        } else if let Some(level) = level_of(KIND_COMPLETE) {
            check(levels[level], false)?;
            r.u16()?;
            Self::Complete {
                level,
                from: r.node()?.system,
                first: r.lsp_id()?,
                last: r.lsp_id()?,
                entries: entries()?,
            }
        } else {
            let level = level_of(KIND_PARTIAL)?;
            check(levels[level], false)?;
            r.u16()?;
            Self::Partial {
                level,
                from: r.node()?.system,
                entries: entries()?,
            }
        };
        Some((pdu, data.to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use iris_auth::{IsisKey, MacAlgorithm};

    use super::*;

    fn id(n: u8) -> LspId {
        LspId {
            node: Node {
                system: [n; 6],
                circuit: n,
            },
            part: 1,
        }
    }

    fn auths() -> [IsisAuth; 4] {
        let key = IsisKey {
            id: 300,
            algorithm: MacAlgorithm::HmacSha256,
            key: "secret".into(),
        };
        [
            IsisAuth::None,
            IsisAuth::Password("secret".into()),
            IsisAuth::Md5("secret".into()),
            IsisAuth::Keys(vec![key]),
        ]
    }

    #[test]
    fn iso10589_pdus_survive() {
        let hello = Hello {
            levels: Levels::BOTH,
            system: [1, 2, 3, 4, 5, 6],
            hold: 30,
            tlvs: vec![
                Tlv::Areas(vec![vec![0x49, 0, 1], vec![0x49]]),
                Tlv::Protocols(vec![IPV4, IPV6]),
                Tlv::Neighbors(vec![[7; 6]; 60]),
                Tlv::Addresses(vec![Ipv4Addr::LOCALHOST]),
                Tlv::AddressesV6(vec![Ipv6Addr::LOCALHOST]),
                Tlv::Topologies(vec![0, 2]),
                Tlv::Restart(Restart {
                    request: true,
                    acknowledge: Some(([9; 6], 20)),
                    suppress: true,
                    planned: true,
                    knows_plan: false,
                }),
                Tlv::ThreeWay(ThreeWay {
                    state: Handshake::Initializing,
                    circuit: 5,
                    neighbor: Some(([8; 6], 9)),
                }),
            ],
        };
        let entries = (0..40).map(|n| Entry {
            lifetime: 9,
            id: id(n),
            sequence: 77,
            checksum: 5,
        });
        let entries: Vec<_> = entries.collect();
        let pdus = [
            Pdu::Hello {
                level: 1,
                hello: hello.clone(),
                priority: 64,
                network: id(3).node,
            },
            Pdu::HelloLink { hello, circuit: 4 },
            Pdu::Complete {
                level: 0,
                from: [1; 6],
                first: LspId::default(),
                last: LspId::LAST,
                entries: entries.clone(),
            },
            Pdu::Partial {
                level: 1,
                from: [1; 6],
                entries,
            },
        ];
        for pdu in pdus {
            for auth in &auths() {
                let is_hello = matches!(pdu, Pdu::Hello { .. } | Pdu::HelloLink { .. });
                let written = pdu.write(auth, if is_hello { 1497 } else { 0 });
                assert!(!is_hello || (1496..=1497).contains(&written.len()));
                let (read, _) = Pdu::read(&written, auth, [auth, auth]).unwrap();
                match (&read, &pdu) {
                    // It took more than one TLV.
                    (Pdu::Hello { hello, .. } | Pdu::HelloLink { hello, .. }, _) => {
                        assert_eq!(hello.tlvs.len(), 9);
                    }
                    _ => assert_eq!(read, pdu),
                }
                for other in auths().iter().filter(|a| *a != auth) {
                    let read = Pdu::read(&written, other, [other, other]);
                    assert_eq!(read.is_some(), *other == IsisAuth::None);
                }
                for len in 0..written.len() {
                    let part = &written[..len];
                    assert_eq!(Pdu::read(part, auth, [auth, auth]), None);
                }
            }
        }
    }

    #[test]
    fn lsps_survive() {
        let entry = Entry {
            lifetime: 1200,
            id: id(5),
            sequence: 9,
            checksum: 0,
        };
        let subs = vec![(1, vec![0, 0, 0, 7])];
        let link = Link {
            to: id(1).node,
            metric: 100_000,
            subs: subs.clone(),
        };
        let reachable = |prefix: &str| Reachable {
            prefix: prefix.parse().unwrap(),
            metric: 70_000,
            is_down: true,
            is_external: prefix.contains(':'),
            subs: subs.clone(),
        };
        let (v4, v6) = (reachable("10.1.128.0/17"), reachable("2001:db8::/33"));
        let mut body = Vec::new();
        write_sub(&mut body, TLV_REACH, &link.write());
        write_sub(&mut body, TLV_REACH_NARROW, &{
            let mut value = vec![0];
            value.extend(link.write_narrow());
            value
        });
        write_sub(&mut body, TLV_IP, &v4.write());
        write_sub(&mut body, TLV_IPV6, &v6.write());
        write_sub(
            &mut body,
            TLV_IPV6_MT,
            &[&[0xf0, 2], &v6.write()[..]].concat(),
        );
        write_sub(&mut body, TLV_IP_NARROW, &v4.write_narrow().unwrap());
        write_sub(&mut body, 250, &[1, 2, 3]);
        for auth in &auths() {
            let mut written = write_lsp(1, entry, FLAG_OVERLOAD, &body, auth);
            // Routers on the way change it.
            set_lifetime(&mut written, 700);
            let (read, raw) = Pdu::read(&written, auth, [auth, auth]).unwrap();
            assert_eq!(raw, written);
            let Pdu::Lsp { level: 1, lsp } = read else {
                panic!("{read:?}");
            };
            assert_eq!(lsp.entry.lifetime, 700);
            assert_eq!(lsp.flags, FLAG_OVERLOAD | 3);
            let short = Reachable {
                metric: 63,
                subs: Vec::new(),
                ..v4.clone()
            };
            let narrow = Link {
                metric: 63,
                subs: Vec::new(),
                ..link.clone()
            };
            let wanted = [
                Tlv::Links(0, vec![link.clone()]),
                Tlv::Links(0, vec![narrow]),
                Tlv::Reachable(0, vec![v4.clone()]),
                Tlv::Reachable(0, vec![v6.clone()]),
                Tlv::Reachable(2, vec![v6.clone()]),
                Tlv::Reachable(0, vec![short]),
            ];
            assert_eq!(lsp.tlvs, wanted);
            for at in AT_ID..written.len() {
                let mut broken = written.clone();
                broken[at] ^= 1;
                assert_eq!(Pdu::read(&broken, auth, [auth, auth]), None, "{at}");
            }
        }
    }

    #[test]
    fn names() {
        let next = LspId {
            part: 0xff,
            ..id(1)
        };
        assert_eq!(next.next().to_string(), "0101.0101.0101.02-00");
    }
}
