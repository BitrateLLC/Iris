//! The bodies of LSAs, in a form that is the same for both versions of OSPF.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net};

use crate::packet::{Lsa, LsaHeader, LsaKey, OPTION_NP, Reader, Version};

/// This metric means unreachable.
pub const INFINITY: u32 = 0xff_ffff;

pub const ROUTER_BORDER: u8 = 0x01;
/// The end of a virtual link through the area
pub const ROUTER_VIRTUAL: u8 = 0x04;
pub const ROUTER_EXTERNAL: u8 = 0x02;
/// Translates type-7 LSAs whoever else could (RFC 3101).
pub const ROUTER_TRANSLATES: u8 = 0x10;

/// Version 3: this prefix is an address of the router itself.
pub const PREFIX_LOCAL: u8 = 0x02;
/// Version 3: not for unicast.
pub const PREFIX_NO_UNICAST: u8 = 0x01;
/// Version 3: a type-7 LSA is to be translated.
pub const PREFIX_PROPAGATE: u8 = 0x08;

/// What an LSA is about. The numbers are those of version 2 where it has the type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Router,
    Network,
    /// Networks and AS boundary routers of other areas (types 3 and 4)
    InterPrefix,
    InterRouter,
    External,
    Nssa,
    /// Version 3
    Link,
    IntraPrefix,
    /// A graceful restart (RFC 3623, RFC 5187)
    Grace,
    /// Version 2: about routers, prefixes or links, for segment routing (RFC 7684, RFC 7770)
    Extension,
    /// Version 3, for SRv6: about routers (RFC 7770), their links (RFC 8362) and locators
    /// (RFC 9513)
    RouterInformation,
    ExtendedRouter,
    /// Version 3: prefixes with segments (RFC 8362, RFC 8666)
    ExtendedPrefix,
    ExtendedInterPrefix,
    ExtendedInterRouter,
    ExtendedExternal,
    Locator,
    ExternalLocator,
    /// Version 3 (RFC 5329)
    TrafficEngineering,
    /// Only stored and passed on
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flooding {
    Link,
    Area,
    As,
}

impl Kind {
    pub fn of(version: Version, key: &LsaKey) -> Self {
        match (version, key.kind) {
            (Version::V2, 1) | (_, 0x2001) => Self::Router,
            (Version::V2, 2) | (_, 0x2002) => Self::Network,
            (Version::V2, 3) | (_, 0x2003) => Self::InterPrefix,
            (Version::V2, 4) | (_, 0x2004) => Self::InterRouter,
            (Version::V2, 5) | (_, 0x4005) => Self::External,
            (Version::V2, 7) | (_, 0x2007) => Self::Nssa,
            (_, 0x0008) => Self::Link,
            (_, 0x2009) => Self::IntraPrefix,
            (Version::V2, 9) if key.id.octets()[0] == 3 => Self::Grace,
            (Version::V2, 10 | 11) if matches!(key.id.octets()[0], 1 | 4 | 7 | 8 | 11) => {
                Self::Extension
            }
            (Version::V2, _) => Self::Other,
            (_, 0x000b) => Self::Grace,
            (_, 0xa00c) => Self::RouterInformation,
            (_, 0xa021) => Self::ExtendedRouter,
            (_, 0xa029) => Self::ExtendedPrefix,
            (_, 0xa023) => Self::ExtendedInterPrefix,
            (_, 0xc025) => Self::ExtendedExternal,
            (_, 0xa024) => Self::ExtendedInterRouter,
            (_, 0xa00a) => Self::TrafficEngineering,
            (_, 0xa02a) => Self::Locator,
            (_, 0xc02a) => Self::ExternalLocator,
            _ => Self::Other,
        }
    }

    /// The LS type to send. Not for `Other`.
    pub fn number(self, version: Version) -> u16 {
        let (v2, v3) = match self {
            Self::Router => (1, 0x2001),
            Self::Network => (2, 0x2002),
            Self::InterPrefix => (3, 0x2003),
            Self::InterRouter => (4, 0x2004),
            Self::External => (5, 0x4005),
            Self::Nssa => (7, 0x2007),
            Self::Link => (0, 0x0008),
            Self::IntraPrefix => (0, 0x2009),
            Self::Grace => (9, 0x000b),
            Self::Extension => (10, 0),
            Self::RouterInformation => (0, 0xa00c),
            Self::ExtendedRouter => (0, 0xa021),
            Self::ExtendedPrefix => (0, 0xa029),
            Self::ExtendedInterPrefix => (0, 0xa023),
            Self::ExtendedInterRouter => (0, 0xa024),
            Self::ExtendedExternal => (0, 0xc025),
            Self::Locator => (0, 0xa02a),
            Self::ExternalLocator => (0, 0xc02a),
            Self::TrafficEngineering => (0, 0xa00a),
            Self::Other => (0, 0),
        };
        if version == Version::V2 { v2 } else { v3 }
    }
}

/// How far an LSA is flooded; `None` if its type is unknown and must not be passed on.
pub fn flooding(version: Version, number: u16) -> Option<Flooding> {
    match version {
        Version::V2 => match number {
            1..=4 | 7 | 10 => Some(Flooding::Area),
            5 | 11 => Some(Flooding::As),
            9 => Some(Flooding::Link),
            _ => None,
        },
        _ => {
            // The highest bit says whether to store an LSA of an unknown type (RFC 5340 A.4.2.1).
            let known = matches!(number & 0x1fff, 1..=9 | 11);
            match number >> 13 & 3 {
                _ if !known && number & 0x8000 == 0 => Some(Flooding::Link),
                0 => Some(Flooding::Link),
                1 => Some(Flooding::Area),
                2 => Some(Flooding::As),
                _ => None,
            }
        }
    }
}

/// Opaque LSAs only go to neighbors that want them (RFC 5250).
pub fn is_opaque(version: Version, number: u16) -> bool {
    version == Version::V2 && (9..=11).contains(&number)
}

/// A transit network: `id` is the ID of its network LSA. Version 2 does not say in links who
/// originated that, so `router` is `0.0.0.0` there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct NetworkId {
    pub router: Ipv4Addr,
    pub id: Ipv4Addr,
}

impl NetworkId {
    pub fn of(version: Version, key: &LsaKey) -> Self {
        Self {
            router: match version {
                Version::V2 => Ipv4Addr::UNSPECIFIED,
                _ => key.router,
            },
            id: key.id,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkTo {
    Router(Ipv4Addr),
    Network(NetworkId),
    /// Version 2
    Stub(Ipv4Net),
    /// The other end of a virtual link
    Virtual(Ipv4Addr),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Link {
    pub to: LinkTo,
    /// Our side: the address in version 2 (or the index if there is none), the index in version 3
    pub own: u32,
    /// Version 3: the index on the other side, for a link to a router
    pub peer: u32,
    pub metric: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterBody {
    pub flags: u8,
    /// Version 3
    pub options: u32,
    pub links: Vec<Link>,
}

impl RouterBody {
    pub fn write(&self, version: Version) -> Vec<u8> {
        let mut out = vec![self.flags];
        match version {
            Version::V2 => {
                out.push(0);
                out.extend((self.links.len() as u16).to_be_bytes());
            }
            _ => out.extend(&self.options.to_be_bytes()[1..]),
        }
        for link in &self.links {
            let metric = link.metric.to_be_bytes();
            match version {
                Version::V2 => {
                    let (kind, id, data) = match link.to {
                        LinkTo::Router(r) => (1, r, link.own.into()),
                        LinkTo::Network(n) => (2, n.id, link.own.into()),
                        LinkTo::Stub(net) => (3, net.network(), net.netmask()),
                        LinkTo::Virtual(r) => (4, r, link.own.into()),
                    };
                    out.extend(id.octets());
                    out.extend(data.octets());
                    out.extend([kind, 0, metric[0], metric[1]]);
                }
                _ => {
                    let (kind, peer, router) = match link.to {
                        LinkTo::Router(r) => (1, link.peer, r),
                        LinkTo::Network(n) => (2, n.id.into(), n.router),
                        LinkTo::Virtual(r) => (4, link.peer, r),
                        LinkTo::Stub(_) => continue,
                    };
                    out.extend([kind, 0, metric[0], metric[1]]);
                    out.extend(link.own.to_be_bytes());
                    out.extend(peer.to_be_bytes());
                    out.extend(router.octets());
                }
            }
        }
        out
    }

    pub fn read(version: Version, lsa: &Lsa) -> Option<Self> {
        let mut r = Reader(&lsa.body);
        let word = r.u32()?;
        let mut body = Self {
            flags: (word >> 24) as u8,
            options: word & 0xff_ffff,
            links: Vec::new(),
        };
        if version == Version::V2 {
            for _ in 0..word & 0xffff {
                let (id, data) = (r.id()?, r.id()?);
                let (kind, tos_metrics) = (r.u8()?, r.u8()?);
                let metric = r.u16()?;
                r.take(usize::from(tos_metrics) * 4)?;
                let network = NetworkId {
                    router: Ipv4Addr::UNSPECIFIED,
                    id,
                };
                body.links.push(Link {
                    to: match kind {
                        1 => LinkTo::Router(id),
                        2 => LinkTo::Network(network),
                        3 => LinkTo::Stub(Ipv4Net::with_netmask(id, data).ok()?.trunc()),
                        4 => LinkTo::Virtual(id),
                        _ => continue,
                    },
                    own: data.into(),
                    peer: 0,
                    metric,
                });
            }
            return Some(body);
        }
        while !r.0.is_empty() {
            let (kind, _, metric) = (r.u8()?, r.u8()?, r.u16()?);
            let (own, peer, router) = (r.u32()?, r.u32()?, r.id()?);
            let network = NetworkId {
                router,
                id: peer.into(),
            };
            body.links.push(Link {
                to: match kind {
                    1 => LinkTo::Router(router),
                    2 => LinkTo::Network(network),
                    4 => LinkTo::Virtual(router),
                    _ => continue,
                },
                own,
                peer,
                metric,
            });
        }
        Some(body)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkBody {
    /// Version 2
    pub prefix: Option<Ipv4Net>,
    /// Version 3
    pub options: u32,
    pub routers: Vec<Ipv4Addr>,
}

impl NetworkBody {
    pub fn write(&self) -> Vec<u8> {
        let mut out = match self.prefix {
            Some(net) => net.netmask().octets().to_vec(),
            None => self.options.to_be_bytes().to_vec(),
        };
        out.extend(self.routers.iter().flat_map(|r| r.octets()));
        out
    }

    pub fn read(version: Version, lsa: &Lsa) -> Option<Self> {
        let mut r = Reader(&lsa.body);
        let word = r.u32()?;
        let v2 = version == Version::V2;
        Some(Self {
            prefix: if v2 {
                let net = Ipv4Net::with_netmask(lsa.header.key.id, word.into());
                Some(net.ok()?.trunc())
            } else {
                None
            },
            options: if v2 { 0 } else { word & 0xff_ffff },
            routers: r.all(Reader::id)?,
        })
    }
}

/// A network of another area.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterPrefixBody {
    pub prefix: IpNet,
    pub metric: u32,
}

impl InterPrefixBody {
    pub fn write(&self, version: Version) -> Vec<u8> {
        match self.prefix {
            IpNet::V4(net) if version == Version::V2 => {
                let mut out = net.netmask().octets().to_vec();
                out.extend(self.metric.to_be_bytes());
                out
            }
            net => {
                let mut out = self.metric.to_be_bytes().to_vec();
                write_prefix(net, 0, 0, &mut out);
                out
            }
        }
    }

    pub fn read(version: Version, lsa: &Lsa) -> Option<Self> {
        let mut r = Reader(&lsa.body);
        let word = r.u32()?;
        Some(match version {
            Version::V2 => Self {
                prefix: v4_prefix(&lsa.header, word)?,
                metric: r.u32()? & INFINITY,
            },
            _ => Self {
                metric: word & INFINITY,
                prefix: read_prefix(version, &mut r)?.0,
            },
        })
    }
}

/// An AS boundary router of another area.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterRouterBody {
    pub router: Ipv4Addr,
    pub metric: u32,
}

impl InterRouterBody {
    /// `options` are those of the router itself.
    pub fn write(&self, version: Version, options: u32) -> Vec<u8> {
        let words = match version {
            Version::V2 => vec![0, self.metric],
            _ => vec![options, self.metric, self.router.into()],
        };
        words.into_iter().flat_map(u32::to_be_bytes).collect()
    }

    pub fn read(version: Version, lsa: &Lsa) -> Option<Self> {
        let mut r = Reader(&lsa.body);
        r.u32()?;
        let metric = r.u32()? & INFINITY;
        Some(Self {
            router: match version {
                Version::V2 => lsa.header.key.id,
                _ => r.id()?,
            },
            metric,
        })
    }
}

/// A route from outside, in a type-5 or type-7 LSA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExternalBody {
    pub prefix: IpNet,
    pub metric: u32,
    /// The metric is not comparable to those of links.
    pub type2: bool,
    pub forward: Option<IpAddr>,
    pub tag: u32,
    /// A type-7 LSA is to be translated into a type-5 LSA.
    pub propagate: bool,
}

impl ExternalBody {
    /// The options for the header of version 2 are `options`, or with [`OPTION_NP`].
    pub fn write(&self, version: Version, options: u8) -> (u8, Vec<u8>) {
        let mut out = Vec::new();
        match self.prefix {
            IpNet::V4(net) if version == Version::V2 => {
                out.extend(net.netmask().octets());
                out.extend((u32::from(self.type2) << 31 | self.metric).to_be_bytes());
                match self.forward {
                    Some(IpAddr::V4(ip)) => out.extend(ip.octets()),
                    _ => out.extend([0; 4]),
                }
                out.extend(self.tag.to_be_bytes());
            }
            net => {
                let forward = self.forward.map(write_address);
                let flags = u32::from(self.type2) << 26
                    | u32::from(forward.is_some()) << 25
                    | u32::from(self.tag != 0) << 24;
                out.extend((flags | self.metric).to_be_bytes());
                let propagate = if self.propagate { PREFIX_PROPAGATE } else { 0 };
                write_prefix(net, propagate, 0, &mut out);
                out.extend(forward.iter().flatten());
                if self.tag != 0 {
                    out.extend(self.tag.to_be_bytes());
                }
            }
        }
        let propagate = if self.propagate { OPTION_NP as u8 } else { 0 };
        (options | propagate, out)
    }

    pub fn read(version: Version, lsa: &Lsa) -> Option<Self> {
        let mut r = Reader(&lsa.body);
        let word = r.u32()?;
        if version == Version::V2 {
            let prefix = v4_prefix(&lsa.header, word)?;
            let metric = r.u32()?;
            let forward = r.id()?;
            return Some(Self {
                prefix,
                metric: metric & INFINITY,
                type2: metric >> 31 != 0,
                forward: (!forward.is_unspecified()).then_some(forward.into()),
                tag: r.u32()?,
                propagate: u32::from(lsa.header.options) & OPTION_NP != 0,
            });
        }
        let has = |bit: u32| word >> bit & 1 != 0;
        let (prefix, options, _) = read_prefix(version, &mut r)?;
        Some(Self {
            prefix,
            metric: word & INFINITY,
            type2: has(26),
            forward: if has(25) {
                Some(read_address(version, &mut r)?)
            } else {
                None
            },
            tag: if has(24) { r.u32()? } else { 0 },
            propagate: options & PREFIX_PROPAGATE != 0,
        })
    }
}

/// Version 3: what a router tells the others on a link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkBody {
    pub priority: u8,
    pub options: u32,
    /// The link-local address, or for IPv4 the one there
    pub address: IpAddr,
    pub prefixes: Vec<(IpNet, u8)>,
}

impl LinkBody {
    pub fn write(&self) -> Vec<u8> {
        let word = u32::from(self.priority) << 24 | self.options;
        let mut out = word.to_be_bytes().to_vec();
        out.extend(write_address(self.address));
        out.extend((self.prefixes.len() as u32).to_be_bytes());
        for (net, options) in &self.prefixes {
            write_prefix(*net, *options, 0, &mut out);
        }
        out
    }

    pub fn read(version: Version, lsa: &Lsa) -> Option<Self> {
        let mut r = Reader(&lsa.body);
        let word = r.u32()?;
        let address = read_address(version, &mut r)?;
        let count = r.u32()?;
        let mut prefixes = Vec::new();
        for _ in 0..count {
            let (net, options, _) = read_prefix(version, &mut r)?;
            prefixes.push((net, options));
        }
        Some(Self {
            priority: (word >> 24) as u8,
            options: word & 0xff_ffff,
            address,
            prefixes,
        })
    }
}

/// Version 3: the prefixes of a router or a transit network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntraPrefixBody {
    /// The router or network LSA that they belong to
    pub of: LsaKey,
    /// With their options and metrics
    pub prefixes: Vec<(IpNet, u8, u16)>,
}

impl IntraPrefixBody {
    pub fn write(&self) -> Vec<u8> {
        let mut out = (self.prefixes.len() as u16).to_be_bytes().to_vec();
        out.extend(self.of.kind.to_be_bytes());
        out.extend(self.of.id.octets());
        out.extend(self.of.router.octets());
        for (net, options, metric) in &self.prefixes {
            write_prefix(*net, *options, *metric, &mut out);
        }
        out
    }

    pub fn read(version: Version, lsa: &Lsa) -> Option<Self> {
        let mut r = Reader(&lsa.body);
        let count = r.u16()?;
        let of = LsaKey {
            kind: r.u16()?,
            id: r.id()?,
            router: r.id()?,
        };
        let mut prefixes = Vec::new();
        for _ in 0..count {
            prefixes.push(read_prefix(version, &mut r)?);
        }
        Some(Self { of, prefixes })
    }
}

/// The body of a grace LSA for a restart of the software, with the address in version 2.
pub fn write_grace(period: u32, address: Option<Ipv4Addr>) -> Vec<u8> {
    let mut out = vec![0, 1, 0, 4];
    out.extend(period.to_be_bytes());
    out.extend([0, 2, 0, 1, 1, 0, 0, 0]);
    if let Some(address) = address {
        out.extend([0, 3, 0, 4]);
        out.extend(address.octets());
    }
    out
}

/// How long the originator of a grace LSA may take to restart, and its address, by which it is
/// known on a broadcast network of version 2.
pub fn grace_period(lsa: &Lsa) -> Option<(u32, Option<Ipv4Addr>)> {
    let mut r = Reader(&lsa.body);
    let (mut period, mut address) = (None, None);
    while !r.0.is_empty() {
        let (kind, len) = (r.u16()?, usize::from(r.u16()?));
        let mut value = Reader(r.take(len)?);
        r.take((len.next_multiple_of(4) - len).min(r.0.len()));
        match (kind, len) {
            (1, 4) => period = value.u32(),
            (3, 4) => address = value.id(),
            _ => {}
        }
    }
    Some((period?, address))
}

/// Whether the body makes sense, as far as Iris reads it.
pub fn is_valid(version: Version, lsa: &Lsa) -> bool {
    match Kind::of(version, &lsa.header.key) {
        Kind::Router => RouterBody::read(version, lsa).is_some(),
        Kind::Network => NetworkBody::read(version, lsa).is_some(),
        Kind::InterPrefix => InterPrefixBody::read(version, lsa).is_some(),
        Kind::InterRouter => InterRouterBody::read(version, lsa).is_some(),
        Kind::External | Kind::Nssa => ExternalBody::read(version, lsa).is_some(),
        Kind::Link => LinkBody::read(version, lsa).is_some(),
        Kind::IntraPrefix => IntraPrefixBody::read(version, lsa).is_some(),
        Kind::Grace => grace_period(lsa).is_some(),
        // What cannot be read in there is left out later.
        Kind::Extension
        | Kind::RouterInformation
        | Kind::ExtendedRouter
        | Kind::ExtendedPrefix
        | Kind::ExtendedInterPrefix
        | Kind::ExtendedInterRouter
        | Kind::ExtendedExternal
        | Kind::TrafficEngineering
        | Kind::Locator
        | Kind::ExternalLocator
        | Kind::Other => true,
    }
}

fn v4_prefix(header: &LsaHeader, mask: u32) -> Option<IpNet> {
    let net = Ipv4Net::with_netmask(header.key.id, mask.into()).ok()?;
    Some(net.trunc().into())
}

/// The octets of a network, for version 3
fn octets(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    }
}

/// An address in the 16 bytes that version 3 has for it (RFC 5838 2.5)
fn write_address(address: IpAddr) -> [u8; 16] {
    let mut out = [0; 16];
    let octets = octets(address);
    out[..octets.len()].copy_from_slice(&octets);
    out
}

fn read_address(version: Version, r: &mut Reader<'_>) -> Option<IpAddr> {
    let bytes = <[u8; 16]>::try_from(r.take(16)?).ok()?;
    Some(match version {
        Version::V3Ipv4 => Ipv4Addr::from(*bytes.first_chunk()?).into(),
        _ => Ipv6Addr::from(bytes).into(),
    })
}

pub(crate) fn write_prefix(net: IpNet, options: u8, metric: u16, out: &mut Vec<u8>) {
    out.extend([net.prefix_len(), options]);
    out.extend(metric.to_be_bytes());
    let len = usize::from(net.prefix_len()).div_ceil(32) * 4;
    out.extend(&octets(net.network())[..len]);
}

/// A prefix, its options, and its metric if it has one. Those of the wrong family make the whole
/// LSA useless.
pub(crate) fn read_prefix(version: Version, r: &mut Reader<'_>) -> Option<(IpNet, u8, u16)> {
    let (len, options, metric) = (r.u8()?, r.u8()?, r.u16()?);
    let bytes = r.take(usize::from(len).div_ceil(32) * 4)?;
    let mut addr = [0; 16];
    addr.get_mut(..bytes.len())?.copy_from_slice(bytes);
    let address = read_address(version, &mut Reader(&addr))?;
    let net = IpNet::new(address, len).ok()?;
    Some((net.trunc(), options, metric))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::INITIAL_SEQ;

    #[test]
    fn bodies_of_version_3_survive_being_written_and_read() {
        let id = |n| Ipv4Addr::new(10, 0, 0, n);
        let v3 = Version::V3;
        let lsa = |kind: Kind, body| {
            let key = LsaKey {
                kind: kind.number(v3),
                id: id(9),
                router: id(1),
            };
            assert_eq!(Kind::of(v3, &key), kind);
            let lsa = Lsa::new(v3, 0, key, INITIAL_SEQ, body);
            assert!(is_valid(v3, &lsa));
            lsa
        };
        let link = |to, own, peer| Link {
            to,
            own,
            peer,
            metric: 10,
        };
        let network = NetworkId {
            router: id(2),
            id: 4.into(),
        };
        let router = RouterBody {
            flags: ROUTER_BORDER,
            options: 0x13,
            links: vec![
                link(LinkTo::Router(id(2)), 3, 7),
                link(LinkTo::Network(network), 5, 4),
            ],
        };
        let read = RouterBody::read(v3, &lsa(Kind::Router, router.write(v3)));
        assert_eq!(read, Some(router));

        let prefix: IpNet = "2001:db8:0:8000::/49".parse().unwrap();
        let external = ExternalBody {
            prefix,
            metric: 20,
            type2: true,
            forward: Some("2001:db8::1".parse().unwrap()),
            tag: 7,
            propagate: true,
        };
        let read = ExternalBody::read(v3, &lsa(Kind::Nssa, external.write(v3, 0).1));
        assert_eq!(read, Some(external));

        let intra = IntraPrefixBody {
            of: lsa(Kind::Router, vec![0; 4]).header.key,
            prefixes: vec![(prefix, PREFIX_LOCAL, 5), ("::/0".parse().unwrap(), 0, 9)],
        };
        let read = IntraPrefixBody::read(v3, &lsa(Kind::IntraPrefix, intra.write()));
        assert_eq!(read, Some(intra));

        let link = LinkBody {
            priority: 1,
            options: 0x13,
            address: "fe80::1".parse().unwrap(),
            prefixes: vec![(prefix, 0)],
        };
        assert_eq!(
            LinkBody::read(v3, &lsa(Kind::Link, link.write())),
            Some(link)
        );
    }
}
