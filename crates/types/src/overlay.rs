//! What BGP routes are about that lead into virtual networks instead of the internet: VPNs
//! (RFC 4364, RFC 4659), Ethernet (RFC 7432, RFC 9136), and the families that go with them, the
//! route targets that somebody wants (RFC 4684) and SR policies (RFC 9830).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::{NetAddr, format_ext_community};

/// Address families of BGP
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OverlayFamily {
    /// First, so that neighbors know it before they send routes
    RouteTargets,
    Vpn4,
    Vpn6,
    Evpn,
    Policy4,
    Policy6,
}

impl OverlayFamily {
    pub const ALL: [Self; 6] = [
        Self::RouteTargets,
        Self::Vpn4,
        Self::Vpn6,
        Self::Evpn,
        Self::Policy4,
        Self::Policy6,
    ];

    /// The numbers of IANA
    pub fn afi_safi(self) -> (u16, u8) {
        match self {
            Self::RouteTargets => (1, 132),
            Self::Vpn4 => (1, 128),
            Self::Vpn6 => (2, 128),
            Self::Evpn => (25, 70),
            Self::Policy4 => (1, 73),
            Self::Policy6 => (2, 73),
        }
    }

    pub fn from_afi_safi(afi: u16, safi: u8) -> Option<Self> {
        let mut all = Self::ALL.into_iter();
        all.find(|f| f.afi_safi() == (afi, safi))
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::RouteTargets => "route-targets",
            Self::Vpn4 => "vpn4",
            Self::Vpn6 => "vpn6",
            Self::Evpn => "evpn",
            Self::Policy4 => "sr-policy4",
            Self::Policy6 => "sr-policy6",
        }
    }

    /// Next hops are written like addresses in VPNs (RFC 4364 4.3.2).
    pub fn has_long_next_hop(self) -> bool {
        matches!(self, Self::Vpn4 | Self::Vpn6)
    }

    /// Whether routes belong to somebody because of their route targets
    pub fn has_targets(self) -> bool {
        matches!(self, Self::Vpn4 | Self::Vpn6 | Self::Evpn)
    }
}

/// A route distinguisher (RFC 4364 4.2)
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct Rd(pub u64);

impl Rd {
    /// The usual one for something with a small number on a router (RFC 7432 7.9)
    pub fn of_router(router: Ipv4Addr, number: u16) -> Self {
        Self(1 << 48 | u64::from(u32::from(router)) << 16 | u64::from(number))
    }
}

impl fmt::Display for Rd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let low = self.0 as u32;
        match self.0 >> 48 {
            0 => write!(f, "{}:{low}", self.0 >> 32 & 0xffff),
            1 => write!(
                f,
                "{}:{}",
                Ipv4Addr::from((self.0 >> 16) as u32),
                low as u16
            ),
            2 => write!(f, "{}:{}", (self.0 >> 16) as u32, low as u16),
            _ => write!(f, "0x{:016x}", self.0),
        }
    }
}

impl FromStr for Rd {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, ()> {
        let (first, last) = s.split_once(':').ok_or(())?;
        if let Ok(ip) = first.parse::<Ipv4Addr>() {
            return Ok(Self::of_router(ip, last.parse().map_err(drop)?));
        }
        let asn: u32 = first.parse().map_err(drop)?;
        if let Ok(asn) = u16::try_from(asn) {
            let number: u32 = last.parse().map_err(drop)?;
            return Ok(Self(u64::from(asn) << 32 | u64::from(number)));
        }
        let number: u16 = last.parse().map_err(drop)?;
        Ok(Self(2 << 48 | u64::from(asn) << 16 | u64::from(number)))
    }
}

/// The number of a link that several routers are connected to (RFC 7432 5)
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct Esi(pub [u8; 10]);

impl Esi {
    /// No link is shared.
    pub const NONE: Self = Self([0; 10]);

    /// The route target of the routers on the link (RFC 7432 7.6)
    pub fn target(self) -> u64 {
        let [_, a, b, c, d, e, f, ..] = self.0;
        u64::from_be_bytes([6, 2, a, b, c, d, e, f])
    }
}

impl FromStr for Esi {
    type Err = ();

    /// Hexadecimal numbers with colons
    fn from_str(s: &str) -> Result<Self, ()> {
        let bytes: Result<Vec<u8>, _> = s.split(':').map(|b| u8::from_str_radix(b, 16)).collect();
        let bytes = bytes.map_err(drop)?;
        bytes.try_into().map(Self).map_err(drop)
    }
}

impl fmt::Display for Esi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_hex(f, &self.0)
    }
}

fn write_hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    for (i, byte) in bytes.iter().enumerate() {
        let colon = if i > 0 { ":" } else { "" };
        write!(f, "{colon}{byte:02x}")?;
    }
    Ok(())
}

/// A MAC address
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Mac(pub [u8; 6]);

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_hex(f, &self.0)
    }
}

/// Packets for many receivers; `None` stands for all of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Stream {
    pub source: Option<IpAddr>,
    pub group: Option<IpAddr>,
}

impl fmt::Display for Stream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let show = |ip: Option<IpAddr>| ip.map_or("*".into(), |ip| ip.to_string());
        write!(f, "({}, {})", show(self.source), show(self.group))
    }
}

/// What a route is about, by which it is also withdrawn
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum OverlayKey {
    /// All with a prefix of this target are wanted; `len` counts from the start of the AS.
    RouteTarget {
        origin_as: u32,
        target: u64,
        len: u8,
    },
    Vpn {
        rd: Rd,
        net: NetAddr,
    },
    /// Type 1: a router is connected to a link.
    EthernetAd {
        rd: Rd,
        esi: Esi,
        tag: u32,
    },
    /// Type 2
    Mac {
        rd: Rd,
        tag: u32,
        mac: Mac,
        ip: Option<IpAddr>,
    },
    /// Type 3: who wants packets for many receivers
    Multicast {
        rd: Rd,
        tag: u32,
        router: IpAddr,
    },
    /// Type 4
    EthernetSegment {
        rd: Rd,
        esi: Esi,
        router: IpAddr,
    },
    /// Type 5 (RFC 9136)
    Prefix {
        rd: Rd,
        tag: u32,
        net: NetAddr,
    },
    /// Type 6 (RFC 9251): somebody behind a router wants a stream.
    Listener {
        rd: Rd,
        tag: u32,
        stream: Stream,
        router: IpAddr,
    },
    /// Types 7 and 8: the same about a link, for the other routers there. `is_leaving`: maybe
    /// nobody wants it any more.
    SegmentListener {
        rd: Rd,
        esi: Esi,
        tag: u32,
        stream: Stream,
        router: IpAddr,
        is_leaving: bool,
    },
    Policy {
        distinguisher: u32,
        color: u32,
        endpoint: IpAddr,
    },
}

/// The rest of what is said about a route in the same place
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct OverlayInfo {
    pub esi: Esi,
    pub gateway: Option<IpAddr>,
    /// MPLS labels in VPNs, else the field as it is, which is a VNI with VXLAN
    pub labels: Vec<u32>,
    /// For listeners: the versions of IGMP or MLD, and whether they want all but some sources
    pub flags: u8,
    /// How long those on a link have to say that they still want a stream, in seconds
    pub response_time: u8,
}

/// What stands in place of a label when a route is withdrawn (RFC 8277 2.4)
const NO_LABEL: [u8; 3] = [0x80, 0, 0];

fn take<const N: usize>(field: &mut &[u8]) -> Option<[u8; N]> {
    let (first, rest) = field.split_first_chunk()?;
    *field = rest;
    Some(*first)
}

fn take_u32(field: &mut &[u8]) -> Option<u32> {
    take(field).map(u32::from_be_bytes)
}

fn take_label(field: &mut &[u8]) -> Option<u32> {
    take(field).map(|[a, b, c]| u32::from_be_bytes([0, a, b, c]))
}

/// An address after its length in bits
fn take_ip(field: &mut &[u8]) -> Option<Option<IpAddr>> {
    match take::<1>(field)?[0] {
        0 => Some(None),
        32 => Some(Some(take::<4>(field)?.into())),
        128 => Some(Some(take::<16>(field)?.into())),
        _ => None,
    }
}

fn put_ip(ip: IpAddr, out: &mut Vec<u8>) {
    match ip {
        IpAddr::V4(ip) => out.extend(ip.octets()),
        IpAddr::V6(ip) => out.extend(ip.octets()),
    }
}

fn put_long_ip(ip: Option<IpAddr>, out: &mut Vec<u8>) {
    out.push(match ip {
        None => 0,
        Some(IpAddr::V4(_)) => 32,
        Some(IpAddr::V6(_)) => 128,
    });
    if let Some(ip) = ip {
        put_ip(ip, out);
    }
}

/// `bits` of an address, whose rest must not be there
fn take_net(field: &mut &[u8], v6: bool, bits: u8) -> Option<NetAddr> {
    let (first, rest) = field.split_at_checked(usize::from(bits).div_ceil(8))?;
    *field = rest;
    let mut octets = [0; 16];
    octets.get_mut(..first.len())?.copy_from_slice(first);
    let ip: IpAddr = if v6 {
        octets.into()
    } else {
        <[u8; 4]>::try_from(&octets[..4]).ok()?.into()
    };
    Some(NetAddr::from(IpNet::new(ip, bits).ok()?.trunc()))
}

/// The address and length of a prefix
fn parts(net: NetAddr) -> (IpAddr, u8) {
    let net = IpNet::from(net);
    (net.addr(), net.prefix_len())
}

impl OverlayKey {
    pub fn family(&self) -> OverlayFamily {
        match self {
            Self::RouteTarget { .. } => OverlayFamily::RouteTargets,
            Self::Vpn {
                net: NetAddr::V4(_),
                ..
            } => OverlayFamily::Vpn4,
            Self::Vpn { .. } => OverlayFamily::Vpn6,
            Self::Policy { endpoint, .. } if endpoint.is_ipv4() => OverlayFamily::Policy4,
            Self::Policy { .. } => OverlayFamily::Policy6,
            _ => OverlayFamily::Evpn,
        }
    }

    /// Takes one route off a list. The inner `None` stands for one of an unknown kind or without
    /// sense, the outer one for a list that ends too early.
    pub fn read(
        family: OverlayFamily,
        list: &mut &[u8],
        is_withdrawn: bool,
    ) -> Option<Option<(Self, OverlayInfo)>> {
        if family == OverlayFamily::Evpn {
            let [kind, len] = take(list)?;
            let (value, rest) = list.split_at_checked(len.into())?;
            *list = rest;
            return Some(Self::read_evpn(kind, value));
        }
        let [bits] = take(list)?;
        let (mut value, rest) = list.split_at_checked(usize::from(bits).div_ceil(8))?;
        *list = rest;
        Some(match family {
            OverlayFamily::RouteTargets => Self::read_target(value, bits),
            OverlayFamily::Policy4 | OverlayFamily::Policy6 => {
                Self::read_policy(&mut value, family == OverlayFamily::Policy6)
            }
            _ => Self::read_vpn(value, bits, family == OverlayFamily::Vpn6, is_withdrawn),
        })
    }

    fn read_target(value: &[u8], bits: u8) -> Option<(Self, OverlayInfo)> {
        // RFC 4684 4: either all of the AS or nothing
        if bits > 96 || (1..32).contains(&bits) {
            return None;
        }
        let mut all = [0; 12];
        all[..value.len()].copy_from_slice(value);
        let (asn, target) = all.split_first_chunk()?;
        let target = u64::from_be_bytes(target.try_into().ok()?);
        let unused = 64 - u32::from(bits.saturating_sub(32));
        let key = Self::RouteTarget {
            origin_as: u32::from_be_bytes(*asn),
            target: target & u64::MAX.checked_shl(unused).unwrap_or(0),
            len: bits,
        };
        Some((key, OverlayInfo::default()))
    }

    fn read_policy(value: &mut &[u8], v6: bool) -> Option<(Self, OverlayInfo)> {
        let (distinguisher, color) = (take_u32(value)?, take_u32(value)?);
        let endpoint = if v6 {
            take::<16>(value)?.into()
        } else {
            take::<4>(value)?.into()
        };
        let key = Self::Policy {
            distinguisher,
            color,
            endpoint,
        };
        value.is_empty().then(|| (key, OverlayInfo::default()))
    }

    fn read_vpn(
        mut value: &[u8],
        mut bits: u8,
        v6: bool,
        is_withdrawn: bool,
    ) -> Option<(Self, OverlayInfo)> {
        let mut labels = Vec::new();
        loop {
            let label = take_label(&mut value)?;
            bits = bits.checked_sub(24)?;
            labels.push(label >> 4);
            if is_withdrawn || label & 1 == 1 {
                break;
            }
        }
        let rd = Rd(u64::from_be_bytes(take(&mut value)?));
        let net = take_net(&mut value, v6, bits.checked_sub(64)?)?;
        let info = OverlayInfo {
            labels,
            ..OverlayInfo::default()
        };
        Some((Self::Vpn { rd, net }, info))
    }

    fn read_evpn(kind: u8, mut value: &[u8]) -> Option<(Self, OverlayInfo)> {
        let field = &mut value;
        let rd = Rd(u64::from_be_bytes(take(field)?));
        let mut info = OverlayInfo::default();
        let esi = match kind {
            3 | 6 => Esi::default(),
            _ => Esi(take(field)?),
        };
        let tag = match kind {
            4 => 0,
            _ => take_u32(field)?,
        };
        let key = match kind {
            1 => {
                info.labels.push(take_label(field)?);
                Self::EthernetAd { rd, esi, tag }
            }
            2 => {
                let [bits] = take(field)?;
                let mac = Mac(take(field)?);
                let ip = take_ip(field)?;
                info.esi = esi;
                info.labels.push(take_label(field)?);
                info.labels.extend(take_label(field));
                (bits == 48).then_some(Self::Mac { rd, tag, mac, ip })?
            }
            3 => {
                let router = take_ip(field)??;
                Self::Multicast { rd, tag, router }
            }
            4 => {
                let router = take_ip(field)??;
                Self::EthernetSegment { rd, esi, router }
            }
            5 => {
                let [bits] = take(field)?;
                let (net, gateway): (_, IpAddr) = if field.len() > 11 {
                    let ip: IpAddr = take::<16>(field)?.into();
                    (IpNet::new(ip, bits).ok()?, take::<16>(field)?.into())
                } else {
                    let ip: IpAddr = take::<4>(field)?.into();
                    (IpNet::new(ip, bits).ok()?, take::<4>(field)?.into())
                };
                info.esi = esi;
                info.gateway = Some(gateway).filter(|ip| !ip.is_unspecified());
                info.labels.push(take_label(field)?);
                let net = net.trunc().into();
                Self::Prefix { rd, tag, net }
            }
            6..=8 => {
                let stream = Stream {
                    source: take_ip(field)?,
                    group: take_ip(field)?,
                };
                let router = take_ip(field)??;
                if kind == 8 {
                    let [_, _, _, _, time] = take(field)?;
                    info.response_time = time;
                }
                [info.flags] = take(field)?;
                match kind {
                    6 => Self::Listener {
                        rd,
                        tag,
                        stream,
                        router,
                    },
                    _ => Self::SegmentListener {
                        rd,
                        esi,
                        tag,
                        stream,
                        router,
                        is_leaving: kind == 8,
                    },
                }
            }
            _ => return None,
        };
        field.is_empty().then_some((key, info))
    }

    /// `info`: `None` for a route that is withdrawn
    pub fn write(&self, info: Option<&OverlayInfo>, out: &mut Vec<u8>) {
        let mut value = Vec::new();
        let none = OverlayInfo::default();
        let rest = info.unwrap_or(&none);
        let label = |i: usize| {
            let label = rest.labels.get(i).copied().unwrap_or(0);
            let [_, field @ ..] = label.to_be_bytes();
            field
        };
        let evpn = |kind: u8, value: Vec<u8>, out: &mut Vec<u8>| {
            out.extend([kind, value.len() as u8]);
            out.extend(value);
        };
        match self {
            Self::RouteTarget {
                origin_as,
                target,
                len,
            } => {
                value.extend(origin_as.to_be_bytes());
                value.extend(target.to_be_bytes());
                out.push(*len);
                out.extend(&value[..usize::from(*len).div_ceil(8)]);
            }
            Self::Policy {
                distinguisher,
                color,
                endpoint,
            } => {
                value.extend(distinguisher.to_be_bytes());
                value.extend(color.to_be_bytes());
                put_ip(*endpoint, &mut value);
                out.push(value.len() as u8 * 8);
                out.extend(value);
            }
            Self::Vpn { rd, net } => {
                let (ip, bits) = parts(*net);
                if info.is_none() {
                    value.extend(NO_LABEL);
                }
                for (i, label) in rest.labels.iter().enumerate() {
                    let last = u32::from(i + 1 == rest.labels.len());
                    let [_, field @ ..] = (label << 4 | last).to_be_bytes();
                    value.extend(field);
                }
                value.extend(rd.0.to_be_bytes());
                out.push(value.len() as u8 * 8 + bits);
                put_ip(ip, &mut value);
                let len = value.len() - if ip.is_ipv4() { 4 } else { 16 };
                value.truncate(len + usize::from(bits).div_ceil(8));
                out.extend(value);
            }
            Self::EthernetAd { rd, esi, tag } => {
                value.extend(rd.0.to_be_bytes());
                value.extend(esi.0);
                value.extend(tag.to_be_bytes());
                value.extend(label(0));
                evpn(1, value, out);
            }
            Self::Mac { rd, tag, mac, ip } => {
                value.extend(rd.0.to_be_bytes());
                value.extend(rest.esi.0);
                value.extend(tag.to_be_bytes());
                value.push(48);
                value.extend(mac.0);
                put_long_ip(*ip, &mut value);
                value.extend(label(0));
                if rest.labels.len() > 1 {
                    value.extend(label(1));
                }
                evpn(2, value, out);
            }
            Self::Multicast { rd, tag, router } => {
                value.extend(rd.0.to_be_bytes());
                value.extend(tag.to_be_bytes());
                put_long_ip(Some(*router), &mut value);
                evpn(3, value, out);
            }
            Self::EthernetSegment { rd, esi, router } => {
                value.extend(rd.0.to_be_bytes());
                value.extend(esi.0);
                put_long_ip(Some(*router), &mut value);
                evpn(4, value, out);
            }
            Self::Prefix { rd, tag, net } => {
                let (ip, bits) = parts(*net);
                value.extend(rd.0.to_be_bytes());
                value.extend(rest.esi.0);
                value.extend(tag.to_be_bytes());
                value.push(bits);
                put_ip(ip, &mut value);
                let gateway = rest.gateway.filter(|g| g.is_ipv4() == ip.is_ipv4());
                put_ip(
                    gateway.unwrap_or(match ip {
                        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
                        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
                    }),
                    &mut value,
                );
                value.extend(label(0));
                evpn(5, value, out);
            }
            Self::Listener {
                rd,
                tag,
                stream,
                router,
            } => {
                value.extend(rd.0.to_be_bytes());
                value.extend(tag.to_be_bytes());
                for ip in [stream.source, stream.group, Some(*router)] {
                    put_long_ip(ip, &mut value);
                }
                value.push(rest.flags);
                evpn(6, value, out);
            }
            Self::SegmentListener {
                rd,
                esi,
                tag,
                stream,
                router,
                is_leaving,
            } => {
                value.extend(rd.0.to_be_bytes());
                value.extend(esi.0);
                value.extend(tag.to_be_bytes());
                for ip in [stream.source, stream.group, Some(*router)] {
                    put_long_ip(ip, &mut value);
                }
                if *is_leaving {
                    value.extend([0, 0, 0, 0, rest.response_time]);
                }
                value.push(rest.flags);
                evpn(7 + u8::from(*is_leaving), value, out);
            }
        }
    }
}

impl fmt::Display for OverlayKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RouteTarget { len: 0, .. } => f.write_str("all"),
            Self::RouteTarget {
                origin_as,
                target,
                len,
            } => {
                write!(f, "{} from AS {origin_as}", format_ext_community(*target))?;
                if *len < 96 {
                    write!(f, " ({len} bits)")?;
                }
                Ok(())
            }
            Self::Vpn { rd, net } => write!(f, "{rd} {net}"),
            Self::EthernetAd { rd, esi, tag } => write!(f, "{rd} segment {esi} tag {tag}"),
            Self::Mac { rd, tag, mac, ip } => {
                write!(f, "{rd} mac {mac}")?;
                if let Some(ip) = ip {
                    write!(f, " {ip}")?;
                }
                if *tag != 0 {
                    write!(f, " tag {tag}")?;
                }
                Ok(())
            }
            Self::Multicast { rd, tag, router } => {
                write!(f, "{rd} multicast {router}")?;
                if *tag != 0 {
                    write!(f, " tag {tag}")?;
                }
                Ok(())
            }
            Self::EthernetSegment { rd, esi, router } => {
                write!(f, "{rd} segment {esi} router {router}")
            }
            Self::Prefix { rd, net, .. } => write!(f, "{rd} prefix {net}"),
            Self::Listener {
                rd, stream, router, ..
            } => write!(f, "{rd} listener {stream} router {router}"),
            Self::SegmentListener {
                rd,
                esi,
                stream,
                router,
                is_leaving,
                ..
            } => {
                let what = if *is_leaving { "leaving" } else { "listener" };
                write!(f, "{rd} segment {esi} {what} {stream} router {router}")
            }
            Self::Policy {
                distinguisher,
                color,
                endpoint,
            } => write!(f, "color {color} to {endpoint} ({distinguisher})"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rd(s: &str) -> Rd {
        s.parse().unwrap()
    }

    #[test]
    fn rfc4364_route_distinguishers() {
        assert_eq!(rd("65001:100000").0, 0xfde9_0001_86a0);
        assert_eq!(rd("192.0.2.1:7").0, 0x0001_c000_0201_0007);
        assert_eq!(rd("4200000000:7").0, 0x0002_fa56_ea00_0007);
        for s in ["65001:100000", "192.0.2.1:7", "4200000000:7"] {
            assert_eq!(rd(s).to_string(), s);
        }
        assert!("4200000000:70000".parse::<Rd>().is_err());
    }

    #[test]
    fn every_kind_of_route_survives_the_way() {
        let esi = Esi([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        let mac = Mac([2, 0, 0, 0, 0, 1]);
        let info = |labels: &[u32]| OverlayInfo {
            labels: labels.to_vec(),
            ..OverlayInfo::default()
        };
        let (rd, router) = (rd("65001:1"), "192.0.2.9".parse().unwrap());
        let net = |s: &str| s.parse::<IpNet>().unwrap().into();
        let with_ip = OverlayInfo {
            esi,
            ..info(&[5, 6])
        };
        let to_gateway = OverlayInfo {
            esi,
            gateway: Some("2001:db8::1".parse().unwrap()),
            labels: vec![10],
            ..OverlayInfo::default()
        };
        let one = Stream {
            source: Some(router),
            group: Some("232.1.1.1".parse().unwrap()),
        };
        let every = Stream {
            source: None,
            group: None,
        };
        let on_link = |is_leaving| OverlayKey::SegmentListener {
            rd,
            esi,
            tag: 1,
            stream: one,
            router,
            is_leaving,
        };
        let version_3 = OverlayInfo {
            flags: 4,
            ..OverlayInfo::default()
        };
        let leaving = OverlayInfo {
            response_time: 3,
            ..version_3.clone()
        };
        let vpn = |s| OverlayKey::Vpn { rd, net: net(s) };
        assert_eq!(esi.to_string().parse(), Ok(esi));
        assert_eq!(esi.target(), 0x0602_0102_0304_0506);
        let all = [
            (
                OverlayKey::Listener {
                    rd,
                    tag: 1,
                    stream: every,
                    router,
                },
                version_3.clone(),
                22,
            ),
            (on_link(false), version_3, 40),
            (on_link(true), leaving, 45),
            (vpn("10.1.0.0/20"), info(&[100]), 15),
            (vpn("0.0.0.0/0"), info(&[100, 1_000_000]), 15),
            (vpn("2001:db8::/33"), info(&[3]), 17),
            (OverlayKey::EthernetAd { rd, esi, tag: 7 }, info(&[70]), 27),
            (
                OverlayKey::Mac {
                    rd,
                    tag: 0,
                    mac,
                    ip: None,
                },
                info(&[0xff_ffff]),
                35,
            ),
            (
                OverlayKey::Mac {
                    rd,
                    tag: 1,
                    mac,
                    ip: Some(router),
                },
                with_ip,
                42,
            ),
            (OverlayKey::Multicast { rd, tag: 0, router }, info(&[]), 19),
            (
                OverlayKey::EthernetSegment { rd, esi, router },
                info(&[]),
                25,
            ),
            (
                OverlayKey::Prefix {
                    rd,
                    tag: 0,
                    net: net("10.0.0.0/8"),
                },
                info(&[9]),
                36,
            ),
            (
                OverlayKey::Prefix {
                    rd,
                    tag: 0,
                    net: net("2001:db8::/32"),
                },
                to_gateway,
                60,
            ),
            (
                OverlayKey::RouteTarget {
                    origin_as: 1,
                    target: 2 << 48 | 5,
                    len: 96,
                },
                info(&[]),
                13,
            ),
            (
                OverlayKey::RouteTarget {
                    origin_as: 0,
                    target: 0,
                    len: 0,
                },
                info(&[]),
                1,
            ),
            (
                OverlayKey::Policy {
                    distinguisher: 1,
                    color: 2,
                    endpoint: router,
                },
                info(&[]),
                13,
            ),
        ];
        for (key, info, len) in all {
            let mut out = Vec::new();
            key.write(Some(&info), &mut out);
            assert_eq!(out.len(), len, "{key}");
            for cut in 1..out.len() {
                let read = OverlayKey::read(key.family(), &mut &out[..cut], false);
                assert_eq!(read, None, "{key}");
            }
            let list = &mut &out[..];
            let read = OverlayKey::read(key.family(), list, false);
            assert_eq!(read, Some(Some((key.clone(), info))));
            assert!(list.is_empty());
            out.clear();
            key.write(None, &mut out);
            let read = OverlayKey::read(key.family(), &mut &out[..], true);
            assert_eq!(read.unwrap().unwrap().0, key);
        }
    }

    #[test]
    fn routes_without_sense_are_skipped() {
        for (family, bytes) in [
            (OverlayFamily::Evpn, vec![9, 1, 0]),
            (
                OverlayFamily::Evpn,
                vec![3, 13, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0],
            ),
            (
                OverlayFamily::Vpn4,
                // Labels without an end
                vec![96, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 10],
            ),
            (OverlayFamily::Vpn4, vec![24, 0, 0, 1]),
            (OverlayFamily::RouteTargets, vec![8, 1]),
            (OverlayFamily::RouteTargets, vec![97; 14]),
        ] {
            let list = &mut &bytes[..];
            assert_eq!(
                OverlayKey::read(family, list, false),
                Some(None),
                "{bytes:?}"
            );
        }
    }
}
