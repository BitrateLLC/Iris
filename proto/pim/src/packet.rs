//! The messages of PIM version 2 (section 4.9 of RFC 7761)

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use iris_sys::internet_checksum;

/// The IP protocol
pub const PROTOCOL: u8 = 103;

/// For Register messages, only this much is in the checksum.
const REGISTER_HEADER: usize = 8;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hello {
    pub holdtime: Option<u16>,
    /// In milliseconds: for how long a message is on the way, and how much time others have to
    /// object to a prune. The first says whether joins of others are to be ignored.
    pub delay: Option<(bool, u16, u16)>,
    pub priority: Option<u32>,
    pub generation: Option<u32>,
    /// Other addresses of the neighbor there
    pub addresses: Vec<IpAddr>,
}

/// What a neighbor wants or no longer wants
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Want {
    /// Everything, by way of this rendezvous point
    All(IpAddr),
    /// This source, on the shortest way
    Source(IpAddr),
    /// This source by way of the rendezvous point
    Shared(IpAddr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupWants {
    pub group: IpAddr,
    pub joins: Vec<Want>,
    pub prunes: Vec<Want>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinPrune {
    /// The neighbor that this is for
    pub upstream: IpAddr,
    pub holdtime: u16,
    pub groups: Vec<GroupWants>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assert {
    pub group: IpAddr,
    /// `None` if it is about all of them
    pub source: Option<IpAddr>,
    pub is_shared: bool,
    pub preference: u32,
    pub metric: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Hello(Hello),
    /// The packet is only a header if there is no data.
    Register {
        is_null: bool,
        packet: Vec<u8>,
    },
    RegisterStop {
        group: IpAddr,
        source: IpAddr,
    },
    JoinPrune(JoinPrune),
    Assert(Assert),
}

const HELLO: u8 = 0;
const REGISTER: u8 = 1;
const REGISTER_STOP: u8 = 2;
const JOIN_PRUNE: u8 = 3;
const ASSERT: u8 = 5;

const SPARSE: u8 = 4;
const WILDCARD: u8 = 2;
const SHARED: u8 = 1;

pub fn unspecified(like: IpAddr) -> IpAddr {
    match like {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    }
}

fn family(address: IpAddr) -> u8 {
    if address.is_ipv4() { 1 } else { 2 }
}

fn bits(address: IpAddr) -> u8 {
    if address.is_ipv4() { 32 } else { 128 }
}

fn put_bytes(out: &mut Vec<u8>, address: IpAddr) {
    match address {
        IpAddr::V4(a) => out.extend(a.octets()),
        IpAddr::V6(a) => out.extend(a.octets()),
    }
}

fn put_unicast(out: &mut Vec<u8>, address: IpAddr) {
    out.extend([family(address), 0]);
    put_bytes(out, address);
}

fn put_group(out: &mut Vec<u8>, group: IpAddr) {
    out.extend([family(group), 0, 0, bits(group)]);
    put_bytes(out, group);
}

fn put_want(out: &mut Vec<u8>, want: Want) {
    let (address, flags) = match want {
        Want::All(rp) => (rp, SPARSE | WILDCARD | SHARED),
        Want::Source(source) => (source, SPARSE),
        Want::Shared(source) => (source, SPARSE | SHARED),
    };
    out.extend([family(address), 0, flags, bits(address)]);
    put_bytes(out, address);
}

/// The header of IPv6 that is in the checksum too
fn pseudo_header(source: IpAddr, destination: IpAddr, len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    if source.is_ipv6() {
        put_bytes(&mut out, source);
        put_bytes(&mut out, destination);
        out.extend((len as u32).to_be_bytes());
        out.extend([0, 0, 0, PROTOCOL]);
    }
    out
}

/// A packet without data, that only says that a source is still there
pub fn null_packet(source: IpAddr, group: IpAddr) -> Vec<u8> {
    let mut out = Vec::new();
    if source.is_ipv4() {
        out.extend([0x45, 0, 0, 20, 0, 0, 0, 0, 64, PROTOCOL, 0, 0]);
        put_bytes(&mut out, source);
        put_bytes(&mut out, group);
        let sum = internet_checksum(&[&out]);
        out[10..12].copy_from_slice(&sum.to_be_bytes());
    } else {
        out.extend([0x60, 0, 0, 0, 0, 4, PROTOCOL, 64]);
        put_bytes(&mut out, source);
        put_bytes(&mut out, group);
        let sum = internet_checksum(&[&pseudo_header(source, group, 4), &[0, 0, 0, 0]]);
        out.extend([0, 0]);
        out.extend(sum.to_be_bytes());
    }
    out
}

/// The source and group of a packet with its header
pub fn pair_of(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
    let address = |at: usize, is_v6: bool| -> Option<IpAddr> {
        let rest = packet.get(at..)?;
        Some(if is_v6 {
            Ipv6Addr::from(*rest.first_chunk::<16>()?).into()
        } else {
            Ipv4Addr::from(*rest.first_chunk::<4>()?).into()
        })
    };
    let (source, group) = match packet.first()? >> 4 {
        4 => (address(12, false)?, address(16, false)?),
        6 => (address(8, true)?, address(24, true)?),
        _ => return None,
    };
    group.is_multicast().then_some((source, group))
}

impl Message {
    pub fn write(&self, source: IpAddr, destination: IpAddr) -> Vec<u8> {
        let kind = match self {
            Self::Hello(_) => HELLO,
            Self::Register { .. } => REGISTER,
            Self::RegisterStop { .. } => REGISTER_STOP,
            Self::JoinPrune(_) => JOIN_PRUNE,
            Self::Assert(_) => ASSERT,
        };
        let mut out = vec![0x20 | kind, 0, 0, 0];
        match self {
            Self::Hello(hello) => hello.write(&mut out),
            Self::Register { is_null, packet } => {
                out.extend([u8::from(*is_null) << 6, 0, 0, 0]);
                out.extend(packet);
            }
            Self::RegisterStop { group, source } => {
                put_group(&mut out, *group);
                put_unicast(&mut out, *source);
            }
            Self::JoinPrune(m) => {
                put_unicast(&mut out, m.upstream);
                out.extend([0, m.groups.len() as u8]);
                out.extend(m.holdtime.to_be_bytes());
                for g in &m.groups {
                    put_group(&mut out, g.group);
                    out.extend((g.joins.len() as u16).to_be_bytes());
                    out.extend((g.prunes.len() as u16).to_be_bytes());
                    for want in g.joins.iter().chain(&g.prunes) {
                        put_want(&mut out, *want);
                    }
                }
            }
            Self::Assert(a) => {
                put_group(&mut out, a.group);
                put_unicast(&mut out, a.source.unwrap_or(unspecified(a.group)));
                let preference = u32::from(a.is_shared) << 31 | a.preference;
                out.extend(preference.to_be_bytes());
                out.extend(a.metric.to_be_bytes());
            }
        }
        let len = if kind == REGISTER {
            REGISTER_HEADER
        } else {
            out.len()
        };
        let sum = internet_checksum(&[&pseudo_header(source, destination, len), &out[..len]]);
        out[2..4].copy_from_slice(&sum.to_be_bytes());
        out
    }

    /// `None` if it is broken or of a kind that is not known.
    pub fn read(data: &[u8], source: IpAddr, destination: IpAddr) -> Option<Self> {
        let is_good = |len: usize| {
            let header = pseudo_header(source, destination, len);
            data.len() >= len && internet_checksum(&[&header, &data[..len]]) == 0
        };
        let first = *data.first()?;
        let kind = first & 0xf;
        let is_register = kind == REGISTER && is_good(REGISTER_HEADER);
        if first >> 4 != 2 || !is_register && !is_good(data.len()) {
            return None;
        }
        let mut r = Reader(data.get(4..)?);
        Some(match kind {
            HELLO => Self::Hello(Hello::read(r)?),
            REGISTER => {
                let flags = r.u32()?;
                Self::Register {
                    is_null: flags & 0x4000_0000 != 0,
                    packet: r.0.to_vec(),
                }
            }
            REGISTER_STOP => Self::RegisterStop {
                group: r.group()?,
                source: r.unicast()?,
            },
            JOIN_PRUNE => {
                let upstream = r.unicast()?;
                let count = r.u16()? & 0xff;
                let holdtime = r.u16()?;
                let mut groups = Vec::new();
                for _ in 0..count {
                    let group = r.group()?;
                    let (joins, prunes) = (r.u16()?, r.u16()?);
                    let mut wants = |count| -> Option<Vec<Want>> {
                        let mut out = Vec::new();
                        for _ in 0..count {
                            out.extend(r.want()?);
                        }
                        Some(out)
                    };
                    groups.push(GroupWants {
                        group,
                        joins: wants(joins)?,
                        prunes: wants(prunes)?,
                    });
                }
                // All groups at once are not in use any more.
                groups.retain(|g| g.group.is_multicast());
                Self::JoinPrune(JoinPrune {
                    upstream,
                    holdtime,
                    groups,
                })
            }
            ASSERT => {
                let (group, source) = (r.group()?, r.unicast()?);
                let preference = r.u32()?;
                Self::Assert(Assert {
                    group,
                    source: Some(source).filter(|s| !s.is_unspecified()),
                    is_shared: preference >> 31 != 0,
                    preference: preference & 0x7fff_ffff,
                    metric: r.u32()?,
                })
            }
            _ => return None,
        })
    }
}

impl Hello {
    fn write(&self, out: &mut Vec<u8>) {
        let mut option = |kind: u16, value: &[u8]| {
            out.extend(kind.to_be_bytes());
            out.extend((value.len() as u16).to_be_bytes());
            out.extend(value);
        };
        if let Some(time) = self.holdtime {
            option(1, &time.to_be_bytes());
        }
        if let Some((can_disable, delay, interval)) = self.delay {
            let delay = u32::from(delay & 0x7fff) << 16 | u32::from(interval);
            option(2, &(u32::from(can_disable) << 31 | delay).to_be_bytes());
        }
        if let Some(priority) = self.priority {
            option(19, &priority.to_be_bytes());
        }
        if let Some(generation) = self.generation {
            option(20, &generation.to_be_bytes());
        }
        if !self.addresses.is_empty() {
            let mut all = Vec::new();
            for address in &self.addresses {
                put_unicast(&mut all, *address);
            }
            option(24, &all);
        }
    }

    fn read(mut r: Reader<'_>) -> Option<Self> {
        let mut hello = Self::default();
        while !r.0.is_empty() {
            let (kind, len) = (r.u16()?, r.u16()?);
            let mut value = Reader(r.take(len.into())?);
            match (kind, len) {
                (1, 2) => hello.holdtime = value.u16(),
                (2, 4) => {
                    let (delay, interval) = (value.u16()?, value.u16()?);
                    hello.delay = Some((delay >> 15 != 0, delay & 0x7fff, interval));
                }
                (19, 4) => hello.priority = value.u32(),
                (20, 4) => hello.generation = value.u32(),
                (24, _) => {
                    while !value.0.is_empty() {
                        hello.addresses.push(value.unicast()?);
                    }
                }
                _ => {}
            }
        }
        Some(hello)
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(head)
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(*self.take(2)?.first_chunk()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(*self.take(4)?.first_chunk()?))
    }

    fn address(&mut self, family: u8) -> Option<IpAddr> {
        Some(match family {
            1 => Ipv4Addr::from(*self.take(4)?.first_chunk::<4>()?).into(),
            2 => Ipv6Addr::from(*self.take(16)?.first_chunk::<16>()?).into(),
            _ => return None,
        })
    }

    fn unicast(&mut self) -> Option<IpAddr> {
        match self.take(2)? {
            [family, 0] => self.address(*family),
            _ => None,
        }
    }

    fn group(&mut self) -> Option<IpAddr> {
        match self.take(4)? {
            [family, 0, _, len] => {
                let group = self.address(*family)?;
                // It is dropped later if it is not one group.
                let is_one = *len == bits(group);
                Some(if is_one { group } else { unspecified(group) })
            }
            _ => None,
        }
    }

    /// Nothing inside if it is about more than one address
    fn want(&mut self) -> Option<Option<Want>> {
        let &[family, 0, flags, len] = self.take(4)? else {
            return None;
        };
        let address = self.address(family)?;
        let want = match (flags & WILDCARD != 0, flags & SHARED != 0) {
            (true, true) => Want::All(address),
            (false, true) => Want::Shared(address),
            (false, false) => Want::Source(address),
            (true, false) => return Some(None),
        };
        Some((len == bits(address)).then_some(want))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_survive() {
        for v in ["10.0.0", "2001:db8:"] {
            let ip = |n: u8| -> IpAddr {
                let sep = if v.contains(':') { ":" } else { "." };
                format!("{v}{sep}{n}").parse().unwrap()
            };
            let group: IpAddr = if v.contains(':') {
                "ff0e::1".parse().unwrap()
            } else {
                "239.1.1.1".parse().unwrap()
            };
            let messages = [
                Message::Hello(Hello {
                    holdtime: Some(105),
                    delay: Some((true, 500, 2500)),
                    priority: Some(1),
                    generation: Some(77),
                    addresses: vec![ip(5), ip(6)],
                }),
                Message::Register {
                    is_null: true,
                    packet: null_packet(ip(1), group),
                },
                Message::RegisterStop {
                    group,
                    source: ip(1),
                },
                Message::JoinPrune(JoinPrune {
                    upstream: ip(1),
                    holdtime: 210,
                    groups: vec![GroupWants {
                        group,
                        joins: vec![Want::All(ip(9)), Want::Source(ip(3))],
                        prunes: vec![Want::Shared(ip(4))],
                    }],
                }),
                Message::Assert(Assert {
                    group,
                    source: None,
                    is_shared: true,
                    preference: 110,
                    metric: 20,
                }),
            ];
            for message in messages {
                let mut data = message.write(ip(1), ip(2));
                assert_eq!(Message::read(&data, ip(1), ip(2)), Some(message));
                for end in 0..data.len() {
                    Message::read(&data[..end], ip(1), ip(2));
                }
                data[1] ^= 1;
                assert_eq!(Message::read(&data, ip(1), ip(2)), None);
            }
            assert_eq!(pair_of(&null_packet(ip(1), group)), Some((ip(1), group)));
        }
        // RFC 7761 allows a checksum of everything.
        let (a, b) = (IpAddr::from([10, 0, 0, 1]), IpAddr::from([10, 0, 0, 2]));
        let mut data = vec![0x21, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4];
        let sum = internet_checksum(&[&data]);
        data[2..4].copy_from_slice(&sum.to_be_bytes());
        assert!(Message::read(&data, a, b).is_some());
    }
}
