//! Messages of NHRP (RFC 2332, section 5)

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The EtherType
pub const PROTOCOL: u16 = 0x2001;

/// Messages are not forwarded more often than that.
const HOPS: u8 = 64;

pub const RESPONDER: u16 = 3;
pub const FORWARD_RECORD: u16 = 4;
pub const REVERSE_RECORD: u16 = 5;
pub const AUTHENTICATION: u16 = 7;
/// Addresses on the outside of a NAT, as others have introduced it
pub const NAT_ADDRESS: u16 = 9;
const COMPULSORY: u16 = 0x8000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    ResolutionRequest = 1,
    ResolutionReply,
    RegistrationRequest,
    RegistrationReply,
    PurgeRequest,
    PurgeReply,
    Error,
    /// There is a better way for a packet. It is not in the RFC, but everybody has it.
    Indication,
}

impl Kind {
    pub fn is_reply(self) -> bool {
        use Kind::{PurgeReply, RegistrationReply, ResolutionReply};
        matches!(self, ResolutionReply | RegistrationReply | PurgeReply)
    }
}

pub mod flag {
    pub const ROUTER: u16 = 0x8000;
    pub const AUTHORITATIVE: u16 = 0x4000;
    pub const DESTINATION_STABLE: u16 = 0x2000;
    pub const UNIQUE: u16 = 0x1000;
    pub const SOURCE_STABLE: u16 = 0x0800;
    /// In registrations
    pub const IS_UNIQUE: u16 = 0x8000;
    /// In purges
    pub const NO_REPLY: u16 = 0x8000;
}

pub mod code {
    pub const UNKNOWN_EXTENSION: u16 = 1;
    pub const LOOP: u16 = 3;
    pub const PROHIBITED: u8 = 4;
    pub const NO_RESOURCES: u8 = 5;
    pub const UNREACHABLE: u16 = 6;
    pub const UNEXPECTED_REPLY: u16 = 10;
    pub const AUTHENTICATION: u16 = 11;
    pub const NO_BINDING: u8 = 12;
    pub const NOT_UNIQUE: u8 = 13;
    pub const ALREADY_THERE: u8 = 14;
    pub const TOO_MANY_HOPS: u16 = 15;
}

/// A client information entry
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Client {
    pub code: u8,
    /// 0 and 255 are for the address alone.
    pub prefix_len: u8,
    pub mtu: u16,
    pub holding_time: u16,
    pub preference: u8,
    pub outside: Option<Ipv4Addr>,
    pub inside: Option<IpAddr>,
}

impl Client {
    pub fn new(outside: Ipv4Addr, inside: IpAddr) -> Self {
        Self {
            outside: Some(outside),
            inside: Some(inside),
            ..Self::default()
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.extend([self.code, self.prefix_len, 0, 0]);
        out.extend(self.mtu.to_be_bytes());
        out.extend(self.holding_time.to_be_bytes());
        let outside = self.outside.map_or(Vec::new(), |ip| ip.octets().to_vec());
        let inside = self.inside.map_or(Vec::new(), octets);
        let lens = [outside.len() as u8, 0, inside.len() as u8, self.preference];
        out.extend(lens);
        out.extend(outside);
        out.extend(inside);
    }

    fn read(data: &mut &[u8]) -> Option<Self> {
        let h: [u8; 12] = *data.split_off(..12)?.as_array()?;
        // Subaddresses only exist in ATM.
        let outside = data.split_off(..usize::from(h[8]) + usize::from(h[9]))?;
        let inside = data.split_off(..usize::from(h[10]))?;
        Some(Self {
            code: h[0],
            prefix_len: h[1],
            mtu: u16::from_be_bytes([h[4], h[5]]),
            holding_time: u16::from_be_bytes([h[6], h[7]]),
            preference: h[11],
            outside: match outside {
                [] => None,
                bytes => Some(Ipv4Addr::from(*bytes.as_array::<4>()?)),
            },
            inside: match inside {
                [] => None,
                bytes => Some(address(bytes)?),
            },
        })
    }

    pub fn write_all(all: &[Self]) -> Vec<u8> {
        let mut out = Vec::new();
        all.iter().for_each(|c| c.write(&mut out));
        out
    }

    pub fn read_all(mut data: &[u8]) -> Option<Vec<Self>> {
        let mut all = Vec::new();
        while !data.is_empty() {
            all.push(Self::read(&mut data)?);
        }
        Some(all)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extension {
    pub kind: u16,
    pub is_compulsory: bool,
    pub data: Vec<u8>,
}

impl Extension {
    pub fn new(kind: u16, is_compulsory: bool, data: Vec<u8>) -> Self {
        Self {
            kind,
            is_compulsory,
            data,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub kind: Kind,
    pub hops: u8,
    pub flags: u16,
    /// Error messages have the code and the offset of the error here.
    pub id: u32,
    pub outside: Ipv4Addr,
    pub source: IpAddr,
    pub destination: IpAddr,
    pub clients: Vec<Client>,
    /// The packet that errors and indications are about
    pub packet: Vec<u8>,
    pub extensions: Vec<Extension>,
}

fn octets(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(ip) => ip.octets().into(),
        IpAddr::V6(ip) => ip.octets().into(),
    }
}

fn address(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => Some(Ipv4Addr::from(*bytes.as_array::<4>()?).into()),
        16 => Some(Ipv6Addr::from(*bytes.as_array::<16>()?).into()),
        _ => None,
    }
}

fn checksum(data: &[u8]) -> u16 {
    let word = |pair: &[u8]| u32::from(pair[0]) << 8 | u32::from(*pair.get(1).unwrap_or(&0));
    let mut sum: u32 = data.chunks(2).map(word).sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Where a packet comes from and goes to
pub fn ends(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
    let (at, len) = match packet.first()? >> 4 {
        4 => (12, 4),
        6 => (8, 16),
        _ => return None,
    };
    let source = address(packet.get(at..at + len)?)?;
    Some((source, address(packet.get(at + len..at + 2 * len)?)?))
}

impl Message {
    pub fn new(
        kind: Kind,
        id: u32,
        outside: Ipv4Addr,
        source: IpAddr,
        destination: IpAddr,
    ) -> Self {
        Self {
            kind,
            hops: HOPS,
            flags: 0,
            id,
            outside,
            source,
            destination,
            clients: Vec::new(),
            packet: Vec::new(),
            extensions: Vec::new(),
        }
    }

    /// Where it has to go
    pub fn target(&self) -> IpAddr {
        if self.kind.is_reply() {
            self.source
        } else {
            self.destination
        }
    }

    pub fn extension(&self, kind: u16) -> Option<&Extension> {
        self.extensions.iter().find(|e| e.kind == kind)
    }

    pub fn write(&self) -> Vec<u8> {
        let (source, destination) = (octets(self.source), octets(self.destination));
        let kind: u16 = if self.source.is_ipv4() { 0x800 } else { 0x86dd };
        let mut out = vec![0, 1];
        out.extend(kind.to_be_bytes());
        out.extend([0; 5]);
        out.push(self.hops);
        // Length, checksum and offset of extensions come later.
        out.extend([0; 6]);
        out.extend([1, self.kind as u8, 4, 0]);
        out.extend([source.len() as u8, destination.len() as u8]);
        out.extend(self.flags.to_be_bytes());
        out.extend(self.id.to_be_bytes());
        out.extend(self.outside.octets());
        out.extend(source);
        out.extend(destination);
        out.extend(Client::write_all(&self.clients));
        out.extend(&self.packet);
        if !self.extensions.is_empty() {
            let at = out.len() as u16;
            out[14..16].copy_from_slice(&at.to_be_bytes());
            for e in &self.extensions {
                let kind = e.kind | if e.is_compulsory { COMPULSORY } else { 0 };
                out.extend(kind.to_be_bytes());
                out.extend((e.data.len() as u16).to_be_bytes());
                out.extend(&e.data);
            }
            out.extend([0x80, 0, 0, 0]);
        }
        let len = out.len() as u16;
        out[10..12].copy_from_slice(&len.to_be_bytes());
        let sum = checksum(&out);
        out[12..14].copy_from_slice(&sum.to_be_bytes());
        out
    }

    pub fn read(data: &[u8]) -> Option<Self> {
        let half = |at: usize| Some(u16::from_be_bytes(*data.get(at..)?.first_chunk()?));
        let data = data.get(..usize::from(half(10)?))?;
        let family = half(2)?;
        // Addresses of IPv4 on the outside, and only version 1
        if data.len() < 20 || half(0)? != 1 || data[16] != 1 || checksum(data) != 0 {
            return None;
        }
        let kind = match data[17] {
            1 => Kind::ResolutionRequest,
            2 => Kind::ResolutionReply,
            3 => Kind::RegistrationRequest,
            4 => Kind::RegistrationReply,
            5 => Kind::PurgeRequest,
            6 => Kind::PurgeReply,
            7 => Kind::Error,
            8 => Kind::Indication,
            _ => return None,
        };
        let is_packet = matches!(kind, Kind::Error | Kind::Indication);
        let extensions_at = match usize::from(half(14)?) {
            0 => data.len(),
            at => at,
        };
        let mut body = data.get(20..extensions_at)?;
        let h: [u8; 8] = *body.split_off(..8)?.as_array()?;
        if data[18] != 4 || data[19] != 0 {
            return None;
        }
        let outside = Ipv4Addr::from(*body.split_off(..4)?.as_array::<4>()?);
        let source = address(body.split_off(..usize::from(h[0]))?)?;
        let destination = address(body.split_off(..usize::from(h[1]))?)?;
        let is_v6 = match family {
            0x800 => false,
            0x86dd => true,
            _ => return None,
        };
        if source.is_ipv6() != is_v6 || destination.is_ipv6() != is_v6 {
            return None;
        }
        let mut out = Self {
            kind,
            hops: data[9],
            flags: u16::from_be_bytes([h[2], h[3]]),
            id: u32::from_be_bytes([h[4], h[5], h[6], h[7]]),
            outside,
            source,
            destination,
            clients: Vec::new(),
            packet: Vec::new(),
            extensions: Vec::new(),
        };
        if is_packet {
            out.packet = body.into();
        } else {
            out.clients = Client::read_all(body)?;
            let is_foreign = |c: &Client| c.inside.is_some_and(|ip| ip.is_ipv6() != is_v6);
            if out.clients.iter().any(is_foreign) {
                return None;
            }
        }
        let mut rest = &data[extensions_at..];
        while let Some(header) = rest.split_off(..4) {
            let kind = u16::from_be_bytes([header[0], header[1]]);
            let len = u16::from_be_bytes([header[2], header[3]]);
            // The upper two bits are not part of the type.
            if kind & 0x3fff == 0 {
                break;
            }
            out.extensions.push(Extension {
                kind: kind & 0x3fff,
                is_compulsory: kind & COMPULSORY != 0,
                data: rest.split_off(..usize::from(len))?.into(),
            });
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc2332_messages() {
        let outside = Ipv4Addr::new(192, 0, 2, 1);
        for (a, b) in [("10.0.0.1", "10.0.0.2"), ("2001:db8::1", "2001:db8::2")] {
            let (a, b) = (a.parse().unwrap(), b.parse().unwrap());
            let mut m = Message::new(Kind::ResolutionReply, 7, outside, a, b);
            m.flags = flag::ROUTER | flag::AUTHORITATIVE;
            m.clients = vec![Client::new(outside, b), Client::default()];
            m.extensions = vec![
                Extension::new(RESPONDER, true, Client::write_all(&m.clients)),
                Extension::new(NAT_ADDRESS, false, Vec::new()),
            ];
            let data = m.write();
            assert_eq!(Message::read(&data), Some(m));
            for end in 0..data.len() {
                assert_eq!(Message::read(&data[..end]), None);
                // The same if the message itself says that it is that short.
                let mut short = data[..end].to_vec();
                if end >= 16 {
                    short[10..12].copy_from_slice(&(end as u16).to_be_bytes());
                    short[12..14].fill(0);
                    let sum = checksum(&short);
                    short[12..14].copy_from_slice(&sum.to_be_bytes());
                    let _ = Message::read(&short);
                }
            }
        }
        // The packet of an indication
        let mut packet = vec![0x45; 20];
        packet[12..].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        let [a, b] = ["10.0.0.1", "10.0.0.2"].map(|ip| ip.parse().unwrap());
        assert_eq!(ends(&packet), Some((a, b)));
        assert_eq!(ends(&packet[..19]), None);
        let mut m = Message::new(Kind::Indication, 0, outside, a, b);
        m.packet = packet;
        assert_eq!(Message::read(&m.write()), Some(m));
    }
}
