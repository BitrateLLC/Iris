//! OSPF packets as they are on the wire: version 2 (RFC 2328) and version 3 (RFC 5340), with
//! their authentication (RFC 2328 D, RFC 5709, RFC 7474 and RFC 7166).
//!
//! LSA bodies stay bytes here; `lsa.rs` reads and writes them.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use iris_auth::{MacAlgorithm, OspfAuth};
use iris_sys::internet_checksum;
use thiserror::Error;

pub const IP_PROTOCOL: i32 = 89;
/// Where the checksum is in a packet of version 3; the kernel fills it in.
pub const V3_CHECKSUM_OFFSET: i32 = 12;

pub const LSA_HEADER_LEN: usize = 20;
/// Seconds
pub const MAX_AGE: u16 = 3600;
/// RFC 1793: such an LSA stays at its age.
pub const DO_NOT_AGE: u16 = 0x8000;
pub const INITIAL_SEQ: i32 = i32::MIN + 1;
pub const MAX_SEQ: i32 = i32::MAX;

/// AS-external LSAs are welcome.
pub const OPTION_E: u32 = 0x02;
/// In Hellos: this is an NSSA. In type-7 LSAs of version 2: translate it into a type-5 LSA.
pub const OPTION_NP: u32 = 0x08;
/// The originator can handle [`DO_NOT_AGE`].
pub const OPTION_DC: u32 = 0x20;
/// Version 2, in Database Descriptions: opaque LSAs are welcome.
pub const OPTION_O: u32 = 0x40;
/// Version 3: usable for IPv6 traffic.
pub const OPTION_V6: u32 = 0x01;
/// Version 3: forwards traffic.
pub const OPTION_R: u32 = 0x10;
/// Version 3: this is about another address family than IPv6 (RFC 5838).
pub const OPTION_AF: u32 = 0x100;
/// Version 3: an authentication trailer follows (RFC 7166).
pub const OPTION_AT: u32 = 0x400;

pub const DBD_INIT: u8 = 0x04;
pub const DBD_MORE: u8 = 0x02;
pub const DBD_MASTER: u8 = 0x01;

/// In [`Signal::flags`]: wait for BFD before becoming adjacent (RFC 9355).
pub const SIGNAL_BFD: u32 = 0x10;
/// The parts of a block for link-local signaling
const LLS_FLAGS: u16 = 1;
const LLS_DIGEST: u16 = 2;
const LLS_ADDRESS: u16 = 21;

const CRYPTO: u16 = 2;
/// RFC 7474
const CRYPTO_EXTENDED: u16 = 3;
/// The numbers of RFC 7474 and RFC 7166 that keep keys apart from those of other protocols.
const PROTOCOL_ID_V2: [u8; 2] = [0, 3];
const PROTOCOL_ID_V3: [u8; 2] = [0, 1];
const APAD: [u8; 4] = [0x87, 0x8F, 0xE1, 0xF3];
const V3_TRAILER_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    V2,
    V3,
    /// Version 3, but for IPv4 routes (RFC 5838)
    V3Ipv4,
}

impl Version {
    /// In the options of Hellos and Database Descriptions: a [`Signal`] follows.
    fn option_signal(self) -> u32 {
        match self {
            Self::V2 => 0x10,
            _ => 0x200,
        }
    }

    fn header_len(self) -> usize {
        match self {
            Self::V2 => 24,
            _ => 16,
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PacketError {
    #[error("the packet is cut off or has a wrong length")]
    Length,
    #[error("wrong OSPF version {0}")]
    Version(u8),
    #[error("unknown packet type {0}")]
    Type(u8),
    #[error("wrong checksum")]
    Checksum,
    #[error("authentication failed: {0}")]
    Auth(&'static str),
}

/// What identifies an LSA within its flooding scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LsaKey {
    /// The LS type as sent, which in version 3 includes the scope.
    pub kind: u16,
    pub id: Ipv4Addr,
    pub router: Ipv4Addr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LsaHeader {
    pub age: u16,
    /// Only in version 2.
    pub options: u8,
    pub key: LsaKey,
    pub seq: i32,
    pub checksum: u16,
    pub length: u16,
}

impl LsaHeader {
    pub fn is_max_age(&self) -> bool {
        self.age & !DO_NOT_AGE >= MAX_AGE
    }

    pub fn do_not_age(&self) -> bool {
        self.age & DO_NOT_AGE != 0 && !self.is_max_age()
    }

    /// Which of two instances is more recent (RFC 2328 13.1).
    pub fn compare(&self, other: &Self) -> std::cmp::Ordering {
        /// Seconds; ages closer than this do not tell instances apart.
        const MAX_AGE_DIFF: u16 = 900;
        let age = |h: &Self| h.age & !DO_NOT_AGE;
        self.seq
            .cmp(&other.seq)
            .then(self.checksum.cmp(&other.checksum))
            .then(self.is_max_age().cmp(&other.is_max_age()))
            .then_with(|| {
                if age(self).abs_diff(age(other)) > MAX_AGE_DIFF {
                    age(other).cmp(&age(self))
                } else {
                    std::cmp::Ordering::Equal
                }
            })
    }

    pub(crate) fn write(&self, version: Version, out: &mut Vec<u8>) {
        out.extend(self.age.to_be_bytes());
        match version {
            Version::V2 => out.extend([self.options, self.key.kind as u8]),
            _ => out.extend(self.key.kind.to_be_bytes()),
        }
        out.extend(self.key.id.octets());
        out.extend(self.key.router.octets());
        out.extend(self.seq.to_be_bytes());
        out.extend(self.checksum.to_be_bytes());
        out.extend(self.length.to_be_bytes());
    }

    fn read(version: Version, r: &mut Reader<'_>) -> Option<Self> {
        let age = r.u16()?;
        let (options, kind) = match version {
            Version::V2 => (r.u8()?, r.u8()?.into()),
            _ => (0, r.u16()?),
        };
        Some(Self {
            age,
            options,
            key: LsaKey {
                kind,
                id: r.id()?,
                router: r.id()?,
            },
            seq: r.u32()? as i32,
            checksum: r.u16()?,
            length: r.u16()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lsa {
    pub header: LsaHeader,
    pub body: Arc<[u8]>,
}

impl Lsa {
    /// A new LSA with its length and checksum.
    pub fn new(version: Version, options: u8, key: LsaKey, seq: i32, body: Vec<u8>) -> Self {
        let mut lsa = Self {
            header: LsaHeader {
                age: 0,
                options,
                key,
                seq,
                checksum: 0,
                length: (LSA_HEADER_LEN + body.len()) as u16,
            },
            body: body.into(),
        };
        let mut raw = Vec::with_capacity(LSA_HEADER_LEN + lsa.body.len());
        lsa.write(version, &mut raw);
        lsa.header.checksum = fletcher16(&raw);
        lsa
    }

    fn write(&self, version: Version, out: &mut Vec<u8>) {
        self.header.write(version, out);
        out.extend_from_slice(&self.body);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    /// Version 2
    pub mask: Ipv4Addr,
    /// Version 3
    pub interface_id: u32,
    pub options: u32,
    pub priority: u8,
    pub hello_interval: u16,
    pub dead_interval: u32,
    /// The designated router and its backup: addresses in version 2, router IDs in version 3.
    pub dr: Ipv4Addr,
    pub bdr: Ipv4Addr,
    pub neighbors: Vec<Ipv4Addr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dbd {
    pub mtu: u16,
    pub options: u32,
    pub flags: u8,
    pub seq: u32,
    pub headers: Vec<LsaHeader>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Payload {
    Hello(Hello),
    Dbd(Dbd),
    Request(Vec<LsaKey>),
    Update(Vec<Lsa>),
    Ack(Vec<LsaHeader>),
}

impl Payload {
    /// The number of the packet type.
    pub fn number(&self) -> u8 {
        match self {
            Self::Hello(_) => 1,
            Self::Dbd(_) => 2,
            Self::Request(_) => 3,
            Self::Update(_) => 4,
            Self::Ack(_) => 5,
        }
    }
}

/// What a router tells its neighbors apart from the packet itself (RFC 5613).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Signal {
    pub flags: u32,
    /// Version 3 for IPv4: the address on the link
    pub address: Option<Ipv4Addr>,
}

impl Payload {
    /// The options of the packets that can come with a [`Signal`]
    fn options(&mut self) -> Option<&mut u32> {
        match self {
            Self::Hello(h) => Some(&mut h.options),
            Self::Dbd(d) => Some(&mut d.options),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub router: Ipv4Addr,
    pub area: Ipv4Addr,
    /// Version 3
    pub instance: u8,
    /// Only for Hellos and Database Descriptions
    pub signal: Option<Signal>,
    pub payload: Payload,
}

/// How to authenticate a packet: `source` is the address it comes from.
#[derive(Debug, Clone, Copy)]
pub struct Seal<'a> {
    pub auth: &'a OspfAuth,
    pub seq: u64,
    pub source: IpAddr,
}

/// How many bytes authentication adds to a packet.
pub fn trailer_len(version: Version, auth: &OspfAuth) -> usize {
    match auth {
        OspfAuth::Cryptographic {
            algorithm,
            extended,
            ..
        } => {
            let extra = match version {
                Version::V2 if *extended => 8,
                Version::V2 => 0,
                _ => V3_TRAILER_LEN,
            };
            algorithm.map_or(16, MacAlgorithm::size) + extra
        }
        _ => 0,
    }
}

/// The most bytes that a [`Signal`] adds to a packet
pub fn signal_len(version: Version, auth: &OspfAuth) -> usize {
    let digest = match auth {
        OspfAuth::Cryptographic { algorithm, .. } if version == Version::V2 => {
            8 + algorithm.map_or(16, MacAlgorithm::size)
        }
        _ => 0,
    };
    20 + digest
}

/// How many bytes of a packet of `mtu` bytes are left for LSAs or their headers.
pub fn room(version: Version, auth: &OspfAuth, mtu: u32) -> usize {
    let ip = match version {
        Version::V2 => 20,
        _ => 40,
    };
    let overhead = ip + version.header_len() + 12 + trailer_len(version, auth);
    (mtu as usize).clamp(576, 65535) - overhead
}

/// Makes a packet. In version 3, [`fill_checksum`] has to follow if there is no authentication.
pub fn encode(version: Version, packet: &Packet, seal: Seal<'_>) -> Vec<u8> {
    let mut out = vec![if version == Version::V2 { 2 } else { 3 }];
    out.push(packet.payload.number());
    out.extend([0, 0]);
    out.extend(packet.router.octets());
    out.extend(packet.area.octets());
    out.extend([0, 0]);
    match version {
        Version::V2 => out.extend([0; 10]),
        _ => out.extend([packet.instance, 0]),
    }
    let mut payload = packet.payload.clone();
    let signal = match (packet.signal, payload.options()) {
        (Some(signal), Some(options)) => {
            *options |= version.option_signal();
            write_signal(version, signal, seal)
        }
        _ => Vec::new(),
    };
    write_payload(version, &payload, &mut out);
    let len = out.len() as u16;
    out[2..4].copy_from_slice(&len.to_be_bytes());
    match version {
        Version::V2 => {
            seal_v2(&mut out, seal);
            out.extend(signal);
        }
        _ => {
            out.extend(signal);
            seal_v3(&mut out, seal);
        }
    }
    out
}

fn write_signal(version: Version, signal: Signal, seal: Seal<'_>) -> Vec<u8> {
    let mut out = vec![0; 4];
    let mut tlv = |kind: u16, value: [u8; 4]| {
        out.extend(kind.to_be_bytes());
        out.extend([0, 4]);
        out.extend(value);
    };
    tlv(LLS_FLAGS, signal.flags.to_be_bytes());
    if let Some(address) = signal.address {
        tlv(LLS_ADDRESS, address.octets());
    }
    let set_len = |out: &mut Vec<u8>, len: usize| {
        out[2..4].copy_from_slice(&((len / 4) as u16).to_be_bytes());
    };
    match seal.auth {
        OspfAuth::Cryptographic {
            key,
            algorithm,
            extended,
            ..
        } => {
            if version == Version::V2 {
                let size = algorithm.map_or(16, MacAlgorithm::size);
                out.extend(LLS_DIGEST.to_be_bytes());
                out.extend((4 + size as u16).to_be_bytes());
                out.extend((seal.seq as u32).to_be_bytes());
                let len = out.len() + size;
                set_len(&mut out, len);
                let digest = digest_v2(&out, key, *algorithm, *extended, seal.source);
                out.extend(digest);
            } else {
                let len = out.len();
                set_len(&mut out, len);
            }
        }
        _ => {
            let len = out.len();
            set_len(&mut out, len);
            let checksum = internet_checksum(&[&out]);
            out[..2].copy_from_slice(&checksum.to_be_bytes());
        }
    }
    out
}

/// Whether the options of a packet, of which `body` follows the header, announce a [`Signal`].
fn has_signal(version: Version, number: u8, body: &[u8]) -> bool {
    let options = match (version, number) {
        (Version::V2, 1) => body.get(6),
        (Version::V2, 2) => body.get(2),
        (_, 1) => body.get(6),
        (_, 2) => body.get(2),
        _ => None,
    };
    // In version 3, the bit is in the second of three bytes.
    let bit = match version {
        Version::V2 => version.option_signal(),
        _ => version.option_signal() >> 8,
    };
    options.is_some_and(|o| u32::from(*o) & bit != 0)
}

/// The block for a [`Signal`] at the start of `data`
fn signal_block(data: &[u8]) -> Option<&[u8]> {
    let words = u16::from_be_bytes(data.get(2..4)?.try_into().ok()?);
    data.get(..usize::from(words) * 4).filter(|b| b.len() >= 4)
}

/// Reads such a block, unless it is not authentic. The packet counts nevertheless.
fn read_signal(
    version: Version,
    block: &[u8],
    auth: &OspfAuth,
    seq: Option<u64>,
    source: IpAddr,
) -> Option<Signal> {
    let has_digest = matches!(auth, OspfAuth::Cryptographic { .. });
    if !has_digest && internet_checksum(&[block]) != 0 {
        return None;
    }
    let mut signal = Signal::default();
    let mut is_authentic = version != Version::V2 || seq.is_none();
    let mut r = Reader(&block[4..]);
    while !r.0.is_empty() {
        let (kind, len) = (r.u16()?, usize::from(r.u16()?));
        let start = block.len() - r.0.len();
        let value = r.take(len)?;
        r.take((len.next_multiple_of(4) - len).min(r.0.len()));
        match (kind, value) {
            (LLS_FLAGS, &[a, b, c, d]) => signal.flags = u32::from_be_bytes([a, b, c, d]),
            (LLS_ADDRESS, &[a, b, c, d]) => signal.address = Some([a, b, c, d].into()),
            (LLS_DIGEST, value) if !is_authentic => {
                let OspfAuth::Cryptographic {
                    key,
                    algorithm,
                    extended,
                    ..
                } = auth
                else {
                    return None;
                };
                let (number, digest) = value.split_first_chunk::<4>()?;
                let expected = digest_v2(&block[..start + 4], key, *algorithm, *extended, source);
                is_authentic = seq.map(|s| s as u32) == Some(u32::from_be_bytes(*number))
                    && iris_auth::equal(&expected, digest);
                // It has to be the last part.
                break;
            }
            _ => {}
        }
    }
    is_authentic.then_some(signal)
}

/// The sum over a packet of version 3 (RFC 5340 A.3.1), which is 0 if it has the right checksum.
/// `len` is what the pseudo header says.
fn checksum_v3(packet: &[u8], len: usize, from: Ipv6Addr, to: Ipv6Addr) -> u16 {
    let len = (len as u32).to_be_bytes();
    let next = [0, 0, 0, IP_PROTOCOL as u8];
    internet_checksum(&[&from.octets(), &to.octets(), &len, &next, packet])
}

fn packet_len(packet: &[u8]) -> Option<usize> {
    let len = u16::from_be_bytes([*packet.get(2)?, *packet.get(3)?]);
    (16..=packet.len())
        .contains(&len.into())
        .then_some(len.into())
}

/// Sets the checksum of a packet of version 3. What follows the packet does not count.
pub fn fill_checksum(packet: &mut [u8], from: Ipv6Addr, to: Ipv6Addr) {
    if let Some(len) = packet_len(packet) {
        packet[12..14].fill(0);
        let sum = checksum_v3(&packet[..len], len, from, to);
        packet[12..14].copy_from_slice(&sum.to_be_bytes());
    }
}

/// Whether a packet of version 3 has the right checksum for one of the addresses that it may
/// have been sent to.
pub fn is_checksum_right(packet: &[u8], from: Ipv6Addr, to: &[Ipv6Addr]) -> bool {
    let Some(len) = packet_len(packet) else {
        return false;
    };
    // Some routers may count what follows the packet.
    to.iter().any(|to| {
        let mut lens = [len, packet.len()].into_iter();
        lens.any(|n| checksum_v3(&packet[..len], n, from, *to) == 0)
    })
}

fn write_payload(version: Version, payload: &Payload, out: &mut Vec<u8>) {
    let v2 = version == Version::V2;
    match payload {
        Payload::Hello(h) => {
            if v2 {
                out.extend(h.mask.octets());
                out.extend(h.hello_interval.to_be_bytes());
                out.extend([h.options as u8, h.priority]);
                out.extend(h.dead_interval.to_be_bytes());
            } else {
                out.extend(h.interface_id.to_be_bytes());
                out.extend((u32::from(h.priority) << 24 | h.options).to_be_bytes());
                out.extend(h.hello_interval.to_be_bytes());
                out.extend((h.dead_interval as u16).to_be_bytes());
            }
            for id in [h.dr, h.bdr].iter().chain(&h.neighbors) {
                out.extend(id.octets());
            }
        }
        Payload::Dbd(d) => {
            if v2 {
                out.extend(d.mtu.to_be_bytes());
                out.extend([d.options as u8, d.flags]);
            } else {
                out.extend(d.options.to_be_bytes());
                out.extend(d.mtu.to_be_bytes());
                out.extend([0, d.flags]);
            }
            out.extend(d.seq.to_be_bytes());
            d.headers.iter().for_each(|h| h.write(version, out));
        }
        Payload::Request(keys) => {
            for key in keys {
                out.extend(u32::from(key.kind).to_be_bytes());
                out.extend(key.id.octets());
                out.extend(key.router.octets());
            }
        }
        Payload::Update(lsas) => {
            out.extend((lsas.len() as u32).to_be_bytes());
            lsas.iter().for_each(|l| l.write(version, out));
        }
        Payload::Ack(headers) => headers.iter().for_each(|h| h.write(version, out)),
    }
}

/// Reads a packet that [`Seal::auth`] protects. Also returns its cryptographic sequence number.
///
/// The checksum of version 3 has already been checked. LSAs with a wrong checksum are left
/// out.
pub fn decode(
    version: Version,
    buf: &[u8],
    auth: &OspfAuth,
    source: IpAddr,
) -> Result<(Packet, Option<u64>), PacketError> {
    let mut r = Reader(buf);
    let header = r.take(version.header_len()).ok_or(PacketError::Length)?;
    if header[0] != if version == Version::V2 { 2 } else { 3 } {
        return Err(PacketError::Version(header[0]));
    }
    let len = usize::from(u16::from_be_bytes([header[2], header[3]]));
    if len < header.len() || len > buf.len() {
        return Err(PacketError::Length);
    }
    let has_signal = has_signal(version, header[1], &buf[header.len()..len]);
    let (seq, signal) = match version {
        Version::V2 => {
            let seq = open_v2(buf, len, auth, source)?;
            (seq, buf.get(len + trailer_len(version, auth)..))
        }
        _ => {
            let signal = buf.get(len..).filter(|_| has_signal);
            let end = len + signal.and_then(signal_block).map_or(0, <[u8]>::len);
            (open_v3(buf, end, auth, source)?, signal)
        }
    };
    let signal = signal.filter(|_| has_signal).and_then(signal_block);
    let signal = signal.and_then(|block| read_signal(version, block, auth, seq, source));
    let mut r = Reader(&buf[..len]);
    r.take(4);
    let (router, area) = (r.id().unwrap(), r.id().unwrap());
    let body = Reader(&buf[header.len()..len]);
    let payload = read_payload(version, header[1], body)?;
    if version != Version::V2 && matches!(auth, OspfAuth::Cryptographic { .. }) {
        let options = match &payload {
            Payload::Hello(h) => h.options,
            Payload::Dbd(d) => d.options,
            _ => OPTION_AT,
        };
        if options & OPTION_AT == 0 {
            return Err(PacketError::Auth("the packet does not announce it"));
        }
    }
    let packet = Packet {
        router,
        area,
        instance: if version != Version::V2 {
            header[14]
        } else {
            0
        },
        signal,
        payload,
    };
    Ok((packet, seq))
}

fn read_payload(version: Version, number: u8, mut r: Reader<'_>) -> Result<Payload, PacketError> {
    let v2 = version == Version::V2;
    let r = &mut r;
    let payload = match number {
        1 => (|| {
            let mut hello = if v2 {
                Hello {
                    mask: r.id()?,
                    interface_id: 0,
                    hello_interval: r.u16()?,
                    options: r.u8()?.into(),
                    priority: r.u8()?,
                    dead_interval: r.u32()?,
                    dr: r.id()?,
                    bdr: r.id()?,
                    neighbors: Vec::new(),
                }
            } else {
                let interface_id = r.u32()?;
                let word = r.u32()?;
                Hello {
                    mask: Ipv4Addr::UNSPECIFIED,
                    interface_id,
                    options: word & 0xff_ffff,
                    priority: (word >> 24) as u8,
                    hello_interval: r.u16()?,
                    dead_interval: r.u16()?.into(),
                    dr: r.id()?,
                    bdr: r.id()?,
                    neighbors: Vec::new(),
                }
            };
            hello.neighbors = r.all(Reader::id)?;
            Some(Payload::Hello(hello))
        })(),
        2 => (|| {
            let (mtu, options, flags) = if v2 {
                (r.u16()?, r.u8()?.into(), r.u8()?)
            } else {
                let options = r.u32()? & 0xff_ffff;
                (r.u16()?, options, r.u16()? as u8)
            };
            Some(Payload::Dbd(Dbd {
                mtu,
                options,
                flags,
                seq: r.u32()?,
                headers: r.all(|r| LsaHeader::read(version, r))?,
            }))
        })(),
        3 => r
            .all(|r| {
                Some(LsaKey {
                    kind: r.u32()? as u16,
                    id: r.id()?,
                    router: r.id()?,
                })
            })
            .map(Payload::Request),
        4 => (|| {
            let count = r.u32()?;
            let mut lsas = Vec::new();
            for _ in 0..count {
                let raw = r.0;
                let header = LsaHeader::read(version, r)?;
                let body = r.take(usize::from(header.length).checked_sub(LSA_HEADER_LEN)?)?;
                if is_intact(&raw[..header.length.into()]) {
                    let body = body.into();
                    lsas.push(Lsa { header, body });
                }
            }
            Some(Payload::Update(lsas))
        })(),
        5 => r.all(|r| LsaHeader::read(version, r)).map(Payload::Ack),
        other => return Err(PacketError::Type(other)),
    };
    payload.ok_or(PacketError::Length)
}

fn seal_v2(packet: &mut Vec<u8>, seal: Seal<'_>) {
    match seal.auth {
        OspfAuth::None => {}
        OspfAuth::Simple(password) => {
            packet[15] = 1;
            packet[16..24].copy_from_slice(&padded::<8>(password));
        }
        OspfAuth::Cryptographic {
            key_id,
            key,
            algorithm,
            extended,
        } => {
            let len = trailer_len(Version::V2, seal.auth) as u8;
            if *extended {
                packet[15] = CRYPTO_EXTENDED as u8;
                // The sequence number in front of the digest does not count.
                packet[16..24].copy_from_slice(&[0, 0, 0, len - 8, 0, 0, 0, *key_id]);
                packet.extend(seal.seq.to_be_bytes());
            } else {
                packet[15] = CRYPTO as u8;
                packet[16..20].copy_from_slice(&[0, 0, *key_id, len]);
                packet[20..24].copy_from_slice(&(seal.seq as u32).to_be_bytes());
            }
            let digest = digest_v2(packet, key, *algorithm, *extended, seal.source);
            packet.extend(digest);
            return;
        }
    }
    let sum = checksum_v2(packet);
    packet[12..14].copy_from_slice(&sum.to_be_bytes());
}

fn open_v2(
    buf: &[u8],
    len: usize,
    auth: &OspfAuth,
    source: IpAddr,
) -> Result<Option<u64>, PacketError> {
    let kind = u16::from_be_bytes([buf[14], buf[15]]);
    let want = match auth {
        OspfAuth::None => 0,
        OspfAuth::Simple(_) => 1,
        OspfAuth::Cryptographic { extended, .. } if *extended => CRYPTO_EXTENDED,
        OspfAuth::Cryptographic { .. } => CRYPTO,
    };
    if kind != want {
        return Err(PacketError::Auth("another type"));
    }
    let OspfAuth::Cryptographic {
        key_id,
        key,
        algorithm,
        extended,
    } = auth
    else {
        if checksum_v2(&buf[..len]).to_be_bytes() != buf[12..14] {
            return Err(PacketError::Checksum);
        }
        return match auth {
            OspfAuth::Simple(p) if buf[16..24] != padded::<8>(p) => {
                Err(PacketError::Auth("wrong password"))
            }
            _ => Ok(None),
        };
    };
    let number = u32::from_be_bytes([buf[20], buf[21], buf[22], buf[23]]);
    let id = if *extended { number } else { buf[18].into() };
    if id != u32::from(*key_id) {
        return Err(PacketError::Auth("another key"));
    }
    let trailer = trailer_len(Version::V2, auth);
    let signed = len + if *extended { 8 } else { 0 };
    if usize::from(buf[19]) != len + trailer - signed || buf.len() < len + trailer {
        return Err(PacketError::Auth("wrong digest length"));
    }
    let expected = digest_v2(&buf[..signed], key, *algorithm, *extended, source);
    if !iris_auth::equal(&expected, &buf[signed..len + trailer]) {
        return Err(PacketError::Auth("wrong digest"));
    }
    Ok(Some(if *extended {
        u64::from_be_bytes(buf[len..signed].try_into().expect("8 bytes"))
    } else {
        number.into()
    }))
}

/// The digest of a packet, which includes the trailing sequence number of RFC 7474.
fn digest_v2(
    packet: &[u8],
    key: &str,
    algorithm: Option<MacAlgorithm>,
    extended: bool,
    source: IpAddr,
) -> Vec<u8> {
    let Some(alg) = algorithm else {
        return iris_auth::md5(&[packet, &padded::<16>(key)].concat()).to_vec();
    };
    let mut key = key.as_bytes().to_vec();
    let mut apad = APAD.repeat(alg.size() / 4);
    if extended {
        key.extend(PROTOCOL_ID_V2);
        if let IpAddr::V4(source) = source {
            apad[..4].copy_from_slice(&source.octets());
        }
    }
    alg.mac_of_digest_key(&key, &[packet, &apad])
}

fn seal_v3(packet: &mut Vec<u8>, seal: Seal<'_>) {
    let OspfAuth::Cryptographic {
        key_id,
        key,
        algorithm: Some(alg),
        ..
    } = seal.auth
    else {
        return;
    };
    let len = trailer_len(Version::V3, seal.auth) as u8;
    packet.extend([0, 1, 0, len, 0, 0, 0, *key_id]);
    packet.extend(seal.seq.to_be_bytes());
    let digest = digest_v3(packet, key, *alg, seal.source);
    packet.extend(digest);
}

fn open_v3(
    buf: &[u8],
    len: usize,
    auth: &OspfAuth,
    source: IpAddr,
) -> Result<Option<u64>, PacketError> {
    let OspfAuth::Cryptographic {
        key_id,
        key,
        algorithm: Some(alg),
        ..
    } = auth
    else {
        return Ok(None);
    };
    let trailer = trailer_len(Version::V3, auth);
    let signed = len + V3_TRAILER_LEN;
    if buf.len() < len + trailer {
        return Err(PacketError::Auth("no trailer"));
    }
    let head = &buf[len..signed];
    if head[..4] != [0, 1, 0, trailer as u8] {
        return Err(PacketError::Auth("another type"));
    }
    if head[6..8] != [0, *key_id] {
        return Err(PacketError::Auth("another key"));
    }
    let expected = digest_v3(&buf[..signed], key, *alg, source);
    if !iris_auth::equal(&expected, &buf[signed..len + trailer]) {
        return Err(PacketError::Auth("wrong digest"));
    }
    let seq = head[8..].try_into().expect("8 bytes");
    Ok(Some(u64::from_be_bytes(seq)))
}

fn digest_v3(packet: &[u8], key: &str, alg: MacAlgorithm, source: IpAddr) -> Vec<u8> {
    let mut apad = APAD.repeat(alg.size() / 4);
    if let IpAddr::V6(source) = source {
        apad[..16].copy_from_slice(&source.octets());
    }
    let key = [key.as_bytes(), &PROTOCOL_ID_V3].concat();
    alg.mac_of_digest_key(&key, &[packet, &apad])
}

fn padded<const N: usize>(key: &str) -> [u8; N] {
    let mut out = [0; N];
    out.iter_mut().zip(key.bytes()).for_each(|(o, b)| *o = b);
    out
}

/// The IP checksum of a packet without its checksum and authentication fields.
fn checksum_v2(packet: &[u8]) -> u16 {
    let words = packet.chunks(2).enumerate();
    let mut sum: u32 = words
        .filter(|(i, _)| *i != 6 && !(8..12).contains(i))
        .map(|(_, w)| u32::from(w[0]) << 8 | w.get(1).map_or(0, |b| u32::from(*b)))
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// The two sums of an LSA without its age.
fn fletcher_sums(lsa: &[u8]) -> (i32, i32) {
    lsa[2..].iter().fold((0, 0), |(c0, c1), b| {
        let c0 = (c0 + i32::from(*b)) % 255;
        (c0, (c1 + c0) % 255)
    })
}

/// The checksum of an LSA (RFC 2328 12.1.7), whose checksum field has to be zero.
fn fletcher16(lsa: &[u8]) -> u16 {
    let (c0, c1) = fletcher_sums(lsa);
    // The field is at bytes 15 and 16, counted from 1 and without the age.
    let x = ((lsa.len() as i32 - 2 - 15) * c0 - c1).rem_euclid(255);
    let y = (-c0 - x).rem_euclid(255);
    let nonzero = |v: i32| if v == 0 { 255 } else { v as u16 };
    nonzero(x) << 8 | nonzero(y)
}

fn is_intact(lsa: &[u8]) -> bool {
    fletcher_sums(lsa) == (0, 0)
}

/// Takes values off the front of a slice.
#[derive(Debug, Clone, Copy)]
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(head)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    pub fn u8(&mut self) -> Option<u8> {
        self.array::<1>().map(|b| b[0])
    }

    pub fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }

    pub fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }

    pub fn id(&mut self) -> Option<Ipv4Addr> {
        self.array::<4>().map(Ipv4Addr::from)
    }

    /// Reads items until the end.
    pub fn all<T>(&mut self, mut item: impl FnMut(&mut Self) -> Option<T>) -> Option<Vec<T>> {
        let mut out = Vec::new();
        while !self.0.is_empty() {
            out.push(item(self)?);
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(payload: Payload) -> Packet {
        Packet {
            router: Ipv4Addr::new(10, 0, 0, 1),
            area: Ipv4Addr::new(0, 0, 0, 1),
            instance: 0,
            signal: None,
            payload,
        }
    }

    #[test]
    fn packets_of_both_versions_survive_the_wire() {
        let id = |n| Ipv4Addr::new(10, 0, 0, n);
        for (version, source) in [
            (Version::V2, "192.0.2.1".parse().unwrap()),
            (Version::V3, "fe80::1".parse().unwrap()),
        ] {
            let v2 = version == Version::V2;
            let key = LsaKey {
                kind: if v2 { 1 } else { 0x2001 },
                id: id(1),
                router: id(1),
            };
            let options = if v2 { 0x22 } else { 0 };
            let lsa = Lsa::new(version, options, key, INITIAL_SEQ, vec![0, 1, 2, 3, 4, 5]);
            let hello = Hello {
                mask: Ipv4Addr::new(255, 255, 255, if v2 { 0 } else { 255 }),
                interface_id: 7,
                options: OPTION_E,
                priority: 3,
                hello_interval: 10,
                dead_interval: 40,
                dr: id(1),
                bdr: id(2),
                neighbors: vec![id(3), id(4)],
            };
            let hello = Hello {
                mask: if v2 {
                    hello.mask
                } else {
                    Ipv4Addr::UNSPECIFIED
                },
                interface_id: if v2 { 0 } else { 7 },
                ..hello
            };
            let dbd = Dbd {
                mtu: 1500,
                options: OPTION_E,
                flags: DBD_INIT | DBD_MASTER,
                seq: 77,
                headers: vec![lsa.header],
            };
            for payload in [
                Payload::Hello(hello),
                Payload::Dbd(dbd),
                Payload::Request(vec![key]),
                Payload::Update(vec![lsa.clone(), lsa.clone()]),
                Payload::Ack(vec![lsa.header]),
            ] {
                let seal = Seal {
                    auth: &OspfAuth::None,
                    seq: 0,
                    source,
                };
                let want = packet(payload);
                let mut raw = encode(version, &want, seal);
                let decoded = decode(version, &raw, &OspfAuth::None, source);
                assert_eq!(decoded, Ok((want, None)));
                raw.pop();
                assert!(decode(version, &raw, &OspfAuth::None, source).is_err());
            }
            let mut raw = Vec::new();
            lsa.write(version, &mut raw);
            assert!(is_intact(&raw));
            raw[21] ^= 1;
            assert!(!is_intact(&raw));
        }
    }

    #[test]
    fn every_authentication_rejects_tampering() {
        let hash = MacAlgorithm::HmacSha256;
        let crypto = |key: &str, algorithm, extended| OspfAuth::Cryptographic {
            key_id: 5,
            key: key.into(),
            algorithm,
            extended,
        };
        // Longer than SHA-1's digest, but shorter than its block
        let long = "a key of thirty-two bytes, I hope";
        let v2: [IpAddr; 2] = ["192.0.2.1", "192.0.2.2"].map(|a| a.parse().unwrap());
        let v3: [IpAddr; 2] = ["fe80::1", "fe80::2"].map(|a| a.parse().unwrap());
        for (version, [source, other], auth, checks_source) in [
            (Version::V2, v2, OspfAuth::Simple("secret".into()), false),
            (Version::V2, v2, crypto(long, None, false), false),
            (
                Version::V2,
                v2,
                crypto(long, Some(MacAlgorithm::HmacSha1), false),
                false,
            ),
            (Version::V2, v2, crypto(long, Some(hash), false), false),
            (Version::V2, v2, crypto(long, Some(hash), true), true),
            (Version::V3, v3, crypto(long, Some(hash), true), true),
            (
                Version::V3,
                v3,
                crypto("x", Some(MacAlgorithm::HmacSha1), true),
                true,
            ),
        ] {
            let want = packet(Payload::Request(vec![LsaKey {
                kind: 1,
                id: Ipv4Addr::new(10, 0, 0, 2),
                router: Ipv4Addr::new(10, 0, 0, 2),
            }]));
            let seal = Seal {
                auth: &auth,
                seq: 42,
                source,
            };
            let raw = encode(version, &want, seal);
            let seq = (!matches!(auth, OspfAuth::Simple(_))).then_some(42);
            assert_eq!(decode(version, &raw, &auth, source), Ok((want, seq)));
            assert_eq!(decode(version, &raw, &auth, other).is_err(), checks_source);
            for wrong in [
                OspfAuth::Simple("wrong".into()),
                crypto("wrong", Some(hash), true),
            ] {
                if version == Version::V2 || !matches!(wrong, OspfAuth::Simple(_)) {
                    assert!(decode(version, &raw, &wrong, source).is_err());
                }
            }
            let mut flipped = raw.clone();
            flipped[version.header_len() + 6] ^= 1;
            assert!(decode(version, &flipped, &auth, source).is_err());
        }
    }
}
