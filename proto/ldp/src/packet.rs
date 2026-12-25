//! The messages of LDP (RFC 5036, 3).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use iris_types::{AddrFamily, NetAddr};

pub const VERSION: u16 = 1;
/// The longest PDU, not counting the version and the length field, before any other is agreed on
pub const MAX_PDU: usize = 4096;
/// The router's ID and its label space
const ID_LEN: usize = 6;

const NOTIFICATION: u16 = 0x0001;
const HELLO: u16 = 0x0100;
const INITIALIZATION: u16 = 0x0200;
const KEEP_ALIVE: u16 = 0x0201;
const CAPABILITY: u16 = 0x0202;
const ADDRESS: u16 = 0x0300;
const ADDRESS_WITHDRAW: u16 = 0x0301;
const LABEL_MAPPING: u16 = 0x0400;
const LABEL_REQUEST: u16 = 0x0401;
const LABEL_WITHDRAW: u16 = 0x0402;
const LABEL_RELEASE: u16 = 0x0403;
const LABEL_ABORT: u16 = 0x0404;

const TLV_FEC: u16 = 0x0100;
const TLV_ADDRESSES: u16 = 0x0101;
const TLV_HOP_COUNT: u16 = 0x0103;
const TLV_PATH_VECTOR: u16 = 0x0104;
const TLV_LABEL: u16 = 0x0200;
const TLV_STATUS: u16 = 0x0300;
const TLV_HELLO: u16 = 0x0400;
const TLV_TRANSPORT_V4: u16 = 0x0401;
const TLV_CONFIG_NUMBER: u16 = 0x0402;
const TLV_TRANSPORT_V6: u16 = 0x0403;
const TLV_SESSION: u16 = 0x0500;
/// RFC 3478
const TLV_RESTART: u16 = 0x0503;
/// Capabilities (RFC 5561, RFC 5918, RFC 5919)
const TLV_DYNAMIC: u16 = 0x0506;
const TLV_TYPED_WILDCARD: u16 = 0x050b;
const TLV_UNKNOWN_NOTIFICATIONS: u16 = 0x0603;
const TLV_REQUEST_ID: u16 = 0x0600;
/// RFC 7552, 6.1.1; comes with the bit for those who do not know it.
const TLV_DUAL_STACK: u16 = 0x0701;

/// Ignore a TLV or message that is not known, instead of complaining.
const UNKNOWN_IS_FINE: u16 = 0x8000;
const TARGETED: u16 = 0x8000;
const REQUEST: u16 = 0x4000;
/// RFC 6720: the sender wants the session's packets to have a TTL of 255.
const GTSM: u16 = 0x2000;
const FATAL: u32 = 0x8000_0000;
const FORWARD: u32 = 0x4000_0000;

pub mod status {
    pub const BAD_ID: u32 = 0x01;
    pub const BAD_VERSION: u32 = 0x02;
    pub const BAD_PDU_LENGTH: u32 = 0x03;
    pub const UNKNOWN_MESSAGE: u32 = 0x04;
    pub const BAD_MESSAGE_LENGTH: u32 = 0x05;
    pub const UNKNOWN_TLV: u32 = 0x06;
    pub const BAD_TLV_LENGTH: u32 = 0x07;
    pub const MALFORMED_TLV: u32 = 0x08;
    pub const HOLD_TIMER: u32 = 0x09;
    pub const SHUTDOWN: u32 = 0x0a;
    pub const UNKNOWN_FEC: u32 = 0x0c;
    pub const NO_ROUTE: u32 = 0x0d;
    pub const NO_HELLO: u32 = 0x10;
    pub const KEEP_ALIVE: u32 = 0x14;
    pub const MISSING_PARAMETER: u32 = 0x16;
    pub const UNSUPPORTED_FAMILY: u32 = 0x17;
    pub const BAD_KEEP_ALIVE: u32 = 0x18;
    pub const INTERNAL: u32 = 0x19;
    pub const END_OF_LABELS: u32 = 0x2f;

    pub fn name(code: u32) -> &'static str {
        match code {
            0 => "success",
            BAD_ID => "bad LDP identifier",
            BAD_VERSION => "bad protocol version",
            BAD_PDU_LENGTH => "bad PDU length",
            UNKNOWN_MESSAGE => "unknown message type",
            BAD_MESSAGE_LENGTH => "bad message length",
            UNKNOWN_TLV => "unknown TLV",
            BAD_TLV_LENGTH => "bad TLV length",
            MALFORMED_TLV => "malformed TLV",
            HOLD_TIMER => "hold timer expired",
            SHUTDOWN => "shutdown",
            UNKNOWN_FEC => "unknown FEC",
            NO_ROUTE => "no route",
            NO_HELLO => "no hello seen",
            0x11..=0x13 => "session parameters rejected",
            KEEP_ALIVE => "keepalive timer expired",
            MISSING_PARAMETER => "missing message parameters",
            UNSUPPORTED_FAMILY => "unsupported address family",
            BAD_KEEP_ALIVE => "bad keepalive time",
            INTERNAL => "internal error",
            _ => "other status",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    pub code: u32,
    /// The session ends with it.
    pub fatal: bool,
    /// The message that it is about
    pub message: u32,
    pub kind: u16,
}

impl Status {
    pub fn fatal(code: u32) -> Self {
        Self {
            code,
            fatal: true,
            message: 0,
            kind: 0,
        }
    }
}

impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({:#x})", status::name(self.code), self.code)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hello {
    /// Seconds; 0 means the default and 0xffff forever.
    pub hold_time: u16,
    pub targeted: bool,
    /// Asks for the same in return.
    pub request: bool,
    pub gtsm: bool,
    pub transport: Option<IpAddr>,
    /// The sender speaks both IPv4 and IPv6, and prefers sessions over IPv6 (or not).
    pub dual_stack_prefers_v6: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Session {
    pub keep_alive: u16,
    pub max_pdu: u16,
    pub receiver: Ipv4Addr,
    pub restart: Option<Restart>,
    /// The sender ignores notifications that it does not know, so it can be told when all labels
    /// are there (RFC 5919).
    pub end_of_labels: bool,
}

/// What a router does when its session ends (RFC 3478). Milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Restart {
    /// How long to wait for it
    pub reconnect: u32,
    /// How long it keeps the labels from before the restart; 0 if it has lost them.
    pub recovery: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fec {
    /// All that the message can be about
    Wildcard,
    /// All prefixes of IPv4 or of IPv6 (RFC 5918)
    Family {
        v6: bool,
    },
    Prefix(NetAddr),
}

impl Fec {
    pub fn includes(&self, prefix: &NetAddr) -> bool {
        match self {
            Self::Wildcard => true,
            Self::Family { v6 } => *v6 == (prefix.family() == AddrFamily::Ipv6),
            Self::Prefix(p) => p == prefix,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LabelKind {
    Mapping,
    Request,
    Withdraw,
    Release,
    Abort,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    Notification(Status),
    Hello(Hello),
    Initialization(Session),
    KeepAlive,
    Address {
        withdraw: bool,
        addresses: Vec<IpAddr>,
    },
    Label {
        kind: LabelKind,
        fecs: Vec<Fec>,
        label: Option<u32>,
        /// The ID of the message that asked for it
        request: Option<u32>,
    },
    /// All labels for one address family have been sent.
    EndOfLabels {
        v6: bool,
    },
    /// Whether that may be told, if this changes it (RFC 5561)
    Capabilities {
        end_of_labels: Option<bool>,
    },
    /// Something unknown that need not be answered
    Ignored,
    /// Something wrong, and what to answer
    Invalid(Status),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub id: u32,
    pub body: Body,
}

fn tlv(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    out.extend(kind.to_be_bytes());
    out.extend((value.len() as u16).to_be_bytes());
    out.extend(value);
}

fn family(v6: bool) -> [u8; 2] {
    [0, if v6 { 2 } else { 1 }]
}

fn encode_fec(fec: &Fec, out: &mut Vec<u8>) {
    match fec {
        Fec::Wildcard => out.push(1),
        // About elements of type 2, with two more bytes
        Fec::Family { v6 } => {
            out.extend([5, 2, 2]);
            out.extend(family(*v6));
        }
        Fec::Prefix(net) => {
            out.push(2);
            let len = net.prefix_len();
            let octets = match net {
                NetAddr::V4(net) => net.network().octets().to_vec(),
                NetAddr::V6(net) | NetAddr::V6From(net, _) => net.network().octets().to_vec(),
            };
            out.extend(family(octets.len() == 16));
            out.push(len);
            out.extend(&octets[..usize::from(len).div_ceil(8)]);
        }
    }
}

fn encode_message(id: u32, body: &Body, out: &mut Vec<u8>) {
    let mut value = Vec::new();
    let kind = match body {
        Body::Notification(status) => {
            let code = status.code | if status.fatal { FATAL } else { 0 };
            let mut v = code.to_be_bytes().to_vec();
            v.extend(status.message.to_be_bytes());
            v.extend(status.kind.to_be_bytes());
            tlv(&mut value, TLV_STATUS, &v);
            NOTIFICATION
        }
        Body::EndOfLabels { v6 } => {
            let mut v = status::END_OF_LABELS.to_be_bytes().to_vec();
            v.extend([0; 6]);
            tlv(&mut value, TLV_STATUS, &v);
            let mut v = Vec::new();
            encode_fec(&Fec::Family { v6: *v6 }, &mut v);
            tlv(&mut value, TLV_FEC, &v);
            NOTIFICATION
        }
        Body::Capabilities { end_of_labels } => {
            if let Some(on) = end_of_labels {
                let kind = TLV_UNKNOWN_NOTIFICATIONS | UNKNOWN_IS_FINE;
                tlv(&mut value, kind, &[if *on { 0x80 } else { 0 }]);
            }
            CAPABILITY
        }
        Body::Hello(hello) => {
            let flags = [
                (hello.targeted, TARGETED),
                (hello.request, REQUEST),
                (hello.gtsm, GTSM),
            ];
            let flags = flags.iter().filter(|(set, _)| *set);
            let flags = flags.fold(0, |all, (_, flag)| all | flag);
            let mut v = hello.hold_time.to_be_bytes().to_vec();
            v.extend(flags.to_be_bytes());
            tlv(&mut value, TLV_HELLO, &v);
            match hello.transport {
                Some(IpAddr::V4(ip)) => tlv(&mut value, TLV_TRANSPORT_V4, &ip.octets()),
                Some(IpAddr::V6(ip)) => tlv(&mut value, TLV_TRANSPORT_V6, &ip.octets()),
                None => {}
            }
            if let Some(v6) = hello.dual_stack_prefers_v6 {
                let preference = if v6 { 6 << 4 } else { 4 << 4 };
                tlv(
                    &mut value,
                    TLV_DUAL_STACK | UNKNOWN_IS_FINE,
                    &[preference, 0, 0, 0],
                );
            }
            HELLO
        }
        Body::Initialization(session) => {
            let mut v = VERSION.to_be_bytes().to_vec();
            v.extend(session.keep_alive.to_be_bytes());
            v.extend([0, 0]); // downstream unsolicited, no loop detection
            v.extend(session.max_pdu.to_be_bytes());
            v.extend(session.receiver.octets());
            v.extend([0, 0]);
            tlv(&mut value, TLV_SESSION, &v);
            if let Some(restart) = session.restart {
                // The labels are learned again from the neighbors.
                let mut v = vec![0, 1, 0, 0];
                v.extend(restart.reconnect.to_be_bytes());
                v.extend(restart.recovery.to_be_bytes());
                tlv(&mut value, TLV_RESTART | UNKNOWN_IS_FINE, &v);
            }
            let mut capabilities = vec![TLV_DYNAMIC, TLV_TYPED_WILDCARD];
            if session.end_of_labels {
                capabilities.push(TLV_UNKNOWN_NOTIFICATIONS);
            }
            for kind in capabilities {
                tlv(&mut value, kind | UNKNOWN_IS_FINE, &[0x80]);
            }
            INITIALIZATION
        }
        Body::KeepAlive => KEEP_ALIVE,
        Body::Address {
            withdraw,
            addresses,
        } => {
            // Only one family fits into a list.
            for v6 in [false, true] {
                let mut v = family(v6).to_vec();
                for address in addresses.iter().filter(|a| a.is_ipv6() == v6) {
                    match address {
                        IpAddr::V4(ip) => v.extend(ip.octets()),
                        IpAddr::V6(ip) => v.extend(ip.octets()),
                    }
                }
                if v.len() > 2 {
                    tlv(&mut value, TLV_ADDRESSES, &v);
                }
            }
            if *withdraw { ADDRESS_WITHDRAW } else { ADDRESS }
        }
        Body::Label {
            kind,
            fecs,
            label,
            request,
        } => {
            let mut v = Vec::new();
            for fec in fecs {
                encode_fec(fec, &mut v);
            }
            tlv(&mut value, TLV_FEC, &v);
            if let Some(label) = label {
                tlv(&mut value, TLV_LABEL, &label.to_be_bytes());
            }
            if let Some(request) = request {
                tlv(&mut value, TLV_REQUEST_ID, &request.to_be_bytes());
            }
            match kind {
                LabelKind::Mapping => LABEL_MAPPING,
                LabelKind::Request => LABEL_REQUEST,
                LabelKind::Withdraw => LABEL_WITHDRAW,
                LabelKind::Release => LABEL_RELEASE,
                LabelKind::Abort => LABEL_ABORT,
            }
        }
        Body::Ignored | Body::Invalid(_) => return,
    };
    out.extend(kind.to_be_bytes());
    out.extend((value.len() as u16 + 4).to_be_bytes());
    out.extend(id.to_be_bytes());
    out.extend(value);
}

/// Encodes messages with IDs from `next_id` on, in as few PDUs as possible.
pub fn encode(router: Ipv4Addr, next_id: &mut u32, bodies: &[Body], max_pdu: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pdu = Vec::new();
    let mut flush = |pdu: &mut Vec<u8>| {
        if !pdu.is_empty() {
            out.extend(VERSION.to_be_bytes());
            out.extend(((pdu.len() + ID_LEN) as u16).to_be_bytes());
            out.extend(router.octets());
            out.extend([0, 0]);
            out.append(pdu);
        }
    };
    for body in bodies {
        let mut message = Vec::new();
        encode_message(*next_id, body, &mut message);
        *next_id = next_id.wrapping_add(1).max(1);
        if pdu.len() + message.len() + ID_LEN > max_pdu {
            flush(&mut pdu);
        }
        pdu.extend(message);
    }
    flush(&mut pdu);
    out
}

/// The length of the rest of a PDU from its first four bytes.
pub fn pdu_length(header: [u8; 4], max_pdu: usize) -> Result<usize, Status> {
    let [v0, v1, l0, l1] = header;
    if u16::from_be_bytes([v0, v1]) != VERSION {
        return Err(Status::fatal(status::BAD_VERSION));
    }
    let len = usize::from(u16::from_be_bytes([l0, l1]));
    if (ID_LEN..=max_pdu).contains(&len) {
        Ok(len)
    } else {
        Err(Status::fatal(status::BAD_PDU_LENGTH))
    }
}

/// Splits two bytes for a type and two for a length off, and as many as the length says.
fn split_tlv(buf: &[u8]) -> Option<(u16, &[u8], &[u8])> {
    let (&[t0, t1, l0, l1], rest) = buf.split_first_chunk()?;
    let len = usize::from(u16::from_be_bytes([l0, l1]));
    let (value, rest) = rest.split_at_checked(len)?;
    Some((u16::from_be_bytes([t0, t1]), value, rest))
}

/// Decodes a PDU without its version and length.
pub fn decode(pdu: &[u8]) -> Result<(Ipv4Addr, Vec<Message>), Status> {
    let (&[a, b, c, d, s0, s1], mut rest) = pdu
        .split_first_chunk()
        .ok_or(Status::fatal(status::BAD_PDU_LENGTH))?;
    if [s0, s1] != [0, 0] {
        return Err(Status::fatal(status::BAD_ID));
    }
    let mut messages = Vec::new();
    while !rest.is_empty() {
        let bad = Status::fatal(status::BAD_MESSAGE_LENGTH);
        let (kind, value, next) = split_tlv(rest).ok_or(bad)?;
        let (id, value) = value.split_first_chunk().ok_or(bad)?;
        rest = next;
        let id = u32::from_be_bytes(*id);
        let body = match decode_body(kind, value) {
            Ok(body) => body,
            Err(code) => Body::Invalid(Status {
                code,
                fatal: matches!(code, status::BAD_TLV_LENGTH | status::MALFORMED_TLV),
                message: id,
                kind: kind & !UNKNOWN_IS_FINE,
            }),
        };
        messages.push(Message { id, body });
    }
    Ok((Ipv4Addr::new(a, b, c, d), messages))
}

/// The TLVs of a message, as far as they are known
#[derive(Default)]
struct Tlvs {
    fecs: Option<Vec<Fec>>,
    addresses: Vec<IpAddr>,
    label: Option<u32>,
    status: Option<Status>,
    hello: Option<Hello>,
    transport: Option<IpAddr>,
    dual_stack: Option<bool>,
    session: Option<Session>,
    restart: Option<Restart>,
    end_of_labels: Option<bool>,
    request: Option<u32>,
}

fn decode_body(kind: u16, mut buf: &[u8]) -> Result<Body, u32> {
    const LABELS: [(u16, LabelKind); 5] = [
        (LABEL_MAPPING, LabelKind::Mapping),
        (LABEL_REQUEST, LabelKind::Request),
        (LABEL_WITHDRAW, LabelKind::Withdraw),
        (LABEL_RELEASE, LabelKind::Release),
        (LABEL_ABORT, LabelKind::Abort),
    ];
    let label_kind = LABELS.iter().find(|(k, _)| *k == kind).map(|(_, k)| *k);
    if label_kind.is_none()
        && !matches!(
            kind,
            NOTIFICATION
                | HELLO
                | INITIALIZATION
                | KEEP_ALIVE
                | CAPABILITY
                | ADDRESS
                | ADDRESS_WITHDRAW
        )
    {
        return if kind & UNKNOWN_IS_FINE != 0 {
            Ok(Body::Ignored)
        } else {
            Err(status::UNKNOWN_MESSAGE)
        };
    }
    let mut tlvs = Tlvs::default();
    while !buf.is_empty() {
        let (kind, value, rest) = split_tlv(buf).ok_or(status::BAD_TLV_LENGTH)?;
        buf = rest;
        tlvs.read(kind, value)?;
    }
    let missing = status::MISSING_PARAMETER;
    if let Some(kind) = label_kind {
        let label = tlvs.label;
        if kind == LabelKind::Mapping && label.is_none() {
            return Err(missing);
        }
        return Ok(Body::Label {
            kind,
            fecs: tlvs.fecs.ok_or(missing)?,
            label,
            request: tlvs.request,
        });
    }
    Ok(match kind {
        NOTIFICATION => match (tlvs.status.ok_or(missing)?, tlvs.fecs.as_deref()) {
            (status, Some([Fec::Family { v6 }])) if status.code == status::END_OF_LABELS => {
                Body::EndOfLabels { v6: *v6 }
            }
            (status, _) => Body::Notification(status),
        },
        CAPABILITY => Body::Capabilities {
            end_of_labels: tlvs.end_of_labels,
        },
        HELLO => Body::Hello(Hello {
            transport: tlvs.transport,
            dual_stack_prefers_v6: tlvs.dual_stack,
            ..tlvs.hello.ok_or(missing)?
        }),
        INITIALIZATION => Body::Initialization(Session {
            restart: tlvs.restart,
            end_of_labels: tlvs.end_of_labels.is_some(),
            ..tlvs.session.ok_or(missing)?
        }),
        KEEP_ALIVE => Body::KeepAlive,
        _ => Body::Address {
            withdraw: kind == ADDRESS_WITHDRAW,
            addresses: tlvs.addresses,
        },
    })
}

impl Tlvs {
    fn read(&mut self, kind: u16, value: &[u8]) -> Result<(), u32> {
        let short = status::BAD_TLV_LENGTH;
        let u16_at = |i: usize| {
            let bytes = value.get(i..i + 2).ok_or(short)?;
            Ok::<_, u32>(u16::from_be_bytes([bytes[0], bytes[1]]))
        };
        let u32_at = |i: usize| {
            let bytes = value.get(i..i + 4).ok_or(short)?;
            Ok::<_, u32>(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        };
        // Besides the bit for unknown TLVs, there is one for passing them on.
        match kind & 0x3fff {
            TLV_FEC => self.fecs = Some(decode_fecs(value)?),
            TLV_ADDRESSES => {
                let size = match u16_at(0)? {
                    1 => 4,
                    2 => 16,
                    _ => return Err(status::UNSUPPORTED_FAMILY),
                };
                let chunks = value[2..].chunks_exact(size);
                if !chunks.remainder().is_empty() {
                    return Err(status::MALFORMED_TLV);
                }
                self.addresses.extend(chunks.filter_map(address));
            }
            TLV_LABEL => {
                let label = u32_at(0)?;
                if label > 0xf_ffff {
                    return Err(status::MALFORMED_TLV);
                }
                self.label = Some(label);
            }
            TLV_STATUS => {
                let code = u32_at(0)?;
                self.status = Some(Status {
                    code: code & !(FATAL | FORWARD),
                    fatal: code & FATAL != 0,
                    message: u32_at(4)?,
                    kind: u16_at(8)?,
                });
            }
            TLV_HELLO => {
                let flags = u16_at(2)?;
                self.hello = Some(Hello {
                    hold_time: u16_at(0)?,
                    targeted: flags & TARGETED != 0,
                    request: flags & REQUEST != 0,
                    gtsm: flags & GTSM != 0,
                    transport: None,
                    dual_stack_prefers_v6: None,
                });
            }
            TLV_TRANSPORT_V4 | TLV_TRANSPORT_V6 => {
                let ip = address(value).ok_or(short)?;
                self.transport.get_or_insert(ip);
            }
            TLV_DUAL_STACK => self.dual_stack = Some(value.first().ok_or(short)? >> 4 == 6),
            TLV_SESSION => {
                self.session = Some(Session {
                    keep_alive: u16_at(2)?,
                    max_pdu: u16_at(6)?,
                    receiver: u32_at(8)?.into(),
                    restart: None,
                    end_of_labels: false,
                });
                if u16_at(0)? != VERSION {
                    return Err(status::BAD_VERSION);
                }
                if u16_at(12)? != 0 {
                    return Err(status::NO_HELLO);
                }
            }
            TLV_RESTART => {
                self.restart = Some(Restart {
                    reconnect: u32_at(4)?,
                    recovery: u32_at(8)?,
                });
            }
            TLV_UNKNOWN_NOTIFICATIONS => {
                let state = value.first().ok_or(short)?;
                self.end_of_labels = Some(state & 0x80 != 0);
            }
            TLV_DYNAMIC | TLV_TYPED_WILDCARD => {}
            TLV_REQUEST_ID => self.request = Some(u32_at(0)?),
            TLV_HOP_COUNT | TLV_PATH_VECTOR | TLV_CONFIG_NUMBER => {}
            _ if kind & UNKNOWN_IS_FINE != 0 => {}
            _ => return Err(status::UNKNOWN_TLV),
        }
        Ok(())
    }
}

fn address(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => Some(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?).into()),
        16 => Some(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?).into()),
        _ => None,
    }
}

fn decode_fecs(mut buf: &[u8]) -> Result<Vec<Fec>, u32> {
    let mut fecs = Vec::new();
    while let Some((&kind, rest)) = buf.split_first() {
        match kind {
            1 => {
                fecs.push(Fec::Wildcard);
                buf = rest;
            }
            5 => {
                let short = status::MALFORMED_TLV;
                let (&[kind, len], rest) = rest.split_first_chunk().ok_or(short)?;
                let (value, rest) = rest.split_at_checked(len.into()).ok_or(short)?;
                let v6 = match (kind, value) {
                    (2, [0, 1]) => false,
                    (2, [0, 2]) => true,
                    _ => return Err(status::UNKNOWN_FEC),
                };
                fecs.push(Fec::Family { v6 });
                buf = rest;
            }
            2 => {
                let short = status::MALFORMED_TLV;
                let (&[f0, f1, len], rest) = rest.split_first_chunk().ok_or(short)?;
                let size = match [f0, f1] {
                    [0, 1] => 4,
                    [0, 2] => 16,
                    _ => return Err(status::UNSUPPORTED_FAMILY),
                };
                let bytes = usize::from(len).div_ceil(8);
                let (prefix, rest) = rest.split_at_checked(bytes).ok_or(short)?;
                let mut octets = [0; 16];
                octets
                    .get_mut(..bytes)
                    .filter(|_| bytes <= size)
                    .ok_or(short)?
                    .copy_from_slice(prefix);
                let ip = address(&octets[..size]).ok_or(short)?;
                let net = ipnet::IpNet::new(ip, len).map_err(|_| short)?;
                fecs.push(Fec::Prefix(NetAddr::from(net)));
                buf = rest;
            }
            _ => return Err(status::UNKNOWN_FEC),
        }
    }
    Ok(fecs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_survive_and_fill_pdus() {
        let prefix = |s: &str| Fec::Prefix(s.parse().unwrap());
        let label = |kind, fecs, label, request| Body::Label {
            kind,
            fecs,
            label,
            request,
        };
        let bodies = vec![
            Body::Hello(Hello {
                hold_time: 15,
                targeted: true,
                request: true,
                gtsm: false,
                transport: Some("2001:db8::1".parse().unwrap()),
                dual_stack_prefers_v6: Some(true),
            }),
            Body::Initialization(Session {
                keep_alive: 180,
                max_pdu: 4096,
                receiver: Ipv4Addr::new(10, 0, 0, 2),
                restart: Some(Restart {
                    reconnect: 120_000,
                    recovery: 1,
                }),
                end_of_labels: true,
            }),
            Body::Capabilities {
                end_of_labels: Some(false),
            },
            Body::EndOfLabels { v6: true },
            Body::KeepAlive,
            Body::Address {
                withdraw: false,
                addresses: vec!["10.0.0.1".parse().unwrap(), "2001:db8::1".parse().unwrap()],
            },
            label(
                LabelKind::Mapping,
                vec![prefix("10.1.2.0/23")],
                Some(24_000),
                Some(7),
            ),
            label(LabelKind::Request, vec![prefix("0.0.0.0/0")], None, None),
            label(
                LabelKind::Withdraw,
                vec![
                    Fec::Wildcard,
                    Fec::Family { v6: false },
                    prefix("2001:db8::/33"),
                ],
                None,
                None,
            ),
            Body::Notification(Status {
                code: status::NO_ROUTE,
                fatal: false,
                message: 3,
                kind: LABEL_REQUEST,
            }),
        ];
        let router = Ipv4Addr::new(10, 0, 0, 1);
        let mut id = 1;
        let raw = encode(router, &mut id, &bodies, 100);
        assert_eq!(id, 11);
        let (mut rest, mut found, mut pdus) = (&raw[..], Vec::new(), 0);
        while let Some((header, next)) = rest.split_first_chunk() {
            let len = pdu_length(*header, 100).unwrap();
            let (from, messages) = decode(&next[..len]).unwrap();
            assert_eq!(from, router);
            found.extend(messages);
            rest = &next[len..];
            pdus += 1;
        }
        assert!(pdus > 1);
        assert_eq!(
            found.iter().map(|m| m.id).collect::<Vec<_>>(),
            Vec::from_iter(1..11)
        );
        assert_eq!(
            found.into_iter().map(|m| m.body).collect::<Vec<_>>(),
            bodies
        );
        assert_eq!(
            pdu_length([0, 2, 0, 50], 100),
            Err(Status::fatal(status::BAD_VERSION))
        );

        // Cut off or changed anywhere, it may be wrong, but nothing else.
        for i in 0..raw.len() {
            let _ = decode(&raw[4..i.max(4)]);
            let mut changed = raw.clone();
            changed[i] ^= 0xff;
            let _ = decode(&changed[4..]);
        }
    }

    #[test]
    fn unknown_things_are_answered_unless_marked() {
        let message = |kind: u16, tlv: &[u8]| {
            let mut pdu = vec![10, 0, 0, 1, 0, 0];
            pdu.extend(kind.to_be_bytes());
            pdu.extend((tlv.len() as u16 + 4).to_be_bytes());
            pdu.extend([0, 0, 0, 9]);
            pdu.extend(tlv);
            decode(&pdu).unwrap().1.remove(0).body
        };
        let code = |body| match body {
            Body::Invalid(Status {
                code,
                message: 9,
                fatal,
                ..
            }) => (code, fatal),
            other => panic!("{other:?}"),
        };
        assert_eq!(message(0x8203, &[]), Body::Ignored);
        assert_eq!(code(message(0x0203, &[])), (status::UNKNOWN_MESSAGE, false));
        assert_eq!(message(KEEP_ALIVE, &[0x85, 0x07, 0, 1, 0]), Body::KeepAlive);
        assert_eq!(
            code(message(KEEP_ALIVE, &[0x05, 0x07, 0, 1, 0])),
            (status::UNKNOWN_TLV, false)
        );
        assert_eq!(
            code(message(LABEL_MAPPING, &[])),
            (status::MISSING_PARAMETER, false)
        );
        assert_eq!(
            code(message(LABEL_RELEASE, &[1, 0, 0, 1, 0x80])),
            (status::UNKNOWN_FEC, false)
        );
        assert_eq!(
            code(message(ADDRESS, &[1, 1, 0, 9])),
            (status::BAD_TLV_LENGTH, true)
        );
    }
}
