//! RSVP messages (RFC 2205 3) with the objects for LSPs (RFC 3209), for less and more reliable
//! messages (RFC 2961, RFC 8370), and for bypass tunnels (RFC 4090, RFC 9705)

use std::net::Ipv4Addr;

use iris_sys::internet_checksum;

pub const IP_PROTOCOL: u8 = 46;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Path = 1,
    Resv = 2,
    PathErr = 3,
    ResvErr = 4,
    PathTear = 5,
    ResvTear = 6,
    Ack = 13,
    /// Repeats many other messages by their numbers.
    Summary = 15,
    Hello = 20,
}

/// Contains other messages.
pub const BUNDLE: u8 = 12;

const KINDS: [Kind; 9] = [
    Kind::Path,
    Kind::Resv,
    Kind::PathErr,
    Kind::ResvErr,
    Kind::PathTear,
    Kind::ResvTear,
    Kind::Ack,
    Kind::Summary,
    Kind::Hello,
];

/// The number of a message. An epoch begins when a router starts (RFC 2961 4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Id {
    pub epoch: u32,
    pub number: u32,
}

impl Id {
    fn read(value: &[u8], at: usize) -> Option<Self> {
        Some(Self {
            epoch: word(value, 0)? & 0xff_ffff,
            number: word(value, at)?,
        })
    }

    /// Whether the other one has replaced it.
    pub fn is_older_than(&self, other: Self) -> bool {
        self.epoch == other.epoch && (self.number.wrapping_sub(other.number) as i32) < 0
    }
}

/// A tunnel: all its LSPs share what they reserve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Session {
    pub to: Ipv4Addr,
    pub tunnel: u16,
    pub from: u32,
}

/// One of the LSPs of a tunnel
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sender {
    pub address: Ipv4Addr,
    pub lsp: u16,
}

/// Who sent a message, and its number for the link
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hop {
    pub address: Ipv4Addr,
    pub link: u32,
}

/// How much traffic there may be (RFC 2210 3), in bytes per second and in bytes
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Traffic {
    pub rate: f32,
    pub bucket: f32,
    pub peak: f32,
    pub least: u32,
    pub largest: u32,
}

/// An error, and who has it
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Problem {
    pub node: Ipv4Addr,
    pub flags: u8,
    pub code: u8,
    pub value: u16,
}

pub const ADMISSION: u8 = 1;
pub const NO_BANDWIDTH: u16 = 2;
const POLICY: u8 = 2;
const PREEMPTED: u8 = 12;
const UNKNOWN_CLASS: u8 = 13;
const UNKNOWN_TYPE: u8 = 14;
pub const ROUTING: u8 = 24;
pub const BAD_ROUTE: u16 = 1;
pub const BAD_STRICT_NODE: u16 = 2;
pub const BAD_LOOSE_NODE: u16 = 3;
pub const BAD_FIRST_NODE: u16 = 4;
pub const NO_ROUTE: u16 = 5;
pub const BAD_LABEL: u16 = 6;
pub const LOOP: u16 = 7;
pub const NO_LABEL: u16 = 9;
pub const BAD_PROTOCOL: u16 = 10;
const NOTIFY: u8 = 25;
const REPAIRED: u16 = 3;

impl Problem {
    pub fn new(node: Ipv4Addr, code: u8, value: u16) -> Self {
        Self {
            node,
            flags: 0,
            code,
            value,
        }
    }

    pub fn preempted(node: Ipv4Addr) -> Self {
        Self::new(node, PREEMPTED, 0)
    }

    /// RFC 4090 6.5.1: a bypass is in use, and the tunnel should get a new path.
    pub fn repaired(node: Ipv4Addr) -> Self {
        Self::new(node, NOTIFY, REPAIRED)
    }

    pub fn is_notification(&self) -> bool {
        self.code == NOTIFY
    }

    pub fn is_repaired(&self) -> bool {
        (self.code, self.value) == (NOTIFY, REPAIRED)
    }
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match (self.code, self.value) {
            (ADMISSION, NO_BANDWIDTH) => "not enough bandwidth",
            (ADMISSION, _) => "not admitted",
            (POLICY, _) => "forbidden by policy",
            (PREEMPTED, _) => "more important LSPs need the bandwidth",
            (UNKNOWN_CLASS | UNKNOWN_TYPE, _) => "does not know an object",
            (ROUTING, BAD_ROUTE) => "bad explicit route",
            (ROUTING, BAD_STRICT_NODE) => "the next router of the path is no neighbor",
            (ROUTING, BAD_LOOSE_NODE) => "no way to the next router of the path",
            (ROUTING, BAD_FIRST_NODE) => "the path begins with another router",
            (ROUTING, NO_ROUTE) => "no way to the destination",
            (ROUTING, BAD_LABEL) => "bad label",
            (ROUTING, LOOP) => "the path is a loop",
            (ROUTING, NO_LABEL) => "no free labels",
            (code, value) => return write!(f, "error {code}/{value} at {}", self.node),
        };
        write!(f, "{text} at {}", self.node)
    }
}

/// A part of an explicit route
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    pub address: Ipv4Addr,
    pub len: u8,
    /// There can be other routers before it.
    pub loose: bool,
}

/// RFC 3209 4.7
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attributes {
    /// 0 is the most important
    pub setup: u8,
    pub hold: u8,
    pub flags: u8,
    pub name: String,
    /// Exclude, include any of these, include all of these
    pub affinities: Option<[u32; 3]>,
}

/// The LSP should have a bypass.
pub const PROTECTED: u8 = 1;
pub const RECORD_LABELS: u8 = 2;
/// All LSPs of a tunnel can share their bandwidth.
pub const SHARED: u8 = 4;
/// The bypass should have enough bandwidth, and should not lead through the next router.
pub const PROTECTED_BANDWIDTH: u8 = 8;
pub const PROTECTED_NODE: u8 = 16;

/// What a router says about a bypass where it records itself (RFC 4090 4.4)
pub const HAS_BYPASS: u8 = 1;
pub const USES_BYPASS: u8 = 2;
pub const BYPASS_BANDWIDTH: u8 = 4;
pub const BYPASS_NODE: u8 = 8;
/// The address is that of the router and not one on a link (RFC 4561).
const IS_NODE: u8 = 0x20;

/// RFC 8370: does not need messages to be repeated often, and accepts to get fewer of them if it
/// is busy.
pub const RARE_REFRESH: u32 = 0x08;
pub const FLOW_CONTROL: u32 = 0x10;

/// What the bypasses of an LSP should be like (RFC 4090 4.1)
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FastReroute {
    pub setup: u8,
    pub hold: u8,
    /// How many routers there can be on the way
    pub hops: u8,
    pub bandwidth: f32,
    /// Exclude, include any of these, include all of these
    pub affinities: [u32; 3],
}

/// Says that a router has a bypass to another one for an LSP (RFC 8796 3.1.1). `id` is one of
/// the first router.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BypassNote {
    pub tunnel: u16,
    pub from: Ipv4Addr,
    pub to: Ipv4Addr,
    pub group: u32,
    pub id: Id,
}

pub const FIXED_FILTER: u8 = 10;
pub const SHARED_EXPLICIT: u8 = 18;

/// One LSP in a reservation
#[derive(Debug, Clone, PartialEq)]
pub struct Flow {
    pub traffic: Option<Traffic>,
    pub sender: Sender,
    pub label: Option<u32>,
    pub record: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    pub kind: Kind,
    pub ttl: u8,
    pub session: Option<Session>,
    pub hop: Option<Hop>,
    /// How often it is repeated, in milliseconds
    pub refresh: Option<u32>,
    pub problem: Option<Problem>,
    pub style: u8,
    /// The reservations, or the sender in the other messages
    pub flows: Vec<Flow>,
    pub route: Option<Vec<Step>>,
    pub protocol: Option<u16>,
    pub attributes: Option<Attributes>,
    /// Whether it is a request, the sender's number, and ours
    pub hello: Option<(bool, u32, u32)>,
    pub capabilities: Option<u32>,
    /// The sender knows RFC 2961.
    pub reduces: bool,
    /// Its number, and whether the sender wants to know that it has arrived
    pub id: Option<(Id, bool)>,
    /// Messages that have arrived, or are not known (`false`)
    pub acks: Vec<(Id, bool)>,
    /// Messages that this one repeats
    pub repeated: Vec<Id>,
    /// Whether routers behind a bypass keep what the message removes (RFC 9705 4.4)
    pub is_conditional: bool,
    /// What we do not know, but have to pass on
    pub others: Vec<Vec<u8>>,
}

const SESSION: u8 = 1;
const HOP: u8 = 3;
const INTEGRITY: u8 = 4;
const TIME: u8 = 5;
const ERROR: u8 = 6;
const SCOPE: u8 = 7;
const STYLE: u8 = 8;
const FLOW_SPEC: u8 = 9;
const FILTER_SPEC: u8 = 10;
const SENDER_TEMPLATE: u8 = 11;
const SENDER_TRAFFIC: u8 = 12;
const ADVERTISEMENT: u8 = 13;
const POLICY_DATA: u8 = 14;
const CONFIRM: u8 = 15;
const LABEL: u8 = 16;
const LABEL_REQUEST: u8 = 19;
const EXPLICIT_ROUTE: u8 = 20;
const RECORD_ROUTE: u8 = 21;
const HELLO: u8 = 22;
const MESSAGE_ID: u8 = 23;
const MESSAGE_ACK: u8 = 24;
const MESSAGE_LIST: u8 = 25;
const CAPABILITY: u8 = 134;
const CONDITIONS: u8 = 135;
const ASSOCIATION: u8 = 199;
const FAST_REROUTE: u8 = 205;
const ATTRIBUTES: u8 = 207;

/// The kinds of the objects for LSPs over IPv4
const LSP_IPV4: u8 = 7;
const WITH_AFFINITIES: u8 = 1;

/// The parts of routes
const STEP_IPV4: u8 = 1;
const STEP_LABEL: u8 = 3;
const IS_LOOSE: u8 = 0x80;

pub const IPV4: u16 = 0x0800;

fn put(out: &mut Vec<u8>, class: u8, kind: u8, value: &[u8]) {
    let len = value.len().next_multiple_of(4) + 4;
    out.extend((len as u16).to_be_bytes());
    out.extend([class, kind]);
    out.extend(value);
    out.resize(out.len().next_multiple_of(4), 0);
}

fn word(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(*bytes.get(at..)?.first_chunk()?))
}

fn half(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(*bytes.get(at..)?.first_chunk()?))
}

fn address(bytes: &[u8], at: usize) -> Option<Ipv4Addr> {
    word(bytes, at).map(Ipv4Addr::from)
}

impl Session {
    fn read(value: &[u8]) -> Option<Self> {
        Some(Self {
            to: address(value, 0)?,
            tunnel: half(value, 6)?,
            from: word(value, 8)?,
        })
    }

    fn bytes(&self) -> Vec<u8> {
        let mut out = self.to.octets().to_vec();
        out.extend([0, 0]);
        out.extend(self.tunnel.to_be_bytes());
        out.extend(self.from.to_be_bytes());
        out
    }
}

impl Sender {
    fn read(value: &[u8]) -> Option<Self> {
        Some(Self {
            address: address(value, 0)?,
            lsp: half(value, 6)?,
        })
    }

    fn bytes(&self) -> Vec<u8> {
        let mut out = self.address.octets().to_vec();
        out.extend([0, 0]);
        out.extend(self.lsp.to_be_bytes());
        out
    }
}

impl Traffic {
    pub fn new(rate: f32, mtu: u32) -> Self {
        Self {
            rate,
            bucket: rate,
            peak: rate,
            least: 20,
            largest: mtu,
        }
    }

    /// `service`: 1 for what a sender says, 5 for a reservation of controlled load
    fn bytes(&self, service: u8) -> Vec<u8> {
        let mut out = vec![0, 0, 0, 7, service, 0, 0, 6, 127, 0, 0, 5];
        for value in [self.rate, self.bucket, self.peak] {
            out.extend(value.to_be_bytes());
        }
        out.extend(self.least.to_be_bytes());
        out.extend(self.largest.to_be_bytes());
        out
    }

    /// The first parameter in there, which is the token bucket for every service
    fn read(value: &[u8]) -> Option<Self> {
        if value.get(8) != Some(&127) {
            return None;
        }
        let number = |at| {
            let number = f32::from_bits(word(value, at)?);
            (number >= 0.0).then_some(number)
        };
        Some(Self {
            rate: number(12).filter(|rate| rate.is_finite())?,
            bucket: number(16)?,
            peak: number(20)?,
            least: word(value, 24)?,
            largest: word(value, 28)?,
        })
    }
}

impl Attributes {
    fn read(kind: u8, value: &[u8]) -> Option<Self> {
        let (affinities, rest) = match kind {
            LSP_IPV4 => (None, value),
            WITH_AFFINITIES => {
                let all = [word(value, 0)?, word(value, 4)?, word(value, 8)?];
                (Some(all), value.get(12..)?)
            }
            _ => return None,
        };
        let &[setup, hold, flags, len, ref name @ ..] = rest else {
            return None;
        };
        let name = name.get(..len.into())?;
        Some(Self {
            setup: setup.min(7),
            hold: hold.min(7),
            flags,
            name: String::from_utf8_lossy(name).into_owned(),
            affinities,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        let mut value = Vec::new();
        for number in self.affinities.iter().flatten() {
            value.extend(number.to_be_bytes());
        }
        let name = &self.name.as_bytes()[..self.name.len().min(255)];
        value.extend([self.setup, self.hold, self.flags, name.len() as u8]);
        value.extend(name);
        // The object has at least 8 bytes.
        if name.is_empty() {
            value.extend([0; 4]);
        }
        let kind = match self.affinities {
            Some(_) => WITH_AFFINITIES,
            None => LSP_IPV4,
        };
        put(out, ATTRIBUTES, kind, &value);
    }
}

impl FastReroute {
    const ONLY_FACILITY: u8 = 2;

    pub fn object(&self) -> Vec<u8> {
        let mut value = vec![self.setup, self.hold, self.hops, Self::ONLY_FACILITY];
        value.extend(self.bandwidth.to_be_bytes());
        let [exclude, any, all] = self.affinities;
        for number in [any, exclude, all] {
            value.extend(number.to_be_bytes());
        }
        let mut out = Vec::new();
        put(&mut out, FAST_REROUTE, 1, &value);
        out
    }

    /// Finds it among the objects of a message.
    pub fn find(objects: &[Vec<u8>]) -> Option<Self> {
        let is_it = |o: &&Vec<u8>| o[2] == FAST_REROUTE && matches!(o[3], 1 | 7);
        let object = objects.iter().find(is_it)?;
        let value = &object[4..];
        let bandwidth = f32::from_bits(word(value, 4)?);
        // The old kind does not have the last number.
        let numbers = [
            word(value, 12)?,
            word(value, 8)?,
            word(value, 16).unwrap_or(0),
        ];
        Some(Self {
            setup: value[0].min(7),
            hold: value[1].min(7),
            hops: value[2],
            bandwidth: Some(bandwidth).filter(|b| b.is_finite() && *b >= 0.0)?,
            affinities: numbers,
        })
    }
}

impl BypassNote {
    const EXTENDED_IPV4: u8 = 3;
    const READY: u16 = 5;

    pub fn object(&self) -> Vec<u8> {
        let mut value = Self::READY.to_be_bytes().to_vec();
        value.extend(self.tunnel.to_be_bytes());
        value.extend(self.from.octets());
        value.extend([0; 4]);
        value.extend(self.tunnel.to_be_bytes());
        value.extend([0; 2]);
        value.extend(self.from.octets());
        value.extend(self.to.octets());
        value.extend(self.group.to_be_bytes());
        let id = [self.id.epoch.to_be_bytes(), self.id.number.to_be_bytes()];
        put(&mut value, MESSAGE_ID, 1, &id.concat());
        let mut out = Vec::new();
        put(&mut out, ASSOCIATION, Self::EXTENDED_IPV4, &value);
        out
    }

    pub fn read(object: &[u8]) -> Option<Self> {
        let value = &object[4..];
        let is_right = [object[2], object[3]] == [ASSOCIATION, Self::EXTENDED_IPV4]
            && half(value, 0)? == Self::READY;
        // The number is an object of its own.
        is_right.then_some(Self {
            tunnel: half(value, 12)?,
            from: address(value, 4)?,
            to: address(value, 20)?,
            group: word(value, 24)?,
            id: Id::read(value.get(32..)?, 4)?,
        })
    }
}

/// The parts of a route with their kinds, which includes the bit for loose ones
fn steps(mut value: &[u8]) -> impl Iterator<Item = Option<(u8, &[u8])>> {
    std::iter::from_fn(move || {
        let &[kind, len, ..] = value else {
            return (!value.is_empty()).then(|| {
                value = &[];
                None
            });
        };
        let part = value
            .split_at_checked(len.into())
            .filter(|(part, _)| part.len() >= 4);
        value = part.map_or(&[], |(_, rest)| rest);
        Some(part.map(|(part, _)| (kind, &part[2..])))
    })
}

fn read_route(value: &[u8]) -> Option<Vec<Step>> {
    let step = |part: Option<(u8, &[u8])>| {
        let (kind, value) = part?;
        let len = *value.get(4)?;
        let is_right = kind & !IS_LOOSE == STEP_IPV4 && len <= 32;
        is_right.then_some(Step {
            address: address(value, 0)?,
            len,
            loose: kind & IS_LOOSE != 0,
        })
    };
    steps(value).map(step).collect()
}

/// Adds a router to the front of a recorded route: its address on the link, its own one, and what
/// it says about its bypass.
pub fn record(
    own: Ipv4Addr,
    node: Ipv4Addr,
    flags: u8,
    label: Option<u32>,
    before: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    for (address, flags) in [(own, flags), (node, flags | IS_NODE)] {
        out.extend([STEP_IPV4, 8]);
        out.extend(address.octets());
        out.extend([32, flags]);
    }
    if let Some(label) = label {
        out.extend([STEP_LABEL, 8, 1, 1]);
        out.extend(label.to_be_bytes());
    }
    out.extend(before);
    out
}

/// The routers in a recorded route
pub fn recorded(value: &[u8]) -> Vec<Ipv4Addr> {
    let all = steps(value).flatten();
    all.filter(|(kind, _)| *kind == STEP_IPV4)
        .filter_map(|(_, value)| address(value, 0))
        .collect()
}

/// A router in a recorded route
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Recorded {
    pub link: Option<Ipv4Addr>,
    pub node: Option<Ipv4Addr>,
    pub label: Option<u32>,
    /// What it says about its bypass
    pub flags: u8,
}

impl Recorded {
    /// The address that is best known to others
    pub fn address(&self) -> Option<Ipv4Addr> {
        self.node.or(self.link)
    }
}

/// The same with all they have said. Routers have one or both addresses, in any order.
pub fn recorded_routers(value: &[u8]) -> Vec<Recorded> {
    let mut out: Vec<Recorded> = Vec::new();
    for (kind, value) in steps(value).flatten() {
        match kind {
            STEP_IPV4 => {
                let (Some(address), Some(flags)) = (address(value, 0), value.get(5)) else {
                    continue;
                };
                let is_node = flags & IS_NODE != 0;
                let has_it = |r: &Recorded| if is_node { r.node } else { r.link }.is_some();
                if out.last().is_none_or(has_it) {
                    out.push(Recorded::default());
                }
                let router = out.last_mut().expect("there is one");
                router.flags |= flags & !IS_NODE;
                *(if is_node {
                    &mut router.node
                } else {
                    &mut router.link
                }) = Some(address);
            }
            STEP_LABEL => {
                if let Some(router) = out.last_mut() {
                    router.label = router.label.or(word(value, 2));
                }
            }
            _ => {}
        }
    }
    out
}

/// Puts messages that are for the same neighbor into one (RFC 2961 3).
pub fn bundle(messages: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![0x11, BUNDLE, 0, 0, 1, 0, 0, 0];
    out.extend(messages.iter().flatten());
    finish(&mut out);
    out
}

/// Fills in the length and the checksum of a message.
fn finish(out: &mut [u8]) {
    let len = (out.len() as u16).to_be_bytes();
    out[6..8].copy_from_slice(&len);
    let sum = internet_checksum(&[&*out]).to_be_bytes();
    out[2..4].copy_from_slice(&sum);
}

/// The message in there, or all of them if it is a bundle
pub fn unbundle(data: &[u8]) -> Vec<&[u8]> {
    if data.get(1) != Some(&BUNDLE) {
        return vec![data];
    }
    let is_right = data[0] >> 4 == 1
        && half(data, 6).map(usize::from) == Some(data.len())
        && (data[2..4] == [0, 0] || internet_checksum(&[data]) == 0);
    let mut rest = data.get(8..).filter(|_| is_right).unwrap_or_default();
    let mut out = Vec::new();
    while let Some(len) = half(rest, 6).map(usize::from).filter(|len| *len >= 8) {
        let Some((message, after)) = rest.split_at_checked(len) else {
            break;
        };
        // There are no bundles in bundles.
        if message[1] != BUNDLE {
            out.push(message);
        }
        rest = after;
    }
    out
}

impl Message {
    pub fn new(kind: Kind) -> Self {
        Self {
            kind,
            ttl: 1,
            session: None,
            hop: None,
            refresh: None,
            problem: None,
            style: 0,
            flows: Vec::new(),
            route: None,
            protocol: None,
            attributes: None,
            hello: None,
            capabilities: None,
            reduces: false,
            id: None,
            acks: Vec::new(),
            repeated: Vec::new(),
            is_conditional: false,
            others: Vec::new(),
        }
    }

    pub fn write(&self) -> Vec<u8> {
        let flags = u8::from(self.reduces);
        let mut out = vec![0x10 | flags, self.kind as u8, 0, 0, self.ttl, 0, 0, 0];
        for (id, has_arrived) in &self.acks {
            let value = [id.epoch.to_be_bytes(), id.number.to_be_bytes()].concat();
            let kind = if *has_arrived { 1 } else { 2 };
            put(&mut out, MESSAGE_ACK, kind, &value);
        }
        if let Some((id, wants_ack)) = self.id {
            let first = id.epoch | u32::from(wants_ack) << 24;
            let value = [first.to_be_bytes(), id.number.to_be_bytes()].concat();
            put(&mut out, MESSAGE_ID, 1, &value);
        }
        for ids in self.repeated.chunk_by(|a, b| a.epoch == b.epoch) {
            let mut value = ids[0].epoch.to_be_bytes().to_vec();
            value.extend(ids.iter().flat_map(|id| id.number.to_be_bytes()));
            put(&mut out, MESSAGE_LIST, 1, &value);
        }
        if let Some(session) = &self.session {
            put(&mut out, SESSION, LSP_IPV4, &session.bytes());
        }
        if let Some(hop) = &self.hop {
            let value = [hop.address.octets(), hop.link.to_be_bytes()].concat();
            put(&mut out, HOP, 1, &value);
        }
        if let Some(refresh) = self.refresh {
            put(&mut out, TIME, 1, &refresh.to_be_bytes());
        }
        if let Some(p) = &self.problem {
            let [v0, v1] = p.value.to_be_bytes();
            let value = [p.node.octets(), [p.flags, p.code, v0, v1]].concat();
            put(&mut out, ERROR, 1, &value);
        }
        if let Some(route) = self.route.as_ref().filter(|route| !route.is_empty()) {
            let mut value = Vec::new();
            for step in route {
                let loose = if step.loose { IS_LOOSE } else { 0 };
                value.extend([loose | STEP_IPV4, 8]);
                value.extend(step.address.octets());
                value.extend([step.len, 0]);
            }
            put(&mut out, EXPLICIT_ROUTE, 1, &value);
        }
        if let Some(protocol) = self.protocol {
            let value = [[0, 0], protocol.to_be_bytes()].concat();
            put(&mut out, LABEL_REQUEST, 1, &value);
        }
        if let Some(attributes) = &self.attributes {
            attributes.write(&mut out);
        }
        for other in &self.others {
            out.extend(other);
        }
        if self.style != 0 {
            put(&mut out, STYLE, 1, &[0, 0, 0, self.style]);
        }
        let is_about_senders = self.style == 0;
        for flow in &self.flows {
            let sender = flow.sender.bytes();
            if is_about_senders {
                put(&mut out, SENDER_TEMPLATE, LSP_IPV4, &sender);
                if let Some(traffic) = &flow.traffic {
                    put(&mut out, SENDER_TRAFFIC, 2, &traffic.bytes(1));
                }
            } else {
                if let Some(traffic) = &flow.traffic {
                    put(&mut out, FLOW_SPEC, 2, &traffic.bytes(5));
                }
                put(&mut out, FILTER_SPEC, LSP_IPV4, &sender);
                if let Some(label) = flow.label {
                    put(&mut out, LABEL, 1, &label.to_be_bytes());
                }
            }
            if let Some(record) = &flow.record {
                put(&mut out, RECORD_ROUTE, 1, record);
            }
        }
        if let Some((is_request, own, other)) = self.hello {
            let kind = if is_request { 1 } else { 2 };
            let value = [own.to_be_bytes(), other.to_be_bytes()].concat();
            put(&mut out, HELLO, kind, &value);
        }
        if let Some(capabilities) = self.capabilities {
            put(&mut out, CAPABILITY, 1, &capabilities.to_be_bytes());
        }
        if self.is_conditional {
            put(&mut out, CONDITIONS, 1, &1_u32.to_be_bytes());
        }
        finish(&mut out);
        out
    }

    /// `Err` with an error to send back, if there is something that can be sent back.
    pub fn read(data: &[u8]) -> Result<Self, Option<(Box<Self>, u8, u16)>> {
        let &[version, kind, c0, c1, ttl, _, l0, l1, ..] = data else {
            return Err(None);
        };
        let len = usize::from(u16::from_be_bytes([l0, l1]));
        let kind = KINDS.into_iter().find(|k| *k as u8 == kind);
        let (Some(kind), Some(data)) = (kind, data.get(..len)) else {
            return Err(None);
        };
        let has_checksum = [c0, c1] != [0, 0];
        if version >> 4 != 1 || len < 8 || has_checksum && internet_checksum(&[data]) != 0 {
            return Err(None);
        }
        let mut out = Self {
            ttl,
            reduces: version & 1 != 0,
            ..Self::new(kind)
        };
        let mut rest = &data[8..];
        let mut traffic = None;
        let mut unknown = None;
        while !rest.is_empty() {
            let object = (|| {
                let len = usize::from(half(rest, 0)?);
                let is_right = len >= 4 && len.is_multiple_of(4);
                let (object, after) = rest.split_at_checked(len).filter(|_| is_right)?;
                rest = after;
                Some(object)
            })();
            let Some(object) = object else {
                return Err(None);
            };
            let (class, kind) = (object[2], object[3]);
            let is_read = out.object(class, kind, &object[4..], &mut traffic);
            if is_read.is_none() {
                match class {
                    // RFC 2205 3.10: depends on the first two bits.
                    0..0x80 => {
                        let code = if is_known(class) {
                            UNKNOWN_TYPE
                        } else {
                            UNKNOWN_CLASS
                        };
                        let value = u16::from_be_bytes([class, kind]);
                        unknown = unknown.or(Some((code, value)));
                    }
                    0x80..0xc0 => {}
                    _ => out.others.push(object.to_vec()),
                }
            }
        }
        match unknown {
            Some((code, value)) => Err(Some((Box::new(out), code, value))),
            None => Ok(out),
        }
    }

    /// Reads an object. `None`: it is not one that we understand.
    fn object(
        &mut self,
        class: u8,
        kind: u8,
        value: &[u8],
        traffic: &mut Option<Traffic>,
    ) -> Option<()> {
        let flow = |sender, traffic| Flow {
            traffic,
            sender,
            label: None,
            record: None,
        };
        match (class, kind) {
            (SESSION, LSP_IPV4) => self.session = Some(Session::read(value)?),
            (HOP, 1) => {
                let (address, link) = (address(value, 0)?, word(value, 4)?);
                self.hop = Some(Hop { address, link });
            }
            (TIME, 1) => self.refresh = Some(word(value, 0)?),
            (ERROR, 1) => {
                self.problem = Some(Problem {
                    node: address(value, 0)?,
                    flags: *value.get(4)?,
                    code: *value.get(5)?,
                    value: half(value, 6)?,
                });
            }
            (STYLE, 1) => self.style = value.get(3)? & 31,
            // It is for all that follow, until there is another one.
            (FLOW_SPEC, 2) => *traffic = Some(Traffic::read(value)?),
            (FILTER_SPEC, LSP_IPV4) => {
                self.flows.push(flow(Sender::read(value)?, *traffic));
            }
            (SENDER_TEMPLATE, LSP_IPV4) => self.flows.push(flow(Sender::read(value)?, None)),
            (SENDER_TRAFFIC, 2) => self.flows.last_mut()?.traffic = Some(Traffic::read(value)?),
            (LABEL, 1) => self.flows.last_mut()?.label = Some(word(value, 0)?),
            (LABEL_REQUEST, 1) => self.protocol = Some(half(value, 2)?),
            // An empty one means that it does not make sense.
            (EXPLICIT_ROUTE, 1) => self.route = Some(read_route(value).unwrap_or_default()),
            (RECORD_ROUTE, 1) => self.flows.last_mut()?.record = Some(value.to_vec()),
            (MESSAGE_ID, 1) => {
                let wants_ack = value.first()? & 1 != 0;
                self.id = Some((Id::read(value, 4)?, wants_ack));
            }
            (MESSAGE_ACK, 1 | 2) => self.acks.push((Id::read(value, 4)?, kind == 1)),
            (MESSAGE_LIST, 1) => {
                let all = (4..value.len()).step_by(4);
                self.repeated
                    .extend(all.filter_map(|at| Id::read(value, at)));
            }
            (CAPABILITY, 1) => self.capabilities = Some(word(value, 0)?),
            (CONDITIONS, 1) => self.is_conditional = word(value, 0)? & 1 != 0,
            (HELLO, 1 | 2) => self.hello = Some((kind == 1, word(value, 0)?, word(value, 4)?)),
            (ATTRIBUTES, _) => {
                let attributes = Attributes::read(kind, value)?;
                self.attributes.get_or_insert(attributes);
            }
            (INTEGRITY | SCOPE | ADVERTISEMENT | POLICY_DATA | CONFIRM, _) => {}
            _ => return None,
        }
        Some(())
    }
}

fn is_known(class: u8) -> bool {
    matches!(class, SESSION | HOP | TIME..=CONFIRM | LABEL | LABEL_REQUEST..=MESSAGE_LIST)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4090_bypasses_are_described() {
        let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        let wanted = FastReroute {
            setup: 5,
            hold: 4,
            hops: 9,
            bandwidth: 1e6,
            affinities: [1, 2, 4],
        };
        let note = BypassNote {
            tunnel: 700,
            from: ip("10.9.0.1"),
            to: ip("10.9.0.3"),
            group: 3,
            id: Id {
                epoch: 5,
                number: 6,
            },
        };
        let objects = [note.object(), wanted.object()];
        assert_eq!(FastReroute::find(&objects), Some(wanted));
        assert_eq!(FastReroute::find(&objects[..1]), None);
        assert_eq!(BypassNote::read(&objects[0]), Some(note));
        assert_eq!(BypassNote::read(&objects[1]), None);
        // Another router with only one address, and the label in front of its own one
        let last = [
            STEP_IPV4, 8, 10, 0, 1, 3, 32, 0, STEP_LABEL, 8, 1, 1, 0, 0, 0, 77,
        ];
        let all = record(ip("10.0.0.2"), ip("10.9.0.2"), HAS_BYPASS, Some(9), &last);
        let routers = recorded_routers(&all);
        assert_eq!(routers.len(), 2);
        let first = Recorded {
            link: Some(ip("10.0.0.2")),
            node: Some(ip("10.9.0.2")),
            label: Some(9),
            flags: HAS_BYPASS,
        };
        assert_eq!(routers[0], first);
        assert_eq!(routers[1].address(), Some(ip("10.0.1.3")));
        assert_eq!(routers[1].label, Some(77));
    }

    #[test]
    fn rfc3209_messages_survive_the_wire() {
        let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        let session = Session {
            to: ip("10.9.0.4"),
            tunnel: 7,
            from: 0x0a09_0001,
        };
        let sender = Sender {
            address: ip("10.9.0.1"),
            lsp: 3,
        };
        let step = |address: &str, len, loose| Step {
            address: ip(address),
            len,
            loose,
        };
        let path = Message {
            session: Some(session),
            hop: Some(Hop {
                address: ip("10.0.0.1"),
                link: 5,
            }),
            refresh: Some(30_000),
            route: Some(vec![
                step("10.0.0.2", 32, false),
                step("10.9.0.0", 16, true),
            ]),
            protocol: Some(IPV4),
            attributes: Some(Attributes {
                setup: 7,
                hold: 3,
                flags: SHARED,
                name: "west".into(),
                affinities: Some([1, 2, 4]),
            }),
            flows: vec![Flow {
                traffic: Some(Traffic::new(1.25e6, 1500)),
                sender,
                label: None,
                record: Some(record(ip("10.0.0.1"), ip("10.9.0.1"), 0, None, &[])),
            }],
            others: vec![vec![0, 8, 200, 1, 1, 2, 3, 4]],
            ..Message::new(Kind::Path)
        };
        assert_eq!(Message::read(&path.write()), Ok(path.clone()));
        let resv = Message {
            session: Some(session),
            style: SHARED_EXPLICIT,
            flows: [1, 2]
                .map(|lsp| Flow {
                    traffic: Some(Traffic::new(5.0, 1500)),
                    sender: Sender { lsp, ..sender },
                    label: Some(100 + u32::from(lsp)),
                    record: Some(record(ip("10.0.0.2"), ip("10.9.0.2"), 1, Some(9), &[])),
                })
                .into(),
            ..Message::new(Kind::Resv)
        };
        assert_eq!(Message::read(&resv.write()), Ok(resv.clone()));
        let error = Message {
            problem: Some(Problem::new(ip("10.0.0.9"), ROUTING, LOOP)),
            attributes: None,
            others: Vec::new(),
            ..path.clone()
        };
        assert_eq!(Message::read(&error.write()), Ok(error));
        let hello = Message {
            hello: Some((true, 5, 0)),
            ..Message::new(Kind::Hello)
        };
        assert_eq!(Message::read(&hello.write()), Ok(hello));

        let id = |number| Id {
            epoch: 0xab_cdef,
            number,
        };
        let summary = Message {
            reduces: true,
            id: Some((id(9), true)),
            acks: vec![(id(1), true), (id(2), false)],
            repeated: vec![
                id(3),
                id(4),
                Id {
                    epoch: 1,
                    number: 5,
                },
            ],
            ..Message::new(Kind::Summary)
        };
        assert_eq!(Message::read(&summary.write()), Ok(summary.clone()));
        let tear = Message {
            session: Some(session),
            is_conditional: true,
            capabilities: Some(RARE_REFRESH),
            ..Message::new(Kind::PathTear)
        };
        assert_eq!(Message::read(&tear.write()), Ok(tear.clone()));
        let both = [summary.write(), tear.write()];
        assert_eq!(unbundle(&bundle(&both)), both);
        assert_eq!(unbundle(&both[0]), [&both[0]]);
        assert!(unbundle(&bundle(&both)[..30]).is_empty());
        assert!(id(1).is_older_than(id(2)) && !id(2).is_older_than(id(2)));
        assert!(id(u32::MAX).is_older_than(id(3)));

        let bytes = path.write();
        for len in 0..bytes.len() {
            assert_eq!(Message::read(&bytes[..len]), Err(None));
        }
        let mut bad = bytes.clone();
        bad[20] ^= 1;
        assert_eq!(Message::read(&bad), Err(None));
        // An object that everybody has to understand
        let mut bad = bytes.clone();
        bad.extend([0, 4, 100, 1]);
        bad[2..4].fill(0);
        bad[7] += 4;
        let error = Message::read(&bad).unwrap_err().unwrap();
        assert_eq!((error.1, error.2), (UNKNOWN_CLASS, 100 << 8 | 1));
    }
}
