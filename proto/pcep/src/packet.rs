//! PCEP messages (RFC 5440 6 and 7)

use std::net::IpAddr;

use iris_core::PathStep;
use iris_types::te::{Groups, write_groups};

use crate::lsp::{Abilities, tlvs};
use crate::request::Problem;

pub const HEADER: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Open = 1,
    Keepalive = 2,
    Request = 3,
    Reply = 4,
    Notification = 5,
    Error = 6,
    Close = 7,
    Report = 10,
    Update = 11,
    Initiate = 12,
}

const KINDS: [Kind; 10] = [
    Kind::Open,
    Kind::Keepalive,
    Kind::Request,
    Kind::Reply,
    Kind::Notification,
    Kind::Error,
    Kind::Close,
    Kind::Report,
    Kind::Update,
    Kind::Initiate,
];

/// The class and type of an object
pub type Class = (u8, u8);

pub const OPEN: Class = (1, 1);
pub const REQUEST: Class = (2, 1);
pub const NO_PATH: Class = (3, 1);
pub const ENDS_IPV4: Class = (4, 1);
pub const ENDS_IPV6: Class = (4, 2);
pub const BANDWIDTH: Class = (5, 1);
/// Of the LSP that there already is
pub const OLD_BANDWIDTH: Class = (5, 2);
pub const METRIC: Class = (6, 1);
pub const ROUTE: Class = (7, 1);
pub const RECORDED_ROUTE: Class = (8, 1);
pub const ATTRIBUTES: Class = (9, 1);
pub const INCLUDE: Class = (10, 1);
pub const TOGETHER: Class = (11, 1);
pub const ERROR: Class = (13, 1);
pub const LOAD_BALANCING: Class = (14, 1);
pub const CLOSE: Class = (15, 1);

/// The classes that this version of the protocol has
pub const CLASSES: std::ops::RangeInclusive<u8> = 1..=15;

const MUST_PROCESS: u8 = 2;
const WAS_IGNORED: u8 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    pub class: Class,
    /// Whether the other side has to understand it
    pub must: bool,
    pub ignored: bool,
    pub body: Vec<u8>,
}

impl Object {
    pub fn new(class: Class, body: impl Into<Vec<u8>>) -> Self {
        Self {
            class,
            must: true,
            ignored: false,
            body: body.into(),
        }
    }

    pub fn word(&self, at: usize) -> Option<u32> {
        Some(u32::from_be_bytes(*self.body.get(at..)?.first_chunk()?))
    }

    pub fn number(&self, at: usize) -> Option<f32> {
        let number = f32::from_bits(self.word(at)?);
        (number.is_finite() && number >= 0.0).then_some(number)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// `Err` with the number of one that is unknown
    pub kind: Result<Kind, u8>,
    pub objects: Vec<Object>,
}

impl Message {
    pub fn new(kind: Kind, objects: Vec<Object>) -> Self {
        let kind = Ok(kind);
        Self { kind, objects }
    }

    pub fn error(kind: u8, value: u8) -> Self {
        Self::new(Kind::Error, vec![Object::new(ERROR, [0, 0, kind, value])])
    }

    pub fn write(&self) -> Vec<u8> {
        let kind = self.kind.map_or_else(|kind| kind, |kind| kind as u8);
        let mut out = vec![1 << 5, kind, 0, 0];
        for object in &self.objects {
            let len = (HEADER + object.body.len()) as u16;
            let must = if object.must { MUST_PROCESS } else { 0 };
            let ignored = if object.ignored { WAS_IGNORED } else { 0 };
            out.extend([object.class.0, object.class.1 << 4 | must | ignored]);
            out.extend(len.to_be_bytes());
            out.extend(&object.body);
        }
        let len = (out.len() as u16).to_be_bytes();
        out[2..4].copy_from_slice(&len);
        out
    }

    /// How many bytes follow a header
    pub fn length([first, _, l0, l1]: [u8; HEADER]) -> Option<usize> {
        let len = usize::from(u16::from_be_bytes([l0, l1]));
        let is_right = first >> 5 == 1 && len.is_multiple_of(4);
        len.checked_sub(HEADER).filter(|_| is_right)
    }

    pub fn read(kind: u8, mut body: &[u8]) -> Option<Self> {
        let mut objects = Vec::new();
        while let &[class, flags, l0, l1, ..] = body {
            let len = usize::from(u16::from_be_bytes([l0, l1]));
            if len < HEADER || !len.is_multiple_of(4) {
                return None;
            }
            let (object, rest) = body.split_at_checked(len)?;
            objects.push(Object {
                class: (class, flags >> 4),
                must: flags & MUST_PROCESS != 0,
                ignored: flags & WAS_IGNORED != 0,
                body: object[HEADER..].to_vec(),
            });
            body = rest;
        }
        let known = KINDS.into_iter().find(|k| *k as u8 == kind);
        body.is_empty().then_some(Self {
            kind: known.ok_or(kind),
            objects,
        })
    }

    pub fn find(&self, class: Class) -> Option<&Object> {
        self.objects.iter().find(|object| object.class == class)
    }
}

/// What a session is like (RFC 5440 7.3), in seconds
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Open {
    /// 0: never
    pub keepalive: u8,
    pub dead: u8,
    pub number: u8,
    pub abilities: Abilities,
}

impl Open {
    pub fn object(&self) -> Object {
        let mut body = vec![1 << 5, self.keepalive, self.dead, self.number];
        self.abilities.write(&mut body);
        Object::new(OPEN, body)
    }

    pub fn read(object: &Object) -> Result<Self, Problem> {
        let malformed = (1, 1);
        match &object.body[..] {
            [first, keepalive, dead, number, rest @ ..] if first >> 5 == 1 => Ok(Self {
                keepalive: *keepalive,
                dead: *dead,
                number: *number,
                abilities: Abilities::read(&tlvs(rest).ok_or(malformed)?)?,
            }),
            _ => Err(malformed),
        }
    }
}

/// The parts of routes (RFC 3209 4.3.3)
const STEP_IPV4: u8 = 1;
const STEP_IPV6: u8 = 2;
const IS_LOOSE: u8 = 0x80;

pub fn write_route(steps: &[PathStep]) -> Vec<u8> {
    let mut out = Vec::new();
    for step in steps {
        let loose = if step.loose { IS_LOOSE } else { 0 };
        match step.address {
            IpAddr::V4(ip) => {
                out.extend([loose | STEP_IPV4, 8]);
                out.extend(ip.octets());
                out.extend([32, 0]);
            }
            IpAddr::V6(ip) => {
                out.extend([loose | STEP_IPV6, 20]);
                out.extend(ip.octets());
                out.extend([128, 0]);
            }
        }
    }
    out
}

/// `None` if there is something else than routers in it, unless `is_recorded`: then there can
/// be labels.
pub fn read_route(mut value: &[u8], is_recorded: bool) -> Option<Vec<PathStep>> {
    let mut out = Vec::new();
    while let &[kind, len, ..] = value {
        let (part, rest) = value.split_at_checked(len.into())?;
        value = rest;
        let ip: Option<(IpAddr, usize)> = match kind & !IS_LOOSE {
            STEP_IPV4 if len == 8 => Some((part[2..].first_chunk::<4>().copied()?.into(), 32)),
            STEP_IPV6 if len == 20 => Some((part[2..].first_chunk::<16>().copied()?.into(), 128)),
            _ if len < 2 => return None,
            _ => None,
        };
        // The length of the prefix
        let is_router = |(_, bits): &(IpAddr, usize)| usize::from(part[len as usize - 2]) == *bits;
        match ip.filter(is_router) {
            Some((address, _)) => out.push(PathStep {
                address,
                loose: kind & IS_LOOSE != 0,
            }),
            None if is_recorded => {}
            None => return None,
        }
    }
    value.is_empty().then_some(out)
}

/// The first 32 groups
pub fn mask(groups: &Groups) -> u32 {
    let bytes = write_groups(groups);
    bytes.first_chunk().map_or(0, |b| u32::from_be_bytes(*b))
}

pub fn groups(mask: u32) -> Groups {
    (0..32).filter(|bit| mask >> bit & 1 != 0).collect()
}
