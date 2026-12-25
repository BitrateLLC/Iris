//! What stateful servers and their clients say about LSPs (RFC 8231, RFC 8281), which can be SR
//! paths (RFC 8664, RFC 9603) of policies (RFC 9862)

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use iris_core::{Binding, CandidateId, Constraints, PathStep, PolicyKey, PolicyOrigin, Segments};
use iris_types::csid::{Segment, SidStructure};

use crate::packet::{
    ATTRIBUTES, BANDWIDTH, Class, ENDS_IPV4, ENDS_IPV6, ERROR, HEADER, Kind, METRIC, Message,
    Object, ROUTE, groups, mask, read_route, write_route,
};
use crate::request::Problem;

pub const LSP: Class = (32, 1);
pub const SRP: Class = (33, 1);
const ASSOCIATION_IPV4: Class = (40, 1);
const ASSOCIATION_IPV6: Class = (40, 2);

const TLV_STATEFUL: u16 = 16;
const TLV_NAME: u16 = 17;
const TLV_ENDS_IPV4: u16 = 18;
const TLV_ENDS_IPV6: u16 = 19;
const TLV_PROBLEM: u16 = 20;
pub const TLV_SETUP: u16 = 28;
const TLV_EXTENDED_ID: u16 = 31;
const TLV_SETUPS: u16 = 34;
const TLV_SR: u16 = 26;
const TLV_SRV6: u16 = 27;
const TLV_ASSOCIATIONS: u16 = 35;
const TLV_BINDING: u16 = 55;
const TLV_POLICY_NAME: u16 = 56;
const TLV_PATH_ID: u16 = 57;
const TLV_PATH_NAME: u16 = 58;
const TLV_PREFERENCE: u16 = 59;
const TLV_POLICIES: u16 = 71;

/// The type of associations for SR policies
const POLICY: u16 = 6;

/// Flags of the capabilities
const CAN_UPDATE: u32 = 1;
const CAN_INITIATE: u32 = 4;
const NO_DEPTH_LIMIT: u8 = 1;

/// Flags of an LSP
const IS_DELEGATED: u32 = 1;
const IS_SYNC: u32 = 2;
const IS_REMOVED: u32 = 4;
const IS_WANTED: u32 = 8;
const IS_CREATED: u32 = 0x80;

/// Why an LSP is down
pub const UNACCEPTABLE: u32 = 4;
pub const NOT_SIGNALED: u32 = 8;

const MALFORMED: Problem = (10, 11);
const NO_LSP: Problem = (6, 8);
const NO_SRP: Problem = (6, 10);
const NO_ROUTE: Problem = (6, 9);

/// How an LSP comes into being (RFC 8408)
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Setup {
    #[default]
    Rsvp = 0,
    Labels = 1,
    Srv6 = 3,
}

impl Setup {
    fn of(number: u8) -> Option<Self> {
        let all = [Self::Rsvp, Self::Labels, Self::Srv6];
        all.into_iter().find(|setup| *setup as u8 == number)
    }

    /// What a request for a path or an LSP says. `Err` if we do not know it.
    pub fn read(tlvs: &[(u16, &[u8])]) -> Result<Self, Problem> {
        match find(tlvs, TLV_SETUP) {
            None => Ok(Self::Rsvp),
            Some(value) => {
                let kind = value.get(3).and_then(|kind| Self::of(*kind));
                kind.ok_or((21, 1))
            }
        }
    }

    /// Nothing for RSVP, which does not need it
    pub fn write(self, out: &mut Vec<u8>) {
        if self != Self::Rsvp {
            write_tlv(out, TLV_SETUP, &[0, 0, 0, self as u8]);
        }
    }
}

pub fn write_tlv(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    out.extend(kind.to_be_bytes());
    out.extend((value.len() as u16).to_be_bytes());
    out.extend(value);
    out.resize(out.len().next_multiple_of(4), 0);
}

/// `None` if one of them does not fit in.
pub fn tlvs(mut bytes: &[u8]) -> Option<Vec<(u16, &[u8])>> {
    let mut out = Vec::new();
    while let Some((header, rest)) = bytes.split_first_chunk::<4>() {
        let len = usize::from(u16::from_be_bytes([header[2], header[3]]));
        out.push((u16::from_be_bytes([header[0], header[1]]), rest.get(..len)?));
        // The padding of the last one may be missing.
        bytes = rest.get(len.next_multiple_of(4)..).unwrap_or_default();
    }
    bytes.is_empty().then_some(out)
}

fn find<'a>(tlvs: &[(u16, &'a [u8])], kind: u16) -> Option<&'a [u8]> {
    let mut all = tlvs.iter();
    all.find(|(k, _)| *k == kind).map(|(_, value)| *value)
}

fn word(value: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(*value.get(at..)?.first_chunk()?))
}

fn half(value: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(*value.get(at..)?.first_chunk()?))
}

fn ipv4(value: &[u8], at: usize) -> Option<IpAddr> {
    Some(value.get(at..)?.first_chunk::<4>().copied()?.into())
}

fn ipv6(value: &[u8], at: usize) -> Option<IpAddr> {
    Some(value.get(at..)?.first_chunk::<16>().copied()?.into())
}

fn text(value: &[u8]) -> Option<String> {
    let value = String::from_utf8_lossy(value);
    let value = value.trim_end_matches('\0');
    (!value.is_empty()).then(|| value.into())
}

/// What a side of a session can do beyond answering requests
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Abilities {
    /// Reports of LSPs
    pub reports: bool,
    /// Changes to them
    pub updates: bool,
    /// New ones
    pub creates: bool,
    pub setups: Vec<Setup>,
    /// How many labels the client can add, if there is a limit
    pub depth: Option<u8>,
    pub policies: bool,
}

impl Abilities {
    /// What this implementation can do
    pub fn own(creates: bool) -> Self {
        Self {
            reports: true,
            updates: true,
            creates,
            setups: vec![Setup::Rsvp, Setup::Labels, Setup::Srv6],
            depth: None,
            policies: true,
        }
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        if self.reports {
            let update = if self.updates { CAN_UPDATE } else { 0 };
            let create = if self.creates { CAN_INITIATE } else { 0 };
            write_tlv(out, TLV_STATEFUL, &(update | create).to_be_bytes());
        }
        if !self.setups.is_empty() {
            let mut value = vec![0, 0, 0, self.setups.len() as u8];
            value.extend(self.setups.iter().map(|setup| *setup as u8));
            value.resize(value.len().next_multiple_of(4), 0);
            if self.setups.contains(&Setup::Labels) {
                let limit = match self.depth {
                    Some(depth) => [0, 0, 0, depth],
                    None => [0, 0, NO_DEPTH_LIMIT, 0],
                };
                write_tlv(&mut value, TLV_SR, &limit);
            }
            if self.setups.contains(&Setup::Srv6) {
                write_tlv(&mut value, TLV_SRV6, &[0; 4]);
            }
            write_tlv(out, TLV_SETUPS, &value);
        }
        if self.policies {
            write_tlv(out, TLV_ASSOCIATIONS, &POLICY.to_be_bytes());
            // The names, the preferences and the bindings are all that we use.
            write_tlv(out, TLV_POLICIES, &[0; 4]);
        }
    }

    pub fn read(tlvs: &[(u16, &[u8])]) -> Result<Self, Problem> {
        let mut out = Self::default();
        if let Some(flags) = find(tlvs, TLV_STATEFUL).and_then(|value| word(value, 0)) {
            out.reports = true;
            out.updates = flags & CAN_UPDATE != 0;
            out.creates = flags & CAN_INITIATE != 0;
        }
        out.policies = find(tlvs, TLV_POLICIES).is_some();
        let Some(value) = find(tlvs, TLV_SETUPS) else {
            // RFC 8408 4: it was there before all others.
            out.setups.push(Setup::Rsvp);
            // The way of the drafts, which is still in use
            if let Some(value) = find(tlvs, TLV_SR) {
                out.setups.push(Setup::Labels);
                out.depth = value.get(3).copied().filter(|depth| *depth != 0);
            }
            return Ok(out);
        };
        let count = usize::from(*value.get(3).ok_or(MALFORMED)?);
        let list = value.get(4..4 + count).ok_or(MALFORMED)?;
        out.setups = list.iter().filter_map(|n| Setup::of(*n)).collect();
        let rest = value.get(4 + count.next_multiple_of(4)..);
        let subs = self::tlvs(rest.unwrap_or_default()).ok_or(MALFORMED)?;
        if out.setups.contains(&Setup::Labels) {
            // Some have it at the place where the drafts had it.
            let limit = find(&subs, TLV_SR).or(find(tlvs, TLV_SR));
            let limit = limit.ok_or((10, 12))?;
            let (flags, depth) = (limit.get(2), limit.get(3));
            let has_limit = flags.is_some_and(|flags| flags & NO_DEPTH_LIMIT == 0);
            out.depth = depth.copied().filter(|_| has_limit);
        }
        if out.setups.contains(&Setup::Srv6) && find(&subs, TLV_SRV6).is_none() {
            return Err((10, 34));
        }
        Ok(out)
    }
}

/// What a segment leads to, for clients that find out the label by themselves
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Unknown,
    Router(IpAddr),
    Link(IpAddr, IpAddr),
}

/// A segment as the other side has written it
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sr {
    Label(u32),
    /// Its place in the blocks of labels of routers
    Index(u32),
    Target(Target),
}

/// Where an LSP leads through
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    Steps(Vec<PathStep>),
    Labels(Vec<Sr>),
    Sids(Vec<Segment>),
}

impl From<&Segments> for Route {
    fn from(segments: &Segments) -> Self {
        match segments {
            Segments::Labels(all) => Self::Labels(all.iter().map(|l| Sr::Label(*l)).collect()),
            Segments::Sids(all) => Self::Sids(all.clone()),
        }
    }
}

const STEP_SR: u8 = 36;
const STEP_SRV6: u8 = 40;
const SR_IS_LABEL: u8 = 1;
const SR_NO_SID: u8 = 4;
const SR_NO_TARGET: u8 = 8;
const SRV6_NO_SID: u8 = 1;
const SRV6_NO_TARGET: u8 = 2;
const SRV6_HAS_STRUCTURE: u8 = 4;
/// Of a segment that we know nothing about
const UNKNOWN_BEHAVIOR: u16 = 0xffff;

impl Route {
    pub fn is_empty(&self) -> bool {
        match self {
            Self::Steps(all) => all.is_empty(),
            Self::Labels(all) => all.is_empty(),
            Self::Sids(all) => all.is_empty(),
        }
    }

    pub fn write(&self) -> Object {
        let mut out = Vec::new();
        match self {
            Self::Steps(all) => out = write_route(all),
            Self::Labels(all) => {
                for segment in all {
                    let (flags, value) = match segment {
                        Sr::Label(label) => (SR_NO_TARGET | SR_IS_LABEL, label << 12),
                        Sr::Index(index) => (SR_NO_TARGET, *index),
                        Sr::Target(_) => continue,
                    };
                    out.extend([STEP_SR, 8, 0, flags]);
                    out.extend(value.to_be_bytes());
                }
            }
            Self::Sids(all) => {
                for segment in all {
                    let kind = segment.kind;
                    let (len, flags) = match kind {
                        Some(_) => (32, SRV6_NO_TARGET | SRV6_HAS_STRUCTURE),
                        None => (24, SRV6_NO_TARGET),
                    };
                    let behavior = kind.map_or(UNKNOWN_BEHAVIOR, |(behavior, _)| behavior);
                    out.extend([STEP_SRV6, len, 0, flags, 0, 0]);
                    out.extend(behavior.to_be_bytes());
                    out.extend(segment.address.octets());
                    if let Some((_, s)) = kind {
                        out.extend([s.block, s.node, s.function, s.argument, 0, 0, 0, 0]);
                    }
                }
            }
        }
        Object::new(ROUTE, out)
    }

    pub fn read(value: &[u8], setup: Setup) -> Result<Self, Problem> {
        match setup {
            Setup::Rsvp => read_route(value, false).map(Self::Steps).ok_or(MALFORMED),
            Setup::Labels => read_labels(value).map(Self::Labels),
            Setup::Srv6 => read_sids(value).map(Self::Sids),
        }
    }
}

/// The parts of a route, which all have to be of one kind
fn parts(mut value: &[u8], wanted: u8, mixed: Problem) -> Result<Vec<&[u8]>, Problem> {
    let mut out = Vec::new();
    while let &[kind, len, ..] = value {
        let (part, rest) = value.split_at_checked(len.into()).ok_or(MALFORMED)?;
        if kind & 0x7f != wanted {
            return Err(mixed);
        }
        // RFC 8664 5.2.1: there are no loose ones.
        if part.len() < 8 || kind & 0x80 != 0 {
            return Err(MALFORMED);
        }
        out.push(part);
        value = rest;
    }
    if value.is_empty() {
        Ok(out)
    } else {
        Err(MALFORMED)
    }
}

/// What a segment leads to, by the number of its kind
fn read_target(kind: u8, value: &[u8]) -> Option<Target> {
    Some(match kind {
        0 => Target::Unknown,
        1 => Target::Router(ipv4(value, 0)?),
        2 => Target::Router(ipv6(value, 0)?),
        3 => Target::Link(ipv4(value, 0)?, ipv4(value, 4)?),
        4 => Target::Link(ipv6(value, 0)?, ipv6(value, 16)?),
        // The numbers of interfaces are no use for us.
        5 if value.len() == 16 => Target::Unknown,
        6 if value.len() == 40 => Target::Unknown,
        _ => return None,
    })
}

fn read_labels(value: &[u8]) -> Result<Vec<Sr>, Problem> {
    let mut out = Vec::new();
    for part in parts(value, STEP_SR, (10, 5))? {
        let (kind, flags) = (part[2] >> 4, part[3]);
        let has_sid = flags & SR_NO_SID == 0;
        let has_target = flags & SR_NO_TARGET == 0 && kind != 0;
        if !has_sid && !has_target {
            return Err((10, 6));
        }
        let rest = &part[if has_sid { 8 } else { 4 }..];
        let target = match has_target {
            true => read_target(kind, rest).ok_or((10, 13))?,
            false if rest.is_empty() => Target::Unknown,
            false => return Err(MALFORMED),
        };
        let sid = word(part, 4).filter(|_| has_sid);
        out.push(match sid {
            Some(sid) if flags & SR_IS_LABEL != 0 => match sid >> 12 {
                0..16 => return Err((10, 2)),
                label => Sr::Label(label),
            },
            Some(sid) => Sr::Index(sid),
            None => Sr::Target(target),
        });
    }
    Ok(out)
}

fn read_sids(value: &[u8]) -> Result<Vec<Segment>, Problem> {
    let mut out = Vec::new();
    for part in parts(value, STEP_SRV6, (10, 43))? {
        let (kind, flags) = (part[2] >> 4, part[3]);
        let has_sid = flags & SRV6_NO_SID == 0;
        if !has_sid {
            let has_target = flags & SRV6_NO_TARGET == 0;
            return Err(if has_target { (10, 15) } else { (10, 42) });
        }
        let behavior = half(part, 6).ok_or(MALFORMED)?;
        let Some(IpAddr::V6(address)) = ipv6(part, 8) else {
            return Err(MALFORMED);
        };
        if address.is_unspecified() {
            return Err(MALFORMED);
        }
        let mut rest = &part[24..];
        if flags & SRV6_NO_TARGET == 0 {
            read_target(kind, rest).ok_or((10, 41))?;
            let len = match kind {
                2 => 16,
                4 => 32,
                6 => 40,
                _ => 0,
            };
            rest = rest.get(len..).ok_or(MALFORMED)?;
        }
        let mut structure = None;
        if flags & SRV6_HAS_STRUCTURE != 0 {
            let &[block, node, function, argument, ..] = rest else {
                return Err((10, 37));
            };
            let sum = [block, node, function, argument].map(u32::from);
            if sum.into_iter().sum::<u32>() > 128 {
                return Err((10, 37));
            }
            structure = Some(SidStructure {
                block,
                node,
                function,
                argument,
            });
        }
        let kind = structure.map(|s| (behavior, s));
        out.push(Segment { address, kind });
    }
    Ok(out)
}

/// What an LSP does at the moment
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Operation {
    #[default]
    Down = 0,
    Up = 1,
    Active = 2,
    GoingDown = 3,
    GoingUp = 4,
}

const OPERATIONS: [Operation; 5] = [
    Operation::Down,
    Operation::Up,
    Operation::Active,
    Operation::GoingDown,
    Operation::GoingUp,
];

/// The ends of an LSP, and the numbers that RSVP has for it
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ends {
    pub from: IpAddr,
    pub to: IpAddr,
    pub lsp: u16,
    pub tunnel: u16,
}

/// The path of a policy that an LSP is
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyPart {
    pub key: PolicyKey,
    pub headend: IpAddr,
    pub id: CandidateId,
    pub policy_name: Option<String>,
    pub name: Option<String>,
    pub preference: Option<u32>,
}

/// An LSP in a report, or in what a server wants
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Lsp {
    /// The number of the operation that it is about, if there is one
    pub operation_id: Option<u32>,
    /// With a server that wants to get rid of it, that is part of the operation.
    pub is_removed: bool,
    pub setup: Setup,
    /// 0 if it does not have a number yet
    pub id: u32,
    pub is_delegated: bool,
    pub is_sync: bool,
    pub is_wanted: bool,
    pub is_created: bool,
    pub operation: Operation,
    pub name: Option<String>,
    pub ends: Option<Ends>,
    pub problem: Option<u32>,
    pub binding: Option<Binding>,
    pub policy: Option<PolicyPart>,
    pub route: Option<Route>,
    /// Without the addresses to avoid
    pub wanted: Constraints,
    /// The priority to hold the bandwidth
    pub hold: u8,
}

fn ends_tlv(out: &mut Vec<u8>, ends: &Ends) {
    let numbers = [ends.lsp.to_be_bytes(), ends.tunnel.to_be_bytes()].concat();
    match (ends.from, ends.to) {
        (IpAddr::V4(from), IpAddr::V4(to)) => {
            let from = from.octets();
            let value = [&from[..], &numbers, &from, &to.octets()].concat();
            write_tlv(out, TLV_ENDS_IPV4, &value);
        }
        (IpAddr::V6(from), IpAddr::V6(to)) => {
            let from = from.octets();
            let value = [&from[..], &numbers, &from, &to.octets()].concat();
            write_tlv(out, TLV_ENDS_IPV6, &value);
        }
        // Routers with addresses of one kind and policies for the other
        _ => {}
    }
}

fn read_ends(tlvs: &[(u16, &[u8])]) -> Option<Ends> {
    if let Some(value) = find(tlvs, TLV_ENDS_IPV4) {
        return Some(Ends {
            from: ipv4(value, 0)?,
            lsp: half(value, 4)?,
            tunnel: half(value, 6)?,
            to: ipv4(value, 12)?,
        });
    }
    let value = find(tlvs, TLV_ENDS_IPV6)?;
    Some(Ends {
        from: ipv6(value, 0)?,
        lsp: half(value, 16)?,
        tunnel: half(value, 18)?,
        to: ipv6(value, 36)?,
    })
}

/// Labels first come with all their other bits, and later without them.
fn read_binding(value: &[u8]) -> Option<Binding> {
    match *value.first()? {
        0 | 1 => {
            let bytes = value.get(4..7)?;
            let label = u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]) >> 4;
            Some(Binding::Label(label))
        }
        2 | 3 => match ipv6(value, 4)? {
            IpAddr::V6(sid) => Some(Binding::Sid(sid)),
            IpAddr::V4(_) => None,
        },
        _ => None,
    }
}

fn binding_tlv(out: &mut Vec<u8>, binding: Binding) {
    let value = match binding {
        Binding::Any => return,
        Binding::Label(label) => {
            let label = (label << 4).to_be_bytes();
            vec![0, 0, 0, 0, label[1], label[2], label[3]]
        }
        Binding::Sid(sid) => [&[2, 0, 0, 0][..], &sid.octets()].concat(),
    };
    write_tlv(out, TLV_BINDING, &value);
}

fn endpoint(out: &mut Vec<u8>, ip: IpAddr) {
    match ip {
        IpAddr::V4(ip) => out.extend(ip.octets()),
        IpAddr::V6(ip) => out.extend(ip.octets()),
    }
}

impl PolicyPart {
    fn write(&self) -> Object {
        let mut out = vec![0; 4];
        out.extend(POLICY.to_be_bytes());
        // All paths of a policy have this one.
        out.extend(1_u16.to_be_bytes());
        endpoint(&mut out, self.headend);
        let mut id = self.key.color.to_be_bytes().to_vec();
        endpoint(&mut id, self.key.endpoint);
        write_tlv(&mut out, TLV_EXTENDED_ID, &id);
        if let Some(name) = &self.policy_name {
            write_tlv(&mut out, TLV_POLICY_NAME, name.as_bytes());
        }
        let mut path = vec![self.id.origin as u8, 0, 0, 0];
        path.extend(self.id.originator.0.to_be_bytes());
        // An IPv4 address is at the end (RFC 9862 4.5.1).
        match self.id.originator.1 {
            IpAddr::V4(ip) => {
                path.extend([0; 12]);
                path.extend(ip.octets());
            }
            IpAddr::V6(ip) => path.extend(ip.octets()),
        }
        path.extend(self.id.discriminator.to_be_bytes());
        write_tlv(&mut out, TLV_PATH_ID, &path);
        if let Some(name) = &self.name {
            write_tlv(&mut out, TLV_PATH_NAME, name.as_bytes());
        }
        if let Some(preference) = self.preference {
            write_tlv(&mut out, TLV_PREFERENCE, &preference.to_be_bytes());
        }
        let is_v4 = self.headend.is_ipv4();
        let class = match is_v4 {
            true => ASSOCIATION_IPV4,
            false => ASSOCIATION_IPV6,
        };
        let mut object = Object::new(class, out);
        object.must = false;
        object
    }

    /// `Ok(None)` if the association is for something else
    fn read(object: &Object) -> Result<Option<Self>, Problem> {
        let body = &object.body;
        if half(body, 4) != Some(POLICY) {
            return Ok(None);
        }
        let (headend, rest) = match object.class {
            ASSOCIATION_IPV4 => (ipv4(body, 8), body.get(12..)),
            _ => (ipv6(body, 8), body.get(24..)),
        };
        let (Some(headend), Some(rest)) = (headend, rest) else {
            return Err(MALFORMED);
        };
        let tlvs = tlvs(rest).ok_or(MALFORMED)?;
        let missing = (6, 21);
        let id = find(&tlvs, TLV_EXTENDED_ID).ok_or(missing)?;
        let end = match id.len() {
            8 => ipv4(id, 4),
            20 => ipv6(id, 4),
            _ => None,
        };
        let (Some(color), Some(end)) = (word(id, 0), end) else {
            return Err(MALFORMED);
        };
        let path = find(&tlvs, TLV_PATH_ID).ok_or(missing)?;
        let (Some(asn), Some(IpAddr::V6(from)), Some(discriminator)) =
            (word(path, 4), ipv6(path, 8), word(path, 24))
        else {
            return Err(MALFORMED);
        };
        let bits = from.to_bits();
        let from = match u32::try_from(bits) {
            Ok(bits) => Ipv4Addr::from(bits).into(),
            Err(_) => Ipv6Addr::from(bits).into(),
        };
        let origin = match path[0] {
            20 => PolicyOrigin::Bgp,
            30 => PolicyOrigin::Config,
            _ => PolicyOrigin::Pcep,
        };
        Ok(Some(Self {
            key: PolicyKey {
                color,
                endpoint: end,
            },
            headend,
            id: CandidateId {
                origin,
                originator: (asn, from),
                discriminator,
            },
            policy_name: find(&tlvs, TLV_POLICY_NAME).and_then(text),
            name: find(&tlvs, TLV_PATH_NAME).and_then(text),
            preference: find(&tlvs, TLV_PREFERENCE).and_then(|value| word(value, 0)),
        }))
    }
}

/// What the parts of a message are about
fn operation(number: u32, is_removed: bool, setup: Setup) -> Object {
    let mut body = u32::from(is_removed).to_be_bytes().to_vec();
    body.extend(number.to_be_bytes());
    setup.write(&mut body);
    // RFC 8231 7.2, 7.3: these flags are not for the new objects.
    let mut object = Object::new(SRP, body);
    object.must = false;
    object
}

impl Lsp {
    /// The objects for a message of this kind
    pub fn write(&self, kind: Kind) -> Vec<Object> {
        let mut out = Vec::new();
        let is_report = kind == Kind::Report;
        // Without a number, nobody else can tell how an LSP comes into being.
        if self.operation_id.is_some() || self.setup != Setup::Rsvp {
            let number = self.operation_id.unwrap_or(0);
            let is_removed = self.is_removed && !is_report;
            out.push(operation(number, is_removed, self.setup));
        }
        let flag = |is_set: bool, flag: u32| if is_set { flag } else { 0 };
        let flags = flag(self.is_delegated, IS_DELEGATED)
            | flag(self.is_sync, IS_SYNC)
            | flag(self.is_removed && is_report, IS_REMOVED)
            | flag(self.is_wanted, IS_WANTED)
            | flag(self.is_created, IS_CREATED)
            | (self.operation as u32) << 4;
        let mut body = (self.id << 12 | flags).to_be_bytes().to_vec();
        if let Some(ends) = self.ends.as_ref().filter(|_| is_report) {
            ends_tlv(&mut body, ends);
        }
        if let Some(name) = &self.name {
            write_tlv(&mut body, TLV_NAME, name.as_bytes());
        }
        if let Some(problem) = self.problem {
            write_tlv(&mut body, TLV_PROBLEM, &problem.to_be_bytes());
        }
        if let Some(binding) = self.binding {
            binding_tlv(&mut body, binding);
        }
        let mut object = Object::new(LSP, body);
        object.must = false;
        out.push(object);
        let is_create = kind == Kind::Initiate;
        let association = self.policy.as_ref().map(PolicyPart::write);
        if !is_create {
            out.extend(association.clone());
        }
        if let Some(ends) = self.ends.as_ref().filter(|_| is_create) {
            match (ends.from, ends.to) {
                (IpAddr::V4(from), IpAddr::V4(to)) => {
                    let body = [from.octets(), to.octets()].concat();
                    out.push(Object::new(ENDS_IPV4, body));
                }
                (IpAddr::V6(from), IpAddr::V6(to)) => {
                    let body = [from.octets(), to.octets()].concat();
                    out.push(Object::new(ENDS_IPV6, body));
                }
                _ => {}
            }
        }
        let Some(route) = &self.route else {
            return out;
        };
        out.push(route.write());
        if is_create {
            out.extend(association);
        }
        let wanted = &self.wanted;
        let groups = [&wanted.exclude, &wanted.include_any, &wanted.include_all];
        if self.setup == Setup::Rsvp || groups.iter().any(|groups| !groups.is_empty()) {
            let mut body = Vec::new();
            for groups in groups {
                body.extend(mask(groups).to_be_bytes());
            }
            body.extend([wanted.priority, self.hold, 0, 0]);
            out.push(Object::new(ATTRIBUTES, body));
        }
        if wanted.bandwidth > 0.0 {
            out.push(Object::new(BANDWIDTH, wanted.bandwidth.to_be_bytes()));
        }
        out
    }

    fn read(kind: Kind, objects: &[Object]) -> Result<Self, Problem> {
        let mut out = Self {
            hold: 7,
            ..Self::default()
        };
        out.wanted.priority = 7;
        let mut setup = None;
        let mut has_lsp = false;
        for object in objects {
            let body = &object.body[..];
            match object.class {
                SRP => {
                    let (Some(flags), Some(number)) = (word(body, 0), word(body, 4)) else {
                        return Err(MALFORMED);
                    };
                    out.operation_id = Some(number).filter(|number| *number != 0);
                    out.is_removed |= flags & 1 != 0;
                    let tlvs = tlvs(&body[8..]).ok_or(MALFORMED)?;
                    setup = Some(Setup::read(&tlvs)?);
                }
                LSP if !has_lsp => {
                    has_lsp = true;
                    let flags = word(body, 0).ok_or(MALFORMED)?;
                    let tlvs = tlvs(&body[4..]).ok_or(MALFORMED)?;
                    out.id = flags >> 12;
                    out.is_delegated = flags & IS_DELEGATED != 0;
                    out.is_sync = flags & IS_SYNC != 0;
                    out.is_removed |= kind == Kind::Report && flags & IS_REMOVED != 0;
                    out.is_wanted = flags & IS_WANTED != 0;
                    out.is_created = flags & IS_CREATED != 0;
                    let operation = OPERATIONS.get(flags as usize >> 4 & 7);
                    out.operation = operation.copied().unwrap_or_default();
                    out.name = find(&tlvs, TLV_NAME).and_then(text);
                    out.ends = read_ends(&tlvs);
                    out.problem = find(&tlvs, TLV_PROBLEM).and_then(|value| word(value, 0));
                    out.binding = find(&tlvs, TLV_BINDING).and_then(read_binding);
                }
                ASSOCIATION_IPV4 | ASSOCIATION_IPV6 => {
                    // One that is to go does not matter any more.
                    let is_removed = half(&object.body, 2).is_some_and(|flags| flags & 1 != 0);
                    if !is_removed && let Some(policy) = PolicyPart::read(object)? {
                        out.policy = Some(policy);
                    }
                }
                ENDS_IPV4 | ENDS_IPV6 => {
                    let (from, to) = match object.class {
                        ENDS_IPV4 => (ipv4(body, 0), ipv4(body, 4)),
                        _ => (ipv6(body, 0), ipv6(body, 16)),
                    };
                    let (Some(from), Some(to)) = (from, to) else {
                        return Err(MALFORMED);
                    };
                    out.ends = Some(Ends {
                        from,
                        to,
                        lsp: 0,
                        tunnel: 0,
                    });
                }
                // The first one is what it should be like.
                ROUTE if out.route.is_none() => {
                    let kind = match setup {
                        Some(kind) => kind,
                        // Reports for servers that know it already
                        None => match body.first() {
                            Some(part) if part & 0x7f == STEP_SR => Setup::Labels,
                            Some(part) if part & 0x7f == STEP_SRV6 => Setup::Srv6,
                            _ => Setup::Rsvp,
                        },
                    };
                    setup = Some(kind);
                    out.route = Some(Route::read(body, kind)?);
                }
                ATTRIBUTES => {
                    let word = |at| object.word(at).ok_or(MALFORMED);
                    out.wanted.exclude = groups(word(0)?);
                    out.wanted.include_any = groups(word(4)?);
                    out.wanted.include_all = groups(word(8)?);
                    let &[setup, hold, ..] = body.get(12..).unwrap_or_default() else {
                        return Err(MALFORMED);
                    };
                    (out.wanted.priority, out.hold) = (setup.min(7), hold.min(7));
                }
                BANDWIDTH => out.wanted.bandwidth = object.number(0).ok_or(MALFORMED)?,
                METRIC => {}
                _ if !object.must => {}
                _ => {}
            }
        }
        if !has_lsp {
            return Err(NO_LSP);
        }
        out.setup = setup.unwrap_or_default();
        Ok(out)
    }
}

/// The LSPs in a message, or what is wrong with them and which operations that is about
pub fn read(message: &Message) -> Vec<Result<Lsp, (Option<u32>, Problem)>> {
    let Ok(kind) = message.kind else {
        return Vec::new();
    };
    // Each begins with an operation if it has one.
    let starts = |before: &Object, next: &Object| {
        next.class == SRP || next.class == LSP && before.class != SRP
    };
    let all = message.objects.chunk_by(|a, b| !starts(a, b));
    let all = all.map(|objects| {
        let number = objects.iter().find(|o| o.class == SRP);
        let number = number.and_then(|o| word(&o.body, 4)).filter(|n| *n != 0);
        let lsp = Lsp::read(kind, objects).map_err(|problem| (number, problem))?;
        if kind != Kind::Report {
            if lsp.operation_id.is_none() {
                return Err((None, NO_SRP));
            }
            let needs_route = !lsp.is_removed && (kind == Kind::Update || lsp.id == 0);
            if needs_route && lsp.route.is_none() {
                return Err((number, NO_ROUTE));
            }
        }
        Ok(lsp)
    });
    all.collect()
}

/// Puts LSPs into as few messages as possible.
pub fn pack(kind: Kind, all: impl IntoIterator<Item = Lsp>) -> Vec<Message> {
    const LIMIT: usize = 16_000;
    let mut out: Vec<Message> = Vec::new();
    let mut size = 0;
    for lsp in all {
        let objects = lsp.write(kind);
        let len: usize = objects.iter().map(|o| HEADER + o.body.len()).sum();
        match out.last_mut().filter(|_| size + len < LIMIT) {
            Some(message) => message.objects.extend(objects),
            None => {
                out.push(Message::new(kind, objects));
                size = 0;
            }
        }
        size += len;
    }
    out
}

/// An error about an operation
pub fn error(number: Option<u32>, (kind, value): Problem) -> Message {
    let number = number.map(|number| operation(number, false, Setup::Rsvp));
    let mut objects: Vec<Object> = number.into_iter().collect();
    objects.push(Object::new(ERROR, [0, 0, kind, value]));
    Message::new(Kind::Error, objects)
}

/// The operations that an error is about, and its code
pub fn read_error(message: &Message) -> (Vec<u32>, Problem) {
    let numbers = message.objects.iter().filter(|o| o.class == SRP);
    let problem = message.find(ERROR);
    let problem = problem.and_then(|e| Some((*e.body.get(2)?, *e.body.get(3)?)));
    let numbers = numbers.filter_map(|o| word(&o.body, 4));
    (numbers.collect(), problem.unwrap_or_default())
}
