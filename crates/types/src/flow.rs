//! Flow specifications (RFC 8955, RFC 8956): rules for packets that BGP spreads, for example to
//! stop an attack before it reaches its target.

use std::cmp::Ordering;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::communities::{ExtCommunity, Ipv6ExtCommunity};

const DESTINATION: u8 = 1;
const SOURCE: u8 = 2;

/// The longest rule that its length field can describe
const MAX_LEN: usize = 0xfff;

/// Bits of an operator
const END: u8 = 0x80;
const AND: u8 = 0x40;
const LESS: u8 = 0x04;
const GREATER: u8 = 0x02;
const EQUAL: u8 = 0x01;
const NOT: u8 = 0x02;
const ALL: u8 = 0x01;

const TCP_FLAGS: [&str; 8] = ["fin", "syn", "rst", "psh", "ack", "urg", "ece", "cwr"];
const FRAGMENTS: [&str; 4] = ["dont-fragment", "later", "first", "last"];
const PROTOCOLS: [(&str, u64); 8] = [
    ("icmp", 1),
    ("tcp", 6),
    ("udp", 17),
    ("gre", 47),
    ("esp", 50),
    ("icmpv6", 58),
    ("ospf", 89),
    ("sctp", 132),
];

/// A part of a packet that a rule can compare with numbers
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FlowField {
    Protocol = 3,
    /// The source or the destination port
    Port,
    DestinationPort,
    SourcePort,
    IcmpType,
    IcmpCode,
    TcpFlags,
    /// Of the whole packet
    Length,
    Dscp,
    Fragment,
    /// IPv6 only
    FlowLabel,
}

impl FlowField {
    pub const EVERY: [Self; 11] = [
        Self::Protocol,
        Self::Port,
        Self::DestinationPort,
        Self::SourcePort,
        Self::IcmpType,
        Self::IcmpCode,
        Self::TcpFlags,
        Self::Length,
        Self::Dscp,
        Self::Fragment,
        Self::FlowLabel,
    ];

    fn from_number(number: u8) -> Option<Self> {
        Self::EVERY.into_iter().find(|f| *f as u8 == number)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Protocol => "protocol",
            Self::Port => "port",
            Self::DestinationPort => "destination-port",
            Self::SourcePort => "source-port",
            Self::IcmpType => "icmp-type",
            Self::IcmpCode => "icmp-code",
            Self::TcpFlags => "tcp-flags",
            Self::Length => "length",
            Self::Dscp => "dscp",
            Self::Fragment => "fragment",
            Self::FlowLabel => "flow-label",
        }
    }

    pub fn max(self) -> u64 {
        match self {
            Self::Protocol | Self::IcmpType | Self::IcmpCode => 0xff,
            Self::Port | Self::DestinationPort | Self::SourcePort | Self::Length => 0xffff,
            Self::TcpFlags => 0xfff,
            Self::Dscp => 0x3f,
            Self::Fragment => 0xf,
            Self::FlowLabel => 0xf_ffff,
        }
    }

    /// Whether the tests are for bits.
    pub fn is_bits(self) -> bool {
        matches!(self, Self::TcpFlags | Self::Fragment)
    }

    fn bit_names(self) -> &'static [&'static str] {
        match self {
            Self::TcpFlags => &TCP_FLAGS,
            Self::Fragment => &FRAGMENTS,
            _ => &[],
        }
    }

    fn number(self, text: &str) -> Option<u64> {
        let named = PROTOCOLS.iter().find(|(name, _)| *name == text);
        let number = match (self, named) {
            (Self::Protocol, Some((_, number))) => *number,
            _ => match text.strip_prefix("0x") {
                Some(hex) => u64::from_str_radix(hex, 16).ok()?,
                None => text.parse().ok()?,
            },
        };
        (number <= self.max()).then_some(number)
    }

    /// Reads tests of which one has to succeed, such as `80`, `1000-2000`, `>=1024&!=8080`,
    /// `syn&!ack`, or `syn+ack` for all and `syn/ack` for any of the bits.
    pub fn read_tests(self, word: &str) -> Option<Vec<FlowTest>> {
        let mut tests = Vec::new();
        for part in word.split('&') {
            let mut add = |op, value| {
                tests.push(FlowTest {
                    and: !tests.is_empty(),
                    op,
                    value,
                });
            };
            if self.is_bits() {
                let (not, part) = match part.strip_prefix('!') {
                    Some(rest) => (NOT, rest),
                    None => (0, part),
                };
                let mode = if part.contains('+') { ALL } else { 0 };
                let mut bits = 0;
                for name in part.split(['+', '/']) {
                    let known = self.bit_names().iter().position(|n| *n == name);
                    bits |= known.map_or_else(|| self.number(name), |bit| Some(1 << bit))?;
                }
                add(not | mode, bits);
            } else if let Some((first, last)) = part.split_once('-') {
                let (first, last) = (self.number(first)?, self.number(last)?);
                if first > last {
                    return None;
                }
                add(GREATER | EQUAL, first);
                add(LESS | EQUAL, last);
            } else {
                let ops = [
                    (">=", GREATER | EQUAL),
                    ("<=", LESS | EQUAL),
                    ("!=", LESS | GREATER),
                    (">", GREATER),
                    ("<", LESS),
                    ("", EQUAL),
                ];
                let mut found = ops.iter();
                let (rest, op) =
                    found.find_map(|(sign, op)| Some((part.strip_prefix(sign)?, *op)))?;
                add(op, self.number(rest)?);
            }
        }
        Some(tests)
    }
}

/// A comparison with a number, or a look at some bits
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowTest {
    /// Both this one and the one before have to succeed; else one of them is enough. This binds
    /// more tightly.
    pub and: bool,
    /// The lower bits of the operator
    op: u8,
    pub value: u64,
}

impl FlowTest {
    /// For numbers: whether smaller, equal and greater ones are fine.
    pub fn accepts(self) -> (bool, bool, bool) {
        let has = |bit| self.op & bit != 0;
        (has(LESS), has(EQUAL), has(GREATER))
    }

    /// For bits: whether all of them have to be set, and whether the result is reversed.
    pub fn bit_mode(self) -> (bool, bool) {
        (self.op & ALL != 0, self.op & NOT != 0)
    }
}

/// Bits of an address: those from `offset` to `len`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowPrefix {
    pub address: IpAddr,
    /// IPv6: how many bits in front do not matter
    pub offset: u8,
    pub len: u8,
}

/// The first `len` bits
fn mask(len: u8) -> u128 {
    u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0)
}

/// The bits of an address, those of IPv4 at the top
fn bits_of(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(a) => u128::from(a.to_bits()) << 96,
        IpAddr::V6(a) => a.to_bits(),
    }
}

fn address_of(v6: bool, bits: u128) -> IpAddr {
    if v6 {
        Ipv6Addr::from_bits(bits).into()
    } else {
        Ipv4Addr::from_bits((bits >> 96) as u32).into()
    }
}

impl FlowPrefix {
    fn encode(self, out: &mut Vec<u8>) {
        out.push(self.len);
        if self.address.is_ipv6() {
            out.push(self.offset);
        }
        let pattern = bits_of(self.address) << self.offset;
        let len = usize::from(self.len - self.offset).div_ceil(8);
        out.extend(&pattern.to_be_bytes()[..len]);
    }

    fn decode(v6: bool, data: &mut &[u8]) -> Option<Self> {
        let mut byte = || data.split_off_first().copied();
        let len = byte()?;
        let offset = if v6 { byte()? } else { 0 };
        let is_valid = match (offset, len) {
            (0, 0) => true,
            _ => offset < len && len <= if v6 { 128 } else { 32 },
        };
        if !is_valid {
            return None;
        }
        let bytes = data.split_off(..usize::from(len - offset).div_ceil(8))?;
        let mut pattern = [0; 16];
        pattern[..bytes.len()].copy_from_slice(bytes);
        let bits = (u128::from_be_bytes(pattern) >> offset) & mask(len) & !mask(offset);
        Some(Self {
            address: address_of(v6, bits),
            offset,
            len,
        })
    }

    /// `None` if it does not start with the first bit
    pub fn net(self) -> Option<IpNet> {
        let net = IpNet::new(self.address, self.len).ok()?;
        (self.offset == 0).then_some(net)
    }

    /// The bits that matter, as an address
    pub fn mask(self) -> IpAddr {
        let bits = mask(self.len) & !mask(self.offset);
        address_of(self.address.is_ipv6(), bits)
    }
}

impl From<IpNet> for FlowPrefix {
    fn from(net: IpNet) -> Self {
        Self {
            address: net.network(),
            offset: 0,
            len: net.prefix_len(),
        }
    }
}

impl FromStr for FlowPrefix {
    type Err = ();

    /// A prefix, or for IPv6 also `address/offset-len`
    fn from_str(text: &str) -> Result<Self, ()> {
        let (address, len) = text.split_once('/').ok_or(())?;
        let address: IpAddr = address.parse().map_err(|_| ())?;
        let (offset, len) = len.split_once('-').unwrap_or(("0", len));
        let number = |text: &str| text.parse::<u8>().map_err(|_| ());
        let prefix = Self {
            address,
            offset: number(offset)?,
            len: number(len)?,
        };
        let (max, max_offset) = if address.is_ipv6() {
            (128, 127)
        } else {
            (32, 0)
        };
        let fits = prefix.len <= max && prefix.offset <= max_offset;
        let is_valid = fits
            && (prefix.offset < prefix.len || (prefix.offset, prefix.len) == (0, 0))
            && bits_of(address) & !bits_of(prefix.mask()) == 0;
        if is_valid { Ok(prefix) } else { Err(()) }
    }
}

impl fmt::Display for FlowPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.offset {
            0 => write!(f, "{}/{}", self.address, self.len),
            offset => write!(f, "{}/{offset}-{}", self.address, self.len),
        }
    }
}

/// A condition; packets have to meet all of a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowPart {
    Destination(FlowPrefix),
    Source(FlowPrefix),
    /// At least one test
    Tests(FlowField, Vec<FlowTest>),
}

impl FlowPart {
    fn number(&self) -> u8 {
        match self {
            Self::Destination(_) => DESTINATION,
            Self::Source(_) => SOURCE,
            Self::Tests(field, _) => *field as u8,
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.number());
        let (field, tests) = match self {
            Self::Destination(prefix) | Self::Source(prefix) => return prefix.encode(out),
            Self::Tests(field, tests) => (*field, tests),
        };
        for (i, test) in tests.iter().enumerate() {
            let size = match test.value {
                _ if field == FlowField::FlowLabel => 2,
                0..=0xff => 0,
                0x100..=0xffff => 1,
                0x1_0000..=0xffff_ffff => 2,
                _ => 3,
            };
            let end = if i + 1 == tests.len() { END } else { 0 };
            let and = if test.and { AND } else { 0 };
            out.push(end | and | size << 4 | test.op);
            out.extend(&test.value.to_be_bytes()[8 - (1 << size)..]);
        }
    }

    fn decode(v6: bool, data: &mut &[u8]) -> Option<Self> {
        let number = data.split_off_first().copied()?;
        match number {
            DESTINATION => return FlowPrefix::decode(v6, data).map(Self::Destination),
            SOURCE => return FlowPrefix::decode(v6, data).map(Self::Source),
            _ => {}
        }
        let field = FlowField::from_number(number)?;
        if field == FlowField::FlowLabel && !v6 {
            return None;
        }
        let mut tests = Vec::new();
        loop {
            let op = data.split_off_first().copied()?;
            let bytes = data.split_off(..1 << (op >> 4 & 3))?;
            let used = if field.is_bits() { NOT | ALL } else { 7 };
            tests.push(FlowTest {
                and: op & AND != 0 && !tests.is_empty(),
                op: op & used,
                value: bytes.iter().fold(0, |v, b| v << 8 | u64::from(*b)),
            });
            if op & END != 0 {
                return Some(Self::Tests(field, tests));
            }
        }
    }
}

impl fmt::Display for FlowPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (field, tests) = match self {
            Self::Destination(prefix) => return write!(f, "destination {prefix}"),
            Self::Source(prefix) => return write!(f, "source {prefix}"),
            Self::Tests(field, tests) => (*field, tests),
        };
        f.write_str(field.name())?;
        let mut i = 0;
        while let Some(&test) = tests.get(i) {
            f.write_str(if test.and { "&" } else { " " })?;
            i += 1;
            if field.is_bits() {
                let (all, not) = test.bit_mode();
                let names = field.bit_names().iter().enumerate();
                let mut set: Vec<String> = names
                    .filter(|(bit, _)| test.value >> bit & 1 != 0)
                    .map(|(_, name)| (*name).to_string())
                    .collect();
                let rest = test.value >> field.bit_names().len() << field.bit_names().len();
                if rest != 0 || set.is_empty() {
                    set.push(format!("{rest:#x}"));
                }
                let set = set.join(if all { "+" } else { "/" });
                write!(f, "{}{set}", if not { "!" } else { "" })?;
                continue;
            }
            // A range, unless something else belongs to its second half
            if let Some(next) = tests.get(i)
                && (test.op, next.op, next.and) == (GREATER | EQUAL, LESS | EQUAL, true)
                && test.value <= next.value
            {
                i += 1;
                write!(f, "{}-{}", test.value, next.value)?;
                continue;
            }
            let sign = match test.accepts() {
                (false, false, false) => "never",
                (true, true, true) => "any",
                (true, false, true) => "!=",
                (true, true, false) => "<=",
                (false, true, true) => ">=",
                (true, false, false) => "<",
                (false, false, true) => ">",
                (false, true, false) => "",
            };
            f.write_str(sign)?;
            if ["never", "any"].contains(&sign) {
                continue;
            }
            let mut named = PROTOCOLS.iter().filter(|_| field == FlowField::Protocol);
            match named.find(|(_, number)| *number == test.value) {
                Some((name, _)) => f.write_str(name)?,
                None => write!(f, "{}", test.value)?,
            }
        }
        Ok(())
    }
}

/// Which packets a rule is about. It is kept the way it was received, as this is its name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FlowRule {
    v6: bool,
    nlri: Vec<u8>,
}

impl FlowRule {
    pub fn new(v6: bool, mut parts: Vec<FlowPart>) -> Result<Self, &'static str> {
        parts.sort_by_key(FlowPart::number);
        if parts.windows(2).any(|p| p[0].number() == p[1].number()) {
            return Err("a rule can only have one condition of each kind");
        }
        let mut nlri = Vec::new();
        for part in &parts {
            part.encode(&mut nlri);
        }
        if nlri.len() > MAX_LEN {
            return Err("the rule is too long");
        }
        Self::decode(v6, &nlri).ok_or("not a valid rule for this address family")
    }

    /// Reads the value of an NLRI.
    pub fn decode(v6: bool, nlri: &[u8]) -> Option<Self> {
        let (mut rest, mut last) = (nlri, 0);
        while !rest.is_empty() {
            let part = FlowPart::decode(v6, &mut rest)?;
            if part.number() <= last {
                return None;
            }
            last = part.number();
        }
        (last != 0).then(|| Self {
            v6,
            nlri: nlri.to_vec(),
        })
    }

    pub fn is_v6(&self) -> bool {
        self.v6
    }

    /// The value of the NLRI
    pub fn nlri(&self) -> &[u8] {
        &self.nlri
    }

    pub fn parts(&self) -> Vec<FlowPart> {
        let mut rest = &self.nlri[..];
        let parts = std::iter::from_fn(|| FlowPart::decode(self.v6, &mut rest));
        parts.collect()
    }

    /// The network that the packets go to, if the rule is for one
    pub fn destination(&self) -> Option<IpNet> {
        match self.parts().first()? {
            FlowPart::Destination(prefix) => prefix.net(),
            _ => None,
        }
    }

    /// Reads the length in front of an NLRI, then the NLRI.
    pub fn split_nlri<'a>(field: &mut &'a [u8]) -> Option<&'a [u8]> {
        let first = usize::from(*field.split_off_first()?);
        let len = if first >= 0xf0 {
            (first & 0xf) << 8 | usize::from(*field.split_off_first()?)
        } else {
            first
        };
        field.split_off(..len)
    }

    /// Writes the NLRI with its length in front.
    pub fn write_nlri(&self, out: &mut Vec<u8>) {
        let len = self.nlri.len() as u16;
        if len < 0xf0 {
            out.push(len as u8);
        } else {
            out.extend((0xf000 | len).to_be_bytes());
        }
        out.extend(&self.nlri);
    }
}

/// Which of two rules comes first (RFC 8955 5.1, RFC 8956 4)
impl Ord for FlowRule {
    fn cmp(&self, other: &Self) -> Ordering {
        let by_family = self.v6.cmp(&other.v6);
        let (ours, theirs) = (self.parts(), other.parts());
        for (a, b) in ours.iter().zip(&theirs) {
            let order = a.number().cmp(&b.number()).then_with(|| match (a, b) {
                (FlowPart::Destination(a), FlowPart::Destination(b))
                | (FlowPart::Source(a), FlowPart::Source(b)) => {
                    let common = mask(a.len.min(b.len));
                    let (x, y) = (bits_of(a.address), bits_of(b.address));
                    let by_offset = a.offset.cmp(&b.offset);
                    by_offset
                        .then((x & common).cmp(&(y & common)))
                        .then(b.len.cmp(&a.len))
                }
                _ => {
                    let (mut x, mut y) = (Vec::new(), Vec::new());
                    a.encode(&mut x);
                    b.encode(&mut y);
                    let common = x.len().min(y.len());
                    x[..common].cmp(&y[..common]).then(y.len().cmp(&x.len()))
                }
            });
            if order != Ordering::Equal {
                return by_family.then(order);
            }
        }
        // More conditions come first. The rest is only there to tell different names apart.
        by_family
            .then(theirs.len().cmp(&ours.len()))
            .then_with(|| self.nlri.cmp(&other.nlri))
    }
}

impl PartialOrd for FlowRule {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for FlowRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, part) in self.parts().iter().enumerate() {
            write!(f, "{}{part}", if i == 0 { "" } else { "; " })?;
        }
        Ok(())
    }
}

/// What to do with the packets, in extended communities. Without any of this, they pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowActions {
    /// Bytes per second; the rest is discarded
    pub rate: Option<u64>,
    /// Packets per second
    pub packet_rate: Option<u64>,
    pub sample: bool,
    /// The packets also have to go through the rules after this one.
    pub go_on: bool,
    /// The route target of a VRF, as a community
    pub redirect: Option<u64>,
    /// Another router to send the packets to (RFC 10085)
    pub target: Option<IpAddr>,
    pub dscp: Option<u8>,
}

/// Types of extended communities
const RATE: u64 = 0x8006;
const PACKET_RATE: u64 = 0x800c;
const ACTION: u64 = 0x8007;
const REDIRECT: [u64; 3] = [0x8008, 0x8108, 0x8208];
const MARK: u64 = 0x8009;
const REDIRECT_IPV4: u64 = 0x010c;
const REDIRECT_IPV6: (u8, u8) = (0, 0x0c);
/// Only a copy of the packets goes to the other router.
const COPY: u16 = 1;

impl FlowActions {
    /// If several communities of a kind contradict each other, the first one counts, or the
    /// highest route target. Those that ask for copies are left out.
    pub fn from_communities(communities: &[ExtCommunity]) -> Self {
        let mut actions = Self::default();
        for community in communities {
            let community = match community {
                ExtCommunity::Plain(community) => community,
                ExtCommunity::Ipv6(c) => {
                    if (c.kind, c.sub_type) == REDIRECT_IPV6 && c.value & COPY == 0 {
                        actions.target.get_or_insert(c.address.into());
                    }
                    continue;
                }
            };
            // Something above 0 must not become 0, which discards everything.
            let rate = f32::from_bits(*community as u32).ceil() as u64;
            match community >> 48 {
                RATE => actions.rate = actions.rate.or(Some(rate)),
                PACKET_RATE => actions.packet_rate = actions.packet_rate.or(Some(rate)),
                ACTION => {
                    actions.go_on |= community & 1 != 0;
                    actions.sample |= community & 2 != 0;
                }
                MARK => {
                    let dscp = (community & 0x3f) as u8;
                    actions.dscp = actions.dscp.or(Some(dscp));
                }
                kind if REDIRECT.contains(&kind) => {
                    actions.redirect = actions.redirect.max(Some(*community));
                }
                REDIRECT_IPV4 if *community as u16 & COPY == 0 => {
                    let address = Ipv4Addr::from((community >> 16) as u32);
                    actions.target.get_or_insert(address.into());
                }
                _ => {}
            }
        }
        actions
    }

    pub fn communities(&self) -> Vec<ExtCommunity> {
        let rate = |kind: u64, rate: u64| kind << 48 | u64::from((rate as f32).to_bits());
        let flags = u64::from(self.go_on) | u64::from(self.sample) << 1;
        let all = [
            self.rate.map(|r| rate(RATE, r)),
            self.packet_rate.map(|r| rate(PACKET_RATE, r)),
            (flags != 0).then_some(ACTION << 48 | flags),
            self.redirect,
            self.dscp.map(|d| MARK << 48 | u64::from(d)),
        ];
        let all = all.into_iter().flatten().map(ExtCommunity::Plain);
        let target = self.target.map(|target| match target {
            IpAddr::V4(ip) => {
                ExtCommunity::Plain(REDIRECT_IPV4 << 48 | u64::from(ip.to_bits()) << 16)
            }
            IpAddr::V6(ip) => ExtCommunity::Ipv6(Ipv6ExtCommunity::new(REDIRECT_IPV6.1, ip, 0)),
        });
        all.chain(target).collect()
    }

    /// [`Self::communities`] without the one for IPv6 addresses
    pub fn plain_communities(&self) -> Vec<u64> {
        let all = self.communities().into_iter();
        all.filter_map(|c| match c {
            ExtCommunity::Plain(c) => Some(c),
            ExtCommunity::Ipv6(_) => None,
        })
        .collect()
    }

    /// [`Self::redirect`] as the ordinary route target that it stands for
    pub fn route_target(&self) -> Option<u64> {
        let kind = |c: u64| (c >> 56 & 0x7f) << 56 | 0x02 << 48;
        self.redirect.map(|c| kind(c) | c & 0xffff_ffff_ffff)
    }

    pub fn discards(&self) -> bool {
        self.rate == Some(0) || self.packet_rate == Some(0)
    }

    /// Reads a route target: `AS:number` or `address:number`.
    pub fn read_redirect(text: &str) -> Option<u64> {
        let (admin, number) = text.split_once(':')?;
        let number: u32 = number.parse().ok()?;
        let short = u16::try_from(number).ok().map(u64::from);
        if let Ok(address) = admin.parse::<Ipv4Addr>() {
            return Some(REDIRECT[1] << 48 | u64::from(address.to_bits()) << 16 | short?);
        }
        let asn: u32 = admin.parse().ok()?;
        Some(match u16::try_from(asn) {
            Ok(asn) => REDIRECT[0] << 48 | u64::from(asn) << 32 | u64::from(number),
            Err(_) => REDIRECT[2] << 48 | u64::from(asn) << 16 | short?,
        })
    }
}

impl fmt::Display for FlowActions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut words = Vec::new();
        if self.discards() {
            words.push("discard".to_string());
        } else {
            words.extend(self.rate.map(|r| format!("rate {r}")));
            words.extend(self.packet_rate.map(|r| format!("packet-rate {r}")));
        }
        words.extend(self.dscp.map(|d| format!("mark {d}")));
        words.extend(self.redirect.map(|c| {
            let (high, low) = ((c >> 16) as u32, c & 0xffff);
            match c >> 48 {
                0x8108 => format!("redirect {}:{low}", Ipv4Addr::from(high)),
                0x8208 => format!("redirect {high}:{low}"),
                _ => format!("redirect {}:{}", c >> 32 & 0xffff, c as u32),
            }
        }));
        words.extend(self.target.map(|ip| format!("redirect {ip}")));
        words.extend(self.sample.then(|| "sample".to_string()));
        words.extend(self.go_on.then(|| "continue".to_string()));
        if words.is_empty() {
            words.push("accept".to_string());
        }
        f.write_str(&words.join(" "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(v6: bool, text: &str) -> FlowRule {
        let part = |part: &str| {
            let (name, value) = part.split_once(' ').unwrap();
            let mut fields = FlowField::EVERY.into_iter();
            match name {
                "destination" => FlowPart::Destination(value.parse().unwrap()),
                "source" => FlowPart::Source(value.parse().unwrap()),
                _ => {
                    let field = fields.find(|f| f.name() == name).unwrap();
                    let tests = value.split(' ').flat_map(|w| field.read_tests(w).unwrap());
                    FlowPart::Tests(field, tests.collect())
                }
            }
        };
        FlowRule::new(v6, text.split("; ").map(part).collect()).unwrap()
    }

    /// The examples of RFC 8955 4.3 and RFC 8956 3.8
    #[test]
    fn rules_are_written_like_in_the_rfcs() {
        let examples: [(bool, &str, &[u8]); 5] = [
            (
                false,
                "destination 192.0.2.0/24; protocol tcp; port 25",
                &[1, 24, 192, 0, 2, 3, 0x81, 6, 4, 0x81, 25],
            ),
            (
                false,
                "destination 192.0.2.0/24; source 203.0.113.0/24; port 137-139 8080",
                &[
                    1, 24, 192, 0, 2, 2, 24, 203, 0, 113, 4, 3, 137, 0x45, 139, 0x91, 0x1f, 0x90,
                ],
            ),
            (
                false,
                "destination 192.0.2.1/32; fragment dont-fragment/first",
                &[1, 32, 192, 0, 2, 1, 12, 0x80, 5],
            ),
            (
                true,
                "destination 2001:db8::/32; source ::1234:5678:9a00:0/64-104; protocol tcp",
                &[
                    1, 32, 0, 0x20, 1, 0xd, 0xb8, 2, 104, 64, 0x12, 0x34, 0x56, 0x78, 0x9a, 3,
                    0x81, 6,
                ],
            ),
            (
                true,
                "destination 2001:db8::/32; source ::1234:5678:9a00:0/65-104",
                &[
                    1, 32, 0, 0x20, 1, 0xd, 0xb8, 2, 104, 65, 0x24, 0x68, 0xac, 0xf1, 0x34,
                ],
            ),
        ];
        for (v6, text, nlri) in examples {
            let rule = rule(v6, text);
            assert_eq!(rule.nlri(), nlri, "{text}");
            assert_eq!(rule.to_string(), text);
            let mut field = Vec::new();
            rule.write_nlri(&mut field);
            assert_eq!(FlowRule::split_nlri(&mut &field[..]), Some(nlri));
        }
        let all = "tcp-flags syn&!ack fin+rst 0x100; length >1000&!=1400; dscp <=5; flow-label 7";
        assert_eq!(rule(true, all).to_string(), all);

        // Out of order, twice, unknown, cut off, an invalid prefix, and nothing at all
        let bad: [&[u8]; 7] = [
            &[3, 0x81, 6, 1, 0],
            &[3, 0x81, 6, 3, 0x81, 6],
            &[14, 0x81, 6],
            &[3, 0x01, 6],
            &[4, 0x91, 6],
            &[1, 33, 1, 2, 3, 4, 5],
            &[],
        ];
        for nlri in bad {
            assert_eq!(FlowRule::decode(false, nlri), None, "{nlri:?}");
        }
        assert_eq!(FlowRule::decode(true, &[1, 64, 64]), None);
    }

    #[test]
    fn the_more_specific_rule_comes_first() {
        let order = [
            "destination 10.0.0.0/8; source 10.1.0.0/16",
            "destination 10.0.0.0/8",
            "destination 192.0.2.1/32",
            "destination 192.0.2.0/24; protocol tcp; port 25",
            "destination 192.0.2.0/24; protocol tcp",
            "destination 192.0.2.0/24",
            "source 192.0.2.0/24",
            "protocol tcp udp",
            "protocol tcp",
            "port 80",
        ];
        for pair in order.windows(2) {
            assert!(rule(false, pair[0]) < rule(false, pair[1]), "{pair:?}");
        }
        assert!(rule(true, "source ::/3-8") < rule(true, "source ::/4-8"));
    }

    #[test]
    fn actions_become_communities() {
        let actions = FlowActions {
            rate: Some(125_000),
            packet_rate: Some(10),
            sample: true,
            go_on: true,
            redirect: FlowActions::read_redirect("65001:4000000000"),
            target: Some("2001:db8::7".parse().unwrap()),
            dscp: Some(46),
        };
        assert_eq!(actions.route_target(), Some(0x0002_fde9_ee6b_2800));
        let communities = actions.communities();
        assert_eq!(FlowActions::from_communities(&communities), actions);
        assert_eq!(
            actions.to_string(),
            "rate 125000 packet-rate 10 mark 46 redirect 65001:4000000000 \
             redirect 2001:db8::7 sample continue"
        );
        for target in ["4200000000:7", "192.0.2.1:65535"] {
            let redirect = FlowActions::read_redirect(target);
            let text = FlowActions {
                redirect,
                ..FlowActions::default()
            };
            assert_eq!(text.to_string(), format!("redirect {target}"));
        }
        assert_eq!(FlowActions::read_redirect("4200000000:65536"), None);
        // Less than one byte per second is not nothing, but less than nothing is.
        let rate =
            |rate: f32| {
                let community = RATE << 48 | u64::from(rate.to_bits());
                FlowActions::from_communities(&[ExtCommunity::Plain(community)])
            };
        let to = |community| FlowActions::from_communities(&[ExtCommunity::Plain(community)]);
        assert_eq!(to(0x010c_0a00_0001_0000).to_string(), "redirect 10.0.0.1");
        assert_eq!(to(0x010c_0a00_0001_0001).target, None, "only copies");
        assert_eq!(rate(0.5).rate, Some(1));
        assert!(rate(-1.0).discards());
    }
}
