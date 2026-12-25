//! Compressed SRv6 segments (RFC 9800): several of them fit into one address if they have the
//! same first part.

use std::fmt;
use std::net::Ipv6Addr;

use serde::{Deserialize, Serialize};

/// How many bits the parts of a segment have (RFC 8986 3.1)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SidStructure {
    pub block: u8,
    pub node: u8,
    pub function: u8,
    pub argument: u8,
}

impl SidStructure {
    /// The argument gets what is left.
    pub fn new(block: u8, node: u8, function: u8) -> Option<Self> {
        let used = block.checked_add(node)?.checked_add(function)?;
        let out = Self {
            block,
            node,
            function,
            argument: 128_u8.checked_sub(used)?,
        };
        (block > 0 && used > block).then_some(out)
    }

    pub fn bytes(self) -> [u8; 4] {
        [self.block, self.node, self.function, self.argument]
    }

    /// The part that can stand next to that of other segments
    pub fn own(self) -> u8 {
        self.node + self.function
    }
}

impl From<[u8; 4]> for SidStructure {
    fn from([block, node, function, argument]: [u8; 4]) -> Self {
        Self {
            block,
            node,
            function,
            argument,
        }
    }
}

impl fmt::Display for SidStructure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "block {} node {}", self.block, self.node)?;
        match self.function {
            0 => Ok(()),
            function => write!(f, " function {function}"),
        }
    }
}

/// How the next segment gets into the address
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavor {
    /// The argument has the others, and moves up.
    Next,
    /// It comes from the segment routing header.
    Replace,
}

impl Flavor {
    pub const END_WITH_NEXT: u16 = 43;
    pub const END_X_WITH_NEXT: u16 = 52;
    pub const END_WITH_REPLACE: u16 = 101;

    fn of(behavior: u16) -> Option<Self> {
        match behavior {
            43..=50 | 52..=59 | 85..=97 => Some(Self::Next),
            101..=112 | 114..=124 | 127..=141 => Some(Self::Replace),
            _ => None,
        }
    }
}

pub const END_WITH_PSP: u16 = 2;

/// What else a segment of the kinds `End` and `End.X` does (RFC 8986 4.16)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extras {
    /// It leads over a certain link.
    pub is_link: bool,
    /// It takes the segments out of the packet if there are no others.
    pub removes: bool,
    /// It unwraps the packet if it is the last one.
    pub unwraps: bool,
}

impl Extras {
    /// `None` for other behaviors
    pub fn of(behavior: u16) -> Option<Self> {
        let (first, is_link, unwraps) = match behavior {
            1..=4 => (1, false, false),
            5..=8 => (5, true, false),
            28..=31 => (28, false, true),
            32..=35 => (32, true, true),
            43..=46 => (43, false, false),
            47..=50 => (47, false, true),
            52..=55 => (52, true, false),
            56..=59 => (56, true, true),
            _ => return None,
        };
        Some(Self {
            is_link,
            removes: (behavior - first) & 1 != 0,
            unwraps,
        })
    }
}

/// A segment on a path, with the number of its behavior and its structure if they are known
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Segment {
    pub address: Ipv6Addr,
    pub kind: Option<(u16, SidStructure)>,
}

impl From<Ipv6Addr> for Segment {
    fn from(address: Ipv6Addr) -> Self {
        Self {
            address,
            kind: None,
        }
    }
}

impl Segment {
    fn bits(self) -> u128 {
        self.address.to_bits()
    }

    /// The structure, if it makes sense and there is no argument
    fn structure(self) -> Option<SidStructure> {
        let (_, s) = self.kind?;
        let is_valid = SidStructure::new(s.block, s.node, s.function) == Some(s);
        let rest = 128 - u32::from(s.argument);
        let is_free = self.bits().checked_shl(rest).is_none_or(|bits| bits == 0);
        (is_valid && is_free).then_some(s)
    }

    /// The structure of one that can be compressed like that
    fn compressible(self, flavor: Flavor) -> Option<SidStructure> {
        let (behavior, _) = self.kind?;
        self.structure()
            .filter(|_| Flavor::of(behavior) == Some(flavor))
    }

    fn block(self, s: SidStructure) -> u128 {
        self.bits() >> (128 - u32::from(s.block))
    }

    /// The bits behind the block, on the right
    fn own(self, s: SidStructure) -> u128 {
        self.bits() << s.block >> (128 - u32::from(s.own()))
    }
}

/// What has to be in a packet for these segments, by RFC 9800 6.2. `None`: they cannot follow
/// each other.
pub fn compress(mut path: &[Segment]) -> Option<Vec<Ipv6Addr>> {
    let mut out = Vec::new();
    while let Some((first, rest)) = path.split_first() {
        path = rest;
        if let Some(s) = first.compressible(Flavor::Next) {
            let (address, used) = with_next(*first, s, rest);
            out.push(address);
            path = &rest[used..];
        } else if let Some(s) = first.compressible(Flavor::Replace) {
            path = &rest[with_replace(*first, s, rest, &mut out)?..];
        } else {
            out.push(first.address);
        }
    }
    Some(out)
}

/// Puts as many of the segments that follow as possible into the argument.
fn with_next(first: Segment, s: SidStructure, rest: &[Segment]) -> (Ipv6Addr, usize) {
    let mut bits = first.bits();
    let mut free = u32::from(s.argument);
    let mut used = 0;
    for segment in rest {
        let flavor = segment.kind.and_then(|(behavior, _)| Flavor::of(behavior));
        let Some(other) = segment
            .structure()
            .filter(|o| flavor != Some(Flavor::Replace) && o.block == s.block)
        else {
            break;
        };
        let len = u32::from(other.own());
        if len > free || segment.block(other) != first.block(s) {
            break;
        }
        free -= len;
        bits |= segment.own(other) << free;
        used += 1;
        // What it does with an argument is something else.
        if flavor.is_none() {
            break;
        }
    }
    (Ipv6Addr::from_bits(bits), used)
}

/// Adds the first segment, and then those that follow as numbers without the block.
fn with_replace(
    first: Segment,
    s: SidStructure,
    rest: &[Segment],
    out: &mut Vec<Ipv6Addr>,
) -> Option<usize> {
    let len = u32::from(s.own());
    if !matches!(len, 16 | 32) {
        return None;
    }
    let mut numbers = Vec::new();
    let mut ends = false;
    for segment in rest {
        if ends || segment.structure() != Some(s) || segment.block(s) != first.block(s) {
            break;
        }
        numbers.push(segment.own(s));
        ends = segment.compressible(Flavor::Replace).is_none();
    }
    let used = numbers.len();
    let places = 128 / len as usize;
    let mut last = None;
    if !ends && used < rest.len() && used.is_multiple_of(places) {
        // The last segment would look for another number, and find what follows: it gets a
        // container of its own, and zero says where the one before ends.
        let start = used.checked_sub(2)?;
        last = Some((rest[start].address, numbers[start + 1]));
        numbers.truncate(start);
    }
    out.push(first.address);
    let container = |numbers: &[u128]| {
        let places = (0..).step_by(len as usize).zip(numbers);
        Ipv6Addr::from_bits(places.fold(0, |all, (at, number)| all | number << at))
    };
    out.extend(numbers.chunks(places).map(container));
    if let Some((address, number)) = last {
        out.extend([address, container(&[number])]);
    }
    Some(used)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn segments(behavior: u16, parts: (u8, u8, u8), all: &[&str]) -> Vec<Segment> {
        let (block, node, function) = parts;
        let structure = SidStructure::new(block, node, function).unwrap();
        let all = all.iter().map(|address| Segment {
            address: address.parse().unwrap(),
            kind: Some((behavior, structure)),
        });
        all.collect()
    }

    fn compressed(path: &[Segment]) -> Vec<String> {
        let all = compress(path).unwrap();
        all.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn rfc9800_segments_share_an_argument() {
        let next = |all: &[&str]| segments(Flavor::END_WITH_NEXT, (32, 16, 0), all);
        let mut path = next(&["fc00:0:1::", "fc00:0:2::", "fc00:0:3::"]);
        assert_eq!(compressed(&path), ["fc00:0:1:2:3::"]);
        // One that ends the path fits as well if its structure is known.
        path.extend(segments(20, (32, 16, 16), &["fc00:0:4:d46::"]));
        assert_eq!(compressed(&path), ["fc00:0:1:2:3:4:d46:0"]);
        path.extend(next(&["fc00:0:5::", "fc00:1:6::", "fc00:1:7::"]));
        path.push("2001:db8::1".parse::<Ipv6Addr>().unwrap().into());
        let all = [
            "fc00:0:1:2:3:4:d46:0",
            "fc00:0:5::",
            "fc00:1:6:7::",
            "2001:db8::1",
        ];
        assert_eq!(compressed(&path), all);
        // There is place for five more.
        let many: Vec<String> = (1..=8).map(|n| format!("fc00:0:{n}::")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(
            compressed(&next(&many)),
            ["fc00:0:1:2:3:4:5:6", "fc00:0:7:8::"]
        );
        // An argument that is taken
        assert_eq!(compressed(&next(&["fc00:0:1:9::", "fc00:0:2::"])).len(), 2);
    }

    #[test]
    fn rfc9800_segments_come_from_the_header() {
        let replace = |count: u16| {
            let all: Vec<String> = (1..=count).map(|n| format!("fc00:0:1:{n}:a::")).collect();
            let all: Vec<&str> = all.iter().map(String::as_str).collect();
            segments(Flavor::END_WITH_REPLACE, (48, 16, 16), &all)
        };
        // Figure 5
        let expected = ["fc00:0:1:1:a::", "5:a:4:a:3:a:2:a", "::7:a:6:a"];
        assert_eq!(compressed(&replace(7)), expected);
        // Something else follows, for which there must be an end.
        let other = Segment::from("2001:db8::1".parse::<Ipv6Addr>().unwrap());
        let and_other = |count| [&replace(count)[..], &[other]].concat();
        let expected = ["fc00:0:1:1:a::", "::3:a:2:a", "2001:db8::1"];
        assert_eq!(compressed(&and_other(3)), expected);
        let expected = [
            "fc00:0:1:1:a::",
            "::3:a:2:a",
            "fc00:0:1:4:a::",
            "::5:a",
            "2001:db8::1",
        ];
        assert_eq!(compressed(&and_other(5)), expected);
        assert_eq!(compress(&and_other(1)), None);
        // Without the flavor, it is the last one.
        let mut path = replace(5);
        path[4].kind.as_mut().unwrap().0 = 1;
        path.push(other);
        let expected = ["fc00:0:1:1:a::", "5:a:4:a:3:a:2:a", "2001:db8::1"];
        assert_eq!(compressed(&path), expected);
    }
}
