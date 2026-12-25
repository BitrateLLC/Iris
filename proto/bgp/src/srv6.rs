//! SRv6 segments for the routes of a session (RFC 9252): the packets are wrapped and sent to the
//! segment, which says what the router over there does with them.
//!
//! They are in the BGP Prefix-SID attribute (RFC 8669), a list of TLVs. For labeled routes, it says
//! which label of their global block all routers should use for a prefix.

use std::net::Ipv6Addr;

use iris_types::te::SegmentRouting;
use iris_types::{ExtAttrKey, ExtAttrValue, RouteEntry, Sid};

use crate::packet::{ATTR_FLAG_OPTIONAL, ATTR_FLAG_TRANSITIVE, PathAttribute};

pub(crate) const ATTR_PREFIX_SID: u8 = 40;

const LABEL_INDEX: u8 = 1;
const ORIGINATOR_SRGB: u8 = 3;
const L3_SERVICE: u8 = 5;
const L2_SERVICE: u8 = 6;
const SID_INFORMATION: u8 = 1;
const SID_STRUCTURE: u8 = 1;
/// The length of the fixed part of the SID information
const INFORMATION_LEN: usize = 21;

/// What an attribute says about the packets for the routes
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Service {
    /// Nothing: they are forwarded as usual.
    None,
    Sid(Ipv6Addr),
    /// Something that makes the routes useless
    Invalid(&'static str),
}

/// Takes the first element off a list of TLVs: the type, the value, and all of it.
fn next<'a>(list: &mut &'a [u8]) -> Option<(u8, &'a [u8], &'a [u8])> {
    let &[kind, l0, l1] = list.first_chunk()?;
    let len = 3 + usize::from(u16::from_be_bytes([l0, l1]));
    let (tlv, rest) = list.split_at_checked(len)?;
    *list = rest;
    Some((kind, &tlv[3..], tlv))
}

fn is_service(kind: u8) -> bool {
    kind == L3_SERVICE || kind == L2_SERVICE
}

impl Service {
    pub fn read(mut attribute: &[u8]) -> Self {
        const MALFORMED: Service = Service::Invalid("malformed SRv6 service");
        let mut service = None;
        while let Some(&kind) = attribute.first() {
            let Some((_, value, _)) = next(&mut attribute) else {
                let is_relevant = is_service(kind) || service.is_some();
                return if is_relevant { MALFORMED } else { Self::None };
            };
            if !is_service(kind) {
                continue;
            }
            let Some(found) = read_service(value) else {
                return MALFORMED;
            };
            // Only the first one counts.
            if kind == L3_SERVICE && service.is_none() {
                service = Some(found);
            }
        }
        match service {
            None => Self::None,
            Some(Some(sid)) => Self::Sid(sid),
            Some(None) => Self::Invalid("no usable SRv6 segment"),
        }
    }
}

/// The place of a prefix in the global blocks of the routers, or `None` if the attribute is not
/// one for labeled routes (RFC 8669 6)
pub(crate) fn read_index(mut attribute: &[u8]) -> Option<u32> {
    let mut index = None;
    while !attribute.is_empty() {
        let (kind, value, _) = next(&mut attribute)?;
        match (kind, value.len()) {
            (LABEL_INDEX, 7) => {
                let found = u32::from_be_bytes(*value.last_chunk()?);
                index = index.or(Some(found));
            }
            (ORIGINATOR_SRGB, len) if len > 2 && len % 6 == 2 => {}
            (LABEL_INDEX | ORIGINATOR_SRGB, _) => return None,
            _ => {}
        }
    }
    index
}

pub(crate) fn received_index(route: &RouteEntry) -> Option<u32> {
    read_index(&received(route)?.2)
}

/// The attribute for a prefix that starts here
pub(crate) fn with_index(index: u32, sr: &SegmentRouting) -> PathAttribute {
    let mut data = vec![LABEL_INDEX, 0, 7, 0, 0, 0];
    data.extend(index.to_be_bytes());
    let (first, last) = (*sr.global_block.start(), *sr.global_block.end());
    data.extend([ORIGINATOR_SRGB, 0, 8, 0, 0]);
    data.extend(&first.to_be_bytes()[1..]);
    data.extend(&(last - first + 1).to_be_bytes()[1..]);
    attribute(ATTR_FLAG_OPTIONAL | ATTR_FLAG_TRANSITIVE, data)
}

/// Finds the first usable segment, or returns `None` for a malformed TLV.
fn read_service(value: &[u8]) -> Option<Option<Ipv6Addr>> {
    let mut list = value.get(1..)?;
    let mut sid = None;
    while !list.is_empty() {
        let (kind, value, _) = next(&mut list)?;
        if kind == SID_INFORMATION {
            let found = read_information(value)?;
            sid = sid.or(found);
        }
    }
    Some(sid)
}

fn read_information(value: &[u8]) -> Option<Option<Ipv6Addr>> {
    let (fixed, mut list) = value.split_at_checked(INFORMATION_LEN)?;
    let sid = Ipv6Addr::from(<[u8; 16]>::try_from(&fixed[1..17]).ok()?);
    let mut is_valid = !(sid.is_unspecified()
        || sid.is_loopback()
        || sid.is_multicast()
        || sid.is_unicast_link_local());
    while !list.is_empty() {
        let (kind, value, _) = next(&mut list)?;
        if kind == SID_STRUCTURE {
            // None of the behaviors for these routes has an argument, and there is no label that
            // could have a part of the segment.
            is_valid &= match *value {
                // FRR says this about segments of others that came without this information.
                [0, 0, 0, 0, 0, 0] => true,
                [block, node, function, 0, 0, 0] => {
                    let sum = u32::from(block) + u32::from(node) + u32::from(function);
                    (1..=128).contains(&sum)
                }
                _ => false,
            };
        }
    }
    Some(is_valid.then_some(sid))
}

/// The attribute that came with a route in a session with SRv6
fn received(route: &RouteEntry) -> Option<&(u8, u8, Vec<u8>)> {
    match route.attrs.ext_attrs.get(&ExtAttrKey::BgpPrefixSid) {
        Some(ExtAttrValue::RawAttrs(list)) => list.first(),
        _ => None,
    }
}

/// Where the packets for a route have to be sent
pub(crate) fn received_sid(route: &RouteEntry) -> Option<Ipv6Addr> {
    match Service::read(&received(route)?.2) {
        Service::Sid(sid) => Some(sid),
        _ => None,
    }
}

/// The attribute for a neighbor that gets a route with the next hop as it is.
pub(crate) fn unchanged(route: &RouteEntry) -> Option<PathAttribute> {
    let (flags, _, data) = received(route)?;
    Some(attribute(*flags, data.clone()))
}

/// The same with another next hop, whose own segment is `sid`, if any
pub(crate) fn replaced(route: &RouteEntry, sid: Option<&Sid>) -> Option<PathAttribute> {
    let mut data = Vec::new();
    if let Some(sid) = sid {
        let information = INFORMATION_LEN as u16;
        data.push(L3_SERVICE);
        data.extend((1 + 3 + information).to_be_bytes());
        data.extend([0, SID_INFORMATION]);
        data.extend(information.to_be_bytes());
        data.push(0);
        data.extend(sid.address.octets());
        data.push(0);
        data.extend(sid.behavior().to_be_bytes());
        data.push(0);
    }
    let mut flags = ATTR_FLAG_OPTIONAL | ATTR_FLAG_TRANSITIVE;
    if let Some((old_flags, _, old)) = received(route) {
        flags = *old_flags;
        let mut old = &old[..];
        while let Some((kind, _, tlv)) = next(&mut old) {
            if !is_service(kind) {
                data.extend(tlv);
            }
        }
    }
    (!data.is_empty()).then(|| attribute(flags, data))
}

fn attribute(flags: u8, data: Vec<u8>) -> PathAttribute {
    PathAttribute::Unknown {
        flags,
        type_code: ATTR_PREFIX_SID,
        data,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labeled_routes_have_an_index() {
        let sr = SegmentRouting {
            global_block: 16_000..=16_999,
            prefix_sids: Vec::new(),
        };
        let PathAttribute::Unknown { data, .. } = with_index(70_000, &sr) else {
            panic!("another attribute");
        };
        assert_eq!(data[10..], [3, 0, 8, 0, 0, 0, 62, 128, 0, 3, 232]);
        assert_eq!(read_index(&data), Some(70_000));
        assert_eq!(read_index(&data[..data.len() - 1]), None);
        assert_eq!(read_index(&data[10..]), None);
        let twice = [&data[..], &[9, 0, 1, 7], &[1, 0, 7, 0, 0, 0, 0, 0, 0, 1]].concat();
        assert_eq!(read_index(&twice), Some(70_000));
    }

    #[test]
    fn the_first_usable_segment_counts() {
        let tlv = |kind: u8, value: &[u8]| {
            let mut out = vec![kind];
            out.extend((value.len() as u16).to_be_bytes());
            out.extend(value);
            out
        };
        let information = |sid: &str, more: &[u8]| {
            let mut value = vec![9];
            value.extend(sid.parse::<Ipv6Addr>().unwrap().octets());
            // An unknown behavior is fine.
            value.extend([0xFF, 0xEE, 0xEE, 9]);
            value.extend(more);
            tlv(SID_INFORMATION, &value)
        };
        let service = |parts: &[Vec<u8>]| tlv(L3_SERVICE, &[vec![7], parts.concat()].concat());
        let sid = |sid: &str| Service::Sid(sid.parse().unwrap());
        let label = tlv(1, &[0; 7]);
        let good = information("fc00:1::1", &tlv(SID_STRUCTURE, &[40, 24, 16, 0, 0, 0]));
        let vague = information("fc00:4::1", &tlv(SID_STRUCTURE, &[0; 6]));
        let shifted = information("fc00:2::1", &tlv(SID_STRUCTURE, &[40, 24, 16, 0, 16, 64]));
        let argument = information("fc00:2::1", &tlv(SID_STRUCTURE, &[40, 24, 16, 8, 0, 0]));
        let long = information("fc00:2::1", &tlv(SID_STRUCTURE, &[80, 24, 32, 0, 0, 0]));

        assert_eq!(Service::read(&[]), Service::None);
        assert_eq!(Service::read(&label), Service::None);
        assert_eq!(
            Service::read(&service(std::slice::from_ref(&good))),
            sid("fc00:1::1")
        );
        assert_eq!(Service::read(&service(&[vague])), sid("fc00:4::1"));
        let mixed = service(&[tlv(77, &[1]), shifted.clone(), argument, long, good.clone()]);
        assert_eq!(Service::read(&mixed), sid("fc00:1::1"));
        let second = service(&[information("fc00:3::1", &[])]);
        let two = [label.clone(), service(std::slice::from_ref(&good)), second].concat();
        assert_eq!(Service::read(&two), sid("fc00:1::1"));

        let useless = [
            service(&[]),
            service(&[shifted]),
            service(&[information("fe80::1", &[])]),
        ];
        for useless in useless {
            let read = Service::read(&useless);
            assert_eq!(read, Service::Invalid("no usable SRv6 segment"));
        }
        let bad = service(std::slice::from_ref(&good));
        let cut = |by: usize| bad[..bad.len() - by].to_vec();
        let malformed = [
            cut(1),
            cut(bad.len() - 1),
            tlv(L3_SERVICE, &[]),
            tlv(L2_SERVICE, &[0, 1]),
            service(&[tlv(SID_INFORMATION, &[0; 20])]),
            service(&[information("fc00:1::1", &[1, 0])]),
            [bad.clone(), vec![1, 0]].concat(),
            [bad, tlv(L2_SERVICE, &[])].concat(),
        ];
        for malformed in malformed {
            let read = Service::read(&malformed);
            assert_eq!(
                read,
                Service::Invalid("malformed SRv6 service"),
                "{malformed:?}"
            );
        }
    }
}
