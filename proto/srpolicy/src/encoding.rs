//! How BGP carries a path of a policy: in the attribute for tunnels (RFC 9012, RFC 9830 2)

use std::net::Ipv6Addr;

use iris_core::{Binding, Candidate, SegmentList, Segments};
use iris_types::csid::Segment;

/// The attribute for tunnels
pub const TUNNEL: u8 = 23;
const SR_POLICY: u16 = 15;

const PREFERENCE: u8 = 12;
const BINDING: u8 = 13;
const PRIORITY: u8 = 15;
const NULL_LABEL: u8 = 14;
const SID_BINDING: u8 = 20;
const LIST: u8 = 128;
const PATH_NAME: u8 = 129;
const POLICY_NAME: u8 = 130;
/// In a list
const WEIGHT: u8 = 9;
const LABEL: u8 = 1;
const SID: u8 = 13;

const ONLY_THIS: u8 = 0x80;
const DROP: u8 = 0x40;
/// Of a segment
const WITH_STRUCTURE: u8 = 0x10;

/// Takes one part off the front. Those with high numbers can be longer.
fn next<'a>(rest: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
    let (kind, after) = rest.split_first()?;
    let (len, after) = if *kind < 128 {
        let (len, after) = after.split_first()?;
        (usize::from(*len), after)
    } else {
        let (len, after) = after.split_first_chunk()?;
        (usize::from(u16::from_be_bytes(*len)), after)
    };
    let (value, after) = after.split_at_checked(len)?;
    *rest = after;
    Some((*kind, value))
}

/// A number after the flags and an unused byte
fn number(value: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(value.get(2..)?.try_into().ok()?))
}

fn read_list(value: &[u8]) -> Option<SegmentList> {
    let (_, mut rest) = value.split_first()?;
    let (mut labels, mut sids) = (Vec::new(), Vec::new());
    let mut weight = 1;
    while !rest.is_empty() {
        match next(&mut rest)? {
            (WEIGHT, value) => weight = number(value)?,
            (LABEL, value) => labels.push(number(value)? >> 12),
            (SID, value) => {
                let sid: [u8; 16] = value.get(2..18)?.try_into().ok()?;
                let kind = match value.get(18..)? {
                    &[b0, b1, _, _, block, node, function, argument]
                        if value[0] & WITH_STRUCTURE != 0 =>
                    {
                        let parts = [block, node, function, argument];
                        if parts.map(u16::from).iter().sum::<u16>() > 128 {
                            return None;
                        }
                        Some((u16::from_be_bytes([b0, b1]), parts.into()))
                    }
                    _ => None,
                };
                let address = Ipv6Addr::from(sid);
                sids.push(Segment { address, kind });
            }
            // Other ways to say where to go (RFC 9831)
            _ => return None,
        }
    }
    let segments = match (labels.is_empty(), sids.is_empty()) {
        (false, true) => Segments::Labels(labels),
        (true, false) => Segments::Sids(sids),
        _ => return None,
    };
    (weight > 0).then_some(SegmentList { weight, segments })
}

/// `None`: this is no policy, or not all of it makes sense.
pub fn read(attribute: &[u8]) -> Option<Candidate> {
    let mut found = None;
    let mut rest = attribute;
    while !rest.is_empty() {
        let (kind, after) = rest.split_first_chunk()?;
        let (len, after) = after.split_first_chunk()?;
        let len = usize::from(u16::from_be_bytes(*len));
        let (value, after) = after.split_at_checked(len)?;
        rest = after;
        if u16::from_be_bytes(*kind) != SR_POLICY || found.replace(value).is_some() {
            return None;
        }
    }
    let mut rest = found?;
    let mut candidate = Candidate {
        name: None,
        preference: Candidate::DEFAULT_PREFERENCE,
        binding: Binding::Any,
        binding_only: false,
        drop_if_invalid: false,
        lists: Vec::new(),
        computed: None,
    };
    let mut seen = Vec::new();
    let (mut label, mut sid) = (None, None);
    while !rest.is_empty() {
        let (kind, value) = next(&mut rest)?;
        // Only the first one counts.
        if kind != LIST && seen.contains(&kind) {
            continue;
        }
        seen.push(kind);
        match kind {
            PREFERENCE => candidate.preference = number(value)?,
            BINDING => {
                let flags = *value.first()?;
                match value.get(2..) {
                    Some(&[a, b, c, d]) => label = Some(u32::from_be_bytes([a, b, c, d]) >> 12),
                    Some(value) => sid = value.first_chunk::<16>(),
                    None => {}
                }
                candidate.binding_only |= flags & ONLY_THIS != 0;
                candidate.drop_if_invalid |= flags & DROP != 0;
            }
            SID_BINDING => {
                let flags = *value.first()?;
                sid = Some(value.get(2..)?.first_chunk::<16>()?);
                candidate.binding_only |= flags & ONLY_THIS != 0;
                candidate.drop_if_invalid |= flags & DROP != 0;
            }
            LIST => candidate.lists.extend(read_list(value)),
            PATH_NAME => {
                let name = value.get(1..)?;
                candidate.name = Some(String::from_utf8_lossy(name).into_owned());
            }
            PRIORITY | NULL_LABEL | POLICY_NAME => {}
            // Something that other tunnels have (RFC 9830 2.3)
            _ => {}
        }
    }
    let label = label.filter(|l| *l != 0).map(Binding::Label);
    let sid = sid.map(|bytes| Binding::Sid(Ipv6Addr::from(*bytes)));
    let has_sids = |l: &SegmentList| matches!(l.segments, Segments::Sids(_));
    let binding = match candidate.lists.iter().any(has_sids) {
        true => sid.or(label),
        false => label.or(sid),
    };
    candidate.binding = binding.unwrap_or_default();
    Some(candidate)
}

fn put(out: &mut Vec<u8>, kind: u8, value: &[u8]) {
    out.push(kind);
    if kind < 128 {
        out.push(value.len() as u8);
    } else {
        out.extend((value.len() as u16).to_be_bytes());
    }
    out.extend(value);
}

fn put_number(out: &mut Vec<u8>, kind: u8, flags: u8, number: u32) {
    let [a, b, c, d] = number.to_be_bytes();
    put(out, kind, &[flags, 0, a, b, c, d]);
}

pub fn write(candidate: &Candidate) -> Vec<u8> {
    let mut value = Vec::new();
    put_number(&mut value, PREFERENCE, 0, candidate.preference);
    let mut flags = 0;
    if candidate.binding_only {
        flags |= ONLY_THIS;
    }
    if candidate.drop_if_invalid {
        flags |= DROP;
    }
    match candidate.binding {
        Binding::Label(label) => put_number(&mut value, BINDING, flags, label << 12),
        Binding::Sid(sid) => {
            let sid = [&[flags, 0], &sid.octets()[..]].concat();
            put(&mut value, SID_BINDING, &sid);
        }
        Binding::Any if flags != 0 => put(&mut value, BINDING, &[flags, 0]),
        Binding::Any => {}
    }
    if let Some(name) = &candidate.name {
        put(&mut value, PATH_NAME, &[&[0], name.as_bytes()].concat());
    }
    for list in &candidate.lists {
        let mut inside = vec![0];
        put_number(&mut inside, WEIGHT, 0, list.weight);
        match &list.segments {
            Segments::Labels(labels) => {
                for label in labels {
                    // The other router chooses the rest of the field.
                    put_number(&mut inside, LABEL, 0, label << 12 | 0xff);
                }
            }
            Segments::Sids(sids) => {
                for sid in sids {
                    let mut value = vec![0, 0];
                    value.extend(sid.address.octets());
                    if let Some((behavior, structure)) = sid.kind {
                        value[0] |= WITH_STRUCTURE;
                        value.extend(behavior.to_be_bytes());
                        value.extend([0, 0]);
                        value.extend(structure.bytes());
                    }
                    put(&mut inside, SID, &value);
                }
            }
        }
        put(&mut value, LIST, &inside);
    }
    let mut out = SR_POLICY.to_be_bytes().to_vec();
    out.extend((value.len() as u16).to_be_bytes());
    out.extend(value);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_types::csid::SidStructure;

    #[test]
    fn rfc9830_policies_are_read_and_written() {
        let candidate = Candidate {
            name: Some("west".into()),
            preference: 200,
            binding: Binding::Label(900),
            binding_only: true,
            drop_if_invalid: true,
            lists: vec![
                SegmentList {
                    weight: 3,
                    segments: Segments::Labels(vec![16001, 16002]),
                },
                SegmentList {
                    weight: 1,
                    segments: Segments::Sids(vec![
                        "fc00::1".parse::<Ipv6Addr>().unwrap().into(),
                        Segment {
                            address: "fc00:0:1::".parse().unwrap(),
                            kind: SidStructure::new(32, 16, 0).map(|s| (43, s)),
                        },
                    ]),
                },
            ],
            computed: None,
        };
        let bytes = write(&candidate);
        assert_eq!(read(&bytes).as_ref(), Some(&candidate));
        for len in 0..bytes.len() {
            assert_eq!(read(&bytes[..len]), None);
        }
        let candidate = Candidate {
            binding: Binding::Sid("fc00:0:1:b::".parse().unwrap()),
            ..candidate
        };
        assert_eq!(read(&write(&candidate)), Some(candidate));
        // Two policies in one route, and another kind of tunnel
        assert_eq!(read(&[&bytes[..], &bytes].concat()), None);
        assert_eq!(read(&[0, 8, 0, 0]), None);
        // A list with both kinds of segments, one without any, and one without weight
        let mixed = [0, 1, 6, 0, 0, 0, 1, 0, 0xff, 13, 18, 0, 0];
        let mixed = [&mixed[..], &[0; 16]].concat();
        assert_eq!(read_list(&mixed), None);
        assert_eq!(read_list(&[0]), None);
        assert_eq!(read_list(&[0, 9, 6, 0, 0, 0, 0, 0, 0]), None);
    }
}
