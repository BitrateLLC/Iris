//! The SRv6 segment of a VPN (RFC 9252 5), in the BGP Prefix-SID attribute

use std::net::Ipv6Addr;

use iris_types::Sid;

/// The type of the attribute
pub const PREFIX_SID: u8 = 40;

const L3_SERVICE: u8 = 5;
const SID_INFORMATION: u8 = 1;
const SID_STRUCTURE: u8 = 1;

/// What stands in the field for the label if the segment is complete (RFC 9252 4)
pub const NO_LABEL: u32 = 3;

pub fn write(sid: &Sid) -> Vec<u8> {
    let mut information = vec![SID_INFORMATION, 0, 21, 0];
    information.extend(sid.address.octets());
    information.push(0);
    information.extend(sid.behavior().to_be_bytes());
    information.push(0);
    let mut out = vec![L3_SERVICE, 0, information.len() as u8 + 1, 0];
    out.extend(information);
    out
}

fn next<'a>(list: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
    let &[kind, l0, l1] = list.first_chunk()?;
    let len = usize::from(u16::from_be_bytes([l0, l1]));
    let (value, rest) = list.get(3..)?.split_at_checked(len)?;
    *list = rest;
    Some((kind, value))
}

/// The segment for packets to a route with this label, which may have some of its bits
pub fn read(mut attribute: &[u8], label: u32) -> Option<Ipv6Addr> {
    while let Some((kind, value)) = next(&mut attribute) {
        if kind != L3_SERVICE {
            continue;
        }
        let mut list = value.get(1..)?;
        while let Some((kind, value)) = next(&mut list) {
            if kind == SID_INFORMATION
                && let Some(sid) = information(value, label)
            {
                return Some(sid);
            }
        }
    }
    None
}

fn information(value: &[u8], label: u32) -> Option<Ipv6Addr> {
    let sid = <[u8; 16]>::try_from(value.get(1..17)?).ok()?;
    let mut sid = u128::from_be_bytes(sid);
    let mut list = value.get(21..)?;
    while let Some((kind, value)) = next(&mut list) {
        if kind != SID_STRUCTURE {
            continue;
        }
        let &[block, node, function, argument, len, offset] = value.first_chunk()?;
        let total = [block, node, function, argument].map(u32::from);
        let (len, offset) = (u32::from(len), u32::from(offset));
        if total.iter().sum::<u32>() > 128 || len > 20 || len + offset > 128 {
            return None;
        }
        if len > 0 {
            // RFC 9252 4: the first bits of the label belong here.
            let bits = u128::from(label >> (20 - len));
            sid |= bits << (128 - offset - len);
        }
    }
    let sid = Ipv6Addr::from(sid);
    let is_usable = !(sid.is_unspecified()
        || sid.is_loopback()
        || sid.is_multicast()
        || sid.is_unicast_link_local());
    is_usable.then_some(sid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_types::SidAction;

    #[test]
    fn rfc9252_a_label_can_have_a_part_of_the_segment() {
        let sid = Sid {
            address: "fc00:1::d4".parse().unwrap(),
            action: SidAction::End,
            next: None,
            psp: false,
        };
        let mut attribute = write(&sid);
        assert_eq!(read(&attribute, NO_LABEL), Some(sid.address));
        // The function has 16 bits at offset 48, all of them in the label.
        attribute.extend([SID_STRUCTURE, 0, 6, 32, 16, 16, 0, 16, 48]);
        for at in [2, 6] {
            attribute[at] += 9;
        }
        let expected = "fc00:1:0:abcd::d4".parse().ok();
        assert_eq!(read(&attribute, 0xabcd0), expected);
        for cut in 1..attribute.len() {
            assert_eq!(read(&attribute[..cut], 5), None);
        }
    }
}
