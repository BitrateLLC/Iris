//! Extended communities, with 8 octets (RFC 4360) or an IPv6 address in them (RFC 5701)

use std::fmt;
use std::net::Ipv6Addr;

use serde::{Deserialize, Serialize};

use crate::{ExtAttrKey, ExtAttrValue, RouteAttrs, format_ext_community};

/// The bit of the type that keeps a community within its AS
const NON_TRANSITIVE: u8 = 0x40;
/// The type of a link bandwidth community (RFC 10005), without the bit above
const LINK_BANDWIDTH: u64 = 0x0004;
/// Which SR policy to take (RFC 9012 4.3, RFC 9830 3)
const COLOR: u64 = 0x030b;

/// Type, sub-type, IPv6 address and two octets (RFC 5701)
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Ipv6ExtCommunity {
    pub kind: u8,
    pub sub_type: u8,
    pub address: Ipv6Addr,
    pub value: u16,
}

impl Ipv6ExtCommunity {
    pub const LEN: usize = 20;

    pub fn new(sub_type: u8, address: Ipv6Addr, value: u16) -> Self {
        Self {
            kind: 0,
            sub_type,
            address,
            value,
        }
    }

    pub fn is_transitive(&self) -> bool {
        self.kind & NON_TRANSITIVE == 0
    }

    pub fn octets(&self) -> [u8; Self::LEN] {
        let mut out = [0; Self::LEN];
        out[0] = self.kind;
        out[1] = self.sub_type;
        out[2..18].copy_from_slice(&self.address.octets());
        out[18..].copy_from_slice(&self.value.to_be_bytes());
        out
    }

    pub fn from_octets(octets: &[u8; Self::LEN]) -> Self {
        let mut address = [0; 16];
        address.copy_from_slice(&octets[2..18]);
        Self {
            kind: octets[0],
            sub_type: octets[1],
            address: address.into(),
            value: u16::from_be_bytes([octets[18], octets[19]]),
        }
    }
}

impl fmt::Display for Ipv6ExtCommunity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (address, value) = (self.address, self.value);
        match (self.kind, self.sub_type) {
            (0, 0x02) => write!(f, "(rt, {address}, {value})"),
            (0, 0x03) => write!(f, "(ro, {address}, {value})"),
            (kind, sub) => write!(f, "(unknown, 0x{kind:02x}{sub:02x}, {address}, {value})"),
        }
    }
}

/// An extended community of either size
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExtCommunity {
    Plain(u64),
    Ipv6(Ipv6ExtCommunity),
}

impl fmt::Display for ExtCommunity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain(community) => f.write_str(&format_ext_community(*community)),
            Self::Ipv6(community) => community.fmt(f),
        }
    }
}

/// What a filter looks for: one community, or all that agree with it in the bits of the mask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtCommunityPattern {
    Plain { value: u64, mask: u64 },
    Ipv6 { value: Ipv6ExtCommunity, any: bool },
}

impl ExtCommunityPattern {
    /// `(link_bandwidth, *, *)`, also the transitive one
    pub fn any_link_bandwidth() -> Self {
        Self::Plain {
            value: LINK_BANDWIDTH << 48,
            mask: 0xBFFF << 48,
        }
    }

    /// `(color, *, *)`
    pub fn any_color() -> Self {
        Self::Plain {
            value: COLOR << 48,
            mask: 0xFFFF << 48,
        }
    }

    /// `(<kind>, *, *)`, whether an AS or an address comes first
    pub fn any_of(sub_type: u8) -> [Self; 2] {
        let plain = Self::Plain {
            value: u64::from(sub_type) << 48,
            mask: 0xFCFF << 48,
        };
        let value = Ipv6ExtCommunity::new(sub_type, Ipv6Addr::UNSPECIFIED, 0);
        [plain, Self::Ipv6 { value, any: true }]
    }

    pub fn exactly(community: ExtCommunity) -> Self {
        match community {
            ExtCommunity::Plain(value) => Self::Plain {
                value,
                mask: u64::MAX,
            },
            ExtCommunity::Ipv6(value) => Self::Ipv6 { value, any: false },
        }
    }

    /// The community, unless this is about more than one.
    pub fn single(&self) -> Option<ExtCommunity> {
        match *self {
            Self::Plain {
                value,
                mask: u64::MAX,
            } => Some(ExtCommunity::Plain(value)),
            Self::Ipv6 { value, any: false } => Some(ExtCommunity::Ipv6(value)),
            _ => None,
        }
    }

    pub fn matches(&self, community: &ExtCommunity) -> bool {
        match (self, community) {
            (Self::Plain { value, mask }, ExtCommunity::Plain(c)) => c & mask == value & mask,
            (Self::Ipv6 { value, any: true }, ExtCommunity::Ipv6(c)) => {
                (c.kind, c.sub_type) == (value.kind, value.sub_type)
            }
            (Self::Ipv6 { value, any: false }, ExtCommunity::Ipv6(c)) => c == value,
            _ => false,
        }
    }
}

/// RFC 10005: bytes per second, together with the AS that says so
pub fn link_bandwidth_community(asn: u16, bytes: f32, is_transitive: bool) -> u64 {
    let kind = if is_transitive {
        LINK_BANDWIDTH
    } else {
        u64::from(NON_TRANSITIVE) << 8 | LINK_BANDWIDTH
    };
    kind << 48 | u64::from(asn) << 32 | u64::from(bytes.to_bits())
}

/// The bandwidth that a community stands for, if it is about that.
pub fn color_community(scope: u8, color: u32) -> u64 {
    COLOR << 48 | u64::from(scope & 3) << 46 | u64::from(color)
}

/// Which endpoints will do, and the color
pub fn as_color(community: u64) -> Option<(u8, u32)> {
    (community >> 48 == COLOR).then_some(((community >> 46) as u8 & 3, community as u32))
}

pub fn as_link_bandwidth(community: u64) -> Option<f32> {
    let kind = community >> 48 & !(u64::from(NON_TRANSITIVE) << 8);
    (kind == LINK_BANDWIDTH).then(|| f32::from_bits(community as u32))
}

impl RouteAttrs {
    fn plain_ext_communities(&self) -> &[u64] {
        match self.ext_attrs.get(&ExtAttrKey::BgpExtCommunity) {
            Some(ExtAttrValue::ExtCommunities(list)) => list,
            _ => &[],
        }
    }

    pub fn ipv6_ext_communities(&self) -> &[Ipv6ExtCommunity] {
        match self.ext_attrs.get(&ExtAttrKey::BgpIpv6ExtCommunity) {
            Some(ExtAttrValue::Ipv6ExtCommunities(list)) => list,
            _ => &[],
        }
    }

    pub fn ext_communities(&self) -> Vec<ExtCommunity> {
        let plain = self.plain_ext_communities().iter();
        let plain = plain.map(|c| ExtCommunity::Plain(*c));
        let ipv6 = self.ipv6_ext_communities().iter();
        plain.chain(ipv6.map(|c| ExtCommunity::Ipv6(*c))).collect()
    }

    /// Replaces all extended communities.
    pub fn set_ext_communities(&mut self, all: impl IntoIterator<Item = ExtCommunity>) {
        let (mut plain, mut ipv6) = (Vec::new(), Vec::new());
        for community in all {
            match community {
                ExtCommunity::Plain(c) => plain.push(c),
                ExtCommunity::Ipv6(c) => ipv6.push(c),
            }
        }
        self.ext_attrs.remove(&ExtAttrKey::BgpExtCommunity);
        self.ext_attrs.remove(&ExtAttrKey::BgpIpv6ExtCommunity);
        if !plain.is_empty() {
            let value = ExtAttrValue::ExtCommunities(plain);
            self.ext_attrs.insert(ExtAttrKey::BgpExtCommunity, value);
        }
        if !ipv6.is_empty() {
            let value = ExtAttrValue::Ipv6ExtCommunities(ipv6);
            self.ext_attrs
                .insert(ExtAttrKey::BgpIpv6ExtCommunity, value);
        }
    }

    /// RFC 10005 §4: the lowest one counts, negative ones do not.
    pub fn link_bandwidth(&self) -> Option<f32> {
        let all = self.plain_ext_communities().iter();
        all.filter_map(|c| as_link_bandwidth(*c))
            .filter(|bytes| bytes.is_finite() && !bytes.is_sign_negative())
            .min_by(f32::total_cmp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RouteDest, RouteSource};

    #[test]
    fn communities_of_both_sizes() {
        let address: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let long = Ipv6ExtCommunity::new(2, address, 100);
        assert_eq!(Ipv6ExtCommunity::from_octets(&long.octets()), long);
        assert_eq!(long.to_string(), "(rt, 2001:db8::1, 100)");

        let mut attrs = RouteAttrs::new(100, RouteSource::Bgp, RouteDest::Unreachable);
        let target = ExtCommunity::Plain(crate::encode_ext_comm_as2(2, 65000, 1));
        let origin = ExtCommunity::Plain(crate::encode_ext_comm_as2(3, 65000, 1));
        let all = [target, origin, ExtCommunity::Ipv6(long)];
        attrs.set_ext_communities(all);
        assert_eq!(attrs.ext_communities(), all);
        let any_target = ExtCommunityPattern::any_of(2);
        attrs.set_ext_communities(
            all.into_iter()
                .filter(|c| !any_target.iter().any(|p| p.matches(c))),
        );
        assert_eq!(attrs.ext_communities(), [origin]);
        assert!(
            !attrs
                .ext_attrs
                .contains_key(&ExtAttrKey::BgpIpv6ExtCommunity)
        );
    }

    #[test]
    fn lowest_link_bandwidth_counts() {
        let mut attrs = RouteAttrs::new(100, RouteSource::Bgp, RouteDest::Unreachable);
        assert_eq!(attrs.link_bandwidth(), None);
        let of = |bytes, is_transitive| {
            ExtCommunity::Plain(link_bandwidth_community(65000, bytes, is_transitive))
        };
        attrs.set_ext_communities([of(125e6, false), of(1e6, true), of(-1.0, true)]);
        assert_eq!(attrs.link_bandwidth(), Some(1e6));
        // The example of the RFC's predecessors: 1 Gbit/s
        assert_eq!(
            link_bandwidth_community(65000, 125e6, false),
            0x4004_FDE8_4CEE_6B28
        );
    }
}
