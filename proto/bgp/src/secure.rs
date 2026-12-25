//! Signed paths (BGPsec, RFC 8205).
//!
//! Every AS on the path signs the prefix, everything that it got from the one before, and which
//! AS it hands the route to. So nobody can shorten a path, or put somebody else into it.

use iris_auth::router_key::{KeyId, RouterKey, verify};
use iris_types::{AsPathSegment, NetAddr, RouterKeys};

use crate::packet::{AFI_IPV4, AFI_IPV6, BgpCapability, OpenMessage, SAFI_UNICAST};

pub const ATTR_BGPSEC_PATH: u8 = 33;
pub const CAP_BGPSEC: u8 = 7;
/// ECDSA on the curve P-256 with SHA-256 (RFC 8208)
const SUITE: u8 = 1;
/// In a capability: signed paths are sent, not received.
const SEND: u8 = 0x08;
const VERSION: u8 = 0xF0;
/// The AS is only one within a confederation.
const CONFED_SEGMENT: u8 = 0x80;

/// The configuration, with the key at hand
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Bgpsec {
    pub key: Option<RouterKey>,
    pub send_only: bool,
    pub transparent_neighbor: bool,
}

/// The families (IPv4, IPv6) that signed paths go along with
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SecureFamilies {
    pub received: (bool, bool),
    pub sent: (bool, bool),
}

fn of(families: (bool, bool), afi: u16) -> bool {
    match afi {
        AFI_IPV4 => families.0,
        AFI_IPV6 => families.1,
        _ => false,
    }
}

impl Bgpsec {
    /// Without a key, there is nothing to send to other networks.
    fn sends(&self, is_internal: bool) -> bool {
        self.key.is_some() || is_internal
    }

    pub fn capabilities(&self, afi: u16, is_internal: bool) -> Vec<BgpCapability> {
        let directions = [(!self.send_only, 0), (self.sends(is_internal), SEND)];
        let wanted = directions.into_iter().filter(|(wanted, _)| *wanted);
        let [high, low] = afi.to_be_bytes();
        let capability = |(_, direction)| BgpCapability::Unknown {
            code: CAP_BGPSEC,
            data: vec![direction, high, low],
        };
        wanted.map(capability).collect()
    }

    pub fn agree(&self, peer: &OpenMessage, is_internal: bool) -> SecureFamilies {
        if !peer.supports_4byte_asn() {
            return SecureFamilies::default();
        }
        let offers = |direction: u8, afi: u16| {
            let plain = BgpCapability::Multiprotocol {
                afi,
                safi: SAFI_UNICAST,
            };
            peer.capabilities.contains(&plain)
                && peer.capabilities.iter().any(|c| match c {
                    BgpCapability::Unknown { code, data } => {
                        *code == CAP_BGPSEC
                            && matches!(data[..], [first, high, low]
                                if first & VERSION == 0
                                    && first & SEND == direction
                                    && u16::from_be_bytes([high, low]) == afi)
                    }
                    _ => false,
                })
        };
        let both = |wanted: bool, direction| {
            let one = |afi| wanted && offers(direction, afi);
            (one(AFI_IPV4), one(AFI_IPV6))
        };
        SecureFamilies {
            received: both(!self.send_only, SEND),
            sent: both(self.sends(is_internal), 0),
        }
    }
}

impl SecureFamilies {
    pub fn receives(&self, afi: u16) -> bool {
        of(self.received, afi)
    }

    pub fn sends(&self, afi: u16) -> bool {
        of(self.sent, afi)
    }
}

/// What an AS adds to a path
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hop {
    /// How often it counts
    pub count: u8,
    flags: u8,
    pub asn: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Signed {
    key: KeyId,
    signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Block {
    suite: u8,
    /// One for each hop
    signatures: Vec<Signed>,
}

/// The attribute BGPSEC_PATH, with the AS that added itself last in front
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecurePath {
    hops: Vec<Hop>,
    blocks: Vec<Block>,
}

/// Cuts off a part that begins with its length in octets, which counts itself.
fn part<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = usize::from(u16::from_be_bytes(*data.first_chunk()?));
    let (part, rest) = data.split_at_checked(length)?;
    *data = rest;
    part.get(2..)
}

impl SecurePath {
    pub fn read(mut data: &[u8]) -> Option<Self> {
        let (hops, rest) = part(&mut data)?.as_chunks::<6>();
        let hops: Vec<_> = hops
            .iter()
            .map(|&[count, flags, a, b, c, d]| Hop {
                count,
                flags,
                asn: u32::from_be_bytes([a, b, c, d]),
            })
            .collect();
        if hops.is_empty() || !rest.is_empty() {
            return None;
        }
        let mut blocks: Vec<Block> = Vec::new();
        while !data.is_empty() {
            let (&suite, mut rest) = part(&mut data)?.split_first()?;
            let mut signatures = Vec::with_capacity(hops.len());
            while !rest.is_empty() {
                let (key, tail) = rest.split_first_chunk()?;
                let (length, tail) = tail.split_first_chunk()?;
                let (signature, tail) =
                    tail.split_at_checked(usize::from(u16::from_be_bytes(*length)))?;
                signatures.push(Signed {
                    key: *key,
                    signature: signature.to_vec(),
                });
                rest = tail;
            }
            if signatures.len() != hops.len() || blocks.iter().any(|b| b.suite == suite) {
                return None;
            }
            blocks.push(Block { suite, signatures });
        }
        (1..=2)
            .contains(&blocks.len())
            .then_some(Self { hops, blocks })
    }

    /// `None` if it is too long.
    pub fn write(&self) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        out.extend(u16::try_from(2 + 6 * self.hops.len()).ok()?.to_be_bytes());
        for hop in &self.hops {
            hop.write(&mut out);
        }
        for block in &self.blocks {
            let mut body = vec![block.suite];
            for signed in &block.signatures {
                signed.write(&mut body);
            }
            out.extend(u16::try_from(2 + body.len()).ok()?.to_be_bytes());
            out.extend(body);
        }
        Some(out)
    }

    /// Who handed the route over
    pub fn last(&self) -> Option<Hop> {
        self.hops.first().copied()
    }

    pub fn has_confederation(&self) -> bool {
        self.hops.iter().any(|h| h.flags & CONFED_SEGMENT != 0)
    }

    /// Whether there are signatures that this router can check.
    pub fn is_known(&self) -> bool {
        self.blocks.iter().any(|b| b.suite == SUITE)
    }

    fn numbers(&self) -> impl Iterator<Item = u32> {
        let each = |h: &Hop| std::iter::repeat_n(h.asn, h.count.into());
        self.hops.iter().flat_map(each)
    }

    /// The same as an AS_PATH
    pub fn as_path(&self) -> Vec<AsPathSegment> {
        let numbers: Vec<u32> = self.numbers().collect();
        // As if they had been added one by one, only the first segment is not full.
        let (first, rest) = numbers.split_at(numbers.len() % 255);
        let parts = std::iter::once(first).chain(rest.chunks(255));
        parts
            .filter(|part| !part.is_empty())
            .map(|part| AsPathSegment::AsSequence(part.to_vec()))
            .collect()
    }

    /// What the AS at `index` has signed when it sent the route to `target`
    fn data(&self, index: usize, signatures: &[Signed], target: u32, prefix: NetAddr) -> Vec<u8> {
        let mut data = target.to_be_bytes().to_vec();
        for (at, hop) in self.hops.iter().enumerate().skip(index) {
            // The own signature is what this is for.
            if let Some(before) = signatures.get(at + 1) {
                before.write(&mut data);
            }
            hop.write(&mut data);
        }
        data.push(SUITE);
        let (afi, address) = match prefix {
            NetAddr::V4(net) => (AFI_IPV4, net.network().octets().to_vec()),
            NetAddr::V6(net) | NetAddr::V6From(net, _) => {
                (AFI_IPV6, net.network().octets().to_vec())
            }
        };
        data.extend(afi.to_be_bytes());
        data.extend([SAFI_UNICAST, prefix.prefix_len()]);
        data.extend(&address[..usize::from(prefix.prefix_len()).div_ceil(8)]);
        data
    }

    /// Whether every AS has sent the route to the next one, and the last one to `target`.
    pub fn is_valid(&self, target: u32, prefix: NetAddr, keys: &RouterKeys) -> bool {
        let Some(block) = self.blocks.iter().find(|b| b.suite == SUITE) else {
            return false;
        };
        let mut target = target;
        self.hops.iter().enumerate().all(|(index, hop)| {
            let signed = &block.signatures[index];
            let data = self.data(index, &block.signatures, target, prefix);
            target = hop.asn;
            keys.any(hop.asn, &signed.key, |key| {
                verify(key, &data, &signed.signature)
            })
        })
    }

    /// Adds this router, which sends the route to `target`.
    pub fn sign(&mut self, own: Hop, target: u32, prefix: NetAddr, key: &RouterKey) {
        self.blocks.retain(|b| b.suite == SUITE);
        if self.blocks.is_empty() {
            self.blocks.push(Block {
                suite: SUITE,
                signatures: Vec::new(),
            });
        }
        self.hops.insert(0, own);
        let mut signatures = std::mem::take(&mut self.blocks[0].signatures);
        signatures.insert(
            0,
            Signed {
                key: key.id(),
                signature: Vec::new(),
            },
        );
        signatures[0].signature = key.sign(&self.data(0, &signatures, target, prefix));
        self.blocks[0].signatures = signatures;
    }

    /// The own hop with which this path becomes `path`, which filters may have changed.
    /// `None` if that takes more, so that it cannot be signed.
    pub fn next_hop(&self, own: u32, path: &[AsPathSegment], extra: u8) -> Option<Hop> {
        let mut numbers = Vec::new();
        for segment in path {
            match segment {
                AsPathSegment::AsSequence(asns) => numbers.extend(asns),
                _ => return None,
            }
        }
        let known: Vec<u32> = self.numbers().collect();
        let added = numbers.strip_suffix(&known[..])?;
        let count = u8::try_from(added.len()).ok()?.checked_add(extra)?;
        added.iter().all(|&asn| asn == own).then_some(Hop {
            count,
            flags: 0,
            asn: own,
        })
    }
}

impl Hop {
    fn write(self, out: &mut Vec<u8>) {
        out.extend([self.count, self.flags]);
        out.extend(self.asn.to_be_bytes());
    }
}

impl Signed {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend(self.key);
        out.extend((self.signature.len() as u16).to_be_bytes());
        out.extend(&self.signature);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{BgpCodecOpts, BgpMessage, PathAttribute, decode_body_opts};
    use iris_auth::router_key::EXAMPLE_KEY;
    use iris_types::RouterKeyRecord;

    const ORIGIN: &str = "7391BABB92A0CB3BE10E59B19EBFFB214E04A91E0CBA1B139A7D38D90F77E55A\
        A05B8E695678E0FA16904B55D9D4F5C0DFC58895EE50BC4F75D205A25BD36FF5";
    const MIDDLE: &str = "28FC5FE9AFCF5F4CAB3F5F85CB212FC1E9D0E0DBEAEE425BD2F0D3175AA0E989\
        EA9B603E38F35FB329DF495641F2BA040F1C3AC6138307F257CBA6B8B588F41F";
    /// RFC 8208 A.3 and A.4
    const IPV4: &str = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF010302000000EC4001010280040400000000800E0D000101\
        04C63364640018C00002901E00CD000E01000001000001000000FBF000BF0147F23BF1AB2F8A9D26\
        864EBBD8DF2711C74406EC00483046022100EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AA\
        F991C34D0EA84EAF371602210090F2C129ABB2F39B6A07963BD555A87AB2B7333B7B91F1668FD861\
        8C83FAC3F1AB4D910F55CAE71A215EF3CAFE3ACC45B5EEC15400483046022100EFD48B2AACB6A8FD\
        1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF37160221008E21F60E44C6066C8B8A95A3C0\
        9D3AD4379585A2D728EEAD07A17ED7AA055ECA";
    const IPV6: &str = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF011002000000F94001010280040400000000800E1A000201\
        10200100100000000000000000C6336464002020010DB8901E00CD000E01000001000001000000FB\
        F000BF0147F23BF1AB2F8A9D26864EBBD8DF2711C74406EC00483046022100EFD48B2AACB6A8FD11\
        40DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716022100D1B94F6251046D2136A105B0F472\
        7CC5BCD674D97D28E61B8F43BDDE91C30626AB4D910F55CAE71A215EF3CAFE3ACC45B5EEC1540048\
        3046022100EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716022100\
        E2A02C68FE53CB96934C781F5A14A2971979200C9156EDF855058E8053F4ACD3";

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u32> = text.chars().filter_map(|c| c.to_digit(16)).collect();
        let pairs = digits.as_chunks::<2>().0;
        pairs.iter().map(|[a, b]| (a * 16 + b) as u8).collect()
    }

    fn record(asn: u32, id: &str, point: &str) -> RouterKeyRecord {
        let mut key = hex("3059301306072a8648ce3d020106082a8648ce3d03010703420004");
        key.extend(hex(point));
        let id = hex(id).try_into().unwrap();
        RouterKeyRecord { asn, id, key }
    }

    fn attribute(message: &str) -> SecurePath {
        let bytes = hex(message);
        let options = BgpCodecOpts::new(true, false);
        let body = decode_body_opts(bytes[18], &bytes[19..], options);
        let Ok(BgpMessage::Update(update)) = body else {
            panic!("not an update");
        };
        // The examples have the number from before there was an official one.
        let path = update.attributes.iter().find_map(|a| match a {
            PathAttribute::Unknown {
                type_code: 30,
                data,
                ..
            } => Some(data),
            _ => None,
        });
        let path = path.unwrap();
        let read = SecurePath::read(path).unwrap();
        assert_eq!(read.write().as_ref(), Some(path));
        for length in 0..path.len() {
            assert_eq!(SecurePath::read(&path[..length]), None);
        }
        read
    }

    #[test]
    fn rfc8208_examples() {
        let keys = RouterKeys::default();
        let origin = record(64496, "AB4D910F55CAE71A215EF3CAFE3ACC45B5EEC154", ORIGIN);
        let middle = record(65536, "47F23BF1AB2F8A9D26864EBBD8DF2711C74406EC", MIDDLE);
        keys.replace_source("test", [origin.clone(), middle]);
        for (message, prefix) in [(IPV4, "192.0.2.0/24"), (IPV6, "2001:db8::/32")] {
            let path = attribute(message);
            let expected = [AsPathSegment::AsSequence(vec![65536, 64496])];
            assert_eq!(path.as_path(), expected);
            let prefix: NetAddr = prefix.parse().unwrap();
            assert!(path.is_valid(65537, prefix, &keys));
            assert!(!path.is_valid(65538, prefix, &keys));
            assert!(!path.is_valid(65537, "192.0.2.0/25".parse().unwrap(), &keys));
            let mut shorter = path.clone();
            shorter.hops.remove(0);
            shorter.blocks[0].signatures.remove(0);
            assert!(shorter.is_valid(65536, prefix, &keys));
            assert!(!shorter.is_valid(65537, prefix, &keys));
            let mut longer = path.clone();
            longer.hops[1].count = 2;
            assert!(!longer.is_valid(65537, prefix, &keys));
        }
        keys.replace_source("test", [origin]);
        let prefix = "192.0.2.0/24".parse().unwrap();
        assert!(!attribute(IPV4).is_valid(65537, prefix, &keys));
    }

    #[test]
    fn own_signatures() {
        let key = RouterKey::from_pem(EXAMPLE_KEY).unwrap();
        let prefix: NetAddr = "2001:db8:8000::/33".parse().unwrap();
        let sequence = |asns: &[u32]| [AsPathSegment::AsSequence(asns.to_vec())];
        let mut path = SecurePath::default();
        // The export filter has added the own AS once more.
        let own = path.next_hop(1, &sequence(&[1]), 1).unwrap();
        path.sign(own, 2, prefix, &key);
        assert_eq!(path.as_path(), sequence(&[1, 1]));
        assert_eq!(path.next_hop(2, &sequence(&[3, 1, 1]), 1), None);
        assert_eq!(path.next_hop(2, &sequence(&[1]), 1), None);
        // A route server does not count.
        let own = path.next_hop(2, &path.as_path(), 0).unwrap();
        path.sign(own, 3, prefix, &key);
        assert_eq!(path.as_path(), sequence(&[1, 1]));
        assert_eq!(path.last().map(|h| (h.asn, h.count)), Some((2, 0)));

        let keys = RouterKeys::default();
        let public = |asn| RouterKeyRecord {
            asn,
            id: key.id(),
            key: key.public_der(),
        };
        keys.replace_source("test", [public(1), public(2)]);
        let sent = SecurePath::read(&path.write().unwrap()).unwrap();
        assert!(sent.is_valid(3, prefix, &keys));

        let hop = Hop {
            count: 200,
            flags: 0,
            asn: 9,
        };
        path.hops = vec![hop, hop];
        let segments = path.as_path();
        assert_eq!(
            segments.iter().map(|s| s.asns().len()).collect::<Vec<_>>(),
            [145, 255]
        );
    }
}
