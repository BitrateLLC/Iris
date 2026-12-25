//! The messages of RIP version 2 (RFC 2453) and RIPng (RFC 2080)

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use iris_auth::{MacAlgorithm, RipAuth, RipKey, equal, md5};

use iris_types::is_routable;

pub const INFINITY: u8 = 16;
/// How many entries a message of version 2 has at most, with that for authentication
const MAX_ENTRIES: usize = 25;
const ENTRY: usize = 20;
const HEADER: usize = 4;
/// Marks an entry of RIPng that has the next hop for those that follow.
const NEXT_HOP: u8 = 0xff;

const FAMILY_IPV4: u16 = 2;
/// The "address family" of authentication
const FAMILY_AUTH: u16 = 0xffff;
const AUTH_TRAILER: u16 = 1;
const AUTH_PASSWORD: u16 = 2;
const AUTH_DIGEST: u16 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Request = 1,
    Response = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub prefix: IpNet,
    pub tag: u16,
    pub metric: u8,
    /// Another router than the sender that is better to use
    pub next_hop: Option<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub command: Command,
    pub entries: Vec<Entry>,
    /// A request for everything
    pub wants_all: bool,
}

/// What a message proves about its sender
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Proof {
    pub key: u8,
    /// Must not get lower.
    pub sequence: u32,
}

impl Message {
    pub fn request_all() -> Self {
        Self {
            command: Command::Request,
            entries: Vec::new(),
            wants_all: true,
        }
    }

    pub fn response(entries: Vec<Entry>) -> Self {
        Self {
            command: Command::Response,
            entries,
            wants_all: false,
        }
    }

    /// Packs the message into as many datagrams of version 2 as it takes.
    pub fn write_v4(&self, auth: &RipAuth, sequence: u32) -> Vec<Vec<u8>> {
        let has_auth = *auth != RipAuth::None;
        self.pack(MAX_ENTRIES - usize::from(has_auth), |entries| {
            let mut out = vec![self.command as u8, 2, 0, 0];
            let mut trailer = None;
            match auth {
                RipAuth::None => {}
                RipAuth::Password(password) => {
                    out.extend(FAMILY_AUTH.to_be_bytes());
                    out.extend(AUTH_PASSWORD.to_be_bytes());
                    let mut field = [0; 16];
                    let len = password.len().min(16);
                    field[..len].copy_from_slice(&password.as_bytes()[..len]);
                    out.extend(field);
                }
                RipAuth::Keys(keys) => {
                    let key = &keys[0];
                    let len = HEADER + ENTRY * (1 + entries.len().max(usize::from(self.wants_all)));
                    out.extend(FAMILY_AUTH.to_be_bytes());
                    out.extend(AUTH_DIGEST.to_be_bytes());
                    out.extend((len as u16).to_be_bytes());
                    out.extend([key.id, key.digest_field()]);
                    out.extend(sequence.to_be_bytes());
                    out.extend([0; 8]);
                    trailer = Some(key);
                }
            }
            if self.wants_all {
                out.extend([0; 19]);
                out.push(INFINITY);
            }
            for entry in entries {
                entry.write_v4(&mut out);
            }
            if let Some(key) = trailer {
                out.extend(FAMILY_AUTH.to_be_bytes());
                out.extend(AUTH_TRAILER.to_be_bytes());
                let digest = key.digest(&out);
                out.extend(digest);
            }
            out
        })
    }

    /// The same for RIPng, where only the size of a datagram is limited.
    pub fn write_v6(&self, space: usize) -> Vec<Vec<u8>> {
        // There can be another entry with a next hop for each.
        let most = (space.saturating_sub(HEADER) / ENTRY / 2).max(1);
        self.pack(most, |entries| {
            let mut out = vec![self.command as u8, 1, 0, 0];
            if self.wants_all {
                out.extend([0; 19]);
                out.push(INFINITY);
            }
            let mut next_hop = None;
            for entry in entries {
                if entry.next_hop != next_hop {
                    next_hop = entry.next_hop;
                    let address = match next_hop {
                        Some(IpAddr::V6(address)) => address,
                        _ => Ipv6Addr::UNSPECIFIED,
                    };
                    out.extend(address.octets());
                    out.extend([0, 0, 0, NEXT_HOP]);
                }
                let IpNet::V6(prefix) = entry.prefix else {
                    continue;
                };
                out.extend(prefix.network().octets());
                out.extend(entry.tag.to_be_bytes());
                out.extend([prefix.prefix_len(), entry.metric]);
            }
            out
        })
    }

    fn pack(&self, most: usize, write: impl Fn(&[Entry]) -> Vec<u8>) -> Vec<Vec<u8>> {
        if self.wants_all {
            return vec![write(&[])];
        }
        self.entries.chunks(most).map(write).collect()
    }

    /// Reads a message of version 2 and checks its authentication. `None`: it is to be ignored.
    pub fn read_v4(data: &[u8], auth: &RipAuth) -> Option<(Self, Option<Proof>)> {
        let (header, body) = data.split_first_chunk::<HEADER>()?;
        let command = Command::read(header[0])?;
        // Version 1 knows no prefix lengths, and nothing that could prove who sent it.
        if header[1] < 2 {
            return None;
        }
        let first = body.first_chunk::<ENTRY>();
        let number = |e: &[u8; ENTRY], at: usize| u16::from_be_bytes([e[at], e[at + 1]]);
        let signed = first.filter(|e| number(e, 0) == FAMILY_AUTH);
        let mut proof = None;
        let mut body = body;
        match (auth, signed) {
            (RipAuth::None, None) => {}
            (RipAuth::Password(password), Some(e)) if number(e, 2) == AUTH_PASSWORD => {
                let mut field = [0; 16];
                let len = password.len().min(16);
                field[..len].copy_from_slice(&password.as_bytes()[..len]);
                if !equal(&field, &e[4..]) {
                    return None;
                }
                body = &body[ENTRY..];
            }
            (RipAuth::Keys(keys), Some(e)) if number(e, 2) == AUTH_DIGEST => {
                let len = usize::from(number(e, 4));
                let key = keys.iter().find(|k| k.id == e[6])?;
                let trailer = data.get(len..)?;
                let digest = trailer.get(4..4 + key.digest_len())?;
                if !trailer.starts_with(&[0xff, 0xff, 0, 1])
                    || !equal(digest, &key.digest(&data[..len + 4]))
                {
                    return None;
                }
                proof = Some(Proof {
                    key: key.id,
                    sequence: u32::from_be_bytes([e[8], e[9], e[10], e[11]]),
                });
                body = data.get(HEADER + ENTRY..len)?;
            }
            _ => return None,
        }
        let (entries, _) = body.as_chunks::<ENTRY>();
        let wants_all = command == Command::Request
            && matches!(entries, [e] if number(e, 0) == 0 && e[19] == INFINITY);
        let entries = match wants_all {
            true => Vec::new(),
            false => entries.iter().filter_map(Entry::read_v4).collect(),
        };
        let message = Self {
            command,
            entries,
            wants_all,
        };
        Some((message, proof))
    }

    pub fn read_v6(data: &[u8]) -> Option<Self> {
        let (header, body) = data.split_first_chunk::<HEADER>()?;
        let command = Command::read(header[0])?;
        if header[1] != 1 {
            return None;
        }
        let (raw, _) = body.as_chunks::<ENTRY>();
        let mut everything = [0; ENTRY];
        everything[19] = INFINITY;
        let wants_all = command == Command::Request && raw == [everything];
        let mut entries = Vec::new();
        let mut next_hop = None;
        let raw = if wants_all { &[] } else { raw };
        for e in raw {
            let address = Ipv6Addr::from(*e.first_chunk::<16>()?);
            let metric = e[19];
            if metric == NEXT_HOP {
                next_hop = address.is_unicast_link_local().then_some(address.into());
                continue;
            }
            let prefix = Ipv6Net::new(address, e[18]).map(|net| IpNet::V6(net.trunc()));
            if let Ok(prefix) = prefix
                && is_routable(&prefix)
                && (1..=INFINITY).contains(&metric)
            {
                entries.push(Entry {
                    prefix,
                    tag: u16::from_be_bytes([e[16], e[17]]),
                    metric,
                    next_hop,
                });
            }
        }
        Some(Self {
            command,
            entries,
            wants_all,
        })
    }
}

impl Command {
    fn read(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Request),
            2 => Some(Self::Response),
            _ => None,
        }
    }
}

impl Entry {
    fn write_v4(&self, out: &mut Vec<u8>) {
        let IpNet::V4(prefix) = self.prefix else {
            return;
        };
        let next_hop = match self.next_hop {
            Some(IpAddr::V4(address)) => address,
            _ => Ipv4Addr::UNSPECIFIED,
        };
        out.extend(FAMILY_IPV4.to_be_bytes());
        out.extend(self.tag.to_be_bytes());
        out.extend(prefix.network().octets());
        out.extend(prefix.netmask().octets());
        out.extend(next_hop.octets());
        out.extend([0, 0, 0, self.metric]);
    }

    fn read_v4(e: &[u8; ENTRY]) -> Option<Self> {
        let address = |at: usize| Ipv4Addr::new(e[at], e[at + 1], e[at + 2], e[at + 3]);
        let prefix = Ipv4Net::with_netmask(address(4), address(8)).ok()?;
        let next_hop = Some(address(12)).filter(|a| !a.is_unspecified());
        let prefix = IpNet::V4(prefix.trunc());
        let is_ok = u16::from_be_bytes([e[0], e[1]]) == FAMILY_IPV4
            && is_routable(&prefix)
            && e[16..19] == [0; 3]
            && (1..=INFINITY).contains(&e[19]);
        is_ok.then_some(Self {
            prefix,
            tag: u16::from_be_bytes([e[2], e[3]]),
            metric: e[19],
            next_hop: next_hop.map(IpAddr::V4),
        })
    }
}

trait Digest {
    fn digest_len(&self) -> usize;
    fn digest_field(&self) -> u8;
    fn digest(&self, data: &[u8]) -> Vec<u8>;
}

impl Digest for RipKey {
    fn digest_len(&self) -> usize {
        self.algorithm.map_or(16, MacAlgorithm::size)
    }

    fn digest_field(&self) -> u8 {
        // Others count the first four bytes of the trailer in for MD5 (RFC 2082).
        match self.algorithm {
            None => 20,
            Some(algorithm) => algorithm.size() as u8,
        }
    }

    /// `data` is everything before the digest.
    fn digest(&self, data: &[u8]) -> Vec<u8> {
        let mut key = self.key.as_bytes().to_vec();
        match self.algorithm {
            None => {
                key.resize(16, 0);
                md5(&[data, &key].concat()).to_vec()
            }
            Some(algorithm) => algorithm.mac_of_digest_key(&key, &[data, &algorithm.padding()]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(prefix: &str, next_hop: &str) -> Vec<Entry> {
        let entry = |metric, next_hop| Entry {
            prefix: prefix.parse().unwrap(),
            tag: 7,
            metric,
            next_hop,
        };
        let next_hop = Some(next_hop.parse().unwrap());
        vec![entry(3, None), entry(16, next_hop), entry(1, None)]
    }

    #[test]
    fn rfc2453_messages_survive() {
        let key = |id, algorithm| RipKey {
            id,
            algorithm,
            key: "secret".into(),
        };
        let md5 = RipAuth::Keys(vec![key(1, None)]);
        let sha = RipAuth::Keys(vec![key(2, Some(MacAlgorithm::HmacSha256)), key(1, None)]);
        let password = RipAuth::Password("secret".into());
        let all = [RipAuth::None, password, md5.clone(), sha.clone()];
        let few = Message::response(entries("10.1.0.0/16", "192.0.2.9"));
        let many = Message::response(few.entries.repeat(20));
        for message in [few, many, Message::request_all()] {
            for auth in &all {
                let sent = message.write_v4(auth, 5);
                let parts = sent.iter().map(|data| {
                    assert!(data.len() <= 512 + 36);
                    Message::read_v4(data, auth).unwrap()
                });
                let parts: Vec<_> = parts.collect();
                assert_eq!(parts[0].0.wants_all, message.wants_all);
                let read: Vec<_> = parts.iter().flat_map(|(m, _)| m.entries.clone()).collect();
                assert_eq!(read, message.entries);
                assert_eq!(parts[0].1.is_some(), matches!(auth, RipAuth::Keys(_)));
                for other in all.iter().filter(|a| *a != auth) {
                    let knows_key = (auth, other) == (&md5, &sha);
                    let read = Message::read_v4(&sent[0], other);
                    assert_eq!(read.is_some(), knows_key, "{auth:?} {other:?}");
                }
                for len in 0..sent[0].len() {
                    Message::read_v4(&sent[0][..len], auth);
                }
            }
        }
    }

    #[test]
    fn rfc2080_messages_survive() {
        let message = Message::response(entries("2001:db8::/32", "fe80::9"));
        let sent = message.write_v6(1200);
        assert_eq!(sent.len(), 1);
        assert_eq!(Message::read_v6(&sent[0]), Some(message));
        let all = Message::request_all();
        assert_eq!(Message::read_v6(&all.write_v6(1200)[0]), Some(all));
        assert_eq!(Message::read_v6(&[2, 2, 0, 0]), None);
    }
}
