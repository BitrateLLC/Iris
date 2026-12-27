//! Outbound route filters exchanged with a neighbor (RFC 5291), for address prefixes (RFC 5292).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use ipnet::{Ipv4Net, Ipv6Net};
use iris_types::{NetAddr, OrfPrefix};
use tracing::warn;

use crate::packet::{BgpMessage, OrfChange, OrfEntry, SAFI_UNICAST};

/// More than this from one neighbor is treated as no filter at all.
const MAX_ENTRIES: usize = 100_000;
/// Few enough to fit into a 4096-byte message, even for IPv6.
const ENTRIES_PER_MESSAGE: usize = 150;

/// The filter one neighbor asked for, for one address family.
#[derive(Default)]
pub(crate) struct PrefixOrf {
    entries: BTreeMap<u32, OrfEntry>,
    /// Sequence numbers of the entries for each prefix.
    by_prefix: HashMap<NetAddr, BTreeSet<u32>>,
    /// Entries were given up, so that the rest would reject too much.
    too_long: bool,
}

impl PrefixOrf {
    pub(crate) fn apply(&mut self, changes: Vec<OrfChange>) {
        for change in changes {
            match change {
                OrfChange::RemoveAll => *self = Self::default(),
                _ if self.too_long => {}
                OrfChange::Add(e) => {
                    self.remove(e.seq);
                    self.entries.insert(e.seq, e);
                    self.by_prefix.entry(e.prefix).or_default().insert(e.seq);
                }
                OrfChange::Remove(e) if self.entries.get(&e.seq) == Some(&e) => self.remove(e.seq),
                OrfChange::Remove(_) => {}
            }
        }
        if self.entries.len() > MAX_ENTRIES {
            warn!(
                limit = MAX_ENTRIES,
                "ignoring the neighbor's outbound route filter: too long"
            );
            *self = Self {
                too_long: true,
                ..Self::default()
            };
        }
    }

    fn remove(&mut self, seq: u32) {
        if let Some(e) = self.entries.remove(&seq)
            && let Some(seqs) = self.by_prefix.get_mut(&e.prefix)
        {
            seqs.remove(&seq);
            if seqs.is_empty() {
                self.by_prefix.remove(&e.prefix);
            }
        }
    }

    /// The matching entry with the lowest sequence number decides; a filter that has entries
    /// rejects everything else.
    pub(crate) fn permits(&self, net: NetAddr) -> bool {
        if self.entries.is_empty() {
            return true;
        }
        let len = net.prefix_len();
        (0..=len)
            .filter_map(|l| self.by_prefix.get(&shortened(net, l)?))
            .flatten()
            .filter(|seq| self.entries.get(seq).is_some_and(|e| matches(e, len)))
            .min()
            .is_some_and(|seq| self.entries[seq].permit)
    }
}

/// RFC 5292 §4, for a prefix within `e.prefix`.
fn matches(e: &OrfEntry, len: u8) -> bool {
    match (e.min_len, e.max_len) {
        (0, 0) => len == e.prefix.prefix_len(),
        (min, 0) => len >= min,
        (min, max) => (min..=max).contains(&len),
    }
}

fn shortened(net: NetAddr, len: u8) -> Option<NetAddr> {
    Some(match net {
        NetAddr::V4(n) => NetAddr::V4(Ipv4Net::new(n.addr(), len).ok()?.trunc()),
        NetAddr::V6(n) | NetAddr::V6From(n, _) => {
            NetAddr::V6(Ipv6Net::new(n.addr(), len).ok()?.trunc())
        }
    })
}

/// The messages that ask a neighbor to announce only `prefixes`, for the start of a session.
///
/// There is nothing to remove then, and FRR ignores whatever follows REMOVE-ALL in a message.
pub(crate) fn request(afi: u16, prefixes: &[OrfPrefix]) -> Vec<BgpMessage> {
    let changes: Vec<_> = (1..)
        .zip(prefixes)
        .map(|(seq, p)| {
            OrfChange::Add(OrfEntry {
                seq,
                permit: true,
                prefix: p.prefix,
                min_len: p.min_len.unwrap_or(0),
                max_len: p.max_len.unwrap_or(0),
            })
        })
        .collect();
    let count = changes.len().div_ceil(ENTRIES_PER_MESSAGE);
    (1..)
        .zip(changes.chunks(ENTRIES_PER_MESSAGE))
        .map(|(n, chunk)| BgpMessage::OrfRefresh {
            afi,
            safi: SAFI_UNICAST,
            immediate: n == count,
            changes: chunk.to_vec(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{AFI_IPV4, AFI_IPV6, decode_body, encode_message};

    fn entry(seq: u32, permit: bool, prefix: &str, min_len: u8, max_len: u8) -> OrfEntry {
        OrfEntry {
            seq,
            permit,
            prefix: prefix.parse().unwrap(),
            min_len,
            max_len,
        }
    }

    #[test]
    fn first_matching_entry_decides() {
        let mut orf = PrefixOrf::default();
        let ok = |orf: &PrefixOrf, p: &str| orf.permits(p.parse().unwrap());
        assert!(
            ok(&orf, "192.0.2.0/24"),
            "an empty filter permits everything"
        );
        let deny = entry(5, false, "10.1.0.0/16", 0, 32);
        orf.apply(vec![
            OrfChange::Add(entry(10, true, "10.0.0.0/8", 16, 24)),
            OrfChange::Add(deny),
            OrfChange::Add(entry(20, true, "192.0.2.0/24", 0, 0)),
        ]);
        assert!(ok(&orf, "10.2.0.0/16") && ok(&orf, "10.2.3.0/24"));
        assert!(!ok(&orf, "10.0.0.0/8") && !ok(&orf, "10.2.3.0/25") && !ok(&orf, "10.1.2.0/24"));
        assert!(ok(&orf, "192.0.2.0/24") && !ok(&orf, "192.0.2.0/25"));
        assert!(!ok(&orf, "198.51.100.0/24"));
        orf.apply(vec![OrfChange::Remove(OrfEntry {
            max_len: 31,
            ..deny
        })]);
        assert!(
            !ok(&orf, "10.1.2.0/24"),
            "only an identical entry is removed"
        );
        orf.apply(vec![OrfChange::Remove(deny)]);
        assert!(ok(&orf, "10.1.2.0/24"));
        orf.apply(vec![OrfChange::RemoveAll]);
        assert!(ok(&orf, "198.51.100.0/24"));
    }

    #[test]
    fn requests_survive_the_wire_and_bad_entries_remove_the_filter() {
        let prefixes: Vec<_> = (0..400u128)
            .map(|i| OrfPrefix {
                prefix: NetAddr::V6(Ipv6Net::new((0x2001_0db8 << 96 | i).into(), 128).unwrap()),
                min_len: None,
                max_len: None,
            })
            .collect();
        let messages = request(AFI_IPV6, &prefixes);
        assert_eq!(messages.len(), 3);
        let mut orf = PrefixOrf::default();
        for (i, msg) in messages.iter().enumerate() {
            let raw = encode_message(msg, true).unwrap();
            let decoded = decode_body(raw[18], &raw[19..], true).unwrap();
            assert_eq!(&decoded, msg);
            let BgpMessage::OrfRefresh {
                immediate, changes, ..
            } = decoded
            else {
                unreachable!()
            };
            assert_eq!(immediate, i == 2);
            orf.apply(changes);
        }
        assert_eq!(orf.entries.len(), 400);

        // AFI 1, SAFI 1, IMMEDIATE, type 64, one entry with a prefix length of 33.
        let body = [
            0, 1, 0, 1, 1, 64, 0, 13, 0, 0, 0, 0, 1, 0, 0, 33, 1, 2, 3, 4, 5,
        ];
        let BgpMessage::OrfRefresh { afi, changes, .. } = decode_body(5, &body, true).unwrap()
        else {
            unreachable!()
        };
        assert_eq!((afi, changes), (AFI_IPV4, vec![OrfChange::RemoveAll]));
        // Five bytes are complete: a refresh without any entries.
        for cut in 6..body.len() {
            assert!(decode_body(5, &body[..cut], true).is_err());
        }
    }
}
