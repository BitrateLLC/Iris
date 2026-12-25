//! The LSPs of a level, and who still has to get or acknowledge them (ISO 10589 7.3)

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use crate::packet::{Entry, Lsp, LspId, set_lifetime};

/// How long to remember that an LSP is gone (`ZeroAgeLifetime`)
const REMEMBER: Duration = Duration::from_secs(60);
/// After what time to send again what was not acknowledged
const RETRANSMIT: Duration = Duration::from_secs(5);
/// How many LSPs to send at once on an interface, for neighbors that are not that fast
const BURST: usize = 50;

pub struct Stored {
    /// As it is sent
    data: Vec<u8>,
    pub lsp: Lsp,
    expires: Instant,
}

impl Stored {
    pub fn new(data: Vec<u8>, lsp: Lsp, now: Instant) -> Self {
        let lifetime = Duration::from_secs(lsp.entry.lifetime.into());
        let expires = now
            + if lifetime.is_zero() {
                REMEMBER
            } else {
                lifetime
            };
        Self { data, lsp, expires }
    }

    /// It is only still there so that everybody learns that it is not.
    pub fn is_purged(&self) -> bool {
        self.lsp.entry.lifetime == 0
    }

    pub fn entry(&self, now: Instant) -> Entry {
        let left = self.expires.saturating_duration_since(now).as_secs();
        Entry {
            lifetime: match self.is_purged() {
                true => 0,
                false => left.max(1) as u16,
            },
            ..self.lsp.entry
        }
    }

    /// Whether another copy is newer than this one (ISO 10589 7.3.16)
    pub fn compare(&self, other: &Entry) -> Ordering {
        let is_gone = |lifetime| lifetime == 0;
        let own = &self.lsp.entry;
        let order = other.sequence.cmp(&own.sequence);
        order.then_with(|| is_gone(other.lifetime).cmp(&is_gone(own.lifetime)))
    }
}

/// An LSP for an interface
type Pending = (u32, LspId);

#[derive(Default)]
pub struct Database {
    pub lsps: BTreeMap<LspId, Stored>,
    /// What to send, and when
    flood: BTreeMap<Pending, Instant>,
    /// What to tell a neighbor that we have, or that we want
    replies: BTreeMap<Pending, Entry>,
}

/// An interface that has neighbors
#[derive(Debug, Clone, Copy)]
pub struct Way {
    pub index: u32,
    /// There, LSPs get acknowledged one by one.
    pub is_link: bool,
}

impl Database {
    /// Stores an LSP and passes it on to everybody but the one it came from.
    pub fn store(&mut self, stored: Stored, ways: &[Way], from: Option<Way>, now: Instant) {
        let id = stored.lsp.entry.id;
        for way in ways {
            if from.is_some_and(|from| from.index == way.index) {
                self.flood.remove(&(way.index, id));
            } else {
                self.flood.insert((way.index, id), now);
            }
            self.replies.remove(&(way.index, id));
        }
        if let Some(from) = from.filter(|from| from.is_link) {
            self.replies.insert((from.index, id), stored.entry(now));
        }
        self.lsps.insert(id, stored);
    }

    /// Sends our copy, which is better.
    pub fn offer(&mut self, index: u32, id: LspId, now: Instant) {
        self.flood.insert((index, id), now);
        self.replies.remove(&(index, id));
    }

    /// The neighbor has it.
    pub fn is_known(&mut self, index: u32, id: LspId) {
        self.flood.remove(&(index, id));
    }

    pub fn reply(&mut self, index: u32, entry: Entry) {
        self.replies.insert((index, entry.id), entry);
    }

    /// Compares with what a neighbor says it has (ISO 10589 7.3.15.2).
    pub fn compare_entry(&mut self, way: Way, entry: &Entry, now: Instant) {
        let Some(own) = self.lsps.get(&entry.id) else {
            let wants_it = entry.lifetime != 0 && entry.sequence != 0;
            if wants_it {
                self.reply(
                    way.index,
                    Entry {
                        sequence: 0,
                        checksum: 0,
                        ..*entry
                    },
                );
            }
            return;
        };
        match own.compare(entry) {
            Ordering::Equal => self.is_known(way.index, entry.id),
            Ordering::Less => self.offer(way.index, entry.id, now),
            Ordering::Greater => {
                let own = own.entry(now);
                self.reply(way.index, own);
                self.is_known(way.index, entry.id);
            }
        }
    }

    /// The same for a complete list: the neighbor lacks what is not in it.
    pub fn compare_range(
        &mut self,
        way: Way,
        (first, last): (LspId, LspId),
        entries: &[Entry],
        now: Instant,
    ) {
        if first > last {
            return;
        }
        let known: BTreeSet<LspId> = entries.iter().map(|e| e.id).collect();
        let missing = self.lsps.range(first..=last).filter(|(id, stored)| {
            !known.contains(id) && !stored.is_purged() && stored.lsp.entry.sequence != 0
        });
        let missing: Vec<LspId> = missing.map(|(id, _)| *id).collect();
        for id in missing {
            self.offer(way.index, id, now);
        }
        for entry in entries {
            self.compare_entry(way, entry, now);
        }
    }

    /// Sends everything to a new neighbor, unless it says before `at` that it has that.
    pub fn offer_all(&mut self, index: u32, at: Instant) {
        for id in self.lsps.keys() {
            self.flood.insert((index, *id), at);
        }
    }

    /// Nobody is there any more.
    pub fn forget(&mut self, index: u32) {
        self.flood.retain(|(i, _), _| *i != index);
        self.replies.retain(|(i, _), _| *i != index);
    }

    /// The LSPs to send now
    pub fn due(&mut self, ways: &[Way], now: Instant) -> Vec<(u32, Vec<u8>)> {
        let mut out = Vec::new();
        for way in ways {
            let range = (way.index, LspId::default())..=(way.index, LspId::LAST);
            let due = self.flood.range(range).filter(|(_, at)| **at <= now);
            let due: Vec<Pending> = due.map(|(key, _)| *key).take(BURST).collect();
            for key in due {
                let Some(stored) = self.lsps.get(&key.1) else {
                    self.flood.remove(&key);
                    continue;
                };
                let mut data = stored.data.clone();
                set_lifetime(&mut data, stored.entry(now).lifetime);
                out.push((way.index, data));
                if way.is_link {
                    self.flood.insert(key, now + RETRANSMIT);
                } else {
                    self.flood.remove(&key);
                }
            }
        }
        out
    }

    pub fn take_replies(&mut self, index: u32) -> Vec<Entry> {
        let range = (index, LspId::default())..=(index, LspId::LAST);
        let keys: Vec<Pending> = self.replies.range(range).map(|(key, _)| *key).collect();
        let all = keys.iter().filter_map(|key| self.replies.remove(key));
        all.collect()
    }

    /// Whether everything has got to the neighbors on an interface
    #[cfg(test)]
    pub fn is_flooded(&self, index: u32) -> bool {
        let range = (index, LspId::default())..=(index, LspId::LAST);
        self.flood.range(range).next().is_none()
    }

    pub fn entries(&self, now: Instant) -> Vec<Entry> {
        self.lsps.values().map(|stored| stored.entry(now)).collect()
    }

    /// Those that nobody has refreshed. What was purged long enough ago is forgotten.
    pub fn expired(&mut self, now: Instant) -> Vec<LspId> {
        self.lsps
            .retain(|_, stored| !stored.is_purged() || stored.expires > now);
        let expired = self.lsps.iter().filter(|(_, s)| s.expires <= now);
        expired.map(|(id, _)| *id).collect()
    }
}
