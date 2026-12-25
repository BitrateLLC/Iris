//! Which AS may originate which prefix (RFC 6811).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use serde::{Deserialize, Serialize};

use crate::aspa::{self, AspaRecord, Aspas, Direction};
use crate::{AsPathSegment, NetAddr};

/// RPKI Route Origin Authorization (ROA) record (RFC 6811).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RoaRecord {
    pub prefix: NetAddr,
    pub max_len: u8,
    pub asn: u32,
}

impl RoaRecord {
    /// Returns true if `prefix.prefix_len() <= max_len <= 32 (IPv4) / 128 (IPv6)`.
    pub fn has_valid_bounds(&self) -> bool {
        (self.prefix.prefix_len()..=self.longest()).contains(&self.max_len)
    }

    /// The length of a single address
    pub fn longest(&self) -> u8 {
        match self.prefix {
            NetAddr::V4(_) => 32,
            NetAddr::V6(_) | NetAddr::V6From(..) => 128,
        }
    }
}

/// Result of RFC 6811 ROA validation (analogous to BIRD's `ROA_UNKNOWN` / `ROA_VALID` / `ROA_INVALID`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RoaStatus {
    Unknown,
    Valid,
    Invalid,
}

impl fmt::Display for RoaStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unknown => "unknown",
            Self::Valid => "valid",
            Self::Invalid => "invalid",
        })
    }
}

#[derive(Debug, Default)]
struct Source {
    id: u16,
    /// The tables that the records of this source are in, apart from the one with all
    tables: Vec<String>,
    records: BTreeSet<RoaRecord>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Vrp {
    max_len: u8,
    source: u16,
    asn: u32,
}

#[derive(Debug, Default)]
struct Inner {
    sources: BTreeMap<String, Source>,
    index: HashMap<NetAddr, Vec<Vrp>>,
}

impl Inner {
    fn source(&mut self, name: &str) -> &mut Source {
        if !self.sources.contains_key(name) {
            let is_free = |id: &u16| self.sources.values().all(|s| s.id != *id);
            let id = (0..=u16::MAX).find(is_free).expect("there are few sources");
            let source = Source {
                id,
                ..Source::default()
            };
            self.sources.insert(name.to_string(), source);
        }
        self.sources.get_mut(name).expect("inserted above")
    }

    fn change(&mut self, name: &str, announce: bool, record: RoaRecord) -> bool {
        let source = self.source(name);
        let changed = match announce {
            true => source.records.insert(record),
            false => source.records.remove(&record),
        };
        if !changed {
            return false;
        }
        let vrp = Vrp {
            max_len: record.max_len,
            source: source.id,
            asn: record.asn,
        };
        let key = record.prefix.trunc();
        let vrps = self.index.entry(key).or_default();
        if announce {
            vrps.push(vrp);
        } else {
            if let Some(at) = vrps.iter().position(|v| *v == vrp) {
                vrps.swap_remove(at);
            }
            if vrps.is_empty() {
                self.index.remove(&key);
            }
        }
        true
    }

    fn replace(&mut self, name: &str, next: BTreeSet<RoaRecord>) -> bool {
        let old = &self.source(name).records;
        let gone: Vec<_> = old.difference(&next).copied().collect();
        let new: Vec<_> = next.difference(old).copied().collect();
        for record in &gone {
            self.change(name, false, *record);
        }
        for record in &new {
            self.change(name, true, *record);
        }
        !(gone.is_empty() && new.is_empty())
    }
}

/// The ROAs of all sources. Each source can put its own into tables, for filters that only want
/// to know about some of them.
#[derive(Debug, Default, Clone)]
pub struct RoaTable {
    inner: Arc<RwLock<Inner>>,
    aspas: Arc<RwLock<BTreeMap<String, Aspas>>>,
    generation: Arc<AtomicU64>,
}

impl RoaTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Changes whenever the records do.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn read(&self) -> RwLockReadGuard<'_, Inner> {
        self.inner.read().expect("roa table lock poisoned")
    }

    fn write(&self) -> RwLockWriteGuard<'_, Inner> {
        self.inner.write().expect("roa table lock poisoned")
    }

    fn count_change(&self, changed: bool) {
        if changed {
            self.generation.fetch_add(1, Ordering::Release);
        }
    }

    /// Names the tables that the records of a source belong to.
    pub fn set_tables(&self, source: &str, tables: Vec<String>) {
        self.write().source(source).tables = tables;
        self.count_change(true);
    }

    pub fn replace_source(&self, source: &str, next: impl IntoIterator<Item = RoaRecord>) {
        let next = next.into_iter().collect();
        let changed = self.write().replace(source, next);
        self.count_change(changed);
    }

    /// Adds (`true`) and removes records, all at the same time for those who read the table.
    pub fn update_source(
        &self,
        source: &str,
        changes: impl IntoIterator<Item = (bool, RoaRecord)>,
    ) {
        let mut inner = self.write();
        let mut changed = false;
        for (announce, record) in changes {
            changed |= inner.change(source, announce, record);
        }
        drop(inner);
        self.count_change(changed);
    }

    pub fn clear_source(&self, source: &str) {
        let mut inner = self.write();
        let changed = inner.sources.contains_key(source) && inner.replace(source, BTreeSet::new());
        inner.sources.remove(source);
        drop(inner);
        self.count_change(changed);
    }

    pub fn insert(&self, record: RoaRecord) {
        self.update_source("default", [(true, record)]);
    }

    pub fn snapshot(&self) -> Vec<RoaRecord> {
        let inner = self.read();
        let all: BTreeSet<_> = inner.sources.values().flat_map(|s| &s.records).collect();
        all.into_iter().copied().collect()
    }

    fn read_aspas(&self) -> RwLockReadGuard<'_, BTreeMap<String, Aspas>> {
        self.aspas.read().expect("aspa table lock poisoned")
    }

    pub fn replace_aspas(&self, source: &str, next: impl IntoIterator<Item = AspaRecord>) {
        let next = next.into_iter().map(|r| (r.customer, r.providers));
        self.change_aspas(source, |all| *all = next.collect());
    }

    /// Replaces records, and removes those without providers.
    pub fn update_aspas(&self, source: &str, changes: impl IntoIterator<Item = AspaRecord>) {
        self.change_aspas(source, |all| {
            for record in changes {
                match record.providers.is_empty() {
                    true => all.remove(&record.customer),
                    false => all.insert(record.customer, record.providers),
                };
            }
        });
    }

    fn change_aspas(&self, source: &str, change: impl FnOnce(&mut Aspas)) {
        let mut sources = self.aspas.write().expect("aspa table lock poisoned");
        let old = sources.remove(source).unwrap_or_default();
        let mut new = old.clone();
        change(&mut new);
        let changed = new != old;
        if !new.is_empty() {
            sources.insert(source.to_string(), new);
        }
        drop(sources);
        self.count_change(changed);
    }

    /// The providers that all sources know of for each AS
    pub fn aspas(&self) -> Vec<AspaRecord> {
        let mut out = Aspas::new();
        for (customer, providers) in self.read_aspas().values().flatten() {
            out.entry(*customer).or_default().extend(providers);
        }
        let mut all: Vec<_> = out
            .into_iter()
            .map(|(customer, providers)| AspaRecord {
                customer,
                providers,
            })
            .collect();
        for record in all.iter_mut().filter(|r| r.providers.len() > 1) {
            record.providers.remove(&0);
        }
        all
    }

    pub fn aspas_of(&self, source: &str) -> usize {
        self.read_aspas().get(source).map_or(0, BTreeMap::len)
    }

    /// Whether every AS on a path was allowed to pass the route on. `neighbor` is the AS that
    /// the path has to begin with, if there is one.
    pub fn check_path(
        &self,
        path: &[AsPathSegment],
        neighbor: Option<u32>,
        direction: Direction,
    ) -> RoaStatus {
        aspa::check_path(&self.read_aspas(), path, neighbor, direction)
    }

    /// How many records there are. Several sources may have the same ones.
    pub fn len(&self) -> usize {
        let inner = self.read();
        let mut sources = inner.sources.values().filter(|s| !s.records.is_empty());
        match (sources.next(), sources.next()) {
            (None, _) => 0,
            (Some(only), None) => only.records.len(),
            _ => {
                let all: BTreeSet<_> = inner.sources.values().flat_map(|s| &s.records).collect();
                all.len()
            }
        }
    }

    pub fn len_of(&self, source: &str) -> usize {
        self.read()
            .sources
            .get(source)
            .map_or(0, |s| s.records.len())
    }

    pub fn is_empty(&self) -> bool {
        self.read().index.is_empty()
    }

    /// Validates against the records of all sources.
    pub fn validate(&self, prefix: NetAddr, origin_asn: u32) -> RoaStatus {
        self.validate_in(None, prefix, origin_asn)
    }

    /// Validates against one table, or with `None` against everything.
    ///
    /// Per RFC 6483, 6811 and 7607, AS 0 (which also stands for an origin that is not known) is
    /// never valid: if there is any covering record, the outcome is `Invalid`.
    pub fn validate_in(&self, table: Option<&str>, prefix: NetAddr, origin_asn: u32) -> RoaStatus {
        let inner = self.read();
        let is_wanted = |vrp: &&Vrp| {
            table.is_none_or(|table| {
                let mut sources = inner.sources.values();
                let source = sources.find(|s| s.id == vrp.source);
                source.is_some_and(|s| s.tables.iter().any(|t| t == table))
            })
        };
        let mut status = RoaStatus::Unknown;
        if inner.index.is_empty() {
            return status;
        }
        let len = prefix.prefix_len();
        let mut covering = match prefix {
            NetAddr::V6From(net, _) => Some(NetAddr::V6(net)),
            other => Some(other),
        };
        while let Some(net) = covering {
            for vrp in inner.index.get(&net.trunc()).into_iter().flatten() {
                if !is_wanted(&vrp) {
                    continue;
                }
                if origin_asn != 0 && vrp.asn == origin_asn && len <= vrp.max_len {
                    return RoaStatus::Valid;
                }
                status = RoaStatus::Invalid;
            }
            covering = match net {
                NetAddr::V4(net) => net.supernet().map(NetAddr::V4),
                NetAddr::V6(net) | NetAddr::V6From(net, _) => net.supernet().map(NetAddr::V6),
            };
        }
        status
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roa(prefix: &str, max_len: u8, asn: u32) -> RoaRecord {
        RoaRecord {
            prefix: prefix.parse().unwrap(),
            max_len,
            asn,
        }
    }

    #[test]
    fn sources_and_tables() {
        let table = RoaTable::new();
        let net: NetAddr = "10.1.2.0/24".parse().unwrap();
        let check = |name, asn| table.validate_in(name, net, asn);
        table.set_tables("a", vec!["r4".into()]);
        table.replace_source("a", [roa("10.0.0.0/8", 24, 1), roa("10.1.0.0/16", 16, 2)]);
        table.replace_source("b", [roa("10.0.0.0/8", 24, 1), roa("10.1.2.0/24", 24, 3)]);
        assert_eq!((table.len(), table.len_of("a")), (3, 2));
        assert_eq!(check(None, 1), RoaStatus::Valid);
        // Too long for its record
        assert_eq!(check(None, 2), RoaStatus::Invalid);
        assert_eq!(check(None, 3), RoaStatus::Valid);
        assert_eq!(check(Some("r4"), 3), RoaStatus::Invalid);
        assert_eq!(check(Some("other"), 1), RoaStatus::Unknown);

        // The other source still has it.
        let before = table.generation();
        table.update_source("a", [(false, roa("10.0.0.0/8", 24, 1))]);
        assert_ne!(table.generation(), before);
        assert_eq!(check(None, 1), RoaStatus::Valid);
        assert_eq!(check(Some("r4"), 1), RoaStatus::Invalid);
        table.clear_source("a");
        table.clear_source("b");
        assert!(table.is_empty() && table.snapshot().is_empty());
        assert_eq!(check(None, 1), RoaStatus::Unknown);

        // Nothing new is no change.
        table.replace_source("c", [roa("10.0.0.0/8", 8, 1)]);
        let before = table.generation();
        table.replace_source("c", [roa("10.0.0.0/8", 8, 1)]);
        assert_eq!(table.generation(), before);
    }
}
