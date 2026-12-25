//! The public keys of the routers that sign BGP paths (RFC 8210 5.10).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RouterKeyRecord {
    pub asn: u32,
    /// What signatures refer to the key by
    pub id: [u8; 20],
    /// `subjectPublicKeyInfo` in DER format
    pub key: Vec<u8>,
}

type Sources = BTreeMap<String, BTreeSet<RouterKeyRecord>>;

/// The keys that all sources have
#[derive(Debug, Default, Clone)]
pub struct RouterKeys {
    sources: Arc<RwLock<Sources>>,
    generation: Arc<AtomicU64>,
}

impl RouterKeys {
    fn read(&self) -> RwLockReadGuard<'_, Sources> {
        self.sources.read().expect("router key lock poisoned")
    }

    fn write(&self) -> RwLockWriteGuard<'_, Sources> {
        self.sources.write().expect("router key lock poisoned")
    }

    /// Changes whenever the keys do.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn replace_source(&self, source: &str, keys: impl IntoIterator<Item = RouterKeyRecord>) {
        let keys: BTreeSet<_> = keys.into_iter().collect();
        let mut sources = self.write();
        let is_new = match keys.is_empty() {
            true => sources.remove(source).is_some(),
            false => sources.get(source) != Some(&keys),
        };
        if !is_new {
            return;
        }
        if !keys.is_empty() {
            sources.insert(source.to_string(), keys);
        }
        drop(sources);
        self.generation.fetch_add(1, Ordering::Release);
    }

    /// Adds (`true`) and removes keys.
    pub fn update_source(
        &self,
        source: &str,
        changes: impl IntoIterator<Item = (bool, RouterKeyRecord)>,
    ) {
        let mut keys = self.read().get(source).cloned().unwrap_or_default();
        for (announce, key) in changes {
            match announce {
                true => keys.insert(key),
                false => keys.remove(&key),
            };
        }
        self.replace_source(source, keys);
    }

    pub fn len_of(&self, source: &str) -> usize {
        self.read().get(source).map_or(0, BTreeSet::len)
    }

    /// Whether one of the keys that an AS has under an ID fits.
    pub fn any(&self, asn: u32, id: &[u8; 20], mut fits: impl FnMut(&[u8]) -> bool) -> bool {
        let first = RouterKeyRecord {
            asn,
            id: *id,
            key: Vec::new(),
        };
        let sources = self.read();
        sources.values().any(|keys| {
            keys.range(&first..)
                .take_while(|k| (k.asn, k.id) == (asn, *id))
                .any(|k| fits(&k.key))
        })
    }
}
