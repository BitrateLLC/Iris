//! Route attribute interning pool (analogous to BIRD's `rta_lookup` cache).
//!
//! Ensures that millions of routes sharing the same attributes (e.g. identical BGP
//! AS_PATH + NextHop + Communities) point to a single `Arc<RouteAttrs>` allocation.

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex, Weak};

use iris_types::RouteAttrs;

const AUTO_PRUNE_THRESHOLD: usize = 4096;

fn hash_attrs(attrs: &RouteAttrs) -> u64 {
    let mut hasher = DefaultHasher::new();
    attrs.hash(&mut hasher);
    hasher.finish()
}

/// P2-18: Hash-bucketed weak interner storing ONLY `Weak<RouteAttrs>` (zero duplicate `RouteAttrs` copies).
#[derive(Debug, Default)]
struct InternPool {
    buckets: HashMap<u64, Vec<Weak<RouteAttrs>>>,
    inserts_since_prune: usize,
}

impl InternPool {
    fn maybe_prune(&mut self) {
        self.inserts_since_prune += 1;
        if self.inserts_since_prune >= AUTO_PRUNE_THRESHOLD
            && self.buckets.len() >= AUTO_PRUNE_THRESHOLD
        {
            self.buckets.retain(|_, list| {
                list.retain(|w| w.strong_count() > 0);
                !list.is_empty()
            });
            self.inserts_since_prune = 0;
        }
    }
}

#[derive(Debug, Default)]
pub struct AttrInterner {
    pool: Mutex<InternPool>,
}

impl AttrInterner {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a shared `Arc<RouteAttrs>`, reusing an existing live allocation if present.
    pub fn intern(&self, attrs: RouteAttrs) -> Arc<RouteAttrs> {
        let key = hash_attrs(&attrs);
        let mut pool = self.pool.lock().expect("attr interner lock poisoned");
        let bucket = pool.buckets.entry(key).or_default();
        let mut found = None;
        bucket.retain(|w| match w.upgrade() {
            Some(arc) => {
                if found.is_none() && *arc == attrs {
                    found = Some(arc);
                }
                true
            }
            None => false,
        });
        if let Some(existing) = found {
            return existing;
        }
        let arc = Arc::new(attrs);
        bucket.push(Arc::downgrade(&arc));
        pool.maybe_prune();
        arc
    }

    /// Intern an existing `Arc<RouteAttrs>` (useful after COW filter mutation).
    pub fn intern_arc(&self, attrs: Arc<RouteAttrs>) -> Arc<RouteAttrs> {
        let key = hash_attrs(attrs.as_ref());
        let mut pool = self.pool.lock().expect("attr interner lock poisoned");
        let bucket = pool.buckets.entry(key).or_default();
        let mut found = None;
        bucket.retain(|w| match w.upgrade() {
            Some(arc) => {
                if found.is_none() && *arc == *attrs {
                    found = Some(arc);
                }
                true
            }
            None => false,
        });
        if let Some(existing) = found {
            return existing;
        }
        bucket.push(Arc::downgrade(&attrs));
        pool.maybe_prune();
        attrs
    }

    /// Reclaim dead weak entries (analogous to BIRD's periodic table GC).
    pub fn prune_dead(&self) -> usize {
        let mut pool = self.pool.lock().expect("attr interner lock poisoned");
        let mut removed = 0usize;
        pool.buckets.retain(|_, list| {
            let before = list.len();
            list.retain(|w| w.strong_count() > 0);
            removed += before - list.len();
            !list.is_empty()
        });
        pool.inserts_since_prune = 0;
        removed
    }

    pub fn live_count(&self) -> usize {
        let pool = self.pool.lock().expect("attr interner lock poisoned");
        pool.buckets
            .values()
            .flat_map(|list| list.iter())
            .filter(|w| w.strong_count() > 0)
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_types::{RouteDest, RouteSource};

    #[test]
    fn deduplicates_identical_attrs_and_prunes_dead() {
        let interner = AttrInterner::new();
        let a = interner.intern(RouteAttrs::new(200, RouteSource::Static, RouteDest::Blackhole));
        let b = interner.intern(RouteAttrs::new(200, RouteSource::Static, RouteDest::Blackhole));
        assert!(Arc::ptr_eq(&a, &b));
        assert_eq!(interner.live_count(), 1);

        drop(a);
        drop(b);
        assert_eq!(interner.prune_dead(), 1);
        assert_eq!(interner.live_count(), 0);
    }
}
