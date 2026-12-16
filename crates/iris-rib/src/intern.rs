//! Route attribute interning pool (analogous to BIRD's `rta_lookup` cache).
//!
//! Ensures that millions of routes sharing the same attributes (e.g. identical BGP
//! AS_PATH + NextHop + Communities) point to a single `Arc<RouteAttrs>` allocation.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};

use iris_types::RouteAttrs;

const AUTO_PRUNE_THRESHOLD: usize = 4096;

#[derive(Debug, Default)]
struct InternPool {
    map: HashMap<RouteAttrs, Weak<RouteAttrs>>,
    inserts_since_prune: usize,
}

impl InternPool {
    fn maybe_prune(&mut self) {
        self.inserts_since_prune += 1;
        if self.inserts_since_prune >= AUTO_PRUNE_THRESHOLD && self.map.len() >= AUTO_PRUNE_THRESHOLD
        {
            self.map.retain(|_, weak| weak.strong_count() > 0);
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
        let mut pool = self.pool.lock().expect("attr interner lock poisoned");
        if let Some(weak) = pool.map.get(&attrs)
            && let Some(existing) = weak.upgrade() {
                return existing;
            }
        let arc = Arc::new(attrs.clone());
        pool.map.insert(attrs, Arc::downgrade(&arc));
        pool.maybe_prune();
        arc
    }

    /// Intern an existing `Arc<RouteAttrs>` (useful after COW filter mutation).
    pub fn intern_arc(&self, attrs: Arc<RouteAttrs>) -> Arc<RouteAttrs> {
        let mut pool = self.pool.lock().expect("attr interner lock poisoned");
        if let Some(weak) = pool.map.get(attrs.as_ref())
            && let Some(existing) = weak.upgrade() {
                return existing;
            }
        pool.map.insert((*attrs).clone(), Arc::downgrade(&attrs));
        pool.maybe_prune();
        attrs
    }

    /// Reclaim dead weak entries (analogous to BIRD's periodic table GC).
    pub fn prune_dead(&self) -> usize {
        let mut pool = self.pool.lock().expect("attr interner lock poisoned");
        let before = pool.map.len();
        pool.map.retain(|_, weak| weak.strong_count() > 0);
        pool.inserts_since_prune = 0;
        before - pool.map.len()
    }

    pub fn live_count(&self) -> usize {
        let pool = self.pool.lock().expect("attr interner lock poisoned");
        pool.map.values().filter(|w| w.strong_count() > 0).count()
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
