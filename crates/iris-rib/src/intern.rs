//! Route attribute interning pool (analogous to BIRD's `rta_lookup` cache).
//!
//! Ensures that millions of routes sharing the same attributes (e.g. identical BGP
//! AS_PATH + NextHop + Communities) point to a single `Arc<RouteAttrs>` allocation.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};

use iris_types::RouteAttrs;

#[derive(Debug, Default)]
pub struct AttrInterner {
    pool: Mutex<HashMap<RouteAttrs, Weak<RouteAttrs>>>,
}

impl AttrInterner {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a shared `Arc<RouteAttrs>`, reusing an existing live allocation if present.
    pub fn intern(&self, attrs: RouteAttrs) -> Arc<RouteAttrs> {
        let mut pool = self.pool.lock().expect("attr interner lock poisoned");
        if let Some(weak) = pool.get(&attrs) {
            if let Some(existing) = weak.upgrade() {
                return existing;
            }
        }
        let arc = Arc::new(attrs.clone());
        pool.insert(attrs, Arc::downgrade(&arc));
        arc
    }

    /// Intern an existing `Arc<RouteAttrs>` (useful after COW filter mutation).
    pub fn intern_arc(&self, attrs: Arc<RouteAttrs>) -> Arc<RouteAttrs> {
        let mut pool = self.pool.lock().expect("attr interner lock poisoned");
        if let Some(weak) = pool.get(attrs.as_ref()) {
            if let Some(existing) = weak.upgrade() {
                return existing;
            }
        }
        pool.insert((*attrs).clone(), Arc::downgrade(&attrs));
        attrs
    }

    /// Reclaim dead weak entries (analogous to BIRD's periodic table GC).
    pub fn prune_dead(&self) -> usize {
        let mut pool = self.pool.lock().expect("attr interner lock poisoned");
        let before = pool.len();
        pool.retain(|_, weak| weak.strong_count() > 0);
        before - pool.len()
    }

    pub fn live_count(&self) -> usize {
        let pool = self.pool.lock().expect("attr interner lock poisoned");
        pool.values().filter(|w| w.strong_count() > 0).count()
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
