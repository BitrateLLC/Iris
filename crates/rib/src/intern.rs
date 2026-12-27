//! Route attribute interning pool.
//!
//! Ensures that millions of routes sharing the same attributes (e.g. identical BGP
//! AS_PATH + NextHop + Communities) point to a single `Arc<RouteAttrs>` allocation.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use iris_filter::Memo;
use iris_types::{ExtAttrs, FastMap, FastState, Hops, ProtoName, RouteAttrs, RouteDest};

/// Parts with a lock of their own, so that tables and protocols seldom wait for each other
const SHARDS: usize = 16;
const MIN_PRUNE_LEN: usize = 256;

/// Attributes by their hash. `Weak` references do not keep them, but their memory is only free
/// again without these.
#[derive(Debug, Default)]
struct Shard {
    known: FastMap<u64, Weak<RouteAttrs>>,
    /// With so many entries it is time to look for dead ones.
    prune_len: usize,
}

impl Shard {
    fn prune(&mut self) -> usize {
        let before = self.known.len();
        self.known.retain(|_, attrs| attrs.strong_count() > 0);
        let left = self.known.len();
        self.prune_len = (left * 2).max(MIN_PRUNE_LEN);
        if self.known.capacity() > self.prune_len * 4 {
            self.known.shrink_to(self.prune_len);
        }
        before - left
    }
}

#[derive(Debug, Default)]
pub struct AttrInterner {
    hash: FastState,
    shards: [Mutex<Shard>; SHARDS],
    hops: Mutex<Parts<Hops>>,
    common: Mutex<Parts<Arc<ExtAttrs>>>,
}

/// One copy of each part that many attributes have in common, by its hash
#[derive(Debug)]
struct Parts<T> {
    known: FastMap<u64, T>,
    /// With so many it is time to look for those that nobody else has any more.
    prune_len: usize,
}

impl<T> Default for Parts<T> {
    fn default() -> Self {
        Self {
            known: FastMap::default(),
            prune_len: MIN_PRUNE_LEN,
        }
    }
}

impl<T: Part> Parts<T> {
    /// Returns the known part with this hash if it is the right one, or else a new one.
    fn share(&mut self, hash: u64, is_it: impl Fn(&T) -> bool, make: impl FnOnce() -> T) -> T {
        match self.known.get(&hash) {
            Some(known) if is_it(known) => return known.clone(),
            // Two that differ but have the same hash are next to impossible.
            Some(_) => return make(),
            None => {}
        }
        let part = make();
        self.known.insert(hash, part.clone());
        if self.known.len() >= self.prune_len {
            self.prune();
        }
        part
    }

    fn prune(&mut self) {
        self.known.retain(|_, part| !part.is_alone());
        self.prune_len = (self.known.len() * 2).max(MIN_PRUNE_LEN);
        self.known.shrink_to(self.prune_len);
    }
}

trait Part: Clone {
    /// Whether nobody else has it.
    fn is_alone(&self) -> bool;
}

impl Part for Hops {
    fn is_alone(&self) -> bool {
        Hops::is_alone(self)
    }
}

impl Part for Arc<ExtAttrs> {
    fn is_alone(&self) -> bool {
        Arc::strong_count(self) == 1
    }
}

impl AttrInterner {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a shared `Arc<RouteAttrs>`, reusing an existing live allocation if present.
    pub fn intern(&self, attrs: RouteAttrs) -> Arc<RouteAttrs> {
        self.shared(
            attrs,
            |attrs| attrs,
            |mut attrs| {
                self.settle(&mut attrs);
                Arc::new(attrs)
            },
        )
    }

    /// Intern an existing `Arc<RouteAttrs>` (useful after COW filter mutation).
    pub fn intern_arc(&self, attrs: Arc<RouteAttrs>) -> Arc<RouteAttrs> {
        self.shared(
            attrs,
            |attrs| attrs,
            |mut attrs| {
                if let Some(attrs) = Arc::get_mut(&mut attrs) {
                    self.settle(attrs);
                }
                attrs
            },
        )
    }

    /// Makes new attributes take as little memory as possible.
    fn settle(&self, attrs: &mut RouteAttrs) {
        attrs.ext_attrs.compact_with(|common| {
            let make = || Arc::new(common.to_attrs());
            let hash = self.hash.of(common);
            lock(&self.common).share(hash, |known| common.is(known), make)
        });
        if let RouteDest::Unicast(hops) = &mut attrs.dest {
            let hash = self.hash.of(hops);
            *hops = lock(&self.hops).share(hash, |known| known == hops, || hops.clone());
        }
    }

    fn shared<T>(
        &self,
        attrs: T,
        as_ref: impl Fn(&T) -> &RouteAttrs,
        into_arc: impl FnOnce(T) -> Arc<RouteAttrs>,
    ) -> Arc<RouteAttrs> {
        let hash = self.hash.of(as_ref(&attrs));
        let mut shard = lock(&self.shards[hash as usize % SHARDS]);
        if let Some(known) = shard.known.get(&hash).and_then(Weak::upgrade) {
            // Two that differ but have the same hash are next to impossible; then the second
            // is not shared.
            return if *known == *as_ref(&attrs) {
                known
            } else {
                into_arc(attrs)
            };
        }
        let attrs = into_arc(attrs);
        shard.known.insert(hash, Arc::downgrade(&attrs));
        if shard.known.len() >= shard.prune_len.max(MIN_PRUNE_LEN) {
            shard.prune();
        }
        attrs
    }

    /// Reclaim dead weak entries.
    pub fn prune_dead(&self) -> usize {
        let count = self.shards.iter().map(|shard| lock(shard).prune()).sum();
        lock(&self.hops).prune();
        lock(&self.common).prune();
        count
    }

    pub fn live_count(&self) -> usize {
        let live = |shard| {
            let shard: MutexGuard<Shard> = lock(shard);
            shard
                .known
                .values()
                .filter(|attrs| attrs.strong_count() > 0)
                .count()
        };
        self.shards.iter().map(live).sum()
    }
}

fn lock<T>(part: &Mutex<T>) -> MutexGuard<'_, T> {
    part.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Remembers what it returned last: most routes come with others that have the same attributes.
#[derive(Debug, Default)]
pub(crate) struct Recent {
    /// What came out of [`crate::ExportPreFilter`] for these attributes of a protocol's route
    pub passed: Option<(ProtoName, Arc<RouteAttrs>, bool)>,
    /// For the filter that all these attributes come from
    pub memo: Memo,
    given: Option<Arc<RouteAttrs>>,
    shared: Option<Arc<RouteAttrs>>,
}

impl Recent {
    pub fn intern(&mut self, interner: &AttrInterner, attrs: Arc<RouteAttrs>) -> Arc<RouteAttrs> {
        let is_given = |given: &Arc<RouteAttrs>| Arc::ptr_eq(given, &attrs);
        if let Some(shared) = &self.shared {
            if self.given.as_ref().is_some_and(is_given) {
                return Arc::clone(shared);
            }
            if *shared == attrs {
                let shared = Arc::clone(shared);
                self.given = (Arc::strong_count(&attrs) > 1).then_some(attrs);
                return shared;
            }
        }
        // Attributes that a filter has just changed do not come again, and without another
        // reference the interner can give back what memory they do not need.
        let given = (Arc::strong_count(&attrs) > 1).then(|| Arc::clone(&attrs));
        let shared = interner.intern_arc(attrs);
        self.given = given;
        self.shared = Some(Arc::clone(&shared));
        shared
    }

    /// Lets go of the attributes, which would otherwise stay in memory.
    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_types::{Nexthop, RouteSource};

    #[test]
    fn next_hops_are_shared() {
        let interner = AttrInterner::new();
        let attrs = |preference: u16, hop: u16| {
            let hops = vec![Nexthop::dev(format!("eth{hop}"))];
            let dest = RouteDest::Unicast(hops.into());
            interner.intern(RouteAttrs::new(preference, RouteSource::Static, dest))
        };
        let address = |attrs: &RouteAttrs| match &attrs.dest {
            RouteDest::Unicast(hops) => hops.as_ptr(),
            _ => unreachable!(),
        };
        let kept = [attrs(1, 0), attrs(2, 0), attrs(3, 1)];
        assert_eq!(address(&kept[0]), address(&kept[1]));
        assert_ne!(address(&kept[0]), address(&kept[2]));
        for hop in 2..1000 {
            attrs(1, hop);
        }
        assert!(lock(&interner.hops).known.len() < 2 * MIN_PRUNE_LEN);
        interner.prune_dead();
        assert_eq!(lock(&interner.hops).known.len(), 2);
    }

    #[test]
    fn deduplicates_identical_attrs_and_prunes_dead() {
        let interner = AttrInterner::new();
        let a = interner.intern(RouteAttrs::new(
            200,
            RouteSource::Static,
            RouteDest::Blackhole,
        ));
        let b = interner.intern(RouteAttrs::new(
            200,
            RouteSource::Static,
            RouteDest::Blackhole,
        ));
        assert!(Arc::ptr_eq(&a, &b));
        assert_eq!(interner.live_count(), 1);

        drop(a);
        drop(b);
        assert_eq!(interner.prune_dead(), 1);
        assert_eq!(interner.live_count(), 0);
    }
}
