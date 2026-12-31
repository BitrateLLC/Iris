//! Hash maps that waste little memory.

use std::hash::{BuildHasher, Hash};

use crate::FastState;

/// A hash map for very many small entries. A `HashMap` doubles its memory when it is full, so that
/// up to more than half of it may be unused. This one grows in small steps.
///
/// The entries are in the order of their hashes, each at the place that its hash leads to or, if
/// that is taken, close behind. So growing only takes two passes over neighboring memory, which
/// stays where it is.
#[derive(Debug, Clone)]
pub struct TightMap<K, V, S = FastState> {
    /// There is no gap between the place that a hash leads to and the entry.
    slots: Slots<Option<(K, V)>>,
    /// So many places a hash can lead to. The last entries may be behind them.
    places: usize,
    len: usize,
    state: S,
}

impl<K, V, S: Default> Default for TightMap<K, V, S> {
    fn default() -> Self {
        Self {
            slots: Slots::default(),
            places: 0,
            len: 0,
            state: S::default(),
        }
    }
}

const MIN_PLACES: usize = 8;

/// So many slots are next to each other.
const CHUNK: usize = 512;

/// A list in several parts, so that nothing has to move when it becomes longer
#[derive(Debug, Clone)]
struct Slots<T> {
    chunks: Vec<Vec<T>>,
    len: usize,
}

impl<T> Default for Slots<T> {
    fn default() -> Self {
        Self {
            chunks: Vec::new(),
            len: 0,
        }
    }
}

impl<T> Slots<T> {
    #[inline]
    fn get(&self, place: usize) -> Option<&T> {
        self.chunks.get(place / CHUNK)?.get(place % CHUNK)
    }

    #[inline]
    fn get_mut(&mut self, place: usize) -> Option<&mut T> {
        self.chunks.get_mut(place / CHUNK)?.get_mut(place % CHUNK)
    }

    fn resize(&mut self, len: usize)
    where
        T: Default,
    {
        self.chunks.truncate(len.div_ceil(CHUNK));
        let all = self.chunks.len();
        if let Some(last) = self.chunks.last_mut() {
            let room = (len - (all - 1) * CHUNK).min(CHUNK);
            last.reserve_exact(room.saturating_sub(last.len()));
            last.resize_with(room, T::default);
            last.shrink_to_fit();
        }
        for start in (all * CHUNK..len).step_by(CHUNK) {
            let mut chunk = Vec::with_capacity((len - start).min(CHUNK));
            chunk.resize_with(chunk.capacity(), T::default);
            self.chunks.push(chunk);
        }
        self.len = len;
    }

    fn iter(&self) -> impl Iterator<Item = &T> {
        self.chunks.iter().flatten()
    }

    fn iter_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.chunks.iter_mut().flatten()
    }
}

impl<K: Eq + Hash, V, S: BuildHasher> TightMap<K, V, S> {
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn place_of(&self, hash: u64) -> usize {
        // A larger hash never leads to an earlier place.
        ((u128::from(hash) * self.places as u128) >> 64) as usize
    }

    /// Where the entry is, or else where it would have to be
    fn find(&self, key: &K) -> Result<usize, usize> {
        let hash = self.state.hash_one(key);
        let mut place = self.place_of(hash);
        while let Some(Some((other, _))) = self.slots.get(place) {
            if other == key {
                return Ok(place);
            }
            if self.state.hash_one(other) > hash {
                break;
            }
            place += 1;
        }
        Err(place)
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        let place = self.find(key).ok()?;
        self.slots.get(place)?.as_ref().map(|(_, value)| value)
    }

    /// Returns the value that was there before.
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        let mut place = match self.find(&key) {
            Ok(place) => {
                let replaced = self.slots.get_mut(place)?.replace((key, value));
                return replaced.map(|(_, old)| old);
            }
            Err(place) => place,
        };
        self.len += 1;
        // The fuller it is, the farther are entries from where their hash leads to.
        if self.len > self.places / 6 * 5 {
            self.grow((self.places + self.places / 4).max(MIN_PLACES));
            place = self.find(&key).unwrap_or_else(|place| place);
        }
        let mut moved = Some((key, value));
        while let Some(slot) = self.slots.get_mut(place) {
            std::mem::swap(slot, &mut moved);
            moved.as_ref()?;
            place += 1;
        }
        self.slots.resize(place + 1);
        if let Some(slot) = self.slots.get_mut(place) {
            *slot = moved;
        }
        None
    }

    pub fn remove(&mut self, key: &K) -> Option<V> {
        let place = self.find(key).ok()?;
        let (_, removed) = self.slots.get_mut(place)?.take()?;
        self.len -= 1;
        let mut gap = place;
        while let Some(Some((key, _))) = self.slots.get(gap + 1)
            && self.place_of(self.state.hash_one(key)) <= gap
        {
            self.shift(gap + 1, gap);
            gap += 1;
        }
        if self.is_sparse() {
            self.shrink(self.fitting());
        }
        Some(removed)
    }

    /// Removes the entries for which `gone` holds, and returns their keys.
    pub fn extract(&mut self, mut gone: impl FnMut(&K, &V) -> bool) -> Vec<K> {
        let slots = self.slots.iter_mut();
        let removed = slots.filter_map(|slot| slot.take_if(|(key, value)| gone(key, value)));
        let keys: Vec<K> = removed.map(|(key, _)| key).collect();
        if !keys.is_empty() {
            self.len -= keys.len();
            let is_sparse = self.is_sparse();
            self.shrink(if is_sparse {
                self.fitting()
            } else {
                self.places
            });
        }
        keys
    }

    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.slots.iter().flatten().map(|(key, value)| (key, value))
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = (&K, &mut V)> {
        let entries = self.slots.iter_mut().flatten();
        entries.map(|(key, value)| (&*key, value))
    }

    fn is_sparse(&self) -> bool {
        self.places > 1024 && self.len < self.places / 8
    }

    /// The number of places after which there is room for as many entries again
    fn fitting(&self) -> usize {
        (self.len * 5 / 2).max(MIN_PLACES)
    }

    fn shift(&mut self, from: usize, to: usize) {
        if from != to {
            let entry = self.slots.get_mut(from).and_then(Option::take);
            if let Some(slot) = self.slots.get_mut(to) {
                *slot = entry;
            }
        }
    }

    fn grow(&mut self, places: usize) {
        self.places = places;
        // The last entries may be behind all places.
        let mut len = places.max(self.slots.len);
        let start = loop {
            // Puts all entries next to each other at the end, to spread them from there. Then each
            // only has to go back.
            let mut from = self.slots.len;
            self.slots.resize(len);
            let (mut start, mut needed) = (len, 0);
            while from > 0 {
                from -= 1;
                if let Some(Some((key, _))) = self.slots.get(from) {
                    // The first of those that follow each other is where its hash leads to.
                    needed = needed.max(self.place_of(self.state.hash_one(key)) + len - start + 1);
                    start -= 1;
                    self.shift(from, start);
                }
            }
            if needed <= len {
                break start;
            }
            len = needed;
        };
        self.spread(start);
    }

    /// Also closes the gaps that removed entries have left, for as many places as before.
    fn shrink(&mut self, places: usize) {
        self.places = places;
        let len = self.spread(0);
        self.slots.resize(len.max(places));
    }

    /// Moves each entry from the slot `start` on back to where it belongs, and returns the number of
    /// slots up to the last entry.
    fn spread(&mut self, start: usize) -> usize {
        let mut next = 0;
        for from in start..self.slots.len {
            if let Some(Some((key, _))) = self.slots.get(from) {
                let place = self.place_of(self.state.hash_one(key)).max(next);
                self.shift(from, place);
                next = place + 1;
            }
        }
        next
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// A key whose hash is the same for several, as may happen
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Key(u32);

    impl Hash for Key {
        fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
            state.write_u32(self.0 / 2);
        }
    }

    #[test]
    fn works_like_a_hash_map() {
        let mut tight = TightMap::<_, _>::default();
        let mut map = HashMap::new();
        let mut number = 1u32;
        for round in 0..60_000u32 {
            // Some numbers that look random
            number = number.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let key = Key((number >> 12) % 6000);
            // First it becomes larger, then smaller.
            let is_new = (number >> 4) % 8 < if round < 30_000 { 6 } else { 1 };
            if is_new {
                assert_eq!(tight.insert(key, round), map.insert(key.0, round));
            } else {
                assert_eq!(tight.remove(&key), map.remove(&key.0));
            }
            assert_eq!(tight.get(&key), map.get(&key.0));
            assert_eq!(tight.len(), map.len());
            if round % 5000 == 0 {
                let gone = tight.extract(|key, _| key.0 % 9 == 0);
                assert!(gone.iter().all(|key| map.remove(&key.0).is_some()));
                assert!(map.keys().all(|key| key % 9 != 0));
                tight.iter_mut().for_each(|(_, value)| *value += 1);
                map.values_mut().for_each(|value| *value += 1);
                assert!(map.iter().all(|(k, v)| tight.get(&Key(*k)) == Some(v)));
                assert_eq!(tight.iter().count(), map.len());
            }
        }
        for key in 0..6000 {
            assert_eq!(tight.remove(&Key(key)), map.remove(&key));
        }
        assert!(tight.is_empty() && tight.slots.len <= 1024);
    }

    #[test]
    fn keeps_all_entries_of_small_maps() {
        for number in 0..5000u32 {
            let mut map = TightMap::<_, _>::default();
            for key in 0..24 {
                map.insert(number * 24 + key, key);
                assert_eq!(map.iter().count(), map.len());
            }
            assert!((0..24).all(|key| map.get(&(number * 24 + key)) == Some(&key)));
        }
    }

    #[test]
    fn wastes_little() {
        let mut map = TightMap::<_, _>::default();
        for key in 0..100_000u32 {
            map.insert(key, ());
            let room: usize = map.slots.chunks.iter().map(Vec::capacity).sum();
            assert!(key < 1000 || room < map.len() * 8 / 5, "{room} for {key}");
        }
    }
}
