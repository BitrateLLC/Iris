//! Maps for keys that are looked up for every route. The hash is several times faster than the one
//! of the standard library. Its seeds are random as well, so nobody can prepare prefixes or
//! attributes that end up in the same place.

use std::cell::Cell;
use std::hash::{BuildHasher, Hash, Hasher};

pub type FastMap<K, V> = std::collections::HashMap<K, V, FastState>;
pub type FastSet<T> = std::collections::HashSet<T, FastState>;

/// Returns memory once a map holds far less than it did. For maps from which entries were removed.
pub fn shrink_sparse<K: Eq + Hash, V>(map: &mut FastMap<K, V>) {
    if map.capacity() > 1024 && map.len() < map.capacity() / 8 {
        map.shrink_to(map.len() * 2);
    }
}

#[derive(Debug, Clone, Copy)]
pub struct FastState {
    seed: u64,
    factor: u64,
}

impl Default for FastState {
    fn default() -> Self {
        thread_local! {
            static NEXT: Cell<[u64; 2]> = {
                let random = std::collections::hash_map::RandomState::new();
                Cell::new([random.hash_one(1), random.hash_one(2) | 1])
            };
        }
        // Each map gets seeds of its own: filling one in the order of another with the same seeds
        // would take very long.
        let [seed, factor] = NEXT.get();
        NEXT.set([mix(seed ^ 0x9e37_79b9_7f4a_7c15, factor), factor]);
        Self { seed, factor }
    }
}

impl BuildHasher for FastState {
    type Hasher = FastHasher;

    fn build_hasher(&self) -> FastHasher {
        FastHasher {
            state: self.seed,
            factor: self.factor,
        }
    }
}

impl FastState {
    pub fn of(&self, value: &(impl Hash + ?Sized)) -> u64 {
        self.hash_one(value)
    }
}

/// Both halves of the product, where every bit depends on all bits of the factors.
#[inline]
fn mix(a: u64, b: u64) -> u64 {
    let product = u128::from(a) * u128::from(b);
    product as u64 ^ (product >> 64) as u64
}

/// Turns numbers into others that look random, and back. As the keys of a map, which then has to
/// calculate no hashes with [`Mixed`], they are as safe as with [`FastState`].
#[derive(Debug, Clone, Copy)]
pub struct Mixer {
    seed: u64,
    factors: [u64; 2],
    inverses: [u64; 2],
}

impl Default for Mixer {
    fn default() -> Self {
        let state = FastState::default();
        let factors = [state.of(&1u64) | 1, state.of(&2u64) | 1];
        Self {
            seed: state.of(&3u64),
            factors,
            inverses: factors.map(inverse),
        }
    }
}

/// The number whose product with an odd one is 1
fn inverse(odd: u64) -> u64 {
    // The last 3 bits are right at the begin, and twice as many after each step.
    (0..5).fold(odd, |x, _| {
        x.wrapping_mul(2u64.wrapping_sub(odd.wrapping_mul(x)))
    })
}

impl Mixer {
    /// The highest bits depend on all bits of the number.
    #[inline]
    pub fn mix(&self, number: u64) -> u64 {
        let half = (number ^ self.seed).wrapping_mul(self.factors[0]);
        (half ^ half >> 32).wrapping_mul(self.factors[1])
    }

    /// The number that [`Mixer::mix`] has turned into this one
    #[inline]
    pub fn unmix(&self, mixed: u64) -> u64 {
        let half = mixed.wrapping_mul(self.inverses[1]);
        (half ^ half >> 32).wrapping_mul(self.inverses[0]) ^ self.seed
    }
}

/// For keys that are a number from a [`Mixer`], which is the hash
#[derive(Debug, Clone, Copy, Default)]
pub struct Mixed(u64);

impl BuildHasher for Mixed {
    type Hasher = Self;

    #[inline]
    fn build_hasher(&self) -> Self {
        Self(0)
    }
}

impl Hasher for Mixed {
    #[inline]
    fn write_u64(&mut self, value: u64) {
        self.0 = value;
    }

    fn write(&mut self, _: &[u8]) {
        unreachable!("only for numbers");
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}

pub struct FastHasher {
    state: u64,
    factor: u64,
}

impl Hasher for FastHasher {
    #[inline]
    fn write_u64(&mut self, value: u64) {
        self.state = mix(self.state ^ value, self.factor).wrapping_add(value.rotate_left(32));
    }

    #[inline]
    fn write_u8(&mut self, value: u8) {
        self.write_u64(value.into());
    }

    #[inline]
    fn write_u16(&mut self, value: u16) {
        self.write_u64(value.into());
    }

    #[inline]
    fn write_u32(&mut self, value: u32) {
        self.write_u64(value.into());
    }

    #[inline]
    fn write_u128(&mut self, value: u128) {
        self.write_u64(value as u64);
        self.write_u64((value >> 64) as u64);
    }

    #[inline]
    fn write_usize(&mut self, value: usize) {
        self.write_u64(value as u64);
    }

    fn write(&mut self, bytes: &[u8]) {
        let (words, rest) = bytes.as_chunks::<8>();
        for word in words {
            self.write_u64(u64::from_le_bytes(*word));
        }
        if !rest.is_empty() {
            let mut word = [0; 8];
            word[..rest.len()].copy_from_slice(rest);
            // The length tells apart what only differs in zeros at the end.
            self.write_u64(u64::from_le_bytes(word) ^ (rest.len() as u64) << 56);
        }
    }

    #[inline]
    fn finish(&self) -> u64 {
        mix(self.state, 0xa076_1d64_78bd_642f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NetAddr;

    #[test]
    fn mixed_numbers_can_be_restored() {
        for _ in 0..100 {
            let mixer = Mixer::default();
            let mut counts = [0u32; 1024];
            for i in 0..1u64 << 16 {
                // Like the prefixes 0.0.0.0/24, 0.0.1.0/24, …
                let number = i << 16 | 24;
                let mixed = mixer.mix(number);
                assert_eq!(mixer.unmix(mixed), number);
                counts[(mixed >> 54) as usize] += 1;
            }
            // 64 are expected of each.
            assert!(counts.iter().all(|n| (1..=250).contains(n)), "{counts:?}");
            assert_eq!(mixer.unmix(mixer.mix(u64::MAX)), u64::MAX);
        }
    }

    #[test]
    fn prefixes_are_spread_evenly() {
        let state = FastState::default();
        let nets = (0..1u32 << 16).map(|i| {
            let net = ipnet::Ipv4Net::new((i << 8).into(), 24).unwrap();
            state.of(&NetAddr::V4(net))
        });
        let hashes: Vec<u64> = nets.collect();
        let distinct: std::collections::HashSet<_> = hashes.iter().collect();
        assert_eq!(distinct.len(), hashes.len());
        // Hash tables use the lowest and the highest bits. 64 are expected of each.
        for shift in [0, 54] {
            let mut counts = [0u32; 1024];
            for hash in &hashes {
                counts[(hash >> shift) as usize % 1024] += 1;
            }
            let (least, most) = (counts.iter().min().unwrap(), counts.iter().max().unwrap());
            assert!(*least > 20 && *most < 130, "{least} to {most}");
        }
    }

    #[test]
    fn length_and_order_matter() {
        let state = FastState::default();
        let of = |list: &[&[u8]]| {
            let mut hasher = state.build_hasher();
            list.iter().for_each(|bytes| hasher.write(bytes));
            hasher.finish()
        };
        assert_eq!(of(&[b"abc"]), of(&[b"abc"]));
        assert_ne!(of(&[b"abc"]), of(&[b"abc\0"]));
        assert_ne!(of(&[b"abc", b"d"]), of(&[b"d", b"abc"]));
        assert_ne!(state.of("a"), FastState::default().of("a"));
    }
}
