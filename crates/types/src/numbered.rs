//! Numbers instead of values that very many routes have.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Mutex, OnceLock, PoisonError};

/// Gives each value a number. All stay in memory until the program ends, so it is only for those of
/// which there cannot be many. Getting a number takes a lock, but looking one up does not.
pub struct Numbered<T: 'static> {
    numbers: Mutex<Option<HashMap<T, u32>>>,
    /// The values by number. Each part only takes memory once there are so many.
    parts: [OnceLock<Box<[OnceLock<T>]>>; 4096],
}

const PART_LEN: usize = 1024;

impl<T: Copy + Eq + Hash> Numbered<T> {
    pub const fn new() -> Self {
        Self {
            numbers: Mutex::new(None),
            parts: [const { OnceLock::new() }; 4096],
        }
    }

    fn place_of(&self, number: u32) -> &OnceLock<T> {
        let number = number as usize;
        let part = &self.parts[number / PART_LEN];
        let part = part.get_or_init(|| (0..PART_LEN).map(|_| OnceLock::new()).collect());
        &part[number % PART_LEN]
    }

    /// The number of a value, which `make` returns if it has none yet
    pub fn number_of<Q>(&self, value: &Q, make: impl FnOnce() -> T) -> u32
    where
        T: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        let mut numbers = self.numbers.lock().unwrap_or_else(PoisonError::into_inner);
        let numbers = numbers.get_or_insert_default();
        if let Some(number) = numbers.get(value) {
            return *number;
        }
        let number = numbers.len() as u32;
        let value = *self.place_of(number).get_or_init(make);
        numbers.insert(value, number);
        number
    }

    /// The value with a number that [`Numbered::number_of`] has returned
    pub fn get(&self, number: u32) -> T {
        *self.place_of(number).get().expect("a number of a value")
    }
}

impl<T: Copy + Eq + Hash> Default for Numbered<T> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_stand_for_values() {
        static NUMBERED: Numbered<(u32, u32)> = Numbered::new();
        let value = |i| (i, i * 2);
        for _ in 0..2 {
            for i in 0..2 * PART_LEN as u32 + 1 {
                assert_eq!(NUMBERED.number_of(&value(i), || value(i)), i);
            }
        }
        assert!((0..2 * PART_LEN as u32).all(|i| NUMBERED.get(i) == value(i)));
    }
}
