//! Short lists that take no more memory than they need.

use std::ops::{Deref, DerefMut};

/// A list without room for more. It is as long as it has to be, so adding to it is slow for a long
/// one.
#[derive(Debug, Clone)]
pub struct Few<T>(Box<[T]>);

impl<T> Default for Few<T> {
    fn default() -> Self {
        Self(Box::default())
    }
}

impl<T> Deref for Few<T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.0
    }
}

impl<T> DerefMut for Few<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.0
    }
}

impl<T> Few<T> {
    pub fn push(&mut self, item: T) {
        let mut items = std::mem::take(&mut self.0).into_vec();
        items.reserve_exact(1);
        items.push(item);
        self.0 = items.into();
    }

    pub fn retain(&mut self, is_kept: impl FnMut(&T) -> bool) {
        let mut items = std::mem::take(&mut self.0).into_vec();
        items.retain(is_kept);
        self.0 = items.into();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grows_and_shrinks() {
        let mut list = Few::default();
        (1..=3).for_each(|i| list.push(i));
        list[0] = 4;
        assert_eq!(*list, [4, 2, 3]);
        list.retain(|item| *item != 2);
        assert_eq!(*list, [4, 3]);
        list.retain(|_| false);
        assert!(list.is_empty());
    }
}
