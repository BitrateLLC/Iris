//! Lists that nearly always have one element.

use std::ops::{Deref, DerefMut};

/// A list that needs no memory of its own for a single element
#[derive(Debug, Clone)]
pub enum OneOrMore<T> {
    One(T),
    /// Also for none at all
    Several(Vec<T>),
}

impl<T> Default for OneOrMore<T> {
    fn default() -> Self {
        Self::Several(Vec::new())
    }
}

impl<T> Deref for OneOrMore<T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        match self {
            Self::One(item) => std::slice::from_ref(item),
            Self::Several(items) => items,
        }
    }
}

impl<T> DerefMut for OneOrMore<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        match self {
            Self::One(item) => std::slice::from_mut(item),
            Self::Several(items) => items,
        }
    }
}

impl<T> OneOrMore<T> {
    pub fn push(&mut self, item: T) {
        *self = match std::mem::take(self) {
            Self::One(first) => Self::Several(vec![first, item]),
            Self::Several(items) if items.is_empty() => Self::One(item),
            Self::Several(mut items) => {
                items.push(item);
                Self::Several(items)
            }
        };
    }

    pub fn retain(&mut self, mut is_kept: impl FnMut(&T) -> bool) {
        match self {
            Self::One(item) => {
                if !is_kept(item) {
                    *self = Self::default();
                }
            }
            Self::Several(items) => {
                items.retain(is_kept);
                if items.len() == 1
                    && let Some(last) = items.pop()
                {
                    *self = Self::One(last);
                }
            }
        }
    }
}

impl<T> FromIterator<T> for OneOrMore<T> {
    fn from_iter<I: IntoIterator<Item = T>>(items: I) -> Self {
        let mut list = Self::default();
        items.into_iter().for_each(|item| list.push(item));
        list
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grows_and_shrinks() {
        let mut list: OneOrMore<u32> = (1..=1).collect();
        assert!(matches!(list, OneOrMore::One(1)));
        list.push(2);
        list.push(3);
        assert_eq!(*list, [1, 2, 3]);
        list[0] = 4;
        list.retain(|item| *item == 4);
        assert!(matches!(list, OneOrMore::One(4)));
        list.retain(|_| false);
        assert!(list.is_empty());
        list.push(5);
        assert_eq!(*list, [5]);
    }
}
