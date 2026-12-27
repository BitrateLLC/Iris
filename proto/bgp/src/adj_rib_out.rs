//! The routes for a neighbor. The table knows which ones it has told the session about, so only
//! what is different from that is kept here.

use std::collections::VecDeque;

use iris_rib::PathChange;
use iris_types::{NetAddr, PrefixMap, RoaStatus, RouteEntry};

/// A route as it is sent to the neighbor.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct OutRoute {
    /// Exactly as the table has it, which also shares the attributes with the table.
    pub entry: RouteEntry,
    /// The validation state to send in place of the one in the attributes, if any.
    pub validation_state: Option<RoaStatus>,
}

/// What the table exports again
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Purpose {
    /// The first routes of a session
    Initial,
    /// The neighbor has asked for all routes.
    Refresh,
    /// The ROAs have changed, which only matters for routes that got another state.
    Validation,
    /// For the watcher with this number, which has to know what the neighbor has. The neighbor does
    /// not get to hear of it.
    Watcher(u64),
}

/// Why the neighbor does not have a route that the table has told the session about
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Missing {
    /// There are too many routes already, so that it does not count as one of them.
    Limit,
    /// It cannot or must not have this one.
    Unfit,
}

/// How [`AdjRibOut::update`] tells the neighbor about a path
pub(crate) trait Neighbor {
    fn is_over_limit(&self, count: usize) -> bool;
    /// The state to send along with the route
    fn validation_state(&self, route: &RouteEntry) -> Option<RoaStatus>;
    /// Returns whether the neighbor can have the route. If not, what it has instead is withdrawn.
    fn announce(&mut self, route: &OutRoute, path_id: u32) -> bool;
    fn withdraw(&mut self, prefix: NetAddr, path_id: u32);
}

/// What the neighbor has from one table
#[derive(Default)]
pub(crate) struct AdjRibOut {
    /// Whether the table exports anything to it
    pub is_on: bool,
    /// What to ask the table for next
    pub requests: VecDeque<Purpose>,
    /// What the table was asked for, until the first of it is here
    pub asked: Option<Purpose>,
    /// What the changes are about that come from the table now, unless they are new
    pub current: Option<Purpose>,
    missing: PrefixMap<Missing, u32>,
    /// The validation states that the neighbor got, if it gets any
    states: Option<PrefixMap<Option<RoaStatus>, u32>>,
    wanted: usize,
    sent: usize,
}

impl AdjRibOut {
    pub fn new(sends_states: bool) -> Self {
        Self {
            states: sends_states.then(PrefixMap::default),
            ..Self::default()
        }
    }

    /// The number of paths that the neighbor should have
    pub fn wanted(&self) -> usize {
        self.wanted
    }

    /// The number of paths that the neighbor has
    pub fn sent(&self) -> usize {
        self.sent
    }

    /// Asks for something after the other requests, unless it is one of them already.
    pub fn request(&mut self, purpose: Purpose) {
        if !self.requests.contains(&purpose) {
            self.requests.push_back(purpose);
        }
    }

    /// Asks for all routes, which may be the first ones.
    pub fn request_all(&mut self) {
        self.request(if self.is_on {
            Purpose::Refresh
        } else {
            Purpose::Initial
        });
    }

    /// What to ask the table for now, which can only be one thing at a time. A refresh has to wait
    /// until nothing else is to be sent.
    pub fn next_request(&self, is_idle: bool) -> Option<Purpose> {
        let is_busy = self.asked.is_some() || self.current.is_some();
        let next = self.requests.front().copied().filter(|_| !is_busy);
        next.filter(|purpose| is_idle || *purpose != Purpose::Refresh)
    }

    /// Whether the neighbor has a path that the table exports
    pub fn has(&self, change: &PathChange) -> bool {
        change.was_told && !self.missing.contains_key(&(change.prefix, change.path))
    }

    /// Tells the neighbor what is new about a path.
    pub fn update(&mut self, change: PathChange, neighbor: &mut impl Neighbor) {
        let PathChange {
            prefix,
            path,
            was_told,
            new,
        } = change;
        let key = (prefix, path);
        let missing = self.missing.get(&key).copied().filter(|_| was_told);
        let had = was_told && missing.is_none();
        let was_wanted = was_told && missing != Some(Missing::Limit);
        let mut now_missing = None;
        let mut state = None;
        if let Some(route) = new {
            if !was_wanted && neighbor.is_over_limit(self.wanted) {
                now_missing = Some(Missing::Limit);
            } else {
                let entry = route.at(prefix);
                let validation_state = neighbor.validation_state(&entry);
                let is_checked = self.current == Some(Purpose::Validation);
                if is_checked && self.is_state_known(&key, validation_state) {
                    return;
                }
                self.wanted += usize::from(!was_wanted);
                if neighbor.announce(
                    &OutRoute {
                        entry,
                        validation_state,
                    },
                    path,
                ) {
                    state = Some(validation_state);
                } else {
                    now_missing = Some(Missing::Unfit);
                }
            }
        } else {
            self.wanted -= usize::from(was_wanted);
        }
        let has = state.is_some();
        if had && !has {
            neighbor.withdraw(prefix, path);
        }
        self.sent = self.sent + usize::from(has) - usize::from(had);
        if now_missing != missing {
            match now_missing {
                Some(why) => _ = self.missing.insert(key, why),
                None => _ = self.missing.remove(&key),
            }
        }
        if let Some(states) = &mut self.states {
            match state {
                Some(state) => _ = states.insert(key, state),
                None => _ = states.remove(&key),
            }
        }
    }

    /// Whether the neighbor knows the state of a route, or has none that it could be about
    fn is_state_known(&self, key: &(NetAddr, u32), state: Option<RoaStatus>) -> bool {
        self.states
            .as_ref()
            .and_then(|states| states.get(key))
            .is_none_or(|known| *known == state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_types::{RouteAttrs, RouteDest, RouteSource, RouteSourceId};
    use std::sync::Arc;

    /// Cannot have routes with the preference 13.
    #[derive(Default)]
    struct Listener {
        said: Vec<String>,
        limit: Option<usize>,
        state: Option<RoaStatus>,
    }

    impl Neighbor for Listener {
        fn is_over_limit(&self, count: usize) -> bool {
            self.limit.is_some_and(|limit| count >= limit)
        }

        fn validation_state(&self, _: &RouteEntry) -> Option<RoaStatus> {
            self.state
        }

        fn announce(&mut self, route: &OutRoute, path_id: u32) -> bool {
            let preference = route.entry.attrs.preference;
            if preference != 13 {
                self.said.push(format!("+{preference} #{path_id}"));
            }
            preference != 13
        }

        fn withdraw(&mut self, _: NetAddr, path_id: u32) {
            self.said.push(format!("-#{path_id}"));
        }
    }

    /// A route with this preference, or none
    fn change(path: u32, was_told: bool, preference: Option<u16>) -> PathChange {
        let prefix = "192.0.2.0/24".parse().unwrap();
        let route = preference.map(|preference| {
            let attrs = RouteAttrs::new(preference, RouteSource::Static, RouteDest::Blackhole);
            RouteEntry::new(prefix, RouteSourceId::new("a", 0), Arc::new(attrs)).into()
        });
        PathChange {
            prefix,
            path,
            was_told,
            new: route,
        }
    }

    impl AdjRibOut {
        fn hear(&mut self, listener: &mut Listener, change: PathChange) -> Vec<String> {
            self.update(change, listener);
            std::mem::take(&mut listener.said)
        }
    }

    #[test]
    fn only_what_the_neighbor_has_is_withdrawn() {
        let mut rib = AdjRibOut::new(false);
        let mut to = Listener::default();
        assert_eq!(rib.hear(&mut to, change(0, false, Some(100))), ["+100 #0"]);
        assert_eq!(rib.hear(&mut to, change(0, true, Some(200))), ["+200 #0"]);
        assert_eq!((rib.wanted(), rib.sent()), (1, 1));
        // One that it cannot have, which the table does not know
        assert_eq!(rib.hear(&mut to, change(0, true, Some(13))), ["-#0"]);
        assert_eq!((rib.wanted(), rib.sent()), (1, 0));
        assert!(!rib.has(&change(0, true, None)));
        assert_eq!(rib.hear(&mut to, change(0, true, Some(13))), [""; 0]);
        assert_eq!(rib.hear(&mut to, change(0, true, None)), [""; 0]);
        assert_eq!(rib.hear(&mut to, change(1, false, Some(13))), [""; 0]);
        assert_eq!(rib.hear(&mut to, change(1, true, Some(300))), ["+300 #1"]);
        assert!(rib.has(&change(1, true, None)) && rib.missing.is_empty());
        assert_eq!(rib.hear(&mut to, change(1, true, None)), ["-#1"]);
        assert_eq!(rib.hear(&mut to, change(1, false, None)), [""; 0]);
        assert_eq!((rib.wanted(), rib.sent()), (0, 0));
    }

    #[test]
    fn routes_over_the_limit_wait_for_a_change() {
        let mut rib = AdjRibOut::new(false);
        let mut to = Listener {
            limit: Some(1),
            ..Listener::default()
        };
        assert_eq!(rib.hear(&mut to, change(1, false, Some(100))), ["+100 #1"]);
        assert_eq!(rib.hear(&mut to, change(2, false, Some(100))), [""; 0]);
        assert_eq!((rib.wanted(), rib.sent()), (1, 1));
        // Those that it has already may change.
        assert_eq!(rib.hear(&mut to, change(1, true, Some(200))), ["+200 #1"]);
        assert_eq!(rib.hear(&mut to, change(1, true, None)), ["-#1"]);
        assert_eq!(rib.hear(&mut to, change(2, true, Some(300))), ["+300 #2"]);
        assert_eq!(rib.hear(&mut to, change(1, false, Some(100))), [""; 0]);
        assert_eq!(rib.hear(&mut to, change(1, true, None)), [""; 0]);
        assert_eq!((rib.wanted(), rib.sent(), rib.missing.len()), (1, 1, 0));
    }

    #[test]
    fn new_validation_states_are_told() {
        let mut rib = AdjRibOut::new(true);
        let mut to = Listener::default();
        assert_eq!(rib.hear(&mut to, change(0, false, Some(100))), ["+100 #0"]);
        assert_eq!(rib.hear(&mut to, change(1, false, Some(13))), [""; 0]);
        rib.current = Some(Purpose::Validation);
        assert_eq!(rib.hear(&mut to, change(0, true, Some(100))), [""; 0]);
        to.state = Some(RoaStatus::Valid);
        assert_eq!(rib.hear(&mut to, change(0, true, Some(100))), ["+100 #0"]);
        assert_eq!(rib.hear(&mut to, change(0, true, Some(100))), [""; 0]);
        assert_eq!(rib.hear(&mut to, change(1, true, Some(13))), [""; 0]);
        rib.current = None;
        assert_eq!(rib.hear(&mut to, change(0, true, Some(100))), ["+100 #0"]);
        assert_eq!((rib.wanted(), rib.sent()), (2, 1));
    }
}
