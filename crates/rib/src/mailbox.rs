//! What a table has to tell those who get its routes.
//!
//! The table never waits for them. Several changes of the same route become one, so that a slow
//! receiver costs only so much memory.

use std::collections::VecDeque;
use std::hash::Hash;
use std::sync::{Arc, Mutex, MutexGuard};

use iris_types::{BareRoute, FastMap, NetAddr, PrefixMap, RouteEntry, RouteSourceId};
use tokio::sync::Notify;

/// Export event stream delivered from a routing table to an attached protocol channel.
#[derive(Debug, Clone)]
// Nearly all events are changes of routes.
#[allow(clippy::large_enum_variant)]
pub enum RouteEvent {
    /// Signals start of initial table feed.
    FeedBegin,
    /// Optimal exported route changed for `prefix`. `new: None` means withdraw.
    RouteChanged {
        prefix: NetAddr,
        new: Option<RouteEntry>,
        old: Option<RouteEntry>,
    },
    /// Signals end of initial table feed.
    FeedEnd,
    /// The channel has imported so many routes that its session has to end.
    ImportLimit,
}

/// What is new about a path for a neighbor, see [`crate::ExportMode::Session`].
#[derive(Debug, Clone)]
pub struct PathChange {
    pub prefix: NetAddr,
    /// Tells the paths for a prefix apart if the neighbor gets several, or 0
    pub path: u32,
    /// Whether the session has heard of a route for this path before
    pub was_told: bool,
    pub new: Option<BareRoute>,
}

/// What a session gets from the table, in this order
#[derive(Debug)]
pub enum Export {
    /// The answer to [`crate::ChannelHandle::start_export`] or [`crate::ChannelHandle::export_again`]
    Begin,
    /// At most one for each path
    Changes(Vec<PathChange>),
    /// The last prefix, if there may be more after it
    End(Option<NetAddr>),
}

/// What a session has to deal with, see [`crate::ChannelHandle::wait`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ready {
    Exports,
    /// The channel has imported so many routes that its session has to end.
    ImportLimit,
    /// There is no table any more.
    Closed,
}

/// So many changes may wait before the memory for them is given back afterwards.
pub(crate) const KEPT_CHANGES: usize = 8192;
/// So many may wait before several for the same path become one, which takes time and memory. For
/// other receivers than sessions that is always so: they act on each change at once.
pub(crate) const SEPARATE_CHANGES: usize = 16_384;

/// Something that waits for a receiver
trait Waiting: Sized {
    /// Tells apart the routes for a prefix.
    type Which: Copy + Eq + Hash;
    /// The form in a feed
    type Fed: Into<Self>;
    /// So many may wait before several for the same route become one.
    const SEPARATE: usize;

    fn key(&self) -> (NetAddr, Self::Which);
    /// Adds a later change of the same route.
    fn absorb(&mut self, later: Self);
    /// Whether there is nothing to tell
    fn is_void(&self) -> bool;
}

/// What is to change about a route that a channel has. `source` tells the routes for the same prefix
/// apart if the channel gets several.
pub(crate) struct Delta {
    pub prefix: NetAddr,
    pub source: Option<RouteSourceId>,
    pub old: Option<BareRoute>,
    pub new: Option<BareRoute>,
}

impl From<(NetAddr, BareRoute)> for Delta {
    fn from((prefix, route): (NetAddr, BareRoute)) -> Self {
        Self {
            prefix,
            source: None,
            old: None,
            new: Some(route),
        }
    }
}

impl Waiting for Delta {
    type Which = Option<RouteSourceId>;
    type Fed = (NetAddr, BareRoute);
    const SEPARATE: usize = 0;

    fn key(&self) -> (NetAddr, Self::Which) {
        (self.prefix, self.source)
    }

    fn absorb(&mut self, later: Self) {
        self.new = later.new;
    }

    fn is_void(&self) -> bool {
        match (&self.old, &self.new) {
            (None, None) => true,
            (Some(a), Some(b)) => {
                a.source() == b.source() && a.attrs == b.attrs && a.flags == b.flags
            }
            _ => false,
        }
    }
}

impl Waiting for PathChange {
    type Which = u32;
    type Fed = Self;
    const SEPARATE: usize = SEPARATE_CHANGES;

    fn key(&self) -> (NetAddr, u32) {
        (self.prefix, self.path)
    }

    fn absorb(&mut self, later: Self) {
        self.new = later.new;
    }

    fn is_void(&self) -> bool {
        !self.was_told && self.new.is_none()
    }
}

/// All routes at some point
struct Feed<T: Waiting> {
    /// The first change after it, counted like in [`Queue::places`]
    place: u64,
    is_begun: bool,
    routes: std::vec::IntoIter<T::Fed>,
    end: Option<NetAddr>,
}

enum Next<T> {
    Begin,
    One(T),
    End(Option<NetAddr>),
}

struct Queue<T: Waiting> {
    feed: Option<Feed<T>>,
    changes: VecDeque<T>,
    /// Where in `changes` the last one of a route is, counted from the first change that there ever
    /// was. Only for those after the feed, and only if there are many, see [`Waiting::SEPARATE`].
    places: Option<PrefixMap<u64, T::Which>>,
    /// How many changes are gone
    taken: u64,
    /// Where the change of a path is in the list that [`Queue::take`] makes. Only kept to save
    /// memory allocations.
    listed: FastMap<(NetAddr, T::Which), usize>,
}

impl<T: Waiting> Default for Queue<T> {
    fn default() -> Self {
        Self {
            feed: None,
            changes: VecDeque::new(),
            places: None,
            taken: 0,
            listed: FastMap::default(),
        }
    }
}

impl<T: Waiting> Queue<T> {
    fn is_empty(&self) -> bool {
        self.feed.is_none() && self.changes.is_empty()
    }

    fn push_feed(&mut self, routes: Vec<T::Fed>, end: Option<NetAddr>) {
        let place = self.taken + self.changes.len() as u64;
        // What comes later must not become a part of a change before the feed.
        self.places = None;
        self.feed = Some(Feed {
            place,
            is_begun: false,
            routes: routes.into_iter(),
            end,
        });
    }

    fn push(&mut self, change: T) {
        if self.places.is_none() && self.changes.len() >= T::SEPARATE {
            let first = self
                .feed
                .as_ref()
                .map_or(self.taken, |feed| feed.place.max(self.taken));
            let mut places = PrefixMap::default();
            let later = self.changes.iter().skip((first - self.taken) as usize);
            for (change, place) in later.zip(first..) {
                places.insert(change.key(), place);
            }
            self.places = Some(places);
        }
        if let Some(places) = &mut self.places {
            let key = change.key();
            if let Some(place) = places.get(&key) {
                self.changes[(place - self.taken) as usize].absorb(change);
                return;
            }
            places.insert(key, self.taken + self.changes.len() as u64);
        }
        self.changes.push_back(change);
    }

    fn push_all(&mut self, changes: &mut Vec<T>) {
        if self.places.is_none() && self.changes.len() + changes.len() <= T::SEPARATE {
            self.changes.extend(changes.drain(..));
        } else {
            changes.drain(..).for_each(|change| self.push(change));
        }
    }

    fn pop(&mut self) -> Option<Next<T>> {
        loop {
            if let Some(feed) = &mut self.feed
                && feed.place <= self.taken
            {
                if !std::mem::replace(&mut feed.is_begun, true) {
                    return Some(Next::Begin);
                }
                if let Some(route) = feed.routes.next() {
                    return Some(Next::One(route.into()));
                }
                let end = feed.end;
                self.feed = None;
                return Some(Next::End(end));
            }
            let Some(change) = self.changes.pop_front() else {
                if self.changes.capacity() > KEPT_CHANGES {
                    self.changes = VecDeque::new();
                    self.places = None;
                    self.listed = FastMap::default();
                }
                return None;
            };
            if let Some(places) = &mut self.places {
                let key = change.key();
                // There may be a later one from before there were places.
                if places.get(&key) == Some(&self.taken) {
                    places.remove(&key);
                }
            }
            self.taken += 1;
            if !change.is_void() {
                return Some(Next::One(change));
            }
        }
    }
}

impl Queue<PathChange> {
    /// The next exports, with up to `routes` routes and up to `changes` changes.
    fn take(&mut self, routes: usize, changes: usize) -> Option<Export> {
        let mut list: Vec<PathChange> = Vec::new();
        self.listed.clear();
        let mut announced = 0;
        let is_fed = |queue: &Self| queue.feed.as_ref().is_some_and(|f| f.place <= queue.taken);
        let feed = is_fed(self);
        while announced < routes && list.len() < changes {
            if is_fed(self) != feed {
                break;
            }
            let is_last = self
                .feed
                .as_ref()
                .is_some_and(|f| f.is_begun && f.routes.len() == 0);
            if feed && is_last && !list.is_empty() {
                break;
            }
            let change = match self.pop() {
                Some(Next::Begin) => {
                    if !list.is_empty() {
                        // There was nothing to tell about the last changes before it.
                        self.feed.as_mut()?.is_begun = false;
                        break;
                    }
                    return Some(Export::Begin);
                }
                Some(Next::End(last)) => return Some(Export::End(last)),
                Some(Next::One(change)) => change,
                None => break,
            };
            announced += usize::from(change.new.is_some());
            // All paths of a feed are different.
            if !feed {
                let place = *self.listed.entry(change.key()).or_insert(list.len());
                if let Some(earlier) = list.get_mut(place) {
                    earlier.absorb(change);
                    continue;
                }
            }
            list.push(change);
        }
        (!list.is_empty()).then_some(Export::Changes(list))
    }
}

#[derive(Default)]
struct State {
    /// Only one of these two is used, depending on the export mode of the channel.
    routes: Queue<Delta>,
    paths: Queue<PathChange>,
    import_limit: bool,
    receiver_closed: bool,
    sender_closed: bool,
}

impl State {
    fn event(&mut self) -> Option<RouteEvent> {
        if std::mem::take(&mut self.import_limit) {
            return Some(RouteEvent::ImportLimit);
        }
        Some(match self.routes.pop()? {
            Next::Begin => RouteEvent::FeedBegin,
            Next::End(_) => RouteEvent::FeedEnd,
            Next::One(Delta {
                prefix, new, old, ..
            }) => {
                let [new, old] = [new, old].map(|route| Some(route?.at(prefix)));
                RouteEvent::RouteChanged { prefix, new, old }
            }
        })
    }
}

/// What waits for one channel
#[derive(Default)]
pub(crate) struct Mailbox {
    state: Mutex<State>,
    notify: Notify,
}

impl Mailbox {
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("mailbox lock poisoned")
    }

    /// Changes something, unless nobody is there any more.
    fn change(&self, change: impl FnOnce(&mut State)) -> bool {
        let mut state = self.lock();
        let is_there = !state.receiver_closed;
        if is_there {
            change(&mut state);
        }
        drop(state);
        self.notify.notify_one();
        is_there
    }

    pub fn feed(&self, routes: Vec<(NetAddr, BareRoute)>) {
        self.change(|state| state.routes.push_feed(routes, None));
    }

    /// Takes the changes. Returns `false` if the receiver has dropped.
    pub fn push_all(&self, deltas: &mut Vec<Delta>) -> bool {
        let is_there = self.change(|state| deltas.drain(..).for_each(|d| state.routes.push(d)));
        deltas.clear();
        is_there
    }

    /// The same for a session
    pub fn push_paths(&self, changes: &mut Vec<PathChange>) -> bool {
        let is_there = self.change(|state| state.paths.push_all(changes));
        changes.clear();
        is_there
    }

    /// Forgets everything for a session.
    pub fn clear_paths(&self) {
        self.change(|state| state.paths = Queue::default());
    }

    pub fn feed_paths(&self, paths: Vec<PathChange>, end: Option<NetAddr>) {
        self.change(|state| state.paths.push_feed(paths, end));
    }

    pub fn take_paths(&self, routes: usize, changes: usize) -> Option<Export> {
        self.lock().paths.take(routes, changes)
    }

    pub fn report_import_limit(&self) {
        self.change(|state| state.import_limit = true);
    }

    pub fn close_sender(&self) {
        self.lock().sender_closed = true;
        self.notify.notify_one();
    }

    pub fn close_receiver(&self) {
        *self.lock() = State {
            receiver_closed: true,
            ..State::default()
        };
    }

    async fn wait_for<T>(&self, mut get: impl FnMut(&mut State) -> Option<T>) -> T {
        loop {
            let notified = self.notify.notified();
            if let Some(found) = get(&mut self.lock()) {
                return found;
            }
            notified.await;
        }
    }

    pub async fn recv(&self) -> Option<RouteEvent> {
        self.wait_for(|state| match state.event() {
            None => state.sender_closed.then_some(None),
            event => Some(event),
        })
        .await
    }

    /// All events that are there
    #[cfg(test)]
    pub fn events(&self) -> Vec<RouteEvent> {
        let mut state = self.lock();
        std::iter::from_fn(|| state.event()).collect()
    }

    /// Waits for something that a session has to deal with, for exports only with `wants_exports`.
    pub async fn wait(&self, wants_exports: bool) -> Ready {
        let ready = |state: &mut State| {
            if std::mem::take(&mut state.import_limit) {
                Some(Ready::ImportLimit)
            } else if wants_exports && !state.paths.is_empty() {
                Some(Ready::Exports)
            } else {
                state.sender_closed.then_some(Ready::Closed)
            }
        };
        self.wait_for(ready).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_types::{RouteAttrs, RouteDest, RouteSource};

    fn change(net: u8, was_told: bool, preference: Option<u16>) -> PathChange {
        let prefix = format!("192.0.{net}.0/24").parse().unwrap();
        let route = preference.map(|preference| {
            let attrs = RouteAttrs::new(preference, RouteSource::Static, RouteDest::Blackhole);
            RouteEntry::new(prefix, RouteSourceId::new("s", 0), Arc::new(attrs)).into()
        });
        PathChange {
            prefix,
            path: 0,
            was_told,
            new: route,
        }
    }

    /// Like "begin", "3+100" or "3-", with an asterisk for those that the session knows
    fn take(queue: &mut Queue<PathChange>) -> Vec<String> {
        let mut all = Vec::new();
        while let Some(export) = queue.take(2, 9) {
            match export {
                Export::Begin => all.push("begin".to_string()),
                Export::End(last) => all.push(format!("end {}", last.is_some())),
                Export::Changes(list) => {
                    let list = list.iter().map(|c| {
                        let net = c.prefix.to_string().split('.').nth(2).unwrap().to_string();
                        let known = if c.was_told { "*" } else { "" };
                        let new = c.new.as_ref().map(|route| route.attrs.preference);
                        net + known + &new.map_or("-".to_string(), |p| format!("+{p}"))
                    });
                    all.push(list.collect::<Vec<_>>().join(" "));
                }
            }
        }
        all
    }

    #[test]
    fn a_session_gets_the_last_state_of_each_path() {
        let mut queue = Queue::default();
        queue.push(change(1, false, Some(100)));
        queue.push(change(2, true, Some(100)));
        queue.push(change(1, true, None));
        queue.push(change(2, true, None));
        queue.push(change(3, false, Some(100)));
        // Not more than two routes at once
        assert_eq!(take(&mut queue), ["1+100 2*+100", "1*- 2*- 3+100"]);
        queue.push(change(1, true, None));
        queue.push(change(1, false, Some(200)));
        assert_eq!(take(&mut queue), ["1*+200"]);
        assert!(queue.is_empty());
    }

    #[test]
    fn a_feed_stays_between_the_changes_before_and_after() {
        let mut queue = Queue::default();
        queue.push(change(1, true, None));
        queue.push(change(2, true, Some(1)));
        queue.push(change(9, false, None));
        queue.push_feed(
            [2, 3, 4].map(|net| change(net, net < 4, Some(2))).into(),
            None,
        );
        queue.push(change(2, true, Some(3)));
        let expected = ["1*- 2*+1", "begin", "2*+2 3*+2", "4+2", "end false", "2*+3"];
        assert_eq!(take(&mut queue), expected);
        queue.push_feed(Vec::new(), "10.0.0.0/8".parse().ok());
        assert_eq!(take(&mut queue), ["begin", "end true"]);
    }

    #[test]
    fn many_changes_become_one_for_each_path() {
        let mut queue = Queue::default();
        queue.push(change(1, true, None));
        queue.push_feed(vec![change(1, false, Some(1))], None);
        for i in 0..2 * SEPARATE_CHANGES {
            queue.push(change((i % 7) as u8, true, Some(2)));
        }
        assert!(
            queue.changes.len() <= SEPARATE_CHANGES + 7,
            "{}",
            queue.changes.len()
        );
        for i in 0..7 {
            queue.push(change(i, true, Some(3)));
        }
        let all = take(&mut queue);
        assert_eq!(all[..4], ["1*-", "begin", "1+1", "end false"]);
        assert!(all.len() > 5 && all.last().unwrap().ends_with("+3"));
        assert!(queue.is_empty() && queue.changes.capacity() == 0);
    }
}
