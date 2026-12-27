//! Routes as a table keeps them.

use std::sync::Arc;

use iris_types::{
    BareRoute, Few, Moment, Numbered, ProtoName, RouteAttrs, RouteEntry, RouteFlags, RouteSourceId,
};

use crate::table::ChannelId;

/// What the table has for a prefix
#[derive(Default)]
pub(crate) struct Stored {
    /// The best one comes first.
    pub routes: Few<StoredRoute>,
    /// The sessions that were told about the best path, see [`crate::session::Ticks`]
    pub told: u64,
}

pub(crate) struct StoredRoute {
    pub attrs: Arc<RouteAttrs>,
    /// CFG-2: Pre-filter attributes preserved so hitless `in_filter` reload never double-mutates
    /// (e.g. double `bgp_path.prepend`) when re-evaluating stored routes.
    pub raw_attrs: Option<Arc<RouteAttrs>>,
    last_modified: Moment,
    /// The lower half of [`RouteSourceId::path_id`]
    path_id: u32,
    /// The sessions that get several paths and were told about this one
    pub told: u32,
    origin: Origin,
    /// By which neighbors know the path (RFC 7911). Others for the same prefix have another number.
    pub path: u16,
    /// See [`crate::table::Epoch`].
    pub epoch: u8,
    /// Some of the bits below
    state: u8,
}

// There are many of them.
const _: () = assert!(size_of::<StoredRoute>() == 40);

const FILTERED: u8 = 1;
const STALE: u8 = 2;
/// Channels are to hear about it.
const CHANGED: u8 = 4;

/// What is the same for all routes that a channel gets from one protocol
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Origin(u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct OriginParts {
    channel_id: ChannelId,
    proto_name: ProtoName,
    /// The upper half of [`RouteSourceId::path_id`], which only has a few values
    path_id: u32,
}

static ORIGINS: Numbered<OriginParts> = Numbered::new();

/// The origins of the routes of a channel. It remembers the last one, which nearly always is that of
/// the next route, too.
#[derive(Debug)]
pub(crate) struct Origins {
    channel_id: ChannelId,
    last: Option<(OriginParts, Origin)>,
}

impl Origins {
    pub fn new(channel_id: ChannelId) -> Self {
        Self {
            channel_id,
            last: None,
        }
    }

    pub fn of(&mut self, source: &RouteSourceId) -> Origin {
        let parts = OriginParts {
            channel_id: self.channel_id,
            proto_name: source.proto_name,
            path_id: (source.path_id >> 32) as u32,
        };
        match self.last {
            Some((last, origin)) if last == parts => origin,
            _ => {
                let origin = Origin(ORIGINS.number_of(&parts, || parts));
                self.last = Some((parts, origin));
                origin
            }
        }
    }
}

impl StoredRoute {
    /// A route that channels are to hear about
    pub fn new(
        origin: Origin,
        route: RouteEntry,
        raw_attrs: Option<Arc<RouteAttrs>>,
        epoch: u8,
    ) -> Self {
        let mut new = Self {
            attrs: route.attrs,
            raw_attrs,
            last_modified: route.last_modified.into(),
            path_id: route.source.path_id as u32,
            told: 0,
            origin,
            path: 0,
            epoch,
            state: CHANGED,
        };
        new.set(FILTERED, route.flags.filtered);
        new.set(STALE, route.flags.stale);
        new
    }

    fn set(&mut self, bit: u8, is_set: bool) {
        self.state = self.state & !bit | if is_set { bit } else { 0 };
    }

    pub fn set_filtered(&mut self, is_filtered: bool) {
        self.set(FILTERED, is_filtered);
    }

    pub fn set_stale(&mut self, is_stale: bool) {
        self.set(STALE, is_stale);
    }

    pub fn set_changed(&mut self, is_changed: bool) {
        self.set(CHANGED, is_changed);
    }

    pub fn is_changed(&self) -> bool {
        self.state & CHANGED != 0
    }

    pub fn is_valid(&self) -> bool {
        self.state & FILTERED == 0
    }

    pub fn flags(&self) -> RouteFlags {
        RouteFlags {
            filtered: !self.is_valid(),
            stale: self.state & STALE != 0,
        }
    }

    pub fn last_modified(&self) -> Moment {
        self.last_modified
    }

    pub fn channel_id(&self) -> ChannelId {
        ORIGINS.get(self.origin.0).channel_id
    }

    pub fn source(&self) -> RouteSourceId {
        let origin = ORIGINS.get(self.origin.0);
        RouteSourceId {
            proto_name: origin.proto_name,
            path_id: u64::from(origin.path_id) << 32 | u64::from(self.path_id),
        }
    }

    /// Whether `source` is that of the route, whose channel has this `origin` for it.
    pub fn is_from(&self, origin: Origin, source: &RouteSourceId) -> bool {
        self.origin == origin && self.path_id == source.path_id as u32
    }

    pub fn bare(&self) -> BareRoute {
        let attrs = Arc::clone(&self.attrs);
        BareRoute::new(self.source(), attrs, self.flags(), self.last_modified)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_types::{RouteDest, RouteSource};

    #[test]
    fn nothing_is_lost() {
        let attrs = RouteAttrs::new(1, RouteSource::Kernel, RouteDest::Blackhole);
        let prefix = "192.0.2.0/24".parse().unwrap();
        let mut channels = [Origins::new(1), Origins::new(2)];
        let ids = [0, 7, 7 << 32, 7 << 32 | 7, u64::MAX];
        let sources = ids.map(|id| [("a", id), ("b", id)]);
        for (name, id) in sources.into_iter().flatten() {
            let source = RouteSourceId::new(name, id);
            let mut route = RouteEntry::new(prefix, source, Arc::new(attrs.clone()));
            route.flags.stale = id == 7;
            let [origin, other] = channels.each_mut().map(|channel| channel.of(&source));
            let mut stored = StoredRoute::new(origin, route.clone(), None, 3);
            assert_eq!(stored.bare().at(prefix), route);
            assert_eq!((stored.channel_id(), stored.epoch), (1, 3));
            assert!(stored.is_changed() && stored.is_from(origin, &source));
            assert!(!stored.is_from(other, &source));
            for (name, id) in sources.into_iter().flatten() {
                let source = RouteSourceId::new(name, id);
                let is_it = stored.is_from(channels[0].of(&source), &source);
                assert_eq!(is_it, source == route.source);
            }
            stored.set_filtered(true);
            stored.set_changed(false);
            stored.set_stale(false);
            let flags = stored.flags();
            assert!(flags.filtered && !flags.stale && !stored.is_changed());
        }
    }
}
