//! Routes as they are stored where the prefix is known already.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::{NetAddr, ProtoName, RouteAttrs, RouteEntry, RouteFlags, RouteSourceId};

/// A point in time in half the memory of a [`SystemTime`], for the years from 1970 to 2554
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Moment(u64);

impl Moment {
    /// Since 1970
    pub fn from_nanos(nanos: u64) -> Self {
        Self(nanos)
    }

    pub fn as_nanos(self) -> u64 {
        self.0
    }
}

impl From<SystemTime> for Moment {
    fn from(time: SystemTime) -> Self {
        let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
        Self(since.as_nanos().try_into().unwrap_or(u64::MAX))
    }
}

impl From<Moment> for SystemTime {
    fn from(moment: Moment) -> Self {
        UNIX_EPOCH + Duration::from_nanos(moment.0)
    }
}

/// A [`RouteEntry`] apart from its prefix
#[derive(Debug, Clone)]
pub struct BareRoute {
    pub attrs: Arc<RouteAttrs>,
    pub last_modified: Moment,
    /// Both together are the source. As one field they would need more memory.
    path_id: u64,
    proto_name: ProtoName,
    pub flags: RouteFlags,
}

// There are many of them.
const _: () = assert!(size_of::<BareRoute>() == 32);

impl BareRoute {
    pub fn new(
        source: RouteSourceId,
        attrs: Arc<RouteAttrs>,
        flags: RouteFlags,
        last_modified: Moment,
    ) -> Self {
        Self {
            attrs,
            last_modified,
            path_id: source.path_id,
            proto_name: source.proto_name,
            flags,
        }
    }

    pub fn source(&self) -> RouteSourceId {
        RouteSourceId {
            proto_name: self.proto_name,
            path_id: self.path_id,
        }
    }

    pub fn is_valid(&self) -> bool {
        !self.flags.filtered
    }

    pub fn at(self, prefix: NetAddr) -> RouteEntry {
        RouteEntry {
            prefix,
            source: self.source(),
            attrs: self.attrs,
            flags: self.flags,
            last_modified: self.last_modified.into(),
        }
    }
}

impl From<RouteEntry> for BareRoute {
    fn from(route: RouteEntry) -> Self {
        let last_modified = route.last_modified.into();
        Self::new(route.source, route.attrs, route.flags, last_modified)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moments_are_exact() {
        let now = SystemTime::now();
        assert_eq!(SystemTime::from(Moment::from(now)), now);
        let before = UNIX_EPOCH - Duration::from_secs(1);
        assert_eq!(SystemTime::from(Moment::from(before)), UNIX_EPOCH);
    }
}
