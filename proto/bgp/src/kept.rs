//! How long the routes of a neighbor stay after its session is lost (RFC 4724, RFC 9494), for the
//! families that are not in a routing table.

use std::sync::Arc;
use std::time::Duration;

use iris_types::{ExtAttrKey, ExtAttrValue, RouteEntry};
use tokio::time::Instant;

use crate::packet::{COMM_LLGR_STALE, COMM_NO_LLGR};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Stay {
    pub until: Instant,
    /// For how much longer they are a last resort
    pub then: Option<Duration>,
    /// They already are.
    pub is_long_lived: bool,
}

impl Stay {
    /// What comes next, once the time is over. `None`: the routes have to go.
    pub fn next(self) -> Option<Self> {
        Some(Self {
            until: Instant::now() + self.then?,
            then: None,
            is_long_lived: true,
        })
    }

    /// While the neighbor sends its routes again
    pub fn while_syncing(self, limit: Instant) -> Self {
        let until = match self.is_long_lived {
            true => self.until.min(limit),
            false => limit,
        };
        Self { until, ..self }
    }
}

/// A route as one of last resort, or `None` if it does not want that.
pub(crate) fn last_resort(route: &RouteEntry) -> Option<RouteEntry> {
    let mut attrs = (*route.attrs).clone();
    let list = attrs
        .ext_attrs
        .get_or_insert_with(ExtAttrKey::BgpCommunity, || {
            ExtAttrValue::Communities(Vec::new())
        });
    if let ExtAttrValue::Communities(list) = list {
        if list.contains(&COMM_NO_LLGR) {
            return None;
        }
        if !list.contains(&COMM_LLGR_STALE) {
            list.push(COMM_LLGR_STALE);
        }
    }
    Some(RouteEntry {
        attrs: Arc::new(attrs),
        ..route.clone()
    })
}
