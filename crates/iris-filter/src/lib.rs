//! Route policy & filtering engine.
//!
//! Analogous to BIRD's `filter/` subsystem. Evaluates routes entering or leaving
//! a routing table channel, supporting COW mutation of `RouteAttrs` before returning
//! `Accept` or `Reject`.

use std::sync::Arc;

use iris_types::{NetAddr, RouteEntry, RouteSource};
use serde::{Deserialize, Serialize};

pub mod dsl;
pub use dsl::{DslError, DslFilter, PrefixMatcher};

/// Outcome of running a filter on a route (analogous to BIRD's `F_ACCEPT` / `F_REJECT`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FilterAction {
    Accept,
    Reject,
}

/// Core filter trait evaluated on every route import/export.
pub trait RouteFilter: Send + Sync {
    fn name(&self) -> &str;
    fn evaluate(&self, route: &mut RouteEntry) -> FilterAction;
}

/// Always accepts routes without modification (analogous to BIRD's `FILTER_ACCEPT`).
#[derive(Debug, Default)]
pub struct AcceptAllFilter;

impl RouteFilter for AcceptAllFilter {
    fn name(&self) -> &str {
        "accept_all"
    }

    fn evaluate(&self, _route: &mut RouteEntry) -> FilterAction {
        FilterAction::Accept
    }
}

/// Always rejects routes (analogous to BIRD's `FILTER_REJECT`).
#[derive(Debug, Default)]
pub struct RejectAllFilter;

impl RouteFilter for RejectAllFilter {
    fn name(&self) -> &str {
        "reject_all"
    }

    fn evaluate(&self, _route: &mut RouteEntry) -> FilterAction {
        FilterAction::Reject
    }
}

/// Declarative match + mutate + action rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterRule {
    /// Matches if the route prefix is equal to or contained inside this prefix.
    pub match_prefix: Option<NetAddr>,
    /// Minimum prefix length (inclusive).
    pub min_prefix_len: Option<u8>,
    /// Maximum prefix length (inclusive).
    pub max_prefix_len: Option<u8>,
    /// Matches route source type (`static`, `bgp`, `kernel`, ...).
    pub match_source: Option<RouteSource>,
    /// Matches originating protocol instance name.
    pub match_proto: Option<String>,
    /// Optional COW mutation: override route preference.
    pub set_preference: Option<u16>,
    /// Terminal decision when rule matches.
    pub action: FilterAction,
}

impl FilterRule {
    pub fn matches(&self, route: &RouteEntry) -> bool {
        if let Some(ref net) = self.match_prefix {
            if !net.contains_net(&route.prefix) {
                return false;
            }
        }
        let plen = route.prefix.prefix_len();
        if let Some(min) = self.min_prefix_len {
            if plen < min {
                return false;
            }
        }
        if let Some(max) = self.max_prefix_len {
            if plen > max {
                return false;
            }
        }
        if let Some(src) = self.match_source {
            if route.attrs.source != src {
                return false;
            }
        }
        if let Some(ref proto) = self.match_proto {
            if route.source.proto_name != *proto {
                return false;
            }
        }
        true
    }
}

/// Ordered rule-chain filter (first matching rule wins; falls back to `default_action`).
#[derive(Debug, Clone)]
pub struct RuleFilter {
    name: String,
    rules: Vec<FilterRule>,
    default_action: FilterAction,
}

impl RuleFilter {
    pub fn new(
        name: impl Into<String>,
        rules: Vec<FilterRule>,
        default_action: FilterAction,
    ) -> Self {
        Self {
            name: name.into(),
            rules,
            default_action,
        }
    }

    pub fn into_arc(self) -> Arc<dyn RouteFilter> {
        Arc::new(self)
    }
}

impl RouteFilter for RuleFilter {
    fn name(&self) -> &str {
        &self.name
    }

    fn evaluate(&self, route: &mut RouteEntry) -> FilterAction {
        for rule in &self.rules {
            if rule.matches(route) {
                if let Some(pref) = rule.set_preference {
                    route.attrs_mut().preference = pref;
                }
                return rule.action;
            }
        }
        self.default_action
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_types::{RouteAttrs, RouteDest, RouteSourceId};
    use std::str::FromStr;

    #[test]
    fn rule_filter_matches_and_mutates_cow() {
        let shared_attrs = Arc::new(RouteAttrs::new(
            100,
            RouteSource::Static,
            RouteDest::Blackhole,
        ));
        let mut route = RouteEntry::new(
            NetAddr::from_str("10.1.2.0/24").unwrap(),
            RouteSourceId::new("static4", 0),
            Arc::clone(&shared_attrs),
        );

        let filter = RuleFilter::new(
            "prefer_rfc1918",
            vec![FilterRule {
                match_prefix: Some(NetAddr::from_str("10.0.0.0/8").unwrap()),
                min_prefix_len: Some(16),
                max_prefix_len: Some(24),
                match_source: Some(RouteSource::Static),
                match_proto: None,
                set_preference: Some(250),
                action: FilterAction::Accept,
            }],
            FilterAction::Reject,
        );

        assert_eq!(filter.evaluate(&mut route), FilterAction::Accept);
        assert_eq!(route.attrs.preference, 250);
        // Original shared Arc remains unmodified thanks to COW
        assert_eq!(shared_attrs.preference, 100);
    }
}
