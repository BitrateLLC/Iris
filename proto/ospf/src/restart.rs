//! Graceful restarts of this router itself (RFC 3623 2, RFC 5187 3).
//!
//! The old process announces the restart and leaves its LSAs behind. The new one makes none
//! before it has all adjacencies back that it had, so that nobody else notices.

use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use tracing::info;

use crate::AreaConfig;
use crate::db::Scope;
use crate::engine::{Engine, Interface, Output, Role, State};
use crate::lsa::{self, Kind, LinkTo, NetworkBody, NetworkId, ROUTER_VIRTUAL, RouterBody};
use crate::packet::Version;
use crate::spf::BACKBONE;

/// How long the neighbors are asked to wait
pub const GRACE_PERIOD: Duration = Duration::from_secs(120);

pub(crate) struct Restart {
    pub until: Instant,
    /// Without any neighbor by then, there is none.
    lonely_until: Instant,
    /// The adjacencies are back.
    rejoined: bool,
}

impl Restart {
    pub fn rejoined(&self) -> bool {
        self.rejoined
    }
}

impl Engine {
    /// Asks the neighbors to act as if nothing happened for a while.
    pub fn announce_restart(&mut self, now: Instant) -> Vec<Output> {
        self.now = now;
        self.leaving = true;
        let v2 = self.cfg.version == Version::V2;
        let interfaces = self.interfaces.values();
        let interfaces = interfaces.filter(|i| i.neighbors.values().any(|n| n.is_adjacent()));
        let ends: Vec<_> = interfaces.map(|i| (i.index, i.address)).collect();
        for (index, address) in ends {
            let id = if v2 {
                Ipv4Addr::new(3, 0, 0, 0)
            } else {
                index.into()
            };
            let key = self.key(Scope::Link(index), Kind::Grace, id);
            let address = match address {
                Some(IpAddr::V4(address)) if v2 => Some(address),
                _ => None,
            };
            let body = lsa::write_grace(GRACE_PERIOD.as_secs() as u32, address);
            self.make(key, 0, body);
        }
        self.take_output()
    }

    /// Sends that again to those who have not confirmed it; empty if there are none.
    pub fn repeat_restart(&mut self) -> Vec<Output> {
        let version = self.cfg.version;
        for interface in self.interfaces.values_mut() {
            let unacked = interface.neighbors.values().flat_map(|n| n.unacked.keys());
            let graces = unacked.filter(|(_, key)| Kind::of(version, key) == Kind::Grace);
            interface.to_flood = graces.copied().collect();
        }
        self.take_output()
    }

    /// Says that this process takes the place of another one that has announced its restart.
    pub fn begin_restart(&mut self, now: Instant) {
        let intervals = self.cfg.areas.iter().flat_map(|a| &a.interfaces);
        let longest = intervals.map(|i| i.dead_interval).max().unwrap_or(0);
        self.restart = Some(Restart {
            until: now + GRACE_PERIOD,
            lonely_until: now + Duration::from_secs(longest.into()).min(GRACE_PERIOD),
            rejoined: false,
        });
    }

    /// Whether the routes are complete again.
    pub fn has_rejoined(&self) -> bool {
        let is_calculated = !self.dirty && self.backoff.run_at().is_none();
        is_calculated && self.restart.as_ref().is_none_or(|r| r.rejoined)
    }

    /// Ends the restart soon: the rest of this process has its routes back.
    pub fn finish_restart_at(&mut self, at: Instant) {
        if let Some(restart) = &mut self.restart {
            restart.until = restart.until.min(at);
        }
    }

    pub(crate) fn check_restart(&mut self) {
        let Some(restart) = &self.restart else {
            return;
        };
        let end = if self.now >= restart.until {
            Some(match restart.rejoined {
                true => "done",
                false => "it took too long",
            })
        } else {
            match self.is_back(restart) {
                Err(why) => Some(why),
                Ok(back) => {
                    if back && !restart.rejoined {
                        info!("all OSPF neighbors from before the restart are back");
                        self.restart.as_mut().expect("checked above").rejoined = true;
                        self.dirty = true;
                    }
                    None
                }
            }
        };
        if let Some(why) = end {
            info!(reason = why, "end of the OSPF graceful restart");
            self.restart = None;
            self.dirty = true;
            let settled = self
                .interfaces
                .values()
                .filter(|i| i.has_dr() && !matches!(i.role, Role::Waiting(_)));
            for index in settled.map(|i| i.index).collect::<Vec<_>>() {
                self.elect(index);
            }
        }
    }

    /// Compares the neighbors with what this router said about them before the restart. The error
    /// is the reason why there is no point in going on.
    fn is_back(&self, restart: &Restart) -> Result<bool, &'static str> {
        if self.interfaces.values().all(|i| i.neighbors.is_empty()) {
            return Ok(self.now >= restart.lonely_until);
        }
        if self.is_exchanging() {
            return Ok(false);
        }
        let mut back = true;
        for area in &self.cfg.areas {
            back &= self.is_back_in(area)?;
        }
        Ok(back)
    }

    fn is_back_in(&self, area: &AreaConfig) -> Result<bool, &'static str> {
        let version = self.cfg.version;
        let scope = Scope::Area(area.id);
        let interfaces = || self.interfaces.values().filter(|i| i.area == area.id);
        let router_lsa = |router: Ipv4Addr| {
            let mut all = self.db.of_kind(scope, Kind::Router);
            RouterBody::read(version, all.find(|lsa| lsa.header.key.router == router)?)
        };
        let Some(old) = router_lsa(self.router) else {
            return Ok(interfaces().all(|i| i.neighbors.is_empty()));
        };
        // What this router said about the backbone may only come back over the virtual link.
        let mut backbone = self.db.of_kind(Scope::Area(BACKBONE), Kind::Router);
        if old.flags & ROUTER_VIRTUAL != 0
            && !backbone.any(|lsa| lsa.header.key.router == self.router)
        {
            return Ok(false);
        }
        let is_full = |i: &Interface, router: &Ipv4Addr| {
            i.neighbors
                .get(router)
                .is_some_and(|n| n.state == State::Full)
        };
        let mut back = true;
        for link in old.links {
            match link.to {
                LinkTo::Stub(_) => {}
                LinkTo::Router(router) | LinkTo::Virtual(router) => {
                    let links_here = |body: RouterBody| {
                        let mut links = body.links.iter();
                        links.any(|l| {
                            [LinkTo::Router(self.router), LinkTo::Virtual(self.router)]
                                .contains(&l.to)
                        })
                    };
                    if router_lsa(router).is_some_and(|body| !links_here(body)) {
                        return Err("a neighbor did not wait for this router");
                    }
                    back &= interfaces().any(|i| is_full(i, &router));
                }
                LinkTo::Network(network) => {
                    let networks = self.db.of_kind(scope, Kind::Network);
                    let mut same =
                        networks.filter(|l| NetworkId::of(version, &l.header.key) == network);
                    let Some(body) = same.next().and_then(|l| NetworkBody::read(version, l)) else {
                        back = false;
                        continue;
                    };
                    if !body.routers.contains(&self.router) {
                        return Err("a network no longer includes this router");
                    }
                    // The designated router needs all of the others, and those just that one.
                    let is_ours = |i: &&Interface| match (version, i.address) {
                        (Version::V2, Some(address)) => address == IpAddr::V4(network.id),
                        _ => network.router == self.router && link.own == i.index,
                    };
                    back &= match interfaces().find(is_ours) {
                        Some(i) => {
                            let mut others = body.routers.iter().filter(|r| **r != self.router);
                            others.all(|r| is_full(i, r))
                        }
                        None => interfaces().any(|i| {
                            i.neighbors.iter().any(|(router, n)| {
                                let is_dr = match version {
                                    Version::V2 => n.address == IpAddr::V4(network.id),
                                    _ => *router == network.router,
                                };
                                is_dr && n.state == State::Full
                            })
                        }),
                    };
                }
            }
        }
        Ok(back)
    }
}
