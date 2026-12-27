//! The routes that a session with a neighbor has got from the table. The table only ticks them off,
//! in one bit for each neighbor.

use std::sync::Arc;

use iris_filter::{FilterAction, Memo, RouteFilter};
use iris_types::{BareRoute, NetAddr, PrefixMap};

use crate::intern::{AttrInterner, Recent};
use crate::mailbox::PathChange;
use crate::stored::{Stored, StoredRoute};
use crate::table::{ChannelConfig, best_valid_route};

/// Whether [`ChannelConfig::export_pre_filter`] lets the route pass.
fn may_pass(config: &ChannelConfig, recent: &mut Recent, route: &StoredRoute) -> bool {
    let Some(pre_filter) = &config.export_pre_filter else {
        return true;
    };
    let name = route.source().proto_name;
    match &recent.passed {
        Some((other, attrs, passes)) if *other == name && Arc::ptr_eq(attrs, &route.attrs) => {
            *passes
        }
        _ => {
            let passes = pre_filter(name, &route.attrs);
            recent.passed = Some((name, Arc::clone(&route.attrs), passes));
            passes
        }
    }
}

/// Which paths a session was told about
pub(crate) enum Ticks {
    /// This bit in [`Stored::told`], or in [`StoredRoute::told`] if the neighbor gets several paths
    Bit(u32),
    /// There are too many sessions for a bit each.
    Set(PrefixMap<(), u32>),
}

impl Ticks {
    /// The first bit that nobody uses, out of so many
    pub fn new(used: impl Iterator<Item = u32>, count: u32) -> Self {
        let used = used.fold(0u64, |used, bit| used | 1 << bit);
        match used.trailing_ones() {
            bit if bit < count => Self::Bit(bit),
            _ => Self::Set(PrefixMap::default()),
        }
    }

    fn get(&self, bits: u64, key: &(NetAddr, u32)) -> bool {
        match self {
            Self::Bit(bit) => bits & 1 << bit != 0,
            Self::Set(set) => set.contains_key(key),
        }
    }

    fn set(&mut self, bits: &mut u64, key: (NetAddr, u32), is_told: bool) {
        match (self, is_told) {
            (Self::Bit(bit), true) => *bits |= 1 << *bit,
            (Self::Bit(bit), false) => *bits &= !(1 << *bit),
            (Self::Set(set), true) => _ = set.insert(key, ()),
            (Self::Set(set), false) => _ = set.remove(&key),
        }
    }
}

/// A path that is no longer in the table
pub(crate) struct Gone {
    pub path: u16,
    pub told: u32,
}

/// What a session is to hear about a prefix
#[derive(Clone, Copy)]
pub(crate) enum Extent<'a> {
    /// All paths, and it has none yet.
    First,
    All,
    /// All paths for which this export filter had another outcome
    Unlike(&'a dyn RouteFilter),
    /// Only the paths that have changed
    Changed,
}

/// The part of a channel with [`crate::ExportMode::Session`] while there is a session
pub(crate) struct Session {
    pub ticks: Ticks,
    /// Whether the neighbor gets all paths or only the best one
    pub is_several: bool,
    /// Changes for the mailbox, which gets them all at once
    pub outbox: Vec<PathChange>,
}

impl Session {
    pub const BEST_BITS: u32 = u64::BITS;
    pub const SEVERAL_BITS: u32 = u32::BITS;

    /// Puts into the outbox what the session has to hear about the prefix.
    pub fn export(
        &mut self,
        prefix: NetAddr,
        stored: &mut Stored,
        gone: &[Gone],
        extent: Extent<'_>,
        (config, interner, recent): (&ChannelConfig, &AttrInterner, &mut Recent),
    ) {
        let mut news = |route: Option<&StoredRoute>| {
            let route = route.filter(|route| may_pass(config, recent, route));
            let outcome = |filter: &dyn RouteFilter, memo: &mut Memo| {
                let new = route?.bare();
                if filter.accepts_all() {
                    return Some(new);
                }
                let mut new = new.at(prefix);
                let action = filter.evaluate_next(&mut new, memo);
                (action == FilterAction::Accept).then(|| new.into())
            };
            let mut new = outcome(&*config.out_filter, &mut recent.memo);
            if let Extent::Unlike(old) = extent {
                let old = outcome(old, &mut Memo::default());
                if old.map(|old| old.attrs) == new.as_ref().map(|new| Arc::clone(&new.attrs)) {
                    return None;
                }
            }
            if let (Some(new), Some(route)) = (&mut new, route)
                && !Arc::ptr_eq(&new.attrs, &route.attrs)
            {
                let changed = std::mem::replace(&mut new.attrs, Arc::clone(&route.attrs));
                new.attrs = recent.intern(interner, changed);
            }
            Some(new)
        };
        if !self.is_several {
            if let Some(new) = news(best_valid_route(&stored.routes)) {
                self.tell((prefix, 0), &mut stored.told, extent, new);
            }
            return;
        }
        for Gone { path, told } in gone {
            self.tell(
                (prefix, (*path).into()),
                &mut u64::from(*told),
                extent,
                None,
            );
        }
        for route in stored.routes.iter_mut() {
            if (route.is_changed() || !matches!(extent, Extent::Changed))
                && let Some(new) = news(Some(&*route).filter(|route| route.is_valid()))
            {
                let mut bits = u64::from(route.told);
                self.tell((prefix, route.path.into()), &mut bits, extent, new);
                route.told = bits as u32;
            }
        }
    }

    fn tell(
        &mut self,
        key: (NetAddr, u32),
        bits: &mut u64,
        extent: Extent<'_>,
        new: Option<BareRoute>,
    ) {
        let is_first = matches!(extent, Extent::First);
        let was_told = !is_first && self.ticks.get(*bits, &key);
        let is_told = new.is_some();
        // The bit may be left over from another session.
        if was_told != is_told || is_first {
            self.ticks.set(bits, key, is_told);
        }
        if was_told || is_told {
            let (prefix, path) = key;
            self.outbox.push(PathChange {
                prefix,
                path,
                was_told,
                new,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_filter::FilterAction;

    use crate::mailbox::Export;
    use crate::table::{
        ChannelHandle, ExportMode, RouteChange, RoutingTableHandle, spawn_routing_table,
    };
    use iris_types::{AddrFamily, RouteAttrs, RouteDest, RouteEntry, RouteSource, RouteSourceId};

    /// Rejects or changes routes by their preference.
    struct Preference {
        rejected: u16,
        most: u16,
        is_constant: bool,
    }

    impl RouteFilter for Preference {
        fn name(&self) -> &str {
            "preference"
        }

        fn evaluate(&self, route: &mut RouteEntry) -> FilterAction {
            if route.attrs.preference == self.rejected {
                return FilterAction::Reject;
            }
            if route.attrs.preference > self.most {
                route.attrs_mut().preference = self.most;
            }
            FilterAction::Accept
        }

        fn is_constant(&self) -> bool {
            self.is_constant
        }
    }

    fn filter(rejected: u16, most: u16, is_constant: bool) -> Option<Arc<dyn RouteFilter>> {
        Some(Arc::new(Preference {
            rejected,
            most,
            is_constant,
        }))
    }

    struct Setup {
        table: RoutingTableHandle,
        sender: ChannelHandle,
    }

    impl Setup {
        async fn new() -> Self {
            let table = spawn_routing_table("t", AddrFamily::Ipv4, Arc::new(AttrInterner::new()));
            let sender = table
                .attach_channel(ChannelConfig::new("sender"))
                .await
                .unwrap();
            Self { table, sender }
        }

        async fn session(&self, name: &str) -> ChannelHandle {
            let config = ChannelConfig {
                export_mode: ExportMode::Session,
                out_filter: filter(13, 1000, true).unwrap(),
                ..ChannelConfig::new(name)
            };
            self.table.attach_channel(config).await.unwrap()
        }

        /// Changes like `(1, "a", 100)`: the network, the source of the route and its preference,
        /// or 0 to withdraw it
        async fn change(&self, changes: &[(u8, &str, u16)]) {
            let changes = changes.iter().map(|&(net, source, preference)| {
                let net: NetAddr = format!("192.0.{net}.0/24").parse().unwrap();
                let source = RouteSourceId::new(source, 0);
                if preference == 0 {
                    return RouteChange::Withdraw(net, source);
                }
                let attrs = RouteAttrs::new(preference, RouteSource::Static, RouteDest::Blackhole);
                RouteChange::Update(RouteEntry::new(net, source, Arc::new(attrs)))
            });
            self.sender.change(changes.collect()).await.unwrap();
        }
    }

    /// What waits for the session, like "begin", "1+100" or "1#2-" for the second path to a
    /// network, with an asterisk if the session knows it
    async fn heard(session: &ChannelHandle) -> String {
        session.sync().await.unwrap();
        let mut all = Vec::new();
        while let Some(export) = session.take_exports(100, 100) {
            match export {
                Export::Begin => all.push("begin".to_string()),
                Export::End(None) => all.push("end".to_string()),
                Export::End(Some(last)) => all.push(format!("until {last}")),
                Export::Changes(list) => all.extend(list.into_iter().map(|change| {
                    let net = change
                        .prefix
                        .to_string()
                        .split('.')
                        .nth(2)
                        .unwrap()
                        .to_string();
                    let path = if change.path == 0 {
                        String::new()
                    } else {
                        format!("#{}", change.path)
                    };
                    let known = if change.was_told { "*" } else { "" };
                    let new = change
                        .new
                        .map(|route| format!("+{}", route.attrs.preference));
                    net + &path + known + &new.unwrap_or("-".to_string())
                })),
            }
        }
        all.join(" ")
    }

    #[tokio::test]
    async fn a_session_hears_of_the_best_route() {
        let setup = Setup::new().await;
        let [first, second] = [setup.session("first").await, setup.session("second").await];
        setup.change(&[(1, "a", 100)]).await;
        assert_eq!(heard(&first).await, "");
        first.start_export(false, false).await.unwrap();
        assert_eq!(heard(&first).await, "begin 1+100 end");
        // Not the best one, then one that the filter rejects, and the end of that
        setup.change(&[(1, "b", 50)]).await;
        assert_eq!(heard(&first).await, "");
        setup.change(&[(1, "a", 0)]).await;
        assert_eq!(heard(&first).await, "1*+50");
        setup.change(&[(1, "b", 13)]).await;
        assert_eq!(heard(&first).await, "1*-");
        setup
            .change(&[(1, "b", 0), (2, "a", 100), (3, "a", 100)])
            .await;
        assert_eq!(heard(&first).await, "2+100 3+100");

        first.export_again(None, 1).await.unwrap();
        assert_eq!(heard(&first).await, "begin 2*+100 until 192.0.2.0/24");
        first
            .export_again("192.0.2.0/24".parse().ok(), 9)
            .await
            .unwrap();
        assert_eq!(heard(&first).await, "begin 3*+100 end");

        // Nothing without a session. The next one has another neighbor, which has no routes.
        setup.change(&[(2, "a", 200)]).await;
        first.stop_export().await.unwrap();
        setup.change(&[(3, "a", 0)]).await;
        assert_eq!(heard(&first).await, "");
        second.start_export(false, true).await.unwrap();
        assert_eq!(heard(&second).await, "begin 2+200 end");
        first.start_export(false, true).await.unwrap();
        assert_eq!(heard(&first).await, "begin 2+200 end");
        setup.change(&[(2, "a", 0)]).await;
        assert_eq!(
            (heard(&first).await, heard(&second).await),
            ("2*-".into(), "2*-".into())
        );
    }

    #[tokio::test]
    async fn a_session_hears_of_all_paths() {
        let setup = Setup::new().await;
        let session = setup.session("session").await;
        setup
            .change(&[(1, "a", 100), (1, "b", 200), (1, "c", 13)])
            .await;
        session.start_export(true, true).await.unwrap();
        assert_eq!(heard(&session).await, "begin 1#2+200 1#1+100 end");
        setup.change(&[(1, "a", 300)]).await;
        assert_eq!(heard(&session).await, "1#1*+300");
        // The numbers of others stay when a path goes.
        setup
            .change(&[(1, "b", 0), (1, "c", 50), (1, "a", 13), (1, "d", 70)])
            .await;
        assert_eq!(heard(&session).await, "1#2*- 1#3+50 1#1*- 1#4+70");
        session.export_again(None, usize::MAX).await.unwrap();
        assert_eq!(heard(&session).await, "begin 1#4*+70 1#3*+50 end");
        setup.sender.flush_routes().await.unwrap();
        while setup.table.stats().await.unwrap().prefix_count > 0 {}
        assert_eq!(heard(&session).await, "1#4*- 1#3*-");
    }

    #[tokio::test]
    async fn new_filters_only_tell_what_is_new() {
        for is_several in [false, true] {
            let id = if is_several { "#1" } else { "" };
            let setup = Setup::new().await;
            let session = setup.session("session").await;
            setup
                .change(&[(1, "a", 100), (2, "a", 200), (3, "a", 13)])
                .await;
            session.start_export(is_several, true).await.unwrap();
            assert_eq!(
                heard(&session).await,
                format!("begin 1{id}+100 2{id}+200 end")
            );
            let set = async |name: &str, import, export| {
                assert!(
                    setup
                        .table
                        .update_channel_filters(name, import, export)
                        .await
                        .unwrap()
                );
                heard(&session).await
            };
            assert_eq!(
                set("session", None, filter(13, 150, true)).await,
                format!("2{id}*+150")
            );
            assert_eq!(
                set("session", None, filter(13, 160, false)).await,
                format!("2{id}*+160")
            );
            // The last one may have had another opinion before.
            let all = format!("1{id}*- 2{id}*+160 3{id}+13");
            assert_eq!(set("session", None, filter(100, 160, true)).await, all);
            let less = format!("2{id}*+150 3{id}*-");
            assert_eq!(set("sender", filter(13, 150, true), None).await, less);
        }
    }

    /// More sessions than there are bits
    #[tokio::test]
    async fn many_sessions_hear_the_same() {
        for is_several in [false, true] {
            let id = if is_several { "#1" } else { "" };
            let setup = Setup::new().await;
            setup.change(&[(1, "a", 100), (2, "a", 100)]).await;
            let mut sessions = Vec::new();
            for i in 0..70 {
                let session = setup.session(&format!("session{i}")).await;
                session.start_export(is_several, true).await.unwrap();
                sessions.push(session);
            }
            setup
                .change(&[(1, "a", 200), (2, "a", 0), (3, "a", 13)])
                .await;
            for session in &sessions {
                let expected = format!("begin 1{id}+100 2{id}+100 end 1{id}*+200 2{id}*-");
                assert_eq!(heard(session).await, expected);
            }
        }
    }
}
