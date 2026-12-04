//! Iris Routing Information Base (RIB) engine.
//!
//! Analogous to BIRD's `nest/rt-table.c`, `nest/rt-attr.c`, and `filter/trie.c`.

pub mod best_path;
pub mod hostcache;
pub mod intern;
pub mod table;
pub mod trie;

pub use hostcache::{HostCache, HostEntry};
pub use intern::AttrInterner;
pub use table::{
    ChannelConfig, ChannelHandle, ChannelId, ChannelLimit, ExportMode, LimitAction, PrefixRoutes,
    RibError, RouteEvent, RoutingTableHandle, TableChangeEvent, TableStats, spawn_routing_table,
};
pub use trie::PrefixTrie;

#[cfg(test)]
mod tests {
    use super::*;
    use iris_filter::{FilterAction, FilterRule, RuleFilter};
    use iris_types::{
        AddrFamily, NetAddr, Nexthop, RouteAttrs, RouteDest, RouteEntry, RouteSource, RouteSourceId,
    };
    use std::net::IpAddr;
    use std::str::FromStr;
    use std::sync::Arc;

    #[tokio::test]
    async fn best_path_feed_flush_and_hostcache_lifecycle() {
        let interner = Arc::new(AttrInterner::new());
        let table = spawn_routing_table("master4", AddrFamily::Ipv4, Arc::clone(&interner));

        let direct_ch = table
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("direct4")
            })
            .await
            .unwrap();

        let static_ch = table
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("static4")
            })
            .await
            .unwrap();

        let bgp_ch = table
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("bgp1")
            })
            .await
            .unwrap();

        // Direct link route for recursive resolution test
        let link_pfx = NetAddr::from_str("192.0.2.0/24").unwrap();
        direct_ch
            .update(RouteEntry::new(
                link_pfx,
                RouteSourceId::new("direct4", 0),
                interner.intern(RouteAttrs::new(
                    240,
                    RouteSource::Direct,
                    RouteDest::Unicast(vec![Nexthop::dev("eth0")]),
                )),
            ))
            .await
            .unwrap();

        let pfx = NetAddr::from_str("10.10.0.0/16").unwrap();

        // Import lower-preference BGP route first
        let bgp_attrs = interner.intern(RouteAttrs::new(
            100,
            RouteSource::Bgp,
            RouteDest::Unicast(vec![Nexthop::via("192.0.2.1".parse().unwrap())]),
        ));
        bgp_ch
            .update(RouteEntry::new(pfx, RouteSourceId::new("bgp1", 0), bgp_attrs))
            .await
            .unwrap();

        // Import higher-preference Static route
        let static_attrs = interner.intern(RouteAttrs::new(
            200,
            RouteSource::Static,
            RouteDest::Blackhole,
        ));
        static_ch
            .update(RouteEntry::new(pfx, RouteSourceId::new("static4", 0), static_attrs))
            .await
            .unwrap();

        // Attach kernel exporter -> should receive FeedBegin, two routes, FeedEnd
        let mut kernel_ch = table
            .attach_channel(ChannelConfig::new("kernel4"))
            .await
            .unwrap();

        assert!(matches!(kernel_ch.recv_event().await, Some(RouteEvent::FeedBegin)));
        let mut fed = Vec::new();
        loop {
            match kernel_ch.recv_event().await {
                Some(RouteEvent::RouteChanged { prefix, new: Some(r), .. }) => fed.push((prefix, r)),
                Some(RouteEvent::FeedEnd) => break,
                other => panic!("unexpected feed event: {other:?}"),
            }
        }
        assert_eq!(fed.len(), 2);
        let pfx_fed = fed.iter().find(|(p, _)| *p == pfx).unwrap();
        assert_eq!(pfx_fed.1.source.proto_name, "static4");

        // Detach static channel -> automatic flush should fall back to BGP route
        static_ch.detach().await.unwrap();

        match kernel_ch.recv_event().await {
            Some(RouteEvent::RouteChanged { prefix, new: Some(r), old: Some(old) }) => {
                assert_eq!(prefix, pfx);
                assert_eq!(old.source.proto_name, "static4");
                assert_eq!(r.source.proto_name, "bgp1");
            }
            other => panic!("unexpected fallback event: {other:?}"),
        }

        // LPM lookup via PrefixTrie
        let hit = table
            .lookup_lpm(IpAddr::from_str("10.10.5.5").unwrap())
            .await
            .unwrap()
            .expect("should match 10.10.0.0/16");
        assert_eq!(hit.source.proto_name, "bgp1");

        // Recursive HostCache resolution for 10.10.5.5 -> 192.0.2.1 -> dev eth0
        let resolved = table
            .resolve_nexthop(IpAddr::from_str("10.10.5.5").unwrap())
            .await
            .unwrap();
        assert_eq!(
            resolved.dest,
            RouteDest::Unicast(vec![Nexthop::via_dev("192.0.2.1".parse().unwrap(), "eth0")])
        );

        // Subnet query (`show route in 10.0.0.0/8`)
        let in_ten = table
            .query_subnets(NetAddr::from_str("10.0.0.0/8").unwrap())
            .await
            .unwrap();
        assert_eq!(in_ten.len(), 1);
        assert_eq!(in_ten[0].prefix, pfx);

        table.shutdown().await;
    }

    #[tokio::test]
    async fn refresh_sweeps_stale_routes_and_filters_work() {
        let interner = Arc::new(AttrInterner::new());
        let table = spawn_routing_table("master4", AddrFamily::Ipv4, Arc::clone(&interner));

        let in_filter = RuleFilter::new(
            "drop_default",
            vec![FilterRule {
                match_prefix: Some(NetAddr::from_str("0.0.0.0/0").unwrap()),
                min_prefix_len: Some(0),
                max_prefix_len: Some(0),
                match_source: None,
                match_proto: None,
                set_preference: None,
                action: FilterAction::Reject,
            }],
            FilterAction::Accept,
        )
        .into_arc();

        let ch = table
            .attach_channel(ChannelConfig {
                in_filter,
                export_enabled: false,
                ..ChannelConfig::new("static4")
            })
            .await
            .unwrap();

        let attrs = interner.intern(RouteAttrs::new(200, RouteSource::Static, RouteDest::Blackhole));
        ch.update(RouteEntry::new(
            NetAddr::from_str("0.0.0.0/0").unwrap(),
            RouteSourceId::new("static4", 0),
            Arc::clone(&attrs),
        ))
        .await
        .unwrap();

        let p1 = NetAddr::from_str("198.51.100.0/24").unwrap();
        let p2 = NetAddr::from_str("203.0.113.0/24").unwrap();
        ch.update(RouteEntry::new(p1, RouteSourceId::new("static4", 0), Arc::clone(&attrs)))
            .await
            .unwrap();
        ch.update(RouteEntry::new(p2, RouteSourceId::new("static4", 0), Arc::clone(&attrs)))
            .await
            .unwrap();

        assert_eq!(table.stats().await.unwrap().prefix_count, 2);

        ch.begin_refresh().await.unwrap();
        ch.update(RouteEntry::new(p1, RouteSourceId::new("static4", 0), attrs))
            .await
            .unwrap();
        ch.end_refresh().await.unwrap();

        let routes = table.query_routes(None).await.unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].prefix, p1);

        table.shutdown().await;
    }
}
