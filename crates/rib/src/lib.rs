//! Iris Routing Information Base (RIB) engine.

pub mod best_path;
pub mod hostcache;
pub mod intern;
mod mailbox;
mod memory;
mod session;
mod stored;
pub mod table;
pub mod trie;

pub use hostcache::{HostCache, HostEntry};
pub use intern::AttrInterner;
pub use mailbox::{Export, PathChange, Ready, RouteEvent};
pub use table::{
    ChannelConfig, ChannelFilters, ChannelHandle, ChannelId, ChannelLimit, ExportMode,
    ExportPreFilter, LimitAction, PrefixRoutes, RibError, RouteChange, RouteWalk,
    RoutingTableHandle, TableChangeEvent, TableStats, Tunnel, spawn_routing_table,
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
    async fn source_specific_routes_only_reach_channels_that_want_them() {
        let interner = Arc::new(AttrInterner::new());
        let table = spawn_routing_table("main6", AddrFamily::Ipv6, Arc::clone(&interner));
        let from = table.attach_channel(ChannelConfig {
            export_enabled: false,
            ..ChannelConfig::new("from")
        });
        let from = from.await.unwrap();
        let source = RouteSourceId::new("from", 0);
        let attrs = RouteAttrs::new(200, RouteSource::Static, RouteDest::Blackhole);
        let attrs = interner.intern(attrs);
        let nets = ["2001:db8::/32", "2001:db8::/32 from 2001:db8:1::/48"];
        let nets = nets.map(|n| NetAddr::from_str(n).unwrap());
        for net in nets {
            let route = RouteEntry::new(net, source, attrs.clone());
            from.update(route).await.unwrap();
        }
        for (source_specific, expected) in [(false, &nets[..1]), (true, &nets[..])] {
            let to = table.attach_channel(ChannelConfig {
                source_specific,
                ..ChannelConfig::new("to")
            });
            let mut to = to.await.unwrap();
            let mut got = Vec::new();
            loop {
                match to.recv_event().await.unwrap() {
                    RouteEvent::RouteChanged { prefix, .. } => got.push(prefix),
                    RouteEvent::FeedEnd => break,
                    _ => {}
                }
            }
            assert_eq!(got, expected);
        }
        assert_eq!(table.query_routes(Some(nets[0])).await.unwrap().len(), 1);
        from.withdraw(nets[1], source).await.unwrap();
        let left = table.query_routes(None).await.unwrap();
        assert!(left.len() == 1 && left[0].prefix == nets[0]);
    }

    #[tokio::test]
    async fn best_path_feed_flush_and_hostcache_lifecycle() {
        let interner = Arc::new(AttrInterner::new());
        let table = spawn_routing_table("main4", AddrFamily::Ipv4, Arc::clone(&interner));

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
                    RouteDest::Unicast(vec![Nexthop::dev("eth0")].into()),
                )),
            ))
            .await
            .unwrap();

        let pfx = NetAddr::from_str("10.10.0.0/16").unwrap();

        // Import lower-preference BGP route first
        let bgp_attrs = interner.intern(RouteAttrs::new(
            100,
            RouteSource::Bgp,
            RouteDest::Unicast(vec![Nexthop::via("192.0.2.1".parse().unwrap())].into()),
        ));
        bgp_ch
            .update(RouteEntry::new(
                pfx,
                RouteSourceId::new("bgp1", 0),
                bgp_attrs,
            ))
            .await
            .unwrap();

        // Import higher-preference Static route
        let static_attrs = interner.intern(RouteAttrs::new(
            200,
            RouteSource::Static,
            RouteDest::Blackhole,
        ));
        static_ch
            .update(RouteEntry::new(
                pfx,
                RouteSourceId::new("static4", 0),
                static_attrs,
            ))
            .await
            .unwrap();

        // Attach kernel exporter -> should receive FeedBegin, two routes, FeedEnd
        let mut kernel_ch = table
            .attach_channel(ChannelConfig::new("kernel4"))
            .await
            .unwrap();

        assert!(matches!(
            kernel_ch.recv_event().await,
            Some(RouteEvent::FeedBegin)
        ));
        let mut fed = Vec::new();
        loop {
            match kernel_ch.recv_event().await {
                Some(RouteEvent::RouteChanged {
                    prefix,
                    new: Some(r),
                    ..
                }) => fed.push((prefix, r)),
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
            Some(RouteEvent::RouteChanged {
                prefix,
                new: Some(r),
                old: Some(old),
            }) => {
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

        // RIB-3: Recursive HostCache MUST NOT resolve through a BGP route!
        let bgp_resolved = table
            .resolve_nexthop(IpAddr::from_str("10.10.5.5").unwrap())
            .await
            .unwrap();
        assert_eq!(bgp_resolved.dest, RouteDest::Unreachable);

        // Recursive HostCache resolution through an IGP (OSPF) route -> 192.0.2.1 -> dev eth0
        let ospf_ch = table
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("ospf4")
            })
            .await
            .unwrap();
        ospf_ch
            .update(RouteEntry::new(
                NetAddr::from_str("10.20.0.0/16").unwrap(),
                RouteSourceId::new("ospf4", 0),
                interner.intern(RouteAttrs::new(
                    150,
                    RouteSource::Ospf,
                    RouteDest::Unicast(vec![Nexthop::via("192.0.2.1".parse().unwrap())].into()),
                )),
            ))
            .await
            .unwrap();
        let resolved = table
            .resolve_nexthop(IpAddr::from_str("10.20.5.5").unwrap())
            .await
            .unwrap();
        assert_eq!(
            resolved.dest,
            RouteDest::Unicast(vec![Nexthop::via_dev("192.0.2.1".parse().unwrap(), "eth0")].into())
        );

        // RIB-2: Family mismatch (IPv6 target in IPv4 table) MUST return Unreachable
        let v6_in_v4 = table
            .resolve_nexthop(IpAddr::from_str("2001:db8::1").unwrap())
            .await
            .unwrap();
        assert_eq!(v6_in_v4.dest, RouteDest::Unreachable);
        ospf_ch.detach().await.unwrap();

        // Subnet query (`show route in 10.0.0.0/8`).
        // REV-41: The detach flush runs incrementally; wait until the OSPF route is gone.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        let in_ten = loop {
            let res = table
                .query_subnets(NetAddr::from_str("10.0.0.0/8").unwrap())
                .await
                .unwrap();
            if res.len() == 1 || tokio::time::Instant::now() >= deadline {
                break res;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        };
        assert_eq!(in_ten.len(), 1);
        assert_eq!(in_ten[0].prefix, pfx);

        table.shutdown().await;
    }

    #[tokio::test]
    async fn refresh_sweeps_stale_routes_and_filters_work() {
        let interner = Arc::new(AttrInterner::new());
        let table = spawn_routing_table("main4", AddrFamily::Ipv4, Arc::clone(&interner));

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

        let attrs = interner.intern(RouteAttrs::new(
            200,
            RouteSource::Static,
            RouteDest::Blackhole,
        ));
        ch.update(RouteEntry::new(
            NetAddr::from_str("0.0.0.0/0").unwrap(),
            RouteSourceId::new("static4", 0),
            Arc::clone(&attrs),
        ))
        .await
        .unwrap();

        let p1 = NetAddr::from_str("198.51.100.0/24").unwrap();
        let p2 = NetAddr::from_str("203.0.113.0/24").unwrap();
        ch.update(RouteEntry::new(
            p1,
            RouteSourceId::new("static4", 0),
            Arc::clone(&attrs),
        ))
        .await
        .unwrap();
        ch.update(RouteEntry::new(
            p2,
            RouteSourceId::new("static4", 0),
            Arc::clone(&attrs),
        ))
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

    #[tokio::test]
    async fn the_best_route_stays_first_during_a_refresh() {
        let interner = Arc::new(AttrInterner::new());
        let table = spawn_routing_table("main4", AddrFamily::Ipv4, Arc::clone(&interner));
        let prefix = NetAddr::from_str("198.51.100.0/24").unwrap();
        let mut channels = Vec::new();
        let route = |name: &str, preference| {
            let attrs = RouteAttrs::new(preference, RouteSource::Static, RouteDest::Blackhole);
            RouteEntry::new(prefix, RouteSourceId::new(name, 0), interner.intern(attrs))
        };
        for (name, preference) in [("good", 200), ("bad", 100)] {
            let channel = table.attach_channel(ChannelConfig::new(name));
            let channel = channel.await.unwrap();
            channel.update(route(name, preference)).await.unwrap();
            channels.push(channel);
        }
        let first = async || {
            let routes = table.query_routes(None).await.unwrap();
            routes[0].routes[0].source.proto_name.to_string()
        };
        channels[0].begin_refresh().await.unwrap();
        for preference in [90, 100] {
            channels[1].update(route("bad", preference)).await.unwrap();
            assert_eq!(first().await, "good");
        }
        channels[0].update(route("good", 200)).await.unwrap();
        channels[0].end_refresh().await.unwrap();
        assert_eq!(first().await, "good");
        table.shutdown().await;
    }

    /// With several threads, tables run in one of their own.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn tables_can_run_the_deepest_filters() {
        let depth = 95;
        let body = format!(
            "{}return f(){};{}",
            "if true then { ".repeat(depth),
            " + 1".repeat(depth),
            " }".repeat(depth)
        );
        let script = format!("function f() {{ {body} }} f(); accept;");
        let compile =
            move || iris_filter::DslFilter::compile("deep", &script, FilterAction::Accept, None);
        // The thread of a test is too small for that without optimizations.
        let thread = std::thread::Builder::new().stack_size(iris_filter::dsl::STACK_SIZE);
        let filter = thread.spawn(compile).unwrap().join().unwrap();
        let interner = Arc::new(AttrInterner::new());
        let table = spawn_routing_table("main4", AddrFamily::Ipv4, Arc::clone(&interner));
        let config = ChannelConfig {
            in_filter: Arc::new(filter.unwrap()),
            ..ChannelConfig::new("x")
        };
        let channel = table.attach_channel(config).await.unwrap();
        let attrs = RouteAttrs::new(100, RouteSource::Static, RouteDest::Blackhole);
        let prefix = "192.0.2.0/24".parse().unwrap();
        let route = RouteEntry::new(prefix, RouteSourceId::new("x", 0), interner.intern(attrs));
        channel.update(route).await.unwrap();
        // It gave up at the limit for calls, but it is still there.
        table.query_routes(None).await.unwrap();
        table.shutdown().await;
    }

    #[tokio::test]
    async fn loopback_and_multicast_are_not_learned() {
        let interner = Arc::new(AttrInterner::new());
        let table = spawn_routing_table("main4", AddrFamily::Ipv4, Arc::clone(&interner));
        let channel = table.attach_channel(ChannelConfig::new("x")).await.unwrap();
        use RouteSource::{Babel, Bgp, Isis, Nhrp, Ospf, Rift, Rip, Static};
        for source in [Babel, Bgp, Isis, Nhrp, Ospf, Rift, Rip, Static] {
            let attrs = interner.intern(RouteAttrs::new(100, source, RouteDest::Blackhole));
            for prefix in ["127.0.0.0/8", "224.0.0.0/4", "192.0.2.0/24"] {
                let (prefix, id) = (prefix.parse().unwrap(), RouteSourceId::new("x", 0));
                let route = RouteEntry::new(prefix, id, Arc::clone(&attrs));
                channel.update(route).await.unwrap();
            }
            let count = table.query_routes(None).await.unwrap().len();
            assert_eq!(count, if source == Static { 3 } else { 1 }, "{source}");
        }
        table.shutdown().await;
    }

    #[tokio::test]
    async fn lpm_skips_filtered_only_more_specific_and_family_mismatch_safe() {
        let interner = Arc::new(AttrInterner::new());
        let table = spawn_routing_table("main4", AddrFamily::Ipv4, Arc::clone(&interner));

        // Cover route 10.0.0.0/8 (valid)
        let cover_ch = table
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("cover")
            })
            .await
            .unwrap();
        let cover_pfx = NetAddr::from_str("10.0.0.0/8").unwrap();
        cover_ch
            .update(RouteEntry::new(
                cover_pfx,
                RouteSourceId::new("cover", 0),
                interner.intern(RouteAttrs::new(
                    100,
                    RouteSource::Static,
                    RouteDest::Blackhole,
                )),
            ))
            .await
            .unwrap();

        // More-specific 10.1.0.0/16 rejected by filter with keep_filtered = true
        let filt_ch = table
            .attach_channel(ChannelConfig {
                in_filter: Arc::new(iris_filter::RejectAllFilter),
                keep_filtered: true,
                export_enabled: false,
                ..ChannelConfig::new("filtered_src")
            })
            .await
            .unwrap();
        filt_ch
            .update(RouteEntry::new(
                NetAddr::from_str("10.1.0.0/16").unwrap(),
                RouteSourceId::new("filtered_src", 0),
                interner.intern(RouteAttrs::new(200, RouteSource::Bgp, RouteDest::Blackhole)),
            ))
            .await
            .unwrap();

        // LPM for 10.1.2.3 must fall back to 10.0.0.0/8 instead of returning None!
        let hit = table
            .lookup_lpm("10.1.2.3".parse().unwrap())
            .await
            .unwrap()
            .expect("must fall back over filtered-only /16");
        assert_eq!(hit.prefix, cover_pfx);

        // Querying an IPv6 prefix on an IPv4 table must safely return empty
        let wrong_family = table
            .query_routes(Some(NetAddr::from_str("2001:db8::/32").unwrap()))
            .await
            .unwrap();
        assert!(wrong_family.is_empty());

        table.shutdown().await;
    }

    #[tokio::test]
    async fn hitless_channel_filter_reload_updates_exports_and_imports_in_place() {
        let interner = Arc::new(AttrInterner::new());
        let table = spawn_routing_table("main4", AddrFamily::Ipv4, Arc::clone(&interner));

        let in_ch = table
            .attach_channel(ChannelConfig {
                keep_filtered: true,
                export_enabled: false,
                ..ChannelConfig::new("bgp1")
            })
            .await
            .unwrap();
        let mut out_ch = table
            .attach_channel(ChannelConfig {
                out_filter: Arc::new(iris_filter::RejectAllFilter),
                ..ChannelConfig::new("bgp_out")
            })
            .await
            .unwrap();

        // Drain initial empty feed
        assert!(matches!(
            out_ch.recv_event().await,
            Some(RouteEvent::FeedBegin)
        ));
        assert!(matches!(
            out_ch.recv_event().await,
            Some(RouteEvent::FeedEnd)
        ));

        let pfx = NetAddr::from_str("198.51.100.0/24").unwrap();
        in_ch
            .update(RouteEntry::new(
                pfx,
                RouteSourceId::new("bgp1", 0),
                interner.intern(RouteAttrs::new(100, RouteSource::Bgp, RouteDest::Blackhole)),
            ))
            .await
            .unwrap();

        // Swap out_filter from RejectAll -> AcceptAll hitlessly -> route immediately exported!
        assert!(
            table
                .update_channel_filters(
                    "bgp_out",
                    None,
                    Some(Arc::new(iris_filter::AcceptAllFilter))
                )
                .await
                .unwrap()
        );
        match out_ch.recv_event().await {
            Some(RouteEvent::RouteChanged {
                prefix,
                new: Some(r),
                ..
            }) => {
                assert_eq!(prefix, pfx);
                assert_eq!(r.source.proto_name, "bgp1");
            }
            other => panic!("expected hitless export after out_filter swap, got {other:?}"),
        }

        // Swap in_filter on bgp1 to RejectAll -> route marked filtered & withdrawn from bgp_out!
        assert!(
            table
                .update_channel_filters("bgp1", Some(Arc::new(iris_filter::RejectAllFilter)), None)
                .await
                .unwrap()
        );
        match out_ch.recv_event().await {
            Some(RouteEvent::RouteChanged {
                prefix, new: None, ..
            }) => assert_eq!(prefix, pfx),
            other => panic!("expected hitless withdrawal after in_filter reject, got {other:?}"),
        }

        // Swap in_filter back to AcceptAll -> kept filtered route immediately reinstated!
        assert!(
            table
                .update_channel_filters("bgp1", Some(Arc::new(iris_filter::AcceptAllFilter)), None)
                .await
                .unwrap()
        );
        match out_ch.recv_event().await {
            Some(RouteEvent::RouteChanged {
                prefix,
                new: Some(_),
                ..
            }) => assert_eq!(prefix, pfx),
            other => panic!("expected hitless reinstatement, got {other:?}"),
        }

        table.shutdown().await;
    }

    #[tokio::test]
    async fn rib_handles_10k_prefixes_interning_lpm_and_clean_flush() {
        let interner = Arc::new(AttrInterner::new());
        let table = spawn_routing_table("main4", AddrFamily::Ipv4, Arc::clone(&interner));
        let ch = table
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("bgp_full")
            })
            .await
            .unwrap();

        let shared_attrs = interner.intern(RouteAttrs::new(
            100,
            RouteSource::Bgp,
            RouteDest::Unicast(vec![Nexthop::via("192.0.2.1".parse().unwrap())].into()),
        ));

        // Insert 10,000 unique /24 prefixes sharing 1 interned RouteAttrs allocation
        for i in 0..10_000u32 {
            let b1 = 10 + ((i >> 16) & 0xFF) as u8;
            let b2 = ((i >> 8) & 0xFF) as u8;
            let b3 = (i & 0xFF) as u8;
            let net = NetAddr::V4(
                ipnet::Ipv4Net::new(std::net::Ipv4Addr::new(b1, b2, b3, 0), 24).unwrap(),
            );
            ch.update(RouteEntry::new(
                net,
                RouteSourceId::new("bgp_full", 0),
                Arc::clone(&shared_attrs),
            ))
            .await
            .unwrap();
        }

        let stats = table.stats().await.unwrap();
        assert_eq!(stats.prefix_count, 10_000);
        assert_eq!(stats.route_count, 10_000);
        assert_eq!(
            stats.interned_attrs, 1,
            "all 10,000 routes must share a single interned RouteAttrs allocation"
        );

        let hit = table
            .lookup_lpm("10.39.15.42".parse().unwrap())
            .await
            .unwrap()
            .expect("LPM must hit /24 in 10k trie");
        assert_eq!(hit.prefix, NetAddr::from_str("10.39.15.0/24").unwrap());

        ch.detach().await.unwrap();
        // REV-41: The flush runs incrementally in the table actor; wait for it to finish.
        let after = wait_for_prefix_count(&table, 0).await;
        assert_eq!(after.prefix_count, 0);
        assert_eq!(after.route_count, 0);

        table.shutdown().await;
    }

    /// Polls table stats until `prefix_count == want` (or panics after 10 s).
    async fn wait_for_prefix_count(table: &RoutingTableHandle, want: usize) -> TableStats {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let stats = table.stats().await.unwrap();
            if stats.prefix_count == want {
                return stats;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for prefix_count {want}, still {}",
                stats.prefix_count
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    #[tokio::test]
    async fn rev41_channel_flush_is_incremental_and_keeps_reimported_routes() {
        let interner = Arc::new(AttrInterner::new());
        let table = spawn_routing_table("main4", AddrFamily::Ipv4, Arc::clone(&interner));
        let bgp = table
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("bgp_flap")
            })
            .await
            .unwrap();
        let other = table
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("static_keep")
            })
            .await
            .unwrap();

        let attrs = |pref: u16, gw: &str| {
            interner.intern(RouteAttrs::new(
                pref,
                RouteSource::Bgp,
                RouteDest::Unicast(vec![Nexthop::via(gw.parse().unwrap())].into()),
            ))
        };
        let pfx = |i: u32| {
            NetAddr::V4(
                ipnet::Ipv4Net::new(
                    std::net::Ipv4Addr::new(10, ((i >> 8) & 0xFF) as u8, (i & 0xFF) as u8, 0),
                    24,
                )
                .unwrap(),
            )
        };

        // 20,000 prefixes from the BGP channel (~20 flush chunks) + 1 unrelated route.
        let total = 20_000u32;
        let old_attrs = attrs(100, "192.0.2.1");
        for i in 0..total {
            bgp.update(RouteEntry::new(
                pfx(i),
                RouteSourceId::new("bgp_flap", 0),
                Arc::clone(&old_attrs),
            ))
            .await
            .unwrap();
        }
        let keep = NetAddr::from_str("172.16.0.0/16").unwrap();
        other
            .update(RouteEntry::new(
                keep,
                RouteSourceId::new("static_keep", 0),
                attrs(200, "192.0.2.9"),
            ))
            .await
            .unwrap();
        assert_eq!(
            table.stats().await.unwrap().prefix_count,
            total as usize + 1
        );

        // Session down -> flush. The next command must be served before the flush is done.
        bgp.flush_routes().await.unwrap();
        let during = table.stats().await.unwrap();
        assert!(
            during.prefix_count > 1,
            "REV-41: a query right after a large flush must not wait for the whole flush"
        );

        // Quick reconnect: the same source re-imports two prefixes, one of which the flush
        // has not reached yet (the scan visits pfx(0) first, pfx(total - 1) last).
        let new_attrs = attrs(150, "192.0.2.2");
        for i in [0, total - 1] {
            bgp.update(RouteEntry::new(
                pfx(i),
                RouteSourceId::new("bgp_flap", 0),
                Arc::clone(&new_attrs),
            ))
            .await
            .unwrap();
        }

        let after = wait_for_prefix_count(&table, 3).await;
        assert_eq!(after.route_count, 3);
        for i in [0, total - 1] {
            let routes = table.query_routes(Some(pfx(i))).await.unwrap();
            assert_eq!(
                routes.len(),
                1,
                "REV-41: re-imported prefix {i} must survive the flush"
            );
            assert_eq!(routes[0].routes.len(), 1);
            assert_eq!(
                routes[0].routes[0].attrs.preference, 150,
                "REV-41: prefix {i} must keep the re-imported route, not the flushed one"
            );
        }
        assert_eq!(table.query_routes(Some(keep)).await.unwrap().len(), 1);

        // A detach is flushed the same way and ends with only the unrelated route left.
        bgp.detach().await.unwrap();
        let after_detach = wait_for_prefix_count(&table, 1).await;
        assert_eq!(after_detach.route_count, 1);

        table.shutdown().await;
    }

    #[tokio::test]
    async fn rev4_direct_ebgp_resolves_nexthop_and_rev17_p2p_peer_not_treated_as_local() {
        let interner = Arc::new(AttrInterner::new());
        let table = spawn_routing_table("main4", AddrFamily::Ipv4, Arc::clone(&interner));
        let mut changes = table.subscribe_changes();

        let ch = table
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("ebgp_lo")
            })
            .await
            .unwrap();

        // REV-4: Direct eBGP route to remote loopback (igp_metric = None, BgpIsEbgp = true)
        let mut ebgp_attrs = RouteAttrs::new(
            100,
            RouteSource::Bgp,
            RouteDest::Unicast(vec![Nexthop::via("10.0.0.2".parse().unwrap())].into()),
        );
        ebgp_attrs.ext_attrs.insert(
            iris_types::ExtAttrKey::BgpIsEbgp,
            iris_types::ExtAttrValue::Bool(true),
        );
        ch.update(RouteEntry::new(
            NetAddr::from_str("192.0.2.2/32").unwrap(),
            RouteSourceId::new("ebgp_lo", 0),
            interner.intern(ebgp_attrs),
        ))
        .await
        .unwrap();
        let _ = changes.recv().await;

        let resolved = table
            .resolve_nexthop("192.0.2.2".parse().unwrap())
            .await
            .unwrap();
        assert!(
            matches!(resolved.dest, RouteDest::Unicast(ref nhs) if nhs[0].gateway == Some("10.0.0.2".parse().unwrap())),
            "REV-4: non-recursive direct eBGP route must resolve multihop BGP loopback nexthop"
        );

        // Updating that direct eBGP route must report hostcache_invalidated = true so BGP runs NHU
        ch.withdraw(
            NetAddr::from_str("192.0.2.2/32").unwrap(),
            RouteSourceId::new("ebgp_lo", 0),
        )
        .await
        .unwrap();
        let ev = changes.recv().await.unwrap();
        assert!(ev.hostcache_invalidated);

        // Recursive iBGP route (BgpIsEbgp = false) must still be rejected as recursive resolver
        let mut ibgp_attrs = RouteAttrs::new(
            100,
            RouteSource::Bgp,
            RouteDest::Unicast(vec![Nexthop::via("10.0.0.2".parse().unwrap())].into()),
        );
        ibgp_attrs.ext_attrs.insert(
            iris_types::ExtAttrKey::BgpIsEbgp,
            iris_types::ExtAttrValue::Bool(false),
        );
        ch.update(RouteEntry::new(
            NetAddr::from_str("192.0.2.3/32").unwrap(),
            RouteSourceId::new("ibgp1", 0),
            interner.intern(ibgp_attrs),
        ))
        .await
        .unwrap();
        let blocked = table
            .resolve_nexthop("192.0.2.3".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(blocked.dest, RouteDest::Unreachable);

        // A labeled one is a tunnel, which is only for what goes into tunnels.
        let mut labeled = Nexthop::via("10.0.0.2".parse().unwrap());
        labeled.labels = vec![100];
        labeled.interface = Some("eth0".into());
        let mut attrs = RouteAttrs::new(
            100,
            RouteSource::Bgp,
            RouteDest::Unicast(vec![labeled].into()),
        );
        attrs.igp_metric = Some(0);
        attrs.ext_attrs.insert(
            iris_types::ExtAttrKey::BgpLabel,
            iris_types::ExtAttrValue::U32(100),
        );
        ch.update(RouteEntry::new(
            NetAddr::from_str("192.0.2.4/32").unwrap(),
            RouteSourceId::new("ibgp2", 0),
            interner.intern(attrs),
        ))
        .await
        .unwrap();
        let target = "192.0.2.4".parse().unwrap();
        let host = table.resolve_nexthop(target).await.unwrap();
        assert_eq!(host.dest, RouteDest::Unreachable);
        let host = table.resolve_tunnel(target).await.unwrap();
        assert!(
            matches!(&host.dest, RouteDest::Unicast(hops) if hops[0].labels == [100] && hops[0].gateway == Some("10.0.0.2".parse().unwrap())),
            "{host:?}"
        );

        // REV-17: P2P peer /32 direct route (no attrs.from) must resolve as valid nexthop
        let p2p_attrs = RouteAttrs::new(
            240,
            RouteSource::Direct,
            RouteDest::Unicast(vec![Nexthop::dev("wg0")].into()),
        );
        ch.update(RouteEntry::new(
            NetAddr::from_str("10.255.0.2/32").unwrap(),
            RouteSourceId::new("direct1", 0),
            interner.intern(p2p_attrs),
        ))
        .await
        .unwrap();
        let p2p_host = table
            .resolve_nexthop("10.255.0.2".parse().unwrap())
            .await
            .unwrap();
        assert!(
            matches!(p2p_host.dest, RouteDest::Unicast(ref nhs) if nhs[0].gateway == Some("10.255.0.2".parse().unwrap())),
            "REV-17: P2P peer /32 must resolve as reachable unicast nexthop, not local IP"
        );

        table.shutdown().await;
    }
}
