//! RIB scale benchmark: measures PrefixTrie insert, AttrInterner deduplication, and LPM lookup throughput.
//!
//! Run on Linux with:
//! `cargo run --release --package iris-rib --example bench_rib`

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Instant;

use ipnet::Ipv4Net;
use iris_rib::{AttrInterner, ChannelConfig, PrefixTrie, spawn_routing_table};
use iris_types::{
    AddrFamily, AsPathSegment, ExtAttrKey, ExtAttrValue, NetAddr, Nexthop, RouteAttrs, RouteDest,
    RouteEntry, RouteSource, RouteSourceId,
};

#[tokio::main]
async fn main() {
    let route_count: u32 = 100_000;
    let distinct_attr_groups: u32 = 256;

    // 1. Direct PrefixTrie micro-benchmark
    let mut trie = PrefixTrie::new();
    let interner = Arc::new(AttrInterner::new());

    let t0 = Instant::now();
    for i in 0..route_count {
        let a = 10 + ((i >> 16) & 0x7F) as u8;
        let b = ((i >> 8) & 0xFF) as u8;
        let c = (i & 0xFF) as u8;
        let pfx = NetAddr::V4(Ipv4Net::new(Ipv4Addr::new(a, b, c, 0), 24).unwrap());

        let mut raw = RouteAttrs::new(
            100,
            RouteSource::Bgp,
            RouteDest::Unicast(
                vec![Nexthop::via(IpAddr::V4(Ipv4Addr::new(
                    192,
                    0,
                    2,
                    (i % distinct_attr_groups) as u8,
                )))]
                .into(),
            ),
        );
        raw.ext_attrs.insert(
            ExtAttrKey::BgpAsPath,
            ExtAttrValue::AsPath(vec![AsPathSegment::AsSequence(vec![
                65001,
                65000 + (i % distinct_attr_groups),
            ])]),
        );
        let shared = interner.intern(raw);
        trie.insert(
            pfx,
            RouteEntry::new(pfx, RouteSourceId::new("bgp1", 0), shared),
        );
    }
    let insert_elapsed = t0.elapsed();

    let t1 = Instant::now();
    let mut hits = 0usize;
    for i in 0..route_count {
        let a = 10 + ((i >> 16) & 0x7F) as u8;
        let b = ((i >> 8) & 0xFF) as u8;
        let c = (i & 0xFF) as u8;
        if trie
            .longest_prefix_match(IpAddr::V4(Ipv4Addr::new(a, b, c, 42)))
            .is_some()
        {
            hits += 1;
        }
    }
    let lpm_elapsed = t1.elapsed();

    println!("=== Iris PrefixTrie + AttrInterner Benchmark ===");
    println!(
        "Inserted {} prefixes in {:?} ({:.0} routes/sec)",
        trie.len(),
        insert_elapsed,
        f64::from(route_count) / insert_elapsed.as_secs_f64()
    );
    println!(
        "AttrInterner deduplication: {} routes -> {} shared Arc<RouteAttrs> ({:.1}x memory sharing)",
        route_count,
        interner.live_count(),
        f64::from(route_count) / (interner.live_count().max(1) as f64)
    );
    println!(
        "LPM lookups: {} hits in {:?} ({:.0} lookups/sec)",
        hits,
        lpm_elapsed,
        f64::from(route_count) / lpm_elapsed.as_secs_f64()
    );

    // 2. End-to-end Actor RoutingTable benchmark (10,000 async route updates)
    let actor_routes: u32 = 10_000;
    let table = spawn_routing_table("bench4", AddrFamily::Ipv4, Arc::clone(&interner));
    let ch = table
        .attach_channel(ChannelConfig {
            export_enabled: false,
            ..ChannelConfig::new("bench_bgp")
        })
        .await
        .unwrap();

    let shared_attrs =
        interner.intern(RouteAttrs::new(100, RouteSource::Bgp, RouteDest::Blackhole));
    let t2 = Instant::now();
    for i in 0..actor_routes {
        let b = ((i >> 8) & 0xFF) as u8;
        let c = (i & 0xFF) as u8;
        let pfx = NetAddr::V4(Ipv4Net::new(Ipv4Addr::new(100, 64 + (b & 0x3F), c, 0), 24).unwrap());
        ch.update(RouteEntry::new(
            pfx,
            RouteSourceId::new("bench_bgp", 0),
            Arc::clone(&shared_attrs),
        ))
        .await
        .unwrap();
    }
    let stats = table.stats().await.unwrap();
    let actor_elapsed = t2.elapsed();
    println!(
        "Async RoutingTableActor: {} routes committed in {:?} ({:.0} updates/sec)",
        stats.route_count,
        actor_elapsed,
        f64::from(actor_routes) / actor_elapsed.as_secs_f64()
    );
    table.shutdown().await;
}
