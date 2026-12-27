//! BGP-4 / MP-BGP protocol crate for Iris.
//!
//! Supports RFC 4271 (BGP-4), RFC 4760 (MP-BGP IPv4/IPv6), RFC 6793 (4-octet ASN),
//! RFC 2918 (Route Refresh), AS-Path loop prevention, and recursive HostCache next-hop resolution.

mod adj_rib_in;
mod adj_rib_out;
mod damping;
mod flow;
pub mod fsm;
mod kept;
mod link_state;
mod listener;
mod monitor;
mod orf;
mod overlay;
pub mod packet;
mod range;
pub mod record;
mod secure;
mod srv6;

pub use fsm::{BgpFsmState, BgpPeerConfig, BgpProtocol};
pub use packet::{
    BgpCapability, BgpCodecError, BgpMessage, BgpOrigin, PathAttribute, UpdateMessage,
};
pub use secure::Bgpsec;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{
        AFI_IPV4, AFI_IPV6, NotificationMessage, ORF_SEND, OrfChange, OrfEntry, SAFI_UNICAST,
        encode_message, read_message, write_message,
    };
    use iris_auth::TcpAuth;
    use iris_core::IrisDaemon;
    use iris_filter::AcceptAllFilter;
    use iris_rib::{ChannelConfig, RoutingTableHandle};
    use iris_sys::memory::MemoryKernelBackend;
    use iris_types::{
        AddrFamily, AsPathSegment, BgpRole, ExtAttrKey, ExtAttrValue, FlowField, FlowPart,
        FlowRule, FlowSpecMode, GracefulRestart, NetAddr, NextHopScope, Nexthop, RouteAttrs,
        RouteDest, RouteEntry, RouteSource, RouteSourceId,
    };
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpSocket, TcpStream};
    use tokio::time::timeout;

    mod domain;
    mod policy;
    mod secure;
    mod sending;
    mod watching;

    const LO: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    const LO2: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));

    /// A port that no other test uses, nor any outgoing connection: those get higher ones.
    fn free_port(ip: IpAddr) -> u16 {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        loop {
            let count = COUNT.fetch_add(1, Ordering::Relaxed);
            let port = 20_000 + (std::process::id() * 100 + count) % 10_000;
            if std::net::TcpListener::bind((ip, port as u16)).is_ok() {
                return port as u16;
            }
        }
    }

    /// Daemon with router ID `10.0.0.<id>` and its `main4` table.
    async fn daemon(id: u8) -> (IrisDaemon, RoutingTableHandle) {
        let d = IrisDaemon::new(
            Ipv4Addr::new(10, 0, 0, id),
            Arc::new(MemoryKernelBackend::new()),
        );
        let t = d.create_table("main4", AddrFamily::Ipv4).await.unwrap();
        (d, t)
    }

    /// Active dialer towards `peer_addr:port`; tests override what they exercise.
    fn peer(local_as: u32, peer_as: u32, peer_addr: IpAddr, port: u16) -> BgpPeerConfig {
        BgpPeerConfig {
            name: format!("bgp_as{peer_as}"),
            table: "main4".into(),
            family: AddrFamily::Ipv4,
            local_as,
            peer_as,
            peer_external: false,
            peer_addr,
            peer_interface: None,
            peer_port: port,
            listen_addr: None,
            passive: false,
            local_addr: None,
            hold_time: 30,
            preference: 100,
            next_hop_self: NextHopScope::Always,
            next_hop_keep: NextHopScope::Never,
            rs_client: false,
            enforce_first_as: false,
            igp_table: None,
            rr_client: false,
            rr_cluster_id: None,
            graceful_restart: GracefulRestart::Off,
            gr_time: 60,
            long_lived_gr: GracefulRestart::Off,
            long_lived_gr_time: 60,
            tcp_auth: TcpAuth::None,
            extended_messages: false,
            link_state: false,
            flow_spec: FlowSpecMode::Off,
            overlays: Vec::new(),
            confederation: None,
            confederation_member: false,
            aigp: None,
            prefer_older: false,
            bfd: None,
            rpki_reload: false,
            graceful_notification: false,
            honor_blackhole: false,
            send_validation_state: false,
            orf: Default::default(),
            secondary_orf: Default::default(),
            damping: None,
            keep_filtered: false,
            add_path_rx: false,
            add_path_tx: false,
            multihop: None,
            ttl_security: false,
            extended_next_hop: false,
            local_role: None,
            allow_local_as: 0,
            allow_as_sets: false,
            previous_as: None,
            bgpsec: None,
            labels: Vec::new(),
            send_hold_time: None,
            graceful_shutdown: false,
            graceful_shutdown_auto_lp: false,
            peer_range: None,
            labeled: false,
            secondary_labeled: false,
            segment_routing: None,
            vpn_next_hop_self: false,
            srv6: false,
            srv6_sid: None,
            secondary_srv6_sid: None,
            secondary_table: None,
            secondary_family: None,
            secondary_local_addr: None,
            secondary_igp_table: None,
            other_table: None,
            secondary_preference: None,
            secondary_next_hop_self: None,
            secondary_next_hop_keep: None,
            secondary_add_path_rx: None,
            secondary_add_path_tx: None,
            secondary_keep_filtered: None,
            secondary_import_limit: None,
            secondary_receive_limit: None,
            secondary_export_limit: None,
            secondary_in_filter: None,
            secondary_out_filter: None,
            import_limit: None,
            receive_limit: None,
            export_limit: None,
            in_filter: Arc::new(AcceptAllFilter),
            out_filter: Arc::new(AcceptAllFilter),
        }
    }

    /// Same, but only accepting connections on `peer_addr:port`.
    fn passive(local_as: u32, peer_as: u32, peer_addr: IpAddr, port: u16) -> BgpPeerConfig {
        BgpPeerConfig {
            listen_addr: Some(SocketAddr::new(peer_addr, port)),
            passive: true,
            ..peer(local_as, peer_as, peer_addr, port)
        }
    }

    async fn spawn(d: &IrisDaemon, cfg: BgpPeerConfig) {
        d.spawn_protocol(Box::new(BgpProtocol::new(cfg)))
            .await
            .unwrap();
    }

    fn static_attrs(pref: u16) -> RouteAttrs {
        RouteAttrs::new(pref, RouteSource::Static, RouteDest::Blackhole)
    }

    async fn inject(
        table: &RoutingTableHandle,
        src: &str,
        pfx: &str,
        attrs: RouteAttrs,
    ) -> NetAddr {
        let pfx: NetAddr = pfx.parse().unwrap();
        let ch = table
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new(src)
            })
            .await
            .unwrap();
        ch.update(RouteEntry::new(
            pfx,
            RouteSourceId::new(src, 0),
            Arc::new(attrs),
        ))
        .await
        .unwrap();
        // Keep the channel (and thus the route) alive for the rest of the test
        std::mem::forget(ch);
        pfx
    }

    /// Waits until `table` holds `count` paths for `pfx`.
    async fn wait_paths(table: &RoutingTableHandle, pfx: NetAddr, count: usize) -> Vec<RouteEntry> {
        timeout(Duration::from_secs(4), async {
            loop {
                let found = table.query_routes(Some(pfx)).await.unwrap();
                let paths = found.first().map_or(&[][..], |p| &p.routes);
                if paths.len() == count {
                    return paths.to_vec();
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{pfx} did not reach {count} path(s)"))
    }

    /// Next message a scripted peer receives from Iris.
    async fn recv(s: &mut TcpStream) -> BgpMessage {
        timeout(Duration::from_secs(4), read_message(s, true))
            .await
            .expect("no message from Iris")
            .unwrap()
    }

    /// OPEN of a scripted AS 65002 peer with router ID `10.0.0.<id>`.
    fn open(id: u8) -> BgpMessage {
        BgpMessage::Open(crate::packet::OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 30,
            bgp_id: Ipv4Addr::new(10, 0, 0, id),
            capabilities: vec![BgpCapability::FourOctetAsn(65002)],
        })
    }

    #[tokio::test]
    async fn two_ebgp_peers_establish_and_exchange_ipv4_routes_over_loopback() {
        let port = free_port(LO);
        let (d1, t1) = daemon(1).await;
        let (d2, t2) = daemon(2).await;

        let transitive_rt = iris_types::encode_ext_comm_as2(0x02, 65001, 100);
        let non_transitive_ec = transitive_rt | (0x40u64 << 56);
        let mut attrs = static_attrs(200);
        attrs.ext_attrs.insert(
            ExtAttrKey::BgpExtCommunity,
            ExtAttrValue::ExtCommunities(vec![transitive_rt, non_transitive_ec]),
        );
        let pfx = inject(&t1, "static1", "203.0.113.0/24", attrs).await;

        spawn(&d1, passive(65001, 65002, LO, port)).await;
        spawn(&d2, peer(65002, 65001, LO, port)).await;

        let learned = &wait_paths(&t2, pfx, 1).await[0];
        assert_eq!(learned.attrs.source, RouteSource::Bgp);
        assert_eq!(
            learned.attrs.ext_attrs.get(&ExtAttrKey::BgpAsPath),
            Some(&ExtAttrValue::AsPath(vec![AsPathSegment::AsSequence(
                vec![65001]
            )]))
        );
        // Transitive RFC 4360 Extended Community preserved; non-transitive stripped on eBGP
        assert_eq!(
            learned.attrs.ext_attrs.get(&ExtAttrKey::BgpExtCommunity),
            Some(&ExtAttrValue::ExtCommunities(vec![transitive_rt]))
        );

        d1.shutdown().await;
        d2.shutdown().await;
    }

    #[tokio::test]
    async fn bgp_add_path_advertises_and_receives_multiple_paths_per_prefix() {
        let port = free_port(LO);
        let (d1, t1) = daemon(11).await;
        let (d2, t2) = daemon(12).await;

        // Two distinct paths for the same prefix on Router 1
        let mut a1 = static_attrs(200);
        a1.ext_attrs
            .insert(ExtAttrKey::BgpMed, ExtAttrValue::U32(10));
        let mut a2 = static_attrs(150);
        a2.ext_attrs
            .insert(ExtAttrKey::BgpMed, ExtAttrValue::U32(50));
        let pfx = inject(&t1, "src_a", "198.51.100.0/24", a1).await;
        inject(&t1, "src_b", "198.51.100.0/24", a2).await;

        spawn(
            &d1,
            BgpPeerConfig {
                add_path_tx: true,
                ttl_security: true,
                ..passive(65001, 65002, LO, port)
            },
        )
        .await;
        spawn(
            &d2,
            BgpPeerConfig {
                add_path_rx: true,
                ttl_security: true,
                ..peer(65002, 65001, LO, port)
            },
        )
        .await;

        let paths = wait_paths(&t2, pfx, 2).await;
        assert_ne!(paths[0].source.path_id, paths[1].source.path_id);

        d1.shutdown().await;
        d2.shutdown().await;
    }

    #[tokio::test]
    async fn bgp_rfc8950_ipv4_over_ipv6_nexthop_and_rfc9234_otc_stamping() {
        let v6_lo = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
        let v6_nh: IpAddr = "2001:db8::1".parse().unwrap();
        let port = free_port(v6_lo);
        let (d1, t1) = daemon(21).await;
        let (d2, t2) = daemon(22).await;
        let pfx = inject(&t1, "static1", "203.0.113.0/24", static_attrs(200)).await;

        // Provider (AS 65001) -> Customer (AS 65002) over IPv6 transport with RFC 8950 + RFC 9234
        spawn(
            &d1,
            BgpPeerConfig {
                local_addr: Some(v6_nh),
                extended_next_hop: true,
                local_role: Some(BgpRole::Provider),
                graceful_shutdown: true,
                ..passive(65001, 65002, v6_lo, port)
            },
        )
        .await;
        spawn(
            &d2,
            BgpPeerConfig {
                extended_next_hop: true,
                local_role: Some(BgpRole::Customer),
                graceful_shutdown_auto_lp: true,
                ..peer(65002, 65001, v6_lo, port)
            },
        )
        .await;

        let rt = &wait_paths(&t2, pfx, 1).await[0];
        // IPv6 Next-Hop (RFC 8950), OTC stamped by the provider (RFC 9234), and
        // GRACEFUL_SHUTDOWN lowering LOCAL_PREF to 0 (RFC 8326)
        for (key, want) in [
            (ExtAttrKey::BgpNextHop, ExtAttrValue::Ip(v6_nh)),
            (ExtAttrKey::BgpOtc, ExtAttrValue::U32(65001)),
            (ExtAttrKey::BgpLocalPref, ExtAttrValue::U32(0)),
            (
                ExtAttrKey::BgpCommunity,
                ExtAttrValue::Communities(vec![(65535, 0)]),
            ),
        ] {
            assert_eq!(rt.attrs.ext_attrs.get(&key), Some(&want), "{key:?}");
        }

        d1.shutdown().await;
        d2.shutdown().await;
    }

    /// IPv4 routes via IPv6 next hops are resolved in an IPv6 table, and follow its changes.
    #[tokio::test]
    async fn recursive_ipv6_next_hop_of_ipv4_route_uses_ipv6_table() {
        let v6_lo = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
        let port = free_port(v6_lo);
        let (d1, t1) = daemon(23).await;
        let (d2, t2) = daemon(24).await;
        let t2_v6 = d2.create_table("main6", AddrFamily::Ipv6).await.unwrap();
        let pfx = inject(&t1, "static1", "203.0.113.0/24", static_attrs(200)).await;
        spawn(
            &d1,
            BgpPeerConfig {
                local_addr: Some("2001:db8::1".parse().unwrap()),
                extended_next_hop: true,
                ..passive(65001, 65001, v6_lo, port)
            },
        )
        .await;
        spawn(
            &d2,
            BgpPeerConfig {
                extended_next_hop: true,
                igp_table: Some("main4".into()),
                other_table: Some("main6".into()),
                ..peer(65001, 65001, v6_lo, port)
            },
        )
        .await;
        let learned = &wait_paths(&t2, pfx, 1).await[0];
        assert_eq!(learned.attrs.dest, RouteDest::Unreachable);

        // The next hop becomes reachable only after the route was learned.
        let via = RouteDest::Unicast(
            vec![Nexthop {
                interface: Some("eth0".into()),
                ..Nexthop::via("fe80::9".parse().unwrap())
            }]
            .into(),
        );
        let igp = RouteAttrs::new(150, RouteSource::Ospf, via.clone());
        inject(&t2_v6, "ospf1", "2001:db8::/64", igp).await;
        timeout(Duration::from_secs(4), async {
            while wait_paths(&t2, pfx, 1).await[0].attrs.dest != via {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("not resolved through main6"));

        d1.shutdown().await;
        d2.shutdown().await;
    }

    /// RFC 2439: a flapping route leaves the table while its neighbors stay, and comes back.
    /// A hand-driven eBGP peer in AS 65002 with an established session.
    async fn establish(port: u16, id: u8) -> TcpStream {
        establish_with(port, id, Vec::new()).await.0
    }

    /// Same, with further capabilities. Also returns the OPEN of Iris.
    async fn establish_with(
        port: u16,
        id: u8,
        caps: Vec<BgpCapability>,
    ) -> (TcpStream, crate::packet::OpenMessage) {
        let mut s = timeout(Duration::from_secs(4), async {
            loop {
                match TcpStream::connect((LO, port)).await {
                    Ok(s) => break s,
                    Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
        })
        .await
        .unwrap();
        let BgpMessage::Open(mut open) = open(id) else {
            unreachable!()
        };
        open.capabilities.extend(caps);
        write_message(&mut s, &BgpMessage::Open(open), true)
            .await
            .unwrap();
        let BgpMessage::Open(received) = recv(&mut s).await else {
            panic!("expected OPEN")
        };
        write_message(&mut s, &BgpMessage::Keepalive, true)
            .await
            .unwrap();
        (s, received)
    }

    fn announce(net: ipnet::Ipv4Net, med: u32) -> BgpMessage {
        BgpMessage::Update(UpdateMessage {
            attributes: vec![
                PathAttribute::Origin(BgpOrigin::Igp),
                PathAttribute::AsPath(vec![AsPathSegment::AsSequence(vec![65002])]),
                PathAttribute::NextHop(Ipv4Addr::new(127, 0, 0, 2)),
                PathAttribute::Med(med),
            ],
            nlri: vec![net],
            ..Default::default()
        })
    }

    #[tokio::test]
    async fn damping_suppresses_a_flapping_route_and_reuses_its_latest_version() {
        let port = free_port(LO);
        let (d, table) = daemon(25).await;
        spawn(
            &d,
            BgpPeerConfig {
                damping: Some(iris_types::DampingConfig {
                    suppress: 2000,
                    reuse: 1000,
                    half_life_secs: 1,
                    max_suppress_secs: 2,
                    monitor_only: false,
                }),
                ..passive(65001, 65002, LO, port)
            },
        )
        .await;
        let mut s = establish(port, 26).await;

        let flapping: ipnet::Ipv4Net = "198.51.100.0/24".parse().unwrap();
        let stable: ipnet::Ipv4Net = "203.0.113.0/24".parse().unwrap();
        let withdraw = BgpMessage::Update(UpdateMessage {
            withdrawn_routes: vec![flapping],
            ..Default::default()
        });
        // Repeating an announcement is not a flap; withdrawing it is.
        for _ in 0..5 {
            write_message(&mut s, &announce(flapping, 1), true)
                .await
                .unwrap();
        }
        wait_paths(&table, NetAddr::V4(flapping), 1).await;
        assert!(d.damping().list().is_empty());
        for _ in 0..3 {
            write_message(&mut s, &withdraw, true).await.unwrap();
            write_message(&mut s, &announce(flapping, 1), true)
                .await
                .unwrap();
        }
        // Changes while suppressed must show once the route is back.
        write_message(&mut s, &announce(flapping, 7), true)
            .await
            .unwrap();
        write_message(&mut s, &announce(stable, 1), true)
            .await
            .unwrap();
        wait_paths(&table, NetAddr::V4(stable), 1).await;
        assert!(
            table
                .query_routes(Some(NetAddr::V4(flapping)))
                .await
                .unwrap()
                .is_empty()
        );
        let listed = d.damping().list();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].state, iris_core::DampingState::Suppressed);
        assert_eq!(listed[0].flaps, 4);

        let back = &wait_paths(&table, NetAddr::V4(flapping), 1).await[0];
        assert_eq!(
            back.attrs.ext_attrs.get(&ExtAttrKey::BgpMed),
            Some(&ExtAttrValue::U32(7))
        );
        d.shutdown().await;
        assert!(d.damping().list().is_empty());
    }

    #[tokio::test]
    async fn damped_routes_follow_an_enhanced_route_refresh() {
        let port = free_port(LO);
        let (d, table) = daemon(27).await;
        let monitor = iris_types::DampingConfig {
            suppress: 3000,
            reuse: 500,
            half_life_secs: 1,
            max_suppress_secs: 3,
            monitor_only: true,
        };
        spawn(
            &d,
            BgpPeerConfig {
                damping: Some(monitor),
                ..passive(65001, 65002, LO, port)
            },
        )
        .await;
        let mut s = establish(port, 28).await;
        let net = |i: u8| ipnet::Ipv4Net::new(Ipv4Addr::new(198, 51, i, 0), 24).unwrap();
        let refresh = |subtype| BgpMessage::RouteRefresh {
            afi: AFI_IPV4,
            subtype,
            safi: SAFI_UNICAST,
        };
        let [gone, kept, late, unflapped, last] = [1, 2, 3, 4, 5].map(net);
        let wait = async |n, count| wait_paths(&table, NetAddr::V4(n), count).await;

        let mut script = Vec::new();
        for n in [gone, kept, late, unflapped] {
            script.push(announce(n, 1));
        }
        for n in [gone, kept, late] {
            // Withdrawing and announcing a prefix at once is a mere announcement.
            let BgpMessage::Update(mut both) = announce(n, 1) else {
                unreachable!()
            };
            both.withdrawn_routes = vec![n];
            script.push(BgpMessage::Update(both));
        }
        script.push(announce(last, 1));
        for msg in &script {
            write_message(&mut s, msg, true).await.unwrap();
        }
        wait(last, 1).await;
        assert!(d.damping().list().is_empty());

        // With `monitor-only`, nothing is suppressed until that option goes away, which must not
        // disturb the session.
        for n in [gone, kept, late].repeat(4) {
            let withdraw = BgpMessage::Update(UpdateMessage {
                withdrawn_routes: vec![n],
                ..Default::default()
            });
            write_message(&mut s, &withdraw, true).await.unwrap();
            write_message(&mut s, &announce(n, 2), true).await.unwrap();
        }
        write_message(&mut s, &announce(net(6), 1), true)
            .await
            .unwrap();
        wait(net(6), 1).await;
        let listed = d.damping().list();
        assert_eq!(listed.len(), 3);
        assert!(
            listed
                .iter()
                .all(|r| r.state == iris_core::DampingState::WouldSuppress)
        );
        for n in [gone, kept, late] {
            wait(n, 1).await;
        }
        let enforce = iris_types::DampingConfig {
            monitor_only: false,
            ..monitor
        };
        assert!(d.damping().configure("bgp_as65002", Some(enforce)));
        for n in [gone, kept, late] {
            wait(n, 0).await;
        }

        // What a refresh leaves out is gone, suppressed or not.
        for msg in [
            refresh(1),
            announce(kept, 2),
            announce(late, 2),
            announce(last, 1),
            refresh(2),
            // The suppression of `late` ends during this refresh, which leaves it out.
            refresh(1),
            announce(kept, 2),
            announce(last, 1),
        ] {
            write_message(&mut s, &msg, true).await.unwrap();
        }
        wait(unflapped, 0).await;
        wait(kept, 1).await;
        wait(late, 1).await;
        write_message(&mut s, &refresh(2), true).await.unwrap();
        wait(late, 0).await;
        wait(gone, 0).await;
        wait(kept, 1).await;
        wait(last, 1).await;
        d.shutdown().await;
    }

    #[tokio::test]
    async fn rfc8538_only_a_hard_reset_drops_the_routes() {
        let port = free_port(LO);
        let (d, table) = daemon(61).await;
        let cfg = BgpPeerConfig {
            graceful_restart: GracefulRestart::On,
            graceful_notification: true,
            bfd: Some(Default::default()),
            ..passive(65001, 65002, LO, port)
        };
        spawn(&d, cfg).await;
        let caps = || {
            vec![BgpCapability::GracefulRestart {
                restart_time: 60,
                notification: true,
                restarting: false,
                afis: vec![(AFI_IPV4, SAFI_UNICAST, true)],
            }]
        };
        let net: ipnet::Ipv4Net = "198.51.100.0/24".parse().unwrap();
        let reset = NotificationMessage::shutdown_comm_message(4, "maintenance");

        let (mut s, open) = establish_with(port, 62, caps()).await;
        assert!(open.supports_graceful_notification());
        assert!(!open.graceful_restart_fwd_preserved(AFI_IPV4, SAFI_UNICAST));
        write_message(&mut s, &announce(net, 1), true)
            .await
            .unwrap();
        wait_paths(&table, NetAddr::V4(net), 1).await;
        write_message(&mut s, &BgpMessage::Notification(reset.clone()), true)
            .await
            .unwrap();

        // The routes survive that, and this side says that it kept forwarding.
        let (mut s, open) = establish_with(port, 62, caps()).await;
        assert!(open.graceful_restart_fwd_preserved(AFI_IPV4, SAFI_UNICAST));
        wait_paths(&table, NetAddr::V4(net), 1).await;
        let hard = reset.into_hard_reset();
        assert_eq!(hard.reason().shutdown_comm(), Some("maintenance"));
        write_message(&mut s, &BgpMessage::Notification(hard), true)
            .await
            .unwrap();
        wait_paths(&table, NetAddr::V4(net), 0).await;

        // RFC 9384: losing BFD is final, too.
        let (mut s, _) = establish_with(port, 62, caps()).await;
        write_message(&mut s, &announce(net, 1), true)
            .await
            .unwrap();
        wait_paths(&table, NetAddr::V4(net), 1).await;
        d.bfd().notify(LO, false);
        wait_paths(&table, NetAddr::V4(net), 0).await;
        let n = loop {
            if let BgpMessage::Notification(n) = recv(&mut s).await {
                break n;
            }
        };
        assert!(n.is_hard_reset());
        assert_eq!((n.reason().code, n.reason().subcode), (6, 10));
        d.shutdown().await;
    }

    #[tokio::test]
    async fn rfc5291_neighbor_filter_controls_what_is_announced() {
        let port = free_port(LO);
        let (d, table) = daemon(63).await;
        inject(&table, "s1", "10.1.0.0/16", static_attrs(200)).await;
        inject(&table, "s2", "192.0.2.0/24", static_attrs(200)).await;
        let orf = iris_types::OrfConfig {
            receive: true,
            send: Vec::new(),
        };
        let cfg = BgpPeerConfig {
            orf,
            ..passive(65001, 65002, LO, port)
        };
        spawn(&d, cfg).await;
        let caps = vec![BgpCapability::PrefixOrf(vec![(
            AFI_IPV4,
            SAFI_UNICAST,
            ORF_SEND,
        )])];
        let (mut s, _) = establish_with(port, 64, caps).await;
        let permit = |seq, prefix: &str| {
            OrfChange::Add(OrfEntry {
                seq,
                permit: true,
                prefix: prefix.parse().unwrap(),
                min_len: 0,
                max_len: 32,
            })
        };
        let filter = |immediate, changes| BgpMessage::OrfRefresh {
            afi: AFI_IPV4,
            safi: SAFI_UNICAST,
            immediate,
            changes,
        };
        // Announced and withdrawn prefixes up to End-of-RIB
        async fn updates(s: &mut TcpStream) -> (Vec<String>, Vec<String>) {
            let (mut added, mut gone) = (Vec::new(), Vec::new());
            loop {
                if let BgpMessage::Update(u) = recv(s).await {
                    if u.is_end_of_rib() {
                        return (added, gone);
                    }
                    added.extend(u.nlri.iter().map(ToString::to_string));
                    gone.extend(u.withdrawn_routes.iter().map(ToString::to_string));
                }
            }
        }

        // Nothing is sent before the filter arrives, and a deferred one does not count.
        write_message(&mut s, &filter(false, vec![permit(1, "10.0.0.0/8")]), true)
            .await
            .unwrap();
        let early = timeout(Duration::from_millis(300), updates(&mut s)).await;
        assert!(early.is_err(), "announced without being asked: {early:?}");
        write_message(&mut s, &filter(true, Vec::new()), true)
            .await
            .unwrap();
        assert_eq!(updates(&mut s).await, (vec!["10.1.0.0/16".into()], vec![]));

        // Live changes pass through the filter; a new filter withdraws what it rejects, which
        // happens during the refresh or right after it.
        inject(&table, "s3", "198.51.100.0/24", static_attrs(200)).await;
        let new = vec![OrfChange::RemoveAll, permit(1, "192.0.2.0/24")];
        write_message(&mut s, &filter(true, new), true)
            .await
            .unwrap();
        let (added, mut gone) = updates(&mut s).await;
        assert_eq!(added, ["192.0.2.0/24"]);
        while gone.is_empty() {
            if let BgpMessage::Update(u) = recv(&mut s).await {
                assert!(u.nlri.is_empty());
                gone.extend(u.withdrawn_routes.iter().map(ToString::to_string));
            }
        }
        assert_eq!(gone, ["10.1.0.0/16"]);
        d.shutdown().await;
    }

    #[tokio::test]
    async fn blackhole_validation_state_and_orf_between_two_ibgp_speakers() {
        let port = free_port(LO);
        let (d1, t1) = daemon(65).await;
        let (d2, t2) = daemon(66).await;
        let roa = |prefix: &str| iris_types::RoaRecord {
            prefix: prefix.parse().unwrap(),
            max_len: 24,
            asn: 65009,
        };
        d1.roa_table()
            .replace_source("test", vec![roa("203.0.113.0/24")]);
        let mut attrs = static_attrs(200);
        attrs.ext_attrs.insert(
            ExtAttrKey::BgpCommunity,
            ExtAttrValue::Communities(vec![crate::packet::COMM_BLACKHOLE]),
        );
        let victim = inject(&t1, "s1", "10.0.0.1/32", attrs).await;
        let plain = inject(&t1, "s2", "192.0.2.0/24", static_attrs(200)).await;
        let unwanted = inject(&t1, "s3", "198.51.100.0/24", static_attrs(200)).await;

        spawn(
            &d1,
            BgpPeerConfig {
                send_validation_state: true,
                orf: iris_types::OrfConfig {
                    receive: true,
                    send: Vec::new(),
                },
                ..passive(65001, 65001, LO, port)
            },
        )
        .await;
        let want = |prefix: &str, max_len| iris_types::OrfPrefix {
            prefix: prefix.parse().unwrap(),
            min_len: None,
            max_len,
        };
        spawn(
            &d2,
            BgpPeerConfig {
                honor_blackhole: true,
                orf: iris_types::OrfConfig {
                    receive: false,
                    send: vec![want("10.0.0.0/8", Some(32)), want("192.0.2.0/24", None)],
                },
                ..peer(65001, 65001, LO, port)
            },
        )
        .await;

        let got = &wait_paths(&t2, victim, 1).await[0];
        assert_eq!(got.attrs.dest, RouteDest::Blackhole);
        assert_eq!(
            got.attrs.ext_attrs.get(&ExtAttrKey::BgpCommunity),
            Some(&ExtAttrValue::Communities(vec![
                crate::packet::COMM_BLACKHOLE,
                crate::packet::COMM_NO_EXPORT
            ]))
        );
        let state = |r: &RouteEntry| r.attrs.ext_attrs.get(&ExtAttrKey::BgpExtCommunity).cloned();
        let expect = |s| {
            Some(ExtAttrValue::ExtCommunities(vec![
                iris_types::ext_comm_validation_state(s),
            ]))
        };
        let got = &wait_paths(&t2, plain, 1).await[0];
        assert!(!matches!(got.attrs.dest, RouteDest::Blackhole));
        assert_eq!(state(got), expect(iris_types::RoaStatus::Unknown));
        wait_paths(&t2, unwanted, 0).await;

        // New ROAs reach the neighbor without any change to the route itself.
        d1.roa_table()
            .replace_source("test", vec![roa("192.0.2.0/24")]);
        timeout(Duration::from_secs(5), async {
            while state(&wait_paths(&t2, plain, 1).await[0])
                != expect(iris_types::RoaStatus::Invalid)
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the new validation state did not arrive");

        // Without any ROA, the route is again as it was.
        d1.roa_table().clear_source("test");
        timeout(Duration::from_secs(5), async {
            while state(&wait_paths(&t2, plain, 1).await[0]).is_some() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the validation state was not removed");
        d1.shutdown().await;
        d2.shutdown().await;
    }

    #[tokio::test]
    async fn a_range_serves_many_neighbors() {
        let port = free_port(LO);
        let (d1, t1) = daemon(31).await;
        let (d2, t2) = daemon(32).await;
        let (d3, t3) = daemon(33).await;
        let pfx = inject(&t2, "static2", "192.0.2.0/24", static_attrs(200)).await;
        let other = inject(&t3, "static3", "198.51.100.0/24", static_attrs(200)).await;

        // Passive route server accepting ANY peer in 127.0.0.0/8 with wildcard peer_as = 0
        spawn(
            &d1,
            BgpPeerConfig {
                peer_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                peer_range: Some("127.0.0.0/8".parse().unwrap()),
                ..passive(65000, 0, LO, port)
            },
        )
        .await;
        let from = |ip, cfg| BgpPeerConfig {
            local_addr: Some(ip),
            ..cfg
        };
        spawn(&d2, from(LO2, peer(65123, 65000, LO, port))).await;
        spawn(
            &d3,
            from("127.0.0.3".parse().unwrap(), peer(65124, 65000, LO, port)),
        )
        .await;

        // Each has a session of its own, also for the routes of the other one.
        let learned = &wait_paths(&t1, pfx, 1).await[0];
        assert_eq!(learned.source.proto_name, "bgp_as0/127.0.0.2");
        wait_paths(&t1, other, 1).await;
        wait_paths(&t2, other, 1).await;
        wait_paths(&t3, pfx, 1).await;
        let names = || async {
            let all = d1.list_protocols().await;
            all.into_iter().map(|p| p.name).collect::<Vec<_>>()
        };
        assert_eq!(
            names().await,
            ["bgp_as0", "bgp_as0/127.0.0.2", "bgp_as0/127.0.0.3"]
        );

        d3.shutdown().await;
        wait_paths(&t1, other, 0).await;
        let gone = async {
            while names().await.len() > 2 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        timeout(Duration::from_secs(10), gone).await.unwrap();
        d1.shutdown().await;
        d2.shutdown().await;
    }

    #[tokio::test]
    async fn limits_leave_routes_out_or_end_the_session() {
        use iris_rib::{ChannelLimit, LimitAction};
        let at = |max_routes, action| Some(ChannelLimit { max_routes, action });
        let port = free_port(LO);
        let (d1, t1) = daemon(34).await;
        let (d2, t2) = daemon(35).await;
        let prefixes = ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"];
        inject(&t2, "s0", prefixes[0], static_attrs(200)).await;
        inject(&t2, "s1", prefixes[1], static_attrs(200)).await;
        let count = |t: &RoutingTableHandle| {
            let t = t.clone();
            async move { t.query_routes(None).await.unwrap().len() }
        };
        let status = || async { d1.list_protocols().await.remove(0) };
        let wait = |want: iris_core::ProtoState| async move {
            while status().await.state != want {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };

        // The second and third one are left out.
        let limited = BgpPeerConfig {
            receive_limit: at(1, LimitAction::Block),
            ..passive(65001, 65002, LO, port)
        };
        spawn(&d1, limited).await;
        spawn(&d2, peer(65002, 65001, LO, port)).await;
        timeout(Duration::from_secs(10), wait(iris_core::ProtoState::Up))
            .await
            .unwrap();
        while count(&t1).await == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        inject(&t2, "s2", prefixes[2], static_attrs(200)).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(count(&t1).await, 1);
        d1.stop_protocol("bgp_as65002").await.unwrap();

        for (what, cfg) in [
            (
                "import",
                BgpPeerConfig {
                    import_limit: at(2, LimitAction::Disable),
                    ..passive(65001, 65002, LO, port)
                },
            ),
            (
                "receive",
                BgpPeerConfig {
                    receive_limit: at(2, LimitAction::Restart),
                    ..passive(65001, 65002, LO, port)
                },
            ),
        ] {
            let restarts = what == "receive";
            spawn(&d1, cfg).await;
            timeout(Duration::from_secs(20), wait(iris_core::ProtoState::Down))
                .await
                .unwrap();
            let info = status().await.info;
            assert!(info.contains(&format!("over the {what} limit")), "{info}");
            assert_eq!(info.contains("tries again in"), restarts, "{info}");
            assert_eq!(count(&t1).await, 0);
            d1.stop_protocol("bgp_as65002").await.unwrap();
        }
        d1.shutdown().await;
        d2.shutdown().await;
    }

    /// Without an `igp-table`, the next hops of iBGP routes are looked up in the same table.
    #[tokio::test]
    async fn internal_next_hops_are_resolved_by_default() {
        let port = free_port(LO);
        let (d1, t1) = daemon(36).await;
        let (d2, t2) = daemon(37).await;
        let mut attrs = static_attrs(200);
        attrs.dest = RouteDest::Unicast(vec![Nexthop::via("10.9.0.1".parse().unwrap())].into());
        let pfx = inject(&t2, "s", "192.0.2.0/24", attrs).await;
        spawn(&d1, passive(65001, 65001, LO, port)).await;
        let keeps = BgpPeerConfig {
            next_hop_self: NextHopScope::Never,
            ..peer(65001, 65001, LO, port)
        };
        spawn(&d2, keeps).await;

        assert_eq!(
            wait_paths(&t1, pfx, 1).await[0].attrs.dest,
            RouteDest::Unreachable
        );
        let mut igp = static_attrs(200);
        let via = Nexthop::via("192.168.7.1".parse().unwrap());
        igp.dest = RouteDest::Unicast(vec![via.clone()].into());
        inject(&t1, "igp", "10.9.0.0/24", igp).await;
        let resolved = async {
            while wait_paths(&t1, pfx, 1).await[0].attrs.dest
                != RouteDest::Unicast(vec![via.clone()].into())
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        timeout(Duration::from_secs(10), resolved).await.unwrap();
        d1.shutdown().await;
        d2.shutdown().await;
    }

    #[tokio::test]
    async fn bgp_dual_stack_single_tcp_session_exchanges_v4_and_v6() {
        let port = free_port(LO);
        let (d1, t1_v4) = daemon(41).await;
        let (d2, t2_v4) = daemon(42).await;
        let t1_v6 = d1.create_table("main6", AddrFamily::Ipv6).await.unwrap();
        let t2_v6 = d2.create_table("main6", AddrFamily::Ipv6).await.unwrap();
        let pfx4 = inject(&t1_v4, "s4", "198.51.100.0/24", static_attrs(200)).await;
        let pfx6 = inject(&t1_v6, "s6", "2001:db8:42::/48", static_attrs(200)).await;

        let dual = |cfg: BgpPeerConfig, v6_addr: &str| BgpPeerConfig {
            secondary_table: Some("main6".into()),
            secondary_family: Some(AddrFamily::Ipv6),
            secondary_local_addr: Some(v6_addr.parse().unwrap()),
            secondary_in_filter: Some(Arc::new(AcceptAllFilter)),
            secondary_out_filter: Some(Arc::new(AcceptAllFilter)),
            ..cfg
        };
        spawn(&d1, dual(passive(65001, 65002, LO, port), "2001:db8::1")).await;
        spawn(&d2, dual(peer(65002, 65001, LO, port), "2001:db8::2")).await;

        wait_paths(&t2_v4, pfx4, 1).await;
        wait_paths(&t2_v6, pfx6, 1).await;

        d1.shutdown().await;
        d2.shutdown().await;
    }

    /// Scripted peer holding both colliding connections open: checks which one Iris
    /// (router ID 10.0.0.60) keeps, and that it falls back if the preferred one dies.
    #[tokio::test]
    async fn collision_keeps_connection_of_higher_bgp_id_and_falls_back() {
        for (peer_id, preferred_dies) in [(59, false), (61, false), (59, true), (61, true)] {
            // Probing the wildcard address finds a port that is free on both LO and LO2
            let port = free_port(Ipv4Addr::UNSPECIFIED.into());
            let fake = TcpListener::bind((LO2, port)).await.unwrap();
            let (d, _t) = daemon(60).await;
            spawn(
                &d,
                BgpPeerConfig {
                    listen_addr: Some(SocketAddr::new(LO, port)),
                    local_addr: Some(LO),
                    ..peer(65001, 65002, LO2, port)
                },
            )
            .await;

            let (mut dialed_by_iris, _) = fake.accept().await.unwrap();
            let sock = TcpSocket::new_v4().unwrap();
            sock.bind((LO2, 0).into()).unwrap();
            let mut dialed_by_peer = sock.connect((LO, port).into()).await.unwrap();
            assert!(matches!(
                recv(&mut dialed_by_iris).await,
                BgpMessage::Open(_)
            ));
            assert!(matches!(
                recv(&mut dialed_by_peer).await,
                BgpMessage::Open(_)
            ));

            let (mut preferred, mut other) = if peer_id > 60 {
                (dialed_by_peer, dialed_by_iris)
            } else {
                (dialed_by_iris, dialed_by_peer)
            };
            // An OPEN on the losing connection alone must not make Iris commit to it
            write_message(&mut other, &open(peer_id), true)
                .await
                .unwrap();
            assert!(
                timeout(Duration::from_millis(100), read_message(&mut other, true))
                    .await
                    .is_err()
            );
            if preferred_dies {
                drop(preferred);
                assert!(matches!(recv(&mut other).await, BgpMessage::Keepalive));
            } else {
                write_message(&mut preferred, &open(peer_id), true)
                    .await
                    .unwrap();
                assert!(matches!(
                    recv(&mut other).await,
                    BgpMessage::Notification(NotificationMessage {
                        code: 6,
                        subcode: 7,
                        ..
                    })
                ));
                assert!(matches!(recv(&mut preferred).await, BgpMessage::Keepalive));
            }
            d.shutdown().await;
        }
    }

    /// Other events handled while an UPDATE is only partially received must not desync the stream.
    #[tokio::test]
    async fn fragmented_update_survives_concurrent_events() {
        let port = free_port(LO2);
        let fake = TcpListener::bind((LO2, port)).await.unwrap();
        let (d, t) = daemon(70).await;
        spawn(&d, peer(65001, 65002, LO2, port)).await;

        let (mut s, _) = fake.accept().await.unwrap();
        for msg in [open(71), BgpMessage::Keepalive] {
            write_message(&mut s, &msg, true).await.unwrap();
        }
        // The End-of-RIB marker shows that Iris entered Established
        while !matches!(recv(&mut s).await, BgpMessage::Update(_)) {}

        let update = BgpMessage::Update(UpdateMessage {
            attributes: vec![
                PathAttribute::Origin(BgpOrigin::Igp),
                PathAttribute::AsPath(vec![AsPathSegment::AsSequence(vec![65002])]),
                PathAttribute::NextHop(Ipv4Addr::new(127, 0, 0, 2)),
            ],
            nlri: vec!["203.0.113.0/24".parse().unwrap()],
            ..Default::default()
        });
        let bytes = encode_message(&update, true).unwrap();
        let (head, tail) = bytes.split_at(30);
        s.write_all(head).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await; // let Iris read the first part
        assert!(d.list_protocols().await[0].info.contains("Established"));
        s.write_all(tail).await.unwrap();

        wait_paths(&t, "203.0.113.0/24".parse().unwrap(), 1).await;
        assert!(d.list_protocols().await[0].info.contains("Established"));
        d.shutdown().await;
    }

    #[tokio::test]
    async fn bgp15_static_route_with_no_export_still_advertises_and_bgp18_default_lp_preserved() {
        let port = free_port(LO);
        let (d1, t1) = daemon(81).await;
        let (d2, t2) = daemon(82).await;

        let mut attrs = static_attrs(200);
        // Static route tagged with NO_EXPORT + GRACEFUL_SHUTDOWN:
        // BGP-15: NO_EXPORT pre-filter only blocks BGP-sourced routes, so static route MUST export.
        // BGP-18: Peer without `graceful_shutdown_auto_lp` keeps default LOCAL_PREF=100.
        attrs.ext_attrs.insert(
            ExtAttrKey::BgpCommunity,
            ExtAttrValue::Communities(vec![(65535, 65281), (65535, 0)]),
        );
        let pfx = inject(&t1, "static_noexp", "198.51.100.0/24", attrs).await;

        spawn(&d1, passive(65001, 65002, LO, port)).await;
        spawn(&d2, peer(65002, 65001, LO, port)).await;

        let rt = &wait_paths(&t2, pfx, 1).await[0];
        assert_eq!(
            rt.attrs.ext_attrs.get(&ExtAttrKey::BgpLocalPref),
            Some(&ExtAttrValue::U32(100)),
            "BGP-18: default must not auto-lower LOCAL_PREF on GRACEFUL_SHUTDOWN"
        );
        d1.shutdown().await;
        d2.shutdown().await;
    }

    #[tokio::test]
    async fn bgp19_ipv6_only_peer_does_not_receive_ipv4_routes_and_p0_3_oversized_update_keeps_session_up()
     {
        let port = free_port(LO2);
        let fake = TcpListener::bind((LO2, port)).await.unwrap();
        let (d, t4) = daemon(85).await;
        let _t6 = d.create_table("main6", AddrFamily::Ipv6).await.unwrap();
        // Inject an IPv4 route AND an oversized-community IPv4 route on another test, here test BGP-19:
        inject(&t4, "s4", "203.0.113.0/24", static_attrs(200)).await;
        spawn(
            &d,
            BgpPeerConfig {
                secondary_table: Some("main6".into()),
                secondary_family: Some(AddrFamily::Ipv6),
                secondary_local_addr: Some("2001:db8::1".parse().unwrap()),
                secondary_in_filter: Some(Arc::new(AcceptAllFilter)),
                secondary_out_filter: Some(Arc::new(AcceptAllFilter)),
                ..peer(65001, 65002, LO2, port)
            },
        )
        .await;

        let (mut s, _) = fake.accept().await.unwrap();
        // Peer advertises ONLY IPv6 Unicast MP capability (no IPv4)
        let v6_only_open = BgpMessage::Open(crate::packet::OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 30,
            bgp_id: Ipv4Addr::new(10, 0, 0, 86),
            capabilities: vec![
                BgpCapability::Multiprotocol { afi: 2, safi: 1 },
                BgpCapability::FourOctetAsn(65002),
            ],
        });
        write_message(&mut s, &v6_only_open, true).await.unwrap();
        write_message(&mut s, &BgpMessage::Keepalive, true)
            .await
            .unwrap();
        // Drain OPEN + KEEPALIVE + IPv6 EoR; ensure NO IPv4 NLRI is sent!
        for _ in 0..3 {
            if let BgpMessage::Update(u) = recv(&mut s).await {
                assert!(
                    u.nlri.is_empty(),
                    "BGP-19: IPv4 NLRI must not be sent to IPv6-only peer"
                );
            }
        }
        assert!(d.list_protocols().await[0].info.contains("Established"));
        d.shutdown().await;
    }

    #[tokio::test]
    async fn rev9_rev10_rev11_bgp_non_addpath_bestpath_export_med_nh_and_dynamic_no_export() {
        // 1. REV-9: Local add_path_tx=true, remote does NOT negotiate Add-Path RX.
        // Adding a worse path must NOT overwrite the better path, and withdrawing the worse
        // path must NOT withdraw the prefix!
        let port = free_port(LO2);
        let fake = TcpListener::bind((LO2, port)).await.unwrap();
        let (d, tbl) = daemon(91).await;
        let ch = tbl
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("src_multi")
            })
            .await
            .unwrap();
        let pfx: NetAddr = "198.51.100.0/24".parse().unwrap();
        // Better path (pref 200, community (65001, 10))
        let mut better = RouteAttrs::new(200, RouteSource::Static, RouteDest::Blackhole);
        better.ext_attrs.insert(
            ExtAttrKey::BgpCommunity,
            ExtAttrValue::Communities(vec![(65001, 10)]),
        );
        ch.update(RouteEntry::new(
            pfx,
            RouteSourceId::new("src_better", 1),
            Arc::new(better),
        ))
        .await
        .unwrap();

        spawn(
            &d,
            BgpPeerConfig {
                add_path_tx: true,
                ..peer(65001, 65002, LO2, port)
            },
        )
        .await;

        let (mut s, _) = fake.accept().await.unwrap();
        let open_no_ap = BgpMessage::Open(crate::packet::OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 30,
            bgp_id: Ipv4Addr::new(10, 0, 0, 92),
            capabilities: vec![
                BgpCapability::Multiprotocol { afi: 1, safi: 1 },
                BgpCapability::FourOctetAsn(65002),
            ],
        });
        write_message(&mut s, &open_no_ap, true).await.unwrap();
        write_message(&mut s, &BgpMessage::Keepalive, true)
            .await
            .unwrap();
        let mut saw_better_comm = false;
        for _ in 0..5 {
            if let BgpMessage::Update(u) = recv(&mut s).await {
                if u.nlri.is_empty() {
                    break; // EoR
                }
                if u.attributes
                    .contains(&PathAttribute::Communities(vec![(65001, 10)]))
                {
                    saw_better_comm = true;
                }
            }
        }
        assert!(
            saw_better_comm,
            "REV-9: better path (community 65001:10) must be advertised initially"
        );

        // Now add a worse path (pref 100, community (65001, 99)) and withdraw it — peer must receive NO overwrite and NO withdraw!
        let mut worse = RouteAttrs::new(100, RouteSource::Static, RouteDest::Blackhole);
        worse.ext_attrs.insert(
            ExtAttrKey::BgpCommunity,
            ExtAttrValue::Communities(vec![(65001, 99)]),
        );
        ch.update(RouteEntry::new(
            pfx,
            RouteSourceId::new("src_worse", 2),
            Arc::new(worse),
        ))
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
        ch.withdraw(pfx, RouteSourceId::new("src_worse", 2))
            .await
            .unwrap();
        let extra =
            tokio::time::timeout(Duration::from_millis(150), read_message(&mut s, true)).await;
        assert!(
            extra.is_err(),
            "REV-9: adding/withdrawing a worse path must not overwrite or withdraw better path, got {extra:?}"
        );
        d.shutdown().await;

        // 2. REV-10: Export filter setting bgp_med & bgp_next_hop on an eBGP-learned BGP route
        // MUST emit both MED and explicit NEXT_HOP on eBGP!
        let port2 = free_port(LO2);
        let fake2 = TcpListener::bind((LO2, port2)).await.unwrap();
        let (d2, tbl2) = daemon(93).await;
        let mut ebgp_rt = RouteAttrs::new(
            100,
            RouteSource::Bgp,
            RouteDest::Unicast(vec![iris_types::Nexthop::via("192.0.2.1".parse().unwrap())].into()),
        );
        ebgp_rt
            .ext_attrs
            .insert(ExtAttrKey::BgpIsEbgp, ExtAttrValue::Bool(true));
        ebgp_rt
            .ext_attrs
            .insert(ExtAttrKey::BgpMed, ExtAttrValue::U32(500));
        ebgp_rt
            .ext_attrs
            .insert(ExtAttrKey::BgpMedExternal, ExtAttrValue::Bool(true));
        ebgp_rt.ext_attrs.insert(
            ExtAttrKey::BgpNextHop,
            ExtAttrValue::Ip("192.0.2.1".parse().unwrap()),
        );
        inject(&tbl2, "upstream_ebgp", "203.0.113.0/24", ebgp_rt).await;

        let out_f = Arc::new(
            iris_filter::DslFilter::compile(
                "set_med_nh",
                "bgp_med = 42; bgp_next_hop = 192.0.2.99; accept;",
                iris_filter::FilterAction::Reject,
                None,
            )
            .unwrap(),
        );
        spawn(
            &d2,
            BgpPeerConfig {
                out_filter: out_f,
                ..peer(65001, 65003, LO2, port2)
            },
        )
        .await;
        let (mut s2, _) = fake2.accept().await.unwrap();
        let open2 = BgpMessage::Open(crate::packet::OpenMessage {
            version: 4,
            my_as: 65003,
            hold_time: 30,
            bgp_id: Ipv4Addr::new(10, 0, 0, 94),
            capabilities: vec![
                BgpCapability::Multiprotocol { afi: 1, safi: 1 },
                BgpCapability::FourOctetAsn(65003),
            ],
        });
        write_message(&mut s2, &open2, true).await.unwrap();
        write_message(&mut s2, &BgpMessage::Keepalive, true)
            .await
            .unwrap();
        let mut saw_rev10 = false;
        for _ in 0..5 {
            if let BgpMessage::Update(u) = recv(&mut s2).await {
                if u.nlri.is_empty() {
                    break;
                }
                if u.attributes.contains(&PathAttribute::Med(42))
                    && u.attributes
                        .contains(&PathAttribute::NextHop(Ipv4Addr::new(192, 0, 2, 99)))
                {
                    saw_rev10 = true;
                }
            }
        }
        assert!(
            saw_rev10,
            "REV-10: export filter bgp_med=42 & bgp_next_hop=192.0.2.99 must take effect on eBGP BGP route"
        );
        d2.shutdown().await;

        // 3. REV-11: Dynamic neighbor range (`peer_as = 0`) MUST NOT leak NO_EXPORT BGP route to eBGP peer
        let port3 = free_port(LO);
        let (d3, tbl3) = daemon(95).await;
        let mut noexp_rt = RouteAttrs::new(
            100,
            RouteSource::Bgp,
            RouteDest::Unicast(vec![iris_types::Nexthop::via("192.0.2.1".parse().unwrap())].into()),
        );
        noexp_rt.ext_attrs.insert(
            ExtAttrKey::BgpCommunity,
            ExtAttrValue::Communities(vec![(65535, 65281)]),
        );
        inject(&tbl3, "ibgp_src", "198.18.0.0/24", noexp_rt).await;
        spawn(
            &d3,
            BgpPeerConfig {
                peer_as: 0,
                peer_range: Some("127.0.0.0/8".parse().unwrap()),
                ..passive(65001, 0, LO, port3)
            },
        )
        .await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut c3 = tokio::net::TcpStream::connect((LO, port3)).await.unwrap();
        let open3 = BgpMessage::Open(crate::packet::OpenMessage {
            version: 4,
            my_as: 65099,
            hold_time: 30,
            bgp_id: Ipv4Addr::new(10, 0, 0, 96),
            capabilities: vec![
                BgpCapability::Multiprotocol { afi: 1, safi: 1 },
                BgpCapability::FourOctetAsn(65099),
            ],
        });
        write_message(&mut c3, &open3, true).await.unwrap();
        write_message(&mut c3, &BgpMessage::Keepalive, true)
            .await
            .unwrap();
        for _ in 0..4 {
            if let BgpMessage::Update(u) = recv(&mut c3).await {
                assert!(
                    u.nlri.is_empty(),
                    "REV-11: NO_EXPORT BGP route must not leak to dynamic eBGP neighbor range peer, got {:?}",
                    u.nlri
                );
                break; // EoR reached without leaking
            }
        }
        d3.shutdown().await;
    }

    #[tokio::test]
    async fn rev26_bidirectional_bulk_sync_and_rev29_import_med_not_leaked_on_ebgp() {
        // REV-29: MED set in an import filter (even on a static route) must NOT be sent on regular eBGP
        let port_med = free_port(LO2);
        let fake_med = TcpListener::bind((LO2, port_med)).await.unwrap();
        let (dm, tm) = daemon(97).await;
        let in_med_f = Arc::new(
            iris_filter::DslFilter::compile(
                "in_med",
                "bgp_med = 77; accept;",
                iris_filter::FilterAction::Reject,
                None,
            )
            .unwrap(),
        );
        let ch_m = tm
            .attach_channel(ChannelConfig {
                in_filter: in_med_f,
                export_enabled: false,
                ..ChannelConfig::new("static_in_med")
            })
            .await
            .unwrap();
        ch_m.update(RouteEntry::new(
            "198.51.100.0/24".parse().unwrap(),
            RouteSourceId::new("static_in_med", 0),
            Arc::new(RouteAttrs::new(
                200,
                RouteSource::Static,
                RouteDest::Blackhole,
            )),
        ))
        .await
        .unwrap();
        spawn(&dm, peer(65001, 65004, LO2, port_med)).await;
        let (mut sm, _) = fake_med.accept().await.unwrap();
        let open_m = BgpMessage::Open(crate::packet::OpenMessage {
            version: 4,
            my_as: 65004,
            hold_time: 30,
            bgp_id: Ipv4Addr::new(10, 0, 0, 98),
            capabilities: vec![
                BgpCapability::Multiprotocol { afi: 1, safi: 1 },
                BgpCapability::FourOctetAsn(65004),
            ],
        });
        write_message(&mut sm, &open_m, true).await.unwrap();
        write_message(&mut sm, &BgpMessage::Keepalive, true)
            .await
            .unwrap();
        let mut saw_nlri = false;
        for _ in 0..5 {
            if let BgpMessage::Update(u) = recv(&mut sm).await {
                if u.nlri.is_empty() {
                    break;
                }
                saw_nlri = true;
                assert!(
                    !u.attributes
                        .iter()
                        .any(|a| matches!(a, PathAttribute::Med(_))),
                    "REV-29: MED set in import filter must NOT propagate to regular eBGP, got {:?}",
                    u.attributes
                );
            }
        }
        assert!(saw_nlri);
        dm.shutdown().await;

        // REV-26: Two Iris BGP peers each holding 3,000 unique routes sync bidirectionally without deadlock
        let p1 = free_port(LO);
        let p2 = free_port(LO2);
        let (d1, t1) = daemon(101).await;
        let (d2, t2) = daemon(102).await;
        let ch1 = t1
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("bulk1")
            })
            .await
            .unwrap();
        let ch2 = t2
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("bulk2")
            })
            .await
            .unwrap();
        let count = 3_000usize;
        for i in 0..count {
            let b1 = ((i >> 8) & 0xFF) as u8;
            let b2 = (i & 0xFF) as u8;
            let n1 =
                NetAddr::V4(ipnet::Ipv4Net::new(Ipv4Addr::new(10, 10 + b1, b2, 0), 24).unwrap());
            let n2 =
                NetAddr::V4(ipnet::Ipv4Net::new(Ipv4Addr::new(10, 140 + b1, b2, 0), 24).unwrap());
            // Give each route a distinct community so packed UPDATEs cannot collapse into a single frame
            let mut a1 = RouteAttrs::new(200, RouteSource::Static, RouteDest::Blackhole);
            a1.ext_attrs.insert(
                ExtAttrKey::BgpCommunity,
                ExtAttrValue::Communities(vec![(65001, (i % 64) as u16)]),
            );
            let mut a2 = RouteAttrs::new(200, RouteSource::Static, RouteDest::Blackhole);
            a2.ext_attrs.insert(
                ExtAttrKey::BgpCommunity,
                ExtAttrValue::Communities(vec![(65002, (i % 64) as u16)]),
            );
            ch1.update(RouteEntry::new(
                n1,
                RouteSourceId::new("bulk1", 0),
                Arc::new(a1),
            ))
            .await
            .unwrap();
            ch2.update(RouteEntry::new(
                n2,
                RouteSourceId::new("bulk2", 0),
                Arc::new(a2),
            ))
            .await
            .unwrap();
        }
        spawn(
            &d1,
            BgpPeerConfig {
                listen_addr: Some(SocketAddr::new(LO, p1)),
                local_addr: Some(LO),
                ..peer(65001, 65002, LO2, p2)
            },
        )
        .await;
        spawn(
            &d2,
            BgpPeerConfig {
                listen_addr: Some(SocketAddr::new(LO2, p2)),
                local_addr: Some(LO2),
                ..peer(65002, 65001, LO, p1)
            },
        )
        .await;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let s1 = t1.stats().await.unwrap().prefix_count;
            let s2 = t2.stats().await.unwrap().prefix_count;
            if s1 >= count * 2 && s2 >= count * 2 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "REV-26: bidirectional bulk sync stalled (t1={s1}, t2={s2}, expected {})",
                count * 2
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        d1.shutdown().await;
        d2.shutdown().await;
    }

    #[tokio::test]
    async fn rev35_streaming_initial_dump_and_route_refresh_exceeding_watermark() {
        use crate::packet::{RR_SUBTYPE_BORR, RR_SUBTYPE_EORR, RR_SUBTYPE_NORMAL, SAFI_UNICAST};
        use std::collections::HashSet;

        let fake_listener = tokio::net::TcpListener::bind(SocketAddr::new(LO2, 0))
            .await
            .unwrap();
        let peer_port = fake_listener.local_addr().unwrap().port();

        let (dm, tbl) = daemon(135).await;
        let ch = tbl
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("bulk_rev35")
            })
            .await
            .unwrap();

        // Install 2,500 unique-attribute routes (~750 KiB on wire > 512 KiB TX_STREAM_LOW_WATERMARK,
        // spanning 5 streaming chunks of 512 prefixes) so initial dump & Route-Refresh must stream.
        let total_routes = 2_500usize;
        for i in 0..total_routes {
            let b1 = ((i >> 8) & 0xFF) as u8;
            let b2 = (i & 0xFF) as u8;
            let net =
                NetAddr::V4(ipnet::Ipv4Net::new(Ipv4Addr::new(10, 200 + b1, b2, 0), 24).unwrap());
            let mut attrs = RouteAttrs::new(200, RouteSource::Static, RouteDest::Blackhole);
            // 50 unique communities per prefix (~200+ bytes each) so routes cannot pack together
            let comms: Vec<(u16, u16)> = (0..50u16)
                .map(|c| (65001, (i as u16).wrapping_add(c)))
                .collect();
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpCommunity, ExtAttrValue::Communities(comms));
            ch.update(RouteEntry::new(
                net,
                RouteSourceId::new("bulk_rev35", 0),
                Arc::new(attrs),
            ))
            .await
            .unwrap();
        }

        spawn(&dm, peer(65001, 65002, LO2, peer_port)).await;
        let (mut stream, _) = fake_listener.accept().await.unwrap();

        // Complete OPEN + KEEPALIVE handshake advertising Enhanced Route Refresh
        let open = BgpMessage::Open(crate::packet::OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 30,
            bgp_id: Ipv4Addr::new(10, 0, 0, 136),
            capabilities: vec![
                BgpCapability::Multiprotocol { afi: 1, safi: 1 },
                BgpCapability::RouteRefresh,
                BgpCapability::EnhancedRouteRefresh,
                BgpCapability::FourOctetAsn(65002),
            ],
        });
        write_message(&mut stream, &open, true).await.unwrap();
        write_message(&mut stream, &BgpMessage::Keepalive, true)
            .await
            .unwrap();

        // 1. Receive streamed initial dump until End-of-RIB
        let mut init_prefixes = HashSet::new();
        let mut saw_eor = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        while tokio::time::Instant::now() < deadline {
            match recv(&mut stream).await {
                BgpMessage::Update(u) => {
                    if u.is_end_of_rib_for(1, SAFI_UNICAST) {
                        saw_eor = true;
                        break;
                    }
                    for n in u.nlri {
                        init_prefixes.insert(n);
                    }
                }
                BgpMessage::Open(_) | BgpMessage::Keepalive => {}
                other => panic!("unexpected BGP message during initial dump: {other:?}"),
            }
        }
        assert!(
            saw_eor,
            "REV-35: must receive End-of-RIB after streamed initial dump"
        );
        assert_eq!(
            init_prefixes.len(),
            total_routes,
            "REV-35: streamed initial dump must deliver all {total_routes} unique prefixes"
        );

        // 2. Request Route-Refresh and verify streamed BoRR -> all 2,500 prefixes -> EoRR
        write_message(
            &mut stream,
            &BgpMessage::RouteRefresh {
                afi: 1,
                subtype: RR_SUBTYPE_NORMAL,
                safi: SAFI_UNICAST,
            },
            true,
        )
        .await
        .unwrap();

        let mut rr_prefixes = HashSet::new();
        let mut saw_borr = false;
        let mut saw_eorr = false;
        let rr_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        while tokio::time::Instant::now() < rr_deadline {
            match recv(&mut stream).await {
                BgpMessage::RouteRefresh { subtype, .. } if subtype == RR_SUBTYPE_BORR => {
                    saw_borr = true;
                }
                BgpMessage::RouteRefresh { subtype, .. } if subtype == RR_SUBTYPE_EORR => {
                    saw_eorr = true;
                    break;
                }
                BgpMessage::Update(u) => {
                    for n in u.nlri {
                        rr_prefixes.insert(n);
                    }
                }
                BgpMessage::Keepalive => {}
                other => panic!("unexpected BGP message during Route-Refresh: {other:?}"),
            }
        }
        assert!(
            saw_borr,
            "REV-35: expected BoRR before streamed Route-Refresh"
        );
        assert!(
            saw_eorr,
            "REV-35: expected EoRR after streamed Route-Refresh"
        );
        assert_eq!(
            rr_prefixes.len(),
            total_routes,
            "REV-35: streamed Route-Refresh must re-deliver all {total_routes} prefixes"
        );

        dm.shutdown().await;
    }

    #[tokio::test]
    async fn rev37_slow_established_peer_receives_large_live_burst_and_coalesces_flaps() {
        use crate::packet::SAFI_UNICAST;
        use std::collections::HashMap;

        let fake_listener = tokio::net::TcpListener::bind(SocketAddr::new(LO2, 0))
            .await
            .unwrap();
        let peer_port = fake_listener.local_addr().unwrap().port();

        let (dm, tbl) = daemon(137).await;
        let ch = tbl
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("live_rev37")
            })
            .await
            .unwrap();

        // 1. Establish BGP session FIRST while the table is empty
        spawn(&dm, peer(65001, 65002, LO2, peer_port)).await;
        let (mut stream, _) = fake_listener.accept().await.unwrap();
        let open = BgpMessage::Open(crate::packet::OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 30,
            bgp_id: Ipv4Addr::new(10, 0, 0, 138),
            capabilities: vec![
                BgpCapability::Multiprotocol { afi: 1, safi: 1 },
                BgpCapability::FourOctetAsn(65002),
            ],
        });
        write_message(&mut stream, &open, true).await.unwrap();
        write_message(&mut stream, &BgpMessage::Keepalive, true)
            .await
            .unwrap();

        // Wait for initial End-of-RIB so we are strictly testing post-Established live bursts
        let eor_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            assert!(
                tokio::time::Instant::now() < eor_deadline,
                "timed out waiting for initial EoR"
            );
            match recv(&mut stream).await {
                BgpMessage::Update(u) if u.is_end_of_rib_for(1, SAFI_UNICAST) => break,
                BgpMessage::Open(_) | BgpMessage::Keepalive => {}
                other => panic!("unexpected message before initial EoR: {other:?}"),
            }
        }

        // 2. While the peer is NOT reading yet, inject a large live burst of 3,000 unique-attribute
        //    routes (~800 KiB > 512 KiB TX_STREAM_LOW_WATERMARK), flap prefix 0 five times, and
        //    withdraw the last 10 prefixes immediately.
        let total = 3_000usize;
        let withdraw_tail = 10usize;
        let pfx_of = |i: usize| {
            let b1 = ((i >> 8) & 0xFF) as u8;
            let b2 = (i & 0xFF) as u8;
            NetAddr::V4(ipnet::Ipv4Net::new(Ipv4Addr::new(10, 160 + b1, b2, 0), 24).unwrap())
        };
        for i in 0..total {
            let mut attrs = RouteAttrs::new(200, RouteSource::Static, RouteDest::Blackhole);
            let comms: Vec<(u16, u16)> = (0..50u16)
                .map(|c| (65001, (i as u16).wrapping_add(c)))
                .collect();
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpCommunity, ExtAttrValue::Communities(comms));
            ch.update(RouteEntry::new(
                pfx_of(i),
                RouteSourceId::new("live_rev37", 0),
                Arc::new(attrs),
            ))
            .await
            .unwrap();
        }
        // Flap prefix 0 several times; final community tag is (65099, 999)
        for rev in 1u16..=5 {
            let mut attrs = RouteAttrs::new(200, RouteSource::Static, RouteDest::Blackhole);
            let mut comms: Vec<(u16, u16)> = (0..50u16).map(|c| (65001, c)).collect();
            comms.push((65099, if rev == 5 { 999 } else { rev }));
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpCommunity, ExtAttrValue::Communities(comms));
            ch.update(RouteEntry::new(
                pfx_of(0),
                RouteSourceId::new("live_rev37", 0),
                Arc::new(attrs),
            ))
            .await
            .unwrap();
        }
        for i in (total - withdraw_tail)..total {
            ch.withdraw(pfx_of(i), RouteSourceId::new("live_rev37", 0))
                .await
                .unwrap();
        }

        // 3. Slowly drain all live UPDATEs on the Established session (no disconnect / no Cease!)
        let expected_live = total - withdraw_tail;
        let mut peer_table: HashMap<NetAddr, Vec<(u16, u16)>> = HashMap::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        let mut msg_idx = 0usize;
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(200), recv(&mut stream)).await {
                Ok(BgpMessage::Update(u)) => {
                    for w in u.withdrawn_routes {
                        peer_table.remove(&NetAddr::V4(w));
                    }
                    let comms = u
                        .attributes
                        .iter()
                        .find_map(|a| match a {
                            PathAttribute::Communities(c) => Some(c.clone()),
                            _ => None,
                        })
                        .unwrap_or_default();
                    for n in u.nlri {
                        peer_table.insert(NetAddr::V4(n), comms.clone());
                    }
                    msg_idx += 1;
                    // Throttle reading periodically to simulate a slow receiver
                    if msg_idx.is_multiple_of(128) {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    if peer_table.len() == expected_live
                        && peer_table
                            .get(&pfx_of(0))
                            .is_some_and(|c| c.contains(&(65099, 999)))
                    {
                        break;
                    }
                }
                Ok(BgpMessage::Keepalive) => {}
                Ok(BgpMessage::Notification(n)) => {
                    panic!(
                        "REV-37: slow Established peer must NOT receive NOTIFICATION ({}, {}) on live burst!",
                        n.code, n.subcode
                    );
                }
                Ok(other) => panic!("unexpected BGP message: {other:?}"),
                Err(_) => {
                    if peer_table.len() == expected_live
                        && peer_table
                            .get(&pfx_of(0))
                            .is_some_and(|c| c.contains(&(65099, 999)))
                    {
                        break;
                    }
                }
            }
        }
        assert_eq!(
            peer_table.len(),
            expected_live,
            "REV-37: slow peer must converge to all {expected_live} live routes without Cease disconnect"
        );
        assert!(
            peer_table
                .get(&pfx_of(0))
                .is_some_and(|c| c.contains(&(65099, 999))),
            "REV-37: flapped prefix 0 must converge to its latest state (65099:999)"
        );
        for i in (total - withdraw_tail)..total {
            assert!(
                !peer_table.contains_key(&pfx_of(i)),
                "REV-37: withdrawn prefix {i} must not remain in peer table"
            );
        }

        dm.shutdown().await;
    }

    #[tokio::test]
    async fn rev40_live_mass_withdraw_packs_into_4096b_updates_over_tcp() {
        use crate::packet::SAFI_UNICAST;
        use std::collections::HashSet;

        // Setup: Fake upstream peer -> Iris daemon -> Fake downstream peer (default TCP buffers!)
        let up_listener = tokio::net::TcpListener::bind(SocketAddr::new(LO2, 0))
            .await
            .unwrap();
        let up_port = up_listener.local_addr().unwrap().port();
        let down_listener = tokio::net::TcpListener::bind(SocketAddr::new(LO2, 0))
            .await
            .unwrap();
        let down_port = down_listener.local_addr().unwrap().port();

        let (dm, _tbl) = daemon(140).await;
        spawn(
            &dm,
            BgpPeerConfig {
                name: "upstream_rev40".into(),
                ..peer(65001, 65002, LO2, up_port)
            },
        )
        .await;
        spawn(
            &dm,
            BgpPeerConfig {
                name: "downstream_rev40".into(),
                ..peer(65001, 65003, LO2, down_port)
            },
        )
        .await;

        let (mut up_stream, _) = up_listener.accept().await.unwrap();
        let (mut down_stream, _) = down_listener.accept().await.unwrap();

        // Handshake both fake peers
        let open_up = BgpMessage::Open(crate::packet::OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 30,
            bgp_id: Ipv4Addr::new(10, 0, 0, 141),
            capabilities: vec![
                BgpCapability::Multiprotocol { afi: 1, safi: 1 },
                BgpCapability::FourOctetAsn(65002),
            ],
        });
        write_message(&mut up_stream, &open_up, true).await.unwrap();
        write_message(&mut up_stream, &BgpMessage::Keepalive, true)
            .await
            .unwrap();

        let open_down = BgpMessage::Open(crate::packet::OpenMessage {
            version: 4,
            my_as: 65003,
            hold_time: 30,
            bgp_id: Ipv4Addr::new(10, 0, 0, 142),
            capabilities: vec![
                BgpCapability::Multiprotocol { afi: 1, safi: 1 },
                BgpCapability::FourOctetAsn(65003),
            ],
        });
        write_message(&mut down_stream, &open_down, true)
            .await
            .unwrap();
        write_message(&mut down_stream, &BgpMessage::Keepalive, true)
            .await
            .unwrap();

        // Drain downstream initial OPEN/KEEPALIVE/EoR
        let init_dl = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            assert!(tokio::time::Instant::now() < init_dl);
            match recv(&mut down_stream).await {
                BgpMessage::Update(u) if u.is_end_of_rib_for(1, SAFI_UNICAST) => break,
                BgpMessage::Open(_) | BgpMessage::Keepalive => {}
                other => panic!("unexpected downstream message: {other:?}"),
            }
        }

        // Upstream advertises 3,000 IPv4 /24 routes (packed in 3 UPDATEs)
        let total = 3_000usize;
        let base_attrs = vec![
            PathAttribute::Origin(BgpOrigin::Igp),
            PathAttribute::AsPath(vec![crate::packet::AsSegment::AsSequence(vec![65002])]),
            PathAttribute::NextHop(Ipv4Addr::new(127, 0, 0, 2)),
        ];
        for chunk_start in (0..total).step_by(500) {
            let nlri: Vec<ipnet::Ipv4Net> = (chunk_start..(chunk_start + 500).min(total))
                .map(|i| {
                    let b1 = ((i >> 8) & 0xFF) as u8;
                    let b2 = (i & 0xFF) as u8;
                    ipnet::Ipv4Net::new(Ipv4Addr::new(10, 180 + b1, b2, 0), 24).unwrap()
                })
                .collect();
            write_message(
                &mut up_stream,
                &BgpMessage::Update(UpdateMessage {
                    withdrawn_routes: Vec::new(),
                    withdrawn_path_ids: Vec::new(),
                    attributes: base_attrs.clone(),
                    nlri,
                    nlri_path_ids: Vec::new(),
                }),
                true,
            )
            .await
            .unwrap();
        }

        // Wait until downstream receives all 3,000 announcements
        let mut live_prefixes: HashSet<ipnet::Ipv4Net> = HashSet::new();
        let adv_dl = tokio::time::Instant::now() + Duration::from_secs(10);
        while live_prefixes.len() < total {
            assert!(
                tokio::time::Instant::now() < adv_dl,
                "timed out waiting for downstream announcements (got {})",
                live_prefixes.len()
            );
            match recv(&mut down_stream).await {
                BgpMessage::Update(u) => {
                    for n in u.nlri {
                        live_prefixes.insert(n);
                    }
                }
                BgpMessage::Keepalive => {}
                other => panic!("unexpected downstream message during announce: {other:?}"),
            }
        }

        // Now drop the upstream TCP session -> Iris flushes all 3,000 routes atomically ->
        // downstream must receive all 3,000 withdrawals PACKED into very few 4096B UPDATE PDUs!
        drop(up_stream);

        let mut withdraw_msg_count = 0usize;
        let wd_dl = tokio::time::Instant::now() + Duration::from_secs(10);
        while !live_prefixes.is_empty() {
            assert!(
                tokio::time::Instant::now() < wd_dl,
                "timed out waiting for withdrawals ({} remaining)",
                live_prefixes.len()
            );
            match recv(&mut down_stream).await {
                BgpMessage::Update(u) => {
                    if !u.withdrawn_routes.is_empty() {
                        withdraw_msg_count += 1;
                        for w in u.withdrawn_routes {
                            live_prefixes.remove(&w);
                        }
                    }
                }
                BgpMessage::Keepalive => {}
                other => panic!("unexpected downstream message during withdraw: {other:?}"),
            }
        }
        assert!(
            withdraw_msg_count <= 10,
            "REV-40: 3,000 mass withdrawals over live TCP must pack into <= 10 UPDATE PDUs (ideal ~3), got {withdraw_msg_count}"
        );

        dm.shutdown().await;
    }

    fn ext(route: &RouteEntry, key: ExtAttrKey) -> Option<&ExtAttrValue> {
        route.attrs.ext_attrs.get(&key)
    }

    #[tokio::test]
    async fn rfc8277_the_middle_router_swaps_labels() {
        let (port1, port2) = (free_port(LO), free_port(LO));
        let (d1, t1) = daemon(75).await;
        let (d2, t2) = daemon(76).await;
        let (d3, t3) = daemon(77).await;
        let labeled = |cfg: BgpPeerConfig| BgpPeerConfig {
            labeled: true,
            ..cfg
        };
        let pfx = inject(&t1, "s1", "203.0.113.0/24", static_attrs(200)).await;
        spawn(&d1, labeled(passive(65101, 65102, LO, port1))).await;
        spawn(&d2, labeled(peer(65102, 65101, LO, port1))).await;
        spawn(&d2, labeled(passive(65102, 65103, LO, port2))).await;
        spawn(&d3, labeled(peer(65103, 65102, LO, port2))).await;
        let labels = |route: &RouteEntry| match &route.attrs.dest {
            RouteDest::Unicast(hops) => hops[0].labels.clone(),
            other => panic!("{other:?}"),
        };

        // It ends at the first router, which wants no label (implicit null).
        let middle = &wait_paths(&t2, pfx, 1).await[0];
        assert_eq!(
            ext(middle, ExtAttrKey::BgpLabel),
            Some(&ExtAttrValue::U32(3))
        );
        assert!(labels(middle).is_empty());
        let last = &wait_paths(&t3, pfx, 1).await[0];
        let table = d2.labels().await;
        let entry = table.list().pop().unwrap();
        assert_eq!(labels(last), [entry.label]);
        assert_eq!(entry.hops.unwrap()[0].gateway, Some(LO));

        d1.shutdown().await;
        wait_paths(&t3, pfx, 0).await;
        assert!(table.list().is_empty());
        d2.shutdown().await;
        d3.shutdown().await;
    }

    #[tokio::test]
    async fn rfc9252_packets_go_to_the_segment_of_the_next_hop() {
        let ports: Vec<u16> = (0..3).map(|_| free_port(LO)).collect();
        let (d1, t1) = daemon(81).await;
        let (d2, _t2) = daemon(82).await;
        let (d3, t3) = daemon(83).await;
        let (d4, t4) = daemon(84).await;
        let mut v6 = Vec::new();
        for d in [&d2, &d3, &d4] {
            v6.push(d.create_table("main6", AddrFamily::Ipv6).await.unwrap());
        }
        let segment = |address: &str| iris_types::Sid {
            address: address.parse().unwrap(),
            action: iris_types::SidAction::EndDt4(10),
            next: None,
            psp: false,
        };
        let with = |cfg: BgpPeerConfig, own: Option<&str>| BgpPeerConfig {
            srv6: true,
            srv6_sid: own.map(segment),
            other_table: Some("main6".into()),
            ..cfg
        };
        let to_client = BgpPeerConfig {
            rr_client: true,
            next_hop_self: NextHopScope::Never,
            ..passive(65101, 65101, LO, ports[1])
        };
        // The second one reflects the route to the third, and is the next hop for the fourth.
        let pfx = inject(&t1, "s1", "203.0.113.0/24", static_attrs(200)).await;
        let own = Some("fc00:1::4");
        // An address of its own, to tell the next hops apart
        let first: IpAddr = "127.0.0.81".parse().unwrap();
        let to_second = BgpPeerConfig {
            local_addr: Some(first),
            listen_addr: Some(SocketAddr::new(first, ports[0])),
            ..passive(65101, 65101, LO, ports[0])
        };
        spawn(&d1, with(to_second, own)).await;
        let from = with(peer(65101, 65101, first, ports[0]), None);
        spawn(
            &d2,
            BgpPeerConfig {
                name: "up".into(),
                ..from
            },
        )
        .await;
        spawn(&d2, with(to_client, Some("fc00:2::4"))).await;
        spawn(
            &d2,
            with(passive(65101, 65104, LO, ports[2]), Some("fc00:2::4")),
        )
        .await;
        spawn(&d3, with(peer(65101, 65101, LO, ports[1]), None)).await;
        spawn(&d4, with(peer(65104, 65101, LO, ports[2]), None)).await;

        let hop = |i: u8| Nexthop::via_dev(format!("fe80::{i}").parse().unwrap(), "e0");
        for (table, i) in v6.iter().zip(1..) {
            for locator in ["fc00:1::/64", "fc00:2::/64"] {
                let mut attrs = static_attrs(200);
                attrs.dest = RouteDest::Unicast(vec![hop(i)].into());
                inject(table, locator, locator, attrs).await;
            }
            // Without a route to the segment, the packets have nowhere to go.
            if i == 1 {
                let route = &wait_paths(&t3, pfx, 1).await[0];
                assert_eq!(route.attrs.dest, RouteDest::Unreachable);
            }
        }
        for (table, i, sid) in [(&t3, 2, "fc00:1::4"), (&t4, 3, "fc00:2::4")] {
            let mut expected = hop(i);
            expected.segments.push(sid.parse().unwrap());
            let expected = RouteDest::Unicast(vec![expected].into());
            timeout(Duration::from_secs(4), async {
                while wait_paths(table, pfx, 1).await[0].attrs.dest != expected {
                    eprintln!("{:?}", wait_paths(table, pfx, 1).await[0].attrs);
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("no packets to {sid}"));
        }
        for d in [d1, d2, d3, d4] {
            d.shutdown().await;
        }
    }

    #[tokio::test]
    async fn confederation_is_one_as_to_the_outside_and_keeps_aigp_inside() {
        let (port1, port2) = (free_port(LO), free_port(LO));
        let (d1, t1) = daemon(71).await;
        let (d2, t2) = daemon(72).await;
        let (d3, t3) = daemon(73).await;
        let member = |cfg: BgpPeerConfig| BgpPeerConfig {
            confederation: Some(65000),
            confederation_member: true,
            ..cfg
        };
        let mut attrs = static_attrs(200);
        attrs.igp_metric = Some(30);
        attrs
            .ext_attrs
            .insert(ExtAttrKey::BgpLocalPref, ExtAttrValue::U32(250));
        let pfx = inject(&t1, "s1", "203.0.113.0/24", attrs).await;
        spawn(
            &d1,
            BgpPeerConfig {
                aigp: Some(iris_types::AigpMode::Originate),
                ..member(passive(65101, 65102, LO, port1))
            },
        )
        .await;
        spawn(&d2, member(peer(65102, 65101, LO, port1))).await;
        spawn(
            &d2,
            BgpPeerConfig {
                confederation: Some(65000),
                ..passive(65102, 65003, LO, port2)
            },
        )
        .await;
        // The outside only knows AS 65000.
        spawn(&d3, peer(65003, 65000, LO, port2)).await;

        let inside = &wait_paths(&t2, pfx, 1).await[0];
        let path = |segs| Some(ExtAttrValue::AsPath(segs));
        assert_eq!(
            ext(inside, ExtAttrKey::BgpAsPath).cloned(),
            path(vec![AsPathSegment::ConfedSequence(vec![65101])])
        );
        assert_eq!(
            ext(inside, ExtAttrKey::BgpAigp),
            Some(&ExtAttrValue::U64(30))
        );
        assert_eq!(
            ext(inside, ExtAttrKey::BgpLocalPref),
            Some(&ExtAttrValue::U32(250))
        );
        assert_eq!(
            ext(inside, ExtAttrKey::BgpIsEbgp),
            Some(&ExtAttrValue::Bool(false))
        );
        let outside = &wait_paths(&t3, pfx, 1).await[0];
        assert_eq!(
            ext(outside, ExtAttrKey::BgpAsPath).cloned(),
            path(vec![AsPathSegment::AsSequence(vec![65000])])
        );
        assert_eq!(ext(outside, ExtAttrKey::BgpAigp), None);
        for d in [d1, d2, d3] {
            d.shutdown().await;
        }
    }

    #[tokio::test]
    async fn rfc9494_keeps_routes_as_last_resort_until_the_stale_time_ends() {
        let port = free_port(LO);
        let (d, table) = daemon(74).await;
        let cfg = BgpPeerConfig {
            graceful_restart: GracefulRestart::Aware,
            long_lived_gr: GracefulRestart::Aware,
            ..passive(65001, 65002, LO, port)
        };
        spawn(&d, cfg).await;
        let caps = vec![
            BgpCapability::GracefulRestart {
                restart_time: 0,
                notification: false,
                restarting: false,
                afis: vec![(AFI_IPV4, SAFI_UNICAST, true)],
            },
            BgpCapability::LongLivedGracefulRestart(vec![(AFI_IPV4, SAFI_UNICAST, true, 2)]),
        ];
        let (mut s, open) = establish_with(port, 75, caps).await;
        assert!(open.supports_long_lived_gr());
        let kept: ipnet::Ipv4Net = "198.51.100.0/24".parse().unwrap();
        let dropped: ipnet::Ipv4Net = "192.0.2.0/24".parse().unwrap();
        write_message(&mut s, &announce(kept, 1), true)
            .await
            .unwrap();
        let BgpMessage::Update(mut no_llgr) = announce(dropped, 1) else {
            unreachable!()
        };
        no_llgr.attributes.push(PathAttribute::Communities(vec![
            crate::packet::COMM_NO_LLGR,
        ]));
        write_message(&mut s, &BgpMessage::Update(no_llgr), true)
            .await
            .unwrap();
        wait_paths(&table, NetAddr::V4(kept), 1).await;
        wait_paths(&table, NetAddr::V4(dropped), 1).await;
        drop(s);

        wait_paths(&table, NetAddr::V4(dropped), 0).await;
        let stale = &wait_paths(&table, NetAddr::V4(kept), 1).await[0];
        assert!(iris_rib::best_path::is_llgr_stale(stale));
        wait_paths(&table, NetAddr::V4(kept), 0).await;
        d.shutdown().await;
    }

    #[tokio::test]
    async fn end_of_rib_counts_along_with_link_state() {
        let port = free_port(LO);
        let (d, table) = daemon(78).await;
        let cfg = BgpPeerConfig {
            graceful_restart: GracefulRestart::Aware,
            link_state: true,
            ..passive(65001, 65002, LO, port)
        };
        spawn(&d, cfg).await;
        let caps = || {
            vec![
                BgpCapability::GracefulRestart {
                    restart_time: 60,
                    notification: false,
                    restarting: false,
                    afis: vec![(AFI_IPV4, SAFI_UNICAST, true)],
                },
                BgpCapability::Multiprotocol {
                    afi: AFI_IPV4,
                    safi: SAFI_UNICAST,
                },
                BgpCapability::Multiprotocol {
                    afi: crate::packet::AFI_LINK_STATE,
                    safi: crate::packet::SAFI_LINK_STATE,
                },
            ]
        };
        let nets: [ipnet::Ipv4Net; 2] =
            ["198.51.100.0/24", "192.0.2.0/24"].map(|n| n.parse().unwrap());
        let (mut s, _) = establish_with(port, 79, caps()).await;
        for net in nets {
            write_message(&mut s, &announce(net, 1), true)
                .await
                .unwrap();
            wait_paths(&table, NetAddr::V4(net), 1).await;
        }
        drop(s);
        let (mut s, _) = establish_with(port, 79, caps()).await;
        write_message(&mut s, &announce(nets[0], 1), true)
            .await
            .unwrap();
        let end_of_rib = BgpMessage::Update(UpdateMessage::default());
        write_message(&mut s, &end_of_rib, true).await.unwrap();
        wait_paths(&table, NetAddr::V4(nets[1]), 0).await;
        wait_paths(&table, NetAddr::V4(nets[0]), 1).await;
        d.shutdown().await;
    }

    #[tokio::test]
    async fn rfc9494_each_family_has_its_own_stale_time() {
        let port = free_port(LO);
        let (d, table) = daemon(80).await;
        let table6 = d.create_table("main6", AddrFamily::Ipv6).await.unwrap();
        let cfg = BgpPeerConfig {
            graceful_restart: GracefulRestart::Aware,
            long_lived_gr: GracefulRestart::Aware,
            secondary_table: Some("main6".into()),
            secondary_family: Some(AddrFamily::Ipv6),
            secondary_local_addr: Some("2001:db8::1".parse().unwrap()),
            secondary_in_filter: Some(Arc::new(AcceptAllFilter)),
            secondary_out_filter: Some(Arc::new(AcceptAllFilter)),
            multihop: Some(2),
            ..passive(65001, 65002, LO, port)
        };
        spawn(&d, cfg).await;
        let caps = || {
            let families = [AFI_IPV4, AFI_IPV6].map(|afi| (afi, SAFI_UNICAST, true));
            vec![
                BgpCapability::Multiprotocol {
                    afi: AFI_IPV4,
                    safi: SAFI_UNICAST,
                },
                BgpCapability::Multiprotocol {
                    afi: AFI_IPV6,
                    safi: SAFI_UNICAST,
                },
                BgpCapability::GracefulRestart {
                    restart_time: 0,
                    notification: false,
                    restarting: false,
                    afis: families.into(),
                },
                BgpCapability::LongLivedGracefulRestart(vec![
                    (AFI_IPV4, SAFI_UNICAST, true, 2),
                    (AFI_IPV6, SAFI_UNICAST, true, 100),
                ]),
            ]
        };
        let net: ipnet::Ipv4Net = "198.51.100.0/24".parse().unwrap();
        let net6: NetAddr = "2001:db8:42::/48".parse().unwrap();
        let v6 = BgpMessage::Update(UpdateMessage {
            attributes: vec![
                PathAttribute::MpReachNlri {
                    afi: AFI_IPV6,
                    safi: SAFI_UNICAST,
                    nexthop: "2001:db8::2".parse().unwrap(),
                    nexthop_ll: None,
                    nlri: vec![net6],
                    path_ids: vec![],
                    labels: vec![],
                },
                PathAttribute::Origin(BgpOrigin::Igp),
                PathAttribute::AsPath(vec![AsPathSegment::AsSequence(vec![65002])]),
            ],
            ..Default::default()
        });
        let (mut s, _) = establish_with(port, 81, caps()).await;
        write_message(&mut s, &announce(net, 1), true)
            .await
            .unwrap();
        write_message(&mut s, &v6, true).await.unwrap();
        wait_paths(&table6, net6, 1).await;
        drop(s);
        for _ in 0..60 {
            if iris_rib::best_path::is_llgr_stale(&wait_paths(&table, NetAddr::V4(net), 1).await[0])
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // It is back, but has not sent anything yet when the time of the first family is over.
        let (_s, _) = establish_with(port, 81, caps()).await;
        wait_paths(&table, NetAddr::V4(net), 0).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        wait_paths(&table6, net6, 1).await;
        d.shutdown().await;
    }

    #[tokio::test]
    async fn rfc9552_neighbors_learn_the_topology() {
        use iris_core::link_state::{Node, Object, ObjectKind, TLV_NODE_FLAGS, write_tlvs};
        let object = |id: u8, flags: u8| {
            let object = Object {
                protocol: 3,
                instance: 0,
                node: Node {
                    area: Some(Ipv4Addr::UNSPECIFIED),
                    id: vec![10, 0, 0, id],
                },
                kind: ObjectKind::Node,
            };
            (object, write_tlvs(&[(TLV_NODE_FLAGS, vec![flags])]))
        };
        let port = free_port(LO);
        let ((a, _), (b, _)) = (daemon(1).await, daemon(2).await);
        a.link_state()
            .publish("ospf", [object(1, 0x10), object(2, 0)].into());
        for (d, mut cfg) in [
            (&b, passive(65002, 65001, LO, port)),
            (&a, peer(65001, 65002, LO, port)),
        ] {
            cfg.link_state = true;
            spawn(d, cfg).await;
        }
        let expect = async |want: &[&str]| {
            let shown = || {
                let entries = b.link_state().list().into_iter();
                let text = entries.map(|e| format!("{} [{}]", e.object, e.attributes));
                text.collect::<Vec<_>>()
            };
            for _ in 0..100 {
                if shown() == want {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            panic!("{:?} instead of {want:?}", shown());
        };
        let (one, two) = (
            "ospf2 node 10.0.0.1 area 0.0.0.0",
            "ospf2 node 10.0.0.2 area 0.0.0.0",
        );
        expect(&[&format!("{one} [border]"), &format!("{two} []")]).await;
        a.link_state().publish("ospf", [object(1, 0x20)].into());
        expect(&[&format!("{one} [external]")]).await;
        a.stop_protocol("bgp_as65002").await.unwrap();
        expect(&[]).await;
    }

    /// `a` announces rules to `b`, which checks them and passes them on to `c`.
    #[tokio::test]
    async fn rfc8955_rules_are_checked_and_passed_on() {
        let rule = |text: &str| {
            let to = FlowPart::Destination(text.parse().unwrap());
            let tcp = FlowField::Protocol.read_tests("tcp").unwrap();
            FlowRule::new(false, vec![to, FlowPart::Tests(FlowField::Protocol, tcp)]).unwrap()
        };
        let route = |rate: u64| {
            let actions = iris_types::FlowActions {
                rate: Some(rate),
                ..Default::default()
            };
            let mut attrs = static_attrs(200);
            let communities = ExtAttrValue::ExtCommunities(actions.plain_communities());
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpExtCommunity, communities);
            let any = "0.0.0.0/0".parse().unwrap();
            RouteEntry::new(any, RouteSourceId::new("flow", 0), Arc::new(attrs))
        };
        let shown = |d: &IrisDaemon| {
            let list = d.flows().list().into_iter();
            let text = list.map(|e| format!("{}: {} {}", e.rule, e.actions, e.is_feasible));
            text.collect::<Vec<_>>()
        };
        async fn expect(what: &str, shown: impl Fn() -> Vec<String>, want: &[&str]) {
            for _ in 0..120 {
                if shown() == want {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            panic!("{what}: {:?} instead of {want:?}", shown());
        }

        let (port1, port2) = (free_port(LO), free_port(LO));
        let ((a, ta), (b, tb), (c, _)) = (daemon(1).await, daemon(2).await, daemon(3).await);
        for (d, cfg) in [
            (&b, passive(65002, 65001, LO, port1)),
            (&c, passive(65003, 65002, LO, port2)),
            (&a, peer(65001, 65002, LO, port1)),
            (&b, peer(65002, 65003, LO, port2)),
        ] {
            let flow_spec = FlowSpecMode::On;
            spawn(d, BgpPeerConfig { flow_spec, ..cfg }).await;
        }
        a.flows().update(rule("10.1.0.0/16"), route(0), true);
        a.flows().update(rule("10.2.0.0/16"), route(5), true);
        let (first, second) = (
            "destination 10.1.0.0/16; protocol tcp: discard",
            "destination 10.2.0.0/16; protocol tcp: rate 5",
        );
        let with = |text: &str, ok: bool| format!("{text} {ok}");
        // Nothing says that traffic for these networks goes to `a`.
        expect(
            "b",
            || shown(&b),
            &[&with(first, false), &with(second, false)],
        )
        .await;
        let net = inject(&ta, "s1", "10.0.0.0/14", static_attrs(200)).await;
        wait_paths(&tb, net, 1).await;
        expect(
            "b",
            || shown(&b),
            &[&with(first, true), &with(second, true)],
        )
        .await;
        // `c` has a route to them through the same neighbors.
        expect(
            "c",
            || shown(&c),
            &[&with(first, true), &with(second, true)],
        )
        .await;

        // Somebody else announces a part of the first one.
        let mut other = RouteAttrs::new(100, RouteSource::Bgp, RouteDest::Blackhole);
        let external = [
            (ExtAttrKey::BgpIsEbgp, ExtAttrValue::Bool(true)),
            (ExtAttrKey::BgpPeerAs, ExtAttrValue::U32(65009)),
        ];
        other.ext_attrs.extend(external);
        inject(&tb, "bgp_other", "10.1.2.0/24", other).await;
        expect(
            "b",
            || shown(&b),
            &[&with(first, false), &with(second, true)],
        )
        .await;
        expect("c", || shown(&c), &[&with(second, true)]).await;

        a.flows().update(rule("10.2.0.0/16"), route(7), true);
        a.flows().withdraw(&rule("10.1.0.0/16"), "flow");
        expect("c", || shown(&c), &[&with(&second.replace('5', "7"), true)]).await;
        a.stop_protocol("bgp_as65002").await.unwrap();
        expect("c", || shown(&c), &[]).await;
    }

    /// `a` and `c` are clients of the reflector `b`, which keeps from them what they do not want.
    #[tokio::test]
    async fn rfc4684_only_wanted_vpn_routes_are_sent() {
        let target = |n: u64| 2 << 48 | 65001 << 32 | n;
        let route = |targets: &[u64], label: u32| {
            let mut attrs = static_attrs(200);
            let targets = targets
                .iter()
                .map(|n| iris_types::ExtCommunity::Plain(target(*n)));
            attrs.set_ext_communities(targets);
            let any = "0.0.0.0/0".parse().unwrap();
            iris_core::OverlayRoute {
                route: RouteEntry::new(any, RouteSourceId::new("vpn", 0), Arc::new(attrs)),
                info: iris_types::OverlayInfo {
                    labels: vec![label],
                    ..Default::default()
                },
                attributes: vec![(22, vec![1, 2, 3])],
            }
        };
        let key = |net: &str| iris_types::OverlayKey::Vpn {
            rd: "65001:1".parse().unwrap(),
            net: net.parse().unwrap(),
        };
        let shown = |d: &IrisDaemon| {
            let list = d.overlay().list().into_iter();
            let list = list.filter(|e| e.family != iris_types::OverlayFamily::RouteTargets);
            let text = list.map(|e| format!("{} {:?} {:?}", e.route, e.next_hop, e.labels));
            text.collect::<Vec<_>>()
        };
        let expect = async |d: &IrisDaemon, want: &[&str]| {
            for _ in 0..120 {
                if shown(d) == want {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            panic!("{:?} instead of {want:?}", shown(d));
        };
        let (port1, port2) = (free_port(LO), free_port(LO));
        let ((a, _), (b, _), (c, _)) = (daemon(1).await, daemon(2).await, daemon(3).await);
        c.overlay().set_wanted("red", [target(1)].into());
        b.overlay().update(key("10.9.0.0/16"), route(&[9], 9));
        for (d, mut cfg, name) in [
            (&b, passive(65001, 65001, LO, port1), "a"),
            (&b, passive(65001, 65001, LO, port2), "c"),
            (&a, peer(65001, 65001, LO, port1), "b"),
            (&c, peer(65001, 65001, LO, port2), "b"),
        ] {
            cfg.name = name.into();
            cfg.rr_client = name != "b";
            cfg.overlays = iris_types::OverlayFamily::ALL.into();
            spawn(d, cfg).await;
        }
        let one = "65001:1 10.1.0.0/16 Some(127.0.0.1) [100]";
        a.overlay().update(key("10.1.0.0/16"), route(&[1, 2], 100));
        a.overlay().update(key("10.2.0.0/16"), route(&[2], 200));
        expect(&c, &[one]).await;
        // Nobody else in the network wants the other one.
        let nine = "65001:1 10.9.0.0/16 None [9]";
        expect(&b, &[one, nine]).await;
        let kept = c.overlay().get(&key("10.1.0.0/16"));
        assert_eq!(kept[0].attribute(22), Some(&[1, 2, 3][..]));
        c.overlay().set_wanted("red", [target(2), target(9)].into());
        let two = "65001:1 10.2.0.0/16 Some(127.0.0.1) [200]";
        let own = "65001:1 10.9.0.0/16 Some(127.0.0.1) [9]";
        expect(&c, &[one, two, own]).await;
        a.overlay().update(key("10.1.0.0/16"), route(&[2], 101));
        a.overlay().withdraw(&key("10.2.0.0/16"), "vpn");
        expect(&c, &[&one.replace("100", "101"), own]).await;
        c.overlay().set_wanted("red", [target(9)].into());
        expect(&c, &[own]).await;
        a.stop_protocol("b").await.unwrap();
        expect(&b, &[nine]).await;
    }

    #[tokio::test]
    async fn rfc2385_only_peers_with_the_password_connect() {
        let port = free_port(LO);
        let (d1, t1) = daemon(76).await;
        let (d2, t2) = daemon(77).await;
        let pfx = inject(&t1, "s1", "203.0.113.0/24", static_attrs(200)).await;
        let tcp_auth = TcpAuth::Md5("s3cret".to_string());
        spawn(
            &d1,
            BgpPeerConfig {
                tcp_auth: tcp_auth.clone(),
                ..passive(65001, 65002, LO, port)
            },
        )
        .await;
        spawn(
            &d2,
            BgpPeerConfig {
                tcp_auth,
                ..peer(65002, 65001, LO, port)
            },
        )
        .await;
        wait_paths(&t2, pfx, 1).await;
        let unsigned = timeout(Duration::from_millis(300), TcpStream::connect((LO, port))).await;
        assert!(unsigned.is_err(), "{unsigned:?}");
        d1.shutdown().await;
        d2.shutdown().await;
    }
}
