//! BGP-4 / MP-BGP protocol crate for Iris.
//!
//! Supports RFC 4271 (BGP-4), RFC 4760 (MP-BGP IPv4/IPv6), RFC 6793 (4-octet ASN),
//! RFC 2918 (Route Refresh), AS-Path loop prevention, and recursive HostCache next-hop resolution.

pub mod fsm;
pub mod packet;

pub use fsm::{BgpFsmState, BgpPeerConfig, BgpProtocol};
pub use packet::{BgpCapability, BgpCodecError, BgpMessage, BgpOrigin, PathAttribute, UpdateMessage};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{NotificationMessage, encode_message, read_message, write_message};
    use iris_core::IrisDaemon;
    use iris_filter::AcceptAllFilter;
    use iris_rib::{ChannelConfig, RoutingTableHandle};
    use iris_sys::memory::MemoryKernelBackend;
    use iris_types::{
        AddrFamily, AsPathSegment, BgpRole, ExtAttrKey, ExtAttrValue, NetAddr, RouteAttrs,
        RouteDest, RouteEntry, RouteSource, RouteSourceId,
    };
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpSocket, TcpStream};
    use tokio::time::timeout;

    const LO: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    const LO2: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));

    fn free_port(ip: IpAddr) -> u16 {
        let probe = std::net::TcpListener::bind((ip, 0)).unwrap();
        probe.local_addr().unwrap().port()
    }

    /// Daemon with router ID `10.0.0.<id>` and its `master4` table.
    async fn daemon(id: u8) -> (IrisDaemon, RoutingTableHandle) {
        let d = IrisDaemon::new(
            Ipv4Addr::new(10, 0, 0, id),
            Arc::new(MemoryKernelBackend::new()),
        );
        let t = d.create_table("master4", AddrFamily::Ipv4).await.unwrap();
        (d, t)
    }

    /// Active dialer towards `peer_addr:port`; tests override what they exercise.
    fn peer(local_as: u32, peer_as: u32, peer_addr: IpAddr, port: u16) -> BgpPeerConfig {
        BgpPeerConfig {
            name: format!("bgp_as{peer_as}"),
            table: "master4".into(),
            family: AddrFamily::Ipv4,
            local_as,
            peer_as,
            peer_addr,
            peer_port: port,
            listen_addr: None,
            passive: false,
            local_addr: None,
            hold_time: 30,
            preference: 100,
            next_hop_self: true,
            igp_table: None,
            rr_client: false,
            rr_cluster_id: None,
            graceful_restart: false,
            gr_time: 60,
            bfd: false,
            rpki_reload: false,
            keep_filtered: false,
            add_path_rx: false,
            add_path_tx: false,
            multihop: None,
            ttl_security: false,
            extended_next_hop: false,
            local_role: None,
            allow_local_as: 0,
            graceful_shutdown: false,
            peer_range: None,
            secondary_table: None,
            secondary_family: None,
            secondary_local_addr: None,
            secondary_in_filter: None,
            secondary_out_filter: None,
            import_limit: None,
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
                if let Some(p) = found.first()
                    && p.routes.len() == count
                {
                    return p.routes.clone();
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

    #[tokio::test]
    async fn bgp_passive_neighbor_range_accepts_dynamic_peer() {
        let port = free_port(LO);
        let (d1, t1) = daemon(31).await;
        let (d2, t2) = daemon(32).await;
        let pfx = inject(&t2, "static2", "192.0.2.0/24", static_attrs(200)).await;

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
        spawn(&d2, peer(65123, 65000, LO, port)).await;

        let learned = &wait_paths(&t1, pfx, 1).await[0];
        assert_eq!(learned.attrs.source, RouteSource::Bgp);

        d1.shutdown().await;
        d2.shutdown().await;
    }

    #[tokio::test]
    async fn bgp_dual_stack_single_tcp_session_exchanges_v4_and_v6() {
        let port = free_port(LO);
        let (d1, t1_v4) = daemon(41).await;
        let (d2, t2_v4) = daemon(42).await;
        let t1_v6 = d1.create_table("master6", AddrFamily::Ipv6).await.unwrap();
        let t2_v6 = d2.create_table("master6", AddrFamily::Ipv6).await.unwrap();
        let pfx4 = inject(&t1_v4, "s4", "198.51.100.0/24", static_attrs(200)).await;
        let pfx6 = inject(&t1_v6, "s6", "2001:db8:42::/48", static_attrs(200)).await;

        let dual = |cfg: BgpPeerConfig, v6_addr: &str| BgpPeerConfig {
            secondary_table: Some("master6".into()),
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
}
