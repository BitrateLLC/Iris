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
    use iris_core::IrisDaemon;
    use iris_filter::AcceptAllFilter;
    use iris_rib::ChannelConfig;
    use iris_sys::memory::MemoryKernelBackend;
    use iris_types::{
        AddrFamily, ExtAttrKey, ExtAttrValue, NetAddr, RouteAttrs, RouteDest, RouteEntry,
        RouteSource, RouteSourceId,
    };
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::str::FromStr;
    use std::sync::Arc;
    use std::time::Duration;

    #[tokio::test]
    async fn two_ebgp_peers_establish_and_exchange_ipv4_routes_over_loopback() {
        // Allocate an ephemeral local port first
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let d1 = IrisDaemon::new(Ipv4Addr::new(10, 0, 0, 1), Arc::new(MemoryKernelBackend::new()));
        let d2 = IrisDaemon::new(Ipv4Addr::new(10, 0, 0, 2), Arc::new(MemoryKernelBackend::new()));

        let t1 = d1.create_table("master4", AddrFamily::Ipv4).await.unwrap();
        let t2 = d2.create_table("master4", AddrFamily::Ipv4).await.unwrap();

        // Inject a route into Router 1 (AS 65001)
        let ch1 = t1
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("static1")
            })
            .await
            .unwrap();
        let pfx = NetAddr::from_str("203.0.113.0/24").unwrap();
        ch1.update(RouteEntry::new(
            pfx,
            RouteSourceId::new("static1", 0),
            Arc::new(RouteAttrs::new(200, RouteSource::Static, RouteDest::Blackhole)),
        ))
        .await
        .unwrap();

        // Router 1: Passive listener on 127.0.0.1:<port> (AS 65001)
        let bgp1 = BgpProtocol::new(BgpPeerConfig {
            name: "bgp_to_r2".into(),
            table: "master4".into(),
            family: AddrFamily::Ipv4,
            local_as: 65001,
            peer_as: 65002,
            peer_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            peer_port: port,
            listen_addr: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)),
            passive: true,
            local_addr: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            hold_time: 30,
            preference: 100,
            next_hop_self: true,
            igp_table: None,
            rr_client: false,
            rr_cluster_id: None,
            graceful_restart: true,
            gr_time: 60,
            bfd: false,
            rpki_reload: false,
            import_limit: None,
            in_filter: Arc::new(AcceptAllFilter),
            out_filter: Arc::new(AcceptAllFilter),
        });
        d1.spawn_protocol(Box::new(bgp1)).await.unwrap();

        // Give passive listener a moment to bind
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Router 2: Active dialer to 127.0.0.1:<port> (AS 65002)
        let bgp2 = BgpProtocol::new(BgpPeerConfig {
            name: "bgp_to_r1".into(),
            table: "master4".into(),
            family: AddrFamily::Ipv4,
            local_as: 65002,
            peer_as: 65001,
            peer_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            peer_port: port,
            listen_addr: None,
            passive: false,
            local_addr: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
            hold_time: 30,
            preference: 100,
            next_hop_self: true,
            igp_table: None,
            rr_client: false,
            rr_cluster_id: None,
            graceful_restart: true,
            gr_time: 60,
            bfd: false,
            rpki_reload: false,
            import_limit: None,
            in_filter: Arc::new(AcceptAllFilter),
            out_filter: Arc::new(AcceptAllFilter),
        });
        d2.spawn_protocol(Box::new(bgp2)).await.unwrap();

        // Wait for BGP handshake + UPDATE propagation
        tokio::time::sleep(Duration::from_millis(250)).await;

        let r2_routes = t2.query_routes(Some(pfx)).await.unwrap();
        assert_eq!(r2_routes.len(), 1);
        let learned = &r2_routes[0].routes[0];
        assert_eq!(learned.attrs.source, RouteSource::Bgp);
        assert_eq!(
            learned.attrs.ext_attrs.get(&ExtAttrKey::BgpAsPath),
            Some(&ExtAttrValue::AsPath(vec![iris_types::AsPathSegment::AsSequence(vec![65001])]))
        );

        d1.shutdown().await;
        d2.shutdown().await;
    }
}
