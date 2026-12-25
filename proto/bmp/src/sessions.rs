//! What sessions send and receive (RFC 7854, RFC 8671), and their statistics (RFC 9972)

use std::net::IpAddr;

use iris_bgp::packet::{AFI_IPV4, AFI_IPV6, SAFI_UNICAST};
use iris_core::{BgpSessionInfo, FamilyCounts, WatchedUpdate};
use iris_types::AddrFamily;

use crate::{
    BMP_TYPE_ROUTE_MONITORING, BMP_TYPE_STATISTICS, encode_bmp_message, push_peer_header_with,
};

const FLAG_IPV6: u8 = 0x80;
pub(crate) const FLAG_POST_POLICY: u8 = 0x40;
/// AS_PATH with AS numbers of 2 octets
const FLAG_LEGACY: u8 = 0x20;
const FLAG_ADJ_RIB_OUT: u8 = 0x10;

fn header(info: &BgpSessionInfo, flags: u8) -> Vec<u8> {
    let flags = match info.peer_addr {
        IpAddr::V4(_) => flags,
        IpAddr::V6(_) => flags | FLAG_IPV6,
    };
    let mut payload = Vec::new();
    push_peer_header_with(
        &mut payload,
        flags,
        info.peer_addr,
        info.peer_bgp_id,
        info.peer_as,
    );
    payload
}

/// The Route Monitoring message for an UPDATE of this session
pub(crate) fn route_monitoring(info: &BgpSessionInfo, update: &WatchedUpdate) -> Vec<u8> {
    let mut flags = 0;
    if update.is_sent {
        flags |= FLAG_ADJ_RIB_OUT | FLAG_POST_POLICY;
    }
    if update.is_legacy {
        flags |= FLAG_LEGACY;
    }
    let mut payload = header(info, flags);
    payload.extend_from_slice(&update.message);
    encode_bmp_message(BMP_TYPE_ROUTE_MONITORING, &payload)
}

/// A count of all address families, and one for each
#[derive(Default)]
struct Statistics {
    count: u32,
    tlvs: Vec<u8>,
}

impl Statistics {
    fn push(&mut self, kind: u16, prefix: &[u8], value: u64) {
        self.count += 1;
        self.tlvs.extend_from_slice(&kind.to_be_bytes());
        let len = (prefix.len() + 8) as u16;
        self.tlvs.extend_from_slice(&len.to_be_bytes());
        self.tlvs.extend_from_slice(prefix);
        self.tlvs.extend_from_slice(&value.to_be_bytes());
    }

    fn push_family(&mut self, kind: u16, family: AddrFamily, value: u64) {
        let afi = match family {
            AddrFamily::Ipv4 => AFI_IPV4,
            AddrFamily::Ipv6 => AFI_IPV6,
        };
        let [high, low] = afi.to_be_bytes();
        self.push(kind, &[high, low, SAFI_UNICAST], value);
    }

    /// The body of the message, after the header of the peer
    fn finish(self) -> Vec<u8> {
        let mut body = self.count.to_be_bytes().to_vec();
        body.extend(self.tlvs);
        body
    }
}

/// The Statistics Report of a session with these address families
pub(crate) fn session_statistics(info: &BgpSessionInfo, families: &[AddrFamily]) -> Vec<u8> {
    type Count = fn(&FamilyCounts) -> u64;
    let mut statistics = Statistics::default();
    // Types for the sum and for each address family
    let kinds: [(&[u16], u16, Count); 3] = [
        (&[7, 18], 19, |c| c.received),
        (&[], 26, |c| c.suppressed),
        (&[15], 17, |c| c.sent),
    ];
    for (total, by_family, count) in kinds {
        let counts = families
            .iter()
            .map(|&f| (f, count(&info.counts.get(f))))
            .collect::<Vec<_>>();
        for &kind in total {
            statistics.push(kind, &[], counts.iter().map(|(_, n)| n).sum());
        }
        for (family, value) in counts {
            statistics.push_family(by_family, family, value);
        }
    }
    let mut payload = header(info, 0);
    payload.extend(statistics.finish());
    encode_bmp_message(BMP_TYPE_STATISTICS, &payload)
}

/// The body of the Statistics Report of a table
pub(crate) fn table_statistics(family: AddrFamily, routes: usize) -> Vec<u8> {
    let mut statistics = Statistics::default();
    statistics.push(8, &[], routes as u64);
    statistics.push_family(10, family, routes as u64);
    statistics.finish()
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::time::Duration;

    use iris_bgp::packet::{BgpMessage, UpdateMessage, encode_message};
    use iris_core::{IrisDaemon, SessionCounts};
    use iris_sys::memory::MemoryKernelBackend;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    use super::*;
    use crate::{BMP_TYPE_PEER_UP, BmpConfig, BmpProtocol};

    fn session(number: u64, families: Vec<AddrFamily>) -> BgpSessionInfo {
        let counts = SessionCounts::default();
        for (family, received) in [(AddrFamily::Ipv4, 3), (AddrFamily::Ipv6, 4)] {
            let more = FamilyCounts {
                received,
                suppressed: 1,
                sent: 2,
            };
            counts.set(family, more);
        }
        let open = encode_message(&BgpMessage::Keepalive, true).unwrap();
        BgpSessionInfo {
            proto_name: "p".into(),
            session: number,
            counts: Arc::new(counts),
            families,
            labels: vec!["type=transit".into()],
            local_addr: "2001:db8::1".parse().unwrap(),
            local_port: 179,
            peer_addr: "2001:db8::2".parse().unwrap(),
            peer_port: 179,
            local_as: 65001,
            peer_as: 65002,
            peer_bgp_id: Ipv4Addr::new(192, 0, 2, 2),
            sent_open: open.clone(),
            recv_open: open,
        }
    }

    /// The values by type, with the AFI for those by address family
    fn values(statistics: &[u8]) -> Vec<(u16, u16, u64)> {
        let mut rest = &statistics[6 + 42 + 4..];
        let mut found = Vec::new();
        while let [k1, k2, 0, len, tail @ ..] = rest {
            let (value, tail) = tail.split_at(usize::from(*len));
            let (prefix, number) = value.split_at(value.len() - 8);
            let afi = prefix.get(1).map_or(0, |&low| u16::from(low));
            let number = u64::from_be_bytes(number.try_into().unwrap());
            found.push((u16::from_be_bytes([*k1, *k2]), afi, number));
            rest = tail;
        }
        let count = u32::from_be_bytes(statistics[48..52].try_into().unwrap());
        assert_eq!(count as usize, found.len());
        found
    }

    #[test]
    fn rfc9972_statistics_by_family() {
        let both = [AddrFamily::Ipv4, AddrFamily::Ipv6];
        let report = session_statistics(&session(1, both.to_vec()), &both);
        assert_eq!(report[5], BMP_TYPE_STATISTICS);
        let expected = [
            (7, 0, 7),
            (18, 0, 7),
            (19, 1, 3),
            (19, 2, 4),
            (26, 1, 1),
            (26, 2, 1),
            (15, 0, 4),
            (17, 1, 2),
            (17, 2, 2),
        ];
        assert_eq!(values(&report), expected);
    }

    #[tokio::test]
    async fn rfc8671_messages_of_sessions_reach_the_collector() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let router_id = Ipv4Addr::new(192, 0, 2, 1);
        let daemon = IrisDaemon::new(router_id, Arc::new(MemoryKernelBackend::new()));
        daemon
            .create_table("master6", AddrFamily::Ipv6)
            .await
            .unwrap();
        let sessions = daemon.bgp_sessions();
        sessions.report_up(session(5, vec![AddrFamily::Ipv6]));
        let cfg = BmpConfig {
            name: "bmp1".into(),
            table: "master6".into(),
            collector: listener.local_addr().unwrap(),
            sys_name: "r1".into(),
            local_as: Some(65001),
            loc_rib: false,
            adj_rib_in: true,
            adj_rib_out: true,
            statistics_interval: Some(Duration::from_millis(100)),
        };
        daemon
            .spawn_protocol(Box::new(BmpProtocol::new(cfg)))
            .await
            .unwrap();

        let (mut stream, _) = listener.accept().await.unwrap();
        let mut frame = async || {
            let mut frame = vec![0; 6];
            stream.read_exact(&mut frame).await.unwrap();
            let len = u32::from_be_bytes(frame[1..5].try_into().unwrap());
            frame.resize(len as usize, 0);
            stream.read_exact(&mut frame[6..]).await.unwrap();
            frame
        };
        assert_eq!(frame().await[5], crate::BMP_TYPE_INITIATION);
        let up = frame().await;
        assert_eq!(up[5], BMP_TYPE_PEER_UP);
        assert!(up.ends_with(b"\0\x04\0\x0ctype=transit"));

        let update = BgpMessage::Update(UpdateMessage::default());
        let message = encode_message(&update, true).unwrap();
        // An older session has nothing to say any more.
        for (number, is_sent, is_legacy) in [(4, true, true), (5, false, true), (5, true, false)] {
            for watcher in sessions.watchers.current() {
                watcher.send(WatchedUpdate {
                    proto_name: "p".into(),
                    session: number,
                    is_sent,
                    is_legacy,
                    message: message.clone(),
                });
            }
        }
        let mut flags = Vec::new();
        loop {
            let frame = frame().await;
            match frame[5] {
                BMP_TYPE_ROUTE_MONITORING => flags.push(frame[7]),
                BMP_TYPE_STATISTICS => {
                    assert_eq!(values(&frame)[0], (7, 0, 4));
                    break;
                }
                other => panic!("type {other}"),
            }
        }
        // The first one is the End-of-RIB of the best routes.
        assert_eq!(flags, [0xc0, 0xa0, 0xd0]);
    }
}
