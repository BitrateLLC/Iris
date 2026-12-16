//! RFC 7854 BGP Monitoring Protocol (BMP v3) streaming exporter.
//!
//! Analogous to BIRD's `proto/bmp`. Connects to an external BMP collector (e.g. OpenBMP,
//! GoBMP, pmacct) and streams live RIB/BGP Route Monitoring frames wrapped in BMP v3 headers.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use iris_core::{ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext};
use iris_proto_bgp::packet::{
    AFI_IPV6, BgpMessage, BgpOrigin, OpenMessage, PathAttribute, SAFI_UNICAST, UpdateMessage,
    encode_message,
};
use iris_rib::{ChannelConfig, RouteEvent};
use iris_types::{
    ExtAttrKey, ExtAttrValue, NetAddr, ProtoClass, RouteDest, RouteEntry, as_path_first_as,
};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

pub const BMP_VERSION: u8 = 3;
pub const BMP_TYPE_ROUTE_MONITORING: u8 = 0;
pub const BMP_TYPE_PEER_UP: u8 = 3;
pub const BMP_TYPE_INITIATION: u8 = 4;
pub const BMP_TYPE_TERMINATION: u8 = 5;

/// Encodes a BMP v3 Common Header (6 bytes) + payload.
pub fn encode_bmp_message(msg_type: u8, payload: &[u8]) -> Vec<u8> {
    let total_len = (6 + payload.len()) as u32;
    let mut out = Vec::with_capacity(total_len as usize);
    out.push(BMP_VERSION);
    out.extend_from_slice(&total_len.to_be_bytes());
    out.push(msg_type);
    out.extend_from_slice(payload);
    out
}

/// Encodes an RFC 7854 BMP Initiation message with sysName and sysDescr TLVs.
pub fn encode_initiation(sys_name: &str, sys_descr: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    // TLV Type 1 = sysDescr
    payload.extend_from_slice(&1u16.to_be_bytes());
    payload.extend_from_slice(&(sys_descr.len() as u16).to_be_bytes());
    payload.extend_from_slice(sys_descr.as_bytes());
    // TLV Type 2 = sysName
    payload.extend_from_slice(&2u16.to_be_bytes());
    payload.extend_from_slice(&(sys_name.len() as u16).to_be_bytes());
    payload.extend_from_slice(sys_name.as_bytes());
    encode_bmp_message(BMP_TYPE_INITIATION, &payload)
}

/// Encodes an RFC 7854 BMP Termination message (Reason = 0: Administratively closed).
pub fn encode_termination() -> Vec<u8> {
    let mut payload = Vec::new();
    // TLV Type 1 = Reason (2 bytes)
    payload.extend_from_slice(&1u16.to_be_bytes());
    payload.extend_from_slice(&2u16.to_be_bytes());
    payload.extend_from_slice(&0u16.to_be_bytes());
    encode_bmp_message(BMP_TYPE_TERMINATION, &payload)
}

fn extract_peer_meta(router_id: Ipv4Addr, route: Option<&RouteEntry>) -> (IpAddr, Ipv4Addr, u32) {
    let Some(r) = route else {
        return (IpAddr::V4(router_id), router_id, 0);
    };
    let peer_ip = r.attrs.from.unwrap_or(IpAddr::V4(router_id));
    let peer_bgp_id = match r.attrs.ext_attrs.get(&ExtAttrKey::BgpPeerRouterId) {
        Some(ExtAttrValue::Ipv4(rid)) => *rid,
        _ => match peer_ip {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(_) => router_id,
        },
    };
    let peer_as = match r.attrs.ext_attrs.get(&ExtAttrKey::BgpAsPath) {
        Some(ExtAttrValue::AsPath(segs)) => as_path_first_as(segs).unwrap_or(0),
        _ => 0,
    };
    (peer_ip, peer_bgp_id, peer_as)
}

fn push_per_peer_header(
    payload: &mut Vec<u8>,
    peer_ip: IpAddr,
    peer_bgp_id: Ipv4Addr,
    peer_as: u32,
) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let ts_sec = now.as_secs() as u32;
    let ts_usec = now.subsec_micros();

    payload.push(0); // Peer Type: Global Instance Peer
    let peer_flags = match peer_ip {
        IpAddr::V6(_) => 0x80 | 0x40, // V-flag (IPv6) + L-flag (Post-Policy)
        IpAddr::V4(_) => 0x40,        // L-flag (Post-Policy)
    };
    payload.push(peer_flags);
    payload.extend_from_slice(&[0u8; 8]); // Peer Distinguisher
    match peer_ip {
        IpAddr::V4(v4) => {
            payload.extend_from_slice(&[0u8; 12]);
            payload.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            payload.extend_from_slice(&v6.octets());
        }
    }
    payload.extend_from_slice(&peer_as.to_be_bytes());
    payload.extend_from_slice(&peer_bgp_id.octets());
    payload.extend_from_slice(&ts_sec.to_be_bytes());
    payload.extend_from_slice(&ts_usec.to_be_bytes());
}

/// Encodes an RFC 7854 §4.10 BMP Peer Up Notification (Type 3).
///
/// Uses a Local Address matching `peer_ip`'s address family (IPv4-in-16-bytes for V4 peers,
/// native 16-byte IPv6 for V6 peers) and a non-zero `local_as` in the sent BGP OPEN.
pub fn encode_peer_up(
    router_id: Ipv4Addr,
    local_addr: IpAddr,
    local_as: u32,
    peer_ip: IpAddr,
    peer_bgp_id: Ipv4Addr,
    peer_as: u32,
) -> Option<Vec<u8>> {
    let effective_local_as = if local_as != 0 { local_as } else { 65535 };
    let sent_open = encode_message(
        &BgpMessage::Open(OpenMessage {
            version: 4,
            my_as: u16::try_from(effective_local_as).unwrap_or(23456),
            hold_time: 90,
            bgp_id: router_id,
            capabilities: Vec::new(),
        }),
        true,
    )
    .ok()?;
    let recv_open = encode_message(
        &BgpMessage::Open(OpenMessage {
            version: 4,
            my_as: u16::try_from(peer_as).unwrap_or(23456),
            hold_time: 90,
            bgp_id: peer_bgp_id,
            capabilities: Vec::new(),
        }),
        true,
    )
    .ok()?;

    let mut payload = Vec::with_capacity(42 + 20 + sent_open.len() + recv_open.len());
    push_per_peer_header(&mut payload, peer_ip, peer_bgp_id, peer_as);
    // RFC 7854 §4.10: Local Address MUST match Per-Peer Header V-flag (IPv4 vs IPv6)
    match (peer_ip, local_addr) {
        (IpAddr::V6(_), IpAddr::V6(v6)) => {
            payload.extend_from_slice(&v6.octets());
        }
        (IpAddr::V6(_), IpAddr::V4(_)) => {
            payload.extend_from_slice(&std::net::Ipv6Addr::UNSPECIFIED.octets());
        }
        (IpAddr::V4(_), IpAddr::V4(v4)) => {
            payload.extend_from_slice(&[0u8; 12]);
            payload.extend_from_slice(&v4.octets());
        }
        (IpAddr::V4(_), IpAddr::V6(_)) => {
            payload.extend_from_slice(&[0u8; 12]);
            payload.extend_from_slice(&router_id.octets());
        }
    }
    payload.extend_from_slice(&179u16.to_be_bytes()); // Local Port
    payload.extend_from_slice(&179u16.to_be_bytes()); // Remote Port
    payload.extend_from_slice(&sent_open);
    payload.extend_from_slice(&recv_open);

    Some(encode_bmp_message(BMP_TYPE_PEER_UP, &payload))
}

/// Encodes an RFC 7854 BMP Route Monitoring message (42-byte Per-Peer Header + BGP UPDATE PDU).
///
/// For withdrawals (`route = None`), `old_route` is used to populate the original peer's IP,
/// BGP Identifier, and ASN in the Per-Peer Header.
pub fn encode_route_monitoring(
    router_id: Ipv4Addr,
    prefix: NetAddr,
    route: Option<&RouteEntry>,
    old_route: Option<&RouteEntry>,
) -> Option<Vec<u8>> {
    let (peer_ip, peer_bgp_id, peer_as, bgp_upd) = match route {
        Some(r) => {
            let (pip, pbid, pas) = extract_peer_meta(router_id, Some(r));
            let origin = match r.attrs.ext_attrs.get(&ExtAttrKey::BgpOrigin) {
                Some(ExtAttrValue::U32(1)) => BgpOrigin::Egp,
                Some(ExtAttrValue::U32(2)) => BgpOrigin::Incomplete,
                _ => BgpOrigin::Igp,
            };
            let mut attrs = vec![PathAttribute::Origin(origin)];
            let as_segs = match r.attrs.ext_attrs.get(&ExtAttrKey::BgpAsPath) {
                Some(ExtAttrValue::AsPath(segs)) => segs.clone(),
                _ => Vec::new(),
            };
            attrs.push(PathAttribute::AsPath(as_segs));
            if let Some(ExtAttrValue::U32(lp)) = r.attrs.ext_attrs.get(&ExtAttrKey::BgpLocalPref) {
                attrs.push(PathAttribute::LocalPref(*lp));
            }
            if let Some(ExtAttrValue::U32(med)) = r.attrs.ext_attrs.get(&ExtAttrKey::BgpMed) {
                attrs.push(PathAttribute::Med(*med));
            }
            if let Some(ExtAttrValue::Communities(comms)) =
                r.attrs.ext_attrs.get(&ExtAttrKey::BgpCommunity)
                && !comms.is_empty() {
                    attrs.push(PathAttribute::Communities(comms.clone()));
                }
            if let Some(ExtAttrValue::LargeCommunities(lcomms)) =
                r.attrs.ext_attrs.get(&ExtAttrKey::BgpLargeCommunity)
                && !lcomms.is_empty() {
                    attrs.push(PathAttribute::LargeCommunities(lcomms.clone()));
                }

            let upd = match prefix {
                NetAddr::V4(v4) => {
                    let gw = match &r.attrs.dest {
                        RouteDest::Unicast(nhs) => nhs
                            .first()
                            .and_then(|n| match n.gateway {
                                Some(IpAddr::V4(ip)) => Some(ip),
                                _ => None,
                            })
                            .unwrap_or(router_id),
                        _ => router_id,
                    };
                    attrs.push(PathAttribute::NextHop(gw));
                    UpdateMessage {
                        withdrawn_routes: Vec::new(),
                        withdrawn_path_ids: Vec::new(),
                        attributes: attrs,
                        nlri: vec![v4],
                        nlri_path_ids: Vec::new(),
                    }
                }
                NetAddr::V6(_) => {
                    let gw = match &r.attrs.dest {
                        RouteDest::Unicast(nhs) => nhs
                            .first()
                            .and_then(|n| n.gateway)
                            .unwrap_or(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)),
                        _ => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                    };
                    attrs.push(PathAttribute::MpReachNlri {
                        afi: AFI_IPV6,
                        safi: SAFI_UNICAST,
                        nexthop: gw,
                        nexthop_ll: None,
                        nlri: vec![prefix],
                        path_ids: Vec::new(),
                    });
                    UpdateMessage {
                        withdrawn_routes: Vec::new(),
                        withdrawn_path_ids: Vec::new(),
                        attributes: attrs,
                        nlri: Vec::new(),
                        nlri_path_ids: Vec::new(),
                    }
                }
            };
            (pip, pbid, pas, upd)
        }
        None => {
            let (pip, pbid, pas) = extract_peer_meta(router_id, old_route);
            let upd = match prefix {
                NetAddr::V4(v4) => UpdateMessage {
                    withdrawn_routes: vec![v4],
                    withdrawn_path_ids: Vec::new(),
                    attributes: Vec::new(),
                    nlri: Vec::new(),
                    nlri_path_ids: Vec::new(),
                },
                NetAddr::V6(_) => UpdateMessage {
                    withdrawn_routes: Vec::new(),
                    withdrawn_path_ids: Vec::new(),
                    attributes: vec![PathAttribute::MpUnreachNlri {
                        afi: AFI_IPV6,
                        safi: SAFI_UNICAST,
                        withdrawn: vec![prefix],
                        path_ids: Vec::new(),
                    }],
                    nlri: Vec::new(),
                    nlri_path_ids: Vec::new(),
                },
            };
            (pip, pbid, pas, upd)
        }
    };

    let bgp_bytes = encode_message(&BgpMessage::Update(bgp_upd), true).ok()?;

    let mut payload = Vec::with_capacity(42 + bgp_bytes.len());
    push_per_peer_header(&mut payload, peer_ip, peer_bgp_id, peer_as);
    payload.extend_from_slice(&bgp_bytes);

    Some(encode_bmp_message(BMP_TYPE_ROUTE_MONITORING, &payload))
}

#[derive(Debug, Clone)]
pub struct BmpConfig {
    pub name: String,
    pub table: String,
    pub collector: SocketAddr,
    pub sys_name: String,
    /// Optional local BGP ASN reported in RFC 7854 `Peer Up` Sent OPEN (`my_as`).
    pub local_as: Option<u32>,
}

pub struct BmpProtocol {
    cfg: BmpConfig,
}

impl BmpProtocol {
    pub fn new(cfg: BmpConfig) -> Self {
        Self { cfg }
    }
}

#[async_trait]
impl Protocol for BmpProtocol {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Bmp
    }

    fn table_name(&self) -> &str {
        &self.cfg.table
    }

    fn channel_config(&self) -> ChannelConfig {
        ChannelConfig {
            name: self.cfg.name.clone(),
            export_enabled: true,
            ..ChannelConfig::new(self.cfg.name.clone())
        }
    }

    async fn run(
        self: Box<Self>,
        mut ctx: ProtocolContext,
        mut cmd_rx: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        let since = SystemTime::now();
        let mut sent_events = 0u64;
        // Local mirror of live RIB routes, kept fresh even while disconnected so BMP never
        // stalls the RIB export channel and can replay a full snapshot upon every reconnect.
        let mut current_routes: HashMap<NetAddr, RouteEntry> = HashMap::new();

        'outer: loop {
            let mut retry_delay = tokio::time::interval(Duration::from_secs(3));
            retry_delay.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            let mut stream = loop {
                tokio::select! {
                    _ = ctx.cancel.cancelled() => break 'outer,
                    ev = ctx.channel.recv_event() => {
                        let Some(ev) = ev else { break 'outer; };
                        if let RouteEvent::RouteChanged { prefix, new, .. } = ev {
                            match new {
                                Some(r) => { current_routes.insert(prefix, r); }
                                None => { current_routes.remove(&prefix); }
                            }
                        }
                    }
                    _ = retry_delay.tick() => {
                        match TcpStream::connect(self.cfg.collector).await {
                            Ok(s) => break s,
                            Err(err) => {
                                debug!(protocol = %self.cfg.name, collector = %self.cfg.collector, error = %err, "BMP connect failed, retrying");
                            }
                        }
                    }
                    cmd = cmd_rx.recv() => {
                        match cmd {
                            Some(ProtoCmd::GetStatus(reply)) => {
                                let _ = reply.send(ProtoStatus {
                                    name: self.cfg.name.clone(),
                                    class: ProtoClass::Bmp,
                                    table: self.cfg.table.clone(),
                                    state: ProtoState::Start,
                                    info: format!("Connecting {}", self.cfg.collector),
                                    since,
                                });
                            }
                            Some(ProtoCmd::Reload(reply)) => { let _ = reply.send(Ok(())); }
                            Some(ProtoCmd::Shutdown) | None => break 'outer,
                        }
                    }
                }
            };

            info!(protocol = %self.cfg.name, collector = %self.cfg.collector, "BMP collector connected");
            let local_sock_ip = stream
                .local_addr()
                .map(|a| a.ip())
                .unwrap_or(IpAddr::V4(ctx.router_id));
            let init_frame = encode_initiation(&self.cfg.sys_name, "Iris Routing Daemon");
            if stream.write_all(&init_frame).await.is_err() {
                continue;
            }

            // Track peers announced via Peer Up on this TCP connection (RFC 7854 §4.10)
            let mut announced_peers: HashSet<(IpAddr, Ipv4Addr, u32)> = HashSet::new();

            let local_as = self.cfg.local_as.unwrap_or(0);
            // Replay mirrored routes on every new connection / reconnect
            let mut replay_ok = true;
            for (prefix, route) in &current_routes {
                let peer_key = extract_peer_meta(ctx.router_id, Some(route));
                if announced_peers.insert(peer_key)
                    && let Some(up) = encode_peer_up(
                        ctx.router_id,
                        local_sock_ip,
                        local_as,
                        peer_key.0,
                        peer_key.1,
                        peer_key.2,
                    )
                        && stream.write_all(&up).await.is_err() {
                            replay_ok = false;
                            break;
                        }
                if let Some(frame) =
                    encode_route_monitoring(ctx.router_id, *prefix, Some(route), None)
                {
                    if stream.write_all(&frame).await.is_err() {
                        replay_ok = false;
                        break;
                    }
                    sent_events += 1;
                }
            }
            if !replay_ok {
                continue;
            }

            loop {
                tokio::select! {
                    _ = ctx.cancel.cancelled() => {
                        let _ = stream.write_all(&encode_termination()).await;
                        break 'outer;
                    }
                    ev = ctx.channel.recv_event() => {
                        let Some(ev) = ev else { break 'outer; };
                        if let RouteEvent::RouteChanged { prefix, old, new } = ev {
                            let prev_entry = match &new {
                                Some(r) => current_routes.insert(prefix, r.clone()),
                                None => current_routes.remove(&prefix),
                            };
                            let old_ref = old.as_ref().or(prev_entry.as_ref());

                            // Ignore coalesced no-op deltas (both old and new are None)
                            if new.is_none() && old_ref.is_none() {
                                continue;
                            }

                            // If optimal path switched from Peer A -> Peer B, withdraw from Peer A first
                            // so Peer A's stale prefix does not linger in the BMP collector.
                            if let (Some(old_r), Some(new_r)) = (old_ref, new.as_ref()) {
                                let old_key = extract_peer_meta(ctx.router_id, Some(old_r));
                                let new_key = extract_peer_meta(ctx.router_id, Some(new_r));
                                if old_key != new_key {
                                    if announced_peers.insert(old_key)
                                        && let Some(up) = encode_peer_up(
                                            ctx.router_id,
                                            local_sock_ip,
                                            local_as,
                                            old_key.0,
                                            old_key.1,
                                            old_key.2,
                                        )
                                            && let Err(err) = stream.write_all(&up).await {
                                                warn!(protocol = %self.cfg.name, error = %err, "BMP Peer Up write failed, reconnecting");
                                                break;
                                            }
                                    if let Some(wd) = encode_route_monitoring(
                                        ctx.router_id,
                                        prefix,
                                        None,
                                        Some(old_r),
                                    ) {
                                        if let Err(err) = stream.write_all(&wd).await {
                                            warn!(protocol = %self.cfg.name, error = %err, "BMP withdraw write failed, reconnecting");
                                            break;
                                        }
                                        sent_events += 1;
                                    }
                                }
                            }

                            // Ensure RFC 7854 Peer Up precedes Route Monitoring for this peer
                            let peer_key = extract_peer_meta(
                                ctx.router_id,
                                new.as_ref().or(old_ref),
                            );
                            if announced_peers.insert(peer_key)
                                && let Some(up) = encode_peer_up(
                                    ctx.router_id,
                                    local_sock_ip,
                                    local_as,
                                    peer_key.0,
                                    peer_key.1,
                                    peer_key.2,
                                )
                                    && let Err(err) = stream.write_all(&up).await {
                                        warn!(protocol = %self.cfg.name, error = %err, "BMP Peer Up write failed, reconnecting");
                                        break;
                                    }

                            if let Some(frame) = encode_route_monitoring(
                                ctx.router_id,
                                prefix,
                                new.as_ref(),
                                old_ref,
                            ) {
                                if let Err(err) = stream.write_all(&frame).await {
                                    warn!(protocol = %self.cfg.name, error = %err, "BMP write failed, reconnecting");
                                    break;
                                }
                                sent_events += 1;
                            }
                        }
                    }
                    cmd = cmd_rx.recv() => {
                        match cmd {
                            Some(ProtoCmd::GetStatus(reply)) => {
                                let _ = reply.send(ProtoStatus {
                                    name: self.cfg.name.clone(),
                                    class: ProtoClass::Bmp,
                                    table: self.cfg.table.clone(),
                                    state: ProtoState::Up,
                                    info: format!("Connected {} ({sent_events} msgs)", self.cfg.collector),
                                    since,
                                });
                            }
                            Some(ProtoCmd::Reload(reply)) => { let _ = reply.send(Ok(())); }
                            Some(ProtoCmd::Shutdown) | None => {
                                let _ = stream.write_all(&encode_termination()).await;
                                break 'outer;
                            }
                        }
                    }
                }
            }
        }

        let _ = ctx.channel.detach().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_core::IrisDaemon;
    use iris_sys::memory::MemoryKernelBackend;
    use iris_types::{AddrFamily, RouteAttrs, RouteSource, RouteSourceId};
    use std::str::FromStr;
    use std::sync::Arc;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn bmp_streams_initiation_and_route_monitoring_to_collector() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let collector_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut hdr = [0u8; 6];
            sock.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], BMP_VERSION);
            assert_eq!(hdr[5], BMP_TYPE_INITIATION);
            let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
            let mut body = vec![0u8; len - 6];
            sock.read_exact(&mut body).await.unwrap();

            // Next frame should be Peer Up Notification (RFC 7854 §4.10)
            sock.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], BMP_VERSION);
            assert_eq!(hdr[5], BMP_TYPE_PEER_UP);
            let pu_len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
            let mut pu_body = vec![0u8; pu_len - 6];
            sock.read_exact(&mut pu_body).await.unwrap();

            // Followed by Route Monitoring
            sock.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], BMP_VERSION);
            assert_eq!(hdr[5], BMP_TYPE_ROUTE_MONITORING);
        });

        let daemon = IrisDaemon::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Arc::new(MemoryKernelBackend::new()),
        );
        let table = daemon
            .create_table("master4", AddrFamily::Ipv4)
            .await
            .unwrap();

        let bmp = BmpProtocol::new(BmpConfig {
            name: "bmp1".into(),
            table: "master4".into(),
            collector: addr,
            sys_name: "iris-test".into(),
            local_as: Some(65000),
        });
        daemon.spawn_protocol(Box::new(bmp)).await.unwrap();

        let ch = table
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("src1")
            })
            .await
            .unwrap();
        ch.update(RouteEntry::new(
            NetAddr::from_str("203.0.113.0/24").unwrap(),
            RouteSourceId::new("src1", 0),
            Arc::new(RouteAttrs::new(
                200,
                RouteSource::Static,
                RouteDest::Blackhole,
            )),
        ))
        .await
        .unwrap();

        tokio::time::timeout(Duration::from_secs(2), collector_task)
            .await
            .unwrap()
            .unwrap();
        daemon.shutdown().await;
    }
}
