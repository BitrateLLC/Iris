//! OSPFv2 routing protocol engine (analogous to BIRD's `proto/ospf`).
//!
//! Features:
//! - RFC 2328 Neighbor FSM: `Down -> Init -> TwoWay -> ExStart -> Exchange -> Loading -> Full`
//! - DBD Master/Slave negotiation + LSR/LSU database synchronization + transit LSA flooding
//! - Broadcast DR / BDR election + Network-LSA (Type 2) origination
//! - Type-5 AS-External LSA redistribution (`export_filter` controls redistributed routes)
//! - Dual transport: UDP (for containers/non-root testing) and Linux IP Protocol 89 Raw Socket (`224.0.0.5`)

pub mod packet;
pub mod spf;
pub mod v3;

use std::collections::{HashMap, HashSet, VecDeque};
#[cfg(unix)]
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(unix)]
use std::net::SocketAddrV4;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use ipnet::Ipv4Net;
use iris_core::{BfdSessionRequest, ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext};
use iris_filter::RouteFilter;
use iris_rib::{ChannelConfig, RouteEvent};
use iris_types::{
    ExtAttrKey, ExtAttrValue, NetAddr, ProtoClass, RouteAttrs, RouteDest, RouteEntry, RouteSource,
    RouteSourceId,
};
use socket2::{Domain, Protocol as SockProto, Socket, Type};
#[cfg(unix)]
use tokio::io::unix::AsyncFd;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

#[cfg(unix)]
use crate::packet::{OSPF_ALL_DR_ROUTERS, OSPF_ALL_SPF_ROUTERS};
use crate::packet::{
    DBD_FLAG_INIT, DBD_FLAG_MASTER, DBD_FLAG_MORE, LINK_TYPE_P2P, LINK_TYPE_STUB,
    LINK_TYPE_TRANSIT, LSA_INITIAL_SEQ, LSA_MAX_AGE, LSA_TYPE_AS_EXTERNAL, LSA_TYPE_NETWORK,
    LSA_TYPE_ROUTER, LSA_TYPE_SUMMARY_ASBR, LSA_TYPE_SUMMARY_NET, Lsa, LsaBody, LsaHeader, LsrKey,
    OSPF_IP_PROTO, OspfAuth, OspfDbd, OspfHello, OspfPacket, OspfPayload, RouterLink,
    decode_packet_with_auth, encode_packet_with_auth, lsa_next_seq, lsa_seq_cmp,
};
use crate::spf::{
    DirectNeighborHop, DrCandidate, DrElectionResult, Lsdb, compute_spf, elect_dr_bdr,
};

const DEFAULT_BROADCAST_MASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);
/// Maximum LSA headers per DBD packet to stay safely inside a 1500-byte Ethernet MTU
/// (24B OSPF hdr + 8B DBD hdr + 60 * 20B LSA hdrs = 1232B).
const DBD_MAX_HEADERS_PER_PKT: usize = 60;
const LSU_RXMT_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OspfNbrState {
    Down,
    Init,
    TwoWay,
    ExStart,
    Exchange,
    Loading,
    Full,
}

impl std::fmt::Display for OspfNbrState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Down => "Down",
            Self::Init => "Init",
            Self::TwoWay => "2-Way",
            Self::ExStart => "ExStart",
            Self::Exchange => "Exchange",
            Self::Loading => "Loading",
            Self::Full => "Full",
        };
        write!(f, "{s}")
    }
}

#[derive(Debug, Clone)]
pub enum OspfTransportMode {
    /// UDP transport (convenient for non-root and multi-port loopback tests).
    Udp(SocketAddr),
    /// Native Linux IP Protocol 89 Raw Socket joined to `224.0.0.5` AllSPFRouters.
    RawIp {
        local_ip: Ipv4Addr,
        interface: Option<String>,
    },
}

enum TransportSocket {
    Udp(UdpSocket),
    #[cfg(unix)]
    Raw {
        fd: AsyncFd<Socket>,
        local_ip: Ipv4Addr,
    },
}

impl TransportSocket {
    async fn bind(mode: &OspfTransportMode) -> anyhow::Result<Self> {
        match mode {
            OspfTransportMode::Udp(addr) => {
                let sock = UdpSocket::bind(*addr).await?;
                Ok(Self::Udp(sock))
            }
            OspfTransportMode::RawIp {
                local_ip,
                interface,
            } => {
                #[cfg(unix)]
                {
                    let sock = Socket::new(
                        Domain::IPV4,
                        Type::RAW,
                        Some(SockProto::from(OSPF_IP_PROTO)),
                    )?;
                    sock.set_nonblocking(true)?;
                    sock.set_ttl_v4(1)?;
                    sock.set_multicast_ttl_v4(1)?;
                    sock.set_multicast_loop_v4(false)?;
                    sock.join_multicast_v4(&OSPF_ALL_SPF_ROUTERS, local_ip)?;
                    let _ = sock.join_multicast_v4(&OSPF_ALL_DR_ROUTERS, local_ip);
                    if let Some(ifname) = interface {
                        #[cfg(target_os = "linux")]
                        sock.bind_device(Some(ifname.as_bytes()))?;
                        #[cfg(not(target_os = "linux"))]
                        let _ = ifname;
                    }
                    #[allow(deprecated)]
                    let fd = AsyncFd::new(sock)?;
                    Ok(Self::Raw {
                        fd,
                        local_ip: *local_ip,
                    })
                }
                #[cfg(not(unix))]
                {
                    let _ = (
                        local_ip,
                        interface,
                        Domain::IPV4,
                        Type::RAW,
                        SockProto::from(OSPF_IP_PROTO),
                        Socket::new,
                    );
                    anyhow::bail!("OSPF Raw IP Protocol 89 socket is only supported on Linux/Unix")
                }
            }
        }
    }

    async fn send_packet(&self, pkt_bytes: &[u8], peer: Option<SocketAddr>) -> std::io::Result<()> {
        match self {
            Self::Udp(sock) => {
                if let Some(dst) = peer {
                    sock.send_to(pkt_bytes, dst).await?;
                }
                Ok(())
            }
            #[cfg(unix)]
            Self::Raw { fd, .. } => {
                let dst_ip = match peer {
                    Some(SocketAddr::V4(v4)) => *v4.ip(),
                    _ => OSPF_ALL_SPF_ROUTERS,
                };
                let dst = socket2::SockAddr::from(SocketAddrV4::new(dst_ip, 0));
                loop {
                    let mut guard = fd.writable().await?;
                    match guard.try_io(|inner| inner.get_ref().send_to(pkt_bytes, &dst)) {
                        Ok(res) => return res.map(|_| ()),
                        Err(_would_block) => continue,
                    }
                }
            }
        }
    }

    async fn recv_packet(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        match self {
            Self::Udp(sock) => sock.recv_from(buf).await,
            #[cfg(unix)]
            Self::Raw { fd, local_ip } => loop {
                let mut guard = fd.readable().await?;
                let res = guard.try_io(|inner| {
                    let mut stack_buf = [MaybeUninit::<u8>::uninit(); 4096];
                    let cap = buf.len().min(stack_buf.len());
                    let (n, src) = inner.get_ref().recv_from(&mut stack_buf[..cap])?;
                    for i in 0..n {
                        // Safety: kernel initialized `n` bytes in `stack_buf[..n]`.
                        buf[i] = unsafe { stack_buf[i].assume_init() };
                    }
                    Ok((n, src))
                });
                match res {
                    Ok(Ok((n, src))) => {
                        // Linux AF_INET + SOCK_RAW prepends the 20+ byte IPv4 header
                        if n < 20 {
                            continue;
                        }
                        let ihl = usize::from(buf[0] & 0x0F) * 4;
                        if ihl < 20 || n <= ihl {
                            continue;
                        }
                        let payload_len = n - ihl;
                        buf.copy_within(ihl..n, 0);
                        let src_addr = src
                            .as_socket_ipv4()
                            .map(SocketAddr::V4)
                            .unwrap_or_else(|| SocketAddr::V4(SocketAddrV4::new(*local_ip, 0)));
                        return Ok((payload_len, src_addr));
                    }
                    Ok(Err(e)) => return Err(e),
                    Err(_would_block) => continue,
                }
            },
        }
    }
}

#[derive(Debug, Clone)]
pub struct OspfStubConfig {
    pub prefix: Ipv4Net,
    pub cost: u16,
}

#[derive(Debug, Clone)]
pub struct OspfPeerConfig {
    pub peer_router_id: Ipv4Addr,
    pub peer_endpoint: SocketAddr,
    pub gateway: Ipv4Addr,
    pub interface: Option<String>,
    pub cost: u16,
}

#[derive(Clone)]
pub struct OspfConfig {
    pub name: String,
    pub table: String,
    pub area_id: Ipv4Addr,
    pub transport: OspfTransportMode,
    pub hello_interval_secs: u16,
    pub dead_interval_secs: u32,
    pub preference: u16,
    /// Priority for broadcast DR/BDR election (0 = never DR).
    pub router_priority: u8,
    /// Set true on broadcast segments to elect DR/BDR and originate Network-LSAs.
    pub broadcast: bool,
    /// Optional explicit subnet mask for broadcast Hello validation & Network-LSA origination.
    pub network_mask: Option<Ipv4Addr>,
    /// Subscribe to `iris-proto-bfd` for millisecond neighbor down detection.
    pub bfd: bool,
    /// RFC 2328 §3.6 Stub Area: clears Options E-bit (0x02), rejects mismatched Hellos,
    /// and suppresses Type-5 AS-External LSAs.
    pub stub_area: bool,
    /// RFC 2328 §12.4.3 ABR default route metric (`0.0.0.0/0` Type-3 Summary LSA) for stub areas.
    pub default_cost: Option<u32>,
    /// RFC 2328 Appendix D packet authentication (None, Simple Password, or Cryptographic MD5).
    pub auth: OspfAuth,
    pub stubs: Vec<OspfStubConfig>,
    /// Optional ABR Type-3 Network Summary prefixes originated by this router (sets Router-LSA B-bit).
    pub summaries: Vec<OspfStubConfig>,
    /// Optional ABR Type-4 ASBR Summary entries `(asbr_router_id, metric)` (sets Router-LSA B-bit).
    pub asbr_summaries: Vec<(Ipv4Addr, u32)>,
    pub peers: Vec<OspfPeerConfig>,
    pub in_filter: Arc<dyn RouteFilter>,
    /// Export filter for redistributing RIB routes into OSPF as Type-5 AS-External LSAs.
    pub export_filter: Option<Arc<dyn RouteFilter>>,
}

struct NeighborState {
    router_id: Ipv4Addr,
    endpoint: SocketAddr,
    gateway: Ipv4Addr,
    priority: u8,
    declared_dr: Ipv4Addr,
    declared_bdr: Ipv4Addr,
    state: OspfNbrState,
    last_seen: Instant,
    dd_seq: u32,
    is_master: bool,
    requested: HashSet<LsrKey>,
    /// Remaining local LSA headers to transmit in MTU-sized DBD chunks during Exchange.
    dbd_summary: VecDeque<LsaHeader>,
    /// Last DBD sent (Master retransmits on timeout; Slave retransmits on duplicate Master DBD per RFC 2328 §10.8).
    last_dbd: Option<OspfDbd>,
    /// Unacknowledged LSAs awaiting LSAck for RFC 2328 §13.5 reliable retransmission.
    rxmt_lsas: HashMap<LsrKey, (Lsa, Instant)>,
    /// RFC 2328 §D.4.3 last accepted MD5 cryptographic sequence number for replay protection.
    last_crypto_seq: Option<u32>,
}

/// Allocates a Type-5 AS-External `link_state_id` per RFC 2328 Appendix E to avoid collisions
/// between overlapping prefixes sharing the same network address (e.g. `10.0.0.0/16` and `10.0.0.0/24`).
fn allocate_ext_lsid(
    v4net: Ipv4Net,
    prefix_to_lsid: &mut HashMap<Ipv4Net, Ipv4Addr>,
    lsid_to_prefix: &mut HashMap<Ipv4Addr, Ipv4Net>,
) -> Option<Ipv4Addr> {
    if let Some(&existing) = prefix_to_lsid.get(&v4net) {
        return Some(existing);
    }
    let net_ip = v4net.network();
    if let std::collections::hash_map::Entry::Vacant(e) = lsid_to_prefix.entry(net_ip) {
        prefix_to_lsid.insert(v4net, net_ip);
        e.insert(v4net);
        return Some(net_ip);
    }
    // RFC 2328 Appendix E fallback: host bits all ones (network | !netmask)
    let alt_ip = Ipv4Addr::from(u32::from(net_ip) | !u32::from(v4net.netmask()));
    if let std::collections::hash_map::Entry::Vacant(e) = lsid_to_prefix.entry(alt_ip) {
        prefix_to_lsid.insert(v4net, alt_ip);
        e.insert(v4net);
        return Some(alt_ip);
    }
    None
}

pub struct OspfProtocol {
    cfg: OspfConfig,
    tx_crypto_seq: AtomicU32,
}

impl OspfProtocol {
    pub fn new(cfg: OspfConfig) -> Self {
        let init_seq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(1);
        Self {
            cfg,
            tx_crypto_seq: AtomicU32::new(init_seq),
        }
    }

    fn encode_pkt(&self, pkt: &OspfPacket) -> Vec<u8> {
        let seq = self.tx_crypto_seq.fetch_add(1, Ordering::Relaxed);
        encode_packet_with_auth(pkt, &self.cfg.auth, seq)
    }

    /// RFC 2328 §A.2 Options field: E-bit (`0x02`) is set for normal areas and cleared for stub areas.
    fn area_options(&self) -> u8 {
        if self.cfg.stub_area { 0x00 } else { 0x02 }
    }

    /// Builds ABR Type-3 Network-Summary and Type-4 ASBR-Summary LSAs configured for this area.
    fn build_abr_summary_lsas(&self, router_id: Ipv4Addr, seq_num: u32) -> Vec<Lsa> {
        let opts = self.area_options();
        let mut out = Vec::with_capacity(
            self.cfg.summaries.len()
                + self.cfg.asbr_summaries.len()
                + usize::from(self.cfg.stub_area && self.cfg.default_cost.is_some()),
        );
        for s in &self.cfg.summaries {
            out.push(
                Lsa {
                    header: LsaHeader {
                        age: 0,
                        options: opts,
                        lsa_type: LSA_TYPE_SUMMARY_NET,
                        link_state_id: s.prefix.network(),
                        advertising_router: router_id,
                        seq_num,
                        checksum: 0,
                        length: 0,
                    },
                    body: LsaBody::Summary {
                        network_mask: s.prefix.netmask(),
                        metric: u32::from(s.cost),
                    },
                }
                .with_checksum(),
            );
        }
        // RFC 2328 §12.4.3: Stub-area ABR originates a Type-3 default route 0.0.0.0/0.
        if self.cfg.stub_area
            && let Some(cost) = self.cfg.default_cost
        {
            out.push(
                Lsa {
                    header: LsaHeader {
                        age: 0,
                        options: opts,
                        lsa_type: LSA_TYPE_SUMMARY_NET,
                        link_state_id: Ipv4Addr::UNSPECIFIED,
                        advertising_router: router_id,
                        seq_num,
                        checksum: 0,
                        length: 0,
                    },
                    body: LsaBody::Summary {
                        network_mask: Ipv4Addr::UNSPECIFIED,
                        metric: cost & 0x00ff_ffff,
                    },
                }
                .with_checksum(),
            );
        }
        // RFC 2328 §3.6: Type-4 ASBR-Summary LSAs are not flooded into stub areas.
        if !self.cfg.stub_area {
            for &(asbr_rid, metric) in &self.cfg.asbr_summaries {
                out.push(
                    Lsa {
                        header: LsaHeader {
                            age: 0,
                            options: opts,
                            lsa_type: LSA_TYPE_SUMMARY_ASBR,
                            link_state_id: asbr_rid,
                            advertising_router: router_id,
                            seq_num,
                            checksum: 0,
                            length: 0,
                        },
                        body: LsaBody::Summary {
                            network_mask: Ipv4Addr::UNSPECIFIED,
                            metric,
                        },
                    }
                    .with_checksum(),
                );
            }
        }
        out
    }

    fn local_interface_ip(&self, router_id: Ipv4Addr) -> Ipv4Addr {
        match &self.cfg.transport {
            OspfTransportMode::RawIp { local_ip, .. } if !local_ip.is_unspecified() => *local_ip,
            OspfTransportMode::Udp(SocketAddr::V4(v4)) if !v4.ip().is_unspecified() => *v4.ip(),
            _ => router_id,
        }
    }

    fn effective_network_mask(&self) -> Ipv4Addr {
        self.cfg.network_mask.unwrap_or_else(|| {
            self.cfg
                .stubs
                .first()
                .map(|s| s.prefix.netmask())
                .unwrap_or(DEFAULT_BROADCAST_MASK)
        })
    }

    /// RFC 2328 §10.4: On broadcast networks, two DROther routers stay in `TwoWay` and do NOT
    /// form a `Full` adjacency; adjacencies are only formed when self or peer is DR or BDR.
    fn should_form_adjacency(
        &self,
        router_id: Ipv4Addr,
        nbr: &NeighborState,
        cur_dr: Ipv4Addr,
        cur_bdr: Ipv4Addr,
    ) -> bool {
        if !self.cfg.broadcast {
            return true;
        }
        let local_ip = self.local_interface_ip(router_id);
        let self_is_dr_or_bdr =
            (!cur_dr.is_unspecified() && local_ip == cur_dr)
                || (!cur_bdr.is_unspecified() && local_ip == cur_bdr);
        let nbr_is_dr_or_bdr =
            (!cur_dr.is_unspecified() && nbr.gateway == cur_dr)
                || (!cur_bdr.is_unspecified() && nbr.gateway == cur_bdr);
        self_is_dr_or_bdr || nbr_is_dr_or_bdr
    }

    /// OSPF-5: Chunks LSAs into MTU-sized LSU packets so large LSDBs sync cleanly without
    /// exceeding IP/UDP MTU limits, and (OSPF-8) floods to `Exchange | Loading | Full` neighbors.
    async fn send_chunked_lsus(
        &self,
        router_id: Ipv4Addr,
        lsas: &[Lsa],
        target: SocketAddr,
        mtu: u16,
        socket: &TransportSocket,
    ) {
        if lsas.is_empty() {
            return;
        }
        let max_bytes = usize::from(mtu).saturating_sub(64).max(512);
        let mut batch: Vec<Lsa> = Vec::new();
        let mut batch_est = 32usize;
        for lsa in lsas {
            let est = usize::from(lsa.header.length).max(48);
            if !batch.is_empty() && batch_est + est > max_bytes {
                let lsu = self.encode_pkt(&OspfPacket {
                    router_id,
                    area_id: self.cfg.area_id,
                    payload: OspfPayload::LinkStateUpdate(std::mem::take(&mut batch)),
                });
                let _ = socket.send_packet(&lsu, Some(target)).await;
                batch_est = 32;
            }
            batch.push(lsa.clone());
            batch_est += est;
        }
        if !batch.is_empty() {
            let lsu = self.encode_pkt(&OspfPacket {
                router_id,
                area_id: self.cfg.area_id,
                payload: OspfPayload::LinkStateUpdate(batch),
            });
            let _ = socket.send_packet(&lsu, Some(target)).await;
        }
    }

    async fn flood_lsas_to_full(
        &self,
        router_id: Ipv4Addr,
        lsas: &[Lsa],
        exclude_router: Option<Ipv4Addr>,
        neighbors: &mut HashMap<Ipv4Addr, NeighborState>,
        mtu: u16,
        socket: &TransportSocket,
    ) {
        if lsas.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut targets = Vec::new();
        for nbr in neighbors.values_mut() {
            // OSPF-8 / RFC 2328 §13.3: Flood to neighbors in Exchange, Loading, or Full state
            if !matches!(
                nbr.state,
                OspfNbrState::Exchange | OspfNbrState::Loading | OspfNbrState::Full
            ) || Some(nbr.router_id) == exclude_router
            {
                continue;
            }
            for lsa in lsas {
                nbr.rxmt_lsas.insert(lsa.header.key(), (lsa.clone(), now));
            }
            targets.push(nbr.endpoint);
        }
        for target in targets {
            self.send_chunked_lsus(router_id, lsas, target, mtu, socket)
                .await;
        }
    }

    fn build_self_router_lsa(
        &self,
        router_id: Ipv4Addr,
        seq_num: u32,
        neighbors: &HashMap<Ipv4Addr, NeighborState>,
        dr_ip: Option<Ipv4Addr>,
    ) -> Lsa {
        let local_if_ip = self.local_interface_ip(router_id);
        let mut links = Vec::new();
        if self.cfg.broadcast {
            if let Some(dr) = dr_ip {
                // RFC 2328 §12.4.1.2:
                // - If self is DR: advertise Transit link when at least one neighbor is Full.
                // - If self is BDR or DROther: advertise Transit link ONLY when Full with the DR itself.
                let has_transit_adj = if local_if_ip == dr {
                    neighbors.values().any(|n| n.state == OspfNbrState::Full)
                } else {
                    neighbors
                        .values()
                        .any(|n| n.gateway == dr && n.state == OspfNbrState::Full)
                };
                if has_transit_adj {
                    links.push(RouterLink {
                        link_id: dr,
                        link_data: local_if_ip,
                        link_type: LINK_TYPE_TRANSIT,
                        metric: self.cfg.peers.first().map(|p| p.cost).unwrap_or(10),
                    });
                }
            }
        } else {
            let mut added_p2p = HashSet::new();
            for peer in &self.cfg.peers {
                if let Some(nbr) = neighbors.get(&peer.peer_router_id)
                    && nbr.state == OspfNbrState::Full
                {
                    added_p2p.insert(peer.peer_router_id);
                    links.push(RouterLink {
                        link_id: peer.peer_router_id,
                        // RFC 2328 §12.4.1.1: for numbered P2P links, link_data is local interface IP
                        link_data: local_if_ip,
                        link_type: LINK_TYPE_P2P,
                        metric: peer.cost,
                    });
                }
            }
            // OSPF-1: Also advertise dynamically discovered Full P2P neighbors (no static peers configured)
            let default_p2p_cost = self.cfg.peers.first().map(|p| p.cost).unwrap_or(10);
            for nbr in neighbors.values() {
                if nbr.state == OspfNbrState::Full && added_p2p.insert(nbr.router_id) {
                    links.push(RouterLink {
                        link_id: nbr.router_id,
                        link_data: local_if_ip,
                        link_type: LINK_TYPE_P2P,
                        metric: default_p2p_cost,
                    });
                }
            }
        }

        for stub in &self.cfg.stubs {
            links.push(RouterLink {
                link_id: stub.prefix.network(),
                link_data: stub.prefix.netmask(),
                link_type: LINK_TYPE_STUB,
                metric: stub.cost,
            });
        }
        // RFC 2328 §12.4.1: set B-bit (0x01) when ABR, E-bit (0x02) when ASBR (not in stub areas)
        let mut router_flags = 0u8;
        if !self.cfg.summaries.is_empty()
            || !self.cfg.asbr_summaries.is_empty()
            || (self.cfg.stub_area && self.cfg.default_cost.is_some())
        {
            router_flags |= 0x01;
        }
        if !self.cfg.stub_area && self.cfg.export_filter.is_some() {
            router_flags |= 0x02;
        }
        Lsa {
            header: LsaHeader {
                age: 0,
                options: self.area_options(),
                lsa_type: LSA_TYPE_ROUTER,
                link_state_id: router_id,
                advertising_router: router_id,
                seq_num,
                checksum: 0,
                length: 0,
            },
            body: LsaBody::Router {
                flags: router_flags,
                links,
            },
        }
        .with_checksum()
    }

    /// Regenerates self Router-LSA (and Network-LSA when DR, or flushes Network-LSA with MaxAge
    /// when stepping down from DR) and floods updated LSAs to all remaining Full neighbors.
    #[allow(clippy::too_many_arguments)]
    async fn regenerate_and_flood_self_lsas(
        &self,
        router_id: Ipv4Addr,
        seq_num: &mut u32,
        lsdb: &mut Lsdb,
        neighbors: &mut HashMap<Ipv4Addr, NeighborState>,
        cur_dr: &mut Ipv4Addr,
        cur_bdr: &mut Ipv4Addr,
        detected_mask: Option<Ipv4Addr>,
        interface_mtu: u16,
        socket: &TransportSocket,
        full_resync_lsdb: bool,
    ) {
        let elected = self.recompute_dr_bdr(router_id, neighbors, cur_dr, cur_bdr);
        let dr_ip = elected.dr.map(|c| c.interface_ip);
        *seq_num = lsa_next_seq(*seq_num);
        let self_lsa = self.build_self_router_lsa(router_id, *seq_num, neighbors, dr_ip);
        lsdb.install(self_lsa.clone());

        let mut updated_lsas = vec![self_lsa];
        let full_attached: Vec<Ipv4Addr> = neighbors
            .values()
            .filter(|n| n.state == OspfNbrState::Full)
            .map(|n| n.router_id)
            .collect();

        let is_dr_with_full = elected
            .dr
            .is_some_and(|d| d.router_id == router_id && !full_attached.is_empty());

        if let Some(dr) = elected.dr.filter(|_| is_dr_with_full) {
            let mut attached = Vec::with_capacity(1 + full_attached.len());
            attached.push(router_id);
            attached.extend(full_attached);
            let net_lsa = Lsa {
                header: LsaHeader {
                    age: 0,
                    options: self.area_options(),
                    lsa_type: LSA_TYPE_NETWORK,
                    link_state_id: dr.interface_ip,
                    advertising_router: router_id,
                    seq_num: *seq_num,
                    checksum: 0,
                    length: 0,
                },
                body: LsaBody::Network {
                    network_mask: detected_mask.unwrap_or_else(|| self.effective_network_mask()),
                    attached_routers: attached,
                },
            }
            .with_checksum();
            lsdb.install(net_lsa.clone());
            updated_lsas.push(net_lsa);
        } else {
            let own_net_keys: Vec<(Ipv4Addr, Lsa)> = lsdb
                .network_lsas
                .iter()
                .filter(|(_, l)| l.header.advertising_router == router_id)
                .map(|(&k, l)| (k, l.clone()))
                .collect();
            for (_, mut old_net) in own_net_keys {
                *seq_num = lsa_next_seq(*seq_num);
                old_net.header.age = LSA_MAX_AGE;
                old_net.header.seq_num = *seq_num;
                old_net = old_net.with_checksum();
                lsdb.install(old_net.clone());
                updated_lsas.push(old_net);
            }
        }

        if full_resync_lsdb {
            let all = lsdb.all_lsas();
            self.flood_lsas_to_full(router_id, &all, None, neighbors, interface_mtu, socket)
                .await;
        } else {
            self.flood_lsas_to_full(
                router_id,
                &updated_lsas,
                None,
                neighbors,
                interface_mtu,
                socket,
            )
            .await;
        }
    }

    async fn sync_spf_to_rib(
        &self,
        ctx: &ProtocolContext,
        lsdb: &Lsdb,
        direct_hops: &HashMap<Ipv4Addr, DirectNeighborHop>,
    ) -> anyhow::Result<usize> {
        let computed = compute_spf(ctx.router_id, lsdb, direct_hops);
        ctx.channel.begin_refresh().await?;
        let count = computed.len();
        for route in computed {
            let mut attrs = RouteAttrs::new(
                self.cfg.preference,
                RouteSource::Ospf,
                RouteDest::Unicast(route.nexthops),
            );
            attrs.igp_metric = Some(route.metric1);
            attrs.from = Some(IpAddr::V4(route.advertising_router));
            let rt_code = match route.route_type {
                crate::spf::OspfRouteType::IntraArea => 1u32,
                crate::spf::OspfRouteType::InterArea => 2u32,
                crate::spf::OspfRouteType::ExternalType1 => 3u32,
                crate::spf::OspfRouteType::ExternalType2 => 4u32,
            };
            attrs
                .ext_attrs
                .insert(ExtAttrKey::OspfRouteType, ExtAttrValue::U32(rt_code));
            attrs
                .ext_attrs
                .insert(ExtAttrKey::OspfMetric1, ExtAttrValue::U32(route.metric1));
            if let Some(m2) = route.metric2 {
                attrs
                    .ext_attrs
                    .insert(ExtAttrKey::OspfMetric2, ExtAttrValue::U32(m2));
            }
            if let Some(tag) = route.external_tag {
                attrs
                    .ext_attrs
                    .insert(ExtAttrKey::OspfTag, ExtAttrValue::U32(tag));
            }

            let entry = RouteEntry::new(
                route.prefix,
                RouteSourceId::new(self.cfg.name.clone(), 0),
                ctx.interner.intern(attrs),
            );
            ctx.channel.update(entry).await?;
        }
        ctx.channel.end_refresh().await?;
        Ok(count)
    }

    fn recompute_dr_bdr(
        &self,
        router_id: Ipv4Addr,
        neighbors: &HashMap<Ipv4Addr, NeighborState>,
        cur_dr: &mut Ipv4Addr,
        cur_bdr: &mut Ipv4Addr,
    ) -> DrElectionResult {
        if !self.cfg.broadcast {
            *cur_dr = Ipv4Addr::UNSPECIFIED;
            *cur_bdr = Ipv4Addr::UNSPECIFIED;
            return DrElectionResult {
                dr: None,
                bdr: None,
            };
        }
        let local_if_ip = self.local_interface_ip(router_id);
        let mut cands = vec![DrCandidate {
            router_id,
            interface_ip: local_if_ip,
            priority: self.cfg.router_priority,
            declared_dr: *cur_dr,
            declared_bdr: *cur_bdr,
        }];
        // RFC 2328 §9.4: only neighbors in state >= TwoWay participate in DR/BDR election
        for nbr in neighbors.values() {
            if !matches!(nbr.state, OspfNbrState::Down | OspfNbrState::Init) {
                cands.push(DrCandidate {
                    router_id: nbr.router_id,
                    interface_ip: nbr.gateway,
                    priority: nbr.priority,
                    declared_dr: nbr.declared_dr,
                    declared_bdr: nbr.declared_bdr,
                });
            }
        }
        let res = elect_dr_bdr(&cands);
        *cur_dr = res
            .dr
            .map(|c| c.interface_ip)
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        *cur_bdr = res
            .bdr
            .map(|c| c.interface_ip)
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        res
    }

    fn build_hello_packet(
        &self,
        router_id: Ipv4Addr,
        neighbors: &HashMap<Ipv4Addr, NeighborState>,
        cur_dr: &mut Ipv4Addr,
        cur_bdr: &mut Ipv4Addr,
        detected_mask: Option<Ipv4Addr>,
    ) -> Vec<u8> {
        let _ = self.recompute_dr_bdr(router_id, neighbors, cur_dr, cur_bdr);
        self.encode_pkt(&OspfPacket {
            router_id,
            area_id: self.cfg.area_id,
            payload: OspfPayload::Hello(OspfHello {
                network_mask: detected_mask.unwrap_or_else(|| self.effective_network_mask()),
                hello_interval: self.cfg.hello_interval_secs,
                options: self.area_options(),
                priority: self.cfg.router_priority,
                dead_interval: self.cfg.dead_interval_secs,
                designated_router: *cur_dr,
                backup_dr: *cur_bdr,
                neighbors: neighbors.keys().copied().collect(),
            }),
        })
    }

    /// OSPF-14: Builds a farewell Hello with an empty neighbor list so peers tear down immediately.
    fn build_goodbye_hello(
        &self,
        router_id: Ipv4Addr,
        cur_dr: Ipv4Addr,
        cur_bdr: Ipv4Addr,
        detected_mask: Option<Ipv4Addr>,
    ) -> Vec<u8> {
        self.encode_pkt(&OspfPacket {
            router_id,
            area_id: self.cfg.area_id,
            payload: OspfPayload::Hello(OspfHello {
                network_mask: detected_mask.unwrap_or_else(|| self.effective_network_mask()),
                hello_interval: self.cfg.hello_interval_secs,
                options: self.area_options(),
                priority: self.cfg.router_priority,
                dead_interval: self.cfg.dead_interval_secs,
                designated_router: cur_dr,
                backup_dr: cur_bdr,
                neighbors: Vec::new(),
            }),
        })
    }

    /// OSPF-3, OSPF-15, OSPF-16, REV-13: Auto-detects interface MTU, netmask, up-state, and ifindex.
    async fn detect_interface_params(
        &self,
        ctx: &ProtocolContext,
    ) -> (u16, Option<Ipv4Addr>, bool, Option<u32>) {
        let Ok(ifaces) = ctx.kernel.list_interfaces().await else {
            return (1500, self.cfg.network_mask, true, None);
        };
        if ifaces.is_empty() {
            return (1500, self.cfg.network_mask, true, None);
        }
        let target_ifname = match &self.cfg.transport {
            OspfTransportMode::RawIp { interface, .. } => interface.as_deref(),
            OspfTransportMode::Udp(_) => None,
        };
        let target_ip = match &self.cfg.transport {
            OspfTransportMode::RawIp { local_ip, .. } if !local_ip.is_unspecified() => {
                Some(*local_ip)
            }
            OspfTransportMode::Udp(SocketAddr::V4(v4)) if !v4.ip().is_unspecified() => {
                Some(*v4.ip())
            }
            _ => None,
        };
        let matched = ifaces.iter().find(|ifi| {
            if let Some(name) = target_ifname {
                ifi.name == name
            } else if let Some(ip) = target_ip {
                ifi.addrs.iter().any(|a| match a {
                    NetAddr::V4(v4) => v4.addr() == ip,
                    NetAddr::V6(_) => false,
                })
            } else {
                false
            }
        });
        if let Some(ifi) = matched {
            let mtu = u16::try_from(ifi.mtu).unwrap_or(1500).max(576);
            let mask = self.cfg.network_mask.or_else(|| {
                ifi.addrs.iter().find_map(|a| match a {
                    NetAddr::V4(v4) if !v4.network().is_loopback() => Some(v4.netmask()),
                    _ => None,
                })
            });
            (mtu, mask, ifi.up, Some(ifi.index))
        } else if target_ifname.is_some() || target_ip.is_some() {
            // REV-13: Configured interface was deleted or has no matching IP -> treat as down!
            (1500, self.cfg.network_mask, false, None)
        } else {
            (1500, self.cfg.network_mask, true, None)
        }
    }
}

#[async_trait]
impl Protocol for OspfProtocol {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Ospf
    }

    fn table_name(&self) -> &str {
        &self.cfg.table
    }

    fn channel_config(&self) -> ChannelConfig {
        let (export_enabled, out_filter): (bool, Arc<dyn RouteFilter>) =
            match &self.cfg.export_filter {
                Some(f) => (true, Arc::clone(f)),
                None => (false, Arc::new(iris_filter::RejectAllFilter)),
            };
        ChannelConfig {
            name: self.cfg.name.clone(),
            in_filter: Arc::clone(&self.cfg.in_filter),
            out_filter,
            export_enabled,
            ..ChannelConfig::new(self.cfg.name.clone())
        }
    }

    async fn run(
        self: Box<Self>,
        mut ctx: ProtocolContext,
        mut cmd_rx: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        let since = SystemTime::now();
        let mut socket = TransportSocket::bind(&self.cfg.transport).await?;
        info!(
            protocol = %self.cfg.name,
            router_id = %ctx.router_id,
            area = %self.cfg.area_id,
            broadcast = self.cfg.broadcast,
            "OSPFv2 engine started (RFC 2328 FSM + Type-5 AS-External)"
        );

        let mut direct_hops: HashMap<Ipv4Addr, DirectNeighborHop> = HashMap::new();
        for p in &self.cfg.peers {
            direct_hops.insert(
                p.peer_router_id,
                DirectNeighborHop {
                    gateway: p.gateway,
                    interface: p.interface.clone(),
                },
            );
        }

        let mut lsdb = Lsdb::new();
        let mut neighbors: HashMap<Ipv4Addr, NeighborState> = HashMap::new();
        let mut seq_num: u32 = LSA_INITIAL_SEQ;
        let mut ext_seq_num: u32 = LSA_INITIAL_SEQ;
        let mut cur_dr = Ipv4Addr::UNSPECIFIED;
        let mut cur_bdr = Ipv4Addr::UNSPECIFIED;
        let mut external_lsids: HashMap<Ipv4Net, Ipv4Addr> = HashMap::new();
        let mut used_ext_lsids: HashMap<Ipv4Addr, Ipv4Net> = HashMap::new();
        let mut installed_routes = 0usize;

        lsdb.install(self.build_self_router_lsa(ctx.router_id, seq_num, &neighbors, None));
        for sum_lsa in self.build_abr_summary_lsas(ctx.router_id, seq_num) {
            lsdb.install(sum_lsa);
        }

        let hello_dur = Duration::from_secs(u64::from(self.cfg.hello_interval_secs.max(1)));
        let dead_dur = Duration::from_secs(u64::from(self.cfg.dead_interval_secs.max(3)));
        let mut hello_tick = tokio::time::interval(hello_dur);
        let mut lsa_age_tick = tokio::time::interval(Duration::from_secs(10));
        lsa_age_tick.tick().await;
        let mut bfd_rx = ctx.bfd.subscribe();
        if self.cfg.bfd {
            for p in &self.cfg.peers {
                ctx.bfd.request_session(
                    &self.cfg.name,
                    BfdSessionRequest {
                        peer: IpAddr::V4(p.gateway),
                        port: 3784,
                        min_tx_ms: 100,
                        min_rx_ms: 100,
                        multiplier: 3,
                    },
                );
            }
        }
        // OSPF-3, OSPF-15, OSPF-16, REV-13: Detect real interface MTU, subnet mask, up-state, and ifindex
        let (mut interface_mtu, mut detected_mask, mut iface_up, mut iface_index) =
            self.detect_interface_params(&ctx).await;
        let mut needs_socket_rebind = false;
        let mut iface_events = ctx.kernel.subscribe_interface_events();
        // OSPF-5: 65535B receive buffer so large LSUs never truncate
        let mut rx_buf = vec![0u8; 65535];

        loop {
            let iface_fut = async {
                match iface_events.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = ctx.cancel.cancelled() => {
                    debug!(protocol = %self.cfg.name, "OSPFv2 cancelled");
                    break;
                }
                ev = iface_fut => {
                    if ev.is_some() {
                        let (new_mtu, new_mask, now_up, new_ifindex) =
                            self.detect_interface_params(&ctx).await;
                        interface_mtu = new_mtu;
                        detected_mask = new_mask;
                        let ifindex_changed =
                            new_ifindex.is_some() && new_ifindex != iface_index;
                        if (iface_up && !now_up) || (iface_index.is_some() && ifindex_changed) {
                            // OSPF-15 / REV-13: Interface went down or was deleted/recreated -> clear adjacencies immediately
                            warn!(protocol = %self.cfg.name, "OSPF-15: interface went down/recreated -> clearing adjacencies immediately");
                            neighbors.clear();
                            cur_dr = Ipv4Addr::UNSPECIFIED;
                            cur_bdr = Ipv4Addr::UNSPECIFIED;
                            self.regenerate_and_flood_self_lsas(
                                ctx.router_id,
                                &mut seq_num,
                                &mut lsdb,
                                &mut neighbors,
                                &mut cur_dr,
                                &mut cur_bdr,
                                detected_mask,
                                interface_mtu,
                                &socket,
                                false,
                            )
                            .await;
                            if let Ok(n) = self.sync_spf_to_rib(&ctx, &lsdb, &direct_hops).await {
                                installed_routes = n;
                            }
                            if matches!(self.cfg.transport, OspfTransportMode::RawIp { .. }) {
                                needs_socket_rebind = true;
                            }
                        }
                        if now_up
                            && (needs_socket_rebind || !iface_up || ifindex_changed)
                            && matches!(self.cfg.transport, OspfTransportMode::RawIp { .. })
                        {
                            match TransportSocket::bind(&self.cfg.transport).await {
                                Ok(new_sock) => {
                                    socket = new_sock;
                                    needs_socket_rebind = false;
                                    info!(protocol = %self.cfg.name, ifindex = ?new_ifindex, "REV-13: rebound OSPF raw socket after interface recovery");
                                }
                                Err(err) => {
                                    needs_socket_rebind = true;
                                    debug!(protocol = %self.cfg.name, error = %err, "REV-13: OSPF raw socket rebind deferred until IP/interface ready");
                                }
                            }
                        }
                        iface_up = now_up;
                        if new_ifindex.is_some() {
                            iface_index = new_ifindex;
                        }
                    } else {
                        iface_events = None;
                    }
                }
                _ = lsa_age_tick.tick() => {
                    let (aged_out, to_refresh) = lsdb.age_lsas(10, ctx.router_id);
                    let mut refreshed_lsas = Vec::new();
                    for mut lsa in to_refresh {
                        lsa.header.age = 0;
                        lsa.header.seq_num = lsa_next_seq(lsa.header.seq_num);
                        match lsa.header.lsa_type {
                            LSA_TYPE_AS_EXTERNAL => {
                                if lsa_seq_cmp(lsa.header.seq_num, ext_seq_num)
                                    == std::cmp::Ordering::Greater
                                {
                                    ext_seq_num = lsa.header.seq_num;
                                }
                            }
                            _ => {
                                if lsa_seq_cmp(lsa.header.seq_num, seq_num)
                                    == std::cmp::Ordering::Greater
                                {
                                    seq_num = lsa.header.seq_num;
                                }
                            }
                        }
                        lsa = lsa.with_checksum();
                        if lsdb.install(lsa.clone()) {
                            refreshed_lsas.push(lsa);
                        }
                    }
                    if !refreshed_lsas.is_empty() {
                        self.flood_lsas_to_full(
                            ctx.router_id,
                            &refreshed_lsas,
                            None,
                            &mut neighbors,
                            interface_mtu,
                            &socket,
                        )
                        .await;
                    }
                    if aged_out
                        && let Ok(n) = self.sync_spf_to_rib(&ctx, &lsdb, &direct_hops).await {
                            installed_routes = n;
                        }
                }
                ev = ctx.channel.recv_event() => {
                    let Some(ev) = ev else { break; };
                    if self.cfg.stub_area {
                        // RFC 2328 §3.6: AS-external-LSAs are not originated in stub areas.
                        continue;
                    }
                    if let RouteEvent::RouteChanged { prefix: NetAddr::V4(v4net), new, .. } = ev {
                        let mut ext_changed = None;
                        match new {
                            Some(route) if route.source.proto_name != self.cfg.name => {
                                if let Some(lsid) = allocate_ext_lsid(
                                    v4net,
                                    &mut external_lsids,
                                    &mut used_ext_lsids,
                                ) {
                                    ext_seq_num = lsa_next_seq(ext_seq_num);
                                    // OSPF-13 / BIRD2: Read ospf_metric1 / ospf_metric2 / ospf_tag,
                                    // default to E2 metric 10000, and clamp to 24-bit LSA_LS_INFINITY-1!
                                    const MAX_OSPF_METRIC: u32 = 0x00FF_FFFE;
                                    let (e_bit, raw_metric) = if let Some(ExtAttrValue::U32(m2)) =
                                        route.attrs.ext_attrs.get(&ExtAttrKey::OspfMetric2)
                                    {
                                        (true, *m2)
                                    } else if let Some(ExtAttrValue::U32(m1)) =
                                        route.attrs.ext_attrs.get(&ExtAttrKey::OspfMetric1)
                                    {
                                        (false, *m1)
                                    } else {
                                        (true, route.attrs.igp_metric.unwrap_or(10_000))
                                    };
                                    let external_tag = match route.attrs.ext_attrs.get(&ExtAttrKey::OspfTag) {
                                        Some(ExtAttrValue::U32(t)) => *t,
                                        _ => 0,
                                    };
                                    let lsa = Lsa {
                                        header: LsaHeader {
                                            age: 0,
                                            options: 0x02,
                                            lsa_type: LSA_TYPE_AS_EXTERNAL,
                                            link_state_id: lsid,
                                            advertising_router: ctx.router_id,
                                            seq_num: ext_seq_num,
                                            checksum: 0,
                                            length: 0,
                                        },
                                        body: LsaBody::AsExternal {
                                            network_mask: v4net.netmask(),
                                            e_bit,
                                            metric: raw_metric.min(MAX_OSPF_METRIC),
                                            forwarding_address: Ipv4Addr::UNSPECIFIED,
                                            external_tag,
                                        },
                                    }
                                    .with_checksum();
                                    if lsdb.install(lsa.clone()) {
                                        ext_changed = Some(lsa);
                                    }
                                }
                            }
                            _ => {
                                if let Some(lsid) = external_lsids.remove(&v4net) {
                                    used_ext_lsids.remove(&lsid);
                                    if lsdb.remove_external(lsid, ctx.router_id) {
                                        ext_seq_num = lsa_next_seq(ext_seq_num);
                                        ext_changed = Some(
                                            Lsa {
                                                header: LsaHeader {
                                                    age: LSA_MAX_AGE,
                                                    options: 0x02,
                                                    lsa_type: LSA_TYPE_AS_EXTERNAL,
                                                    link_state_id: lsid,
                                                    advertising_router: ctx.router_id,
                                                    seq_num: ext_seq_num,
                                                    checksum: 0,
                                                    length: 0,
                                                },
                                                body: LsaBody::AsExternal {
                                                    network_mask: v4net.netmask(),
                                                    e_bit: true,
                                                    metric: 0,
                                                    forwarding_address: Ipv4Addr::UNSPECIFIED,
                                                    external_tag: 0,
                                                },
                                            }
                                            .with_checksum(),
                                        );
                                    }
                                }
                            }
                        }
                        if let Some(lsa) = ext_changed {
                            self.flood_lsas_to_full(
                                ctx.router_id,
                                &[lsa],
                                None,
                                &mut neighbors,
                                interface_mtu,
                                &socket,
                            )
                            .await;
                        }
                    }
                }
                bfd_ev = bfd_rx.recv(), if self.cfg.bfd => {
                    if let Ok(ev) = bfd_ev
                        && !ev.up {
                            let dead_rids: Vec<Ipv4Addr> = neighbors
                                .values()
                                .filter(|n| IpAddr::V4(n.gateway) == ev.peer)
                                .map(|n| n.router_id)
                                .collect();
                            let mut removed = false;
                            for rid in dead_rids {
                                if neighbors.remove(&rid).is_some() {
                                    warn!(protocol = %self.cfg.name, neighbor = %rid, peer = %ev.peer, "BFD signaled neighbor Down -> tearing down OSPF adjacency");
                                    removed = true;
                                }
                            }
                            if removed {
                                self.regenerate_and_flood_self_lsas(
                                    ctx.router_id,
                                    &mut seq_num,
                                    &mut lsdb,
                                    &mut neighbors,
                                    &mut cur_dr,
                                    &mut cur_bdr,
                                    detected_mask,
                                    interface_mtu,
                                    &socket,
                                    false,
                                )
                                .await;
                                if let Ok(n) = self.sync_spf_to_rib(&ctx, &lsdb, &direct_hops).await {
                                    installed_routes = n;
                                }
                            }
                        }
                }
                _ = hello_tick.tick() => {
                    // REV-13: Retry deferred raw-socket rebind if interface IP came up after link-up event
                    if needs_socket_rebind
                        && matches!(self.cfg.transport, OspfTransportMode::RawIp { .. })
                    {
                        let (new_mtu, new_mask, now_up, new_ifindex) =
                            self.detect_interface_params(&ctx).await;
                        interface_mtu = new_mtu;
                        detected_mask = new_mask;
                        iface_up = now_up;
                        if new_ifindex.is_some() {
                            iface_index = new_ifindex;
                        }
                        if now_up
                            && let Ok(new_sock) = TransportSocket::bind(&self.cfg.transport).await
                        {
                            socket = new_sock;
                            needs_socket_rebind = false;
                            info!(protocol = %self.cfg.name, ifindex = ?new_ifindex, "REV-13: rebound OSPF raw socket on periodic retry");
                        }
                    }
                    let now = Instant::now();
                    let before_cnt = neighbors.len();
                    neighbors.retain(|_, n| now.duration_since(n.last_seen) < dead_dur);
                    if neighbors.len() != before_cnt {
                        self.regenerate_and_flood_self_lsas(
                            ctx.router_id,
                            &mut seq_num,
                            &mut lsdb,
                            &mut neighbors,
                            &mut cur_dr,
                            &mut cur_bdr,
                            detected_mask,
                            interface_mtu,
                            &socket,
                            false,
                        )
                        .await;
                        if let Ok(n) = self.sync_spf_to_rib(&ctx, &lsdb, &direct_hops).await {
                            installed_routes = n;
                        }
                    }

                    let hello = self.build_hello_packet(
                        ctx.router_id,
                        &neighbors,
                        &mut cur_dr,
                        &mut cur_bdr,
                        detected_mask,
                    );
                    for peer in &self.cfg.peers {
                        let _ = socket.send_packet(&hello, Some(peer.peer_endpoint)).await;
                    }
                    if matches!(self.cfg.transport, OspfTransportMode::RawIp { .. }) && self.cfg.peers.is_empty() {
                        let _ = socket.send_packet(&hello, None).await;
                    }

                    let promote_rids: Vec<Ipv4Addr> = neighbors
                        .values()
                        .filter(|n| {
                            n.state == OspfNbrState::TwoWay
                                && self.should_form_adjacency(ctx.router_id, n, cur_dr, cur_bdr)
                        })
                        .map(|n| n.router_id)
                        .collect();
                    for rid in promote_rids {
                        if let Some(nbr) = neighbors.get_mut(&rid) {
                            nbr.state = OspfNbrState::ExStart;
                        }
                    }

                    let mut rxmt_batches: Vec<(SocketAddr, Vec<Lsa>)> = Vec::new();
                    for nbr in neighbors.values_mut() {
                        if nbr.state == OspfNbrState::ExStart {
                            let dbd = self.encode_pkt(&OspfPacket {
                                router_id: ctx.router_id,
                                area_id: self.cfg.area_id,
                                payload: OspfPayload::DatabaseDescription(OspfDbd {
                                    interface_mtu,
                                    options: self.area_options(),
                                    flags: DBD_FLAG_INIT | DBD_FLAG_MORE | DBD_FLAG_MASTER,
                                    dd_seq: nbr.dd_seq,
                                    lsa_headers: Vec::new(),
                                }),
                            });
                            let _ = socket.send_packet(&dbd, Some(nbr.endpoint)).await;
                        } else if nbr.state == OspfNbrState::Exchange && nbr.is_master {
                            if let Some(ref last) = nbr.last_dbd {
                                let dbd = self.encode_pkt(&OspfPacket {
                                    router_id: ctx.router_id,
                                    area_id: self.cfg.area_id,
                                    payload: OspfPayload::DatabaseDescription(last.clone()),
                                });
                                let _ = socket.send_packet(&dbd, Some(nbr.endpoint)).await;
                            }
                        } else if nbr.state == OspfNbrState::Loading && !nbr.requested.is_empty() {
                            let reqs: Vec<LsrKey> = nbr.requested.iter().copied().collect();
                            let lsr = self.encode_pkt(&OspfPacket {
                                router_id: ctx.router_id,
                                area_id: self.cfg.area_id,
                                payload: OspfPayload::LinkStateRequest(reqs),
                            });
                            let _ = socket.send_packet(&lsr, Some(nbr.endpoint)).await;
                        } else if matches!(
                            nbr.state,
                            OspfNbrState::Exchange | OspfNbrState::Loading | OspfNbrState::Full
                        ) && !nbr.rxmt_lsas.is_empty()
                        {
                            let mut resend = Vec::new();
                            for (lsa, sent_at) in nbr.rxmt_lsas.values_mut() {
                                if now.duration_since(*sent_at) >= LSU_RXMT_INTERVAL {
                                    *sent_at = now;
                                    resend.push(lsa.clone());
                                }
                            }
                            if !resend.is_empty() {
                                rxmt_batches.push((nbr.endpoint, resend));
                            }
                        }
                    }
                    for (ep, resend) in rxmt_batches {
                        self.send_chunked_lsus(ctx.router_id, &resend, ep, interface_mtu, &socket)
                            .await;
                    }
                }
                recv = socket.recv_packet(&mut rx_buf) => {
                    if let Ok((n, src)) = recv {
                        let Ok((pkt, rx_crypto_seq)) =
                            decode_packet_with_auth(&rx_buf[..n], &self.cfg.auth)
                        else {
                            continue;
                        };
                        if pkt.area_id != self.cfg.area_id || pkt.router_id == ctx.router_id {
                            continue;
                        }
                        if let Some(seq) = rx_crypto_seq
                            && let Some(nbr) = neighbors.get_mut(&pkt.router_id) {
                                if nbr.last_crypto_seq.is_some_and(|prev| seq < prev) {
                                    warn!(
                                        protocol = %self.cfg.name,
                                        peer = %pkt.router_id,
                                        seq,
                                        "dropping replayed OSPF MD5 packet"
                                    );
                                    continue;
                                }
                                nbr.last_crypto_seq = Some(seq);
                            }
                        let mut lsdb_changed = false;
                        match pkt.payload {
                            OspfPayload::Hello(h) => {
                                // RFC 2328 §10.5 Hello parameter validation
                                if h.hello_interval != self.cfg.hello_interval_secs
                                    || h.dead_interval != self.cfg.dead_interval_secs
                                {
                                    debug!(
                                        protocol = %self.cfg.name,
                                        peer = %pkt.router_id,
                                        "ignoring OSPF Hello with mismatched hello/dead interval"
                                    );
                                    continue;
                                }
                                if (h.options & 0x02) != (self.area_options() & 0x02) {
                                    debug!(
                                        protocol = %self.cfg.name,
                                        peer = %pkt.router_id,
                                        peer_options = h.options,
                                        local_options = self.area_options(),
                                        "ignoring OSPF Hello with mismatched E-bit (stub area capability)"
                                    );
                                    continue;
                                }
                                if self.cfg.broadcast {
                                    let mask_ok = match self.cfg.network_mask {
                                        Some(expected) => h.network_mask == expected,
                                        None => !h.network_mask.is_unspecified(),
                                    };
                                    if !mask_ok {
                                        debug!(
                                            protocol = %self.cfg.name,
                                            peer = %pkt.router_id,
                                            mask = %h.network_mask,
                                            "ignoring broadcast OSPF Hello with mismatched network_mask"
                                        );
                                        continue;
                                    }
                                    // P0-9 / RFC 2328 §10.5: verify source IP belongs to local subnet on broadcast links
                                    let local_ip = self.local_interface_ip(ctx.router_id);
                                    if let IpAddr::V4(src_v4) = src.ip()
                                        && !src_v4.is_loopback()
                                        && !local_ip.is_unspecified()
                                        && !local_ip.is_loopback()
                                    {
                                        let mask_bits = u32::from(h.network_mask);
                                        if (u32::from(src_v4) & mask_bits)
                                            != (u32::from(local_ip) & mask_bits)
                                        {
                                            debug!(
                                                protocol = %self.cfg.name,
                                                peer = %pkt.router_id,
                                                src = %src_v4,
                                                "ignoring off-subnet broadcast OSPF Hello (P0-9)"
                                            );
                                            continue;
                                        }
                                    }
                                }

                                let sees_me = h.neighbors.contains(&ctx.router_id);
                                let gw = match src.ip() {
                                    IpAddr::V4(v4) => v4,
                                    IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
                                };
                                let is_new_nbr = !neighbors.contains_key(&pkt.router_id);
                                let entry = neighbors.entry(pkt.router_id).or_insert_with(|| {
                                    direct_hops.entry(pkt.router_id).or_insert(DirectNeighborHop {
                                        gateway: gw,
                                        interface: None,
                                    });
                                    NeighborState {
                                        router_id: pkt.router_id,
                                        endpoint: src,
                                        gateway: gw,
                                        priority: h.priority,
                                        declared_dr: h.designated_router,
                                        declared_bdr: h.backup_dr,
                                        state: OspfNbrState::Init,
                                        last_seen: Instant::now(),
                                        dd_seq: 1,
                                        is_master: ctx.router_id > pkt.router_id,
                                        requested: HashSet::new(),
                                        dbd_summary: VecDeque::new(),
                                        last_dbd: None,
                                        rxmt_lsas: HashMap::new(),
                                        last_crypto_seq: rx_crypto_seq,
                                    }
                                });
                                entry.last_seen = Instant::now();
                                entry.endpoint = src;
                                // OSPF-17: Update neighbor gateway IP when peer IP changes with same router_id
                                if !gw.is_unspecified() && entry.gateway != gw {
                                    entry.gateway = gw;
                                    if let Some(dh) = direct_hops.get_mut(&pkt.router_id) {
                                        dh.gateway = gw;
                                    } else {
                                        direct_hops.insert(
                                            pkt.router_id,
                                            DirectNeighborHop {
                                                gateway: gw,
                                                interface: None,
                                            },
                                        );
                                    }
                                    lsdb_changed = true;
                                }
                                entry.priority = h.priority;
                                entry.declared_dr = h.designated_router;
                                entry.declared_bdr = h.backup_dr;

                                let mut dropped_from_full = false;
                                if sees_me && matches!(entry.state, OspfNbrState::Init | OspfNbrState::Down) {
                                    entry.state = OspfNbrState::TwoWay;
                                } else if !sees_me
                                    && !matches!(entry.state, OspfNbrState::Init | OspfNbrState::Down)
                                {
                                    dropped_from_full = entry.state == OspfNbrState::Full;
                                    entry.state = OspfNbrState::Init;
                                    entry.requested.clear();
                                    entry.dbd_summary.clear();
                                    entry.last_dbd = None;
                                    entry.rxmt_lsas.clear();
                                    info!(protocol = %self.cfg.name, neighbor = %pkt.router_id, "OSPF 1-WayReceived -> resetting neighbor to Init");
                                }

                                let old_dr = cur_dr;
                                let old_bdr = cur_bdr;
                                let _ = self.recompute_dr_bdr(ctx.router_id, &neighbors, &mut cur_dr, &mut cur_bdr);
                                // OSPF-19: Regenerate Router-LSA & Network-LSA whenever DR or BDR changes!
                                let dr_changed = cur_dr != old_dr || cur_bdr != old_bdr;

                                if dropped_from_full || dr_changed {
                                    self.regenerate_and_flood_self_lsas(
                                        ctx.router_id,
                                        &mut seq_num,
                                        &mut lsdb,
                                        &mut neighbors,
                                        &mut cur_dr,
                                        &mut cur_bdr,
                                        detected_mask,
                                        interface_mtu,
                                        &socket,
                                        false,
                                    )
                                    .await;
                                    lsdb_changed = true;
                                }

                                let mut start_dbd = false;
                                let mut dd_seq = 1u32;
                                if let Some(nbr) = neighbors.get_mut(&pkt.router_id)
                                    && nbr.state == OspfNbrState::TwoWay
                                    && self.should_form_adjacency(ctx.router_id, nbr, cur_dr, cur_bdr)
                                {
                                    nbr.state = OspfNbrState::ExStart;
                                    dd_seq = nbr.dd_seq;
                                    start_dbd = true;
                                    debug!(protocol = %self.cfg.name, neighbor = %pkt.router_id, "OSPF neighbor TwoWay -> ExStart");
                                }

                                if is_new_nbr {
                                    let reply_hello = self.build_hello_packet(
                                        ctx.router_id,
                                        &neighbors,
                                        &mut cur_dr,
                                        &mut cur_bdr,
                                        detected_mask,
                                    );
                                    let _ = socket.send_packet(&reply_hello, Some(src)).await;
                                }

                                if start_dbd {
                                    let dbd = self.encode_pkt(&OspfPacket {
                                        router_id: ctx.router_id,
                                        area_id: self.cfg.area_id,
                                        payload: OspfPayload::DatabaseDescription(OspfDbd {
                                            interface_mtu,
                                            options: self.area_options(),
                                            flags: DBD_FLAG_INIT | DBD_FLAG_MORE | DBD_FLAG_MASTER,
                                            dd_seq,
                                            lsa_headers: Vec::new(),
                                        }),
                                    });
                                    let _ = socket.send_packet(&dbd, Some(src)).await;
                                }
                            }
                            OspfPayload::DatabaseDescription(dbd) => {
                                let Some(nbr) = neighbors.get_mut(&pkt.router_id) else {
                                    continue;
                                };
                                // P0-9: verify packet source matches known neighbor address
                                if src.ip() != IpAddr::V4(nbr.gateway) {
                                    debug!(
                                        protocol = %self.cfg.name,
                                        peer = %pkt.router_id,
                                        src = %src.ip(),
                                        expected = %nbr.gateway,
                                        "dropping OSPF DBD from mismatched source IP (P0-9)"
                                    );
                                    continue;
                                }
                                if nbr.state == OspfNbrState::TwoWay {
                                    // Broadcast DROther pairs must remain in TwoWay (RFC 2328 §10.4)
                                    continue;
                                }
                                nbr.last_seen = Instant::now();
                                let peer_init = (dbd.flags & DBD_FLAG_INIT) != 0;
                                let peer_more = (dbd.flags & DBD_FLAG_MORE) != 0;
                                let peer_ms = (dbd.flags & DBD_FLAG_MASTER) != 0;
                                let local_is_master = ctx.router_id > pkt.router_id;

                                // OSPF-6 / RFC 2328 §10.6: Receiving an Init DBD in Exchange/Loading/Full
                                // indicates SeqNumberMismatch (peer restarted DBD) -> reset to ExStart!
                                if peer_init
                                    && matches!(
                                        nbr.state,
                                        OspfNbrState::Exchange
                                            | OspfNbrState::Loading
                                            | OspfNbrState::Full
                                    )
                                {
                                    info!(protocol = %self.cfg.name, neighbor = %pkt.router_id, state = ?nbr.state, "OSPF-6: Init DBD in post-ExStart state -> SeqNumberMismatch, resetting to ExStart");
                                    nbr.state = OspfNbrState::ExStart;
                                    nbr.dd_seq = nbr.dd_seq.wrapping_add(1);
                                    nbr.requested.clear();
                                    nbr.dbd_summary.clear();
                                    nbr.last_dbd = None;
                                    nbr.rxmt_lsas.clear();
                                }

                                // RFC 2328 §10.6 ExStart negotiation (strictly requires ExStart; Init must complete 2-Way first)
                                if nbr.state == OspfNbrState::ExStart {
                                    if !local_is_master {
                                        // Slave: accept Master's initial DBD(I=1, M=1, MS=1), adopt its dd_seq,
                                        // move to Exchange, and send our first summary page with I=0, MS=0.
                                        if peer_init && peer_more && peer_ms {
                                            nbr.is_master = false;
                                            nbr.dd_seq = dbd.dd_seq;
                                            nbr.dbd_summary = lsdb.all_headers().into();
                                            nbr.state = OspfNbrState::Exchange;

                                            let mut chunk = Vec::with_capacity(DBD_MAX_HEADERS_PER_PKT);
                                            for _ in 0..DBD_MAX_HEADERS_PER_PKT {
                                                if let Some(h) = nbr.dbd_summary.pop_front() {
                                                    chunk.push(h);
                                                } else {
                                                    break;
                                                }
                                            }
                                            let reply_flags = if !nbr.dbd_summary.is_empty() {
                                                DBD_FLAG_MORE
                                            } else {
                                                0
                                            };
                                            let resp_dbd = OspfDbd {
                                                interface_mtu,
                                                options: self.area_options(),
                                                flags: reply_flags,
                                                dd_seq: nbr.dd_seq,
                                                lsa_headers: chunk,
                                            };
                                            nbr.last_dbd = Some(resp_dbd.clone());
                                            let resp = self.encode_pkt(&OspfPacket {
                                                router_id: ctx.router_id,
                                                area_id: self.cfg.area_id,
                                                payload: OspfPayload::DatabaseDescription(resp_dbd),
                                            });
                                            let _ = socket.send_packet(&resp, Some(src)).await;
                                        }
                                        continue;
                                    } else {
                                        // Master: ignore Slave's I=1 ExStart packets; wait for Slave's
                                        // acknowledgment (I=0, MS=0, dd_seq == nbr.dd_seq) before entering Exchange!
                                        if peer_init || peer_ms || dbd.dd_seq != nbr.dd_seq {
                                            continue;
                                        }
                                        nbr.is_master = true;
                                        nbr.dbd_summary = lsdb.all_headers().into();
                                        nbr.state = OspfNbrState::Exchange;

                                        // Process Slave's first summary page
                                        let mut missing = Vec::new();
                                        for hdr in &dbd.lsa_headers {
                                            let key = hdr.key();
                                            let need = match lsdb.get(&key) {
                                                None => true,
                                                Some(existing) => {
                                                    lsa_seq_cmp(hdr.seq_num, existing.header.seq_num)
                                                        == std::cmp::Ordering::Greater
                                                }
                                            };
                                            if need && nbr.requested.insert(key) {
                                                missing.push(key);
                                            }
                                        }
                                        if !missing.is_empty() {
                                            let lsr = self.encode_pkt(&OspfPacket {
                                                router_id: ctx.router_id,
                                                area_id: self.cfg.area_id,
                                                payload: OspfPayload::LinkStateRequest(missing),
                                            });
                                            let _ = socket.send_packet(&lsr, Some(src)).await;
                                        }

                                        // Master advances dd_seq and transmits its first summary page
                                        nbr.dd_seq = nbr.dd_seq.wrapping_add(1);
                                        let mut chunk = Vec::with_capacity(DBD_MAX_HEADERS_PER_PKT);
                                        for _ in 0..DBD_MAX_HEADERS_PER_PKT {
                                            if let Some(h) = nbr.dbd_summary.pop_front() {
                                                chunk.push(h);
                                            } else {
                                                break;
                                            }
                                        }
                                        let mut reply_flags = DBD_FLAG_MASTER;
                                        if !nbr.dbd_summary.is_empty() {
                                            reply_flags |= DBD_FLAG_MORE;
                                        }
                                        let resp_dbd = OspfDbd {
                                            interface_mtu,
                                            options: self.area_options(),
                                            flags: reply_flags,
                                            dd_seq: nbr.dd_seq,
                                            lsa_headers: chunk,
                                        };
                                        nbr.last_dbd = Some(resp_dbd.clone());
                                        let resp = self.encode_pkt(&OspfPacket {
                                            router_id: ctx.router_id,
                                            area_id: self.cfg.area_id,
                                            payload: OspfPayload::DatabaseDescription(resp_dbd),
                                        });
                                        let _ = socket.send_packet(&resp, Some(src)).await;
                                        continue;
                                    }
                                }

                                // RFC 2328 §10.8: Slave retransmits its cached `last_dbd` whenever it
                                // receives a duplicate Master DBD (`dd_seq == nbr.dd_seq`) in Exchange,
                                // Loading, or Full (e.g. if Slave's final M=0 ack DBD was lost in transit).
                                if !nbr.is_master
                                    && matches!(
                                        nbr.state,
                                        OspfNbrState::Exchange
                                            | OspfNbrState::Loading
                                            | OspfNbrState::Full
                                    )
                                    && peer_ms
                                    && dbd.dd_seq == nbr.dd_seq
                                {
                                    if let Some(ref cached) = nbr.last_dbd {
                                        let resp = self.encode_pkt(&OspfPacket {
                                            router_id: ctx.router_id,
                                            area_id: self.cfg.area_id,
                                            payload: OspfPayload::DatabaseDescription(
                                                cached.clone(),
                                            ),
                                        });
                                        let _ = socket.send_packet(&resp, Some(src)).await;
                                    }
                                    continue;
                                }

                                // RFC 2328 §10.6 Exchange state
                                if nbr.state == OspfNbrState::Exchange {
                                    if peer_init {
                                        continue;
                                    }
                                    if nbr.is_master {
                                        if peer_ms || dbd.dd_seq != nbr.dd_seq {
                                            debug!(
                                                protocol = %self.cfg.name,
                                                neighbor = %pkt.router_id,
                                                expected = nbr.dd_seq,
                                                got = dbd.dd_seq,
                                                "ignoring duplicate/out-of-sequence Slave DBD"
                                            );
                                            continue;
                                        }
                                    } else {
                                        if !peer_ms || dbd.dd_seq != nbr.dd_seq.wrapping_add(1) {
                                            debug!(
                                                protocol = %self.cfg.name,
                                                neighbor = %pkt.router_id,
                                                expected = nbr.dd_seq.wrapping_add(1),
                                                got = dbd.dd_seq,
                                                "ignoring duplicate/out-of-sequence Master DBD"
                                            );
                                            continue;
                                        }
                                        nbr.dd_seq = dbd.dd_seq;
                                    }

                                    let mut missing = Vec::new();
                                    for hdr in &dbd.lsa_headers {
                                        let key = hdr.key();
                                        let need = match lsdb.get(&key) {
                                            None => true,
                                            Some(existing) => {
                                                lsa_seq_cmp(hdr.seq_num, existing.header.seq_num)
                                                    == std::cmp::Ordering::Greater
                                            }
                                        };
                                        if need && nbr.requested.insert(key) {
                                            missing.push(key);
                                        }
                                    }

                                    // RFC 2328 §10.6:
                                    // - Slave ALWAYS replies to every Master DBD (echoing dd_seq), including M=0.
                                    // - Master sends another DBD (incrementing dd_seq) iff more_to_send || peer_more.
                                    let more_to_send = !nbr.dbd_summary.is_empty();
                                    if !nbr.is_master || more_to_send || peer_more {
                                        if nbr.is_master {
                                            nbr.dd_seq = nbr.dd_seq.wrapping_add(1);
                                        }
                                        let mut chunk = Vec::with_capacity(DBD_MAX_HEADERS_PER_PKT);
                                        for _ in 0..DBD_MAX_HEADERS_PER_PKT {
                                            if let Some(h) = nbr.dbd_summary.pop_front() {
                                                chunk.push(h);
                                            } else {
                                                break;
                                            }
                                        }
                                        let mut reply_flags = if nbr.is_master { DBD_FLAG_MASTER } else { 0 };
                                        if !nbr.dbd_summary.is_empty() {
                                            reply_flags |= DBD_FLAG_MORE;
                                        }
                                        let resp_dbd = OspfDbd {
                                            interface_mtu,
                                            options: self.area_options(),
                                            flags: reply_flags,
                                            dd_seq: nbr.dd_seq,
                                            lsa_headers: chunk,
                                        };
                                        nbr.last_dbd = Some(resp_dbd.clone());
                                        let resp = self.encode_pkt(&OspfPacket {
                                            router_id: ctx.router_id,
                                            area_id: self.cfg.area_id,
                                            payload: OspfPayload::DatabaseDescription(resp_dbd),
                                        });
                                        let _ = socket.send_packet(&resp, Some(src)).await;
                                    }

                                    if !missing.is_empty() {
                                        let lsr = self.encode_pkt(&OspfPacket {
                                            router_id: ctx.router_id,
                                            area_id: self.cfg.area_id,
                                            payload: OspfPayload::LinkStateRequest(missing),
                                        });
                                        let _ = socket.send_packet(&lsr, Some(src)).await;
                                    }

                                    // ExchangeDone when both sides have sent & acknowledged M=0:
                                    // - Slave just popped and transmitted its reply, so check `dbd_summary.is_empty()`.
                                    // - Master only finishes when it did not need to send another DBD (`!more_to_send`).
                                    let exchange_done = if nbr.is_master {
                                        !peer_more && !more_to_send
                                    } else {
                                        !peer_more && nbr.dbd_summary.is_empty()
                                    };
                                    if exchange_done {
                                        if nbr.is_master {
                                            nbr.last_dbd = None;
                                        }
                                        if !nbr.requested.is_empty() {
                                            nbr.state = OspfNbrState::Loading;
                                        } else {
                                            nbr.state = OspfNbrState::Full;
                                            let nbr_gw = nbr.gateway;
                                            // OSPF-12: Request BFD session on Exchange -> Full (matching Loading -> Full)
                                            if self.cfg.bfd {
                                                ctx.bfd.request_session(
                                                    &self.cfg.name,
                                                    BfdSessionRequest {
                                                        peer: IpAddr::V4(nbr_gw),
                                                        port: 3784,
                                                        min_tx_ms: 100,
                                                        min_rx_ms: 100,
                                                        multiplier: 3,
                                                    },
                                                );
                                            }
                                            info!(protocol = %self.cfg.name, neighbor = %pkt.router_id, "OSPF neighbor Exchange -> Full");
                                            self.regenerate_and_flood_self_lsas(
                                                ctx.router_id,
                                                &mut seq_num,
                                                &mut lsdb,
                                                &mut neighbors,
                                                &mut cur_dr,
                                                &mut cur_bdr,
                                                detected_mask,
                                                interface_mtu,
                                                &socket,
                                                true,
                                            )
                                            .await;
                                            lsdb_changed = true;
                                        }
                                    }
                                }
                            }
                            OspfPayload::LinkStateRequest(keys) => {
                                // P0-9 / RFC 2328 §10.7: LSR is only accepted from a known neighbor
                                // in state >= Exchange whose source IP matches the neighbor.
                                let Some(nbr) = neighbors.get_mut(&pkt.router_id) else {
                                    debug!(protocol = %self.cfg.name, src = %src, "dropping OSPF LSR from unknown neighbor (P0-9)");
                                    continue;
                                };
                                if src.ip() != IpAddr::V4(nbr.gateway)
                                    || !matches!(
                                        nbr.state,
                                        OspfNbrState::Exchange
                                            | OspfNbrState::Loading
                                            | OspfNbrState::Full
                                    )
                                {
                                    debug!(protocol = %self.cfg.name, peer = %pkt.router_id, state = ?nbr.state, "dropping OSPF LSR from unready/mismatched neighbor (P0-9)");
                                    continue;
                                }
                                let mut lsas = Vec::with_capacity(keys.len());
                                let mut missing_key = false;
                                for k in &keys {
                                    if let Some(lsa) = lsdb.get(k) {
                                        lsas.push(lsa.clone());
                                    } else {
                                        missing_key = true;
                                        break;
                                    }
                                }
                                if missing_key {
                                    // OSPF-6 / RFC 2328 §10.7 BadLSReq: reset adjacency to ExStart!
                                    warn!(protocol = %self.cfg.name, neighbor = %pkt.router_id, "OSPF-6: BadLSReq (requested unknown LSA) -> resetting neighbor to ExStart");
                                    nbr.state = OspfNbrState::ExStart;
                                    nbr.dd_seq = nbr.dd_seq.wrapping_add(1);
                                    nbr.requested.clear();
                                    nbr.dbd_summary.clear();
                                    nbr.last_dbd = None;
                                    nbr.rxmt_lsas.clear();
                                    let dd_seq = nbr.dd_seq;
                                    let dbd = self.encode_pkt(&OspfPacket {
                                        router_id: ctx.router_id,
                                        area_id: self.cfg.area_id,
                                        payload: OspfPayload::DatabaseDescription(OspfDbd {
                                            interface_mtu,
                                            options: self.area_options(),
                                            flags: DBD_FLAG_INIT | DBD_FLAG_MORE | DBD_FLAG_MASTER,
                                            dd_seq,
                                            lsa_headers: Vec::new(),
                                        }),
                                    });
                                    let _ = socket.send_packet(&dbd, Some(src)).await;
                                } else if !lsas.is_empty() {
                                    self.send_chunked_lsus(
                                        ctx.router_id,
                                        &lsas,
                                        src,
                                        interface_mtu,
                                        &socket,
                                    )
                                    .await;
                                }
                            }
                            OspfPayload::LinkStateUpdate(lsas) => {
                                let valid_sender = neighbors.get(&pkt.router_id).is_some_and(|n| {
                                    src.ip() == IpAddr::V4(n.gateway)
                                        && matches!(
                                            n.state,
                                            OspfNbrState::Exchange
                                                | OspfNbrState::Loading
                                                | OspfNbrState::Full
                                        )
                                });
                                if !valid_sender {
                                    warn!(
                                        protocol = %self.cfg.name,
                                        router_id = %pkt.router_id,
                                        src = %src,
                                        "dropping spoofed/unready OSPF LSU (P0-9)"
                                    );
                                    continue;
                                }
                                let mut ack_hdrs = Vec::new();
                                let mut newly_installed = Vec::new();
                                let mut self_flushes = Vec::new();
                                let mut send_newer_back = Vec::new();
                                let mut reoriginate_self = false;
                                let mut became_full = false;

                                for lsa in lsas {
                                    let key = lsa.header.key();
                                    ack_hdrs.push(lsa.header);
                                    if let Some(nbr) = neighbors.get_mut(&pkt.router_id) {
                                        nbr.last_seen = Instant::now();
                                        nbr.requested.remove(&key);
                                        if nbr.state == OspfNbrState::Loading && nbr.requested.is_empty() {
                                            nbr.state = OspfNbrState::Full;
                                            became_full = true;
                                            if self.cfg.bfd {
                                                ctx.bfd.request_session(
                                                    &self.cfg.name,
                                                    BfdSessionRequest {
                                                        peer: IpAddr::V4(nbr.gateway),
                                                        port: 3784,
                                                        min_tx_ms: 100,
                                                        min_rx_ms: 100,
                                                        multiplier: 3,
                                                    },
                                                );
                                            }
                                            info!(protocol = %self.cfg.name, neighbor = %pkt.router_id, "OSPF neighbor Loading -> Full");
                                        }
                                    }
                                    if self.cfg.stub_area
                                        && matches!(
                                            lsa.header.lsa_type,
                                            LSA_TYPE_AS_EXTERNAL | LSA_TYPE_SUMMARY_ASBR
                                        )
                                    {
                                        continue;
                                    }
                                    // OSPF-7 / REV-1 / REV-12 / RFC 2328 §13.4: Handle self-originated LSAs
                                    // ONLY re-originate when peer's copy is STRICTLY NEWER (Greater, not Equal!),
                                    // preventing flooding storms across triangle topologies (REV-1).
                                    if lsa.header.advertising_router == ctx.router_id {
                                        if lsa.header.lsa_type == LSA_TYPE_AS_EXTERNAL {
                                            if lsa_seq_cmp(lsa.header.seq_num, ext_seq_num)
                                                == std::cmp::Ordering::Greater
                                            {
                                                ext_seq_num = lsa.header.seq_num;
                                            }
                                            // If we no longer originate this Type-5 LSID, flush it with MaxAge
                                            // and flood back to ALL neighbors INCLUDING the sender (REV-12)!
                                            if !used_ext_lsids.contains_key(&lsa.header.link_state_id)
                                                && lsa.header.age < LSA_MAX_AGE
                                            {
                                                ext_seq_num = lsa_next_seq(ext_seq_num);
                                                let mut flush = lsa.clone();
                                                flush.header.age = LSA_MAX_AGE;
                                                flush.header.seq_num = ext_seq_num;
                                                flush = flush.with_checksum();
                                                lsdb.install(flush.clone());
                                                self_flushes.push(flush);
                                            } else if let Some(cur) = lsdb.get(&key).cloned()
                                                && used_ext_lsids.contains_key(&lsa.header.link_state_id)
                                            {
                                                // REV-28 parity for OSPFv2: if peer holds a pre-restart
                                                // copy with higher seqno or different body, re-originate!
                                                let cmp = lsa_seq_cmp(
                                                    lsa.header.seq_num,
                                                    cur.header.seq_num,
                                                );
                                                if cmp == std::cmp::Ordering::Greater
                                                    || (cmp == std::cmp::Ordering::Equal
                                                        && (lsa.header.checksum
                                                            != cur.header.checksum
                                                            || lsa.header.age >= LSA_MAX_AGE))
                                                {
                                                    ext_seq_num = lsa_next_seq(ext_seq_num);
                                                    let mut fresh = cur;
                                                    fresh.header.age = 0;
                                                    fresh.header.seq_num = ext_seq_num;
                                                    fresh = fresh.with_checksum();
                                                    lsdb.install(fresh.clone());
                                                    self_flushes.push(fresh);
                                                }
                                            }
                                            continue;
                                        } else {
                                            if lsa_seq_cmp(lsa.header.seq_num, seq_num)
                                                == std::cmp::Ordering::Greater
                                            {
                                                seq_num = lsa.header.seq_num;
                                                reoriginate_self = true;
                                            }
                                            continue;
                                        }
                                    }
                                    // OSPF-9 / RFC 2328 §13 step 8: If received LSA is strictly OLDER
                                    // than our local LSDB copy, send our newer copy back to the sender!
                                    if let Some(existing) = lsdb.get(&key)
                                        && lsa_seq_cmp(lsa.header.seq_num, existing.header.seq_num)
                                            == std::cmp::Ordering::Less
                                    {
                                        send_newer_back.push(existing.clone());
                                        continue;
                                    }
                                    if !matches!(lsa.body, LsaBody::OpaqueRaw(_))
                                        && lsdb.install(lsa.clone())
                                    {
                                        newly_installed.push(lsa);
                                        lsdb_changed = true;
                                    }
                                }

                                if !ack_hdrs.is_empty() {
                                    let ack = self.encode_pkt(&OspfPacket {
                                        router_id: ctx.router_id,
                                        area_id: self.cfg.area_id,
                                        payload: OspfPayload::LinkStateAck(ack_hdrs),
                                    });
                                    let _ = socket.send_packet(&ack, Some(src)).await;
                                }

                                if !send_newer_back.is_empty() {
                                    self.send_chunked_lsus(
                                        ctx.router_id,
                                        &send_newer_back,
                                        src,
                                        interface_mtu,
                                        &socket,
                                    )
                                    .await;
                                }

                                if !self_flushes.is_empty() {
                                    // REV-12: Do NOT exclude `pkt.router_id` — the sender is holding the stale LSA!
                                    self.flood_lsas_to_full(
                                        ctx.router_id,
                                        &self_flushes,
                                        None,
                                        &mut neighbors,
                                        interface_mtu,
                                        &socket,
                                    )
                                    .await;
                                }

                                if became_full || reoriginate_self {
                                    self.regenerate_and_flood_self_lsas(
                                        ctx.router_id,
                                        &mut seq_num,
                                        &mut lsdb,
                                        &mut neighbors,
                                        &mut cur_dr,
                                        &mut cur_bdr,
                                        detected_mask,
                                        interface_mtu,
                                        &socket,
                                        became_full,
                                    )
                                    .await;
                                    lsdb_changed = true;
                                }

                                if !newly_installed.is_empty() {
                                    self.flood_lsas_to_full(
                                        ctx.router_id,
                                        &newly_installed,
                                        Some(pkt.router_id),
                                        &mut neighbors,
                                        interface_mtu,
                                        &socket,
                                    )
                                    .await;
                                }
                            }
                            OspfPayload::LinkStateAck(ack_hdrs) => {
                                if let Some(nbr) = neighbors.get_mut(&pkt.router_id) {
                                    nbr.last_seen = Instant::now();
                                    for hdr in ack_hdrs {
                                        let key = hdr.key();
                                        let remove = nbr.rxmt_lsas.get(&key).is_some_and(|(pending, _)| {
                                            lsa_seq_cmp(hdr.seq_num, pending.header.seq_num)
                                                != std::cmp::Ordering::Less
                                        });
                                        if remove {
                                            nbr.rxmt_lsas.remove(&key);
                                        }
                                    }
                                }
                            }
                        }

                        if lsdb_changed {
                            match self.sync_spf_to_rib(&ctx, &lsdb, &direct_hops).await {
                                Ok(count) => {
                                    installed_routes = count;
                                    debug!(protocol = %self.cfg.name, lsas = lsdb.len(), routes = count, "OSPF SPF recomputed");
                                }
                                Err(err) => warn!(protocol = %self.cfg.name, error = %err, "OSPF RIB sync failed"),
                            }
                        }
                    }
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(ProtoCmd::GetStatus(reply)) => {
                            let full_cnt = neighbors.values().filter(|n| n.state == OspfNbrState::Full).count();
                            let _ = reply.send(ProtoStatus {
                                name: self.cfg.name.clone(),
                                class: ProtoClass::Ospf,
                                table: self.cfg.table.clone(),
                                state: ProtoState::Up,
                                info: format!(
                                    "area {} (full:{}/{}, lsas:{}, routes:{})",
                                    self.cfg.area_id,
                                    full_cnt,
                                    neighbors.len(),
                                    lsdb.len(),
                                    installed_routes
                                ),
                                since,
                            });
                        }
                        Some(ProtoCmd::Reload(reply)) => {
                            let r = self
                                .sync_spf_to_rib(&ctx, &lsdb, &direct_hops)
                                .await
                                .map(|n| { installed_routes = n; })
                                .map_err(|e| e.to_string());
                            let _ = reply.send(r);
                        }
                        Some(ProtoCmd::Shutdown) | None => break,
                    }
                }
            }
        }

        // OSPF-14: Send a goodbye Hello with empty neighbor list on shutdown so peers tear down immediately
        let goodbye = self.build_goodbye_hello(ctx.router_id, cur_dr, cur_bdr, detected_mask);
        for peer in &self.cfg.peers {
            let _ = socket.send_packet(&goodbye, Some(peer.peer_endpoint)).await;
        }
        if matches!(self.cfg.transport, OspfTransportMode::RawIp { .. }) && self.cfg.peers.is_empty() {
            let _ = socket.send_packet(&goodbye, None).await;
        }

        if self.cfg.bfd {
            ctx.bfd.release_sessions(&self.cfg.name);
        }
        let _ = ctx.channel.detach().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_core::IrisDaemon;
    use iris_filter::AcceptAllFilter;
    use iris_rib::{ChannelHandle, RoutingTableHandle};
    use iris_sys::memory::MemoryKernelBackend;
    use iris_types::{AddrFamily, NetAddr};
    use std::net::UdpSocket as StdUdp;
    use std::str::FromStr;

    async fn daemon(router_id: Ipv4Addr) -> (IrisDaemon, RoutingTableHandle) {
        let d = IrisDaemon::new(router_id, Arc::new(MemoryKernelBackend::new()));
        let t = d.create_table("master4", AddrFamily::Ipv4).await.unwrap();
        (d, t)
    }

    /// Adds a static route; it lives as long as the returned channel.
    async fn inject(table: &RoutingTableHandle, src: &str, pfx: &str) -> (ChannelHandle, NetAddr) {
        let pfx = NetAddr::from_str(pfx).unwrap();
        let ch = table
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new(src)
            })
            .await
            .unwrap();
        let attrs = RouteAttrs::new(200, RouteSource::Static, RouteDest::Blackhole);
        ch.update(RouteEntry::new(
            pfx,
            RouteSourceId::new(src, 0),
            Arc::new(attrs),
        ))
        .await
        .unwrap();
        (ch, pfx)
    }

    /// Backbone-area instance without peers; tests override what they exercise.
    fn ospf_cfg(name: &str, addr: SocketAddr) -> OspfConfig {
        OspfConfig {
            name: name.into(),
            table: "master4".into(),
            area_id: Ipv4Addr::UNSPECIFIED,
            transport: OspfTransportMode::Udp(addr),
            hello_interval_secs: 1,
            dead_interval_secs: 5,
            preference: 150,
            router_priority: 1,
            broadcast: false,
            network_mask: None,
            bfd: false,
            stub_area: false,
            default_cost: None,
            auth: OspfAuth::None,
            stubs: Vec::new(),
            summaries: Vec::new(),
            asbr_summaries: Vec::new(),
            peers: Vec::new(),
            in_filter: Arc::new(AcceptAllFilter),
            export_filter: None,
        }
    }

    fn ospf_peer(rid: Ipv4Addr, endpoint: SocketAddr, gateway: &str, dev: &str) -> OspfPeerConfig {
        OspfPeerConfig {
            peer_router_id: rid,
            peer_endpoint: endpoint,
            gateway: gateway.parse().unwrap(),
            interface: Some(dev.into()),
            cost: 10,
        }
    }

    fn stub(prefix: &str, cost: u16) -> Vec<OspfStubConfig> {
        vec![OspfStubConfig {
            prefix: Ipv4Net::from_str(prefix).unwrap(),
            cost,
        }]
    }

    #[tokio::test]
    async fn two_ospf_routers_complete_dbd_lsr_full_fsm_and_exchange_external_routes() {
        let addr1 = StdUdp::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let addr2 = StdUdp::bind("127.0.0.1:0").unwrap().local_addr().unwrap();

        let r1 = Ipv4Addr::new(10, 0, 0, 1);
        let r2 = Ipv4Addr::new(10, 0, 0, 2);

        let (d1, t1) = daemon(r1).await;
        let (d2, t2) = daemon(r2).await;

        let (_ch2, ext_pfx) = inject(&t2, "static2", "198.51.100.0/24").await;

        let ospf1 = OspfProtocol::new(OspfConfig {
            auth: OspfAuth::Cryptographic {
                key_id: 7,
                key: "iris-ospf-md5!".into(),
            },
            stubs: stub("10.100.1.0/24", 1),
            summaries: stub("172.16.0.0/16", 25),
            peers: vec![ospf_peer(r2, addr2, "10.0.12.2", "eth0")],
            ..ospf_cfg("ospf1", addr1)
        });

        let ospf2 = OspfProtocol::new(OspfConfig {
            auth: OspfAuth::Cryptographic {
                key_id: 7,
                key: "iris-ospf-md5!".into(),
            },
            stubs: stub("10.200.2.0/24", 5),
            peers: vec![ospf_peer(r1, addr1, "10.0.12.1", "eth0")],
            export_filter: Some(Arc::new(AcceptAllFilter)),
            ..ospf_cfg("ospf2", addr2)
        });

        d1.spawn_protocol(Box::new(ospf1)).await.unwrap();
        d2.spawn_protocol(Box::new(ospf2)).await.unwrap();

        tokio::time::sleep(Duration::from_millis(1200)).await;

        let stub_pfx = NetAddr::from_str("10.200.2.0/24").unwrap();
        let r1_stub = t1.query_routes(Some(stub_pfx)).await.unwrap();
        assert_eq!(r1_stub.len(), 1);
        assert_eq!(r1_stub[0].routes[0].attrs.source, RouteSource::Ospf);
        assert_eq!(r1_stub[0].routes[0].attrs.igp_metric, Some(15));

        let r1_ext = t1.query_routes(Some(ext_pfx)).await.unwrap();
        assert_eq!(r1_ext.len(), 1);
        assert_eq!(r1_ext[0].routes[0].attrs.source, RouteSource::Ospf);

        // Router 2 should learn Router 1's ABR Type-3 Summary LSA 172.16.0.0/16 as Inter-Area (cost 10 + 25 = 35)
        let sum_pfx = NetAddr::from_str("172.16.0.0/16").unwrap();
        let r2_sum = t2.query_routes(Some(sum_pfx)).await.unwrap();
        assert_eq!(r2_sum.len(), 1);
        assert_eq!(r2_sum[0].routes[0].attrs.igp_metric, Some(35));
        assert_eq!(
            r2_sum[0].routes[0]
                .attrs
                .ext_attrs
                .get(&ExtAttrKey::OspfRouteType),
            Some(&ExtAttrValue::U32(2)) // InterArea
        );

        d1.shutdown().await;
        d2.shutdown().await;
    }

    #[tokio::test]
    async fn stub_area_abr_default_route_and_hello_ebit_validation() {
        let s1 = StdUdp::bind("127.0.0.1:0").unwrap();
        let addr1 = s1.local_addr().unwrap();
        let s2 = StdUdp::bind("127.0.0.1:0").unwrap();
        let addr2 = s2.local_addr().unwrap();
        let s3 = StdUdp::bind("127.0.0.1:0").unwrap();
        let addr3 = s3.local_addr().unwrap();
        drop(s1);
        drop(s2);
        drop(s3);

        let r1 = Ipv4Addr::new(10, 1, 0, 1);
        let r2 = Ipv4Addr::new(10, 1, 0, 2);
        let r3 = Ipv4Addr::new(10, 1, 0, 3);
        let stub_area_id = Ipv4Addr::new(0, 0, 0, 1);

        let (d1, t1) = daemon(r1).await;
        let (d2, t2) = daemon(r2).await;
        let (d3, t3) = daemon(r3).await;

        // Inject an external static route on ABR (r1): in a stub area, Type-5 MUST be suppressed.
        let (_ch1, suppressed_ext) = inject(&t1, "static1", "203.0.113.0/24").await;

        // r1: Stub Area 0.0.0.1 ABR with default_cost = 15, peered with stub r2 and misconfigured non-stub r3.
        let ospf1 = OspfProtocol::new(OspfConfig {
            area_id: stub_area_id,
            stub_area: true,
            default_cost: Some(15),
            stubs: stub("10.10.1.0/24", 1),
            peers: vec![
                ospf_peer(r2, addr2, "10.0.12.2", "eth0"),
                ospf_peer(r3, addr3, "10.0.13.3", "eth1"),
            ],
            export_filter: Some(Arc::new(AcceptAllFilter)),
            ..ospf_cfg("ospf_abr", addr1)
        });

        // r2: Matching stub area peer (E-bit = 0)
        let ospf2 = OspfProtocol::new(OspfConfig {
            area_id: stub_area_id,
            stub_area: true,
            stubs: stub("10.10.2.0/24", 2),
            peers: vec![ospf_peer(r1, addr1, "10.0.12.1", "eth0")],
            ..ospf_cfg("ospf_stub_peer", addr2)
        });

        // r3: Misconfigured normal area peer (E-bit = 1) in area 0.0.0.1 -> Hello MUST be rejected!
        let ospf3 = OspfProtocol::new(OspfConfig {
            area_id: stub_area_id,
            stubs: stub("10.10.3.0/24", 3),
            peers: vec![ospf_peer(r1, addr1, "10.0.13.1", "eth0")],
            ..ospf_cfg("ospf_mismatch", addr3)
        });

        d1.spawn_protocol(Box::new(ospf1)).await.unwrap();
        d2.spawn_protocol(Box::new(ospf2)).await.unwrap();
        d3.spawn_protocol(Box::new(ospf3)).await.unwrap();

        tokio::time::sleep(Duration::from_millis(1200)).await;

        // r2 learns ABR's 0.0.0.0/0 Type-3 default route with cost = 10 + 15 = 25
        let default_pfx = NetAddr::from_str("0.0.0.0/0").unwrap();
        let r2_default = t2.query_routes(Some(default_pfx)).await.unwrap();
        assert_eq!(r2_default.len(), 1);
        assert_eq!(r2_default[0].routes[0].attrs.igp_metric, Some(25));
        assert_eq!(
            r2_default[0].routes[0]
                .attrs
                .ext_attrs
                .get(&ExtAttrKey::OspfRouteType),
            Some(&ExtAttrValue::U32(2)) // InterArea
        );

        // r2 MUST NOT learn the Type-5 external route suppressed by stub area rules
        let r2_ext = t2.query_routes(Some(suppressed_ext)).await.unwrap();
        assert!(r2_ext.is_empty());

        // r3 (E-bit mismatch) MUST NOT form adjacency or learn any routes from r1
        let r3_routes = t3.query_routes(None).await.unwrap();
        assert!(r3_routes.is_empty());

        d1.shutdown().await;
        d2.shutdown().await;
        d3.shutdown().await;
    }
}
