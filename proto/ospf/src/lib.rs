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

use std::collections::{HashMap, HashSet, VecDeque};
#[cfg(unix)]
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(unix)]
use std::net::SocketAddrV4;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use ipnet::Ipv4Net;
use iris_core::{ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext};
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
use crate::packet::OSPF_ALL_SPF_ROUTERS;
use crate::packet::{
    DBD_FLAG_INIT, DBD_FLAG_MASTER, DBD_FLAG_MORE, LINK_TYPE_P2P, LINK_TYPE_STUB,
    LINK_TYPE_TRANSIT, LSA_INITIAL_SEQ, LSA_MAX_AGE, LSA_TYPE_AS_EXTERNAL, LSA_TYPE_NETWORK,
    LSA_TYPE_ROUTER, Lsa, LsaBody, LsaHeader, LsrKey, OSPF_IP_PROTO, OspfDbd,
    OspfHello, OspfPacket, OspfPayload, RouterLink, decode_packet, encode_packet, lsa_next_seq,
    lsa_seq_cmp,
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
                    sock.set_multicast_loop_v4(false)?;
                    sock.join_multicast_v4(&OSPF_ALL_SPF_ROUTERS, local_ip)?;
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
    pub stubs: Vec<OspfStubConfig>,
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
    if !lsid_to_prefix.contains_key(&net_ip) {
        prefix_to_lsid.insert(v4net, net_ip);
        lsid_to_prefix.insert(net_ip, v4net);
        return Some(net_ip);
    }
    // RFC 2328 Appendix E fallback: host bits all ones (network | !netmask)
    let alt_ip = Ipv4Addr::from(u32::from(net_ip) | !u32::from(v4net.netmask()));
    if !lsid_to_prefix.contains_key(&alt_ip) {
        prefix_to_lsid.insert(v4net, alt_ip);
        lsid_to_prefix.insert(alt_ip, v4net);
        return Some(alt_ip);
    }
    None
}

pub struct OspfProtocol {
    cfg: OspfConfig,
}

impl OspfProtocol {
    pub fn new(cfg: OspfConfig) -> Self {
        Self { cfg }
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

    async fn flood_lsas_to_full(
        &self,
        router_id: Ipv4Addr,
        lsas: &[Lsa],
        exclude_router: Option<Ipv4Addr>,
        neighbors: &mut HashMap<Ipv4Addr, NeighborState>,
        socket: &TransportSocket,
    ) {
        if lsas.is_empty() {
            return;
        }
        let lsu = encode_packet(&OspfPacket {
            router_id,
            area_id: self.cfg.area_id,
            payload: OspfPayload::LinkStateUpdate(lsas.to_vec()),
        });
        let now = Instant::now();
        for nbr in neighbors.values_mut() {
            if nbr.state != OspfNbrState::Full || Some(nbr.router_id) == exclude_router {
                continue;
            }
            for lsa in lsas {
                nbr.rxmt_lsas.insert(lsa.header.key(), (lsa.clone(), now));
            }
            let _ = socket.send_packet(&lsu, Some(nbr.endpoint)).await;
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
            for peer in &self.cfg.peers {
                if let Some(nbr) = neighbors.get(&peer.peer_router_id) {
                    if nbr.state == OspfNbrState::Full {
                        links.push(RouterLink {
                            link_id: peer.peer_router_id,
                            link_data: peer.gateway,
                            link_type: LINK_TYPE_P2P,
                            metric: peer.cost,
                        });
                    }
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
        Lsa {
            header: LsaHeader {
                age: 0,
                options: 0x02,
                lsa_type: LSA_TYPE_ROUTER,
                link_state_id: router_id,
                advertising_router: router_id,
                seq_num,
                checksum: 0,
            },
            body: LsaBody::Router { flags: 0, links },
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
                    options: 0x02,
                    lsa_type: LSA_TYPE_NETWORK,
                    link_state_id: dr.interface_ip,
                    advertising_router: router_id,
                    seq_num: *seq_num,
                    checksum: 0,
                },
                body: LsaBody::Network {
                    network_mask: self.effective_network_mask(),
                    attached_routers: attached,
                },
            }
            .with_checksum();
            lsdb.install(net_lsa.clone());
            updated_lsas.push(net_lsa);
        } else {
            // If we previously originated a Network-LSA but lost DR role or all Full neighbors,
            // flush it with MaxAge (3600).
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
            self.flood_lsas_to_full(router_id, &all, None, neighbors, socket)
                .await;
        } else {
            self.flood_lsas_to_full(router_id, &updated_lsas, None, neighbors, socket)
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
                RouteDest::Unicast(vec![route.nexthop]),
            );
            attrs.igp_metric = Some(route.metric1);
            attrs.from = Some(IpAddr::V4(route.advertising_router));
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
    ) -> Vec<u8> {
        let _ = self.recompute_dr_bdr(router_id, neighbors, cur_dr, cur_bdr);
        encode_packet(&OspfPacket {
            router_id,
            area_id: self.cfg.area_id,
            payload: OspfPayload::Hello(OspfHello {
                network_mask: self.effective_network_mask(),
                hello_interval: self.cfg.hello_interval_secs,
                options: 0x02,
                priority: self.cfg.router_priority,
                dead_interval: self.cfg.dead_interval_secs,
                designated_router: *cur_dr,
                backup_dr: *cur_bdr,
                neighbors: neighbors.keys().copied().collect(),
            }),
        })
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
        let socket = TransportSocket::bind(&self.cfg.transport).await?;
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

        let hello_dur = Duration::from_secs(u64::from(self.cfg.hello_interval_secs.max(1)));
        let dead_dur = Duration::from_secs(u64::from(self.cfg.dead_interval_secs.max(3)));
        let mut hello_tick = tokio::time::interval(hello_dur);
        let mut lsa_age_tick = tokio::time::interval(Duration::from_secs(10));
        lsa_age_tick.tick().await;
        let mut bfd_rx = ctx.bfd.subscribe();
        let mut rx_buf = [0u8; 4096];

        loop {
            tokio::select! {
                _ = ctx.cancel.cancelled() => {
                    debug!(protocol = %self.cfg.name, "OSPFv2 cancelled");
                    break;
                }
                _ = lsa_age_tick.tick() => {
                    let (aged_out, to_refresh) = lsdb.age_lsas(10, ctx.router_id);
                    let mut refreshed_lsas = Vec::new();
                    for mut lsa in to_refresh {
                        lsa.header.age = 0;
                        lsa.header.seq_num = lsa_next_seq(lsa.header.seq_num);
                        // Keep outer seq_num / ext_seq_num synchronized after 1800s refresh so
                        // subsequent originations never regress to a stale sequence number!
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
                            &socket,
                        )
                        .await;
                    }
                    if aged_out {
                        if let Ok(n) = self.sync_spf_to_rib(&ctx, &lsdb, &direct_hops).await {
                            installed_routes = n;
                        }
                    }
                }
                ev = ctx.channel.recv_event() => {
                    let Some(ev) = ev else { break; };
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
                                    let lsa = Lsa {
                                        header: LsaHeader {
                                            age: 0,
                                            options: 0x02,
                                            lsa_type: LSA_TYPE_AS_EXTERNAL,
                                            link_state_id: lsid,
                                            advertising_router: ctx.router_id,
                                            seq_num: ext_seq_num,
                                            checksum: 0,
                                        },
                                        body: LsaBody::AsExternal {
                                            network_mask: v4net.netmask(),
                                            e_bit: true,
                                            metric: route.attrs.igp_metric.unwrap_or(20),
                                            forwarding_address: Ipv4Addr::UNSPECIFIED,
                                            external_tag: 0,
                                        },
                                    }
                                    .with_checksum();
                                    if lsdb.install(lsa.clone()) {
                                        ext_changed = Some(lsa);
                                    }
                                }
                            }
                            // Either withdrawn (`None`) OR optimal route became our own OSPF route:
                            // flush any previously originated Type-5 LSA with MaxAge (3600).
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
                                &socket,
                            )
                            .await;
                        }
                    }
                }
                bfd_ev = bfd_rx.recv(), if self.cfg.bfd => {
                    if let Ok(ev) = bfd_ev {
                        if !ev.up {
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
                }
                _ = hello_tick.tick() => {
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
                            &socket,
                            false,
                        )
                        .await;
                        if let Ok(n) = self.sync_spf_to_rib(&ctx, &lsdb, &direct_hops).await {
                            installed_routes = n;
                        }
                    }

                    let hello = self.build_hello_packet(ctx.router_id, &neighbors, &mut cur_dr, &mut cur_bdr);
                    for peer in &self.cfg.peers {
                        let _ = socket.send_packet(&hello, Some(peer.peer_endpoint)).await;
                    }
                    if matches!(self.cfg.transport, OspfTransportMode::RawIp { .. }) && self.cfg.peers.is_empty() {
                        let _ = socket.send_packet(&hello, None).await;
                    }

                    // Promote any TwoWay neighbors eligible after DR/BDR change, re-drive ExStart,
                    // and retransmit unacknowledged LSAs past RxmtInterval (RFC 2328 §13.5).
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

                    for nbr in neighbors.values_mut() {
                        if nbr.state == OspfNbrState::ExStart {
                            let dbd = encode_packet(&OspfPacket {
                                router_id: ctx.router_id,
                                area_id: self.cfg.area_id,
                                payload: OspfPayload::DatabaseDescription(OspfDbd {
                                    interface_mtu: 1500,
                                    options: 0x02,
                                    flags: DBD_FLAG_INIT | DBD_FLAG_MORE | DBD_FLAG_MASTER,
                                    dd_seq: nbr.dd_seq,
                                    lsa_headers: Vec::new(),
                                }),
                            });
                            let _ = socket.send_packet(&dbd, Some(nbr.endpoint)).await;
                        } else if nbr.state == OspfNbrState::Exchange && nbr.is_master {
                            if let Some(ref last) = nbr.last_dbd {
                                let dbd = encode_packet(&OspfPacket {
                                    router_id: ctx.router_id,
                                    area_id: self.cfg.area_id,
                                    payload: OspfPayload::DatabaseDescription(last.clone()),
                                });
                                let _ = socket.send_packet(&dbd, Some(nbr.endpoint)).await;
                            }
                        } else if nbr.state == OspfNbrState::Full && !nbr.rxmt_lsas.is_empty() {
                            let mut resend = Vec::new();
                            for (lsa, sent_at) in nbr.rxmt_lsas.values_mut() {
                                if now.duration_since(*sent_at) >= LSU_RXMT_INTERVAL {
                                    *sent_at = now;
                                    resend.push(lsa.clone());
                                }
                            }
                            if !resend.is_empty() {
                                let lsu = encode_packet(&OspfPacket {
                                    router_id: ctx.router_id,
                                    area_id: self.cfg.area_id,
                                    payload: OspfPayload::LinkStateUpdate(resend),
                                });
                                let _ = socket.send_packet(&lsu, Some(nbr.endpoint)).await;
                            }
                        }
                    }
                }
                recv = socket.recv_packet(&mut rx_buf) => {
                    if let Ok((n, src)) = recv {
                        let Ok(pkt) = decode_packet(&rx_buf[..n]) else {
                            continue;
                        };
                        if pkt.area_id != self.cfg.area_id || pkt.router_id == ctx.router_id {
                            continue;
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
                                    }
                                });
                                entry.last_seen = Instant::now();
                                entry.endpoint = src;
                                entry.priority = h.priority;
                                entry.declared_dr = h.designated_router;
                                entry.declared_bdr = h.backup_dr;

                                if sees_me && matches!(entry.state, OspfNbrState::Init | OspfNbrState::Down) {
                                    entry.state = OspfNbrState::TwoWay;
                                }

                                // Recompute DR/BDR with >= TwoWay neighbors before deciding adjacency
                                let _ = self.recompute_dr_bdr(ctx.router_id, &neighbors, &mut cur_dr, &mut cur_bdr);

                                let mut start_dbd = false;
                                let mut dd_seq = 1u32;
                                if let Some(nbr) = neighbors.get_mut(&pkt.router_id) {
                                    if nbr.state == OspfNbrState::TwoWay
                                        && self.should_form_adjacency(ctx.router_id, nbr, cur_dr, cur_bdr)
                                    {
                                        nbr.state = OspfNbrState::ExStart;
                                        dd_seq = nbr.dd_seq;
                                        start_dbd = true;
                                        debug!(protocol = %self.cfg.name, neighbor = %pkt.router_id, "OSPF neighbor TwoWay -> ExStart");
                                    }
                                }

                                // Reply immediately with Hello when discovering a new neighbor so 2-Way converges in ms
                                if is_new_nbr {
                                    let reply_hello = self.build_hello_packet(ctx.router_id, &neighbors, &mut cur_dr, &mut cur_bdr);
                                    let _ = socket.send_packet(&reply_hello, Some(src)).await;
                                }

                                if start_dbd {
                                    let dbd = encode_packet(&OspfPacket {
                                        router_id: ctx.router_id,
                                        area_id: self.cfg.area_id,
                                        payload: OspfPayload::DatabaseDescription(OspfDbd {
                                            interface_mtu: 1500,
                                            options: 0x02,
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
                                if nbr.state == OspfNbrState::TwoWay {
                                    // Broadcast DROther pairs must remain in TwoWay (RFC 2328 §10.4)
                                    continue;
                                }
                                nbr.last_seen = Instant::now();
                                let peer_init = (dbd.flags & DBD_FLAG_INIT) != 0;
                                let peer_more = (dbd.flags & DBD_FLAG_MORE) != 0;
                                let peer_ms = (dbd.flags & DBD_FLAG_MASTER) != 0;
                                let local_is_master = ctx.router_id > pkt.router_id;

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
                                                interface_mtu: 1500,
                                                options: 0x02,
                                                flags: reply_flags,
                                                dd_seq: nbr.dd_seq,
                                                lsa_headers: chunk,
                                            };
                                            nbr.last_dbd = Some(resp_dbd.clone());
                                            let resp = encode_packet(&OspfPacket {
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
                                            let lsr = encode_packet(&OspfPacket {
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
                                            interface_mtu: 1500,
                                            options: 0x02,
                                            flags: reply_flags,
                                            dd_seq: nbr.dd_seq,
                                            lsa_headers: chunk,
                                        };
                                        nbr.last_dbd = Some(resp_dbd.clone());
                                        let resp = encode_packet(&OspfPacket {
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
                                        let resp = encode_packet(&OspfPacket {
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
                                            interface_mtu: 1500,
                                            options: 0x02,
                                            flags: reply_flags,
                                            dd_seq: nbr.dd_seq,
                                            lsa_headers: chunk,
                                        };
                                        nbr.last_dbd = Some(resp_dbd.clone());
                                        let resp = encode_packet(&OspfPacket {
                                            router_id: ctx.router_id,
                                            area_id: self.cfg.area_id,
                                            payload: OspfPayload::DatabaseDescription(resp_dbd),
                                        });
                                        let _ = socket.send_packet(&resp, Some(src)).await;
                                    }

                                    if !missing.is_empty() {
                                        let lsr = encode_packet(&OspfPacket {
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
                                            info!(protocol = %self.cfg.name, neighbor = %pkt.router_id, "OSPF neighbor Exchange -> Full");
                                            self.regenerate_and_flood_self_lsas(
                                                ctx.router_id,
                                                &mut seq_num,
                                                &mut lsdb,
                                                &mut neighbors,
                                                &mut cur_dr,
                                                &mut cur_bdr,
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
                                let lsas: Vec<Lsa> = keys
                                    .iter()
                                    .filter_map(|k| lsdb.get(k).cloned())
                                    .collect();
                                if !lsas.is_empty() {
                                    let lsu = encode_packet(&OspfPacket {
                                        router_id: ctx.router_id,
                                        area_id: self.cfg.area_id,
                                        payload: OspfPayload::LinkStateUpdate(lsas),
                                    });
                                    let _ = socket.send_packet(&lsu, Some(src)).await;
                                }
                            }
                            OspfPayload::LinkStateUpdate(lsas) => {
                                let mut ack_hdrs = Vec::new();
                                let mut newly_installed = Vec::new();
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
                                            info!(protocol = %self.cfg.name, neighbor = %pkt.router_id, "OSPF neighbor Loading -> Full");
                                        }
                                    }
                                    if lsdb.install(lsa.clone()) {
                                        newly_installed.push(lsa);
                                        lsdb_changed = true;
                                    }
                                }

                                if !ack_hdrs.is_empty() {
                                    let ack = encode_packet(&OspfPacket {
                                        router_id: ctx.router_id,
                                        area_id: self.cfg.area_id,
                                        payload: OspfPayload::LinkStateAck(ack_hdrs),
                                    });
                                    let _ = socket.send_packet(&ack, Some(src)).await;
                                }

                                if became_full {
                                    self.regenerate_and_flood_self_lsas(
                                        ctx.router_id,
                                        &mut seq_num,
                                        &mut lsdb,
                                        &mut neighbors,
                                        &mut cur_dr,
                                        &mut cur_bdr,
                                        &socket,
                                        true,
                                    )
                                    .await;
                                    lsdb_changed = true;
                                }

                                // Transit flooding: forward newly learned LSAs to all OTHER Full neighbors
                                if !newly_installed.is_empty() {
                                    self.flood_lsas_to_full(
                                        ctx.router_id,
                                        &newly_installed,
                                        Some(pkt.router_id),
                                        &mut neighbors,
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

        let _ = ctx.channel.detach().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_core::IrisDaemon;
    use iris_filter::AcceptAllFilter;
    use iris_sys::memory::MemoryKernelBackend;
    use iris_types::{AddrFamily, NetAddr};
    use std::net::UdpSocket as StdUdp;
    use std::str::FromStr;

    #[tokio::test]
    async fn two_ospf_routers_complete_dbd_lsr_full_fsm_and_exchange_external_routes() {
        let addr1 = StdUdp::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let addr2 = StdUdp::bind("127.0.0.1:0").unwrap().local_addr().unwrap();

        let r1 = Ipv4Addr::new(10, 0, 0, 1);
        let r2 = Ipv4Addr::new(10, 0, 0, 2);

        let d1 = IrisDaemon::new(r1, Arc::new(MemoryKernelBackend::new()));
        let d2 = IrisDaemon::new(r2, Arc::new(MemoryKernelBackend::new()));
        let t1 = d1.create_table("master4", AddrFamily::Ipv4).await.unwrap();
        let t2 = d2.create_table("master4", AddrFamily::Ipv4).await.unwrap();

        let ch2 = t2
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("static2")
            })
            .await
            .unwrap();
        let ext_pfx = NetAddr::from_str("198.51.100.0/24").unwrap();
        ch2.update(RouteEntry::new(
            ext_pfx,
            RouteSourceId::new("static2", 0),
            Arc::new(RouteAttrs::new(
                200,
                RouteSource::Static,
                RouteDest::Blackhole,
            )),
        ))
        .await
        .unwrap();

        let ospf1 = OspfProtocol::new(OspfConfig {
            name: "ospf1".into(),
            table: "master4".into(),
            area_id: Ipv4Addr::UNSPECIFIED,
            transport: OspfTransportMode::Udp(addr1),
            hello_interval_secs: 1,
            dead_interval_secs: 5,
            preference: 150,
            router_priority: 1,
            broadcast: false,
            network_mask: None,
            bfd: false,
            stubs: vec![OspfStubConfig {
                prefix: Ipv4Net::from_str("10.100.1.0/24").unwrap(),
                cost: 1,
            }],
            peers: vec![OspfPeerConfig {
                peer_router_id: r2,
                peer_endpoint: addr2,
                gateway: Ipv4Addr::new(10, 0, 12, 2),
                interface: Some("eth0".into()),
                cost: 10,
            }],
            in_filter: Arc::new(AcceptAllFilter),
            export_filter: None,
        });

        let ospf2 = OspfProtocol::new(OspfConfig {
            name: "ospf2".into(),
            table: "master4".into(),
            area_id: Ipv4Addr::UNSPECIFIED,
            transport: OspfTransportMode::Udp(addr2),
            hello_interval_secs: 1,
            dead_interval_secs: 5,
            preference: 150,
            router_priority: 1,
            broadcast: false,
            network_mask: None,
            bfd: false,
            stubs: vec![OspfStubConfig {
                prefix: Ipv4Net::from_str("10.200.2.0/24").unwrap(),
                cost: 5,
            }],
            peers: vec![OspfPeerConfig {
                peer_router_id: r1,
                peer_endpoint: addr1,
                gateway: Ipv4Addr::new(10, 0, 12, 1),
                interface: Some("eth0".into()),
                cost: 10,
            }],
            in_filter: Arc::new(AcceptAllFilter),
            export_filter: Some(Arc::new(AcceptAllFilter)),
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

        d1.shutdown().await;
        d2.shutdown().await;
    }
}
