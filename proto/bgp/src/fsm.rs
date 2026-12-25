//! BGP-4 Finite State Machine, iBGP Split-Horizon, RR, Graceful Restart, BFD, RPKI & Reactive IGP NHU.
//!
//! Analogous to BIRD's `proto/bgp/bgp.c` and `proto/bgp/attrs.c`.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use iris_core::{
    LabelSwitch, LabelTable, OverlayRoute, BfdSessionRequest, BgpSessionInfo, FamilyCounts, SessionCounts, ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext,
};
use iris_filter::RouteFilter;
use iris_rib::best_path::{is_llgr_stale, total_aigp};
use iris_rib::{
    ChannelConfig, ChannelHandle, ChannelLimit, ExportMode, ExportPreFilter, LimitAction, RouteEvent,
    TableChangeEvent,
};
use iris_auth::TcpAuth;
use iris_types::te::{LastHop, SegmentRouting};
use iris_types::{
    BfdTimers, AddrFamily, AigpMode, AsPathSegment, BgpRole, DampingConfig, ExtAttrKey, ExtAttrValue, FlowRule, FlowSpecMode, GracefulRestart,
    InterfaceInfo, NetAddr, NextHopScope, Nexthop, OrfConfig, OverlayFamily, OverlayInfo, OverlayKey, ProtoClass, RoaStatus, RoaTable, RouterKeys, RouteAttrs, RouteDest, RouteEntry,
    RouteSource, RouteSourceId, Sid, as_path_first_as, as_path_len, as_path_origin_as, as_path_prepend,
    as_path_prepend_confed,
    ext_comm_validation_state,
};
use socket2::SockRef;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::{broadcast, mpsc};
use tracing::{debug, info, warn};

use crate::adj_rib_in::{AdjRib, AdjRibIn};
use crate::monitor::{Backlog, Monitor};
use crate::record;
use crate::damping::{ATTRIBUTE_CHANGE, Damper, WITHDRAWAL};
use crate::listener::{self, Peer, Subscription};
use crate::orf::{self, PrefixOrf};
use crate::secure::{ATTR_BGPSEC_PATH, Bgpsec, SecureFamilies, SecurePath};
use crate::range;
use crate::srv6::{self, ATTR_PREFIX_SID, Service, received_sid};
use iris_sys::tcp_auth;
use crate::flow::{FlowEvent, FlowSession, KeptRules};
use crate::kept::Stay;
use crate::overlay::{Announcement, KeptRoutes, OverlaySession, Received};
use crate::link_state::LinkStateSession;
use crate::packet::{
    ADD_PATH_RX, ADD_PATH_TX, AFI_IPV4, AFI_IPV6, AFI_LINK_STATE, ATTR_LINK_STATE, SAFI_FLOW_SPEC, SAFI_LINK_STATE, AS_TRANS, ATTR_AGGREGATOR, ATTR_AIGP, ATTR_AS_PATH,
    ATTR_AS4_AGGREGATOR, ATTR_AS4_PATH, ATTR_ATOMIC_AGGREGATE, ATTR_CLUSTER_LIST, ATTR_COMMUNITIES,
    ATTR_EXT_COMMUNITIES, ATTR_IPV6_EXT_COMMUNITIES, ATTR_FLAG_OPTIONAL, ATTR_FLAG_PARTIAL, ATTR_FLAG_TRANSITIVE,
    ATTR_LARGE_COMMUNITIES, ATTR_LOCAL_PREF, ATTR_MED, ATTR_MP_REACH_NLRI, ATTR_MP_UNREACH_NLRI,
    ATTR_NEXT_HOP, ATTR_ORIGIN, ATTR_ORIGINATOR_ID, ATTR_OTC, BGP_VERSION, BgpCapability,
    BgpCodecError, BgpCodecOpts, BgpMessage, BgpOrigin, CEASE_BFD_DOWN, CEASE_ADMIN_SHUTDOWN, CEASE_MAX_PREFIXES, IMPLICIT_NULL, COMM_BLACKHOLE,
    COMM_GRACEFUL_SHUTDOWN, COMM_LLGR_STALE, COMM_NO_ADVERTISE, COMM_NO_EXPORT,
    COMM_NO_EXPORT_SUBCONFED, COMM_NO_LLGR,
    NOTIFY_CEASE, NotificationMessage, ORF_RECEIVE, ORF_SEND, OpenMessage, PathAttribute,
    RR_SUBTYPE_BORR, RR_SUBTYPE_EORR, RR_SUBTYPE_NORMAL, SAFI_LABELED, SAFI_UNICAST, UpdateMessage,
    pack_announce_updates, pack_withdraw_updates, read_message_opts, write_message,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BgpFsmState {
    Idle,
    Connect,
    Active,
    OpenSent,
    OpenConfirm,
    Established,
}

impl std::fmt::Display for BgpFsmState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Idle => "Idle",
            Self::Connect => "Connect",
            Self::Active => "Active",
            Self::OpenSent => "OpenSent",
            Self::OpenConfirm => "OpenConfirm",
            Self::Established => "Established",
        };
        write!(f, "{s}")
    }
}

/// The subcode of an FSM error (RFC 6608) for a message that does not belong into a state
fn unexpected_in(state: BgpFsmState) -> u8 {
    match state {
        BgpFsmState::OpenSent => 1,
        BgpFsmState::OpenConfirm => 2,
        BgpFsmState::Established => 3,
        BgpFsmState::Idle | BgpFsmState::Connect | BgpFsmState::Active => 0,
    }
}

/// Configuration for a single BGP peer session.
#[derive(Clone)]
pub struct BgpPeerConfig {
    pub name: String,
    pub table: String,
    pub family: AddrFamily,
    pub local_as: u32,
    pub peer_as: u32,
    /// Without `peer_as`: accept any AS but this one.
    pub peer_external: bool,
    pub peer_addr: IpAddr,
    /// The interface that a link-local `peer_addr` is on.
    pub peer_interface: Option<String>,
    pub peer_port: u16,
    pub listen_addr: Option<SocketAddr>,
    pub passive: bool,
    pub local_addr: Option<IpAddr>,
    /// TCP MD5 signatures or TCP-AO.
    pub tcp_auth: TcpAuth,
    pub hold_time: u16,
    pub preference: u16,
    pub next_hop_self: NextHopScope,
    /// Keep original NEXT_HOP on export (BIRD2 `next hop keep`).
    pub next_hop_keep: NextHopScope,
    /// Route Server client mode (BIRD2 `rs client`: no own AS prepend, preserve NEXT_HOP).
    pub rs_client: bool,
    /// Enforce leftmost AS in eBGP AS_PATH matches peer_as (BIRD2 default = false, BGP-1).
    pub enforce_first_as: bool,
    pub igp_table: Option<String>,
    pub rr_client: bool,
    pub rr_cluster_id: Option<Ipv4Addr>,
    pub graceful_restart: GracefulRestart,
    pub gr_time: u16,
    /// RFC 9494: keep the routes of a lost neighbor as a last resort (needs `graceful_restart`).
    pub long_lived_gr: GracefulRestart,
    pub long_lived_gr_time: u32,
    pub bfd: Option<BfdTimers>,
    pub rpki_reload: bool,
    /// RFC 8538: handle NOTIFICATION messages like a restart (needs `graceful_restart`).
    pub graceful_notification: bool,
    /// RFC 7999: discard traffic to prefixes that the neighbor tags with BLACKHOLE.
    pub honor_blackhole: bool,
    /// RFC 8097: tell iBGP neighbors the origin validation state of routes.
    pub send_validation_state: bool,
    pub orf: OrfConfig,
    pub secondary_orf: OrfConfig,
    /// Route flap damping (eBGP only).
    pub damping: Option<DampingConfig>,
    pub keep_filtered: bool,
    pub add_path_rx: bool,
    pub add_path_tx: bool,
    /// Optional eBGP multihop TTL (RFC 4271 default = 1 for direct eBGP; e.g. `Some(64)` for multihop).
    pub multihop: Option<u8>,
    /// RFC 5082 Generalized TTL Security Mechanism (sets TX TTL/Hop Limit = 255 & RX MINTTL = 255).
    pub ttl_security: bool,
    /// RFC 8950 Extended Next Hop Encoding (carry IPv4 unicast NLRI over IPv6 next-hop).
    pub extended_next_hop: bool,
    /// RFC 8654: messages of up to 65535 bytes.
    pub extended_messages: bool,
    /// RFC 9552: exchange the topology of the network.
    pub link_state: bool,
    /// RFC 8955: exchange rules for packets, for the address families of the session.
    pub flow_spec: FlowSpecMode,
    /// Families of routes into virtual networks
    pub overlays: Vec<OverlayFamily>,
    /// RFC 5065: the AS that the confederation of `local_as` shows to others.
    pub confederation: Option<u32>,
    /// Whether the neighbor is in the same confederation.
    pub confederation_member: bool,
    /// RFC 7311; `None` for on within the network only.
    pub aigp: Option<AigpMode>,
    /// RFC 5004: keep the older one of two external routes that only differ in the router ID.
    pub prefer_older: bool,
    /// RFC 9234 BGP Role (Provider, Customer, Peer, RsServer, RsClient) enforcing OTC leak prevention.
    pub local_role: Option<BgpRole>,
    /// Maximum allowed occurrences of `local_as` in received `AS_PATH` (BIRD `allow local as`).
    pub allow_local_as: u8,
    /// RFC 9774: accept and send paths with AS_SETs all the same.
    pub allow_as_sets: bool,
    /// RFC 7705: the AS that this router belonged to before, which the neighbor may still expect.
    pub previous_as: Option<u32>,
    /// RFC 8205: exchange signed paths.
    pub bgpsec: Option<Bgpsec>,
    /// What BMP says about the neighbor (RFC 8671, Admin Label)
    pub labels: Vec<String>,
    /// RFC 9687: for how long the neighbor may take nothing, in seconds. Zero for ever, `None`
    /// for the default.
    pub send_hold_time: Option<u16>,
    /// RFC 8326 Graceful Shutdown: tag exported routes with `(65535, 0)` so peers drain traffic smoothly.
    pub graceful_shutdown: bool,
    /// Opt-in automatic `LOCAL_PREF = 0` on ingress when `(65535, 0)` is received (default false, BGP-18).
    pub graceful_shutdown_auto_lp: bool,
    /// Optional CIDR range for dynamic passive BGP peering (`neighbor range <prefix>`).
    pub peer_range: Option<NetAddr>,
    /// RFC 8277: exchange routes with MPLS labels instead of plain ones.
    pub labeled: bool,
    pub secondary_labeled: bool,
    /// RFC 8669: the neighbor is in the same segment routing domain, where labeled routes say
    /// which label of the global block everybody should use for them.
    pub segment_routing: Option<SegmentRouting>,
    /// RFC 4364 10 b: become the next hop of the routes into VPNs that are passed on.
    pub vpn_next_hop_self: bool,
    /// RFC 9252: use the SRv6 segments of routes, and pass them on.
    pub srv6: bool,
    /// The segment of this router for the packets of the routes that it announces as its own.
    pub srv6_sid: Option<Sid>,
    pub secondary_srv6_sid: Option<Sid>,
    /// Optional secondary routing table for dual-stack single-session MP-BGP (e.g. `master6` alongside `master4`).
    pub secondary_table: Option<String>,
    pub secondary_family: Option<AddrFamily>,
    pub secondary_local_addr: Option<IpAddr>,
    pub secondary_igp_table: Option<String>,
    pub secondary_preference: Option<u16>,
    pub secondary_next_hop_self: Option<NextHopScope>,
    pub secondary_next_hop_keep: Option<NextHopScope>,
    pub secondary_add_path_rx: Option<bool>,
    pub secondary_add_path_tx: Option<bool>,
    pub secondary_keep_filtered: Option<bool>,
    pub secondary_import_limit: Option<ChannelLimit>,
    pub secondary_receive_limit: Option<ChannelLimit>,
    pub secondary_export_limit: Option<ChannelLimit>,
    pub secondary_in_filter: Option<Arc<dyn RouteFilter>>,
    pub secondary_out_filter: Option<Arc<dyn RouteFilter>>,
    /// How many routes the import filter may accept
    pub import_limit: Option<ChannelLimit>,
    /// How many routes the neighbor may send, whatever the import filter does with them
    pub receive_limit: Option<ChannelLimit>,
    /// How many routes the neighbor may get
    pub export_limit: Option<ChannelLimit>,
    pub in_filter: Arc<dyn RouteFilter>,
    pub out_filter: Arc<dyn RouteFilter>,
}

/// Applies BGP TTL / GTSM (RFC 5082) socket options to an active or accepted TCP stream.
/// Applies Linux kernel receive-side GTSM (`IP_MINTTL = 255` / `IPV6_MINHOPCOUNT = 255`) for RFC 5082 (BGP-3).
#[cfg(target_os = "linux")]
fn apply_bgp_rx_gtsm<T: std::os::unix::io::AsRawFd>(sock: &T, is_v6: bool) {
    const IPPROTO_IP: i32 = 0;
    const IP_MINTTL: i32 = 21;
    const IPPROTO_IPV6: i32 = 41;
    const IPV6_MINHOPCOUNT: i32 = 73;
    unsafe extern "C" {
        fn setsockopt(
            socket: i32,
            level: i32,
            name: i32,
            value: *const std::ffi::c_void,
            option_len: u32,
        ) -> i32;
    }
    let min_ttl: i32 = 255;
    unsafe {
        if is_v6 {
            setsockopt(
                sock.as_raw_fd(),
                IPPROTO_IPV6,
                IPV6_MINHOPCOUNT,
                (&min_ttl as *const i32).cast(),
                std::mem::size_of::<i32>() as u32,
            );
        } else {
            setsockopt(
                sock.as_raw_fd(),
                IPPROTO_IP,
                IP_MINTTL,
                (&min_ttl as *const i32).cast(),
                std::mem::size_of::<i32>() as u32,
            );
        }
    }
}

/// Applies outbound TTL and optional RFC 5082 RX GTSM to a BGP TCP stream.
fn apply_bgp_ttl(stream: &TcpStream, ttl: Option<u8>) {
    let Some(ttl) = ttl else {
        return;
    };
    let sock = SockRef::from(stream);
    match stream.peer_addr() {
        Ok(SocketAddr::V4(_)) => {
            let _ = sock.set_ttl_v4(u32::from(ttl));
            #[cfg(target_os = "linux")]
            if ttl == 255 {
                apply_bgp_rx_gtsm(stream, false);
            }
        }
        Ok(SocketAddr::V6(_)) => {
            let _ = sock.set_unicast_hops_v6(u32::from(ttl));
            #[cfg(target_os = "linux")]
            if ttl == 255 {
                apply_bgp_rx_gtsm(stream, true);
            }
        }
        Err(_) => {}
    }
}

/// Dials a BGP TCP peer while honoring optional `local_addr` source binding and TTL/GTSM.
async fn dial_bgp_tcp(
    (peer_ip, peer_port): (IpAddr, u16),
    interface: Option<String>,
    local_addr: Option<IpAddr>,
    ttl: Option<u8>,
    auth: TcpAuth,
    vrf: Option<String>,
) -> std::io::Result<TcpStream> {
    let peer_sock = listener::scoped_addr(peer_ip, peer_port, interface.as_deref())?;
    let sock = match peer_sock {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    if let Some(vrf) = vrf {
        sock.bind_device(Some(vrf.as_bytes()))?;
    }
    tcp_auth::protect(&sock, NetAddr::from(peer_ip), &auth, true)?;
    if let Some(ttl) = ttl {
        let sref = SockRef::from(&sock);
        match peer_sock {
            SocketAddr::V4(_) => {
                let _ = sref.set_ttl_v4(u32::from(ttl));
            }
            SocketAddr::V6(_) => {
                let _ = sref.set_unicast_hops_v6(u32::from(ttl));
            }
        }
    }
    if let Some(src_ip) = local_addr
        && src_ip.is_ipv4() == peer_sock.is_ipv4()
        && let Err(err) = sock.bind(listener::scoped_addr(src_ip, 0, interface.as_deref())?)
    {
        // BGP-24: Do not silently fall back to a wrong source IP when `local_addr` was explicitly set
        if !peer_sock.ip().is_loopback() {
            return Err(err);
        }
        debug!(%src_ip, %peer_sock, error = %err, "loopback local_addr bind skipped");
    }
    let stream = sock.connect(peer_sock).await?;
    apply_bgp_ttl(&stream, ttl);
    Ok(stream)
}

/// Bound for a single message outside of an established session (P0-5), so that a stalled peer never
/// wedges the FSM or reconfigure.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// Encodes and writes a BGP message with a bounded write timeout (`P0-5`).
/// Returns:
/// - `Ok(true)` if encoded and written cleanly.
/// - `Ok(false)` if encoding failed ONLY because the message exceeds 4096 bytes (`P0-3`):
///   the caller skips/withdraws that single route WITHOUT tearing down the BGP session!
/// - `Err(BgpCodecError)` on I/O error or send timeout.
async fn write_bgp_checked<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &BgpMessage,
    opts: BgpCodecOpts,
) -> Result<bool, BgpCodecError> {
    use tokio::io::AsyncWriteExt;
    let bytes = match crate::packet::encode_message_opts(msg, opts) {
        Ok(b) => b,
        Err(BgpCodecError::InvalidLength(len)) => {
            warn!(
                len,
                "skipping oversized BGP message without tearing down session (P0-3)"
            );
            return Ok(false);
        }
        Err(other) => return Err(other),
    };
    match tokio::time::timeout(WRITE_TIMEOUT, writer.write_all(&bytes)).await {
        Ok(Ok(())) => Ok(true),
        Ok(Err(io_err)) => Err(BgpCodecError::Io(io_err)),
        Err(_) => Err(BgpCodecError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "the neighbor does not take the message",
        ))),
    }
}

fn open_supports_family(open: &OpenMessage, afi: u16, safi: u8) -> bool {
    let has_any_mp = open
        .capabilities
        .iter()
        .any(|c| matches!(c, BgpCapability::Multiprotocol { .. }));
    if !has_any_mp {
        // RFC 4271 legacy speaker without MP capability implicitly supports IPv4 Unicast
        return afi == AFI_IPV4 && safi == SAFI_UNICAST;
    }
    open.supports_mp(afi, safi)
}

/// Time allowed for a TCP connect, and for each peer message awaited during the OPEN handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// How long a usable connection waits for the OPEN on the colliding connection that would win.
const COLLISION_WAIT: Duration = Duration::from_secs(5);
/// Delay before dialing again after a failed connection or a closed session.
const CONNECT_RETRY: Duration = Duration::from_secs(2);

type DialFuture = Pin<Box<dyn Future<Output = std::io::Result<TcpStream>> + Send>>;
type ReadFuture =
    Pin<Box<dyn Future<Output = (OwnedReadHalf, Result<BgpMessage, BgpCodecError>)> + Send>>;
type WriteFuture =
    Pin<Box<dyn Future<Output = (OwnedWriteHalf, std::io::Result<()>)> + Send>>;

/// Reads one message, handing the read half back with it. Reading is not cancel-safe, so the
/// returned future must be kept across `select!` iterations until it completes.
async fn read_owned(
    mut reader: OwnedReadHalf,
    opts: BgpCodecOpts,
) -> (OwnedReadHalf, Result<BgpMessage, BgpCodecError>) {
    let res = read_message_opts(&mut reader, opts).await;
    (reader, res)
}

/// Writes one chunk of pre-encoded BGP frames, handing the write half back. Fails with `TimedOut` if
/// the neighbor takes nothing for as long as `send_hold` (RFC 9687).
async fn write_bytes_owned(
    mut writer: OwnedWriteHalf,
    bytes: Vec<u8>,
    send_hold: Option<Duration>,
) -> (OwnedWriteHalf, std::io::Result<()>) {
    use tokio::io::AsyncWriteExt;
    let mut rest = bytes.as_slice();
    while !rest.is_empty() {
        let write = writer.write(rest);
        let written = match send_hold {
            Some(limit) => tokio::time::timeout(limit, write)
                .await
                .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into())),
            None => write.await,
        };
        match written {
            Ok(0) => return (writer, Err(std::io::ErrorKind::WriteZero.into())),
            Ok(count) => rest = &rest[count..],
            Err(err) => return (writer, Err(err)),
        }
    }
    (writer, Ok(()))
}

async fn poll_writing(writing: &mut Option<WriteFuture>) -> (OwnedWriteHalf, std::io::Result<()>) {
    match writing.as_mut() {
        Some(fut) => {
            let res = fut.await;
            *writing = None;
            res
        }
        None => std::future::pending().await,
    }
}

/// REV-33: Hard upper bound (64 MiB) on queued outbound BGP wire frames per peer so a slow or
/// abusive peer cannot drive unbounded memory growth.
const MAX_TX_QUEUE_BYTES: usize = 64 * 1024 * 1024;
/// REV-35: Low-water mark for streaming bulk BGP dumps (initial Adj-RIB-Out sync and
/// Route-Refresh). We only encode and enqueue the next chunk of prefixes once queued TX bytes
/// drop below this threshold, so arbitrarily large tables (>64 MiB on wire) stream cleanly
/// without tripping `MAX_TX_QUEUE_BYTES`.
const TX_STREAM_LOW_WATERMARK: usize = 512 * 1024;
/// Maximum number of announced prefixes encoded per streaming bulk-dump / dirty-export chunk (REV-35).
const TX_STREAM_CHUNK_ROUTES: usize = 512;
/// Maximum number of withdrawn prefixes coalesced per streaming dirty-export chunk (REV-38 / REV-40).
/// 4096 IPv4 `/24` withdrawals pack into ~4 full 4096-byte BGP UPDATE PDUs (~16 KiB).
const TX_STREAM_WITHDRAW_CHUNK: usize = 4096;

/// In-progress streaming dump of Adj-RIB-Out (initial session sync or Route-Refresh) (REV-35).
struct PendingDump {
    remaining_prefixes: Vec<NetAddr>,
    trailing_markers: Vec<BgpMessage>,
    /// `false` for initial session sync (skip prefixes already sent unchanged by live events),
    /// `true` for Route-Refresh (re-advertise all matching prefixes even if unchanged).
    is_refresh: bool,
}

struct BgpTxQueue {
    frames: VecDeque<Vec<u8>>,
    queued_bytes: usize,
    max_bytes: usize,
    /// A copy of what is sent, for those who watch the session
    copies: Option<Vec<UpdateMessage>>,
}

impl Default for BgpTxQueue {
    fn default() -> Self {
        Self::with_limit(MAX_TX_QUEUE_BYTES)
    }
}

impl BgpTxQueue {
    fn with_limit(max_bytes: usize) -> Self {
        Self {
            frames: VecDeque::new(),
            queued_bytes: 0,
            max_bytes,
            copies: None,
        }
    }

    fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    fn queued_bytes(&self) -> usize {
        self.queued_bytes
    }

    fn pop_batch(&mut self, max_bytes: usize) -> Option<Vec<u8>> {
        let mut batch = self.frames.pop_front()?;
        self.queued_bytes = self.queued_bytes.saturating_sub(batch.len());
        while batch.len() < max_bytes {
            if let Some(front) = self.frames.front()
                && batch.len() + front.len() <= max_bytes
            {
                let next = self.frames.pop_front().unwrap();
                self.queued_bytes = self.queued_bytes.saturating_sub(next.len());
                batch.extend_from_slice(&next);
            } else {
                break;
            }
        }
        Some(batch)
    }
}

/// Encodes `msg` and queues its wire bytes for non-blocking concurrent transmission (REV-26 / REV-33).
/// Returns `Ok(false)` on oversized (> 4096B) UPDATEs so the caller can skip/withdraw without
/// tearing down the BGP session (P0-3), or `Err` when the bounded TX queue overflows (`tx_queue.max_bytes`).
fn enqueue_bgp_msg(
    tx_queue: &mut BgpTxQueue,
    msg: &BgpMessage,
    opts: BgpCodecOpts,
    priority: bool,
) -> Result<bool, BgpCodecError> {
    let bytes = match crate::packet::encode_message_opts(msg, opts) {
        Ok(b) => b,
        Err(BgpCodecError::InvalidLength(len)) => {
            warn!(
                len,
                "skipping oversized BGP message without tearing down session (P0-3)"
            );
            return Ok(false);
        }
        Err(other) => return Err(other),
    };
    if !priority && tx_queue.queued_bytes.saturating_add(bytes.len()) > tx_queue.max_bytes {
        return Err(BgpCodecError::Io(std::io::Error::new(
            std::io::ErrorKind::WriteZero,
            format!(
                "BGP TX queue exceeded {} bytes limit (REV-33)",
                tx_queue.max_bytes
            ),
        )));
    }
    if let (Some(copies), BgpMessage::Update(update)) = (&mut tx_queue.copies, msg) {
        copies.push(update.clone());
    }
    tx_queue.queued_bytes = tx_queue.queued_bytes.saturating_add(bytes.len());
    if priority {
        tx_queue.frames.push_front(bytes);
    } else {
        tx_queue.frames.push_back(bytes);
    }
    Ok(true)
}

/// Collects `(prefix, path_id)` pairs from an announce `UpdateMessage` (used to identify
/// oversized > 4096B routes skipped by P0-3 so previously advertised copies can be withdrawn).
fn collect_update_nlris(upd: &UpdateMessage, out: &mut HashSet<(NetAddr, u32)>) {
    for (idx, &pfx) in upd.nlri.iter().enumerate() {
        let pid = upd.nlri_path_ids.get(idx).copied().unwrap_or(0);
        out.insert((NetAddr::V4(pfx), pid));
    }
    for attr in &upd.attributes {
        if let PathAttribute::MpReachNlri { nlri, path_ids, .. } = attr {
            for (idx, &pfx) in nlri.iter().enumerate() {
                let pid = path_ids.get(idx).copied().unwrap_or(0);
                out.insert((pfx, pid));
            }
        }
    }
}

/// Best-effort bounded flush of a fatal NOTIFICATION before closing an Established TCP session.
async fn send_shutdown_notify(
    writer_idle: &mut Option<OwnedWriteHalf>,
    writing: &mut Option<WriteFuture>,
    msg: &BgpMessage,
    opts: BgpCodecOpts,
) {
    let mut writer = match writer_idle.take() {
        Some(w) => Some(w),
        None => match writing.take() {
            Some(fut) => match tokio::time::timeout(Duration::from_secs(2), fut).await {
                Ok((w, Ok(()))) => Some(w),
                _ => None,
            },
            None => None,
        },
    };
    if let Some(ref mut w) = writer {
        let _ = tokio::time::timeout(Duration::from_secs(2), write_bgp_checked(w, msg, opts)).await;
    }
}

fn arm_read(reader: OwnedReadHalf) -> ReadFuture {
    Box::pin(read_owned(reader, BgpCodecOpts::new(true, false)))
}

/// One TCP connection going through `OpenSent` / `OpenConfirm`. A peer can have two of these at
/// once (one dialed, one accepted) until RFC 4271 §6.8 collision resolution closes one.
struct Handshake {
    remote_ip: Option<IpAddr>,
    remote_port: Option<u16>,
    local_ip: Option<IpAddr>,
    local_port: Option<u16>,
    sent_open_bytes: Vec<u8>,
    writer: OwnedWriteHalf,
    /// In-flight read, kept across `select!` iterations so partially read messages are not lost.
    reading: Option<ReadFuture>,
    /// The read half once the peer's KEEPALIVE has arrived (later bytes belong to Established).
    reader: Option<OwnedReadHalf>,
    peer_open: Option<OpenMessage>,
    keepalive_sent: bool,
    deadline: tokio::time::Instant,
}

impl Handshake {
    /// Sends our OPEN on a fresh connection, entering `OpenSent`.
    async fn start(stream: TcpStream, open: &BgpMessage) -> Result<Self, BgpCodecError> {
        let remote_sock = stream.peer_addr().ok();
        let local_sock = stream.local_addr().ok();
        let remote_ip = remote_sock.map(|a| a.ip());
        let remote_port = remote_sock.map(|a| a.port());
        let local_ip = local_sock.map(|a| a.ip());
        let local_port = local_sock.map(|a| a.port());
        let sent_open_bytes = crate::packet::encode_message(open, true).unwrap_or_default();
        let (reader, mut writer) = stream.into_split();
        write_message(&mut writer, open, true).await?;
        Ok(Self {
            remote_ip,
            remote_port,
            local_ip,
            local_port,
            sent_open_bytes,
            writer,
            reading: Some(arm_read(reader)),
            reader: None,
            peer_open: None,
            keepalive_sent: false,
            deadline: tokio::time::Instant::now() + HANDSHAKE_TIMEOUT,
        })
    }

    /// Cancel-safe wait for the next peer message. Never resolves once the KEEPALIVE is in.
    async fn next_message(&mut self) -> Result<BgpMessage, BgpCodecError> {
        let Some(reading) = self.reading.as_mut() else {
            return std::future::pending().await;
        };
        match tokio::time::timeout_at(self.deadline, reading).await {
            Ok((reader, res)) => {
                self.reading = None;
                self.reader = Some(reader);
                res
            }
            Err(_) => Err(BgpCodecError::Io(std::io::ErrorKind::TimedOut.into())),
        }
    }

    /// Sends the last message of this connection.
    async fn notify(&mut self, notification: NotificationMessage) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let _ = write_message(
            &mut self.writer,
            &BgpMessage::Notification(notification),
            true,
        )
        .await;
        let _ = self.writer.shutdown().await;
        let (reader, reading) = (self.reader.take(), self.reading.take());
        // Closing while something is still on its way here would take the message from the peer.
        tokio::spawn(tokio::time::timeout(Duration::from_secs(1), async move {
            let mut reader = match (reader, reading) {
                (Some(reader), _) => reader,
                (None, Some(reading)) => reading.await.0,
                (None, None) => return,
            };
            let mut unused = [0; 256];
            while reader.read(&mut unused).await.is_ok_and(|n| n > 0) {}
        }));
    }

    fn state(&self) -> BgpFsmState {
        if self.keepalive_sent {
            BgpFsmState::OpenConfirm
        } else {
            BgpFsmState::OpenSent
        }
    }
}

/// Polls an optional handshake; pending forever when there is none.
async fn next_handshake_message(hs: &mut Option<Handshake>) -> Result<BgpMessage, BgpCodecError> {
    match hs.as_mut() {
        Some(hs) => hs.next_message().await,
        None => std::future::pending().await,
    }
}

/// RFC 4271 §6.8 connection collision resolution: of two parallel connections to the same peer,
/// the one initiated by the speaker with the higher BGP Identifier survives.
///
/// Until the surviving connection has delivered its OPEN, both are kept: the other one must not
/// advance meanwhile, but takes over if the preferred connection dies.
async fn resolve_collision(
    protocol: &str,
    router_id: Ipv4Addr,
    outgoing: &mut Option<Handshake>,
    incoming: &mut Option<Handshake>,
) {
    let (Some(out), Some(inc)) = (outgoing.as_ref(), incoming.as_ref()) else {
        return;
    };
    let Some(peer_id) = out
        .peer_open
        .as_ref()
        .or(inc.peer_open.as_ref())
        .map(|o| o.bgp_id)
    else {
        return;
    };
    let (preferred, other, kept) = if peer_id > router_id {
        (incoming, outgoing, "incoming")
    } else {
        (outgoing, incoming, "outgoing")
    };
    let Some(pref) = preferred.as_mut() else {
        return;
    };
    if pref.peer_open.is_none() {
        pref.deadline = pref
            .deadline
            .min(tokio::time::Instant::now() + COLLISION_WAIT);
    } else if let Some(mut loser) = other.take() {
        debug!(protocol, kept, "RFC 4271 §6.8: BGP connection collision resolved");
        loser
            .notify(NotificationMessage {
                code: 6,
                subcode: 7, // Connection Collision Resolution
                data: Vec::new(),
            })
            .await;
    }
}

/// RFC 6793 §4.2.3: Merges 2-byte `AS_PATH` (containing `AS_TRANS=23456` placeholders)
/// with right-aligned 4-byte `AS4_PATH`.
fn merge_as_path_and_as4(
    as_path: Vec<AsPathSegment>,
    as4_path: Option<Vec<AsPathSegment>>,
) -> Vec<AsPathSegment> {
    let Some(mut as4) = as4_path else {
        return as_path;
    };
    // RFC 6793 §3: these must not be there, and only they are discarded.
    as4.retain(|seg| !seg.is_confed());
    let n4 = as_path_len(&as4);
    if n4 == 0 {
        return as_path;
    }
    let n2 = as_path_len(&as_path);
    if n2 < n4 {
        // RFC 6793 §4.2.3: if AS_PATH has fewer hops than AS4_PATH, discard AS4_PATH
        return as_path;
    }
    let mut keep = n2 - n4;
    let mut merged = Vec::new();
    for seg in as_path {
        // AS4_PATH never has confederation segments (RFC 6793 §4.2.2), so these are not in it.
        if seg.is_confed() {
            merged.push(seg);
            continue;
        }
        if keep == 0 {
            continue;
        }
        match seg {
            AsPathSegment::AsSet(set) => {
                merged.push(AsPathSegment::AsSet(set));
                keep -= 1;
            }
            AsPathSegment::AsSequence(seq) => {
                if seq.len() <= keep {
                    keep -= seq.len();
                    merged.push(AsPathSegment::AsSequence(seq));
                } else {
                    merged.push(AsPathSegment::AsSequence(seq[..keep].to_vec()));
                    keep = 0;
                }
            }
            AsPathSegment::ConfedSequence(_) | AsPathSegment::ConfedSet(_) => {}
        }
    }
    merged.extend(as4);
    merged
}

fn has_4byte_asn(segments: &[AsPathSegment]) -> bool {
    segments
        .iter()
        .any(|seg| seg.asns().iter().any(|&asn| asn > u32::from(u16::MAX)))
}

/// What was agreed on with the neighbor and matters for announcements.
struct SessionParams {
    local_ip: IpAddr,
    router_id: Ipv4Addr,
    peer_as: u32,
    opts: BgpCodecOpts,
    extended_next_hop: bool,
    /// Whether the neighbor knows the LLGR_STALE community.
    long_lived_gr: bool,
    labels: Arc<OutLabels>,
    switch: LabelSwitch,
    secure: SecureFamilies,
}

/// The labels that the neighbor was told (RFC 8277).
struct OutLabels {
    table: LabelTable,
    protocol: String,
    used: StdMutex<HashMap<(NetAddr, u32), u32>>,
    /// From before the session was lost: the neighbor may have kept the routes.
    stale: StdMutex<HashSet<u32>>,
}

impl OutLabels {
    fn new(table: &LabelTable, protocol: &str) -> Self {
        Self {
            table: table.clone(),
            protocol: protocol.into(),
            used: StdMutex::default(),
            stale: StdMutex::default(),
        }
    }

    fn start_session(&self, keep: bool) {
        let old = std::mem::take(&mut *self.used.lock().expect("label lock poisoned"));
        self.stale.lock().expect("label lock poisoned").extend(old.into_values());
        if !keep {
            self.drop_stale();
        }
    }

    /// Everything was announced again.
    fn drop_stale(&self) {
        let used = self.used.lock().expect("label lock poisoned");
        let used: HashSet<u32> = used.values().copied().collect();
        for label in self.stale.lock().expect("label lock poisoned").drain() {
            if !used.contains(&label) {
                self.table.release(&self.protocol, label);
            }
        }
    }

    /// Returns the label for a route with this router as the next hop. `segment` is the one that
    /// it should have.
    fn announce(&self, path_id: u32, route: &RouteEntry, segment: Option<(u32, LastHop)>) -> u32 {
        let hops = match (&route.attrs.dest, segment) {
            (RouteDest::Unicast(hops), _) if hops.iter().any(|h| h.gateway.is_some()) => {
                hops.clone()
            }
            (_, Some((_, LastHop::Keep))) => Vec::new(),
            // It ends here, so what counts is the packet inside.
            _ => {
                self.withdraw(route.prefix, path_id);
                return match (segment, route.prefix) {
                    (Some((_, LastHop::ExplicitNull)), NetAddr::V4(_)) => 0,
                    (Some((_, LastHop::ExplicitNull)), _) => 2,
                    _ => IMPLICIT_NULL,
                };
            }
        };
        let purpose = if path_id == 0 {
            route.prefix.to_string()
        } else {
            format!("{} from {}", route.prefix, route.source)
        };
        let segment = segment.map(|(label, _)| label).filter(|_| path_id == 0);
        let segment = segment.filter(|label| {
            let is_free = self.table.share(&self.protocol, *label, &purpose, hops.clone());
            if !is_free {
                warn!(protocol = %self.protocol, prefix = %route.prefix, label, "the label that belongs to the index of this prefix is in use for something else");
            }
            is_free
        });
        // Without a free label, the route itself still leads to the destination.
        let Some(label) = segment.or_else(|| self.table.assign(&self.protocol, &purpose)) else {
            return IMPLICIT_NULL;
        };
        if segment.is_none() {
            self.table.set(&self.protocol, label, &purpose, Some(hops));
        }
        let mut used = self.used.lock().expect("label lock poisoned");
        let old = used.insert((route.prefix, path_id), label);
        if let Some(old) = old.filter(|old| *old != label) {
            self.table.release(&self.protocol, old);
        }
        label
    }

    fn withdraw(&self, prefix: NetAddr, path_id: u32) {
        let mut used = self.used.lock().expect("label lock poisoned");
        if let Some(label) = used.remove(&(prefix, path_id)) {
            self.table.release(&self.protocol, label);
        }
    }
}

fn received_label(route: &RouteEntry) -> Option<u32> {
    match route.attrs.ext_attrs.get(&ExtAttrKey::BgpLabel) {
        Some(ExtAttrValue::U32(label)) => Some(*label),
        _ => None,
    }
}

/// Adds the label for the next hop below those that lead there.
fn with_label(mut dest: RouteDest, label: Option<u32>) -> RouteDest {
    if let (RouteDest::Unicast(hops), Some(label)) = (&mut dest, label)
        && label != IMPLICIT_NULL
    {
        for hop in hops {
            hop.labels.push(label);
        }
    }
    dest
}

/// Adds a segment behind those of a policy.
fn then_segment(mut hops: Vec<Nexthop>, sid: Ipv6Addr) -> RouteDest {
    for hop in &mut hops {
        if hop.labels.is_empty() {
            hop.segments.push(sid);
        } else {
            // Linux cannot have both.
            return RouteDest::Unreachable;
        }
    }
    RouteDest::Unicast(hops)
}

/// A route as it is sent to the neighbor.
#[derive(Debug, Clone, PartialEq)]
struct OutRoute {
    /// Exactly as the table has it, which also shares the attributes with the table.
    entry: RouteEntry,
    /// The validation state to send in place of the one in the attributes, if any.
    validation_state: Option<RoaStatus>,
}

impl OutRoute {
    /// Whether the neighbor would notice no difference.
    fn same_as(&self, other: &Self) -> bool {
        self.entry.source == other.entry.source
            && self.entry.attrs == other.entry.attrs
            && self.validation_state == other.validation_state
    }
}

/// The number of routes in the `AdjRibOut`
#[derive(Default)]
struct ExportCount {
    ipv4: usize,
    ipv6: usize,
}

impl ExportCount {
    fn of(&self, family: AddrFamily) -> usize {
        match family {
            AddrFamily::Ipv4 => self.ipv4,
            AddrFamily::Ipv6 => self.ipv6,
        }
    }

    fn of_mut(&mut self, family: AddrFamily) -> &mut usize {
        match family {
            AddrFamily::Ipv4 => &mut self.ipv4,
            AddrFamily::Ipv6 => &mut self.ipv6,
        }
    }
}

/// `prefix -> (optional source -> route)`, see `BgpProtocol::run`.
type AdjRibOut = HashMap<NetAddr, HashMap<Option<RouteSourceId>, OutRoute>>;

/// Why there must be no session for now.
struct Hold {
    /// `None`: until somebody restarts the protocol
    until: Option<tokio::time::Instant>,
    why: String,
}

impl Hold {
    fn describe(&self) -> String {
        match self.until {
            Some(until) => {
                let left = until.saturating_duration_since(tokio::time::Instant::now());
                format!("{}; tries again in {} s", self.why, left.as_secs())
            }
            None => format!("{}; needs `irisctl restart`", self.why),
        }
    }
}

/// Where the connections of the neighbor come from.
enum Incoming {
    Listener(Subscription),
    /// Somebody else listens for this and other neighbors.
    Forwarded(mpsc::Receiver<TcpStream>),
}

impl Incoming {
    async fn accept(&mut self) -> Option<TcpStream> {
        match self {
            Self::Listener(listener) => listener.accept().await,
            Self::Forwarded(streams) => streams.recv().await,
        }
    }
}

async fn wait_until(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// After a limit ended the session, twice as long each time
const LIMIT_WAIT: Duration = Duration::from_secs(60);
const MAX_LIMIT_WAIT: Duration = Duration::from_secs(300);
/// How long a session of a `neighbor range` waits for its neighbor to come back.
const FORGET_AFTER: Duration = Duration::from_secs(5);

fn orf_flags(cfg: &OrfConfig) -> u8 {
    let receive = if cfg.receive { ORF_RECEIVE } else { 0 };
    let send = if cfg.send.is_empty() { 0 } else { ORF_SEND };
    receive | send
}

fn orf_permits(orfs: &HashMap<u16, PrefixOrf>, prefix: NetAddr) -> bool {
    orfs.get(&afi_of(prefix)).is_none_or(|orf| orf.permits(prefix))
}

/// RFC 1997: whether the communities of a route from BGP let a neighbor have it.
fn may_export(route: &RouteEntry, is_internal: bool, is_ebgp: bool) -> bool {
    if route.attrs.source != RouteSource::Bgp {
        return true;
    }
    let has = |community| has_community(route, community);
    !has(COMM_NO_ADVERTISE)
        && !(is_ebgp && has(COMM_NO_EXPORT))
        && (is_internal || !has(COMM_NO_EXPORT_SUBCONFED))
}

fn has_community(route: &RouteEntry, community: (u16, u16)) -> bool {
    matches!(
        route.attrs.ext_attrs.get(&ExtAttrKey::BgpCommunity),
        Some(ExtAttrValue::Communities(list)) if list.contains(&community)
    )
}

fn afi_of(prefix: NetAddr) -> u16 {
    match prefix {
        NetAddr::V4(_) => AFI_IPV4,
        NetAddr::V6(_) | NetAddr::V6From(..) => AFI_IPV6,
    }
}

/// The type of the RFC 8097 extended community, which all its values share.
fn is_validation_state(community: u64) -> bool {
    community >> 48 == 0x4300
}

/// RFC 8097 §2: only the highest state counts, unknown ones and those from other networks do not.
fn sanitize_validation_state(communities: &mut Vec<u64>, is_ebgp: bool) {
    let state = communities
        .extract_if(.., |c| is_validation_state(*c))
        .map(|c| c as u8)
        .filter(|&state| !is_ebgp && state <= 2)
        .max();
    communities.extend(state.map(|s| 0x4300 << 48 | u64::from(s)));
}

/// Stored Adj-RIB-In entry retaining the raw BGP NEXT_HOP IP for reactive IGP NHU re-resolution.
#[derive(Debug, Clone)]
struct ImportedBgpRoute {
    raw_nexthop: IpAddr,
    base_entry: RouteEntry,
    /// Not announced again since the peer began an enhanced route refresh (RFC 7313).
    refresh_pending: bool,
}

/// Attributes that belong to routes into virtual networks: how packets for many receivers travel
/// (RFC 6514), the kind of tunnel or an SR policy (RFC 9012), and SRv6 segments (RFC 9252)
const OVERLAY_ATTRIBUTES: [u8; 3] = [22, 23, ATTR_PREFIX_SID];

/// The content of an UPDATE, apart from the fields for plain IPv4 routes
#[derive(Default)]
struct ReceivedUpdate {
    /// Prefixes with their path IDs
    announced: Vec<(NetAddr, u32)>,
    withdrawn: Vec<(NetAddr, u32)>,
    labels: HashMap<(NetAddr, u32), u32>,
    /// RFC 9252: the segment for the packets
    sid: Option<Ipv6Addr>,
    /// BGP-6: for the plain routes
    next_hop: Option<IpAddr>,
    /// For those in `announced`
    mp_next_hop: Option<IpAddr>,
    flows: Vec<FlowRule>,
    withdrawn_flows: Vec<FlowRule>,
    overlay: Received,
    overlay_next_hop: Option<IpAddr>,
    /// RFC 7999: the neighbor wants traffic to be discarded.
    blackholed: bool,
    /// What all routes have in common; `None` if they are not usable and count as withdrawn.
    attrs: Option<RouteAttrs>,
}

pub struct BgpProtocol {
    cfg: BgpPeerConfig,
    /// The connections of a neighbor that `neighbor range` accepted
    connections: Option<mpsc::Receiver<TcpStream>>,
    /// The next hops of this family are looked up in the channel's own table, without anybody
    /// having asked for it.
    default_igp: Vec<AddrFamily>,
    /// When it was last said in the log that there are too many routes.
    limit_logged: StdMutex<Option<tokio::time::Instant>>,
    /// The neighbor insisted on `previous_as`.
    uses_previous_as: AtomicBool,
}

impl BgpProtocol {
    pub fn new(mut cfg: BgpPeerConfig) -> Self {
        // A neighbor that need not be on the same link may send next hops that are not either.
        // (With a range, this is up to the sessions that it starts.)
        let mut default_igp = Vec::new();
        if cfg.peer_range.is_none() && (cfg.multihop.is_some() || cfg.local_as == cfg.peer_as) {
            if cfg.igp_table.is_none() {
                cfg.igp_table = Some(cfg.table.clone());
                default_igp.push(cfg.family);
            }
            if cfg.secondary_igp_table.is_none()
                && let (Some(table), Some(family)) = (&cfg.secondary_table, cfg.secondary_family)
            {
                cfg.secondary_igp_table = Some(table.clone());
                default_igp.push(family);
            }
        }
        Self {
            cfg,
            connections: None,
            default_igp,
            limit_logged: StdMutex::new(None),
            uses_previous_as: AtomicBool::new(false),
        }
    }

    /// A session with one of the neighbors in a range, which ends when the neighbor is gone.
    pub(crate) fn for_connections(
        cfg: BgpPeerConfig,
        connections: mpsc::Receiver<TcpStream>,
    ) -> Self {
        Self {
            connections: Some(connections),
            ..Self::new(cfg)
        }
    }

    fn receive_limit(&self, family: AddrFamily) -> Option<ChannelLimit> {
        if family == self.cfg.family {
            self.cfg.receive_limit
        } else {
            self.cfg.secondary_receive_limit
        }
    }

    fn export_limit(&self, family: AddrFamily) -> Option<ChannelLimit> {
        if family == self.cfg.family {
            self.cfg.export_limit
        } else {
            self.cfg.secondary_export_limit
        }
    }

    /// Whether one more route of this family is too many to go on with it. Limits that end the
    /// session do so later, see [`Self::fatal_limit`].
    fn is_blocked(&self, what: &str, limit: Option<ChannelLimit>, count: usize) -> bool {
        const LOG_INTERVAL: Duration = Duration::from_secs(60);
        let Some(limit) = limit.filter(|l| count >= l.max_routes && !l.action.is_fatal()) else {
            return false;
        };
        let mut logged = self.limit_logged.lock().expect("lock poisoned");
        if logged.is_none_or(|at| at.elapsed() >= LOG_INTERVAL) {
            *logged = Some(tokio::time::Instant::now());
            warn!(protocol = %self.cfg.name, max = limit.max_routes, action = ?limit.action, "more routes than the {what} limit allows");
        }
        limit.action == LimitAction::Block
    }

    /// The limit that this session has to end for, if any.
    fn fatal_limit(
        &self,
        adj_rib_in: &AdjRibIn<ImportedBgpRoute>,
        exported: &ExportCount,
    ) -> Option<(String, LimitAction)> {
        let families = [Some(self.cfg.family), self.cfg.secondary_family];
        families.into_iter().flatten().find_map(|family| {
            let received = (
                "receive",
                self.receive_limit(family),
                adj_rib_in.count(family),
            );
            let sent = ("export", self.export_limit(family), exported.of(family));
            [received, sent].into_iter().find_map(|(what, limit, count)| {
                let limit = limit.filter(|l| l.action.is_fatal() && count > l.max_routes)?;
                let why = format!("over the {what} limit of {} {family} routes", limit.max_routes);
                Some((why, limit.action))
            })
        })
    }

    fn is_ebgp(&self) -> bool {
        self.cfg.local_as != self.cfg.peer_as
    }

    /// Whether a neighbor of `peer_as` is in another network. The members of a confederation
    /// mostly treat each other like iBGP neighbors.
    fn is_external(&self, peer_as: u32) -> bool {
        peer_as != self.cfg.local_as && !self.cfg.confederation_member
    }

    /// The AS that other networks know this one as.
    fn public_as(&self) -> u32 {
        self.cfg.confederation.unwrap_or(self.cfg.local_as)
    }

    fn previous_as_in_use(&self) -> Option<u32> {
        let in_use = self.uses_previous_as.load(Ordering::Relaxed);
        self.cfg.previous_as.filter(|_| in_use)
    }

    /// The AS of the neighbor, for whom an internal neighbor with the previous AS is no different.
    fn neighbor_as(&self, open: &OpenMessage) -> u32 {
        let asn = open.effective_as();
        if self.cfg.peer_as == self.cfg.local_as && self.cfg.previous_as == Some(asn) {
            self.cfg.local_as
        } else {
            asn
        }
    }

    /// The AS that the neighbor knows this router by.
    fn session_as(&self) -> u32 {
        if let Some(asn) = self.previous_as_in_use() {
            asn
        } else if self.is_external(self.cfg.peer_as) {
            self.public_as()
        } else {
            self.cfg.local_as
        }
    }

    fn aigp(&self, is_external: bool) -> AigpMode {
        // RFC 7311 §3.1: off by default for other networks.
        self.cfg.aigp.unwrap_or(if is_external {
            AigpMode::Off
        } else {
            AigpMode::On
        })
    }

    /// What is wrong with the confederation segments of a received path, if anything.
    fn confed_error(&self, path: &[AsPathSegment], peer_as: u32) -> Option<&'static str> {
        let allowed = self.cfg.confederation.is_some() && !self.is_external(peer_as);
        if !allowed && path.iter().any(AsPathSegment::is_confed) {
            return Some("AS_PATH has confederation segments from outside the confederation");
        }
        let from_member = allowed && peer_as != self.cfg.local_as;
        (from_member && !matches!(path.first(), Some(AsPathSegment::ConfedSequence(_))))
            .then_some("AS_PATH from another confederation member does not start with it")
    }

    fn afi(&self) -> u16 {
        match self.cfg.family {
            AddrFamily::Ipv4 => AFI_IPV4,
            AddrFamily::Ipv6 => AFI_IPV6,
        }
    }

    /// How the routes of an address family are exchanged.
    fn safi(&self, afi: u16) -> u8 {
        let labeled = if Some(afi) == self.secondary_afi() {
            self.cfg.secondary_labeled
        } else {
            self.cfg.labeled
        };
        if labeled { SAFI_LABELED } else { SAFI_UNICAST }
    }

    fn secondary_afi(&self) -> Option<u16> {
        self.cfg.secondary_family.map(|f| match f {
            AddrFamily::Ipv4 => AFI_IPV4,
            AddrFamily::Ipv6 => AFI_IPV6,
        })
    }

    fn channel_for<'a>(
        &self,
        prefix: NetAddr,
        primary: &'a ChannelHandle,
        secondary: Option<&'a ChannelHandle>,
    ) -> Option<&'a ChannelHandle> {
        if prefix.family() == self.cfg.family {
            Some(primary)
        } else if Some(prefix.family()) == self.cfg.secondary_family {
            secondary
        } else {
            None
        }
    }

    /// Validates a received OPEN (RFC 4271 §6.2), returning the NOTIFICATION to send on failure.
    fn validate_open(
        &self,
        open: &OpenMessage,
        router_id: Ipv4Addr,
    ) -> Result<(), NotificationMessage> {
        let open_error = |subcode: u8, data: Vec<u8>| NotificationMessage {
            code: 2,
            subcode,
            data,
        };
        if open.version != BGP_VERSION {
            // Unsupported Version Number
            return Err(open_error(1, vec![0, BGP_VERSION]));
        }
        if open.hold_time == 1 || open.hold_time == 2 {
            // Unacceptable Hold Time
            return Err(open_error(6, Vec::new()));
        }
        let remote_as = self.neighbor_as(open);
        let is_wrong = match self.cfg.peer_as {
            0 => self.cfg.peer_external && remote_as == self.cfg.local_as,
            wanted => remote_as != wanted,
        };
        if is_wrong {
            warn!(
                protocol = %self.cfg.name,
                expected = self.cfg.peer_as,
                got = remote_as,
                "BGP peer AS mismatch"
            );
            // Bad Peer AS
            return Err(open_error(2, Vec::new()));
        }
        // P2-1 / RFC 6286: Identical BGP Identifier is forbidden on iBGP (allowed on eBGP)
        let is_ibgp_peer = remote_as == self.cfg.local_as;
        if open.bgp_id.is_unspecified() || (is_ibgp_peer && open.bgp_id == router_id) {
            warn!(
                protocol = %self.cfg.name,
                peer_bgp_id = %open.bgp_id,
                local_id = %router_id,
                "invalid or duplicate BGP Identifier in OPEN"
            );
            // Bad BGP Identifier
            return Err(open_error(3, Vec::new()));
        }
        // BGP-19: Allow session if AT LEAST ONE configured AFI (primary or secondary) is mutually supported
        let primary_ok = open_supports_family(open, self.afi(), self.safi(self.afi()));
        let secondary_ok = self
            .secondary_afi()
            .is_some_and(|sa| open_supports_family(open, sa, self.safi(sa)));
        let overlay_ok = self.cfg.overlays.iter().any(|family| {
            let (afi, safi) = family.afi_safi();
            open_supports_family(open, afi, safi)
        });
        if !primary_ok && !secondary_ok && !overlay_ok {
            warn!(
                protocol = %self.cfg.name,
                "peer did not negotiate any configured MP-BGP AFI/SAFI capability"
            );
            // Unsupported Capability
            return Err(open_error(7, Vec::new()));
        }
        // RFC 9234 §4.2 OPEN Role capability compatibility check
        if let Some(my_role) = self.cfg.local_role
            && let Some(peer_role) = open.bgp_role()
            && peer_role != my_role.expected_peer_role()
        {
            warn!(
                protocol = %self.cfg.name,
                %my_role,
                %peer_role,
                "RFC 9234 BGP Role mismatch in OPEN -> NOTIFICATION (2/11)"
            );
            // Role Mismatch
            return Err(open_error(11, Vec::new()));
        }
        Ok(())
    }

    /// Feeds one received message (or read error) into a handshake. On failure the connection
    /// is dropped, leaving `slot` empty.
    async fn on_handshake_message(
        &self,
        slot: &mut Option<Handshake>,
        msg: Result<BgpMessage, BgpCodecError>,
        router_id: Ipv4Addr,
    ) {
        let Some(hs) = slot.as_mut() else {
            return;
        };
        match msg {
            Ok(BgpMessage::Open(open)) if hs.peer_open.is_none() => {
                match self.validate_open(&open, router_id) {
                    Ok(()) => {
                        hs.peer_open = Some(open);
                        hs.deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
                        hs.reading = hs.reader.take().map(arm_read);
                        return;
                    }
                    Err(notification) => hs.notify(notification).await,
                }
            }
            Ok(BgpMessage::Keepalive) if hs.peer_open.is_some() => return,
            Ok(BgpMessage::Notification(n)) if n.code == 6 && n.subcode == 7 => {
                debug!(protocol = %self.cfg.name, "peer closed colliding BGP connection");
            }
            Ok(BgpMessage::Notification(n)) => {
                // RFC 7705 §4.2: the other one, whenever the neighbor does not want this one.
                if n.code == 2 && n.subcode == 2 && self.cfg.previous_as.is_some() {
                    self.uses_previous_as.fetch_not(Ordering::Relaxed);
                    info!(protocol = %self.cfg.name, own_as = self.session_as(), "the neighbor expects another AS");
                }
            }
            Ok(unexpected) => {
                // P2-2: Send FSM Error NOTIFICATION on unexpected message during handshake
                let state = hs.state();
                warn!(protocol = %self.cfg.name, %state, ?unexpected, "unexpected BGP message during handshake");
                hs.notify(NotificationMessage {
                    code: 5,
                    subcode: unexpected_in(state),
                    data: Vec::new(),
                })
                .await;
            }
            Err(err) => {
                // P2-2: Send NOTIFICATION on handshake timeout or header/OPEN parse failure
                let notify = match &err {
                    BgpCodecError::Io(io_err) if io_err.kind() == std::io::ErrorKind::TimedOut => {
                        Some((4, 0)) // Hold Timer Expired
                    }
                    BgpCodecError::InvalidMarker => Some((1, 1)),
                    BgpCodecError::InvalidLength(_) => Some((1, 2)),
                    BgpCodecError::UnknownMessageType(_) => Some((1, 3)),
                    BgpCodecError::Malformed(_) => Some((2, 0)), // OPEN Message Error
                    _ => None,
                };
                if let Some((code, subcode)) = notify {
                    hs.notify(NotificationMessage {
                        code,
                        subcode,
                        data: Vec::new(),
                    })
                    .await;
                }
                warn!(protocol = %self.cfg.name, state = %hs.state(), error = %err, "BGP handshake failed");
            }
        }
        *slot = None;
    }

    /// The families for flow rules and virtual networks, and whether packets for the routes are
    /// still forwarded. A new process first removes the tunnels of the old one for EVPN.
    fn other_families(
        &self,
        is_new: bool,
        forwarding: bool,
    ) -> impl Iterator<Item = (u16, u8, bool)> {
        let has_flows = self.cfg.flow_spec != FlowSpecMode::Off;
        let flows = [Some(self.afi()), self.secondary_afi()].into_iter().flatten();
        let flows = flows.filter(move |_| has_flows);
        let overlays = self.cfg.overlays.iter().map(move |family| {
            let (afi, safi) = family.afi_safi();
            (afi, safi, forwarding && !(is_new && *family == OverlayFamily::Evpn))
        });
        flows.map(move |afi| (afi, SAFI_FLOW_SPEC, forwarding)).chain(overlays)
    }

    /// Until when to keep the routes of a family now that the session is lost
    fn stay(&self, peer_open: &OpenMessage, afi: u16, safi: u8) -> Option<Stay> {
        let short = peer_open.graceful_restart_time_of(afi, safi);
        let has_long = self.cfg.long_lived_gr != GracefulRestart::Off;
        let long = peer_open.long_lived_gr(afi, safi).filter(|_| has_long);
        let first = Duration::from_secs(short.unwrap_or(0).max(1).into());
        (short.is_some() || long.is_some()).then(|| Stay {
            until: tokio::time::Instant::now() + first,
            then: long.map(|(time, _)| time),
            is_long_lived: false,
        })
    }

    /// `forwarding`: an earlier session was lost, but this router kept forwarding all along.
    /// `restarting`: that was because this process has replaced another one.
    fn build_open(&self, router_id: Ipv4Addr, forwarding: bool, restarting: bool) -> BgpMessage {
        let is_new = restarting && !forwarding;
        let forwarding = |_| forwarding || restarting;
        let my_as = self.session_as();
        let my_as_16 = u16::try_from(my_as).unwrap_or(AS_TRANS);
        let mut caps = vec![
            BgpCapability::Multiprotocol {
                afi: self.afi(),
                safi: self.safi(self.afi()),
            },
            BgpCapability::RouteRefresh,
            BgpCapability::EnhancedRouteRefresh,
            BgpCapability::FourOctetAsn(my_as),
        ];
        if let Some(sec_afi) = self.secondary_afi() {
            caps.push(BgpCapability::Multiprotocol {
                afi: sec_afi,
                safi: self.safi(sec_afi),
            });
        }
        if self.cfg.link_state {
            caps.push(BgpCapability::Multiprotocol {
                afi: AFI_LINK_STATE,
                safi: SAFI_LINK_STATE,
            });
        }
        if self.cfg.flow_spec != FlowSpecMode::Off {
            for afi in [Some(self.afi()), self.secondary_afi()].into_iter().flatten() {
                caps.push(BgpCapability::Multiprotocol {
                    afi,
                    safi: SAFI_FLOW_SPEC,
                });
            }
        }
        for family in &self.cfg.overlays {
            let (afi, safi) = family.afi_safi();
            caps.push(BgpCapability::Multiprotocol { afi, safi });
        }
        if self.cfg.graceful_restart != GracefulRestart::Off {
            let mut afis = Vec::new();
            if self.cfg.graceful_restart == GracefulRestart::On {
                afis.push((self.afi(), self.safi(self.afi()), forwarding(self.afi())));
                if let Some(sec_afi) = self.secondary_afi() {
                    afis.push((sec_afi, self.safi(sec_afi), forwarding(sec_afi)));
                }
                afis.extend(self.other_families(is_new, forwarding(0)));
            }
            caps.push(BgpCapability::GracefulRestart {
                restart_time: self.cfg.gr_time,
                notification: self.cfg.graceful_notification,
                restarting,
                afis,
            });
            if self.cfg.long_lived_gr != GracefulRestart::Off {
                let mut afis = Vec::new();
                if self.cfg.long_lived_gr == GracefulRestart::On {
                    let time = self.cfg.long_lived_gr_time;
                    afis.push((self.afi(), self.safi(self.afi()), forwarding(self.afi()), time));
                    if let Some(sec_afi) = self.secondary_afi() {
                        afis.push((sec_afi, self.safi(sec_afi), forwarding(sec_afi), time));
                    }
                    let others = self.other_families(is_new, forwarding(0));
                    afis.extend(others.map(|(afi, safi, forwarding)| (afi, safi, forwarding, time)));
                }
                caps.push(BgpCapability::LongLivedGracefulRestart(afis));
            }
        }
        if self.cfg.extended_messages {
            caps.push(BgpCapability::ExtendedMessages);
        }
        let primary_ap_flags = (if self.cfg.add_path_rx { ADD_PATH_RX } else { 0 })
            | (if self.cfg.add_path_tx { ADD_PATH_TX } else { 0 });
        let sec_ap_flags = (if self.cfg.secondary_add_path_rx.unwrap_or(false) {
            ADD_PATH_RX
        } else {
            0
        }) | (if self.cfg.secondary_add_path_tx.unwrap_or(false) {
            ADD_PATH_TX
        } else {
            0
        });
        let mut ap_entries = Vec::new();
        if primary_ap_flags != 0 {
            ap_entries.push((self.afi(), self.safi(self.afi()), primary_ap_flags));
        }
        if let Some(sec_afi) = self.secondary_afi()
            && sec_ap_flags != 0
        {
            ap_entries.push((sec_afi, self.safi(sec_afi), sec_ap_flags));
        }
        if !ap_entries.is_empty() {
            caps.push(BgpCapability::AddPath(ap_entries));
        }
        if self.cfg.extended_next_hop
            && (self.cfg.family == AddrFamily::Ipv4
                || self.cfg.secondary_family == Some(AddrFamily::Ipv4))
        {
            caps.push(BgpCapability::ExtendedNextHop(vec![(
                AFI_IPV4,
                u16::from(self.safi(AFI_IPV4)),
                AFI_IPV6,
            )]));
        }
        if let Some(role) = self.cfg.local_role {
            caps.push(BgpCapability::Role(role));
        }
        let orf: Vec<_> = self
            .orf_configs()
            .map(|(afi, c)| (afi, self.safi(afi), orf_flags(c)))
            .filter(|&(_, _, flags)| flags != 0)
            .collect();
        if !orf.is_empty() {
            caps.push(BgpCapability::PrefixOrf(orf));
        }
        if let Some(bgpsec) = &self.cfg.bgpsec {
            let is_internal = self.cfg.peer_as == self.cfg.local_as;
            for afi in [Some(self.afi()), self.secondary_afi()].into_iter().flatten() {
                if self.safi(afi) == SAFI_UNICAST {
                    caps.extend(bgpsec.capabilities(afi, is_internal));
                }
            }
        }
        BgpMessage::Open(OpenMessage {
            version: BGP_VERSION,
            my_as: my_as_16,
            hold_time: self.cfg.hold_time,
            bgp_id: router_id,
            capabilities: caps,
        })
    }

    fn orf_configs(&self) -> impl Iterator<Item = (u16, &OrfConfig)> {
        let secondary = self.secondary_afi().map(|afi| (afi, &self.cfg.secondary_orf));
        std::iter::once((self.afi(), &self.cfg.orf)).chain(secondary)
    }

    /// Whether traffic for a received route is discarded because of the BLACKHOLE community.
    fn is_blackholed(&self, communities: &[(u16, u16)]) -> bool {
        self.cfg.honor_blackhole && communities.contains(&COMM_BLACKHOLE)
    }

    /// The origin validation state (RFC 8097) to send with a route, unless it already has it.
    fn validation_state(&self, route: &RouteEntry, roa_table: &RoaTable) -> Option<RoaStatus> {
        // Without any ROA, leave what another router found out.
        if !self.cfg.send_validation_state || roa_table.is_empty() {
            return None;
        }
        let ext_attrs = &route.attrs.ext_attrs;
        let origin = match ext_attrs.get(&ExtAttrKey::BgpAsPath) {
            Some(ExtAttrValue::AsPath(path)) if as_path_len(path) > 0 => {
                as_path_origin_as(path).unwrap_or(0)
            }
            _ => self.public_as(),
        };
        let state = roa_table.validate(route.prefix, origin);
        let received = match ext_attrs.get(&ExtAttrKey::BgpExtCommunity) {
            Some(ExtAttrValue::ExtCommunities(list)) => list.as_slice(),
            _ => &[],
        };
        let received = received.iter().copied().filter(|&c| is_validation_state(c));
        (!received.eq([ext_comm_validation_state(state)])).then_some(state)
    }

    /// Records a change of the best route in the Adj-RIB-Out.
    fn update_adj_rib_out(
        &self,
        roa_table: &RoaTable,
        (adj_rib_out, exported): (&mut AdjRibOut, &mut ExportCount),
        prefix: NetAddr,
        new: Option<RouteEntry>,
        old: Option<&RouteEntry>,
        add_path: bool,
    ) {
        let subkey = |route: &RouteEntry| add_path.then(|| route.source.clone());
        if let Some(entry) = new {
            let key = subkey(&entry);
            let route = OutRoute {
                validation_state: self.validation_state(&entry, roa_table),
                entry,
            };
            let known = adj_rib_out
                .get(&prefix)
                .is_some_and(|paths| paths.contains_key(&key));
            let family = prefix.family();
            let limit = self.export_limit(family);
            if !known {
                if self.is_blocked("export", limit, exported.of(family)) {
                    return;
                }
                *exported.of_mut(family) += 1;
            }
            adj_rib_out.entry(prefix).or_default().insert(key, route);
        } else if let Some(old) = old {
            if let Some(paths) = adj_rib_out.get_mut(&prefix) {
                if paths.remove(&subkey(old)).is_some() {
                    *exported.of_mut(prefix.family()) -= 1;
                }
                if paths.is_empty() {
                    adj_rib_out.remove(&prefix);
                }
            }
        } else if let Some(paths) = adj_rib_out.remove(&prefix) {
            *exported.of_mut(prefix.family()) -= paths.len();
        }
    }

    /// Returns the prefixes whose validation state is another one now.
    fn revalidate(&self, roa_table: &RoaTable, adj_rib_out: &mut AdjRibOut) -> Vec<NetAddr> {
        if !self.cfg.send_validation_state {
            return Vec::new();
        }
        let mut changed = Vec::new();
        for (&prefix, paths) in adj_rib_out {
            let mut any = false;
            for route in paths.values_mut() {
                let state = self.validation_state(&route.entry, roa_table);
                any |= state != route.validation_state;
                route.validation_state = state;
            }
            if any {
                changed.push(prefix);
            }
        }
        changed
    }

    fn link_state_session(
        &self,
        ctx: &ProtocolContext,
        next_hop: IpAddr,
        peer_as: u32,
        use_4byte_asn: bool,
    ) -> LinkStateSession {
        let mut path = Vec::new();
        if self.is_external(peer_as) {
            as_path_prepend(&mut path, self.session_as());
        } else if peer_as != self.cfg.local_as {
            as_path_prepend_confed(&mut path, self.cfg.local_as);
        }
        let mut attributes = vec![
            PathAttribute::Origin(BgpOrigin::Igp),
            PathAttribute::AsPath(path.clone()),
        ];
        if !self.is_external(peer_as) {
            attributes.push(PathAttribute::LocalPref(100));
        } else if !use_4byte_asn && has_4byte_asn(&path) {
            attributes.push(PathAttribute::As4Path(path));
        }
        let table = ctx.link_state.clone();
        LinkStateSession::new(table, &self.cfg.name, self.cfg.local_as, next_hop, attributes)
    }

    fn build_end_of_rib_for(&self, afi: u16) -> UpdateMessage {
        let safi = self.safi(afi);
        let mut upd = UpdateMessage::default();
        if (afi, safi) != (AFI_IPV4, SAFI_UNICAST) {
            upd.attributes.push(PathAttribute::MpUnreachNlri {
                afi,
                safi,
                withdrawn: Vec::new(),
                path_ids: Vec::new(),
            });
        }
        upd
    }

    /// The attributes for a route except for the next hop, that next hop, and the own address. `None`
    /// if the neighbor must not get the route.
    fn announced_attributes(
        &self,
        route: &OutRoute,
        session: &SessionParams,
    ) -> Option<(Vec<PathAttribute>, IpAddr, IpAddr)> {
        let &SessionParams {
            local_ip: local_sock_ip,
            router_id,
            peer_as: session_peer_as,
            opts,
            long_lived_gr,
            ..
        } = session;
        let validation_state = route.validation_state;
        let route = &route.entry;
        let use_4byte_asn = opts.use_4byte_asn;
        let is_internal = session_peer_as == self.cfg.local_as;
        let is_ebgp = self.is_external(session_peer_as);
        // 1. Never bounce a route back to the peer that sent it
        if route.source.proto_name == self.cfg.name {
            return None;
        }

        // 2. Do not advertise unreachable routes
        if !route.attrs.is_reachable() && route.attrs.source == RouteSource::Bgp {
            return None;
        }

        // RFC 9494 §4.3: others would not know that it is only a last resort.
        if !long_lived_gr && is_llgr_stale(route) {
            return None;
        }

        // Note (BGP-15 / REV-11): For static-AS peers (`peer_as != 0`), RFC 1997 NO_ADVERTISE /
        // NO_EXPORT enforcement for BGP-sourced routes runs BEFORE the export filter via
        // `ChannelConfig::export_pre_filter`. For dynamic `neighbor range` peers (`peer_as == 0`),
        // `is_ebgp` is only known after OPEN negotiation, so we also enforce `BgpHasNoExport`
        // (captured on RIB import before `out_filter` runs) here using `session_peer_as`.
        if self.cfg.peer_as == 0
            && is_ebgp
            && route.attrs.source == RouteSource::Bgp
            && matches!(
                route.attrs.ext_attrs.get(&ExtAttrKey::BgpHasNoExport),
                Some(ExtAttrValue::Bool(true))
            )
        {
            return None;
        }

        // 3b. RFC 9234 §5 OTC egress route leak prevention
        let existing_otc = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpOtc) {
            Some(ExtAttrValue::U32(asn)) => Some(*asn),
            _ => None,
        };
        let mut outgoing_otc = existing_otc;
        if is_ebgp
            && let Some(my_role) = self.cfg.local_role {
                let is_non_customer_egress = matches!(
                    my_role,
                    BgpRole::Customer | BgpRole::Peer | BgpRole::RsClient
                );
                let is_stamp_egress = matches!(
                    my_role,
                    BgpRole::Provider | BgpRole::Peer | BgpRole::RsServer
                );
                // RFC 9234 §5: NEVER advertise a route that already carries an OTC attribute
                // to a Provider, Peer, or Route Server (i.e. when our local role is Customer,
                // Peer, or RsClient)!
                if is_non_customer_egress && existing_otc.is_some() {
                    return None;
                }
                if is_stamp_egress && outgoing_otc.is_none() {
                    outgoing_otc = Some(self.session_as());
                }
            }

        // 4. RFC 4271 iBGP Split-Horizon & RFC 4456 Route Reflection eligibility
        let route_is_bgp = route.attrs.source == RouteSource::Bgp;
        let route_from_ebgp = matches!(
            route.attrs.ext_attrs.get(&ExtAttrKey::BgpIsEbgp),
            Some(ExtAttrValue::Bool(true))
        );
        let route_from_confed = matches!(
            route.attrs.ext_attrs.get(&ExtAttrKey::BgpFromConfed),
            Some(ExtAttrValue::Bool(true))
        );
        let route_from_ibgp = route_is_bgp && !route_from_ebgp && !route_from_confed;
        let route_from_rr_client = matches!(
            route.attrs.ext_attrs.get(&ExtAttrKey::BgpFromRrClient),
            Some(ExtAttrValue::Bool(true))
        );

        if is_internal && route_from_ibgp {
            // Only reflect iBGP -> iBGP if either source or destination is an RR client
            if !self.cfg.rr_client && !route_from_rr_client {
                return None;
            }
        }

        // 5. Preserve AS_PATH segment structure (AS_SET vs AS_SEQUENCE); RS client omits own AS prepend
        let orig_as_path = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpAsPath) {
            Some(ExtAttrValue::AsPath(segs)) => segs.clone(),
            _ => Vec::new(),
        };
        let mut as_path = orig_as_path;
        if is_ebgp {
            // RFC 5065 §5.1: others only get to see the confederation as a whole.
            as_path.retain(|seg| !seg.is_confed());
            if !self.cfg.rs_client {
                as_path_prepend(&mut as_path, self.session_as());
            }
        } else if !is_internal {
            as_path_prepend_confed(&mut as_path, self.cfg.local_as);
        }

        if !self.cfg.allow_as_sets && as_path.iter().any(AsPathSegment::is_set) {
            return None;
        }

        // 6. Preserve ORIGIN accurately (0=IGP, 1=EGP, 2=Incomplete; default Incomplete for non-BGP/unknown)
        let origin = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpOrigin) {
            Some(ExtAttrValue::U32(0)) => BgpOrigin::Igp,
            Some(ExtAttrValue::U32(1)) => BgpOrigin::Egp,
            Some(ExtAttrValue::U32(2)) => BgpOrigin::Incomplete,
            _ if route_is_bgp => BgpOrigin::Incomplete,
            _ => BgpOrigin::Igp,
        };

        let mut attrs = vec![
            PathAttribute::Origin(origin),
            PathAttribute::AsPath(as_path.clone()),
        ];
        // RFC 6793 §4.2.2: when speaking to a 2-byte-ASN-only peer, attach AS4_PATH whenever
        // any 4-byte ASN (> 65535) is present (AS_PATH itself encodes them as AS_TRANS=23456).
        if !use_4byte_asn && has_4byte_asn(&as_path) {
            as_path.retain(|seg| !seg.is_confed());
            attrs.push(PathAttribute::As4Path(as_path));
        }

        // BGP-8 / REV-10 / REV-15: Honor explicit `bgp_next_hop` set by export filter (even on
        // eBGP BGP-sourced routes), per-channel `next_hop_self` & `next_hop_keep`, and `rs_client`!
        let is_sec = Some(route.prefix.family()) == self.cfg.secondary_family;
        let self_nh = if is_sec {
            self.cfg
                .secondary_local_addr
                .or(self.cfg.local_addr)
                .unwrap_or(local_sock_ip)
        } else {
            self.cfg.local_addr.unwrap_or(local_sock_ip)
        };
        let second = |own: Option<NextHopScope>| own.filter(|_| is_sec);
        let from_ebgp = route_is_bgp.then_some(route_from_ebgp);
        let eff_nh_self = second(self.cfg.secondary_next_hop_self)
            .unwrap_or(self.cfg.next_hop_self)
            .applies(from_ebgp);
        let eff_nh_keep = second(self.cfg.secondary_next_hop_keep)
            .unwrap_or(self.cfg.next_hop_keep)
            .applies(from_ebgp);
        let filter_or_keep_nh = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpNextHop) {
            Some(ExtAttrValue::Ip(ip)) => Some(*ip),
            Some(ExtAttrValue::Ipv4(v4)) => Some(IpAddr::V4(*v4)),
            _ => None,
        };
        let explicit_filter_nh = matches!(
            route.attrs.ext_attrs.get(&ExtAttrKey::BgpNextHopExplicit),
            Some(ExtAttrValue::Bool(true))
        );
        let nh_ip = if explicit_filter_nh && let Some(explicit_nh) = filter_or_keep_nh {
            explicit_nh
        } else if eff_nh_self || self.safi(afi_of(route.prefix)) == SAFI_LABELED && !route_is_bgp {
            // For labels, the gateway of another protocol's route is not one of BGP's next hops.
            self_nh
        } else if eff_nh_keep || self.cfg.rs_client || !is_ebgp {
            filter_or_keep_nh.unwrap_or_else(|| match &route.attrs.dest {
                RouteDest::Unicast(nhs) => nhs
                    .first()
                    .and_then(|n| n.gateway)
                    .unwrap_or(self_nh),
                _ => self_nh,
            })
        } else {
            self_nh
        };

        // P2-15: Do not advertise a route whose NEXT_HOP equals the peer's own IP (unless loopback test)
        if !self.cfg.peer_addr.is_loopback() && nh_ip == self.cfg.peer_addr {
            return None;
        }

        if !is_ebgp {
            let lp = if self.cfg.graceful_shutdown {
                0
            } else {
                match route.attrs.ext_attrs.get(&ExtAttrKey::BgpLocalPref) {
                    Some(ExtAttrValue::U32(v)) => *v,
                    _ => 100,
                }
            };
            attrs.push(PathAttribute::LocalPref(lp));

            // RFC 4456: ONLY attach ORIGINATOR_ID & CLUSTER_LIST when reflecting an iBGP-learned route
            if is_internal && route_from_ibgp && (self.cfg.rr_client || route_from_rr_client) {
                let orig_id = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpOriginatorId) {
                    Some(ExtAttrValue::Ipv4(id)) => *id,
                    _ => match route.attrs.ext_attrs.get(&ExtAttrKey::BgpPeerRouterId) {
                        Some(ExtAttrValue::Ipv4(id)) => *id,
                        _ => router_id,
                    },
                };
                attrs.push(PathAttribute::OriginatorId(orig_id));

                let cluster_id = self.cfg.rr_cluster_id.unwrap_or(router_id);
                let mut cluster_list = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpClusterList)
                {
                    Some(ExtAttrValue::Ipv4List(list)) => list.clone(),
                    _ => Vec::new(),
                };
                cluster_list.insert(0, cluster_id);
                attrs.push(PathAttribute::ClusterList(cluster_list));
            }
        }

        let aigp = match self.aigp(is_ebgp) {
            AigpMode::Off => None,
            // RFC 7311 §3.4.3: whoever changes the next hop adds the distance to the old one.
            _ if route.attrs.ext_attrs.contains_key(&ExtAttrKey::BgpAigp) => {
                match route.attrs.ext_attrs.get(&ExtAttrKey::BgpAigp) {
                    Some(ExtAttrValue::U64(m))
                        if !explicit_filter_nh && filter_or_keep_nh == Some(nh_ip) =>
                    {
                        Some(*m)
                    }
                    _ => total_aigp(route),
                }
            }
            AigpMode::Originate if !route_is_bgp && nh_ip == self_nh => {
                Some(route.attrs.igp_metric.unwrap_or(0).into())
            }
            _ => None,
        };
        attrs.extend(aigp.map(PathAttribute::Aigp));

        // BGP-8 / REV-29 / BIRD2 `attrs.c:2020`: On regular eBGP (neither iBGP nor RS client),
        // ONLY send MED if it was freshly set in the EXPORT filter (`BgpMedExplicit == true`)!
        // MED learned from peers or set in import filters / on static routes is stripped on eBGP.
        if let Some(ExtAttrValue::U32(med)) = route.attrs.ext_attrs.get(&ExtAttrKey::BgpMed) {
            let med_explicit = matches!(
                route.attrs.ext_attrs.get(&ExtAttrKey::BgpMedExplicit),
                Some(ExtAttrValue::Bool(true))
            );
            if !is_ebgp || self.cfg.rs_client || med_explicit {
                attrs.push(PathAttribute::Med(*med));
            }
        }

        if matches!(
            route.attrs.ext_attrs.get(&ExtAttrKey::BgpAtomicAggregate),
            Some(ExtAttrValue::Bool(true))
        ) {
            attrs.push(PathAttribute::AtomicAggregate);
        }

        if let Some(ExtAttrValue::Aggregator(asn, ip)) =
            route.attrs.ext_attrs.get(&ExtAttrKey::BgpAggregator)
        {
            attrs.push(PathAttribute::Aggregator { asn: *asn, ip: *ip });
            // P2-14 / RFC 6793 §4.2.2: Attach AS4_AGGREGATOR when speaking to a 2-byte-ASN peer
            if !use_4byte_asn && *asn > u32::from(u16::MAX) {
                attrs.push(PathAttribute::As4Aggregator { asn: *asn, ip: *ip });
            }
        }

        let mut out_comms = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpCommunity) {
            Some(ExtAttrValue::Communities(comms)) => comms.clone(),
            _ => Vec::new(),
        };
        if self.cfg.graceful_shutdown && !out_comms.contains(&COMM_GRACEFUL_SHUTDOWN) {
            out_comms.push(COMM_GRACEFUL_SHUTDOWN);
        }
        if !out_comms.is_empty() {
            attrs.push(PathAttribute::Communities(out_comms));
        }

        let mut ecomms = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpExtCommunity) {
            Some(ExtAttrValue::ExtCommunities(ecomms)) => ecomms.clone(),
            _ => Vec::new(),
        };
        if let Some(state) = validation_state {
            ecomms.retain(|&c| !is_validation_state(c));
            ecomms.push(ext_comm_validation_state(state));
        }
        if is_ebgp {
            // RFC 4360 §2: bit 6 (0x40) of high-order type octet = 1 means non-transitive -> strip on eBGP
            ecomms.retain(|ec| (((ec >> 56) as u8) & 0x40) == 0);
        }
        if !ecomms.is_empty() {
            attrs.push(PathAttribute::ExtCommunities(ecomms));
        }
        let mut ipv6_ecomms = route.attrs.ipv6_ext_communities().to_vec();
        ipv6_ecomms.retain(|c| !is_ebgp || c.is_transitive());
        if !ipv6_ecomms.is_empty() {
            attrs.push(PathAttribute::Ipv6ExtCommunities(ipv6_ecomms));
        }

        if let Some(ExtAttrValue::LargeCommunities(lcomms)) =
            route.attrs.ext_attrs.get(&ExtAttrKey::BgpLargeCommunity)
            && !lcomms.is_empty() {
                attrs.push(PathAttribute::LargeCommunities(lcomms.clone()));
            }

        if let Some(otc_asn) = outgoing_otc {
            attrs.push(PathAttribute::Otc(otc_asn));
        }

        // RFC 4271 §5: Forward unknown Optional Transitive attributes with Partial bit set
        if let Some(ExtAttrValue::RawAttrs(raw_list)) =
            route.attrs.ext_attrs.get(&ExtAttrKey::BgpUnknownTransitive)
        {
            for (flags, type_code, data) in raw_list {
                attrs.push(PathAttribute::Unknown {
                    flags: *flags | ATTR_FLAG_PARTIAL,
                    type_code: *type_code,
                    data: data.clone(),
                });
            }
        }

        Some((attrs, nh_ip, self_nh))
    }

    /// RFC 9252 §2: a segment is only good for the router that it belongs to.
    fn prefix_sid(&self, route: &RouteEntry, next_hop: IpAddr, is_own: bool) -> Option<PathAttribute> {
        let known = route.attrs.ext_attrs.get(&ExtAttrKey::BgpNextHop);
        let is_kept = !is_own && known == Some(&ExtAttrValue::Ip(next_hop));
        if self.cfg.srv6 && is_kept {
            return srv6::unchanged(route);
        }
        let own = if Some(route.prefix.family()) == self.cfg.secondary_family {
            &self.cfg.secondary_srv6_sid
        } else {
            &self.cfg.srv6_sid
        };
        srv6::replaced(route, own.as_ref().filter(|_| self.cfg.srv6 && is_own))
    }

    /// The attributes for a rule, or `None` if the neighbor must not get it
    fn flow_attributes(
        &self,
        route: &RouteEntry,
        session: &SessionParams,
    ) -> Option<Vec<PathAttribute>> {
        if !may_export(route, session.peer_as == self.cfg.local_as, self.is_external(session.peer_as)) {
            return None;
        }
        let route = OutRoute {
            entry: route.clone(),
            validation_state: None,
        };
        self.announced_attributes(&route, session).map(|(attributes, ..)| attributes)
    }

    /// The families of virtual networks that the neighbor has as well
    fn overlay_session(&self, ctx: &ProtocolContext, peer_open: &OpenMessage) -> Option<OverlaySession> {
        let mut families: BTreeSet<_> = self.cfg.overlays.iter().copied().collect();
        families.retain(|family| {
            let (afi, safi) = family.afi_safi();
            open_supports_family(peer_open, afi, safi)
        });
        (!families.is_empty()).then(|| {
            let is_recovering = ctx.restart.is_recovering();
            let (table, name) = (ctx.overlay.clone(), &self.cfg.name);
            OverlaySession::new(table, name, self.cfg.local_as, families, is_recovering)
        })
    }

    /// The announcement of a route into a virtual network. Its next hop is the router that takes
    /// the packets out of the tunnel, so that it stays the same everywhere.
    fn overlay_announcement(
        &self,
        key: &OverlayKey,
        route: &OverlayRoute,
        session: &SessionParams,
    ) -> Option<Announcement> {
        let is_internal = session.peer_as == self.cfg.local_as;
        if key.family() == OverlayFamily::RouteTargets && is_internal && self.cfg.rr_client {
            // RFC 4684 3.2: clients get to know what others want, even if it is the same.
            return self.own_membership(session);
        }
        let is_external = self.is_external(session.peer_as);
        if !may_export(&route.route, is_internal, is_external) {
            return None;
        }
        // RFC 9830 4.2.3: only neighbors of the AS that says it hear of a policy.
        let is_policy = matches!(key, OverlayKey::Policy { .. });
        if is_policy && is_external && route.route.attrs.source == RouteSource::Bgp {
            return None;
        }
        let out = OutRoute {
            entry: route.route.clone(),
            validation_state: None,
        };
        let (mut attributes, _, own) = self.announced_attributes(&out, session)?;
        let addresses = [self.cfg.local_addr, self.cfg.secondary_local_addr];
        let own_v6 = addresses.into_iter().flatten().find(|ip| ip.is_ipv6());
        let own = own_v6.filter(|_| key.family() == OverlayFamily::Vpn6).unwrap_or(own);
        let mut next_hop = route.next_hop().unwrap_or(own);
        let mut info = route.info.clone();
        let mut lease = None;
        if self.cfg.vpn_next_hop_self
            && matches!(key, OverlayKey::Vpn { .. })
            && route.next_hop().is_some()
            // Segments lead to their router from everywhere.
            && route.attribute(ATTR_PREFIX_SID).is_none()
        {
            let label = session.switch.lease(next_hop, &info.labels)?;
            info.labels = vec![label.label];
            lease = Some(label);
            next_hop = own;
        }
        if next_hop == self.cfg.peer_addr && !next_hop.is_loopback() {
            return None;
        }
        attributes.extend(route.attributes.iter().map(|(type_code, data)| {
            PathAttribute::Unknown {
                flags: ATTR_FLAG_OPTIONAL | ATTR_FLAG_TRANSITIVE,
                type_code: *type_code,
                data: data.clone(),
            }
        }));
        Some(Announcement {
            next_hop,
            info,
            attributes,
            lease,
        })
    }

    /// What to say about the route targets that this router wants
    fn own_membership(&self, session: &SessionParams) -> Option<Announcement> {
        let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED).into();
        let attrs = RouteAttrs::new(0, RouteSource::Static, RouteDest::Blackhole);
        let route = OutRoute {
            // Not the name of this session, which gets none of its own routes back
            entry: RouteEntry::new(any, RouteSourceId::new("", 0), Arc::new(attrs)),
            validation_state: None,
        };
        let (attributes, _, own) = self.announced_attributes(&route, session)?;
        Some(Announcement {
            next_hop: own,
            info: OverlayInfo::default(),
            attributes,
            lease: None,
        })
    }

    fn compare_overlay(&self, overlay: &mut OverlaySession, session: &SessionParams) {
        let own = self.own_membership(session);
        let announce = |key: &OverlayKey, route: &OverlayRoute| {
            self.overlay_announcement(key, route, session)
        };
        overlay.compare(&announce, own.as_ref());
    }

    async fn flow_session(&self, ctx: &ProtocolContext, peer_open: &OpenMessage) -> Option<FlowSession> {
        let mode = self.cfg.flow_spec;
        if mode == FlowSpecMode::Off {
            return None;
        }
        let mut tables = [None, None];
        let first = Some((self.afi(), &self.cfg.table));
        let second = self.secondary_afi().zip(self.cfg.secondary_table.as_ref());
        for (afi, table) in [first, second].into_iter().flatten() {
            if open_supports_family(peer_open, afi, SAFI_FLOW_SPEC) {
                tables[usize::from(afi == AFI_IPV6)] = ctx.tables.get(table).await;
            }
        }
        let is_checked = mode == FlowSpecMode::On;
        ctx.flows.set_trusted(&self.cfg.name, !is_checked);
        tables
            .iter()
            .any(Option::is_some)
            .then(|| {
                let is_recovering = ctx.restart.is_recovering();
                FlowSession::new(ctx.flows.clone(), &self.cfg.name, is_checked, tables, is_recovering)
            })
    }

    fn build_announce_update(
        &self,
        route: &OutRoute,
        path_id: u32,
        session: &SessionParams,
    ) -> Option<UpdateMessage> {
        let &SessionParams {
            opts,
            extended_next_hop,
            ref labels,
            ..
        } = session;
        let (mut attrs, nh_ip, self_nh) = self.announced_attributes(route, session)?;
        let route = &route.entry;
        let afi = afi_of(route.prefix);
        let safi = self.safi(afi);
        if safi == SAFI_UNICAST {
            attrs.extend(self.prefix_sid(route, nh_ip, nh_ip == self_nh));
        }
        let path_ids = if opts.add_path_for(afi) {
            vec![path_id]
        } else {
            Vec::new()
        };
        let signed = match safi {
            SAFI_UNICAST if session.secure.sends(afi) => self.signed_path(route, session.peer_as),
            _ => None,
        };
        let is_signed = signed.is_some();
        if let Some(data) = signed {
            attrs.retain(|a| !matches!(a, PathAttribute::AsPath(_)));
            attrs.push(PathAttribute::Unknown {
                flags: ATTR_FLAG_OPTIONAL,
                type_code: ATTR_BGPSEC_PATH,
                data,
            });
        }
        match (route.prefix, nh_ip) {
            // RFC 8205 §4.1: the prefix of a signed path has to be in the other place.
            (NetAddr::V4(v4_net), IpAddr::V4(v4_nh)) if safi == SAFI_UNICAST && !is_signed => {
                attrs.push(PathAttribute::NextHop(v4_nh));
                return Some(UpdateMessage {
                    attributes: attrs,
                    nlri: vec![v4_net],
                    nlri_path_ids: path_ids,
                    ..UpdateMessage::default()
                });
            }
            (NetAddr::V4(_), IpAddr::V6(_)) if !extended_next_hop => return None,
            (NetAddr::V6(_), IpAddr::V4(_)) | (NetAddr::V6From(..), _) => return None,
            _ => {}
        }
        let label = (safi == SAFI_LABELED).then(|| {
            let is_external = self.is_external(session.peer_as);
            let segment = self.label_index(route, &mut attrs, is_external);
            // RFC 8277 §3.2: whoever is the next hop chooses the label.
            if nh_ip == self_nh {
                labels.announce(path_id, route, segment)
            } else {
                received_label(route).unwrap_or(IMPLICIT_NULL)
            }
        });
        attrs.push(PathAttribute::MpReachNlri {
            afi,
            safi,
            nexthop: nh_ip,
            nexthop_ll: None,
            nlri: vec![route.prefix],
            path_ids,
            labels: label.into_iter().collect(),
        });
        Some(UpdateMessage {
            attributes: attrs,
            ..UpdateMessage::default()
        })
    }

    /// Adds the attribute with the index of a labeled route (RFC 8669), and returns the label that
    /// belongs to it.
    fn label_index(
        &self,
        route: &RouteEntry,
        attrs: &mut Vec<PathAttribute>,
        is_external: bool,
    ) -> Option<(u32, LastHop)> {
        let is_other = |a: &PathAttribute| {
            !matches!(a, PathAttribute::Unknown { type_code: ATTR_PREFIX_SID, .. })
        };
        let Some(sr) = &self.cfg.segment_routing else {
            if is_external {
                // It means nothing outside of the segment routing domain.
                attrs.retain(is_other);
            }
            return None;
        };
        let own = || sr.prefix_sids.iter().find(|s| NetAddr::from(s.prefix) == route.prefix);
        let (attribute, index, last_hop) = if let Some(index) = srv6::received_index(route) {
            (srv6::unchanged(route)?, index, LastHop::Pop)
        } else {
            let own = own()?;
            (srv6::with_index(own.index, sr), own.index, own.last_hop)
        };
        attrs.retain(is_other);
        attrs.push(attribute);
        let label = sr.global_block.start().checked_add(index)?;
        sr.global_block.contains(&label).then_some((label, last_hop))
    }

    /// The attribute with the signed path for the neighbor (RFC 8205 §4.2), or `None` if the
    /// route has to go without.
    fn signed_path(&self, route: &RouteEntry, peer_as: u32) -> Option<Vec<u8>> {
        let known = &route.attrs.ext_attrs;
        let path = match known.get(&ExtAttrKey::BgpAsPath) {
            Some(ExtAttrValue::AsPath(path)) => &path[..],
            _ => &[],
        };
        let received = match known.get(&ExtAttrKey::BgpsecPath) {
            Some(ExtAttrValue::RawAttrs(raw)) => raw.first().map(|(_, _, data)| data),
            _ => None,
        };
        let mut secure = match received {
            Some(data) => SecurePath::read(data)?,
            // Others must not think that this router has checked who originated the route.
            None if known.get(&ExtAttrKey::BgpIsEbgp) == Some(&ExtAttrValue::Bool(true)) => {
                return None;
            }
            None => SecurePath::default(),
        };
        if peer_as == self.cfg.local_as {
            return received.filter(|_| secure.as_path() == path).cloned();
        }
        let key = self.cfg.bgpsec.as_ref()?.key.as_ref()?;
        // RFC 8205 §4.2: a route server signs, too, but does not make the path longer.
        let own_count = u8::from(!self.cfg.rs_client);
        let own = secure.next_hop(self.session_as(), path, own_count)?;
        secure.sign(own, peer_as, route.prefix, key);
        secure.write()
    }

    fn build_withdraw_update(
        &self,
        prefix: NetAddr,
        path_id: u32,
        session: &SessionParams,
    ) -> UpdateMessage {
        let afi = afi_of(prefix);
        let safi = self.safi(afi);
        let path_ids = if session.opts.add_path_for(afi) {
            vec![path_id]
        } else {
            Vec::new()
        };
        match prefix {
            NetAddr::V4(v4) if safi == SAFI_UNICAST => UpdateMessage {
                withdrawn_routes: vec![v4],
                withdrawn_path_ids: path_ids,
                ..UpdateMessage::default()
            },
            _ => {
                session.labels.withdraw(prefix, path_id);
                UpdateMessage {
                    attributes: vec![PathAttribute::MpUnreachNlri {
                        afi,
                        safi,
                        withdrawn: vec![prefix],
                        path_ids,
                    }],
                    ..UpdateMessage::default()
                }
            }
        }
    }

    /// The table that resolves next hops of `nh_family` for routes of `pfx_family`, or `None` if
    /// they are not resolved recursively. The families differ with RFC 8950 (IPv4 routes via
    /// IPv6); the order is that of BIRD's `bgp_default_igp_table`.
    fn igp_table_for(&self, pfx_family: AddrFamily, nh_family: AddrFamily) -> Option<&str> {
        let first = (Some(&self.cfg.table), self.cfg.igp_table.as_deref());
        let second = (
            self.cfg.secondary_table.as_ref(),
            self.cfg.secondary_igp_table.as_deref(),
        );
        let ((_, own_igp), (paired_table, paired_igp)) =
            if Some(pfx_family) == self.cfg.secondary_family {
                (second, first)
            } else {
                (first, second)
            };
        if pfx_family == nh_family {
            return own_igp;
        }
        paired_igp.or_else(|| {
            own_igp?;
            Some(paired_table.map_or(
                match nh_family {
                    AddrFamily::Ipv4 => "master4",
                    AddrFamily::Ipv6 => "master6",
                },
                String::as_str,
            ))
        })
    }

    /// The table that leads to SRv6 segments.
    fn sid_table(&self) -> &str {
        let (first, second) = (self.cfg.family, self.cfg.secondary_family);
        let is_active = first == AddrFamily::Ipv6 || second == Some(AddrFamily::Ipv6);
        let family = if is_active { AddrFamily::Ipv6 } else { AddrFamily::Ipv4 };
        self.igp_table_for(family, AddrFamily::Ipv6)
            .or(match (first, second, &self.cfg.secondary_table) {
                (AddrFamily::Ipv6, ..) => Some(&self.cfg.table),
                (_, Some(AddrFamily::Ipv6), Some(table)) => Some(table),
                _ => None,
            })
            .unwrap_or("master6")
    }

    /// Every table next hops are looked up in: at most one per family.
    fn igp_tables(&self) -> Vec<&str> {
        let mut pairs = vec![(self.cfg.family, self.cfg.family)];
        pairs.extend(self.cfg.secondary_family.map(|f| (f, f)));
        if self.cfg.extended_next_hop {
            pairs.push((AddrFamily::Ipv4, AddrFamily::Ipv6));
        }
        let mut tables = Vec::new();
        for (pfx, nh) in pairs {
            if let Some(table) = self.igp_table_for(pfx, nh)
                && !tables.contains(&table)
            {
                tables.push(table);
            }
        }
        if self.cfg.srv6 && !tables.contains(&self.sid_table()) {
            tables.push(self.sid_table());
        }
        tables
    }

    /// Resolves `raw_nh` via `igp_table` HostCache (per-family when configured) or validates
    /// direct eBGP subnet reachability via cached OS connected subnets (BGP-17 / REV-2 / CFG-5).
    /// The neighbor's address as written in the configuration.
    fn peer_label(&self) -> String {
        match &self.cfg.peer_interface {
            Some(ifname) => format!("{}%{ifname}", self.cfg.peer_addr),
            None => self.cfg.peer_addr.to_string(),
        }
    }

    /// Whether one of the interfaces in `up` leads to a directly connected neighbor.
    fn is_peer_link_up(&self, up: &[InterfaceInfo]) -> bool {
        up.iter().any(|ifi| match &self.cfg.peer_interface {
            Some(ifname) => ifi.name == *ifname,
            None => ifi
                .addrs
                .iter()
                .any(|net| net.contains_ip(self.cfg.peer_addr)),
        })
    }

    async fn resolve_bgp_nexthop(
        &self,
        ctx: &ProtocolContext,
        pfx_family: AddrFamily,
        raw_nh: IpAddr,
        is_ebgp: bool,
        connected_subnets: Option<&[NetAddr]>,
    ) -> (RouteDest, Option<u32>) {
        // A link-local address only means something on the link that the neighbor is on.
        if let (IpAddr::V6(ip), Some(ifname)) = (raw_nh, &self.cfg.peer_interface)
            && ip.is_unicast_link_local()
        {
            return (
                RouteDest::Unicast(vec![Nexthop::via_dev(raw_nh, ifname.clone())]),
                None,
            );
        }
        let nh_family = match raw_nh {
            IpAddr::V4(_) => AddrFamily::Ipv4,
            IpAddr::V6(_) => AddrFamily::Ipv6,
        };
        let on_link =
            |subnets: Option<&[NetAddr]>| subnets.is_some_and(|s| s.iter().any(|n| n.contains_ip(raw_nh)));
        if self.default_igp.contains(&pfx_family)
            && (raw_nh.is_loopback() || on_link(connected_subnets))
        {
            return (RouteDest::Unicast(vec![Nexthop::via(raw_nh)]), None);
        }
        if let Some(igp_name) = self.igp_table_for(pfx_family, nh_family)
            && let Some(igp_tbl) = ctx.tables.get(igp_name).await
        {
            match igp_tbl.resolve_nexthop(raw_nh).await {
                Ok(host) => return (host.dest, host.igp_metric),
                Err(_) => return (RouteDest::Unreachable, None),
            }
        }
        // BGP-17 / REV-2: On direct eBGP (no multihop, no igp_table), verify `raw_nh` lies on a
        // cached connected subnet of an UP OS interface (O(interfaces) in-memory, zero Netlink I/O).
        if is_ebgp
            && self.cfg.multihop.is_none()
            && !raw_nh.is_loopback()
            && connected_subnets.is_some()
            && !on_link(connected_subnets)
        {
            return (RouteDest::Unreachable, None);
        }
        (RouteDest::Unicast(vec![Nexthop::via(raw_nh)]), None)
    }

    /// Where to send packets that are wrapped for a segment, once its router is known to be there.
    async fn resolve_sid(
        &self,
        ctx: &ProtocolContext,
        sid: Ipv6Addr,
        connected_subnets: Option<&[NetAddr]>,
    ) -> RouteDest {
        let table = ctx.tables.get(self.sid_table()).await;
        let found = match table {
            Some(table) => table.resolve_nexthop(sid.into()).await.ok(),
            None => None,
        };
        match found.map(|host| host.dest) {
            Some(RouteDest::Unicast(mut hops)) => {
                for hop in &mut hops {
                    // Linux cannot add both, and the segment is reachable without them, too.
                    hop.labels.clear();
                    hop.segments.push(sid);
                }
                RouteDest::Unicast(hops)
            }
            Some(_) => RouteDest::Unreachable,
            None if connected_subnets.is_some_and(|s| s.iter().any(|n| n.contains_ip(sid.into()))) => {
                let mut hop = Nexthop::via(sid.into());
                hop.segments.push(sid);
                RouteDest::Unicast(vec![hop])
            }
            None => RouteDest::Unreachable,
        }
    }

    /// Reads the attributes of an UPDATE and says what the routes in it have in common. `plain`:
    /// how many IPv4 routes it announces outside of the attributes.
    #[allow(clippy::too_many_arguments)]
    fn read_attributes(
        &self,
        attributes: Vec<PathAttribute>,
        plain: usize,
        peer_bgp_id: Ipv4Addr,
        session_peer_as: u32,
        use_4byte_asn: bool,
        secure: SecureFamilies,
        router_id: Ipv4Addr,
    ) -> Result<ReceivedUpdate, (u8, u8)> {
        let is_internal = session_peer_as == self.cfg.local_as;
        let is_ebgp = self.is_external(session_peer_as);
        let aigp_enabled = self.aigp(is_ebgp) != AigpMode::Off;
        let mut received = ReceivedUpdate::default();
        let mut as_path: Option<Vec<AsPathSegment>> = None;
        let mut as4_path = None;
        let mut origin: Option<u32> = None;
        let mut med: Option<u32> = None;
        let mut local_pref: Option<u32> = None;
        let mut atomic_aggregate = false;
        let mut aggregator: Option<(u32, Ipv4Addr)> = None;
        let mut as4_aggregator: Option<(u32, Ipv4Addr)> = None;
        let mut communities: Vec<(u16, u16)> = Vec::new();
        let mut ext_communities: Vec<u64> = Vec::new();
        let mut ipv6_ext_communities = Vec::new();
        let mut large_communities: Vec<(u32, u32, u32)> = Vec::new();
        let mut originator_id: Option<Ipv4Addr> = None;
        let mut cluster_list: Vec<Ipv4Addr> = Vec::new();
        let mut otc: Option<u32> = None;
        let mut aigp: Option<u64> = None;
        let mut unknown_transitive: Vec<(u8, u8, Vec<u8>)> = Vec::new();
        let mut prefix_sid = None;
        let mut signed_path = None;
        let is_overlay = attributes.iter().any(|a| matches!(a, PathAttribute::OverlayReach { .. }));
        let is_labeled = attributes
            .iter()
            .any(|a| matches!(a, PathAttribute::MpReachNlri { safi: SAFI_LABELED, .. }));

        let mut seen_attr_codes: HashSet<u8> = HashSet::new();
        let mut treat_as_withdraw_reason: Option<String> = None;

        for attr in attributes {
            let code = match &attr {
                PathAttribute::Origin(_) => ATTR_ORIGIN,
                PathAttribute::AsPath(_) => ATTR_AS_PATH,
                PathAttribute::As4Path(_) => ATTR_AS4_PATH,
                PathAttribute::NextHop(_) => ATTR_NEXT_HOP,
                PathAttribute::Med(_) => ATTR_MED,
                PathAttribute::LocalPref(_) => ATTR_LOCAL_PREF,
                PathAttribute::AtomicAggregate => ATTR_ATOMIC_AGGREGATE,
                PathAttribute::Aggregator { .. } => ATTR_AGGREGATOR,
                PathAttribute::As4Aggregator { .. } => ATTR_AS4_AGGREGATOR,
                PathAttribute::Communities(_) => ATTR_COMMUNITIES,
                PathAttribute::ExtCommunities(_) => ATTR_EXT_COMMUNITIES,
                PathAttribute::Ipv6ExtCommunities(_) => ATTR_IPV6_EXT_COMMUNITIES,
                PathAttribute::LargeCommunities(_) => ATTR_LARGE_COMMUNITIES,
                PathAttribute::OriginatorId(_) => ATTR_ORIGINATOR_ID,
                PathAttribute::ClusterList(_) => ATTR_CLUSTER_LIST,
                PathAttribute::Otc(_) => ATTR_OTC,
                PathAttribute::Aigp(_) => ATTR_AIGP,
                PathAttribute::MpReachNlri { .. } => ATTR_MP_REACH_NLRI,
                PathAttribute::MpUnreachNlri { .. } => ATTR_MP_UNREACH_NLRI,
                PathAttribute::LinkStateReach { .. } | PathAttribute::OverlayReach { .. } | PathAttribute::FlowReach { .. } => {
                    ATTR_MP_REACH_NLRI
                }
                PathAttribute::LinkStateUnreach(_) | PathAttribute::OverlayUnreach { .. } | PathAttribute::FlowUnreach { .. } => {
                    ATTR_MP_UNREACH_NLRI
                }
                PathAttribute::LinkState(_) => ATTR_LINK_STATE,
                PathAttribute::MalformedKnown { type_code, .. } => *type_code,
                PathAttribute::Unknown { type_code, .. } => *type_code,
            };
            // BGP-9 / RFC 7606 §3(g): duplicate path attributes -> retain FIRST and discard subsequent
            if code != 0 && !seen_attr_codes.insert(code) {
                if code == ATTR_MP_REACH_NLRI || code == ATTR_MP_UNREACH_NLRI {
                    return Err((3, 1)); // Malformed Attribute List
                }
                debug!(protocol = %self.cfg.name, code, "RFC 7606 §3(g): discarding duplicate path attribute");
                continue;
            }

            match attr {
                PathAttribute::Origin(o) => origin = Some(o as u32),
                PathAttribute::AsPath(segs) => as_path = Some(segs),
                PathAttribute::As4Path(segs) => as4_path = Some(segs),
                PathAttribute::NextHop(v4) => received.next_hop = Some(IpAddr::V4(v4)),
                PathAttribute::Med(m) => med = Some(m),
                PathAttribute::LocalPref(lp) => {
                    if !is_ebgp {
                        local_pref = Some(lp);
                    }
                }
                PathAttribute::AtomicAggregate => atomic_aggregate = true,
                PathAttribute::Aggregator { asn, ip } => aggregator = Some((asn, ip)),
                PathAttribute::As4Aggregator { asn, ip } => as4_aggregator = Some((asn, ip)),
                PathAttribute::Communities(c) => communities = c,
                PathAttribute::ExtCommunities(ec) => ext_communities = ec,
                PathAttribute::Ipv6ExtCommunities(all) => ipv6_ext_communities = all,
                PathAttribute::LargeCommunities(lc) => large_communities = lc,
                PathAttribute::OriginatorId(id) => {
                    // BGP-7: Ignore ORIGINATOR_ID received on eBGP sessions (matches BIRD2)
                    if is_internal {
                        originator_id = Some(id);
                    }
                }
                PathAttribute::ClusterList(cl) => {
                    // BGP-7: Ignore CLUSTER_LIST received on eBGP sessions (matches BIRD2)
                    if is_internal {
                        cluster_list = cl;
                    }
                }
                PathAttribute::Otc(asn) => otc = Some(asn),
                PathAttribute::Aigp(metric) => aigp = aigp_enabled.then_some(metric),
                PathAttribute::MpReachNlri {
                    afi,
                    safi,
                    nexthop,
                    nexthop_ll: _,
                    nlri,
                    path_ids,
                    labels,
                } if (afi == self.afi() || Some(afi) == self.secondary_afi())
                    && safi == self.safi(afi) =>
                {
                    received.mp_next_hop = Some(nexthop);
                    for (idx, pfx) in nlri.into_iter().enumerate() {
                        let pid = path_ids.get(idx).copied().unwrap_or(0);
                        if let Some(label) = labels.get(idx) {
                            received.labels.insert((pfx, pid), *label);
                        }
                        received.announced.push((pfx, pid));
                    }
                }
                PathAttribute::MpUnreachNlri {
                    afi,
                    safi,
                    withdrawn: mp_withdrawn,
                    path_ids,
                } if (afi == self.afi() || Some(afi) == self.secondary_afi())
                    && safi == self.safi(afi) =>
                {
                    for (idx, pfx) in mp_withdrawn.into_iter().enumerate() {
                        let pid = path_ids.get(idx).copied().unwrap_or(0);
                        received.withdrawn.push((pfx, pid));
                    }
                }
                PathAttribute::FlowReach { rules, .. } => received.flows = rules,
                PathAttribute::FlowUnreach { rules, .. } => received.withdrawn_flows = rules,
                PathAttribute::OverlayReach { next_hop, routes, .. } => {
                    received.overlay.announced = routes;
                    received.overlay_next_hop = Some(next_hop);
                }
                PathAttribute::OverlayUnreach { routes, .. } => received.overlay.withdrawn = routes,
                PathAttribute::MalformedKnown { type_code, reason } => {
                    // BGP-9 / RFC 7606: Attribute-discard for optional non-critical attributes
                    let discard_only = matches!(
                        type_code,
                        ATTR_AGGREGATOR
                            | ATTR_AS4_AGGREGATOR
                            | ATTR_AS4_PATH
                            | ATTR_ATOMIC_AGGREGATE
                            | ATTR_AIGP
                    ) || (is_ebgp && type_code == ATTR_LOCAL_PREF)
                        || (!is_internal
                            && matches!(type_code, ATTR_ORIGINATOR_ID | ATTR_CLUSTER_LIST));
                    if !discard_only && treat_as_withdraw_reason.is_none() {
                        treat_as_withdraw_reason =
                            Some(format!("malformed attr {type_code}: {reason}"));
                    }
                }
                PathAttribute::Unknown {
                    flags,
                    type_code: ATTR_PREFIX_SID,
                    data,
                } if self.cfg.srv6 && !is_overlay && flags & ATTR_FLAG_OPTIONAL != 0 => {
                    match Service::read(&data) {
                        Service::Sid(sid) => received.sid = Some(sid),
                        Service::None => {}
                        Service::Invalid(why) => {
                            treat_as_withdraw_reason.get_or_insert_with(|| why.into());
                        }
                    }
                    prefix_sid = Some((flags, ATTR_PREFIX_SID, data));
                }
                PathAttribute::Unknown {
                    flags,
                    type_code: ATTR_PREFIX_SID,
                    data,
                } if is_labeled => {
                    if srv6::read_index(&data).is_none() {
                        warn!(protocol = %self.cfg.name, "ignoring a malformed Prefix-SID attribute");
                    } else if self.cfg.segment_routing.is_some() {
                        prefix_sid = Some((flags, ATTR_PREFIX_SID, data));
                    } else if is_ebgp {
                        debug!(protocol = %self.cfg.name, "ignoring a Prefix-SID attribute from outside of the segment routing domain");
                    } else {
                        unknown_transitive.push((flags, ATTR_PREFIX_SID, data));
                    }
                }
                PathAttribute::Unknown {
                    flags,
                    type_code: ATTR_BGPSEC_PATH,
                    data,
                } if secure != SecureFamilies::default() => signed_path = Some((flags, data)),
                PathAttribute::Unknown {
                    flags,
                    type_code,
                    data,
                } => {
                    // BGP-9 / RFC 7606 §3: unrecognized well-known attribute -> treat-as-withdraw
                    if (flags & ATTR_FLAG_OPTIONAL) == 0 {
                        if treat_as_withdraw_reason.is_none() {
                            treat_as_withdraw_reason = Some(format!(
                                "unrecognized well-known BGP attribute {type_code}"
                            ));
                        }
                        continue;
                    }
                    if (flags & (ATTR_FLAG_OPTIONAL | ATTR_FLAG_TRANSITIVE))
                        == (ATTR_FLAG_OPTIONAL | ATTR_FLAG_TRANSITIVE)
                    {
                        unknown_transitive.push((flags, type_code, data));
                    }
                }
                _ => {}
            }
        }

        if plain == 0
            && received.announced.is_empty()
            && received.flows.is_empty()
            && received.overlay.announced.is_empty()
        {
            return Ok(received);
        }

        if let Some(reason) = treat_as_withdraw_reason {
            warn!(
                protocol = %self.cfg.name,
                reason = %reason,
                prefixes = plain + received.announced.len(),
                "RFC 7606 treat-as-withdraw applied to malformed UPDATE"
            );
            return Ok(received);
        }

        let secure_path = match &signed_path {
            None => None,
            Some((_, data)) => match self.received_path(data, &received, secure, session_peer_as) {
                Ok(_) if as_path.is_some() || plain != 0 => {
                    warn!(protocol = %self.cfg.name, "RFC 7606 treat-as-withdraw: UPDATE with both kinds of paths");
                    return Ok(received);
                }
                Ok(path) => Some(path),
                Err(reason) => {
                    warn!(protocol = %self.cfg.name, reason, "RFC 7606 treat-as-withdraw: wrong BGPSEC_PATH");
                    return Ok(received);
                }
            },
        };
        if let Some(path) = &secure_path {
            as_path = Some(path.as_path());
        } else if is_internal && secure != SecureFamilies::default() {
            // RFC 8205 §4.4: the neighbor may leave out an empty path.
            as_path = as_path.or(Some(Vec::new()));
        }
        // RFC 8205 §5.2: signatures that nobody here can check are as good as none.
        let signed_path = signed_path.filter(|_| secure_path.is_some_and(|p| p.is_known()));

        let (Some(origin), Some(raw_as_path)) = (origin, as_path) else {
            warn!(
                protocol = %self.cfg.name,
                "RFC 7606 treat-as-withdraw: UPDATE missing mandatory ORIGIN/AS_PATH"
            );
            return Ok(received);
        };

        let has_sets = |path: &[AsPathSegment]| path.iter().any(AsPathSegment::is_set);
        if !self.cfg.allow_as_sets
            && (has_sets(&raw_as_path) || as4_path.as_deref().is_some_and(has_sets))
        {
            warn!(protocol = %self.cfg.name, "RFC 9774 treat-as-withdraw: AS_PATH with an AS_SET");
            return Ok(received);
        }

        // BGP-2 / RFC 6793 §4.2.3: ONLY merge AS4_PATH and AS4_AGGREGATOR on 2-byte ASN sessions!
        let as_path = if use_4byte_asn {
            raw_as_path
        } else {
            merge_as_path_and_as4(raw_as_path, as4_path)
        };
        let aggregator = if use_4byte_asn {
            aggregator
        } else {
            match (aggregator, as4_aggregator) {
                (Some((asn, _)), Some(agg4)) if asn == u32::from(AS_TRANS) => Some(agg4),
                (Some(agg), _) => Some(agg),
                (None, _) => None,
            }
        };

        if let Some(reason) = self.confed_error(&as_path, session_peer_as) {
            warn!(protocol = %self.cfg.name, reason, "RFC 7606 treat-as-withdraw applied to malformed UPDATE");
            return Ok(received);
        }

        // BGP-1: Enforce leftmost AS == peer_as ONLY when `enforce_first_as` is enabled (BIRD2 default = false)
        if is_ebgp
            && self.cfg.enforce_first_as
            && session_peer_as != 0
            && as_path_first_as(&as_path) != Some(session_peer_as)
        {
            warn!(
                protocol = %self.cfg.name,
                expected_as = session_peer_as,
                got = ?as_path_first_as(&as_path),
                "RFC 7606 treat-as-withdraw: eBGP UPDATE leftmost AS does not match peer_as"
            );
            return Ok(received);
        }

        // BGP-20 / BIRD2: AS_PATH loop detection applies on BOTH eBGP and iBGP sessions!
        // RFC 5065 §4: outside of confederation segments, it is the confederation that counts.
        let local_as_occurrences: usize = as_path
            .iter()
            .map(|seg| {
                let own = if seg.is_confed() {
                    self.cfg.local_as
                } else {
                    self.public_as()
                };
                let is_own = |a: u32| a == own || Some(a) == self.cfg.previous_as;
                seg.asns().iter().filter(|&&a| is_own(a)).count()
            })
            .sum();
        if local_as_occurrences > usize::from(self.cfg.allow_local_as) {
            debug!(
                protocol = %self.cfg.name,
                local_as = self.cfg.local_as,
                occurrences = local_as_occurrences,
                allowed = self.cfg.allow_local_as,
                "dropping/withdrawing BGP update due to AS_PATH loop"
            );
            return Ok(received);
        }

        // BGP-18: Auto LOCAL_PREF=0 on GRACEFUL_SHUTDOWN is opt-in (default false, matching BIRD2)
        if self.cfg.graceful_shutdown_auto_lp && communities.contains(&COMM_GRACEFUL_SHUTDOWN) {
            local_pref = Some(0);
        }

        // RFC 4456 Route Reflection loop detection (iBGP only; BGP-7 ignores RR attrs on eBGP)
        if is_internal && originator_id == Some(router_id) {
            debug!(protocol = %self.cfg.name, "dropping/withdrawing BGP update: ORIGINATOR_ID equals local router_id");
            return Ok(received);
        }
        let my_cluster = self.cfg.rr_cluster_id.unwrap_or(router_id);
        if is_internal && cluster_list.contains(&my_cluster) {
            debug!(protocol = %self.cfg.name, %my_cluster, "dropping/withdrawing BGP update: CLUSTER_LIST loop");
            return Ok(received);
        }

        // RFC 9234 §5 OTC ingress leak detection and stamping (BGP-21: uses session_peer_as)
        if is_ebgp
            && let Some(my_role) = self.cfg.local_role {
                let reject_on_present = matches!(
                    my_role,
                    BgpRole::Provider | BgpRole::Peer | BgpRole::RsServer
                );
                let stamp_on_absent = matches!(
                    my_role,
                    BgpRole::Customer | BgpRole::Peer | BgpRole::RsClient
                );
                let is_leak = match (my_role, otc) {
                    (BgpRole::Provider | BgpRole::RsServer, Some(_)) => true,
                    (BgpRole::Peer, Some(asn)) if asn != session_peer_as => true,
                    _ => false,
                };
                if reject_on_present && is_leak {
                    warn!(
                        protocol = %self.cfg.name,
                        %my_role,
                        ?otc,
                        "RFC 9234 route leak detected (unexpected OTC) -> withdrawing"
                    );
                    return Ok(received);
                }
                if stamp_on_absent && otc.is_none() {
                    otc = Some(session_peer_as);
                }
            }

        // RFC 7999 §3.2: a blackhole is for this network only.
        received.blackholed = self.is_blackholed(&communities);
        if received.blackholed
            && !communities
                .iter()
                .any(|c| matches!(*c, COMM_NO_EXPORT | COMM_NO_ADVERTISE))
        {
            communities.push(COMM_NO_EXPORT);
        }
        sanitize_validation_state(&mut ext_communities, is_ebgp);

        let has_external_as = is_ebgp || as_path_len(&as_path) > 0;
        let mut attrs = RouteAttrs::new(self.cfg.preference, RouteSource::Bgp, RouteDest::Unreachable);
        attrs.from = Some(self.cfg.peer_addr);
        attrs
            .ext_attrs
            .insert(ExtAttrKey::BgpOrigin, ExtAttrValue::U32(origin));
        attrs
            .ext_attrs
            .insert(ExtAttrKey::BgpAsPath, ExtAttrValue::AsPath(as_path));
        attrs.ext_attrs.insert(
            ExtAttrKey::BgpLocalPref,
            ExtAttrValue::U32(local_pref.unwrap_or(100)),
        );
        attrs
            .ext_attrs
            .insert(ExtAttrKey::BgpIsEbgp, ExtAttrValue::Bool(is_ebgp));
        attrs.ext_attrs.insert(
            ExtAttrKey::BgpPeerRouterId,
            ExtAttrValue::Ipv4(peer_bgp_id),
        );
        attrs.ext_attrs.insert(
            ExtAttrKey::BgpPeerAs,
            ExtAttrValue::U32(session_peer_as),
        );
        if let Some(role) = self.cfg.local_role {
            let role = ExtAttrValue::U32(role as u32);
            attrs.ext_attrs.insert(ExtAttrKey::BgpOwnRole, role);
        }
        if !is_ebgp && !is_internal {
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpFromConfed, ExtAttrValue::Bool(true));
        }
        if self.cfg.prefer_older {
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpPreferOlder, ExtAttrValue::Bool(true));
        }
        if let Some(metric) = aigp {
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpAigp, ExtAttrValue::U64(metric));
        }
        if self.cfg.rr_client {
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpFromRrClient, ExtAttrValue::Bool(true));
        }
        if let Some(m) = med {
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpMed, ExtAttrValue::U32(m));
            if has_external_as {
                attrs
                    .ext_attrs
                    .insert(ExtAttrKey::BgpMedExternal, ExtAttrValue::Bool(true));
            }
        }
        if atomic_aggregate {
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpAtomicAggregate, ExtAttrValue::Bool(true));
        }
        if let Some((asn, ip)) = aggregator {
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpAggregator, ExtAttrValue::Aggregator(asn, ip));
        }
        if !communities.is_empty() {
            attrs.ext_attrs.insert(
                ExtAttrKey::BgpCommunity,
                ExtAttrValue::Communities(communities),
            );
        }
        if !ext_communities.is_empty() {
            attrs.ext_attrs.insert(
                ExtAttrKey::BgpExtCommunity,
                ExtAttrValue::ExtCommunities(ext_communities),
            );
        }
        if !ipv6_ext_communities.is_empty() {
            attrs.ext_attrs.insert(
                ExtAttrKey::BgpIpv6ExtCommunity,
                ExtAttrValue::Ipv6ExtCommunities(ipv6_ext_communities),
            );
        }
        if !large_communities.is_empty() {
            attrs.ext_attrs.insert(
                ExtAttrKey::BgpLargeCommunity,
                ExtAttrValue::LargeCommunities(large_communities),
            );
        }
        if let Some(oid) = originator_id {
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpOriginatorId, ExtAttrValue::Ipv4(oid));
        }
        if !cluster_list.is_empty() {
            attrs.ext_attrs.insert(
                ExtAttrKey::BgpClusterList,
                ExtAttrValue::Ipv4List(cluster_list),
            );
        }
        if let Some(otc_asn) = otc {
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpOtc, ExtAttrValue::U32(otc_asn));
        }
        if let Some(attribute) = prefix_sid {
            attrs.ext_attrs.insert(
                ExtAttrKey::BgpPrefixSid,
                ExtAttrValue::RawAttrs(vec![attribute]),
            );
        }
        if let Some((flags, data)) = signed_path {
            attrs.ext_attrs.insert(
                ExtAttrKey::BgpsecPath,
                ExtAttrValue::RawAttrs(vec![(flags, ATTR_BGPSEC_PATH, data)]),
            );
        }
        if !unknown_transitive.is_empty() {
            attrs.ext_attrs.insert(
                ExtAttrKey::BgpUnknownTransitive,
                ExtAttrValue::RawAttrs(unknown_transitive),
            );
        }

        received.attrs = Some(attrs);
        Ok(received)
    }

    /// Reads a signed path and checks everything but the signatures (RFC 8205 §5.2).
    fn received_path(
        &self,
        data: &[u8],
        received: &ReceivedUpdate,
        secure: SecureFamilies,
        peer_as: u32,
    ) -> Result<SecurePath, &'static str> {
        let [(prefix, _)] = received.announced[..] else {
            return Err("not exactly one prefix");
        };
        if !secure.receives(afi_of(prefix)) {
            return Err("not agreed on");
        }
        let path = SecurePath::read(data).ok_or("malformed")?;
        let last = path.last().ok_or("empty")?;
        if path.has_confederation() {
            return Err("from another confederation");
        }
        if peer_as != self.cfg.local_as {
            if last.asn != peer_as {
                return Err("not signed by the neighbor");
            }
            let is_transparent = |b: &Bgpsec| b.transparent_neighbor;
            if last.count == 0 && !self.cfg.bgpsec.as_ref().is_some_and(is_transparent) {
                return Err("the neighbor does not count itself");
            }
        }
        Ok(path)
    }

    /// Notes whether all signatures of a path are right.
    fn check_signatures(&self, attrs: &mut RouteAttrs, prefix: NetAddr, keys: &RouterKeys) {
        let Some(ExtAttrValue::RawAttrs(raw)) = attrs.ext_attrs.get(&ExtAttrKey::BgpsecPath) else {
            return;
        };
        let path = raw.first().and_then(|(_, _, data)| SecurePath::read(data));
        let is_valid = path.is_some_and(|p| p.is_valid(self.session_as(), prefix, keys));
        attrs.ext_attrs.insert(ExtAttrKey::BgpsecValid, ExtAttrValue::Bool(is_valid));
    }

    /// Checks all signed paths again after the keys have changed (RFC 8205 §5).
    async fn check_again(
        &self,
        ctx: &ProtocolContext,
        secondary_ch: Option<&ChannelHandle>,
        adj_rib_in: &mut AdjRibIn<ImportedBgpRoute>,
        damper: Option<&Damper>,
    ) {
        for (&path, imp) in adj_rib_in.iter_mut() {
            let mut attrs = RouteAttrs::clone(&imp.base_entry.attrs);
            self.check_signatures(&mut attrs, path.0, &ctx.router_keys);
            if attrs == *imp.base_entry.attrs {
                continue;
            }
            let source = imp.base_entry.source.clone();
            imp.base_entry = RouteEntry::new(path.0, source, ctx.interner.intern(attrs));
            if !damper.is_some_and(|d| d.holds(path))
                && let Some(ch) = self.channel_for(path.0, &ctx.channel, secondary_ch)
            {
                let _ = ch.update(imp.base_entry.clone()).await;
            }
        }
    }

    /// Processes an incoming BGP UPDATE with RFC 7606 Treat-as-Withdraw semantics.
    ///
    /// Returns `Err((notify_code, notify_subcode))` ONLY when a fatal RFC 4271/7606 error
    /// requires a BGP session reset (e.g. duplicate MP_REACH/MP_UNREACH).
    #[allow(clippy::too_many_arguments)]
    async fn process_incoming_update(
        &self,
        mut upd: UpdateMessage,
        peer_bgp_id: Ipv4Addr,
        session_peer_as: u32,
        use_4byte_asn: bool,
        secure: SecureFamilies,
        local_sock_ip: IpAddr,
        ctx: &ProtocolContext,
        secondary_ch: Option<&ChannelHandle>,
        connected_subnets: Option<&[NetAddr]>,
        adj_rib_in: &mut AdjRibIn<ImportedBgpRoute>,
        gr_refreshed: Option<&mut HashSet<(NetAddr, u32)>>,
        damper: Option<&Damper>,
        flows: Option<&mut FlowSession>,
        overlay: Option<&mut OverlaySession>,
    ) -> Result<(), (u8, u8)> {
        let mut gr_refreshed = gr_refreshed;
        let mut overlay = overlay;
        let is_ebgp = self.is_external(session_peer_as);
        let mut flows = flows;
        if let [PathAttribute::FlowUnreach { v6, rules }] = &upd.attributes[..]
            && let Some(flows) = &mut flows
            && rules.is_empty()
        {
            flows.end_of_rib(*v6);
        }
        if let [PathAttribute::OverlayUnreach { family, routes }] = &upd.attributes[..]
            && let Some(overlay) = &mut overlay
            && routes.is_empty()
        {
            overlay.end_of_rib(*family);
        }

        if self.safi(AFI_IPV4) != SAFI_UNICAST {
            // These fields are for plain IPv4 routes, which were not negotiated.
            upd.withdrawn_routes.clear();
            upd.nlri.clear();
        }
        let mut withdrawn: Vec<(NetAddr, u32)> = upd
            .withdrawn_routes
            .into_iter()
            .enumerate()
            .map(|(idx, v4)| {
                (
                    NetAddr::V4(v4),
                    upd.withdrawn_path_ids.get(idx).copied().unwrap_or(0),
                )
            })
            .collect();

        let v4_announced: Vec<(NetAddr, u32)> = upd
            .nlri
            .into_iter()
            .enumerate()
            .map(|(idx, v4)| {
                (
                    NetAddr::V4(v4),
                    upd.nlri_path_ids.get(idx).copied().unwrap_or(0),
                )
            })
            .collect();
        let received = self.read_attributes(
            upd.attributes,
            v4_announced.len(),
            peer_bgp_id,
            session_peer_as,
            use_4byte_asn,
            secure,
            ctx.router_id,
        )?;
        withdrawn.extend(received.withdrawn);
        if let Some(flows) = flows {
            let (announced, withdrawn) = (received.flows, received.withdrawn_flows);
            // This is about packets, not a place where they go.
            let attrs = received.attrs.as_ref();
            let attrs = attrs.map(|a| RouteAttrs { dest: RouteDest::Blackhole, ..a.clone() });
            if !announced.is_empty() || !withdrawn.is_empty() {
                flows.receive(announced, withdrawn, attrs).await;
            }
        }

        if let Some(overlay) = overlay
            && !(received.overlay.announced.is_empty() && received.overlay.withdrawn.is_empty())
        {
            let mut routes = received.overlay;
            routes.attributes = received.attrs.as_ref().map(|attrs| {
                let mut attrs = RouteAttrs { dest: RouteDest::Blackhole, ..attrs.clone() };
                // For whoever is in the virtual network
                let unknown = attrs.ext_attrs.get_mut(&ExtAttrKey::BgpUnknownTransitive);
                if let Some(ExtAttrValue::RawAttrs(list)) = unknown {
                    let own = |a: &mut (u8, u8, Vec<u8>)| OVERLAY_ATTRIBUTES.contains(&a.1);
                    routes.others = list.extract_if(.., own).map(|(_, kind, data)| (kind, data)).collect();
                }
                if let Some(mut next_hop) = received.overlay_next_hop {
                    if matches!(next_hop, IpAddr::V6(ip) if ip.is_unicast_link_local()) {
                        // Without another address, FRR sends this. It stands for the neighbor.
                        next_hop = self.cfg.peer_addr;
                    }
                    attrs.ext_attrs.insert(ExtAttrKey::BgpNextHop, ExtAttrValue::Ip(next_hop));
                }
                attrs
            });
            overlay.receive(routes);
        }

        let mut all_announced: Vec<(NetAddr, u32, Option<IpAddr>)> =
            Vec::with_capacity(v4_announced.len() + received.announced.len());
        for (pfx, pid) in v4_announced {
            all_announced.push((pfx, pid, received.next_hop));
        }
        for (pfx, pid) in received.announced {
            all_announced.push((pfx, pid, received.mp_next_hop));
        }

        // RFC 4271 §4.3: a path that the same UPDATE also announces does not count as withdrawn.
        if !withdrawn.is_empty() && !all_announced.is_empty() {
            let announced: HashSet<_> = all_announced.iter().map(|&(p, id, _)| (p, id)).collect();
            withdrawn.retain(|path| !announced.contains(path));
        }
        for path in withdrawn {
            self.withdraw_path(path, ctx, secondary_ch, adj_rib_in, damper)
                .await;
        }

        if all_announced.is_empty() {
            return Ok(());
        }

        let Some(common) = received.attrs else {
            for &(pfx, pid, _) in &all_announced {
                self.withdraw_path((pfx, pid), ctx, secondary_ch, adj_rib_in, damper)
                    .await;
            }
            return Ok(());
        };
        for (pfx, pid, maybe_nh) in all_announced {
            let Some(nh) = maybe_nh else {
                self.withdraw_path((pfx, pid), ctx, secondary_ch, adj_rib_in, damper)
                    .await;
                continue;
            };
            let nh_invalid = nh.is_unspecified()
                || nh.is_multicast()
                || (!local_sock_ip.is_loopback() && nh == local_sock_ip)
                || self.cfg.local_addr == Some(nh)
                || self.cfg.secondary_local_addr == Some(nh);
            if nh_invalid {
                warn!(protocol = %self.cfg.name, %pfx, %nh, "withdrawing BGP route with invalid NEXT_HOP");
                self.withdraw_path((pfx, pid), ctx, secondary_ch, adj_rib_in, damper)
                    .await;
                continue;
            }

            let known = adj_rib_in.contains_key(&(pfx, pid));
            let limit = self.receive_limit(pfx.family());
            if !known && self.is_blocked("receive", limit, adj_rib_in.count(pfx.family())) {
                continue;
            }

            let policy = ctx.policies.steer(&common, nh);
            let (dest, igp_metric) = match &policy {
                Some(policy) => (policy.dest(), policy.metric),
                None => {
                    self.resolve_bgp_nexthop(ctx, pfx.family(), nh, is_ebgp, connected_subnets)
                        .await
                }
            };
            let is_sec_pfx = Some(pfx.family()) == self.cfg.secondary_family;
            let has_igp_table = if is_sec_pfx {
                self.cfg.secondary_igp_table.is_some()
            } else {
                self.cfg.igp_table.is_some()
            };
            // BGP-17: If direct eBGP nexthop is not on any directly connected subnet, withdraw!
            if is_ebgp
                && self.cfg.multihop.is_none()
                && !has_igp_table
                && policy.is_none()
                && !matches!(dest, RouteDest::Unicast(_))
            {
                warn!(protocol = %self.cfg.name, %pfx, %nh, "BGP-17: eBGP NEXT_HOP not on connected subnet -> withdrawing");
                self.withdraw_path((pfx, pid), ctx, secondary_ch, adj_rib_in, damper)
                    .await;
                continue;
            }

            let label = received.labels.get(&(pfx, pid)).copied();
            let sid = received.sid.filter(|_| label.is_none());
            let (dest, igp_metric) = match (dest, sid) {
                _ if received.blackholed => (RouteDest::Blackhole, None),
                (RouteDest::Unicast(hops), Some(sid)) if policy.is_some() => {
                    (then_segment(hops, sid), igp_metric)
                }
                (RouteDest::Unicast(_), Some(sid)) => {
                    let dest = self.resolve_sid(ctx, sid, connected_subnets).await;
                    (dest, igp_metric)
                }
                (dest, _) => (with_label(dest, label), igp_metric),
            };

            let eff_pref = if is_sec_pfx {
                self.cfg.secondary_preference.unwrap_or(100)
            } else {
                self.cfg.preference
            };
            let mut attrs = common.clone();
            attrs.preference = eff_pref;
            attrs.dest = dest;
            attrs.igp_metric = igp_metric;
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpNextHop, ExtAttrValue::Ip(nh));
            if let Some(label) = label {
                attrs
                    .ext_attrs
                    .insert(ExtAttrKey::BgpLabel, ExtAttrValue::U32(label));
            }

            self.check_signatures(&mut attrs, pfx, &ctx.router_keys);

            let shared_attrs = ctx.interner.intern(attrs);
            let Some(ch) = self.channel_for(pfx, &ctx.channel, secondary_ch) else {
                continue;
            };
            let source_id = RouteSourceId::new(self.cfg.name.clone(), u64::from(pid));
            let entry = RouteEntry::new(pfx, source_id, Arc::clone(&shared_attrs));
            // The next hop as resolved here is not something the peer changed, nor may be
            // the mark of long-lived stale routes.
            let changed = adj_rib_in
                .get(&(pfx, pid))
                .is_some_and(|old| {
                    old.base_entry.attrs.ext_attrs != shared_attrs.ext_attrs
                        && !is_llgr_stale(&old.base_entry)
                });
            if let Some(d) = damper
                && changed
                && d.flap((pfx, pid), ATTRIBUTE_CHANGE)
            {
                let _ = ch.withdraw(pfx, entry.source.clone()).await;
            }
            let held = damper.is_some_and(|d| d.holds((pfx, pid)));
            if held || ch.update(entry.clone()).await.is_ok() {
                adj_rib_in.insert(
                    (pfx, pid),
                    ImportedBgpRoute {
                        raw_nexthop: nh,
                        base_entry: entry,
                        refresh_pending: false,
                    },
                );
                if let Some(ref mut set) = gr_refreshed {
                    set.insert((pfx, pid));
                }
            }
        }
        Ok(())
    }

    /// Drops a path that the peer withdrew or replaced with one that cannot be used.
    async fn withdraw_path(
        &self,
        path: (NetAddr, u32),
        ctx: &ProtocolContext,
        secondary_ch: Option<&ChannelHandle>,
        adj_rib_in: &mut AdjRibIn<ImportedBgpRoute>,
        damper: Option<&Damper>,
    ) {
        if adj_rib_in.remove(&path).is_none() {
            return;
        }
        if let Some(d) = damper {
            d.flap(path, WITHDRAWAL);
        }
        self.remove_from_table(path, ctx, secondary_ch).await;
    }

    async fn remove_from_table(
        &self,
        path: (NetAddr, u32),
        ctx: &ProtocolContext,
        secondary_ch: Option<&ChannelHandle>,
    ) {
        if let Some(ch) = self.channel_for(path.0, &ctx.channel, secondary_ch) {
            let source_id = RouteSourceId::new(self.cfg.name.clone(), u64::from(path.1));
            let _ = ch.withdraw(path.0, source_id).await;
        }
    }

    /// Ends the restart of the neighbor for one address family: routes that it has not sent again
    /// are gone, which without `refreshed` are all.
    async fn end_restart(
        &self,
        afi: u16,
        ctx: &ProtocolContext,
        secondary_ch: Option<&ChannelHandle>,
        adj_rib_in: &mut AdjRibIn<ImportedBgpRoute>,
        refreshed: Option<&HashSet<(NetAddr, u32)>>,
        llgr_until: &mut HashMap<AddrFamily, tokio::time::Instant>,
    ) {
        let (ch, family) = if afi == self.afi() {
            (Some(&ctx.channel), Some(self.cfg.family))
        } else {
            (secondary_ch, self.cfg.secondary_family)
        };
        if let Some(ch) = ch {
            let _ = ch.end_refresh().await;
        }
        if let Some(family) = family {
            // The next loss of the session starts a time of its own.
            llgr_until.remove(&family);
            adj_rib_in.extract(|key, _| {
                key.0.family() == family && refreshed.is_none_or(|r| !r.contains(key))
            });
        }
    }

    /// Takes paths out of the routing table or puts them back after their suppression changed.
    async fn apply_damping(
        &self,
        ctx: &ProtocolContext,
        secondary_ch: Option<&ChannelHandle>,
        adj_rib_in: &AdjRibIn<ImportedBgpRoute>,
        gr_refreshed: Option<&HashSet<(NetAddr, u32)>>,
        damper: &Damper,
    ) {
        for path in damper.take_changed() {
            let Some(imp) = adj_rib_in.get(&path) else {
                continue;
            };
            if damper.holds(path) {
                self.remove_from_table(path, ctx, secondary_ch).await;
            } else if gr_refreshed.is_none_or(|refreshed| refreshed.contains(&path))
                // After a graceful restart, wait until the peer has announced the path again:
                // End-of-RIB would not remove it from the table, because the update clears its
                // stale mark.
                && let Some(ch) = self.channel_for(path.0, &ctx.channel, secondary_ch)
            {
                let _ = ch.update(imp.base_entry.clone()).await;
            }
        }
    }

    /// Lets the import filter decide again about all that the neighbor has sent.
    async fn filter_again(
        &self,
        ctx: &ProtocolContext,
        secondary_ch: Option<&ChannelHandle>,
        adj_rib_in: &AdjRibIn<ImportedBgpRoute>,
        gr_refreshed: Option<&HashSet<(NetAddr, u32)>>,
        damper: Option<&Damper>,
    ) {
        for (path, imp) in adj_rib_in.iter() {
            // Routes from before a restart must stay marked as stale.
            let is_stale = gr_refreshed.is_some_and(|refreshed| !refreshed.contains(path));
            if !is_stale
                && !damper.is_some_and(|d| d.holds(*path))
                && let Some(ch) = self.channel_for(path.0, &ctx.channel, secondary_ch)
            {
                let _ = ch.update(imp.base_entry.clone()).await;
            }
        }
    }

    /// Re-resolves all Adj-RIB-In routes against `igp_table` / `secondary_igp_table` (BIRD `rt_schedule_nhu`, P0-4 / BGP-22).
    #[allow(clippy::too_many_arguments)]
    async fn refresh_recursive_nexthops(
        &self,
        ctx: &ProtocolContext,
        secondary_ch: Option<&ChannelHandle>,
        is_ebgp: bool,
        connected_subnets: Option<&[NetAddr]>,
        adj_rib_in: &mut AdjRibIn<ImportedBgpRoute>,
        gr_refreshed: Option<&HashSet<(NetAddr, u32)>>,
        damper: Option<&Damper>,
    ) {
        let is_fixed = self.cfg.igp_table.is_none()
            && self.cfg.secondary_igp_table.is_none()
            && !self.cfg.srv6;
        if is_fixed && !ctx.policies.was_used() || adj_rib_in.is_empty()
        {
            return;
        }
        // BGP-22: Deduplicate unique nexthops so full BGP tables make O(unique NHs) lookups, not O(N)
        let mut nh_cache: HashMap<_, (RouteDest, Option<u32>)> = HashMap::new();
        for (&(pfx, pid), imp) in adj_rib_in.iter_mut() {
            // BGP-22: During Graceful Restart before EoR, skip un-refreshed stale routes so we
            // don't accidentally clear their stale flag and leave orphaned routes behind!
            if let Some(refreshed) = gr_refreshed
                && !refreshed.contains(&(pfx, pid))
            {
                continue;
            }
            if let Some(ExtAttrValue::Communities(c)) =
                imp.base_entry.attrs.ext_attrs.get(&ExtAttrKey::BgpCommunity)
                && self.is_blackholed(c)
            {
                continue;
            }
            let label = received_label(&imp.base_entry);
            let sid = received_sid(&imp.base_entry).filter(|_| label.is_none());
            let nh_key = (pfx.family(), imp.raw_nexthop, sid);
            let policy = ctx.policies.steer(&imp.base_entry.attrs, imp.raw_nexthop);
            let (new_dest, new_metric) = if let Some(policy) = policy {
                let dest = match (policy.dest(), sid) {
                    (RouteDest::Unicast(hops), Some(sid)) => then_segment(hops, sid),
                    (dest, _) => dest,
                };
                (dest, policy.metric)
            } else if let Some(cached) = nh_cache.get(&nh_key) {
                cached.clone()
            } else {
                let mut res = self
                    .resolve_bgp_nexthop(ctx, nh_key.0, nh_key.1, is_ebgp, connected_subnets)
                    .await;
                if let (RouteDest::Unicast(_), Some(sid)) = (&res.0, sid) {
                    res.0 = self.resolve_sid(ctx, sid, connected_subnets).await;
                }
                nh_cache.insert(nh_key, res.clone());
                res
            };
            let new_dest = with_label(new_dest, label);
            if imp.base_entry.attrs.dest != new_dest || imp.base_entry.attrs.igp_metric != new_metric
            {
                let mut updated = imp.base_entry.clone();
                let attrs = updated.attrs_mut();
                attrs.dest = new_dest;
                attrs.igp_metric = new_metric;
                updated.attrs = ctx.interner.intern_arc(updated.attrs);
                imp.base_entry = updated.clone();
                if !damper.is_some_and(|d| d.holds((pfx, pid)))
                    && let Some(ch) = self.channel_for(pfx, &ctx.channel, secondary_ch) {
                    let _ = ch.update(updated).await;
                }
            }
        }
    }

    /// BGP-15 / BIRD2 `attrs.c:1899`: Pre-filter well-known RFC 1997 communities (`NO_ADVERTISE`,
    /// `NO_EXPORT`, `NO_EXPORT_SUBCONFED`) on BGP-sourced routes BEFORE the export filter executes.
    fn make_export_pre_filter(&self) -> ExportPreFilter {
        let is_internal = self.cfg.local_as == self.cfg.peer_as;
        let is_ebgp = self.cfg.peer_as != 0 && self.is_external(self.cfg.peer_as);
        let is_other_member = self.cfg.confederation_member && !is_internal;
        Arc::new(move |route: &RouteEntry| may_export(route, !is_ebgp && !is_other_member, is_ebgp))
    }

    /// RFC 9494 §4.2: turns the stale routes of a neighbor into routes of last resort.
    async fn mark_long_lived_stale(
        &self,
        ctx: &ProtocolContext,
        ch: &ChannelHandle,
        family: AddrFamily,
        adj_rib_in: &mut AdjRibIn<ImportedBgpRoute>,
        damper: &Damper,
    ) {
        for (&path, imp) in adj_rib_in
            .iter_mut()
            .filter(|((prefix, _), _)| prefix.family() == family)
        {
            let communities = imp
                .base_entry
                .attrs_mut()
                .ext_attrs
                .entry(ExtAttrKey::BgpCommunity)
                .or_insert_with(|| ExtAttrValue::Communities(Vec::new()));
            let ExtAttrValue::Communities(list) = communities else {
                continue;
            };
            // Left as it is, the route goes away with the next sweep.
            if list.contains(&COMM_NO_LLGR) {
                continue;
            }
            if !list.contains(&COMM_LLGR_STALE) {
                list.push(COMM_LLGR_STALE);
            }
            imp.base_entry.attrs = ctx.interner.intern_arc(Arc::clone(&imp.base_entry.attrs));
            if !damper.holds(path) {
                let _ = ch.update(imp.base_entry.clone()).await;
            }
        }
        // The updates took the stale mark off the routes that stay, so this only gets the others.
        let _ = ch.end_refresh().await;
        adj_rib_in.extract(|(prefix, _), imp| {
            prefix.family() == family && has_community(&imp.base_entry, COMM_NO_LLGR)
        });
        let _ = ch.begin_refresh().await;
    }

    async fn flush_adj_rib_in(
        &self,
        ctx: &ProtocolContext,
        secondary_ch: Option<&ChannelHandle>,
        adj_rib_in: &mut AdjRibIn<ImportedBgpRoute>,
    ) {
        if adj_rib_in.is_empty() {
            return;
        }
        let mut had_primary = false;
        let mut had_secondary = false;
        for (pfx, _) in adj_rib_in.extract(|_, _| true) {
            if pfx.family() == self.cfg.family {
                had_primary = true;
            } else if self.cfg.secondary_family == Some(pfx.family()) {
                had_secondary = true;
            }
        }
        // REV-40: Flush all routes imported by this BGP session in one atomic RIB actor pass
        // instead of N sequential withdraw awaits so downstream peers can batch-drain & pack
        // withdrawals into full 4096-byte UPDATE PDUs.
        if had_primary {
            let _ = ctx.channel.flush_routes().await;
        }
        if had_secondary
            && let Some(sec) = secondary_ch
        {
            let _ = sec.flush_routes().await;
        }
    }
}

/// The interfaces that are up; `None` if the kernel does not tell.
async fn fetch_up_interfaces(ctx: &ProtocolContext) -> Option<Vec<InterfaceInfo>> {
    let mut ifaces = ctx.list_interfaces().await.ok()?;
    if ifaces.is_empty() {
        return None;
    }
    ifaces.retain(|ifi| ifi.up);
    Some(ifaces)
}

fn subnets_of(ifaces: Vec<InterfaceInfo>) -> Vec<NetAddr> {
    ifaces.into_iter().flat_map(|ifi| ifi.addrs).collect()
}

fn best_route_in_map(paths: &HashMap<Option<RouteSourceId>, OutRoute>) -> Option<OutRoute> {
    if paths.is_empty() {
        return None;
    }
    if paths.len() == 1 {
        return paths.values().next().cloned();
    }
    let mut refs: Vec<&OutRoute> = paths.values().collect();
    iris_rib::best_path::sort_prefix_routes(&mut refs, |r| &r.entry);
    refs.first().map(|r| (*r).clone())
}

#[async_trait]
impl Protocol for BgpProtocol {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Bgp
    }

    fn table_name(&self) -> &str {
        &self.cfg.table
    }

    fn learns_routes_again(&self) -> bool {
        self.cfg.graceful_restart == GracefulRestart::On
    }

    fn referenced_tables(&self) -> Vec<String> {
        let mut tables = vec![self.cfg.table.clone()];
        if let Some(ref sec) = self.cfg.secondary_table
            && !tables.contains(sec)
        {
            tables.push(sec.clone());
        }
        for igp in self.igp_tables() {
            if !tables.iter().any(|t| t == igp) {
                tables.push(igp.to_string());
            }
        }
        tables
    }

    fn channel_config(&self) -> ChannelConfig {
        if self.cfg.peer_range.is_some() {
            return range::channel(&self.cfg);
        }
        ChannelConfig {
            name: self.cfg.name.clone(),
            in_filter: Arc::clone(&self.cfg.in_filter),
            out_filter: Arc::clone(&self.cfg.out_filter),
            export_pre_filter: Some(self.make_export_pre_filter()),
            export_enabled: true,
            export_mode: if self.cfg.add_path_tx {
                ExportMode::All
            } else {
                ExportMode::Optimal
            },
            keep_filtered: self.cfg.keep_filtered,
            import_limit: self.cfg.import_limit,
            source_specific: false,
            tunnels: false,
        }
    }

    async fn run(
        mut self: Box<Self>,
        mut ctx: ProtocolContext,
        mut cmd_rx: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        if let Some(net) = self.cfg.peer_range {
            return range::run(self.cfg, net, ctx, cmd_rx).await;
        }
        // Key Adj-RIB-Out as `prefix -> (optional source -> RouteEntry)` so:
        // - Add-Path TX retains and advertises all paths cleanly.
        // - REV-9: Non-Add-Path peers always select the true best path in O(k log k) per prefix!
        type OutKey = (NetAddr, Option<RouteSourceId>);
        let sec_add_path_rx_cfg = self.cfg.secondary_add_path_rx.unwrap_or(false);
        let sec_add_path_tx_cfg = self.cfg.secondary_add_path_tx.unwrap_or(false);

        let mut adj_rib_out = AdjRibOut::new();
        let mut exported = ExportCount::default();
        let mut adj_rib_in: AdjRibIn<ImportedBgpRoute> = AdjRibIn::default();
        // Also without `damping`, which can be turned on while the session is up.
        let damper = Arc::new(Damper::new(&self.cfg.name, self.cfg.damping));
        let damping_source: Weak<Damper> = Arc::downgrade(&damper);
        ctx.damping.register(&self.cfg.name, damping_source);
        let out_labels = Arc::new(OutLabels::new(&ctx.labels, &self.cfg.name));
        let mut gr_deadline: Option<tokio::time::Instant> = None;
        /// Longest time that routes of a peer which never completes a session are kept.
        const MAX_STALE_TIME: Duration = Duration::from_secs(360);
        let mut stale_since = tokio::time::Instant::now();
        let mut was_established = false;
        // RFC 9494: how long to keep the routes of each address family after the restart time, …
        let mut llgr_times: Vec<(AddrFamily, Duration)> = Vec::new();
        // … and until when, once that has begun.
        let mut llgr_until: HashMap<AddrFamily, tokio::time::Instant> = HashMap::new();
        let mut llgr_active = false;
        let mut bfd_rx = ctx.bfd.subscribe();
        if let Some(timers) = self.cfg.bfd {
            // BGP-27: Multihop BGP uses RFC 5883 BFD port 4784; single-hop uses RFC 5881 port 3784
            let bfd_port = if self.cfg.multihop.is_some() { 4784 } else { 3784 };
            ctx.bfd.request_session(
                &self.cfg.name,
                BfdSessionRequest {
                    peer: self.cfg.peer_addr,
                    port: bfd_port,
                    timers,
                },
            );
        }

        // Attach optional secondary RIB channel for dual-stack single-session MP-BGP (REV-15: isolated options)
        let mut secondary_ch: Option<ChannelHandle> =
            if let Some(ref sec_table_name) = self.cfg.secondary_table {
                if let Some(sec_tbl) = ctx.tables.get(sec_table_name).await {
                    let sec_cfg = ChannelConfig {
                        name: format!("{}:sec", self.cfg.name),
                        in_filter: self
                            .cfg
                            .secondary_in_filter
                            .clone()
                            .unwrap_or_else(|| Arc::clone(&self.cfg.in_filter)),
                        out_filter: self
                            .cfg
                            .secondary_out_filter
                            .clone()
                            .unwrap_or_else(|| Arc::clone(&self.cfg.out_filter)),
                        export_pre_filter: Some(self.make_export_pre_filter()),
                        export_enabled: true,
                        export_mode: if sec_add_path_tx_cfg {
                            ExportMode::All
                        } else {
                            ExportMode::Optimal
                        },
                        keep_filtered: self.cfg.secondary_keep_filtered.unwrap_or(false),
                        import_limit: self.cfg.secondary_import_limit,
                        source_specific: false,
                        tunnels: false,
                    };
                    sec_tbl.attach_channel(sec_cfg).await.ok()
                } else {
                    None
                }
            } else {
                None
            };

        // Subscribe to IGP table changes for reactive Next-Hop Updates (BIRD `rt_schedule_nhu`)
        let igp_tables = self.igp_tables();
        let mut policy_changes = ctx.policies.subscribe();
        let mut igp_changes = match igp_tables.first() {
            Some(name) => ctx.tables.get(name).await.map(|t| t.subscribe_changes()),
            None => None,
        };
        let mut sec_igp_changes = match igp_tables.get(1) {
            Some(name) => ctx.tables.get(name).await.map(|t| t.subscribe_changes()),
            None => None,
        };
        // BGP-16: Subscribe to OS interface state events for immediate direct-eBGP tear-down on link down
        let mut iface_events = ctx.kernel.subscribe_interface_events();

        debug!(protocol = %self.cfg.name, state = %BgpFsmState::Idle, "BGP FSM initialized");

        // A neighbor of a range is only known for as long as it is there.
        let is_temporary = self.connections.is_some();
        let mut listener = if let Some(streams) = self.connections.take() {
            Some(Incoming::Forwarded(streams))
        } else if let Some(addr) = self.cfg.listen_addr {
            let peer = Peer::Address {
                ip: self.cfg.peer_addr,
                interface: self.cfg.peer_interface.clone(),
                local: self.cfg.local_addr.filter(|a| a.is_ipv4() == addr.is_ipv4()),
            };
            match Subscription::register(ctx.vrf.device(), addr, peer, &self.cfg.tcp_auth).await {
                Ok(sub) => {
                    info!(protocol = %self.cfg.name, %addr, peer = %self.peer_label(), "listening for the BGP neighbor");
                    Some(Incoming::Listener(sub))
                }
                Err(err) => {
                    warn!(protocol = %self.cfg.name, %addr, error = %err, "cannot listen for the BGP neighbor");
                    None
                }
            }
        } else {
            None
        };
        // What the neighbor said about flow rules and virtual networks before the session was lost
        let mut kept_rules: Option<KeptRules> = None;
        let mut kept_routes: Option<KeptRoutes> = None;
        let mut hold: Option<Hold> = None;
        let mut limit_wait = LIMIT_WAIT;

        let desired_ttl = if self.cfg.ttl_security {
            Some(255u8)
        } else if let Some(hops) = self.cfg.multihop {
            Some(hops.max(1))
        } else if self.is_ebgp() {
            Some(1u8)
        } else {
            None
        };

        // RFC 4724 §4.1: after a restart, nobody uses the routes before all neighbors have sent
        // theirs. Those that are not back by then have dropped ours in the meantime.
        let mut restart_hold = ctx.restart_hold.take();
        let give_up_at = tokio::time::Instant::now() + Duration::from_secs(self.cfg.gr_time.into());

        let mut next_dial = tokio::time::Instant::now();
        let mut retry_delay = CONNECT_RETRY;
        const MAX_CONNECT_RETRY: Duration = Duration::from_secs(30);
        let mut pending_gr_stream: Option<TcpStream> = None;
        let idle_state = if self.cfg.passive {
            BgpFsmState::Active
        } else {
            BgpFsmState::Connect
        };

        'outer: loop {
            let mut since = SystemTime::now();
            let mut fsm_state = idle_state;
            debug!(protocol = %self.cfg.name, state = %fsm_state, "BGP state transition");

            // --- Phase 1: TCP transport and OPEN / KEEPALIVE handshake ---
            // Not the same every time: the neighbor may want another AS.
            let forwarding = self.cfg.graceful_notification && was_established;
            let is_recovering = ctx.restart.is_recovering();
            let open_msg = || self.build_open(ctx.router_id, forwarding, is_recovering);
            let mut dialing: Option<DialFuture> = None;
            let mut outgoing: Option<Handshake> = None;
            let mut incoming: Option<Handshake> = if let Some(gr_stream) = pending_gr_stream.take() {
                apply_bgp_ttl(&gr_stream, desired_ttl);
                Handshake::start(gr_stream, &open_msg()).await.ok()
            } else {
                None
            };

            let mut last_seen = tokio::time::Instant::now();

            let established: Handshake = loop {
                resolve_collision(&self.cfg.name, ctx.router_id, &mut outgoing, &mut incoming)
                    .await;

                // Only an uncontested connection may advance past OpenSent.
                let sole = match (&mut outgoing, &mut incoming) {
                    (slot @ Some(_), None) | (None, slot @ Some(_)) => Some(slot),
                    _ => None,
                };
                if let Some(slot) = sole
                    && let Some(hs) = slot.as_mut()
                    && hs.peer_open.is_some()
                {
                    dialing = None;
                    if !hs.keepalive_sent {
                        if write_message(&mut hs.writer, &BgpMessage::Keepalive, true)
                            .await
                            .is_err()
                        {
                            *slot = None;
                            next_dial = tokio::time::Instant::now() + retry_delay;
                            retry_delay = (retry_delay * 2).min(MAX_CONNECT_RETRY);
                            continue;
                        }
                        hs.keepalive_sent = true;
                    }
                    if hs.reader.is_some()
                        && let Some(hs) = slot.take()
                    {
                        break hs;
                    }
                }

                if incoming.is_some() || gr_deadline.is_some() || hold.is_some() {
                    last_seen = tokio::time::Instant::now();
                }
                if !self.cfg.passive
                    && hold.is_none()
                    && dialing.is_none()
                    && outgoing.is_none()
                    && incoming.is_none()
                {
                    let peer = (self.cfg.peer_addr, self.cfg.peer_port);
                    let interface = self.cfg.peer_interface.clone();
                    let local_addr = self.cfg.local_addr;
                    let auth = self.cfg.tcp_auth.clone();
                    let vrf = ctx.vrf.device().map(str::to_string);
                    dialing = Some(Box::pin(async move {
                        tokio::time::sleep_until(next_dial).await;
                        tokio::time::timeout(
                            HANDSHAKE_TIMEOUT,
                            dial_bgp_tcp(peer, interface, local_addr, desired_ttl, auth, vrf),
                        )
                        .await
                        .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
                    }));
                }

                let new_state = match (&outgoing, &incoming) {
                    (Some(a), Some(b)) if a.keepalive_sent || b.keepalive_sent => {
                        BgpFsmState::OpenConfirm
                    }
                    (Some(hs), _) | (None, Some(hs)) => hs.state(),
                    (None, None) => idle_state,
                };
                if new_state != fsm_state {
                    fsm_state = new_state;
                    debug!(protocol = %self.cfg.name, state = %fsm_state, "BGP state transition");
                }

                let gr_timer_fut = wait_until(gr_deadline);
                let hold_fut = wait_until(hold.as_ref().and_then(|h| h.until));
                let kept_rules_until = kept_rules.as_ref().and_then(KeptRules::deadline);
                let kept_routes_until = kept_routes.as_ref().and_then(KeptRoutes::deadline);
                let kept_fut = wait_until(kept_rules_until.into_iter().chain(kept_routes_until).min());
                let give_up_fut = wait_until(restart_hold.is_some().then_some(give_up_at));
                let forget_fut = wait_until(is_temporary.then_some(last_seen + FORGET_AFTER));
                let dial_fut = async {
                    match dialing.as_mut() {
                        Some(fut) => fut.await,
                        None => std::future::pending().await,
                    }
                };
                let accept_fut = async {
                    if let Some(ref mut sub) = listener {
                        sub.accept().await
                    } else {
                        std::future::pending::<Option<TcpStream>>().await
                    }
                };
                let sec_ev_fut = async {
                    match secondary_ch.as_mut() {
                        Some(ch) => ch.recv_event().await,
                        None => std::future::pending::<Option<RouteEvent>>().await,
                    }
                };

                tokio::select! {
                    _ = ctx.cancel.cancelled() => break 'outer,
                    () = hold_fut => {
                        hold = None;
                        next_dial = tokio::time::Instant::now();
                    }
                    () = forget_fut => break 'outer,
                    () = give_up_fut => restart_hold = None,
                    () = kept_fut => {
                        if let Some(kept) = &mut kept_rules {
                            kept.check();
                        }
                        if let Some(kept) = &mut kept_routes {
                            kept.check();
                        }
                    }
                    _ = gr_timer_fut => {
                        let now = tokio::time::Instant::now();
                        if !llgr_active {
                            for &(family, time) in &llgr_times {
                                llgr_until.entry(family).or_insert(now + time);
                            }
                        }
                        llgr_until.retain(|_, until| *until > now);
                        for family in [Some(self.cfg.family), self.cfg.secondary_family]
                            .into_iter()
                            .flatten()
                        {
                            let ch = if family == self.cfg.family {
                                Some(&ctx.channel)
                            } else {
                                secondary_ch.as_ref()
                            };
                            let Some(ch) = ch else {
                                continue;
                            };
                            match llgr_until.get(&family) {
                                Some(_) if llgr_active => {}
                                Some(until) => {
                                    warn!(protocol = %self.cfg.name, %family, secs = (*until - now).as_secs(), "neighbor is still down; keeping its routes as a last resort (RFC 9494)");
                                    self.mark_long_lived_stale(&ctx, ch, family, &mut adj_rib_in, &damper)
                                        .await;
                                }
                                None => {
                                    if adj_rib_in.keys().any(|(p, _)| p.family() == family) {
                                        warn!(protocol = %self.cfg.name, %family, "Graceful Restart timer expired; sweeping stale routes");
                                    }
                                    let _ = ch.end_refresh().await;
                                    adj_rib_in.extract(|(p, _), _| p.family() == family);
                                }
                            }
                        }
                        llgr_active = !llgr_until.is_empty();
                        gr_deadline = llgr_until.values().min().copied();
                    }
                    ev = sec_ev_fut => {
                        if let Some(RouteEvent::RouteChanged { prefix, new, old }) = ev {
                            self.update_adj_rib_out(
                                &ctx.roa_table,
                                (&mut adj_rib_out, &mut exported),
                                prefix,
                                new,
                                old.as_ref(),
                                sec_add_path_tx_cfg,
                            );
                        }
                    }
                    ev = ctx.channel.recv_event() => {
                        match ev {
                            Some(RouteEvent::RouteChanged { prefix, new, old }) => {
                                self.update_adj_rib_out(
                                    &ctx.roa_table,
                                    (&mut adj_rib_out, &mut exported),
                                    prefix,
                                    new,
                                    old.as_ref(),
                                    self.cfg.add_path_tx,
                                );
                            }
                            None => break 'outer,
                            _ => {}
                        }
                    }
                    cmd = cmd_rx.recv() => {
                        match cmd {
                            Some(ProtoCmd::GetStatus(reply)) => {
                                let gr_tag = match gr_deadline {
                                    Some(_) if llgr_active => " [LLGR-stale]",
                                    Some(_) => " [GR-stale]",
                                    None => "",
                                };
                                let peer = format!("peer={} AS{}", self.peer_label(), self.cfg.peer_as);
                                let (state, info) = match &hold {
                                    Some(hold) => (ProtoState::Down, format!("{peer}: {}", hold.describe())),
                                    None => (ProtoState::Start, format!("{fsm_state}{gr_tag} {peer}")),
                                };
                                let _ = reply.send(ProtoStatus {
                                    name: self.cfg.name.clone(),
                                    class: ProtoClass::Bgp,
                                    table: self.cfg.table.clone(),
                                    state,
                                    info,
                                    since,
                                });
                            }
                            Some(ProtoCmd::Reload(reply)) => { let _ = reply.send(Ok(())); }
                            Some(ProtoCmd::Shutdown) | None => break 'outer,
                        }
                    }
                    res = dial_fut => {
                        dialing = None;
                        let started = match res {
                            Ok(stream) => Handshake::start(stream, &open_msg()).await,
                            Err(err) => Err(err.into()),
                        };
                        match started {
                            Ok(hs) => outgoing = Some(hs),
                            Err(err) => {
                                debug!(protocol = %self.cfg.name, peer = %self.peer_label(), error = %err, delay_secs = retry_delay.as_secs(), "BGP connect failed, retrying with backoff");
                                next_dial = tokio::time::Instant::now() + retry_delay;
                                retry_delay = (retry_delay * 2).min(MAX_CONNECT_RETRY);
                            }
                        }
                    }
                    res = accept_fut => {
                        match res {
                            Some(_) if hold.is_some() => {
                                debug!(protocol = %self.cfg.name, "refusing the BGP neighbor for now");
                            }
                            Some(stream) => {
                                let remote_ip = stream.peer_addr().ok().map(|a| a.ip());
                                if incoming.as_ref().is_some_and(|hs| hs.remote_ip != remote_ip) {
                                    debug!(protocol = %self.cfg.name, ?remote_ip, "BGP handshake already in progress, refusing connection");
                                } else {
                                    // A newer connection from the same peer supersedes a stale one
                                    apply_bgp_ttl(&stream, desired_ttl);
                                    match Handshake::start(stream, &open_msg()).await {
                                        Ok(hs) => incoming = Some(hs),
                                        Err(err) => debug!(protocol = %self.cfg.name, error = %err, "failed sending BGP OPEN on accepted connection"),
                                    }
                                }
                            }
                            None => {
                                warn!(protocol = %self.cfg.name, "shared BGP passive listener closed");
                                listener = None;
                            }
                        }
                    }
                    msg = next_handshake_message(&mut outgoing) => {
                        let tried_as = self.previous_as_in_use();
                        self.on_handshake_message(&mut outgoing, msg, ctx.router_id).await;
                        if outgoing.is_none() {
                            next_dial = tokio::time::Instant::now();
                            // At once with the previous AS, but not back again, as this could go on for ever.
                            if tried_as.is_some() || self.previous_as_in_use().is_none() {
                                next_dial += retry_delay;
                                retry_delay = (retry_delay * 2).min(MAX_CONNECT_RETRY);
                            }
                        }
                    }
                    msg = next_handshake_message(&mut incoming) => {
                        self.on_handshake_message(&mut incoming, msg, ctx.router_id).await;
                        if incoming.is_none() {
                            next_dial = tokio::time::Instant::now() + retry_delay;
                            retry_delay = (retry_delay * 2).min(MAX_CONNECT_RETRY);
                        }
                    }
                }
            };

            // Reset connect backoff on successful session establishment (P2-2)
            retry_delay = CONNECT_RETRY;
            // BGP-11: Drain any stale BFD events queued while session was down
            while bfd_rx.try_recv().is_ok() {}

            let Handshake {
                remote_ip,
                remote_port,
                local_ip,
                local_port,
                sent_open_bytes,
                writer,
                reader: Some(reader),
                peer_open: Some(peer_open),
                ..
            } = established
            else {
                unreachable!("handshake completes only with an OPEN and a KEEPALIVE received");
            };
            let local_sock_ip = local_ip.unwrap_or(IpAddr::V4(ctx.router_id));
            let local_sock_port = local_port.unwrap_or(179);
            let remote_sock_ip = remote_ip.unwrap_or(self.cfg.peer_addr);
            let remote_sock_port = remote_port.unwrap_or(self.cfg.peer_port);
            let recv_open_bytes =
                crate::packet::encode_message(&BgpMessage::Open(peer_open.clone()), true)
                    .unwrap_or_default();

            let peer_bgp_id = peer_open.bgp_id;
            let session_peer_as = self.neighbor_as(&peer_open);
            let session_is_ebgp = self.is_external(session_peer_as);
            let use_4byte_asn = peer_open.supports_4byte_asn();
            let peer_route_refresh = peer_open.supports_route_refresh();
            let peer_enhanced_rr = peer_open.supports_enhanced_route_refresh();

            // BGP-19: Track negotiated state independently for BOTH primary and secondary AFIs
            let primary_afi_negotiated = open_supports_family(&peer_open, self.afi(), self.safi(self.afi()));
            let sec_afi_negotiated = self
                .secondary_afi()
                .filter(|&sa| open_supports_family(&peer_open, sa, self.safi(sa)));
            let is_afi_negotiated = |prefix: NetAddr| -> bool {
                let afi = match prefix {
                    NetAddr::V4(_) => AFI_IPV4,
                    NetAddr::V6(_) | NetAddr::V6From(..) => AFI_IPV6,
                };
                (afi == self.afi() && primary_afi_negotiated) || sec_afi_negotiated == Some(afi)
            };

            // BGP-14 / REV-15: Negotiate Add-Path RX and TX independently per address family (IPv4 vs IPv6)
            let v4_ap = peer_open.add_path_flags(AFI_IPV4, self.safi(AFI_IPV4));
            let v6_ap = peer_open.add_path_flags(AFI_IPV6, self.safi(AFI_IPV6));
            let cfg_ap_rx_v4 = if self.cfg.family == AddrFamily::Ipv4 {
                self.cfg.add_path_rx
            } else if self.cfg.secondary_family == Some(AddrFamily::Ipv4) {
                sec_add_path_rx_cfg
            } else {
                false
            };
            let cfg_ap_rx_v6 = if self.cfg.family == AddrFamily::Ipv6 {
                self.cfg.add_path_rx
            } else if self.cfg.secondary_family == Some(AddrFamily::Ipv6) {
                sec_add_path_rx_cfg
            } else {
                false
            };
            let cfg_ap_tx_v4 = if self.cfg.family == AddrFamily::Ipv4 {
                self.cfg.add_path_tx
            } else if self.cfg.secondary_family == Some(AddrFamily::Ipv4) {
                sec_add_path_tx_cfg
            } else {
                false
            };
            let cfg_ap_tx_v6 = if self.cfg.family == AddrFamily::Ipv6 {
                self.cfg.add_path_tx
            } else if self.cfg.secondary_family == Some(AddrFamily::Ipv6) {
                sec_add_path_tx_cfg
            } else {
                false
            };
            let add_path_rx_v4 = cfg_ap_rx_v4 && (v4_ap & ADD_PATH_TX) != 0;
            let add_path_rx_v6 = cfg_ap_rx_v6 && (v6_ap & ADD_PATH_TX) != 0;
            let add_path_tx_v4 = cfg_ap_tx_v4 && (v4_ap & ADD_PATH_RX) != 0;
            let add_path_tx_v6 = cfg_ap_tx_v6 && (v6_ap & ADD_PATH_RX) != 0;
            let add_path_rx = add_path_rx_v4 || add_path_rx_v6;
            let add_path_tx = add_path_tx_v4 || add_path_tx_v6;
            let negotiated_ext_nh = self.cfg.extended_next_hop
                && (self.cfg.family == AddrFamily::Ipv4
                    || self.cfg.secondary_family == Some(AddrFamily::Ipv4))
                && peer_open.supports_extended_next_hop(AFI_IPV4, self.safi(AFI_IPV4), AFI_IPV6);
            let extended_messages =
                self.cfg.extended_messages && peer_open.supports_extended_messages();
            let rx_opts = BgpCodecOpts::with_per_family(use_4byte_asn, add_path_rx_v4, add_path_rx_v6)
                .with_extended_messages(extended_messages);
            let tx_opts = BgpCodecOpts::with_per_family(use_4byte_asn, add_path_tx_v4, add_path_tx_v6)
                .with_extended_messages(extended_messages);
            let session = SessionParams {
                local_ip: local_sock_ip,
                router_id: ctx.router_id,
                peer_as: session_peer_as,
                opts: tx_opts,
                extended_next_hop: negotiated_ext_nh,
                long_lived_gr: peer_open.supports_long_lived_gr(),
                labels: Arc::clone(&out_labels),
                switch: ctx.label_switch.clone(),
                secure: match &self.cfg.bgpsec {
                    Some(b) if use_4byte_asn => b.agree(&peer_open, session_peer_as == self.cfg.local_as),
                    _ => SecureFamilies::default(),
                },
            };
            out_labels.start_session(self.cfg.graceful_restart != GracefulRestart::Off);
            let add_path_tx_for = |prefix: NetAddr| -> bool {
                match prefix {
                    NetAddr::V4(_) => add_path_tx_v4,
                    NetAddr::V6(_) | NetAddr::V6From(..) => add_path_tx_v6,
                }
            };
            let peer_gr_time = peer_open.graceful_restart_time();
            was_established = true;
            // RFC 8538: only a Hard Reset ends the session for good.
            let graceful_notify =
                self.cfg.graceful_notification && peer_open.supports_graceful_notification();
            let final_notify = |n: NotificationMessage| {
                BgpMessage::Notification(if graceful_notify { n.into_hard_reset() } else { n })
            };
            // RFC 9494 §4.2: after the restart time, the long-lived capability tells it.
            let fwd_preserved = |afi| {
                if llgr_active {
                    peer_open
                        .long_lived_gr(afi, self.safi(afi))
                        .is_some_and(|(_, fwd)| fwd)
                } else {
                    peer_open.graceful_restart_fwd_preserved(afi, self.safi(afi))
                }
            };
            let peer_gr_fwd_preserved = fwd_preserved(self.afi());
            let peer_sec_gr_fwd_preserved = sec_afi_negotiated.is_some_and(fwd_preserved);
            llgr_active = false;
            llgr_times.clear();
            if self.cfg.long_lived_gr != GracefulRestart::Off {
                for family in [Some(self.cfg.family), self.cfg.secondary_family]
                    .into_iter()
                    .flatten()
                {
                    let afi = match family {
                        AddrFamily::Ipv4 => AFI_IPV4,
                        AddrFamily::Ipv6 => AFI_IPV6,
                    };
                    if let Some((time, _)) = peer_open.long_lived_gr(afi, self.safi(afi)) {
                        llgr_times.push((family, time));
                    }
                }
            }
            let negotiated_hold = self.cfg.hold_time.min(peer_open.hold_time);
            let keepalive_enabled = negotiated_hold > 0;
            // RFC 9687: also stops with the hold timer.
            let send_hold = match self.cfg.send_hold_time {
                Some(secs) => u64::from(secs),
                None => u64::from(negotiated_hold).saturating_mul(2).max(480),
            };
            let send_hold = Some(Duration::from_secs(send_hold))
                .filter(|time| keepalive_enabled && !time.is_zero());
            let keepalive_secs = if keepalive_enabled {
                (negotiated_hold / 3).max(1)
            } else {
                3600
            };

            // --- Phase 2: Established ---
            fsm_state = BgpFsmState::Established;
            since = SystemTime::now();
            info!(
                protocol = %self.cfg.name,
                peer = %self.cfg.peer_addr,
                peer_as = session_peer_as,
                peer_id = %peer_bgp_id,
                hold_time = negotiated_hold,
                four_byte_asn = use_4byte_asn,
                add_path_rx,
                add_path_tx,
                primary_afi_negotiated,
                sec_afi_negotiated = ?sec_afi_negotiated,
                graceful_restart = peer_gr_time.is_some(),
                "BGP session Established"
            );

            // Track advertised `(OutKey -> tx_path_id)` over this TCP session so Withdraws are exact
            let mut advertised_to_peer: AdjRib<Option<RouteSourceId>, u32> = AdjRib::default();
            // REV-9: For non-Add-Path prefixes, track which best RouteEntry is currently advertised
            let mut advertised_best: HashMap<NetAddr, OutRoute> = HashMap::new();
            // REV-37: For Add-Path TX prefixes, O(1) per-prefix index of advertised `(subkey -> (pid, route))`
            // so coalesced dirty-prefix reconciliation never scans the full table.
            let mut advertised_add_path: HashMap<
                NetAddr,
                HashMap<Option<RouteSourceId>, (u32, OutRoute)>,
            > = HashMap::new();
            // REV-2: Cache OS connected subnets once per session and refresh only on interface events
            let mut connected_subnets: Option<Vec<NetAddr>> =
                if (session_is_ebgp && self.cfg.multihop.is_none()) || !self.default_igp.is_empty() {
                    fetch_up_interfaces(&ctx).await.map(subnets_of)
                } else {
                    None
                };
            let mut next_tx_path_id: u32 = 1;
            let mut alloc_tx_pid = |key: &OutKey, adv: &HashMap<OutKey, u32>| -> u32 {
                if !add_path_tx_for(key.0) {
                    return 0;
                }
                if let Some(&pid) = adv.get(key) {
                    return pid;
                }
                let pid = next_tx_path_id;
                next_tx_path_id = next_tx_path_id.wrapping_add(1).max(1);
                pid
            };
            // RFC 4724 §4.2 + P0-4 + BGP-10: on reconnect during Graceful Restart, verify the
            // restarting peer preserved forwarding state (`F=1`) per AFI/SAFI; cancel the short
            // restart timer and replace it with a generous EoR wait so routes mid-sync aren't swept.
            // Until when to wait for the End-of-RIB of each.
            let mut gr_pending_afis: HashMap<u16, tokio::time::Instant> = HashMap::new();
            // BGP-10: Stop the Restart Timer and switch to long EoR deferral timer (360s min)
            let eor_wait_secs = u64::from(self.cfg.gr_time).max(360);
            let eor_deadline = tokio::time::Instant::now() + Duration::from_secs(eor_wait_secs);
            let mut gr_refreshed: Option<HashSet<(NetAddr, u32)>> = if gr_deadline.is_some() {
                let sec = secondary_ch.as_ref();
                for (afi, family, preserved) in [
                    (Some(self.afi()), Some(self.cfg.family), peer_gr_fwd_preserved && primary_afi_negotiated),
                    (self.secondary_afi(), self.cfg.secondary_family, peer_sec_gr_fwd_preserved),
                ] {
                    let (Some(afi), Some(family)) = (afi, family) else {
                        continue;
                    };
                    if preserved {
                        // Long-lived stale routes keep the deadline that they have.
                        let until = llgr_until.get(&family).copied().unwrap_or(eor_deadline);
                        gr_pending_afis.insert(afi, until.min(eor_deadline));
                    } else {
                        self.end_restart(afi, &ctx, sec, &mut adj_rib_in, None, &mut llgr_until)
                            .await;
                    }
                }
                if gr_pending_afis.is_empty() {
                    warn!(
                        protocol = %self.cfg.name,
                        "reconnecting BGP peer did not preserve forwarding state (F=0 or no GR cap) -> flushed stale routes"
                    );
                    gr_deadline = None;
                    None
                } else {
                    gr_deadline = gr_pending_afis.values().min().copied();
                    Some(HashSet::new())
                }
            } else {
                None
            };

            // RFC 2439: suppressing iBGP routes can cause forwarding loops.
            let damper = session_is_ebgp.then_some(&*damper);
            if let Some(d) = damper {
                d.start_session(remote_sock_ip);
            }

            // REV-30: Publish true BGP session Up state (with real wire OPENs & TCP ports) for BMP
            let session_number = ctx.bgp_sessions.next_session();
            let counts = Arc::new(SessionCounts::default());
            let mut count_timer = tokio::time::interval(Duration::from_secs(2));
            count_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut tables = [None, None];
            for (family, table) in [
                (Some(self.cfg.family), Some(&self.cfg.table)),
                (self.cfg.secondary_family, self.cfg.secondary_table.as_ref()),
            ] {
                if let Some(family) = family {
                    tables[usize::from(family == AddrFamily::Ipv6)] = table.cloned();
                }
            }
            let mut monitor = Monitor::new(
                &ctx.bgp_sessions.watchers,
                &self.cfg.name,
                session_number,
                tables,
                (rx_opts, tx_opts),
            );
            ctx.bgp_sessions.report_up(BgpSessionInfo {
                proto_name: self.cfg.name.clone(),
                session: session_number,
                counts: Arc::clone(&counts),
                families: [primary_afi_negotiated.then_some(self.cfg.family)]
                    .into_iter()
                    .chain([sec_afi_negotiated.and(self.cfg.secondary_family)])
                    .flatten()
                    .collect(),
                labels: self.cfg.labels.clone(),
                local_addr: local_sock_ip,
                local_port: local_sock_port,
                peer_addr: remote_sock_ip,
                peer_port: remote_sock_port,
                local_as: self.session_as(),
                peer_as: session_peer_as,
                peer_bgp_id,
                sent_open: sent_open_bytes,
                recv_open: recv_open_bytes,
            });
            let mut down_reason: u8 = 4; // RFC 7854 §4.9: 4 = remote closed without notification
            let mut down_notify_pdu: Option<Vec<u8>> = None;

            // REV-26 / REV-33 / REV-35 / REV-37: Bounded non-blocking TX queue drained concurrently
            // with RX inside Established `select!`. Initial sync, Route-Refresh, AND live route
            // changes all coalesce per prefix (`dirty_prefixes`) and stream incrementally in bounded
            // chunks whenever `tx_queue.queued_bytes() < TX_STREAM_LOW_WATERMARK`, so slow peers
            // never trigger Cease/Out of Resources on large live bursts while memory stays bounded.
            let mut tx_queue = BgpTxQueue {
                copies: monitor.watches(true).then(Vec::new),
                ..BgpTxQueue::default()
            };
            let mut pending_rr_afis: VecDeque<u16> = VecDeque::new();
            let mut dirty_prefixes: VecDeque<NetAddr> = VecDeque::new();
            let mut dirty_prefix_set: HashSet<NetAddr> = HashSet::new();
            let mut writer_idle: Option<OwnedWriteHalf> = Some(writer);
            let mut writing: Option<WriteFuture> = None;

            // RFC 5291 §6: a peer that is going to send a filter gets no routes before it does.
            let mut orfs: HashMap<u16, PrefixOrf> = HashMap::new();
            for (afi, cfg) in self.orf_configs() {
                let peer = peer_open.prefix_orf_flags(afi, self.safi(afi));
                if cfg.receive && peer & ORF_SEND != 0 {
                    orfs.insert(afi, PrefixOrf::default());
                }
                if peer & ORF_RECEIVE != 0 && !cfg.send.is_empty() {
                    for msg in orf::request(afi, &cfg.send) {
                        let _ = enqueue_bgp_msg(&mut tx_queue, &msg, tx_opts, false);
                    }
                }
            }
            // The families that nothing is sent for yet
            let mut orf_awaited: HashSet<u16> = orfs.keys().copied().collect();
            let mut recovering = ctx.restart.is_recovering();
            let mut eor_awaited: HashSet<(u16, u8)> = HashSet::new();
            if recovering {
                let families = [primary_afi_negotiated.then(|| self.afi()), sec_afi_negotiated];
                let families = families.into_iter().flatten();
                orf_awaited.extend(families.clone());
                if peer_open.sends_end_of_rib() == Some(false) {
                    eor_awaited.extend(families.map(|afi| (afi, self.safi(afi))));
                    let others = self.other_families(false, true).map(|(afi, safi, _)| (afi, safi));
                    eor_awaited.extend(others.filter(|&(afi, safi)| {
                        open_supports_family(&peer_open, afi, safi)
                    }));
                } else {
                    restart_hold = None;
                }
            }

            let mut link_state = (self.cfg.link_state
                && open_supports_family(&peer_open, AFI_LINK_STATE, SAFI_LINK_STATE))
            .then(|| self.link_state_session(&ctx, local_sock_ip, session_peer_as, use_4byte_asn));

            // RFC 4724 §4.2, and RFC 9494 §4.2 after the restart time
            let is_good = |afi, safi, stay: Stay| match stay.is_long_lived {
                true => peer_open.long_lived_gr(afi, safi).is_some_and(|(_, fwd)| fwd),
                false => peer_open.graceful_restart_fwd_preserved(afi, safi),
            };
            let mut flows = self.flow_session(&ctx, &peer_open).await;
            if let (Some(flows), Some(kept)) = (&mut flows, kept_rules.take()) {
                let afi = |v6| if v6 { AFI_IPV6 } else { AFI_IPV4 };
                let is_good = |v6, stay| is_good(afi(v6), SAFI_FLOW_SPEC, stay);
                flows.resume(kept, is_good, eor_deadline);
            }
            if let Some(flows) = &mut flows {
                flows.compare(|route| self.flow_attributes(route, &session));
            }
            let mut overlay = self.overlay_session(&ctx, &peer_open);
            if let (Some(overlay), Some(kept)) = (&mut overlay, kept_routes.take()) {
                let is_good = |family: OverlayFamily, stay| {
                    let (afi, safi) = family.afi_safi();
                    is_good(afi, safi, stay)
                };
                overlay.resume(kept, is_good, eor_deadline);
            }
            if let Some(overlay) = &mut overlay {
                self.compare_overlay(overlay, &session);
            }

            // Before the first announcement: ROAs may have changed while there was no session.
            let mut last_roa_gen = ctx.roa_table.generation();
            let mut last_key_gen = ctx.router_keys.generation();
            self.revalidate(&ctx.roa_table, &mut adj_rib_out);

            // REV-35: Prepare streaming initial Adj-RIB-Out dump without encoding upfront
            let initial_prefixes: Vec<NetAddr> = adj_rib_out
                .keys()
                .copied()
                .filter(|prefix| {
                    is_afi_negotiated(*prefix) && !orf_awaited.contains(&afi_of(*prefix))
                })
                .collect();
            let mut initial_markers = Vec::new();
            if primary_afi_negotiated && !orf_awaited.contains(&self.afi()) {
                initial_markers.push(BgpMessage::Update(self.build_end_of_rib_for(self.afi())));
            }
            if let Some(sa) = sec_afi_negotiated
                && !orf_awaited.contains(&sa)
            {
                initial_markers.push(BgpMessage::Update(self.build_end_of_rib_for(sa)));
            }
            let mut active_dump: Option<PendingDump> =
                if !initial_prefixes.is_empty() || !initial_markers.is_empty() {
                    Some(PendingDump {
                        remaining_prefixes: initial_prefixes,
                        trailing_markers: initial_markers,
                        is_refresh: false,
                    })
                } else {
                    None
                };

            let mut ka_interval =
                tokio::time::interval(Duration::from_secs(u64::from(keepalive_secs)));
            ka_interval.tick().await;
            let mut rpki_poll = tokio::time::interval(Duration::from_secs(2));
            rpki_poll.tick().await;
            let mut key_poll = tokio::time::interval(Duration::from_secs(2));
            key_poll.tick().await;

            let hold_duration = if negotiated_hold == 0 {
                Duration::from_secs(86400 * 365)
            } else {
                Duration::from_secs(u64::from(negotiated_hold))
            };
            let hold_sleep = tokio::time::sleep(hold_duration);
            tokio::pin!(hold_sleep);

            let mut nhu_debounce: Option<tokio::time::Instant> = None;
            let mut clean_shutdown = false;
            // In-flight read, kept across iterations so partially read messages are not lost.
            let reading = read_owned(reader, rx_opts);
            tokio::pin!(reading);

            let mut import_limit = false;

            loop {
                if ctx.restart.is_leaving() {
                    if self.cfg.graceful_restart == GracefulRestart::On
                        && peer_open.sends_end_of_rib().is_some()
                    {
                        // Without a NOTIFICATION, the neighbor keeps the routes for a while.
                        ctx.bgp_sessions.report_down(&self.cfg.name, 2, None);
                    } else {
                        let msg = final_notify(NotificationMessage {
                            code: NOTIFY_CEASE,
                            subcode: CEASE_ADMIN_SHUTDOWN,
                            data: Vec::new(),
                        });
                        let pdu = crate::packet::encode_message_opts(&msg, tx_opts).ok();
                        send_shutdown_notify(&mut writer_idle, &mut writing, &msg, tx_opts).await;
                        ctx.bgp_sessions.report_down(&self.cfg.name, 1, pdu);
                    }
                    break 'outer;
                }
                let import = if std::mem::take(&mut import_limit) {
                    let limits = [self.cfg.import_limit, self.cfg.secondary_import_limit];
                    let fatal = limits.into_iter().flatten().find(|l| l.action.is_fatal());
                    fatal.map(|l| ("over the import limit".to_string(), l.action))
                } else {
                    None
                };
                if let Some((why, action)) =
                    import.or_else(|| self.fatal_limit(&adj_rib_in, &exported))
                {
                    if since.elapsed().is_ok_and(|age| age > MAX_LIMIT_WAIT) {
                        limit_wait = LIMIT_WAIT;
                    }
                    let until = (action == LimitAction::Restart)
                        .then(|| tokio::time::Instant::now() + limit_wait);
                    limit_wait = (limit_wait * 2).min(MAX_LIMIT_WAIT);
                    let next = Hold { until, why };
                    warn!(protocol = %self.cfg.name, reason = next.describe(), "ending the BGP session");
                    hold = Some(next);
                    let msg = final_notify(NotificationMessage {
                        code: NOTIFY_CEASE,
                        subcode: CEASE_MAX_PREFIXES,
                        data: Vec::new(),
                    });
                    down_reason = 1;
                    down_notify_pdu = crate::packet::encode_message_opts(&msg, tx_opts).ok();
                    send_shutdown_notify(&mut writer_idle, &mut writing, &msg, tx_opts).await;
                    clean_shutdown = true;
                    break;
                }
                let mut tx_overflow = false;
                // REV-33 / REV-35 / REV-37: Start the next coalesced Route-Refresh dump ONLY once
                // any active dump, dirty live delta queue, and queued TX bytes have drained.
                if !recovering
                    && active_dump.is_none()
                    && dirty_prefixes.is_empty()
                    && writing.is_none()
                    && tx_queue.is_empty()
                    && let Some(rr_afi) = pending_rr_afis.pop_front()
                {
                    let target_family = if rr_afi == AFI_IPV4 {
                        AddrFamily::Ipv4
                    } else {
                        AddrFamily::Ipv6
                    };
                    // The first dump of a family that waited for the peer's filter.
                    let is_initial = orf_awaited.remove(&rr_afi);
                    let enhanced = peer_enhanced_rr && !is_initial;
                    if enhanced
                        && enqueue_bgp_msg(
                            &mut tx_queue,
                            &BgpMessage::RouteRefresh {
                                afi: rr_afi,
                                subtype: RR_SUBTYPE_BORR,
                                safi: self.safi(rr_afi),
                            },
                            tx_opts,
                            false,
                        )
                        .is_err()
                    {
                        tx_overflow = true;
                    } else {
                        let rr_prefixes: Vec<NetAddr> = adj_rib_out
                            .keys()
                            .copied()
                            .filter(|prefix| prefix.family() == target_family)
                            .collect();
                        let end_marker = if enhanced {
                            BgpMessage::RouteRefresh {
                                afi: rr_afi,
                                subtype: RR_SUBTYPE_EORR,
                                safi: self.safi(rr_afi),
                            }
                        } else {
                            BgpMessage::Update(self.build_end_of_rib_for(rr_afi))
                        };
                        active_dump = Some(PendingDump {
                            remaining_prefixes: rr_prefixes,
                            trailing_markers: vec![end_marker],
                            is_refresh: !is_initial,
                        });
                        // The dump leaves out what a new filter rejects, so withdraw it.
                        for (prefix, _) in advertised_to_peer.keys() {
                            if prefix.family() == target_family
                                && !orf_permits(&orfs, *prefix)
                                && dirty_prefix_set.insert(*prefix)
                            {
                                dirty_prefixes.push_back(*prefix);
                            }
                        }
                    }
                }

                // REV-35 / REV-37: Incrementally stream chunks from `active_dump` (initial sync /
                // Route-Refresh) and then coalesced `dirty_prefixes` (live route changes) whenever
                // queued TX bytes are below `TX_STREAM_LOW_WATERMARK`.
                while !tx_overflow && tx_queue.queued_bytes() < TX_STREAM_LOW_WATERMARK {
                    if let Some(dump) = active_dump.as_mut() {
                        if dump.remaining_prefixes.is_empty() {
                            let markers = std::mem::take(&mut dump.trailing_markers);
                            if !dump.is_refresh {
                                out_labels.drop_stale();
                            }
                            active_dump = None;
                            for marker in markers {
                                if enqueue_bgp_msg(&mut tx_queue, &marker, tx_opts, false).is_err()
                                {
                                    tx_overflow = true;
                                    break;
                                }
                            }
                            continue;
                        }
                        let take_n = dump.remaining_prefixes.len().min(TX_STREAM_CHUNK_ROUTES);
                        let split_at = dump.remaining_prefixes.len() - take_n;
                        let chunk_prefixes = dump.remaining_prefixes.split_off(split_at);
                        let is_refresh = dump.is_refresh;
                        let mut chunk_updates = Vec::new();
                        let mut chunk_keys: Vec<(OutKey, u32, OutRoute, bool)> = Vec::new();
                        for prefix in chunk_prefixes {
                            let Some(paths) = adj_rib_out.get(&prefix) else {
                                continue;
                            };
                            if !orf_permits(&orfs, prefix) {
                                continue;
                            }
                            if add_path_tx_for(prefix) {
                                for (sk, route) in paths {
                                    if !is_refresh
                                        && advertised_add_path
                                            .get(&prefix)
                                            .and_then(|m| m.get(sk))
                                            .is_some_and(|(_, prev)| prev.same_as(route))
                                    {
                                        continue;
                                    }
                                    let key = (prefix, sk.clone());
                                    let pid = alloc_tx_pid(&key, &advertised_to_peer);
                                    if let Some(upd) = self.build_announce_update(
                                        route,
                                        pid,
                                        &session,
                                    ) {
                                        chunk_updates.push(upd);
                                        chunk_keys.push((key, pid, route.clone(), true));
                                    }
                                }
                            } else if let Some(best) = best_route_in_map(paths) {
                                if !is_refresh
                                    && advertised_best.get(&prefix).is_some_and(|prev| prev.same_as(&best))
                                {
                                    continue;
                                }
                                let key = (prefix, None);
                                if let Some(upd) = self.build_announce_update(
                                    &best,
                                    0,
                                    &session,
                                ) {
                                    chunk_updates.push(upd);
                                    chunk_keys.push((key, 0, best, false));
                                }
                            }
                        }
                        let mut oversized_skips: HashSet<(NetAddr, u32)> = HashSet::new();
                        for upd in pack_announce_updates(chunk_updates, tx_opts) {
                            match enqueue_bgp_msg(
                                &mut tx_queue,
                                &BgpMessage::Update(upd.clone()),
                                tx_opts,
                                false,
                            ) {
                                Ok(true) => {}
                                Ok(false) => collect_update_nlris(&upd, &mut oversized_skips),
                                Err(_) => {
                                    tx_overflow = true;
                                    break;
                                }
                            }
                        }
                        if tx_overflow {
                            break;
                        }
                        for (key, pid, route, is_ap) in chunk_keys {
                            if oversized_skips.contains(&(key.0, pid)) {
                                continue;
                            }
                            if is_ap {
                                advertised_add_path
                                    .entry(key.0)
                                    .or_default()
                                    .insert(key.1.clone(), (pid, route));
                            } else {
                                advertised_best.insert(key.0, route);
                            }
                            advertised_to_peer.insert(key, pid);
                        }
                    } else {
                        // REV-40: Non-blockingly top up `dirty_prefixes` from any already-ready RIB
                        // events before packing so bursts of withdrawals/announcements pack into
                        // full 4096-byte BGP UPDATE PDUs even when `tx_queue` is below watermark.
                        if dirty_prefixes.len() < TX_STREAM_WITHDRAW_CHUNK {
                            let mut ready_evs = Vec::new();
                            let want = TX_STREAM_WITHDRAW_CHUNK - dirty_prefixes.len();
                            ctx.channel.try_recv_batch(want, &mut ready_evs);
                            for ev in ready_evs.drain(..) {
                                if let RouteEvent::RouteChanged { prefix, new, old } = ev {
                                    self.update_adj_rib_out(
                                        &ctx.roa_table,
                                        (&mut adj_rib_out, &mut exported),
                                        prefix,
                                        new,
                                        old.as_ref(),
                                        self.cfg.add_path_tx,
                                    );
                                    if dirty_prefix_set.insert(prefix) {
                                        dirty_prefixes.push_back(prefix);
                                    }
                                }
                            }
                            if let Some(ref mut sec) = secondary_ch
                                && dirty_prefixes.len() < TX_STREAM_WITHDRAW_CHUNK
                            {
                                let want_sec = TX_STREAM_WITHDRAW_CHUNK - dirty_prefixes.len();
                                sec.try_recv_batch(want_sec, &mut ready_evs);
                                for ev in ready_evs.drain(..) {
                                    if let RouteEvent::RouteChanged { prefix, new, old } = ev {
                                        self.update_adj_rib_out(
                                            &ctx.roa_table,
                                            (&mut adj_rib_out, &mut exported),
                                            prefix,
                                            new,
                                            old.as_ref(),
                                            sec_add_path_tx_cfg,
                                        );
                                        if dirty_prefix_set.insert(prefix) {
                                            dirty_prefixes.push_back(prefix);
                                        }
                                    }
                                }
                            }
                        }
                        if dirty_prefixes.is_empty() {
                            break;
                        }
                        // REV-37 / REV-40: Reconcile coalesced live route changes against `adj_rib_out`
                        // in bounded chunks (up to 512 announces or 4096 withdrawals) so slow peers
                        // never blow `MAX_TX_QUEUE_BYTES` and mass withdrawals pack to 4096B PDUs.
                        let mut chunk_withdraws: Vec<UpdateMessage> = Vec::new();
                        let mut chunk_announces: Vec<UpdateMessage> = Vec::new();
                        let mut chunk_keys: Vec<(OutKey, u32, OutRoute, bool)> = Vec::new();
                        while chunk_announces.len() < TX_STREAM_CHUNK_ROUTES
                            && chunk_withdraws.len() < TX_STREAM_WITHDRAW_CHUNK
                        {
                            let Some(prefix) = dirty_prefixes.pop_front() else {
                                break;
                            };
                            dirty_prefix_set.remove(&prefix);
                            let afi_ok = is_afi_negotiated(prefix)
                                && !orf_awaited.contains(&afi_of(prefix))
                                && orf_permits(&orfs, prefix);
                            if add_path_tx_for(prefix) {
                                // 1. Withdraw any previously advertised subkey no longer present
                                //    (or whose AFI is not negotiated)
                                let removed_sks: Vec<(Option<RouteSourceId>, u32)> =
                                    if let Some(adv_map) = advertised_add_path.get(&prefix) {
                                        let cur_paths = adj_rib_out.get(&prefix);
                                        adv_map
                                            .iter()
                                            .filter(|(sk, _)| {
                                                !afi_ok
                                                    || cur_paths
                                                        .is_none_or(|cp| !cp.contains_key(*sk))
                                            })
                                            .map(|(sk, &(pid, _))| (sk.clone(), pid))
                                            .collect()
                                    } else {
                                        Vec::new()
                                    };
                                for (sk, old_pid) in removed_sks {
                                    if let Some(adv_map) = advertised_add_path.get_mut(&prefix) {
                                        adv_map.remove(&sk);
                                        if adv_map.is_empty() {
                                            advertised_add_path.remove(&prefix);
                                        }
                                    }
                                    advertised_to_peer.remove(&(prefix, sk));
                                    chunk_withdraws
                                        .push(self.build_withdraw_update(prefix, old_pid, &session));
                                }
                                // 2. Announce new/changed subkeys (or withdraw if unexportable)
                                if afi_ok
                                    && let Some(paths) = adj_rib_out.get(&prefix)
                                {
                                    for (sk, route) in paths {
                                        let unchanged = advertised_add_path
                                            .get(&prefix)
                                            .and_then(|m| m.get(sk))
                                            .is_some_and(|(_, prev)| prev.same_as(route));
                                        if unchanged {
                                            continue;
                                        }
                                        let key = (prefix, sk.clone());
                                        let pid = alloc_tx_pid(&key, &advertised_to_peer);
                                        match self.build_announce_update(
                                            route,
                                            pid,
                                            &session,
                                        ) {
                                            Some(upd) => {
                                                chunk_announces.push(upd);
                                                chunk_keys.push((key, pid, route.clone(), true));
                                            }
                                            None => {
                                                if let Some(adv_map) =
                                                    advertised_add_path.get_mut(&prefix)
                                                {
                                                    adv_map.remove(sk);
                                                    if adv_map.is_empty() {
                                                        advertised_add_path.remove(&prefix);
                                                    }
                                                }
                                                if let Some(old_pid) =
                                                    advertised_to_peer.remove(&key)
                                                {
                                                    chunk_withdraws.push(
                                                        self.build_withdraw_update(prefix, old_pid, &session),
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                            } else {
                                // REV-9: Non-Add-Path single best-path reconciliation
                                let key = (prefix, None);
                                let new_best = adj_rib_out.get(&prefix).and_then(best_route_in_map);
                                match new_best {
                                    Some(best) => {
                                        let unchanged = afi_ok
                                            && advertised_best.get(&prefix).is_some_and(|prev| prev.same_as(&best));
                                        if !unchanged {
                                            let upd = if afi_ok {
                                                self.build_announce_update(
                                                    &best,
                                                    0,
                                                    &session,
                                                )
                                            } else {
                                                None
                                            };
                                            match upd {
                                                Some(upd) => {
                                                    chunk_announces.push(upd);
                                                    chunk_keys.push((key, 0, best, false));
                                                }
                                                None => {
                                                    advertised_best.remove(&prefix);
                                                    if advertised_to_peer.remove(&key).is_some() {
                                                        chunk_withdraws.push(
                                                            self.build_withdraw_update(prefix, 0, &session),
                                                        );
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    None => {
                                        advertised_best.remove(&prefix);
                                        if advertised_to_peer.remove(&key).is_some() {
                                            chunk_withdraws.push(
                                                self.build_withdraw_update(prefix, 0, &session),
                                            );
                                        }
                                    }
                                }
                            }
                        }

                        // REV-38: Pack withdrawals up to 4096-byte BGP UPDATE PDUs before enqueuing
                        for wd in pack_withdraw_updates(chunk_withdraws, tx_opts) {
                            if enqueue_bgp_msg(&mut tx_queue, &BgpMessage::Update(wd), tx_opts, false)
                                .is_err()
                            {
                                tx_overflow = true;
                                break;
                            }
                        }
                        if tx_overflow {
                            break;
                        }
                        let mut oversized_skips: HashSet<(NetAddr, u32)> = HashSet::new();
                        for upd in pack_announce_updates(chunk_announces, tx_opts) {
                            match enqueue_bgp_msg(
                                &mut tx_queue,
                                &BgpMessage::Update(upd.clone()),
                                tx_opts,
                                false,
                            ) {
                                Ok(true) => {}
                                Ok(false) => collect_update_nlris(&upd, &mut oversized_skips),
                                Err(_) => {
                                    tx_overflow = true;
                                    break;
                                }
                            }
                        }
                        if tx_overflow {
                            break;
                        }
                        for (key, pid, route, is_ap) in chunk_keys {
                            if oversized_skips.contains(&(key.0, pid)) {
                                // P0-3: Oversized (> 4096B) announce skipped -> withdraw any
                                // previously advertised copy without tearing down the session
                                if is_ap {
                                    if let Some(adv_map) = advertised_add_path.get_mut(&key.0) {
                                        adv_map.remove(&key.1);
                                        if adv_map.is_empty() {
                                            advertised_add_path.remove(&key.0);
                                        }
                                    }
                                    if let Some(old_pid) = advertised_to_peer.remove(&key) {
                                        let wd =
                                            self.build_withdraw_update(key.0, old_pid, &session);
                                        if enqueue_bgp_msg(
                                            &mut tx_queue,
                                            &BgpMessage::Update(wd),
                                            tx_opts,
                                            false,
                                        )
                                        .is_err()
                                        {
                                            tx_overflow = true;
                                            break;
                                        }
                                    }
                                } else {
                                    advertised_best.remove(&key.0);
                                    if advertised_to_peer.remove(&key).is_some() {
                                        let wd = self.build_withdraw_update(key.0, 0, &session);
                                        if enqueue_bgp_msg(
                                            &mut tx_queue,
                                            &BgpMessage::Update(wd),
                                            tx_opts,
                                            false,
                                        )
                                        .is_err()
                                        {
                                            tx_overflow = true;
                                            break;
                                        }
                                    }
                                }
                                continue;
                            }
                            if is_ap {
                                advertised_add_path
                                    .entry(key.0)
                                    .or_default()
                                    .insert(key.1.clone(), (pid, route));
                            } else {
                                advertised_best.insert(key.0, route);
                            }
                            advertised_to_peer.insert(key, pid);
                        }
                    }
                }
                if tx_overflow {
                    warn!(
                        protocol = %self.cfg.name,
                        "REV-35: BGP TX queue exceeded limit -> sending NOTIFICATION Cease/Out of Resources (6, 8)"
                    );
                    let msg = BgpMessage::Notification(NotificationMessage {
                        code: 6,
                        subcode: 8, // RFC 4486: Cease / Out of Resources
                        data: Vec::new(),
                    });
                    down_reason = 1;
                    down_notify_pdu = crate::packet::encode_message_opts(&msg, tx_opts).ok();
                    send_shutdown_notify(&mut writer_idle, &mut writing, &msg, tx_opts).await;
                    clean_shutdown = !graceful_notify;
                    break;
                }
                while tx_queue.queued_bytes() < TX_STREAM_LOW_WATERMARK
                    && let Some(msg) = {
                        let link_state = link_state.as_mut().and_then(|ls| ls.next_message());
                        let flows = link_state.or_else(|| flows.as_mut()?.next_message());
                        flows.or_else(|| overlay.as_mut()?.next_message())
                    }
                {
                    let _ = enqueue_bgp_msg(&mut tx_queue, &msg, tx_opts, false);
                }
                if let Some(copies) = &mut tx_queue.copies {
                    monitor.tell_all(true, std::mem::take(copies));
                }
                monitor.update_backlog(
                    || adj_rib_in.keys().copied().collect(),
                    || {
                        let singles = advertised_best.keys();
                        singles.chain(advertised_add_path.keys()).copied().collect()
                    },
                );
                tx_queue.copies = monitor.watches(true).then(Vec::new);
                match monitor.backlog() {
                    Some(Backlog::Received(index, paths)) => {
                        for path in paths {
                            if let Some(imp) = adj_rib_in.get(&path) {
                                let is_v6 = path.0.family() == AddrFamily::Ipv6;
                                let afi = if is_v6 { AFI_IPV6 } else { AFI_IPV4 };
                                let id = rx_opts.add_path_for(afi).then_some(path.1);
                                let route = Some(&imp.base_entry);
                                let update =
                                    record::update_for(ctx.router_id, path.0, id, route);
                                monitor.tell(index, false, update);
                            }
                        }
                    }
                    Some(Backlog::Sent(index, prefixes)) => {
                        for prefix in prefixes {
                            let single = advertised_best.get(&prefix).map(|route| (0, route));
                            let several = advertised_add_path.get(&prefix);
                            let several = several.into_iter().flat_map(HashMap::values);
                            for (id, route) in single.into_iter().chain(several.map(|(i, r)| (*i, r)))
                            {
                                if let Some(update) = self.build_announce_update(route, id, &session) {
                                    monitor.tell(index, true, update);
                                }
                            }
                        }
                    }
                    None => {}
                }
                // REV-26: Arm concurrent TCP write of up to 64 KiB batched BGP frames whenever idle
                if writing.is_none()
                    && let Some(batch) = tx_queue.pop_batch(65_536)
                    && let Some(w) = writer_idle.take()
                {
                    writing = Some(Box::pin(write_bytes_owned(w, batch, send_hold)));
                }
                let igp_fut = async {
                    match igp_changes.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => {
                            std::future::pending::<
                                Result<TableChangeEvent, broadcast::error::RecvError>,
                            >()
                            .await
                        }
                    }
                };
                let sec_igp_fut = async {
                    match sec_igp_changes.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => {
                            std::future::pending::<
                                Result<TableChangeEvent, broadcast::error::RecvError>,
                            >()
                            .await
                        }
                    }
                };
                let iface_fut = async {
                    match iface_events.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                };
                let nhu_timer_fut = async {
                    match nhu_debounce {
                        Some(dl) => tokio::time::sleep_until(dl).await,
                        None => std::future::pending::<()>().await,
                    }
                };
                let link_state_fut = async {
                    match link_state.as_mut() {
                        Some(ls) => ls.changed().await,
                        None => std::future::pending::<()>().await,
                    }
                };
                let flow_fut = async {
                    match flows.as_mut() {
                        Some(flows) => flows.event().await,
                        None => std::future::pending().await,
                    }
                };
                let overlay_fut = async {
                    match overlay.as_mut() {
                        Some(overlay) => overlay.event().await,
                        None => std::future::pending().await,
                    }
                };
                let damping_fut = async {
                    match damper {
                        Some(d) => d.changed().await,
                        None => std::future::pending::<()>().await,
                    }
                };
                let sec_ev_fut = async {
                    match secondary_ch.as_mut() {
                        Some(ch) => ch.recv_event().await,
                        None => std::future::pending::<Option<RouteEvent>>().await,
                    }
                };
                let gr_timer_fut = async {
                    match gr_deadline {
                        Some(dl) => tokio::time::sleep_until(dl).await,
                        None => std::future::pending::<()>().await,
                    }
                };
                // RFC 4271 §6.8 + BGP-10: monitor passive listener during Established
                let collision_accept_fut = async {
                    if let Some(ref mut sub) = listener {
                        sub.accept().await
                    } else {
                        std::future::pending::<Option<TcpStream>>().await
                    }
                };

                // REV-3: Do NOT use `biased;` here — fair polling prevents high-rate RX traffic from
                // starving KEEPALIVE TX, route export, and RPC commands! Hold-timer expiry below
                // checks `&mut reading` non-blockingly before tearing down the session (BGP-23).
                let mut incoming_msg: Option<Result<BgpMessage, BgpCodecError>> = None;
                let mut pending_route_change: Option<(
                    NetAddr,
                    Option<RouteEntry>,
                    Option<RouteEntry>,
                    bool,
                )> = None;
                tokio::select! {
                    () = ctx.restart.recovered(), if recovering => {
                        recovering = false;
                        restart_hold = None;
                        if let Some(flows) = &mut flows {
                            flows.recovered();
                        }
                        if let Some(overlay) = &mut overlay {
                            overlay.recovered();
                        }
                        for &afi in &orf_awaited {
                            // Some still wait for the neighbor's filter.
                            if !orfs.contains_key(&afi) {
                                pending_rr_afis.push_back(afi);
                            }
                        }
                    }
                    _ = ctx.cancel.cancelled() => {
                        if ctx.restart.is_leaving() {
                            continue;
                        }
                        let msg = final_notify(NotificationMessage {
                            code: 6,
                            subcode: 2,
                            data: Vec::new(),
                        });
                        down_reason = 1;
                        down_notify_pdu = crate::packet::encode_message_opts(&msg, tx_opts).ok();
                        send_shutdown_notify(&mut writer_idle, &mut writing, &msg, tx_opts).await;
                        ctx.bgp_sessions.report_down(&self.cfg.name, down_reason, down_notify_pdu.take());
                        self.flush_adj_rib_in(&ctx, secondary_ch.as_ref(), &mut adj_rib_in).await;
                        break 'outer;
                    }
                    (w, write_res) = poll_writing(&mut writing) => {
                        writer_idle = Some(w);
                        if let Err(err) = write_res {
                            if err.kind() == std::io::ErrorKind::TimedOut {
                                // The neighbor would not get to see the message, but others can.
                                warn!(protocol = %self.cfg.name, "Send Hold Timer Expired: the neighbor does not take any messages");
                                let msg = BgpMessage::Notification(NotificationMessage {
                                    code: 8,
                                    subcode: 0,
                                    data: Vec::new(),
                                });
                                down_reason = 1;
                                down_notify_pdu =
                                    crate::packet::encode_message_opts(&msg, tx_opts).ok();
                                clean_shutdown = !graceful_notify;
                                break;
                            }
                            warn!(protocol = %self.cfg.name, error = %err, "REV-26: BGP TCP write failed -> disconnecting to reconnect");
                            break;
                        }
                    }
                    (reader, msg) = &mut reading => {
                        reading.set(read_owned(reader, rx_opts));
                        incoming_msg = Some(msg);
                    }
                    () = link_state_fut => {}
                    () = monitor.ready() => {}
                    _ = count_timer.tick() => {
                        for family in [AddrFamily::Ipv4, AddrFamily::Ipv6] {
                            counts.set(family, FamilyCounts {
                                received: adj_rib_in.count(family) as u64,
                                suppressed: damper.map_or(0, |d| d.suppressed(family)) as u64,
                                sent: advertised_to_peer.count(family) as u64,
                            });
                        }
                    }
                    event = flow_fut => if let Some(flows) = &mut flows {
                        match event {
                            FlowEvent::Changed => {
                                flows.compare(|route| self.flow_attributes(route, &session));
                            }
                            FlowEvent::Doubtful => flows.check_again().await,
                        }
                    },
                    () = overlay_fut => if let Some(overlay) = &mut overlay {
                        self.compare_overlay(overlay, &session);
                    },
                    colliding = collision_accept_fut => {
                        if let Some(mut dup_stream) = colliding {
                            if self.cfg.graceful_restart != GracefulRestart::Off && peer_gr_time.is_some() {
                                // BGP-10: Peer reconnected while old TCP socket is still Established -> treat as Graceful Restart!
                                info!(protocol = %self.cfg.name, "inbound BGP reconnect while Established with GR -> transitioning to Graceful Restart");
                                pending_gr_stream = Some(dup_stream);
                                clean_shutdown = false;
                                break;
                            }
                            debug!(protocol = %self.cfg.name, "RFC 4271 §6.8: rejecting colliding inbound BGP connection while Established");
                            let _ = write_bgp_checked(
                                &mut dup_stream,
                                &BgpMessage::Notification(NotificationMessage {
                                    code: 6,
                                    subcode: 7, // Connection Collision Resolution
                                    data: Vec::new(),
                                }),
                                tx_opts,
                            ).await;
                        }
                    }
                    _ = gr_timer_fut => {
                        warn!(protocol = %self.cfg.name, "Graceful Restart timer expired during Established; sweeping unrefreshed stale routes");
                        let now = tokio::time::Instant::now();
                        let expired = gr_pending_afis.extract_if(|_, until| *until <= now);
                        for (afi, _) in expired.collect::<Vec<_>>() {
                            self.end_restart(afi, &ctx, secondary_ch.as_ref(), &mut adj_rib_in, gr_refreshed.as_ref(), &mut llgr_until)
                                .await;
                        }
                        gr_deadline = gr_pending_afis.values().min().copied();
                        if gr_deadline.is_none() {
                            gr_refreshed = None;
                        }
                    }
                    _ = &mut hold_sleep, if keepalive_enabled => {
                        // REV-3 / BGP-23: Before declaring hold timeout, check non-blockingly if a
                        // BGP message is already buffered in the socket and process it instead.
                        let ready = tokio::select! {
                            biased;
                            res = &mut reading => Some(res),
                            _ = std::future::ready(()) => None,
                        };
                        if let Some((reader, msg)) = ready {
                            reading.set(read_owned(reader, rx_opts));
                            incoming_msg = Some(msg);
                        } else {
                            warn!(protocol = %self.cfg.name, "BGP hold timer expired");
                            let msg = BgpMessage::Notification(NotificationMessage {
                                code: 4,
                                subcode: 0,
                                data: Vec::new(),
                            });
                            down_reason = 1;
                            down_notify_pdu = crate::packet::encode_message_opts(&msg, tx_opts).ok();
                            send_shutdown_notify(&mut writer_idle, &mut writing, &msg, tx_opts).await;
                            // BGP-10: Hold timer expiry triggers clean teardown (do not enter GR stale)
                            clean_shutdown = !graceful_notify;
                            break;
                        }
                    }
                    _ = ka_interval.tick(), if keepalive_enabled => {
                        // REV-26: Priority-prepend KEEPALIVE ahead of queued bulk UPDATEs
                        if enqueue_bgp_msg(&mut tx_queue, &BgpMessage::Keepalive, tx_opts, true).is_err() {
                            break;
                        }
                    }
                    iface_ev = iface_fut => {
                        // BGP-16 / REV-2: Refresh cached connected subnets on OS interface events and
                        // tear down direct eBGP immediately when the peering interface goes down.
                        if iface_ev.is_some() {
                            let up = fetch_up_interfaces(&ctx).await;
                            let direct = session_peer_as != self.cfg.local_as && self.cfg.multihop.is_none();
                            let peer_reachable = !direct
                                || self.cfg.peer_addr.is_loopback()
                                || up.as_ref().is_none_or(|up| self.is_peer_link_up(up));
                            connected_subnets = up.map(subnets_of);
                            if !peer_reachable {
                                warn!(protocol = %self.cfg.name, peer = %self.cfg.peer_addr, "BGP-16: peering interface went down -> tearing down direct eBGP session immediately");
                                clean_shutdown = true;
                                break;
                            }
                            if !self.default_igp.is_empty() && nhu_debounce.is_none() {
                                nhu_debounce = Some(tokio::time::Instant::now() + Duration::from_millis(50));
                            }
                        } else {
                            iface_events = None;
                        }
                    }
                    igp_res = igp_fut => {
                        // REV-4: Trigger NHU on non-BGP route changes OR BGP changes that invalidated a HostCache entry
                        let is_relevant = |ev: &TableChangeEvent| {
                            ev.source_proto.as_deref() != Some(self.cfg.name.as_str())
                                && (ev.source_type != Some(RouteSource::Bgp) || ev.hostcache_invalidated)
                        };
                        let mut trigger = false;
                        match igp_res {
                            Ok(ev) => {
                                if is_relevant(&ev) {
                                    trigger = true;
                                }
                                if let Some(ref mut rx) = igp_changes {
                                    loop {
                                        match rx.try_recv() {
                                            Ok(more) => {
                                                if is_relevant(&more) {
                                                    trigger = true;
                                                }
                                            }
                                            Err(broadcast::error::TryRecvError::Lagged(_)) => {
                                                trigger = true;
                                            }
                                            Err(broadcast::error::TryRecvError::Closed) => {
                                                igp_changes = None;
                                                break;
                                            }
                                            Err(broadcast::error::TryRecvError::Empty) => break,
                                        }
                                    }
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                trigger = true;
                            }
                            Err(broadcast::error::RecvError::Closed) => {
                                igp_changes = None;
                            }
                        }
                        if trigger && nhu_debounce.is_none() {
                            nhu_debounce = Some(tokio::time::Instant::now() + Duration::from_millis(50));
                        }
                    }
                    sec_igp_res = sec_igp_fut => {
                        let is_relevant = |ev: &TableChangeEvent| {
                            ev.source_proto.as_deref() != Some(self.cfg.name.as_str())
                                && (ev.source_type != Some(RouteSource::Bgp) || ev.hostcache_invalidated)
                        };
                        let mut trigger = false;
                        match sec_igp_res {
                            Ok(ev) => {
                                if is_relevant(&ev) {
                                    trigger = true;
                                }
                                if let Some(ref mut rx) = sec_igp_changes {
                                    loop {
                                        match rx.try_recv() {
                                            Ok(more) => {
                                                if is_relevant(&more) {
                                                    trigger = true;
                                                }
                                            }
                                            Err(broadcast::error::TryRecvError::Lagged(_)) => {
                                                trigger = true;
                                            }
                                            Err(broadcast::error::TryRecvError::Closed) => {
                                                sec_igp_changes = None;
                                                break;
                                            }
                                            Err(broadcast::error::TryRecvError::Empty) => break,
                                        }
                                    }
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                trigger = true;
                            }
                            Err(broadcast::error::RecvError::Closed) => {
                                sec_igp_changes = None;
                            }
                        }
                        if trigger && nhu_debounce.is_none() {
                            nhu_debounce = Some(tokio::time::Instant::now() + Duration::from_millis(50));
                        }
                    }
                    Ok(()) = policy_changes.changed() => {
                        if nhu_debounce.is_none() {
                            nhu_debounce = Some(tokio::time::Instant::now() + Duration::from_millis(50));
                        }
                    }
                    _ = nhu_timer_fut => {
                        nhu_debounce = None;
                        self.refresh_recursive_nexthops(
                            &ctx,
                            secondary_ch.as_ref(),
                            session_is_ebgp,
                            connected_subnets.as_deref(),
                            &mut adj_rib_in,
                            gr_refreshed.as_ref(),
                            damper,
                        )
                        .await;
                    }
                    () = damping_fut => {
                        if let Some(d) = damper {
                            self.apply_damping(
                                &ctx,
                                secondary_ch.as_ref(),
                                &adj_rib_in,
                                gr_refreshed.as_ref(),
                                d,
                            )
                            .await;
                        }
                    }
                    _ = rpki_poll.tick(), if self.cfg.rpki_reload || self.cfg.send_validation_state => {
                        let cur_gen = ctx.roa_table.generation();
                        if cur_gen != last_roa_gen {
                            last_roa_gen = cur_gen;
                            for prefix in self.revalidate(&ctx.roa_table, &mut adj_rib_out) {
                                if dirty_prefix_set.insert(prefix) {
                                    dirty_prefixes.push_back(prefix);
                                }
                            }
                            if !self.cfg.rpki_reload {
                                // Only the neighbor needed to know.
                            } else {
                                // RFC 9324: all that the neighbor sent is still here.
                                info!(protocol = %self.cfg.name, roa_gen = cur_gen, "RPKI ROA table changed -> filtering received routes again");
                                self.filter_again(
                                    &ctx,
                                    secondary_ch.as_ref(),
                                    &adj_rib_in,
                                    gr_refreshed.as_ref(),
                                    damper,
                                )
                                .await;
                            }
                        }
                    }
                    _ = key_poll.tick(), if session.secure != SecureFamilies::default() => {
                        let generation = ctx.router_keys.generation();
                        if generation != last_key_gen {
                            last_key_gen = generation;
                            self.check_again(&ctx, secondary_ch.as_ref(), &mut adj_rib_in, damper).await;
                        }
                    }
                    bfd_ev = bfd_rx.recv(), if self.cfg.bfd.is_some() => {
                        if let Ok(ev) = bfd_ev
                            && ev.peer == self.cfg.peer_addr && !ev.up {
                                warn!(protocol = %self.cfg.name, peer = %ev.peer, "BFD signaled peer Down -> tearing down BGP immediately");
                                // First, as sending to a dead peer can take a while.
                                self.flush_adj_rib_in(&ctx, secondary_ch.as_ref(), &mut adj_rib_in).await;
                                let msg = final_notify(NotificationMessage {
                                    code: NOTIFY_CEASE,
                                    subcode: CEASE_BFD_DOWN,
                                    data: Vec::new(),
                                });
                                down_reason = 1;
                                down_notify_pdu = crate::packet::encode_message_opts(&msg, tx_opts).ok();
                                send_shutdown_notify(&mut writer_idle, &mut writing, &msg, tx_opts).await;
                                clean_shutdown = true;
                                break;
                            }
                    }
                    ev = sec_ev_fut => match ev {
                        Some(RouteEvent::RouteChanged { prefix, new, old }) => {
                            pending_route_change = Some((prefix, new, old, true));
                        }
                        Some(RouteEvent::ImportLimit) => import_limit = true,
                        _ => {}
                    },
                    ev = ctx.channel.recv_event() => {
                        match ev {
                            Some(RouteEvent::RouteChanged { prefix, new, old }) => {
                                pending_route_change = Some((prefix, new, old, false));
                            }
                            Some(RouteEvent::ImportLimit) => import_limit = true,
                            None => break 'outer,
                            _ => {}
                        }
                    }
                    cmd = cmd_rx.recv() => {
                        match cmd {
                            Some(ProtoCmd::GetStatus(reply)) => {
                                let damped = damper.map(Damper::summary).unwrap_or_default();
                                let _ = reply.send(ProtoStatus {
                                    name: self.cfg.name.clone(),
                                    class: ProtoClass::Bgp,
                                    table: self.cfg.table.clone(),
                                    state: ProtoState::Up,
                                    info: format!(
                                        "{fsm_state} AS{} (rx:{}, tx:{}{damped})",
                                        session_peer_as,
                                        adj_rib_in.len(),
                                        advertised_to_peer.len()
                                    ),
                                    since,
                                });
                            }
                            Some(ProtoCmd::Reload(reply)) => {
                                if peer_route_refresh {
                                    if primary_afi_negotiated {
                                        let _ = enqueue_bgp_msg(
                                            &mut tx_queue,
                                            &BgpMessage::RouteRefresh {
                                                afi: self.afi(),
                                                subtype: RR_SUBTYPE_NORMAL,
                                                safi: self.safi(self.afi()),
                                            },
                                            tx_opts,
                                            true,
                                        );
                                    }
                                    if let Some(sa) = sec_afi_negotiated {
                                        let _ = enqueue_bgp_msg(
                                            &mut tx_queue,
                                            &BgpMessage::RouteRefresh {
                                                afi: sa,
                                                subtype: RR_SUBTYPE_NORMAL,
                                                safi: self.safi(sa),
                                            },
                                            tx_opts,
                                            true,
                                        );
                                    }
                                    let _ = reply.send(Ok(()));
                                } else {
                                    // BGP-28: the neighbor cannot send its routes again
                                    self.filter_again(
                                        &ctx,
                                        secondary_ch.as_ref(),
                                        &adj_rib_in,
                                        gr_refreshed.as_ref(),
                                        damper,
                                    )
                                    .await;
                                    let _ = reply.send(Ok(()));
                                }
                            }
                            Some(ProtoCmd::Shutdown) | None => {
                                if ctx.restart.is_leaving() {
                                    continue;
                                }
                                let cease = NotificationMessage::shutdown_comm_message(
                                    2,
                                    "Iris administrative shutdown",
                                );
                                let msg = final_notify(cease);
                                down_reason = 1;
                                down_notify_pdu = crate::packet::encode_message_opts(&msg, tx_opts).ok();
                                send_shutdown_notify(&mut writer_idle, &mut writing, &msg, tx_opts).await;
                                ctx.bgp_sessions.report_down(&self.cfg.name, down_reason, down_notify_pdu.take());
                                self.flush_adj_rib_in(&ctx, secondary_ch.as_ref(), &mut adj_rib_in).await;
                                break 'outer;
                            }
                        }
                    }
                }

                if let Some(msg) = incoming_msg {
                    match msg {
                        Ok(BgpMessage::Keepalive) => {
                            if keepalive_enabled {
                                hold_sleep
                                    .as_mut()
                                    .reset(tokio::time::Instant::now() + hold_duration);
                            }
                        }
                        Ok(BgpMessage::Update(mut upd)) => {
                            if keepalive_enabled {
                                hold_sleep
                                    .as_mut()
                                    .reset(tokio::time::Instant::now() + hold_duration);
                            }
                            if monitor.watches(false) {
                                monitor.tell_all(false, [upd.clone()]);
                            }
                            let mut handled_eor = false;
                            if link_state.as_ref().is_some_and(|ls| ls.receive(&mut upd)) {
                                handled_eor = true;
                            } else if let Some(afi) = [Some(self.afi()), sec_afi_negotiated]
                                .into_iter()
                                .flatten()
                                .find(|afi| upd.is_end_of_rib_for(*afi, self.safi(*afi)))
                            {
                                handled_eor = true;
                                if gr_pending_afis.remove(&afi).is_some() {
                                    info!(protocol = %self.cfg.name, afi, "received End-of-RIB -> sweeping GR stale routes");
                                    self.end_restart(afi, &ctx, secondary_ch.as_ref(), &mut adj_rib_in, gr_refreshed.as_ref(), &mut llgr_until)
                                        .await;
                                    gr_deadline = gr_pending_afis.values().min().copied();
                                    if gr_deadline.is_none() {
                                        gr_refreshed = None;
                                    }
                                }
                            }
                            if let Some((afi, safi)) = upd.end_of_rib() {
                                debug!(protocol = %self.cfg.name, afi, safi, "End-of-RIB received");
                                if eor_awaited.remove(&(afi, safi)) && eor_awaited.is_empty() {
                                    restart_hold = None;
                                }
                            }
                            if !handled_eor
                                && let Err((code, subcode)) = self
                                    .process_incoming_update(
                                        upd,
                                        peer_bgp_id,
                                        session_peer_as,
                                        use_4byte_asn,
                                        session.secure,
                                        local_sock_ip,
                                        &ctx,
                                        secondary_ch.as_ref(),
                                        connected_subnets.as_deref(),
                                        &mut adj_rib_in,
                                        gr_refreshed.as_mut(),
                                        damper,
                                        flows.as_mut(),
                                        overlay.as_mut(),
                                    )
                                    .await
                            {
                                let msg = BgpMessage::Notification(NotificationMessage {
                                    code,
                                    subcode,
                                    data: Vec::new(),
                                });
                                down_reason = 1;
                                down_notify_pdu =
                                    crate::packet::encode_message_opts(&msg, tx_opts).ok();
                                send_shutdown_notify(&mut writer_idle, &mut writing, &msg, tx_opts)
                                    .await;
                                // BGP-10: Local NOTIFICATION must NOT preserve GR stale routes
                                clean_shutdown = !graceful_notify;
                                break;
                            }
                        }
                        Ok(BgpMessage::OrfRefresh { afi, safi, immediate, changes }) => {
                            if keepalive_enabled {
                                hold_sleep
                                    .as_mut()
                                    .reset(tokio::time::Instant::now() + hold_duration);
                            }
                            if safi == self.safi(afi)
                                && let Some(orf) = orfs.get_mut(&afi)
                            {
                                debug!(protocol = %self.cfg.name, afi, immediate, changes = changes.len(), "received RFC 5291 outbound route filter");
                                orf.apply(changes);
                                if immediate && !pending_rr_afis.contains(&afi) {
                                    pending_rr_afis.push_back(afi);
                                }
                            }
                        }
                        Ok(BgpMessage::RouteRefresh { afi, subtype, safi }) => {
                            if keepalive_enabled {
                                hold_sleep
                                    .as_mut()
                                    .reset(tokio::time::Instant::now() + hold_duration);
                            }
                            let is_primary_rr = afi == self.afi() && primary_afi_negotiated;
                            let is_sec_rr = sec_afi_negotiated == Some(afi);
                            let rr_family = if is_primary_rr {
                                Some(self.cfg.family)
                            } else {
                                self.cfg.secondary_family
                            };
                            if (afi, safi, subtype)
                                == (AFI_LINK_STATE, SAFI_LINK_STATE, RR_SUBTYPE_NORMAL)
                            {
                                let ls = link_state.as_mut();
                                if let Some(msg) = ls.and_then(|ls| ls.resend(peer_enhanced_rr)) {
                                    let _ = enqueue_bgp_msg(&mut tx_queue, &msg, tx_opts, false);
                                }
                            }
                            if (safi, subtype) == (SAFI_FLOW_SPEC, RR_SUBTYPE_NORMAL)
                                && let Some(flows) = &mut flows
                            {
                                if let Some(msg) = flows.resend(afi == AFI_IPV6, peer_enhanced_rr) {
                                    let _ = enqueue_bgp_msg(&mut tx_queue, &msg, tx_opts, false);
                                }
                                flows.compare(|route| self.flow_attributes(route, &session));
                            }
                            if let Some(family) = OverlayFamily::from_afi_safi(afi, safi)
                                && let Some(overlay) = &mut overlay
                            {
                                if subtype == RR_SUBTYPE_NORMAL {
                                    let first = overlay.resend(family, peer_enhanced_rr);
                                    if let Some(msg) = first {
                                        let _ = enqueue_bgp_msg(&mut tx_queue, &msg, tx_opts, false);
                                    }
                                } else {
                                    overlay.refreshed(family, subtype);
                                }
                            }
                            if (is_primary_rr || is_sec_rr) && safi == self.safi(afi) {
                                match subtype {
                                    RR_SUBTYPE_NORMAL => {
                                        // REV-33: Coalesce duplicate Route-Refresh requests per AFI;
                                        // dispatched at the top of the loop once `tx_queue` drains!
                                        if !pending_rr_afis.contains(&afi) {
                                            pending_rr_afis.push_back(afi);
                                        }
                                    }
                                    RR_SUBTYPE_BORR => {
                                        debug!(protocol = %self.cfg.name, afi, "received RFC 7313 BoRR -> marking Adj-RIB-In stale");
                                        for (_, imp) in adj_rib_in
                                            .iter_mut()
                                            .filter(|(key, _)| Some(key.0.family()) == rr_family)
                                        {
                                            imp.refresh_pending = true;
                                        }
                                    }
                                    RR_SUBTYPE_EORR => {
                                        debug!(protocol = %self.cfg.name, afi, "received RFC 7313 EoRR -> sweeping stale routes");
                                        // Not left to the stale marks of the table: a next-hop change
                                        // clears them, and suppressed routes are not in the table.
                                        let gone = adj_rib_in.extract(|key, imp| {
                                            imp.refresh_pending && Some(key.0.family()) == rr_family
                                        });
                                        for path in gone {
                                            self.remove_from_table(path, &ctx, secondary_ch.as_ref()).await;
                                        }
                                    }
                                    other => {
                                        debug!(protocol = %self.cfg.name, subtype = other, "ignoring unknown ROUTE_REFRESH subtype");
                                    }
                                }
                            }
                        }
                        Ok(BgpMessage::Notification(n)) => {
                            let cause = n.reason();
                            let hard_reset = n.is_hard_reset();
                            if let Some(reason) = cause.shutdown_comm() {
                                warn!(protocol = %self.cfg.name, code = cause.code, subcode = cause.subcode, hard_reset, reason, "received BGP NOTIFICATION");
                            } else {
                                warn!(protocol = %self.cfg.name, code = cause.code, subcode = cause.subcode, hard_reset, "received BGP NOTIFICATION");
                            }
                            down_reason = 3; // RFC 7854 §4.9: Remote system closed with notification
                            down_notify_pdu =
                                crate::packet::encode_message_opts(&BgpMessage::Notification(n), rx_opts)
                                    .ok();
                            clean_shutdown = !graceful_notify || hard_reset;
                            break;
                        }
                        Ok(BgpMessage::Open(_)) => {
                            warn!(protocol = %self.cfg.name, "unexpected OPEN in Established state");
                            let msg = BgpMessage::Notification(NotificationMessage {
                                code: 5, // FSM Error
                                subcode: unexpected_in(BgpFsmState::Established),
                                data: Vec::new(),
                            });
                            down_reason = 1;
                            down_notify_pdu =
                                crate::packet::encode_message_opts(&msg, tx_opts).ok();
                            send_shutdown_notify(&mut writer_idle, &mut writing, &msg, tx_opts)
                                .await;
                            clean_shutdown = !graceful_notify;
                            break;
                        }
                        Err(err) => {
                            let notify = match &err {
                                BgpCodecError::InvalidMarker => Some((1, 1)),
                                BgpCodecError::InvalidLength(_) => Some((1, 2)),
                                BgpCodecError::UnknownMessageType(_) => Some((1, 3)),
                                BgpCodecError::Malformed(_) => Some((3, 1)),
                                BgpCodecError::Io(_) => None,
                            };
                            if let Some((code, subcode)) = notify {
                                let msg = BgpMessage::Notification(NotificationMessage {
                                    code,
                                    subcode,
                                    data: Vec::new(),
                                });
                                down_reason = 1;
                                down_notify_pdu =
                                    crate::packet::encode_message_opts(&msg, tx_opts).ok();
                                send_shutdown_notify(
                                    &mut writer_idle,
                                    &mut writing,
                                    &msg,
                                    tx_opts,
                                )
                                .await;
                                clean_shutdown = !graceful_notify;
                            }
                            warn!(protocol = %self.cfg.name, error = %err, "BGP TCP session closed");
                            break;
                        }
                    }
                }

                if let Some((prefix, new, old, is_sec)) = pending_route_change {
                    // REV-37: Update Adj-RIB-Out immediately and coalesce `prefix` into
                    // `dirty_prefixes` (keeping only the latest desired state per prefix).
                    // The watermarked streaming loop at the top of Established encodes and
                    // drains dirty prefixes in chunks whenever `tx_queue` drops below
                    // `TX_STREAM_LOW_WATERMARK`, so slow peers never overflow `tx_queue`.
                    let channel_multi = if is_sec {
                        sec_add_path_tx_cfg
                    } else {
                        self.cfg.add_path_tx
                    };
                    self.update_adj_rib_out(
                        &ctx.roa_table,
                        (&mut adj_rib_out, &mut exported),
                        prefix,
                        new,
                        old.as_ref(),
                        channel_multi,
                    );
                    if dirty_prefix_set.insert(prefix) {
                        dirty_prefixes.push_back(prefix);
                    }
                }
            }

            let is_graceful = !clean_shutdown && self.cfg.graceful_restart != GracefulRestart::Off;
            kept_rules = flows.filter(|_| is_graceful).map(|flows| {
                let afi = |v6| if v6 { AFI_IPV6 } else { AFI_IPV4 };
                flows.keep(|v6| self.stay(&peer_open, afi(v6), SAFI_FLOW_SPEC))
            });
            kept_routes = overlay.filter(|_| is_graceful).map(|overlay| {
                overlay.keep(|family| {
                    let (afi, safi) = family.afi_safi();
                    self.stay(&peer_open, afi, safi)
                })
            });

            // REV-30: Publish true BGP session Down state for BMP
            ctx.bgp_sessions
                .report_down(&self.cfg.name, down_reason, down_notify_pdu.take());

            // RFC 4724 §4.2 / RFC 8538 §4.1: routes still stale from the previous restart do not
            // survive another one, except for a while if both sides expect frequent restarts.
            if let Some(refreshed) = &gr_refreshed {
                // Long-lived stale routes keep the deadline that they have.
                if llgr_until.is_empty()
                    && (!graceful_notify || stale_since.elapsed() > MAX_STALE_TIME)
                {
                    stale_since = tokio::time::Instant::now();
                    let stale = adj_rib_in.extract(|key, _| !refreshed.contains(key));
                    for path in stale {
                        self.remove_from_table(path, &ctx, secondary_ch.as_ref()).await;
                    }
                }
            } else {
                stale_since = tokio::time::Instant::now();
                llgr_until.clear();
            }

            if !clean_shutdown
                && self.cfg.graceful_restart != GracefulRestart::Off
                && (peer_gr_time.is_some() || !llgr_times.is_empty())
                && !adj_rib_in.is_empty()
            {
                let gr_secs = u64::from(peer_gr_time.unwrap_or(0).max(1));
                info!(protocol = %self.cfg.name, gr_secs, "preserving BGP routes as STALE during Graceful Restart");
                let _ = ctx.channel.begin_refresh().await;
                if let Some(ref sec) = secondary_ch {
                    let _ = sec.begin_refresh().await;
                }
                // A route refresh ends with its session.
                for (_, imp) in adj_rib_in.iter_mut() {
                    imp.refresh_pending = false;
                }
                gr_deadline = Some(tokio::time::Instant::now() + Duration::from_secs(gr_secs));
            } else {
                self.flush_adj_rib_in(&ctx, secondary_ch.as_ref(), &mut adj_rib_in).await;
                gr_deadline = None;
                llgr_until.clear();
            }

            next_dial = tokio::time::Instant::now() + retry_delay;
        }

        if self.cfg.bfd.is_some() {
            ctx.bfd.release_sessions(&self.cfg.name);
        }
        if let Some(Incoming::Listener(sub)) = listener {
            sub.unregister().await;
        }
        if let Some(sec) = secondary_ch {
            let _ = sec.detach().await;
        }
        let _ = ctx.channel.detach().await;
        Ok(())
    }
}

#[cfg(test)]
mod as4_path_tests {
    use super::*;

    #[test]
    fn as4_path_loses_its_confederation_segments() {
        let seq = |asns: &[u32]| AsPathSegment::AsSequence(asns.to_vec());
        let as_path = || vec![seq(&[65002, AS_TRANS as u32])];
        let as4 = vec![AsPathSegment::ConfedSequence(vec![65010]), seq(&[70000])];
        let merged = merge_as_path_and_as4(as_path(), Some(as4));
        assert_eq!(merged, [seq(&[65002]), seq(&[70000])]);
        let only = vec![AsPathSegment::ConfedSet(vec![65010])];
        assert_eq!(merge_as_path_and_as4(as_path(), Some(only)), as_path());
    }
}

#[cfg(test)]
mod tx_queue_tests {
    use super::*;

    #[test]
    fn rev33_tx_queue_enforces_hard_byte_cap_and_allows_priority_keepalive() {
        let mut q = BgpTxQueue::default();
        let opts = BgpCodecOpts::new(true, false);
        // Pre-fill queued_bytes right up to the cap
        q.queued_bytes = MAX_TX_QUEUE_BYTES - 10;
        let upd = BgpMessage::Update(UpdateMessage::default());
        assert!(
            enqueue_bgp_msg(&mut q, &upd, opts, false).is_err(),
            "REV-33: non-priority frame exceeding MAX_TX_QUEUE_BYTES must fail cleanly"
        );
        // Priority KEEPALIVE still prepends ahead of bulk queue
        assert!(enqueue_bgp_msg(&mut q, &BgpMessage::Keepalive, opts, true).unwrap());
        assert!(q.pop_batch(65_536).is_some());
    }

    #[test]
    fn rev35_tx_queue_tracks_queued_bytes_and_custom_limit() {
        const { assert!(TX_STREAM_LOW_WATERMARK < MAX_TX_QUEUE_BYTES) };
        let mut q = BgpTxQueue::with_limit(64);
        let opts = BgpCodecOpts::new(true, false);
        let upd = BgpMessage::Update(UpdateMessage::default()); // 23 bytes
        assert!(enqueue_bgp_msg(&mut q, &upd, opts, false).unwrap());
        assert_eq!(q.queued_bytes(), 23);
        assert!(enqueue_bgp_msg(&mut q, &upd, opts, false).unwrap());
        assert_eq!(q.queued_bytes(), 46);
        // Third 23-byte frame would reach 69 > 64 -> must return Err
        assert!(enqueue_bgp_msg(&mut q, &upd, opts, false).is_err());
        assert_eq!(q.queued_bytes(), 46);
        let batch = q.pop_batch(65_536).unwrap();
        assert_eq!(batch.len(), 46);
        assert_eq!(q.queued_bytes(), 0);
        assert!(q.is_empty());
    }

    #[tokio::test]
    async fn rfc9687_only_a_standstill_counts() {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bytes = vec![7; 16 << 20];
        for is_reading in [true, false] {
            let stream = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            let (_reader, writer) = stream.into_split();
            let hold = Duration::from_millis(150);
            let writing = tokio::spawn(write_bytes_owned(writer, bytes.clone(), Some(hold)));
            let mut buffer = vec![0; 4 << 20];
            let mut left = if is_reading { bytes.len() } else { 0 };
            while left > 0 {
                // Takes longer than `hold` altogether.
                tokio::time::sleep(Duration::from_millis(20)).await;
                let mut taken = 0;
                while taken < (2 << 20).min(left) {
                    taken += peer.read(&mut buffer).await.unwrap();
                }
                left -= taken;
            }
            let result = writing.await.unwrap().1.map_err(|err| err.kind());
            let expected = if is_reading { Ok(()) } else { Err(std::io::ErrorKind::TimedOut) };
            assert_eq!(result, expected);
        }
    }

}
