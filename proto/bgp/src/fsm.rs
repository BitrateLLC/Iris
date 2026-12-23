//! BGP-4 Finite State Machine, iBGP Split-Horizon, RR, Graceful Restart, BFD, RPKI & Reactive IGP NHU.
//!
//! Analogous to BIRD's `proto/bgp/bgp.c` and `proto/bgp/attrs.c`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use iris_core::{
    BfdSessionRequest, BgpSessionInfo, ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext,
};
use iris_filter::RouteFilter;
use iris_rib::{
    ChannelConfig, ChannelHandle, ChannelLimit, ExportMode, ExportPreFilter, RouteEvent,
    TableChangeEvent,
};
use iris_types::{
    AddrFamily, AsPathSegment, BgpRole, DampingConfig, ExtAttrKey, ExtAttrValue, GracefulRestart,
    InterfaceInfo, NetAddr, Nexthop, OrfConfig, ProtoClass, RoaStatus, RoaTable, RouteAttrs, RouteDest, RouteEntry,
    RouteSource, RouteSourceId, as_path_first_as, as_path_len, as_path_origin_as, as_path_prepend,
    ext_comm_validation_state,
};
use socket2::SockRef;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{Mutex, broadcast, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::damping::{ATTRIBUTE_CHANGE, Damper, WITHDRAWAL};
use crate::orf::{self, PrefixOrf};
use crate::packet::{
    ADD_PATH_RX, ADD_PATH_TX, AFI_IPV4, AFI_IPV6, AS_TRANS, ATTR_AGGREGATOR, ATTR_AS_PATH,
    ATTR_AS4_AGGREGATOR, ATTR_AS4_PATH, ATTR_ATOMIC_AGGREGATE, ATTR_CLUSTER_LIST, ATTR_COMMUNITIES,
    ATTR_EXT_COMMUNITIES, ATTR_FLAG_OPTIONAL, ATTR_FLAG_PARTIAL, ATTR_FLAG_TRANSITIVE,
    ATTR_LARGE_COMMUNITIES, ATTR_LOCAL_PREF, ATTR_MED, ATTR_MP_REACH_NLRI, ATTR_MP_UNREACH_NLRI,
    ATTR_NEXT_HOP, ATTR_ORIGIN, ATTR_ORIGINATOR_ID, ATTR_OTC, BGP_VERSION, BgpCapability,
    BgpCodecError, BgpCodecOpts, BgpMessage, BgpOrigin, CEASE_BFD_DOWN, COMM_BLACKHOLE,
    COMM_GRACEFUL_SHUTDOWN, COMM_NO_ADVERTISE, COMM_NO_EXPORT, COMM_NO_EXPORT_SUBCONFED,
    NOTIFY_CEASE, NotificationMessage, ORF_RECEIVE, ORF_SEND, OpenMessage, PathAttribute,
    RR_SUBTYPE_BORR, RR_SUBTYPE_EORR, RR_SUBTYPE_NORMAL, SAFI_UNICAST, UpdateMessage,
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

/// Configuration for a single BGP peer session.
#[derive(Clone)]
pub struct BgpPeerConfig {
    pub name: String,
    pub table: String,
    pub family: AddrFamily,
    pub local_as: u32,
    pub peer_as: u32,
    pub peer_addr: IpAddr,
    /// The interface that a link-local `peer_addr` is on.
    pub peer_interface: Option<String>,
    pub peer_port: u16,
    pub listen_addr: Option<SocketAddr>,
    pub passive: bool,
    pub local_addr: Option<IpAddr>,
    pub hold_time: u16,
    pub preference: u16,
    pub next_hop_self: bool,
    /// Keep original NEXT_HOP on export (BIRD2 `next hop keep`).
    pub next_hop_keep: bool,
    /// Route Server client mode (BIRD2 `rs client`: no own AS prepend, preserve NEXT_HOP).
    pub rs_client: bool,
    /// Enforce leftmost AS in eBGP AS_PATH matches peer_as (BIRD2 default = false, BGP-1).
    pub enforce_first_as: bool,
    pub igp_table: Option<String>,
    pub rr_client: bool,
    pub rr_cluster_id: Option<Ipv4Addr>,
    pub graceful_restart: GracefulRestart,
    pub gr_time: u16,
    pub bfd: bool,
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
    /// RFC 9234 BGP Role (Provider, Customer, Peer, RsServer, RsClient) enforcing OTC leak prevention.
    pub local_role: Option<BgpRole>,
    /// Maximum allowed occurrences of `local_as` in received `AS_PATH` (BIRD `allow local as`).
    pub allow_local_as: u8,
    /// RFC 8326 Graceful Shutdown: tag exported routes with `(65535, 0)` so peers drain traffic smoothly.
    pub graceful_shutdown: bool,
    /// Opt-in automatic `LOCAL_PREF = 0` on ingress when `(65535, 0)` is received (default false, BGP-18).
    pub graceful_shutdown_auto_lp: bool,
    /// Optional CIDR range for dynamic passive BGP peering (`neighbor range <prefix>`).
    pub peer_range: Option<NetAddr>,
    /// Optional secondary routing table for dual-stack single-session MP-BGP (e.g. `master6` alongside `master4`).
    pub secondary_table: Option<String>,
    pub secondary_family: Option<AddrFamily>,
    pub secondary_local_addr: Option<IpAddr>,
    pub secondary_igp_table: Option<String>,
    pub secondary_preference: Option<u16>,
    pub secondary_next_hop_self: Option<bool>,
    pub secondary_next_hop_keep: Option<bool>,
    pub secondary_add_path_rx: Option<bool>,
    pub secondary_add_path_tx: Option<bool>,
    pub secondary_keep_filtered: Option<bool>,
    pub secondary_import_limit: Option<ChannelLimit>,
    pub secondary_in_filter: Option<Arc<dyn RouteFilter>>,
    pub secondary_out_filter: Option<Arc<dyn RouteFilter>>,
    pub import_limit: Option<ChannelLimit>,
    pub in_filter: Arc<dyn RouteFilter>,
    pub out_filter: Arc<dyn RouteFilter>,
}

/// Process-wide shared passive BGP TCP listener dispatcher (analogous to BIRD's single BGP
/// listening socket on `:179`), allowing many passive BGP peers and prefix ranges to share
/// the same `listen_addr`.
struct SharedListenerRegistry {
    /// By address and, for link-local ones, interface: many links can share an address.
    peers: HashMap<(IpAddr, Option<String>), (u64, mpsc::Sender<TcpStream>)>,
    ranges: Vec<(u64, NetAddr, mpsc::Sender<TcpStream>)>,
}

impl SharedListenerRegistry {
    fn find(&self, remote: SocketAddr) -> Option<mpsc::Sender<TcpStream>> {
        let scope = match remote {
            SocketAddr::V6(a) => a.scope_id(),
            SocketAddr::V4(_) => 0,
        };
        self.peers
            .iter()
            .filter(|((ip, ifname), _)| {
                *ip == remote.ip()
                    && ifname
                        .as_deref()
                        .is_none_or(|name| interface_index(name).is_ok_and(|i| i == scope))
            })
            .max_by_key(|((_, ifname), _)| ifname.is_some())
            .map(|(_, (_, tx))| tx)
            .or_else(|| {
                self.ranges
                    .iter()
                    .filter(|(_, net, _)| net.contains_ip(remote.ip()))
                    .max_by_key(|(_, net, _)| net.prefix_len())
                    .map(|(_, _, tx)| tx)
            })
            .cloned()
    }
}

/// Looks an interface up each time, as its index changes when it is created again.
fn interface_index(name: &str) -> std::io::Result<u32> {
    unsafe extern "C" {
        fn if_nametoindex(name: *const std::ffi::c_char) -> u32;
    }
    let c_name = std::ffi::CString::new(name)?;
    // SAFETY: `c_name` is a NUL-terminated string that outlives the call.
    match unsafe { if_nametoindex(c_name.as_ptr()) } {
        0 => Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("no interface `{name}`"),
        )),
        index => Ok(index),
    }
}

/// `ip` with the scope that a link-local address needs.
fn scoped_addr(ip: IpAddr, port: u16, interface: Option<&str>) -> std::io::Result<SocketAddr> {
    Ok(match (ip, interface) {
        (IpAddr::V6(ip), Some(name)) if ip.is_unicast_link_local() => {
            SocketAddrV6::new(ip, port, 0, interface_index(name)?).into()
        }
        _ => SocketAddr::new(ip, port),
    })
}

struct SharedListenerEntry {
    state: Arc<Mutex<SharedListenerRegistry>>,
    task: JoinHandle<()>,
}

fn next_passive_sub_id() -> u64 {
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

fn shared_bgp_listeners() -> &'static Mutex<HashMap<SocketAddr, SharedListenerEntry>> {
    static REGISTRY: OnceLock<Mutex<HashMap<SocketAddr, SharedListenerEntry>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

struct PassivePeerSubscription {
    id: u64,
    bind_addr: SocketAddr,
    peer: (IpAddr, Option<String>),
    peer_range: Option<NetAddr>,
    rx: mpsc::Receiver<TcpStream>,
}

impl PassivePeerSubscription {
    async fn register(
        bind_addr: SocketAddr,
        peer: (IpAddr, Option<String>),
        peer_range: Option<NetAddr>,
    ) -> std::io::Result<Self> {
        let mut reg = shared_bgp_listeners().lock().await;
        // A wildcard listener already owned by this process covers every specific address on the
        // same port (the kernel would refuse a second bind), so share it.
        let wildcard = SocketAddr::new(
            match bind_addr {
                SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            },
            bind_addr.port(),
        );
        let bind_addr = if reg.contains_key(&wildcard) {
            wildcard
        } else {
            bind_addr
        };
        if let std::collections::hash_map::Entry::Vacant(e) = reg.entry(bind_addr) {
            let listener = bind_bgp_listener(bind_addr)?;
            let state = Arc::new(Mutex::new(SharedListenerRegistry {
                peers: HashMap::new(),
                ranges: Vec::new(),
            }));
            let state_bg = Arc::clone(&state);
            let task = tokio::spawn(async move {
                loop {
                    match listener.accept().await {
                        Ok((stream, remote)) => {
                            let tx = state_bg.lock().await.find(remote);
                            if let Some(tx) = tx {
                                let _ = tx.try_send(stream);
                            } else {
                                debug!(remote = %remote, "ignoring inbound BGP TCP connection from unconfigured peer IP");
                            }
                        }
                        Err(err) => {
                            warn!(%bind_addr, error = %err, "shared BGP listener accept error");
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                    }
                }
            });
            e.insert(SharedListenerEntry { state, task });
        }

        let id = next_passive_sub_id();
        let (tx, rx) = mpsc::channel(8);
        if let Some(entry) = reg.get(&bind_addr) {
            let mut guard = entry.state.lock().await;
            if let Some(range) = peer_range {
                guard.ranges.push((id, range, tx));
            } else {
                guard.peers.insert(peer.clone(), (id, tx));
            }
        }
        Ok(Self {
            id,
            bind_addr,
            peer,
            peer_range,
            rx,
        })
    }

    async fn accept(&mut self) -> Option<TcpStream> {
        self.rx.recv().await
    }

    async fn unregister(self) {
        let mut reg = shared_bgp_listeners().lock().await;
        let remove_listener = if let Some(entry) = reg.get(&self.bind_addr) {
            let mut guard = entry.state.lock().await;
            if self.peer_range.is_some() {
                guard.ranges.retain(|(id, _, _)| *id != self.id);
            } else if guard
                .peers
                .get(&self.peer)
                .is_some_and(|(id, _)| *id == self.id)
            {
                guard.peers.remove(&self.peer);
            }
            guard.peers.is_empty() && guard.ranges.is_empty()
        } else {
            false
        };
        if remove_listener
            && let Some(entry) = reg.remove(&self.bind_addr) {
                entry.task.abort();
            }
    }
}

/// Binds a BGP listening socket. IPv6 sockets are `IPV6_V6ONLY` so that `0.0.0.0:179` and
/// `[::]:179` can coexist.
fn bind_bgp_listener(bind_addr: SocketAddr) -> std::io::Result<TcpListener> {
    let sock = match bind_addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => {
            let sock = TcpSocket::new_v6()?;
            SockRef::from(&sock).set_only_v6(true)?;
            sock
        }
    };
    sock.set_reuseaddr(true)?;
    sock.bind(bind_addr)?;
    sock.listen(1024)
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
) -> std::io::Result<TcpStream> {
    let peer_sock = scoped_addr(peer_ip, peer_port, interface.as_deref())?;
    let sock = match peer_sock {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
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
        && let Err(err) = sock.bind(scoped_addr(src_ip, 0, interface.as_deref())?)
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

/// Send hold timer bound for TCP writes (P0-5) so a stalled peer never wedges the FSM or reconfigure.
const SEND_HOLD_TIMEOUT: Duration = Duration::from_secs(30);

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
                "skipping oversized BGP message (> 4096B) without tearing down session (P0-3)"
            );
            return Ok(false);
        }
        Err(other) => return Err(other),
    };
    match tokio::time::timeout(SEND_HOLD_TIMEOUT, writer.write_all(&bytes)).await {
        Ok(Ok(())) => Ok(true),
        Ok(Err(io_err)) => Err(BgpCodecError::Io(io_err)),
        Err(_) => Err(BgpCodecError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "BGP TCP send hold timer expired (P0-5)",
        ))),
    }
}

fn open_supports_family(open: &OpenMessage, afi: u16) -> bool {
    let has_any_mp = open
        .capabilities
        .iter()
        .any(|c| matches!(c, BgpCapability::Multiprotocol { .. }));
    if !has_any_mp {
        // RFC 4271 legacy speaker without MP capability implicitly supports IPv4 Unicast
        return afi == AFI_IPV4;
    }
    open.supports_mp(afi, SAFI_UNICAST)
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

/// Writes one chunk of pre-encoded BGP frames with `SEND_HOLD_TIMEOUT`, handing the write half back.
async fn write_bytes_owned(
    mut writer: OwnedWriteHalf,
    bytes: Vec<u8>,
) -> (OwnedWriteHalf, std::io::Result<()>) {
    use tokio::io::AsyncWriteExt;
    let res = match tokio::time::timeout(SEND_HOLD_TIMEOUT, writer.write_all(&bytes)).await {
        Ok(r) => r,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "BGP TCP send hold timer expired (P0-5 / REV-26)",
        )),
    };
    (writer, res)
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
                "skipping oversized BGP message (> 4096B) without tearing down session (P0-3)"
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

    async fn notify(&mut self, notification: NotificationMessage) {
        let _ = write_message(
            &mut self.writer,
            &BgpMessage::Notification(notification),
            true,
        )
        .await;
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
    let Some(as4) = as4_path else {
        return as_path;
    };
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
        if keep == 0 {
            break;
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

/// `prefix -> (optional source -> route)`, see `BgpProtocol::run`.
type AdjRibOut = HashMap<NetAddr, HashMap<Option<RouteSourceId>, OutRoute>>;

fn orf_flags(cfg: &OrfConfig) -> u8 {
    let receive = if cfg.receive { ORF_RECEIVE } else { 0 };
    let send = if cfg.send.is_empty() { 0 } else { ORF_SEND };
    receive | send
}

fn orf_permits(orfs: &HashMap<u16, PrefixOrf>, prefix: NetAddr) -> bool {
    orfs.get(&afi_of(prefix)).is_none_or(|orf| orf.permits(prefix))
}

fn afi_of(prefix: NetAddr) -> u16 {
    match prefix {
        NetAddr::V4(_) => AFI_IPV4,
        NetAddr::V6(_) => AFI_IPV6,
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

pub struct BgpProtocol {
    cfg: BgpPeerConfig,
}

impl BgpProtocol {
    pub fn new(cfg: BgpPeerConfig) -> Self {
        Self { cfg }
    }

    fn is_ebgp(&self) -> bool {
        self.cfg.local_as != self.cfg.peer_as
    }

    fn afi(&self) -> u16 {
        match self.cfg.family {
            AddrFamily::Ipv4 => AFI_IPV4,
            AddrFamily::Ipv6 => AFI_IPV6,
        }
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
        let remote_as = open.effective_as();
        if self.cfg.peer_as != 0 && remote_as != self.cfg.peer_as {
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
        let primary_ok = open_supports_family(open, self.afi());
        let secondary_ok = self
            .secondary_afi()
            .is_some_and(|sa| open_supports_family(open, sa));
        if !primary_ok && !secondary_ok {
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
            Ok(BgpMessage::Notification(_)) => {}
            Ok(unexpected) => {
                // P2-2: Send FSM Error NOTIFICATION (5/0) on unexpected message during handshake
                warn!(protocol = %self.cfg.name, state = %hs.state(), ?unexpected, "unexpected BGP message during handshake");
                hs.notify(NotificationMessage {
                    code: 5,
                    subcode: 0,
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

    /// `forwarding`: an earlier session was lost, but this router kept forwarding all along.
    fn build_open(&self, router_id: Ipv4Addr, forwarding: bool) -> BgpMessage {
        let my_as_16 = u16::try_from(self.cfg.local_as).unwrap_or(AS_TRANS);
        let mut caps = vec![
            BgpCapability::Multiprotocol {
                afi: self.afi(),
                safi: SAFI_UNICAST,
            },
            BgpCapability::RouteRefresh,
            BgpCapability::EnhancedRouteRefresh,
            BgpCapability::FourOctetAsn(self.cfg.local_as),
        ];
        if let Some(sec_afi) = self.secondary_afi() {
            caps.push(BgpCapability::Multiprotocol {
                afi: sec_afi,
                safi: SAFI_UNICAST,
            });
        }
        if self.cfg.graceful_restart != GracefulRestart::Off {
            let mut afis = Vec::new();
            if self.cfg.graceful_restart == GracefulRestart::On {
                afis.push((self.afi(), SAFI_UNICAST, forwarding));
                if let Some(sec_afi) = self.secondary_afi() {
                    afis.push((sec_afi, SAFI_UNICAST, forwarding));
                }
            }
            caps.push(BgpCapability::GracefulRestart {
                restart_time: self.cfg.gr_time,
                notification: self.cfg.graceful_notification,
                // RFC 4724: Forwarding State bit MUST be 0 on cold start (process restart without kernel persistence)
                afis,
            });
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
            ap_entries.push((self.afi(), SAFI_UNICAST, primary_ap_flags));
        }
        if let Some(sec_afi) = self.secondary_afi()
            && sec_ap_flags != 0
        {
            ap_entries.push((sec_afi, SAFI_UNICAST, sec_ap_flags));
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
                u16::from(SAFI_UNICAST),
                AFI_IPV6,
            )]));
        }
        if let Some(role) = self.cfg.local_role {
            caps.push(BgpCapability::Role(role));
        }
        let orf: Vec<_> = self
            .orf_configs()
            .map(|(afi, c)| (afi, SAFI_UNICAST, orf_flags(c)))
            .filter(|&(_, _, flags)| flags != 0)
            .collect();
        if !orf.is_empty() {
            caps.push(BgpCapability::PrefixOrf(orf));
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
            Some(ExtAttrValue::AsPath(path)) if !path.is_empty() => {
                as_path_origin_as(path).unwrap_or(0)
            }
            _ => self.cfg.local_as,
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
        adj_rib_out: &mut AdjRibOut,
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
            adj_rib_out.entry(prefix).or_default().insert(key, route);
        } else if let Some(old) = old {
            if let Some(paths) = adj_rib_out.get_mut(&prefix) {
                paths.remove(&subkey(old));
                if paths.is_empty() {
                    adj_rib_out.remove(&prefix);
                }
            }
        } else {
            adj_rib_out.remove(&prefix);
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

    fn build_end_of_rib_for(afi: u16) -> UpdateMessage {
        match afi {
            AFI_IPV4 => UpdateMessage::default(),
            _ => UpdateMessage {
                withdrawn_routes: Vec::new(),
                withdrawn_path_ids: Vec::new(),
                attributes: vec![PathAttribute::MpUnreachNlri {
                    afi: AFI_IPV6,
                    safi: SAFI_UNICAST,
                    withdrawn: Vec::new(),
                    path_ids: Vec::new(),
                }],
                nlri: Vec::new(),
                nlri_path_ids: Vec::new(),
            },
        }
    }

    fn build_end_of_rib(&self) -> UpdateMessage {
        Self::build_end_of_rib_for(self.afi())
    }

    #[allow(clippy::too_many_arguments)]
    fn build_announce_update(
        &self,
        route: &OutRoute,
        path_id: u32,
        local_sock_ip: IpAddr,
        router_id: Ipv4Addr,
        session_peer_as: u32,
        opts: BgpCodecOpts,
        extended_next_hop: bool,
    ) -> Option<UpdateMessage> {
        let validation_state = route.validation_state;
        let route = &route.entry;
        let use_4byte_asn = opts.use_4byte_asn;
        let is_ebgp = session_peer_as != self.cfg.local_as;
        // 1. Never bounce a route back to the peer that sent it
        if route.source.proto_name == self.cfg.name {
            return None;
        }

        // 2. Do not advertise unreachable routes
        if !route.attrs.is_reachable() && route.attrs.source == RouteSource::Bgp {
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
                    outgoing_otc = Some(self.cfg.local_as);
                }
            }

        // 4. RFC 4271 iBGP Split-Horizon & RFC 4456 Route Reflection eligibility
        let route_is_bgp = route.attrs.source == RouteSource::Bgp;
        let route_from_ebgp = matches!(
            route.attrs.ext_attrs.get(&ExtAttrKey::BgpIsEbgp),
            Some(ExtAttrValue::Bool(true))
        );
        let route_from_ibgp = route_is_bgp && !route_from_ebgp;
        let route_from_rr_client = matches!(
            route.attrs.ext_attrs.get(&ExtAttrKey::BgpFromRrClient),
            Some(ExtAttrValue::Bool(true))
        );

        if !is_ebgp && route_from_ibgp {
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
        if is_ebgp && !self.cfg.rs_client {
            as_path_prepend(&mut as_path, self.cfg.local_as);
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
        let eff_nh_self = if is_sec {
            self.cfg.secondary_next_hop_self.unwrap_or(self.cfg.next_hop_self)
        } else {
            self.cfg.next_hop_self
        };
        let eff_nh_keep = if is_sec {
            self.cfg
                .secondary_next_hop_keep
                .unwrap_or(self.cfg.rs_client)
        } else {
            self.cfg.next_hop_keep
        };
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
        } else if eff_nh_self {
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
            if route_from_ibgp && (self.cfg.rr_client || route_from_rr_client) {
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

        match (route.prefix, nh_ip) {
            (NetAddr::V4(v4_net), IpAddr::V4(v4_nh)) => {
                attrs.push(PathAttribute::NextHop(v4_nh));
                Some(UpdateMessage {
                    withdrawn_routes: Vec::new(),
                    withdrawn_path_ids: Vec::new(),
                    attributes: attrs,
                    nlri: vec![v4_net],
                    nlri_path_ids: if opts.add_path_for(AFI_IPV4) {
                        vec![path_id]
                    } else {
                        Vec::new()
                    },
                })
            }
            (net @ NetAddr::V4(_), v6_nh @ IpAddr::V6(_)) if extended_next_hop => {
                attrs.push(PathAttribute::MpReachNlri {
                    afi: AFI_IPV4,
                    safi: SAFI_UNICAST,
                    nexthop: v6_nh,
                    nexthop_ll: None,
                    nlri: vec![net],
                    path_ids: if opts.add_path_for(AFI_IPV4) {
                        vec![path_id]
                    } else {
                        Vec::new()
                    },
                });
                Some(UpdateMessage {
                    withdrawn_routes: Vec::new(),
                    withdrawn_path_ids: Vec::new(),
                    attributes: attrs,
                    nlri: Vec::new(),
                    nlri_path_ids: Vec::new(),
                })
            }
            (net @ NetAddr::V6(_), v6_nh @ IpAddr::V6(_)) => {
                attrs.push(PathAttribute::MpReachNlri {
                    afi: AFI_IPV6,
                    safi: SAFI_UNICAST,
                    nexthop: v6_nh,
                    nexthop_ll: None,
                    nlri: vec![net],
                    path_ids: if opts.add_path_for(AFI_IPV6) {
                        vec![path_id]
                    } else {
                        Vec::new()
                    },
                });
                Some(UpdateMessage {
                    withdrawn_routes: Vec::new(),
                    withdrawn_path_ids: Vec::new(),
                    attributes: attrs,
                    nlri: Vec::new(),
                    nlri_path_ids: Vec::new(),
                })
            }
            _ => None,
        }
    }

    fn build_withdraw_update(&self, prefix: NetAddr, path_id: u32, add_path: bool) -> UpdateMessage {
        match prefix {
            NetAddr::V4(v4) => UpdateMessage {
                withdrawn_routes: vec![v4],
                withdrawn_path_ids: if add_path { vec![path_id] } else { Vec::new() },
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
                    path_ids: if add_path { vec![path_id] } else { Vec::new() },
                }],
                nlri: Vec::new(),
                nlri_path_ids: Vec::new(),
            },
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
            && let Some(subnets) = connected_subnets
        {
            let on_connected = subnets.iter().any(|net| net.contains_ip(raw_nh));
            if !on_connected {
                return (RouteDest::Unreachable, None);
            }
        }
        (RouteDest::Unicast(vec![Nexthop::via(raw_nh)]), None)
    }

    /// Processes an incoming BGP UPDATE with RFC 7606 Treat-as-Withdraw semantics.
    ///
    /// Returns `Err((notify_code, notify_subcode))` ONLY when a fatal RFC 4271/7606 error
    /// requires a BGP session reset (e.g. duplicate MP_REACH/MP_UNREACH).
    #[allow(clippy::too_many_arguments)]
    async fn process_incoming_update(
        &self,
        upd: UpdateMessage,
        peer_bgp_id: Ipv4Addr,
        session_peer_as: u32,
        use_4byte_asn: bool,
        local_sock_ip: IpAddr,
        ctx: &ProtocolContext,
        secondary_ch: Option<&ChannelHandle>,
        connected_subnets: Option<&[NetAddr]>,
        adj_rib_in: &mut HashMap<(NetAddr, u32), ImportedBgpRoute>,
        gr_refreshed: Option<&mut HashSet<(NetAddr, u32)>>,
        damper: Option<&Damper>,
    ) -> Result<(), (u8, u8)> {
        let mut gr_refreshed = gr_refreshed;
        let is_ebgp = session_peer_as != self.cfg.local_as;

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
        let mut mp_announced: Vec<(NetAddr, u32)> = Vec::new();
        // BGP-6: Track traditional IPv4 NEXT_HOP separately from MP_REACH_NLRI nexthop
        let mut v4_nexthop: Option<IpAddr> = None;
        let mut mp_nexthop: Option<IpAddr> = None;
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
        let mut large_communities: Vec<(u32, u32, u32)> = Vec::new();
        let mut originator_id: Option<Ipv4Addr> = None;
        let mut cluster_list: Vec<Ipv4Addr> = Vec::new();
        let mut otc: Option<u32> = None;
        let mut unknown_transitive: Vec<(u8, u8, Vec<u8>)> = Vec::new();

        let mut seen_attr_codes: HashSet<u8> = HashSet::new();
        let mut treat_as_withdraw_reason: Option<String> = None;

        for attr in upd.attributes {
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
                PathAttribute::LargeCommunities(_) => ATTR_LARGE_COMMUNITIES,
                PathAttribute::OriginatorId(_) => ATTR_ORIGINATOR_ID,
                PathAttribute::ClusterList(_) => ATTR_CLUSTER_LIST,
                PathAttribute::Otc(_) => ATTR_OTC,
                PathAttribute::MpReachNlri { .. } => ATTR_MP_REACH_NLRI,
                PathAttribute::MpUnreachNlri { .. } => ATTR_MP_UNREACH_NLRI,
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
                PathAttribute::NextHop(v4) => v4_nexthop = Some(IpAddr::V4(v4)),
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
                PathAttribute::LargeCommunities(lc) => large_communities = lc,
                PathAttribute::OriginatorId(id) => {
                    // BGP-7: Ignore ORIGINATOR_ID received on eBGP sessions (matches BIRD2)
                    if !is_ebgp {
                        originator_id = Some(id);
                    }
                }
                PathAttribute::ClusterList(cl) => {
                    // BGP-7: Ignore CLUSTER_LIST received on eBGP sessions (matches BIRD2)
                    if !is_ebgp {
                        cluster_list = cl;
                    }
                }
                PathAttribute::Otc(asn) => otc = Some(asn),
                PathAttribute::MpReachNlri {
                    afi,
                    safi,
                    nexthop,
                    nexthop_ll: _,
                    nlri,
                    path_ids,
                } if (afi == self.afi() || Some(afi) == self.secondary_afi())
                    && safi == SAFI_UNICAST =>
                {
                    mp_nexthop = Some(nexthop);
                    for (idx, pfx) in nlri.into_iter().enumerate() {
                        let pid = path_ids.get(idx).copied().unwrap_or(0);
                        mp_announced.push((pfx, pid));
                    }
                }
                PathAttribute::MpUnreachNlri {
                    afi,
                    safi,
                    withdrawn: mp_withdrawn,
                    path_ids,
                } if (afi == self.afi() || Some(afi) == self.secondary_afi())
                    && safi == SAFI_UNICAST =>
                {
                    for (idx, pfx) in mp_withdrawn.into_iter().enumerate() {
                        let pid = path_ids.get(idx).copied().unwrap_or(0);
                        withdrawn.push((pfx, pid));
                    }
                }
                PathAttribute::MalformedKnown { type_code, reason } => {
                    // BGP-9 / RFC 7606: Attribute-discard for optional non-critical attributes
                    let discard_only = matches!(
                        type_code,
                        ATTR_AGGREGATOR
                            | ATTR_AS4_AGGREGATOR
                            | ATTR_AS4_PATH
                            | ATTR_ATOMIC_AGGREGATE
                    ) || (is_ebgp
                        && matches!(
                            type_code,
                            ATTR_LOCAL_PREF | ATTR_ORIGINATOR_ID | ATTR_CLUSTER_LIST
                        ));
                    if !discard_only && treat_as_withdraw_reason.is_none() {
                        treat_as_withdraw_reason =
                            Some(format!("malformed attr {type_code}: {reason}"));
                    }
                }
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

        let mut all_announced: Vec<(NetAddr, u32, Option<IpAddr>)> =
            Vec::with_capacity(v4_announced.len() + mp_announced.len());
        for (pfx, pid) in v4_announced {
            all_announced.push((pfx, pid, v4_nexthop));
        }
        for (pfx, pid) in mp_announced {
            all_announced.push((pfx, pid, mp_nexthop));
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

        if let Some(reason) = treat_as_withdraw_reason {
            warn!(
                protocol = %self.cfg.name,
                reason = %reason,
                prefixes = all_announced.len(),
                "RFC 7606 treat-as-withdraw applied to malformed UPDATE"
            );
            for &(pfx, pid, _) in &all_announced {
                self.withdraw_path((pfx, pid), ctx, secondary_ch, adj_rib_in, damper)
                    .await;
            }
            return Ok(());
        }

        let (Some(origin), Some(raw_as_path)) = (origin, as_path) else {
            warn!(
                protocol = %self.cfg.name,
                "RFC 7606 treat-as-withdraw: UPDATE missing mandatory ORIGIN/AS_PATH"
            );
            for &(pfx, pid, _) in &all_announced {
                self.withdraw_path((pfx, pid), ctx, secondary_ch, adj_rib_in, damper)
                    .await;
            }
            return Ok(());
        };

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
            for &(pfx, pid, _) in &all_announced {
                self.withdraw_path((pfx, pid), ctx, secondary_ch, adj_rib_in, damper)
                    .await;
            }
            return Ok(());
        }

        // BGP-20 / BIRD2: AS_PATH loop detection applies on BOTH eBGP and iBGP sessions!
        let local_as_occurrences: usize = as_path
            .iter()
            .flat_map(|seg| seg.asns().iter())
            .filter(|&&a| a == self.cfg.local_as)
            .count();
        if local_as_occurrences > usize::from(self.cfg.allow_local_as) {
            debug!(
                protocol = %self.cfg.name,
                local_as = self.cfg.local_as,
                occurrences = local_as_occurrences,
                allowed = self.cfg.allow_local_as,
                "dropping/withdrawing BGP update due to AS_PATH loop"
            );
            for &(pfx, pid, _) in &all_announced {
                self.withdraw_path((pfx, pid), ctx, secondary_ch, adj_rib_in, damper)
                    .await;
            }
            return Ok(());
        }

        // BGP-18: Auto LOCAL_PREF=0 on GRACEFUL_SHUTDOWN is opt-in (default false, matching BIRD2)
        if self.cfg.graceful_shutdown_auto_lp && communities.contains(&COMM_GRACEFUL_SHUTDOWN) {
            local_pref = Some(0);
        }

        // RFC 4456 Route Reflection loop detection (iBGP only; BGP-7 ignores RR attrs on eBGP)
        if !is_ebgp && originator_id == Some(ctx.router_id) {
            debug!(protocol = %self.cfg.name, "dropping/withdrawing BGP update: ORIGINATOR_ID equals local router_id");
            for &(pfx, pid, _) in &all_announced {
                self.withdraw_path((pfx, pid), ctx, secondary_ch, adj_rib_in, damper)
                    .await;
            }
            return Ok(());
        }
        let my_cluster = self.cfg.rr_cluster_id.unwrap_or(ctx.router_id);
        if !is_ebgp && cluster_list.contains(&my_cluster) {
            debug!(protocol = %self.cfg.name, %my_cluster, "dropping/withdrawing BGP update: CLUSTER_LIST loop");
            for &(pfx, pid, _) in &all_announced {
                self.withdraw_path((pfx, pid), ctx, secondary_ch, adj_rib_in, damper)
                    .await;
            }
            return Ok(());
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
                    for &(pfx, pid, _) in &all_announced {
                        self.withdraw_path((pfx, pid), ctx, secondary_ch, adj_rib_in, damper)
                            .await;
                    }
                    return Ok(());
                }
                if stamp_on_absent && otc.is_none() {
                    otc = Some(session_peer_as);
                }
            }

        // RFC 7999 §3.2: a blackhole is for this network only.
        let blackholed = self.is_blackholed(&communities);
        if blackholed
            && !communities
                .iter()
                .any(|c| matches!(*c, COMM_NO_EXPORT | COMM_NO_ADVERTISE))
        {
            communities.push(COMM_NO_EXPORT);
        }
        sanitize_validation_state(&mut ext_communities, is_ebgp);

        let has_external_as = is_ebgp || !as_path.is_empty();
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

            let (dest, igp_metric) = self
                .resolve_bgp_nexthop(ctx, pfx.family(), nh, is_ebgp, connected_subnets)
                .await;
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
                && !matches!(dest, RouteDest::Unicast(_))
            {
                warn!(protocol = %self.cfg.name, %pfx, %nh, "BGP-17: eBGP NEXT_HOP not on connected subnet -> withdrawing");
                self.withdraw_path((pfx, pid), ctx, secondary_ch, adj_rib_in, damper)
                    .await;
                continue;
            }

            let (dest, igp_metric) = if blackholed {
                (RouteDest::Blackhole, None)
            } else {
                (dest, igp_metric)
            };

            let eff_pref = if is_sec_pfx {
                self.cfg.secondary_preference.unwrap_or(100)
            } else {
                self.cfg.preference
            };
            let mut attrs = RouteAttrs::new(eff_pref, RouteSource::Bgp, dest);
            attrs.igp_metric = igp_metric;
            attrs.from = Some(self.cfg.peer_addr);
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpNextHop, ExtAttrValue::Ip(nh));
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpOrigin, ExtAttrValue::U32(origin));
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpAsPath, ExtAttrValue::AsPath(as_path.clone()));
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
                    ExtAttrValue::Communities(communities.clone()),
                );
            }
            if !ext_communities.is_empty() {
                attrs.ext_attrs.insert(
                    ExtAttrKey::BgpExtCommunity,
                    ExtAttrValue::ExtCommunities(ext_communities.clone()),
                );
            }
            if !large_communities.is_empty() {
                attrs.ext_attrs.insert(
                    ExtAttrKey::BgpLargeCommunity,
                    ExtAttrValue::LargeCommunities(large_communities.clone()),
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
                    ExtAttrValue::Ipv4List(cluster_list.clone()),
                );
            }
            if let Some(otc_asn) = otc {
                attrs
                    .ext_attrs
                    .insert(ExtAttrKey::BgpOtc, ExtAttrValue::U32(otc_asn));
            }
            if !unknown_transitive.is_empty() {
                attrs.ext_attrs.insert(
                    ExtAttrKey::BgpUnknownTransitive,
                    ExtAttrValue::RawAttrs(unknown_transitive.clone()),
                );
            }

            let shared_attrs = ctx.interner.intern(attrs);
            let Some(ch) = self.channel_for(pfx, &ctx.channel, secondary_ch) else {
                continue;
            };
            let source_id = RouteSourceId::new(self.cfg.name.clone(), u64::from(pid));
            let entry = RouteEntry::new(pfx, source_id, Arc::clone(&shared_attrs));
            // The next hop as resolved here is not something the peer changed.
            let changed = adj_rib_in
                .get(&(pfx, pid))
                .is_some_and(|old| old.base_entry.attrs.ext_attrs != shared_attrs.ext_attrs);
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
        adj_rib_in: &mut HashMap<(NetAddr, u32), ImportedBgpRoute>,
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

    /// Takes paths out of the routing table or puts them back after their suppression changed.
    async fn apply_damping(
        &self,
        ctx: &ProtocolContext,
        secondary_ch: Option<&ChannelHandle>,
        adj_rib_in: &HashMap<(NetAddr, u32), ImportedBgpRoute>,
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

    /// Re-resolves all Adj-RIB-In routes against `igp_table` / `secondary_igp_table` (BIRD `rt_schedule_nhu`, P0-4 / BGP-22).
    #[allow(clippy::too_many_arguments)]
    async fn refresh_recursive_nexthops(
        &self,
        ctx: &ProtocolContext,
        secondary_ch: Option<&ChannelHandle>,
        is_ebgp: bool,
        connected_subnets: Option<&[NetAddr]>,
        adj_rib_in: &mut HashMap<(NetAddr, u32), ImportedBgpRoute>,
        gr_refreshed: Option<&HashSet<(NetAddr, u32)>>,
        damper: Option<&Damper>,
    ) {
        if (self.cfg.igp_table.is_none() && self.cfg.secondary_igp_table.is_none())
            || adj_rib_in.is_empty()
        {
            return;
        }
        // BGP-22: Deduplicate unique nexthops so full BGP tables make O(unique NHs) lookups, not O(N)
        let mut nh_cache: HashMap<(AddrFamily, IpAddr), (RouteDest, Option<u32>)> = HashMap::new();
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
            let nh_key = (pfx.family(), imp.raw_nexthop);
            let (new_dest, new_metric) = if let Some(cached) = nh_cache.get(&nh_key) {
                cached.clone()
            } else {
                let res = self
                    .resolve_bgp_nexthop(ctx, nh_key.0, nh_key.1, is_ebgp, connected_subnets)
                    .await;
                nh_cache.insert(nh_key, res.clone());
                res
            };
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
        let is_ebgp = self.cfg.peer_as != 0 && self.cfg.local_as != self.cfg.peer_as;
        Arc::new(move |route: &RouteEntry| -> bool {
            if route.attrs.source != RouteSource::Bgp {
                return true;
            }
            if let Some(ExtAttrValue::Communities(comms)) =
                route.attrs.ext_attrs.get(&ExtAttrKey::BgpCommunity)
            {
                if comms.contains(&COMM_NO_ADVERTISE) {
                    return false;
                }
                if is_ebgp
                    && (comms.contains(&COMM_NO_EXPORT)
                        || comms.contains(&COMM_NO_EXPORT_SUBCONFED))
                {
                    return false;
                }
            }
            true
        })
    }

    async fn flush_adj_rib_in(
        &self,
        ctx: &ProtocolContext,
        secondary_ch: Option<&ChannelHandle>,
        adj_rib_in: &mut HashMap<(NetAddr, u32), ImportedBgpRoute>,
    ) {
        if adj_rib_in.is_empty() {
            return;
        }
        let mut had_primary = false;
        let mut had_secondary = false;
        for ((pfx, _), _) in adj_rib_in.drain() {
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
    let mut ifaces = ctx.kernel.list_interfaces().await.ok()?;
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
        }
    }

    async fn run(
        self: Box<Self>,
        mut ctx: ProtocolContext,
        mut cmd_rx: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        // Key Adj-RIB-Out as `prefix -> (optional source -> RouteEntry)` so:
        // - Add-Path TX retains and advertises all paths cleanly.
        // - REV-9: Non-Add-Path peers always select the true best path in O(k log k) per prefix!
        type OutKey = (NetAddr, Option<RouteSourceId>);
        let sec_add_path_rx_cfg = self.cfg.secondary_add_path_rx.unwrap_or(false);
        let sec_add_path_tx_cfg = self.cfg.secondary_add_path_tx.unwrap_or(false);

        let mut adj_rib_out = AdjRibOut::new();
        let mut adj_rib_in: HashMap<(NetAddr, u32), ImportedBgpRoute> = HashMap::new();
        // Also without `damping`, which can be turned on while the session is up.
        let damper = Arc::new(Damper::new(&self.cfg.name, self.cfg.damping));
        let damping_source: Weak<Damper> = Arc::downgrade(&damper);
        ctx.damping.register(&self.cfg.name, damping_source);
        let mut gr_deadline: Option<tokio::time::Instant> = None;
        /// Longest time that routes of a peer which never completes a session are kept.
        const MAX_STALE_TIME: Duration = Duration::from_secs(360);
        let mut stale_since = tokio::time::Instant::now();
        let mut was_established = false;
        let mut bfd_rx = ctx.bfd.subscribe();
        if self.cfg.bfd {
            // BGP-27: Multihop BGP uses RFC 5883 BFD port 4784; single-hop uses RFC 5881 port 3784
            let bfd_port = if self.cfg.multihop.is_some() { 4784 } else { 3784 };
            ctx.bfd.request_session(
                &self.cfg.name,
                BfdSessionRequest {
                    peer: self.cfg.peer_addr,
                    port: bfd_port,
                    min_tx_ms: 100,
                    min_rx_ms: 100,
                    multiplier: 3,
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

        let mut passive_sub = if let Some(addr) = self.cfg.listen_addr {
            match PassivePeerSubscription::register(
                addr,
                (self.cfg.peer_addr, self.cfg.peer_interface.clone()),
                self.cfg.peer_range,
            )
            .await
            {
                Ok(sub) => {
                    info!(protocol = %self.cfg.name, %addr, peer = %self.peer_label(), range = ?self.cfg.peer_range, "BGP registered on shared passive listener");
                    Some(sub)
                }
                Err(err) => {
                    warn!(protocol = %self.cfg.name, %addr, error = %err, "failed binding shared BGP listener");
                    None
                }
            }
        } else {
            None
        };

        let desired_ttl = if self.cfg.ttl_security {
            Some(255u8)
        } else if let Some(hops) = self.cfg.multihop {
            Some(hops.max(1))
        } else if self.is_ebgp() {
            Some(1u8)
        } else {
            None
        };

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
            let open_msg = self.build_open(
                ctx.router_id,
                self.cfg.graceful_notification && was_established,
            );
            let mut dialing: Option<DialFuture> = None;
            let mut outgoing: Option<Handshake> = None;
            let mut incoming: Option<Handshake> = if let Some(gr_stream) = pending_gr_stream.take() {
                apply_bgp_ttl(&gr_stream, desired_ttl);
                Handshake::start(gr_stream, &open_msg).await.ok()
            } else {
                None
            };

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

                if !self.cfg.passive
                    && dialing.is_none()
                    && outgoing.is_none()
                    && incoming.is_none()
                {
                    let peer = (self.cfg.peer_addr, self.cfg.peer_port);
                    let interface = self.cfg.peer_interface.clone();
                    let local_addr = self.cfg.local_addr;
                    dialing = Some(Box::pin(async move {
                        tokio::time::sleep_until(next_dial).await;
                        tokio::time::timeout(
                            HANDSHAKE_TIMEOUT,
                            dial_bgp_tcp(peer, interface, local_addr, desired_ttl),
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

                let gr_timer_fut = async {
                    match gr_deadline {
                        Some(dl) => tokio::time::sleep_until(dl).await,
                        None => std::future::pending::<()>().await,
                    }
                };
                let dial_fut = async {
                    match dialing.as_mut() {
                        Some(fut) => fut.await,
                        None => std::future::pending().await,
                    }
                };
                let accept_fut = async {
                    if let Some(ref mut sub) = passive_sub {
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
                    _ = gr_timer_fut => {
                        warn!(protocol = %self.cfg.name, "Graceful Restart timer expired; sweeping stale routes");
                        let _ = ctx.channel.end_refresh().await;
                        if let Some(ref sec) = secondary_ch {
                            let _ = sec.end_refresh().await;
                        }
                        adj_rib_in.clear();
                        gr_deadline = None;
                    }
                    ev = sec_ev_fut => {
                        if let Some(RouteEvent::RouteChanged { prefix, new, old }) = ev {
                            self.update_adj_rib_out(
                                &ctx.roa_table,
                                &mut adj_rib_out,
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
                                    &mut adj_rib_out,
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
                                let gr_tag = if gr_deadline.is_some() { " [GR-stale]" } else { "" };
                                let _ = reply.send(ProtoStatus {
                                    name: self.cfg.name.clone(),
                                    class: ProtoClass::Bgp,
                                    table: self.cfg.table.clone(),
                                    state: ProtoState::Start,
                                    info: format!("{fsm_state}{gr_tag} peer={} AS{}", self.peer_label(), self.cfg.peer_as),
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
                            Ok(stream) => Handshake::start(stream, &open_msg).await,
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
                            Some(stream) => {
                                let remote_ip = stream.peer_addr().ok().map(|a| a.ip());
                                if incoming.as_ref().is_some_and(|hs| hs.remote_ip != remote_ip) {
                                    // Another member of the same `neighbor range` is mid-handshake
                                    debug!(protocol = %self.cfg.name, ?remote_ip, "BGP handshake already in progress, refusing connection");
                                } else {
                                    // A newer connection from the same peer supersedes a stale one
                                    apply_bgp_ttl(&stream, desired_ttl);
                                    match Handshake::start(stream, &open_msg).await {
                                        Ok(hs) => incoming = Some(hs),
                                        Err(err) => debug!(protocol = %self.cfg.name, error = %err, "failed sending BGP OPEN on accepted connection"),
                                    }
                                }
                            }
                            None => {
                                warn!(protocol = %self.cfg.name, "shared BGP passive listener closed");
                                passive_sub = None;
                            }
                        }
                    }
                    msg = next_handshake_message(&mut outgoing) => {
                        self.on_handshake_message(&mut outgoing, msg, ctx.router_id).await;
                        if outgoing.is_none() {
                            next_dial = tokio::time::Instant::now() + retry_delay;
                            retry_delay = (retry_delay * 2).min(MAX_CONNECT_RETRY);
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
            let session_peer_as = peer_open.effective_as();
            let session_is_ebgp = session_peer_as != self.cfg.local_as;
            let use_4byte_asn = peer_open.supports_4byte_asn();
            let peer_route_refresh = peer_open.supports_route_refresh();
            let peer_enhanced_rr = peer_open.supports_enhanced_route_refresh();

            // BGP-19: Track negotiated state independently for BOTH primary and secondary AFIs
            let primary_afi_negotiated = open_supports_family(&peer_open, self.afi());
            let sec_afi_negotiated = self
                .secondary_afi()
                .filter(|&sa| open_supports_family(&peer_open, sa));
            let is_afi_negotiated = |prefix: NetAddr| -> bool {
                let afi = match prefix {
                    NetAddr::V4(_) => AFI_IPV4,
                    NetAddr::V6(_) => AFI_IPV6,
                };
                (afi == self.afi() && primary_afi_negotiated) || sec_afi_negotiated == Some(afi)
            };

            // BGP-14 / REV-15: Negotiate Add-Path RX and TX independently per address family (IPv4 vs IPv6)
            let v4_ap = peer_open.add_path_flags(AFI_IPV4, SAFI_UNICAST);
            let v6_ap = peer_open.add_path_flags(AFI_IPV6, SAFI_UNICAST);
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
                && peer_open.supports_extended_next_hop(AFI_IPV4, SAFI_UNICAST, AFI_IPV6);
            let rx_opts = BgpCodecOpts::with_per_family(use_4byte_asn, add_path_rx_v4, add_path_rx_v6);
            let tx_opts = BgpCodecOpts::with_per_family(use_4byte_asn, add_path_tx_v4, add_path_tx_v6);
            let add_path_tx_for = |prefix: NetAddr| -> bool {
                match prefix {
                    NetAddr::V4(_) => add_path_tx_v4,
                    NetAddr::V6(_) => add_path_tx_v6,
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
            let peer_gr_fwd_preserved =
                peer_open.graceful_restart_fwd_preserved(self.afi(), SAFI_UNICAST);
            let peer_sec_gr_fwd_preserved = sec_afi_negotiated
                .is_some_and(|sa| peer_open.graceful_restart_fwd_preserved(sa, SAFI_UNICAST));
            let negotiated_hold = self.cfg.hold_time.min(peer_open.hold_time);
            let keepalive_enabled = negotiated_hold > 0;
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
            let mut advertised_to_peer: HashMap<OutKey, u32> = HashMap::new();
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
                if session_is_ebgp && self.cfg.multihop.is_none() {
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
            let mut gr_pending_afis: HashSet<u16> = HashSet::new();
            let mut gr_refreshed: Option<HashSet<(NetAddr, u32)>> = if gr_deadline.is_some() {
                if peer_gr_fwd_preserved && primary_afi_negotiated {
                    gr_pending_afis.insert(self.afi());
                } else {
                    let _ = ctx.channel.end_refresh().await;
                    adj_rib_in.retain(|(p, _), _| p.family() != self.cfg.family);
                }
                if let Some(ref sec) = secondary_ch {
                    if peer_sec_gr_fwd_preserved {
                        if let Some(sa) = sec_afi_negotiated {
                            gr_pending_afis.insert(sa);
                        }
                    } else {
                        let _ = sec.end_refresh().await;
                        if let Some(sf) = self.cfg.secondary_family {
                            adj_rib_in.retain(|(p, _), _| p.family() != sf);
                        }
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
                    // BGP-10: Stop the Restart Timer and switch to long EoR deferral timer (360s min)
                    let eor_wait_secs = u64::from(self.cfg.gr_time).max(360);
                    gr_deadline = Some(tokio::time::Instant::now() + Duration::from_secs(eor_wait_secs));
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
            ctx.bgp_sessions.report_up(BgpSessionInfo {
                proto_name: self.cfg.name.clone(),
                local_addr: local_sock_ip,
                local_port: local_sock_port,
                peer_addr: remote_sock_ip,
                peer_port: remote_sock_port,
                local_as: self.cfg.local_as,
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
            let mut tx_queue = BgpTxQueue::default();
            let mut pending_rr_afis: VecDeque<u16> = VecDeque::new();
            let mut dirty_prefixes: VecDeque<NetAddr> = VecDeque::new();
            let mut dirty_prefix_set: HashSet<NetAddr> = HashSet::new();
            let mut writer_idle: Option<OwnedWriteHalf> = Some(writer);
            let mut writing: Option<WriteFuture> = None;

            // RFC 5291 §6: a peer that is going to send a filter gets no routes before it does.
            let mut orfs: HashMap<u16, PrefixOrf> = HashMap::new();
            for (afi, cfg) in self.orf_configs() {
                let peer = peer_open.prefix_orf_flags(afi, SAFI_UNICAST);
                if cfg.receive && peer & ORF_SEND != 0 {
                    orfs.insert(afi, PrefixOrf::default());
                }
                if peer & ORF_RECEIVE != 0 && !cfg.send.is_empty() {
                    for msg in orf::request(afi, &cfg.send) {
                        let _ = enqueue_bgp_msg(&mut tx_queue, &msg, tx_opts, false);
                    }
                }
            }
            let mut orf_awaited: HashSet<u16> = orfs.keys().copied().collect();

            // Before the first announcement: ROAs may have changed while there was no session.
            let mut last_roa_gen = ctx.roa_table.generation();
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
                initial_markers.push(BgpMessage::Update(self.build_end_of_rib()));
            }
            if let Some(sa) = sec_afi_negotiated
                && !orf_awaited.contains(&sa)
            {
                initial_markers.push(BgpMessage::Update(Self::build_end_of_rib_for(sa)));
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

            loop {
                let mut tx_overflow = false;
                // REV-33 / REV-35 / REV-37: Start the next coalesced Route-Refresh dump ONLY once
                // any active dump, dirty live delta queue, and queued TX bytes have drained.
                if active_dump.is_none()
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
                                safi: SAFI_UNICAST,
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
                                safi: SAFI_UNICAST,
                            }
                        } else {
                            BgpMessage::Update(Self::build_end_of_rib_for(rr_afi))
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
                                        local_sock_ip,
                                        ctx.router_id,
                                        session_peer_as,
                                        tx_opts,
                                        negotiated_ext_nh,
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
                                    local_sock_ip,
                                    ctx.router_id,
                                    session_peer_as,
                                    tx_opts,
                                    negotiated_ext_nh,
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
                                        &mut adj_rib_out,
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
                                            &mut adj_rib_out,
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
                                        .push(self.build_withdraw_update(prefix, old_pid, true));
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
                                            local_sock_ip,
                                            ctx.router_id,
                                            session_peer_as,
                                            tx_opts,
                                            negotiated_ext_nh,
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
                                                        self.build_withdraw_update(
                                                            prefix, old_pid, true,
                                                        ),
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
                                                    local_sock_ip,
                                                    ctx.router_id,
                                                    session_peer_as,
                                                    tx_opts,
                                                    negotiated_ext_nh,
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
                                                            self.build_withdraw_update(
                                                                prefix, 0, false,
                                                            ),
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
                                                self.build_withdraw_update(prefix, 0, false),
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
                                            self.build_withdraw_update(key.0, old_pid, true);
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
                                        let wd = self.build_withdraw_update(key.0, 0, false);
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
                // REV-26: Arm concurrent TCP write of up to 64 KiB batched BGP frames whenever idle
                if writing.is_none()
                    && let Some(batch) = tx_queue.pop_batch(65_536)
                    && let Some(w) = writer_idle.take()
                {
                    writing = Some(Box::pin(write_bytes_owned(w, batch)));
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
                        Some(rx) if session_is_ebgp && self.cfg.multihop.is_none() => rx.recv().await,
                        _ => std::future::pending().await,
                    }
                };
                let nhu_timer_fut = async {
                    match nhu_debounce {
                        Some(dl) => tokio::time::sleep_until(dl).await,
                        None => std::future::pending::<()>().await,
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
                    if let Some(ref mut sub) = passive_sub {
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
                    _ = ctx.cancel.cancelled() => {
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
                            warn!(protocol = %self.cfg.name, error = %err, "REV-26: BGP TCP write failed/timed out -> disconnecting to reconnect");
                            break;
                        }
                    }
                    (reader, msg) = &mut reading => {
                        reading.set(read_owned(reader, rx_opts));
                        incoming_msg = Some(msg);
                    }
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
                        if gr_pending_afis.contains(&self.afi()) {
                            let _ = ctx.channel.end_refresh().await;
                        }
                        if let (Some(sec), Some(sa)) = (&secondary_ch, sec_afi_negotiated)
                            && gr_pending_afis.contains(&sa)
                        {
                            let _ = sec.end_refresh().await;
                        }
                        if let Some(refreshed) = gr_refreshed.take() {
                            adj_rib_in.retain(|key, _| refreshed.contains(key));
                        }
                        gr_pending_afis.clear();
                        gr_deadline = None;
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
                            let peer_reachable = self.cfg.peer_addr.is_loopback()
                                || up.as_ref().is_none_or(|up| self.is_peer_link_up(up));
                            connected_subnets = up.map(subnets_of);
                            if !peer_reachable {
                                warn!(protocol = %self.cfg.name, peer = %self.cfg.peer_addr, "BGP-16: peering interface went down -> tearing down direct eBGP session immediately");
                                clean_shutdown = true;
                                break;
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
                            } else if peer_route_refresh {
                                info!(protocol = %self.cfg.name, roa_gen = cur_gen, "RPKI ROA table changed -> triggering BGP Route-Refresh");
                                if primary_afi_negotiated {
                                    let _ = enqueue_bgp_msg(
                                        &mut tx_queue,
                                        &BgpMessage::RouteRefresh {
                                            afi: self.afi(),
                                            subtype: RR_SUBTYPE_NORMAL,
                                            safi: SAFI_UNICAST,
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
                                            safi: SAFI_UNICAST,
                                        },
                                        tx_opts,
                                        true,
                                    );
                                }
                            } else {
                                debug!(protocol = %self.cfg.name, "RPKI ROA table changed, skipping Route-Refresh (peer did not negotiate RFC 2918)");
                            }
                        }
                    }
                    bfd_ev = bfd_rx.recv(), if self.cfg.bfd => {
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
                    ev = sec_ev_fut => {
                        if let Some(RouteEvent::RouteChanged { prefix, new, old }) = ev {
                            pending_route_change = Some((prefix, new, old, true));
                        }
                    }
                    ev = ctx.channel.recv_event() => {
                        match ev {
                            Some(RouteEvent::RouteChanged { prefix, new, old }) => {
                                pending_route_change = Some((prefix, new, old, false));
                            }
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
                                                safi: SAFI_UNICAST,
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
                                                safi: SAFI_UNICAST,
                                            },
                                            tx_opts,
                                            true,
                                        );
                                    }
                                    let _ = reply.send(Ok(()));
                                } else {
                                    // BGP-28: Report failure when peer does not support Route-Refresh
                                    let _ = reply.send(Err(
                                        "peer did not negotiate BGP Route-Refresh (RFC 2918)".into(),
                                    ));
                                }
                            }
                            Some(ProtoCmd::Shutdown) | None => {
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
                        Ok(BgpMessage::Update(upd)) => {
                            if keepalive_enabled {
                                hold_sleep
                                    .as_mut()
                                    .reset(tokio::time::Instant::now() + hold_duration);
                            }
                            let mut handled_eor = false;
                            if upd.is_end_of_rib_for(self.afi(), SAFI_UNICAST) {
                                handled_eor = true;
                                if gr_pending_afis.remove(&self.afi()) {
                                    info!(protocol = %self.cfg.name, "received primary End-of-RIB -> sweeping primary GR stale routes");
                                    let _ = ctx.channel.end_refresh().await;
                                    if let Some(ref refreshed) = gr_refreshed {
                                        adj_rib_in.retain(|key, _| {
                                            key.0.family() != self.cfg.family || refreshed.contains(key)
                                        });
                                    }
                                    if gr_pending_afis.is_empty() {
                                        gr_deadline = None;
                                        gr_refreshed = None;
                                    }
                                }
                            } else if let Some(sa) = sec_afi_negotiated
                                && upd.is_end_of_rib_for(sa, SAFI_UNICAST)
                            {
                                handled_eor = true;
                                if gr_pending_afis.remove(&sa) {
                                    info!(protocol = %self.cfg.name, afi = sa, "received secondary End-of-RIB -> sweeping secondary GR stale routes");
                                    if let Some(ref sec) = secondary_ch {
                                        let _ = sec.end_refresh().await;
                                    }
                                    if let (Some(refreshed), Some(sf)) =
                                        (&gr_refreshed, self.cfg.secondary_family)
                                    {
                                        adj_rib_in.retain(|key, _| {
                                            key.0.family() != sf || refreshed.contains(key)
                                        });
                                    }
                                    if gr_pending_afis.is_empty() {
                                        gr_deadline = None;
                                        gr_refreshed = None;
                                    }
                                }
                            }
                            if !handled_eor
                                && let Err((code, subcode)) = self
                                    .process_incoming_update(
                                        upd,
                                        peer_bgp_id,
                                        session_peer_as,
                                        use_4byte_asn,
                                        local_sock_ip,
                                        &ctx,
                                        secondary_ch.as_ref(),
                                        connected_subnets.as_deref(),
                                        &mut adj_rib_in,
                                        gr_refreshed.as_mut(),
                                        damper,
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
                            if safi == SAFI_UNICAST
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
                            if (is_primary_rr || is_sec_rr) && safi == SAFI_UNICAST {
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
                                        let gone: Vec<_> = adj_rib_in
                                            .extract_if(|key, imp| {
                                                imp.refresh_pending && Some(key.0.family()) == rr_family
                                            })
                                            .map(|(key, _)| key)
                                            .collect();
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
                                code: 5,
                                subcode: 0, // FSM Error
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
                        &mut adj_rib_out,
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

            // REV-30: Publish true BGP session Down state for BMP
            ctx.bgp_sessions
                .report_down(&self.cfg.name, down_reason, down_notify_pdu.take());

            // RFC 4724 §4.2 / RFC 8538 §4.1: routes still stale from the previous restart do not
            // survive another one, except for a while if both sides expect frequent restarts.
            if let Some(refreshed) = &gr_refreshed {
                if !graceful_notify || stale_since.elapsed() > MAX_STALE_TIME {
                    stale_since = tokio::time::Instant::now();
                    let stale: Vec<_> = adj_rib_in
                        .extract_if(|key, _| !refreshed.contains(key))
                        .map(|(key, _)| key)
                        .collect();
                    for path in stale {
                        self.remove_from_table(path, &ctx, secondary_ch.as_ref()).await;
                    }
                }
            } else {
                stale_since = tokio::time::Instant::now();
            }

            if !clean_shutdown
                && self.cfg.graceful_restart != GracefulRestart::Off
                && peer_gr_time.is_some()
                && !adj_rib_in.is_empty()
            {
                let gr_secs = u64::from(peer_gr_time.unwrap_or(self.cfg.gr_time).max(1));
                info!(protocol = %self.cfg.name, gr_secs, "preserving BGP routes as STALE during Graceful Restart");
                let _ = ctx.channel.begin_refresh().await;
                if let Some(ref sec) = secondary_ch {
                    let _ = sec.begin_refresh().await;
                }
                // A route refresh ends with its session.
                for imp in adj_rib_in.values_mut() {
                    imp.refresh_pending = false;
                }
                gr_deadline = Some(tokio::time::Instant::now() + Duration::from_secs(gr_secs));
            } else {
                self.flush_adj_rib_in(&ctx, secondary_ch.as_ref(), &mut adj_rib_in).await;
                gr_deadline = None;
            }

            next_dial = tokio::time::Instant::now() + retry_delay;
        }

        if self.cfg.bfd {
            ctx.bfd.release_sessions(&self.cfg.name);
        }
        if let Some(sub) = passive_sub {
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
}

#[cfg(test)]
mod listener_tests {
    use super::*;

    fn scoped(ip: &str, scope: u32) -> SocketAddr {
        SocketAddrV6::new(ip.parse().unwrap(), 9, 0, scope).into()
    }

    #[test]
    fn neighbors_with_the_same_link_local_address_are_told_apart_by_interface() {
        let ip: IpAddr = "fe80::1".parse().unwrap();
        let lo = interface_index("lo").unwrap();
        let from = |scope| scoped("fe80::1", scope);
        let (on_lo, _rx1) = mpsc::channel(1);
        let (elsewhere, _rx2) = mpsc::channel(1);
        let mut reg = SharedListenerRegistry {
            peers: HashMap::from([
                ((ip, Some("lo".into())), (1, on_lo.clone())),
                ((ip, Some("no-such-link".into())), (2, elsewhere)),
            ]),
            ranges: Vec::new(),
        };
        assert!(reg.find(from(lo)).unwrap().same_channel(&on_lo));
        assert!(reg.find(from(lo + 1)).is_none());

        // Without an interface, the neighbor may be on any that no other one claims.
        let (anywhere, _rx3) = mpsc::channel(1);
        reg.peers.insert((ip, None), (3, anywhere.clone()));
        assert!(reg.find(from(lo)).unwrap().same_channel(&on_lo));
        assert!(reg.find(from(lo + 1)).unwrap().same_channel(&anywhere));
    }
}
