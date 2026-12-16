//! BGP-4 Finite State Machine, iBGP Split-Horizon, RR, Graceful Restart, BFD, RPKI & Reactive IGP NHU.
//!
//! Analogous to BIRD's `proto/bgp/bgp.c` and `proto/bgp/attrs.c`.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use iris_core::{BfdSessionRequest, ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext};
use iris_filter::RouteFilter;
use iris_rib::{ChannelConfig, ChannelHandle, ChannelLimit, ExportMode, RouteEvent, TableChangeEvent};
use iris_types::{
    AddrFamily, AsPathSegment, BgpRole, ExtAttrKey, ExtAttrValue, NetAddr, Nexthop, ProtoClass,
    RouteAttrs, RouteDest, RouteEntry, RouteSource, RouteSourceId, as_path_first_as, as_path_len,
    as_path_prepend,
};
use socket2::SockRef;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{Mutex, broadcast, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::packet::{
    ADD_PATH_RX, ADD_PATH_TX, AFI_IPV4, AFI_IPV6, AS_TRANS, ATTR_AGGREGATOR, ATTR_AS_PATH,
    ATTR_AS4_AGGREGATOR, ATTR_AS4_PATH, ATTR_ATOMIC_AGGREGATE, ATTR_CLUSTER_LIST, ATTR_COMMUNITIES,
    ATTR_EXT_COMMUNITIES, ATTR_FLAG_OPTIONAL, ATTR_FLAG_PARTIAL, ATTR_FLAG_TRANSITIVE,
    ATTR_LARGE_COMMUNITIES, ATTR_LOCAL_PREF, ATTR_MED, ATTR_MP_REACH_NLRI, ATTR_MP_UNREACH_NLRI,
    ATTR_NEXT_HOP, ATTR_ORIGIN, ATTR_ORIGINATOR_ID, ATTR_OTC, BGP_VERSION, BgpCapability,
    BgpCodecError, BgpCodecOpts, BgpMessage, BgpOrigin, COMM_GRACEFUL_SHUTDOWN, COMM_NO_ADVERTISE,
    COMM_NO_EXPORT,
    COMM_NO_EXPORT_SUBCONFED, NotificationMessage, OpenMessage, PathAttribute, RR_SUBTYPE_BORR,
    RR_SUBTYPE_EORR, RR_SUBTYPE_NORMAL, SAFI_UNICAST, UpdateMessage, pack_announce_updates,
    read_message_opts, write_message, write_message_opts,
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
    pub peer_port: u16,
    pub listen_addr: Option<SocketAddr>,
    pub passive: bool,
    pub local_addr: Option<IpAddr>,
    pub hold_time: u16,
    pub preference: u16,
    pub next_hop_self: bool,
    pub igp_table: Option<String>,
    pub rr_client: bool,
    pub rr_cluster_id: Option<Ipv4Addr>,
    pub graceful_restart: bool,
    pub gr_time: u16,
    pub bfd: bool,
    pub rpki_reload: bool,
    pub keep_filtered: bool,
    pub add_path_rx: bool,
    pub add_path_tx: bool,
    /// Optional eBGP multihop TTL (RFC 4271 default = 1 for direct eBGP; e.g. `Some(64)` for multihop).
    pub multihop: Option<u8>,
    /// RFC 5082 Generalized TTL Security Mechanism (sets outgoing IP TTL / IPv6 Hop Limit = 255).
    pub ttl_security: bool,
    /// RFC 8950 Extended Next Hop Encoding (carry IPv4 unicast NLRI over IPv6 next-hop).
    pub extended_next_hop: bool,
    /// RFC 9234 BGP Role (Provider, Customer, Peer, RsServer, RsClient) enforcing OTC leak prevention.
    pub local_role: Option<BgpRole>,
    /// Maximum allowed occurrences of `local_as` in received eBGP `AS_PATH` (BIRD `allow local as`).
    pub allow_local_as: u8,
    /// RFC 8326 Graceful Shutdown: tag exported routes with `(65535, 0)` so peers drain traffic smoothly.
    pub graceful_shutdown: bool,
    /// Optional CIDR range for dynamic passive BGP peering (`neighbor range <prefix>`).
    pub peer_range: Option<NetAddr>,
    /// Optional secondary routing table for dual-stack single-session MP-BGP (e.g. `master6` alongside `master4`).
    pub secondary_table: Option<String>,
    pub secondary_family: Option<AddrFamily>,
    pub secondary_local_addr: Option<IpAddr>,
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
    peers: HashMap<IpAddr, (u64, mpsc::Sender<TcpStream>)>,
    ranges: Vec<(u64, NetAddr, mpsc::Sender<TcpStream>)>,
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
    peer_ip: IpAddr,
    peer_range: Option<NetAddr>,
    rx: mpsc::Receiver<TcpStream>,
}

impl PassivePeerSubscription {
    async fn register(
        bind_addr: SocketAddr,
        peer_ip: IpAddr,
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
                            let tx = {
                                let guard = state_bg.lock().await;
                                guard
                                    .peers
                                    .get(&remote.ip())
                                    .map(|(_, tx)| tx.clone())
                                    .or_else(|| {
                                        guard
                                            .ranges
                                            .iter()
                                            .filter(|(_, net, _)| net.contains_ip(remote.ip()))
                                            .max_by_key(|(_, net, _)| net.prefix_len())
                                            .map(|(_, _, tx)| tx.clone())
                                    })
                            };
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
                guard.peers.insert(peer_ip, (id, tx));
            }
        }
        Ok(Self {
            id,
            bind_addr,
            peer_ip,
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
                .get(&self.peer_ip)
                .is_some_and(|(id, _)| *id == self.id)
            {
                guard.peers.remove(&self.peer_ip);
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
fn apply_bgp_ttl(stream: &TcpStream, ttl: Option<u8>) {
    let Some(ttl) = ttl else {
        return;
    };
    let sock = SockRef::from(stream);
    match stream.peer_addr() {
        Ok(SocketAddr::V4(_)) => {
            let _ = sock.set_ttl_v4(u32::from(ttl));
        }
        Ok(SocketAddr::V6(_)) => {
            let _ = sock.set_unicast_hops_v6(u32::from(ttl));
        }
        Err(_) => {}
    }
}

/// Dials a BGP TCP peer while honoring optional `local_addr` source binding and TTL/GTSM.
async fn dial_bgp_tcp(
    peer_sock: SocketAddr,
    local_addr: Option<IpAddr>,
    ttl: Option<u8>,
) -> std::io::Result<TcpStream> {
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
            && let Err(err) = sock.bind(SocketAddr::new(src_ip, 0)) {
                debug!(%src_ip, %peer_sock, error = %err, "local_addr not locally bindable; falling back to kernel source selection");
            }
    let stream = sock.connect(peer_sock).await?;
    apply_bgp_ttl(&stream, ttl);
    Ok(stream)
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

/// Reads one message, handing the read half back with it. Reading is not cancel-safe, so the
/// returned future must be kept across `select!` iterations until it completes.
async fn read_owned(
    mut reader: OwnedReadHalf,
    opts: BgpCodecOpts,
) -> (OwnedReadHalf, Result<BgpMessage, BgpCodecError>) {
    let res = read_message_opts(&mut reader, opts).await;
    (reader, res)
}

fn arm_read(reader: OwnedReadHalf) -> ReadFuture {
    Box::pin(read_owned(reader, BgpCodecOpts::new(true, false)))
}

/// One TCP connection going through `OpenSent` / `OpenConfirm`. A peer can have two of these at
/// once (one dialed, one accepted) until RFC 4271 §6.8 collision resolution closes one.
struct Handshake {
    remote_ip: Option<IpAddr>,
    local_ip: Option<IpAddr>,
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
        let remote_ip = stream.peer_addr().ok().map(|a| a.ip());
        let local_ip = stream.local_addr().ok().map(|a| a.ip());
        let (reader, mut writer) = stream.into_split();
        write_message(&mut writer, open, true).await?;
        Ok(Self {
            remote_ip,
            local_ip,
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

/// Stored Adj-RIB-In entry retaining the raw BGP NEXT_HOP IP for reactive IGP NHU re-resolution.
#[derive(Debug, Clone)]
struct ImportedBgpRoute {
    raw_nexthop: IpAddr,
    base_entry: RouteEntry,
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
        if self.cfg.peer_as != 0 && open.effective_as() != self.cfg.peer_as {
            warn!(
                protocol = %self.cfg.name,
                expected = self.cfg.peer_as,
                got = open.effective_as(),
                "BGP peer AS mismatch"
            );
            // Bad Peer AS
            return Err(open_error(2, Vec::new()));
        }
        if open.bgp_id.is_unspecified() || open.bgp_id == router_id {
            warn!(
                protocol = %self.cfg.name,
                peer_bgp_id = %open.bgp_id,
                local_id = %router_id,
                "invalid or duplicate BGP Identifier in OPEN"
            );
            // Bad BGP Identifier
            return Err(open_error(3, Vec::new()));
        }
        if self.cfg.family == AddrFamily::Ipv6 && !open.supports_mp(AFI_IPV6, SAFI_UNICAST) {
            warn!(
                protocol = %self.cfg.name,
                "peer did not negotiate MP-BGP IPv6 Unicast capability"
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
            other => {
                warn!(protocol = %self.cfg.name, state = %hs.state(), ?other, "BGP handshake failed");
            }
        }
        *slot = None;
    }

    fn build_open(&self, router_id: Ipv4Addr) -> BgpMessage {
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
        if self.cfg.graceful_restart {
            let mut afis = vec![(self.afi(), SAFI_UNICAST, false)];
            if let Some(sec_afi) = self.secondary_afi() {
                afis.push((sec_afi, SAFI_UNICAST, false));
            }
            caps.push(BgpCapability::GracefulRestart {
                restart_time: self.cfg.gr_time,
                // RFC 4724: Forwarding State bit MUST be 0 on cold start (process restart without kernel persistence)
                afis,
            });
        }
        let ap_flags = (if self.cfg.add_path_rx { ADD_PATH_RX } else { 0 })
            | (if self.cfg.add_path_tx { ADD_PATH_TX } else { 0 });
        if ap_flags != 0 {
            let mut entries = vec![(self.afi(), SAFI_UNICAST, ap_flags)];
            if let Some(sec_afi) = self.secondary_afi() {
                entries.push((sec_afi, SAFI_UNICAST, ap_flags));
            }
            caps.push(BgpCapability::AddPath(entries));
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
        BgpMessage::Open(OpenMessage {
            version: BGP_VERSION,
            my_as: my_as_16,
            hold_time: self.cfg.hold_time,
            bgp_id: router_id,
            capabilities: caps,
        })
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

    fn build_announce_update(
        &self,
        route: &RouteEntry,
        path_id: u32,
        local_sock_ip: IpAddr,
        router_id: Ipv4Addr,
        opts: BgpCodecOpts,
        extended_next_hop: bool,
    ) -> Option<UpdateMessage> {
        let use_4byte_asn = opts.use_4byte_asn;
        // 1. Never bounce a route back to the peer that sent it
        if route.source.proto_name == self.cfg.name {
            return None;
        }

        // 2. Do not advertise unreachable routes
        if !route.attrs.is_reachable() && route.attrs.source == RouteSource::Bgp {
            return None;
        }

        // 3. RFC 1997 Well-known Communities enforcement
        if let Some(ExtAttrValue::Communities(comms)) =
            route.attrs.ext_attrs.get(&ExtAttrKey::BgpCommunity)
        {
            if comms.contains(&COMM_NO_ADVERTISE) {
                return None;
            }
            if self.is_ebgp()
                && (comms.contains(&COMM_NO_EXPORT) || comms.contains(&COMM_NO_EXPORT_SUBCONFED))
            {
                return None;
            }
        }

        // 3b. RFC 9234 §5 OTC egress route leak prevention
        let existing_otc = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpOtc) {
            Some(ExtAttrValue::U32(asn)) => Some(*asn),
            _ => None,
        };
        let mut outgoing_otc = existing_otc;
        if self.is_ebgp()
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

        if !self.is_ebgp() && route_from_ibgp {
            // Only reflect iBGP -> iBGP if either source or destination is an RR client
            if !self.cfg.rr_client && !route_from_rr_client {
                return None;
            }
        }

        // 5. Preserve AS_PATH segment structure (AS_SET vs AS_SEQUENCE)
        let orig_as_path = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpAsPath) {
            Some(ExtAttrValue::AsPath(segs)) => segs.clone(),
            _ => Vec::new(),
        };
        let orig_as_path_empty = orig_as_path.is_empty();
        let mut as_path = orig_as_path;
        if self.is_ebgp() {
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

        // Preserve original BGP NEXT_HOP on iBGP/RR reflection when next_hop_self is disabled
        // (do NOT substitute the recursively resolved IGP gateway from `route.attrs.dest`).
        let self_nh = if Some(route.prefix.family()) == self.cfg.secondary_family {
            self.cfg
                .secondary_local_addr
                .or(self.cfg.local_addr)
                .unwrap_or(local_sock_ip)
        } else {
            self.cfg.local_addr.unwrap_or(local_sock_ip)
        };
        let nh_ip = if self.is_ebgp() || self.cfg.next_hop_self {
            self_nh
        } else if let Some(ExtAttrValue::Ip(orig_bgp_nh)) =
            route.attrs.ext_attrs.get(&ExtAttrKey::BgpNextHop)
        {
            *orig_bgp_nh
        } else {
            match &route.attrs.dest {
                RouteDest::Unicast(nhs) => nhs
                    .first()
                    .and_then(|n| n.gateway)
                    .unwrap_or(self_nh),
                _ => self_nh,
            }
        };

        if !self.is_ebgp() {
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

        // RFC 4271 §5.1.4: NEVER propagate MED learned from another AS (even via iBGP transit:
        // eBGP -> R1 -> iBGP -> R2 -> eBGP) to any eBGP peer! Only locally originated routes
        // (empty original AS_PATH and not marked BgpMedExternal) may advertise MED to eBGP.
        if let Some(ExtAttrValue::U32(med)) = route.attrs.ext_attrs.get(&ExtAttrKey::BgpMed) {
            let med_external = matches!(
                route.attrs.ext_attrs.get(&ExtAttrKey::BgpMedExternal),
                Some(ExtAttrValue::Bool(true))
            );
            if !self.is_ebgp() || (!med_external && !route_from_ebgp && orig_as_path_empty) {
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

        if let Some(ExtAttrValue::ExtCommunities(ecomms)) =
            route.attrs.ext_attrs.get(&ExtAttrKey::BgpExtCommunity)
        {
            // RFC 4360 §2: bit 6 (0x40) of high-order type octet = 1 means non-transitive -> strip on eBGP
            let filtered: Vec<u64> = if self.is_ebgp() {
                ecomms
                    .iter()
                    .copied()
                    .filter(|ec| (((ec >> 56) as u8) & 0x40) == 0)
                    .collect()
            } else {
                ecomms.clone()
            };
            if !filtered.is_empty() {
                attrs.push(PathAttribute::ExtCommunities(filtered));
            }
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
                    nlri_path_ids: if opts.add_path {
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
                    path_ids: if opts.add_path {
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
                    path_ids: if opts.add_path {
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

    /// Resolves `raw_nh` via `igp_table` HostCache if configured.
    /// When `igp_table` is configured and resolution fails, returns `RouteDest::Unreachable`
    /// (matching BIRD `rte_resolvable` instead of faking reachability!).
    async fn resolve_bgp_nexthop(
        &self,
        ctx: &ProtocolContext,
        raw_nh: IpAddr,
    ) -> (RouteDest, Option<u32>) {
        if let Some(ref igp_name) = self.cfg.igp_table
            && let Some(igp_tbl) = ctx.tables.get(igp_name).await {
                match igp_tbl.resolve_nexthop(raw_nh).await {
                    Ok(host) => return (host.dest, host.igp_metric),
                    Err(_) => return (RouteDest::Unreachable, None),
                }
            }
        (RouteDest::Unicast(vec![Nexthop::via(raw_nh)]), None)
    }

    /// Processes an incoming BGP UPDATE with RFC 7606 Treat-as-Withdraw semantics.
    ///
    /// Returns `Err((notify_code, notify_subcode))` ONLY when a fatal RFC 4271/7606 error
    /// requires a BGP session reset (e.g. unrecognized well-known mandatory attribute).
    #[allow(clippy::too_many_arguments)]
    async fn process_incoming_update(
        &self,
        upd: UpdateMessage,
        peer_bgp_id: Ipv4Addr,
        local_sock_ip: IpAddr,
        ctx: &ProtocolContext,
        secondary_ch: Option<&ChannelHandle>,
        adj_rib_in: &mut HashMap<(NetAddr, u32), ImportedBgpRoute>,
        gr_refreshed: Option<&mut HashSet<(NetAddr, u32)>>,
    ) -> Result<(), (u8, u8)> {
        let mut gr_refreshed = gr_refreshed;

        for (idx, v4) in upd.withdrawn_routes.into_iter().enumerate() {
            let pfx = NetAddr::V4(v4);
            let pid = upd.withdrawn_path_ids.get(idx).copied().unwrap_or(0);
            if adj_rib_in.remove(&(pfx, pid)).is_some()
                && let Some(ch) = self.channel_for(pfx, &ctx.channel, secondary_ch) {
                    let source_id = RouteSourceId::new(self.cfg.name.clone(), u64::from(pid));
                    let _ = ch.withdraw(pfx, source_id).await;
                }
        }

        let mut announced_prefixes: Vec<(NetAddr, u32)> = upd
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
        let mut nexthop_ip: Option<IpAddr> = None;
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
            // RFC 7606 §3(g): duplicate path attributes -> discard subsequent (or treat-as-withdraw for MP)
            if !seen_attr_codes.insert(code) {
                if code == ATTR_MP_REACH_NLRI || code == ATTR_MP_UNREACH_NLRI {
                    return Err((3, 1)); // Malformed Attribute List
                }
                if treat_as_withdraw_reason.is_none() {
                    treat_as_withdraw_reason = Some(format!("duplicate path attribute {code}"));
                }
                continue;
            }

            match attr {
                PathAttribute::Origin(o) => origin = Some(o as u32),
                PathAttribute::AsPath(segs) => as_path = Some(segs),
                PathAttribute::As4Path(segs) => as4_path = Some(segs),
                PathAttribute::NextHop(v4) => nexthop_ip = Some(IpAddr::V4(v4)),
                PathAttribute::Med(m) => med = Some(m),
                PathAttribute::LocalPref(lp) => {
                    // RFC 4271 §5.1.5: ignore LOCAL_PREF received on eBGP sessions
                    if !self.is_ebgp() {
                        local_pref = Some(lp);
                    }
                }
                PathAttribute::AtomicAggregate => atomic_aggregate = true,
                PathAttribute::Aggregator { asn, ip } => aggregator = Some((asn, ip)),
                PathAttribute::As4Aggregator { asn, ip } => as4_aggregator = Some((asn, ip)),
                PathAttribute::Communities(c) => communities = c,
                PathAttribute::ExtCommunities(ec) => ext_communities = ec,
                PathAttribute::LargeCommunities(lc) => large_communities = lc,
                PathAttribute::OriginatorId(id) => originator_id = Some(id),
                PathAttribute::ClusterList(cl) => cluster_list = cl,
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
                    nexthop_ip = Some(nexthop);
                    for (idx, pfx) in nlri.into_iter().enumerate() {
                        let pid = path_ids.get(idx).copied().unwrap_or(0);
                        announced_prefixes.push((pfx, pid));
                    }
                }
                PathAttribute::MpUnreachNlri {
                    afi,
                    safi,
                    withdrawn,
                    path_ids,
                } if (afi == self.afi() || Some(afi) == self.secondary_afi())
                    && safi == SAFI_UNICAST =>
                {
                    for (idx, pfx) in withdrawn.into_iter().enumerate() {
                        let pid = path_ids.get(idx).copied().unwrap_or(0);
                        if adj_rib_in.remove(&(pfx, pid)).is_some()
                            && let Some(ch) = self.channel_for(pfx, &ctx.channel, secondary_ch) {
                                let source_id =
                                    RouteSourceId::new(self.cfg.name.clone(), u64::from(pid));
                                let _ = ch.withdraw(pfx, source_id).await;
                            }
                    }
                }
                PathAttribute::MalformedKnown { type_code, reason } => {
                    // RFC 7606: Attribute-discard for optional non-critical (AGGREGATOR/AS4_AGGREGATOR/AS4_PATH),
                    // Treat-as-withdraw for everything else
                    if type_code != ATTR_AGGREGATOR
                        && type_code != ATTR_AS4_AGGREGATOR
                        && type_code != ATTR_AS4_PATH
                        && treat_as_withdraw_reason.is_none()
                    {
                        treat_as_withdraw_reason =
                            Some(format!("malformed attr {type_code}: {reason}"));
                    }
                }
                PathAttribute::Unknown {
                    flags,
                    type_code,
                    data,
                } => {
                    // RFC 4271 §6.3: unrecognized well-known (non-optional) attribute -> NOTIFICATION 3/2
                    if (flags & ATTR_FLAG_OPTIONAL) == 0 {
                        warn!(
                            protocol = %self.cfg.name,
                            type_code,
                            "unrecognized well-known BGP attribute -> session reset (3/2)"
                        );
                        return Err((3, 2));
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

        if announced_prefixes.is_empty() {
            return Ok(());
        }

        // Helper: RFC 7606 / RFC 4271 §9.1.2.2 implicit withdrawal of previously learned prefixes
        let withdraw_announced = |adj: &mut HashMap<(NetAddr, u32), ImportedBgpRoute>,
                                  prefixes: &[(NetAddr, u32)]|
         -> Vec<(NetAddr, u32)> {
            let mut removed = Vec::new();
            for &(pfx, pid) in prefixes {
                if adj.remove(&(pfx, pid)).is_some() {
                    removed.push((pfx, pid));
                }
            }
            removed
        };

        // Check RFC 7606 treat-as-withdraw condition
        if let Some(reason) = treat_as_withdraw_reason {
            warn!(
                protocol = %self.cfg.name,
                reason = %reason,
                prefixes = announced_prefixes.len(),
                "RFC 7606 treat-as-withdraw applied to malformed UPDATE"
            );
            for (pfx, pid) in withdraw_announced(adj_rib_in, &announced_prefixes) {
                let source_id = RouteSourceId::new(self.cfg.name.clone(), u64::from(pid));
                let _ = ctx.channel.withdraw(pfx, source_id).await;
            }
            return Ok(());
        }

        // Check mandatory attributes (ORIGIN, AS_PATH, NEXT_HOP)
        let (Some(origin), Some(raw_as_path), Some(nh)) = (origin, as_path, nexthop_ip) else {
            warn!(
                protocol = %self.cfg.name,
                "RFC 7606 treat-as-withdraw: UPDATE missing mandatory ORIGIN/AS_PATH/NEXT_HOP"
            );
            for (pfx, pid) in withdraw_announced(adj_rib_in, &announced_prefixes) {
                let source_id = RouteSourceId::new(self.cfg.name.clone(), u64::from(pid));
                let _ = ctx.channel.withdraw(pfx, source_id).await;
            }
            return Ok(());
        };

        // Validate NEXT_HOP syntactically (cannot be 0.0.0.0/::, multicast, or own non-loopback local IP)
        let nh_invalid = nh.is_unspecified()
            || nh.is_multicast()
            || (!local_sock_ip.is_loopback() && nh == local_sock_ip)
            || self.cfg.local_addr == Some(nh);
        if nh_invalid {
            warn!(protocol = %self.cfg.name, %nh, "ignoring/withdrawing UPDATE with invalid NEXT_HOP");
            for (pfx, pid) in withdraw_announced(adj_rib_in, &announced_prefixes) {
                let source_id = RouteSourceId::new(self.cfg.name.clone(), u64::from(pid));
                let _ = ctx.channel.withdraw(pfx, source_id).await;
            }
            return Ok(());
        }

        // RFC 6793 §4.2.3: right-aligned merge of 2-byte AS_PATH with 4-byte AS4_PATH
        let as_path = merge_as_path_and_as4(raw_as_path, as4_path);

        // RFC 6793 §4.2.3: merge 2-byte AGGREGATOR(AS_TRANS) with AS4_AGGREGATOR
        let aggregator = match (aggregator, as4_aggregator) {
            (Some((asn, _)), Some(agg4)) if asn == u32::from(AS_TRANS) => Some(agg4),
            (Some(agg), _) => Some(agg),
            (None, _) => None,
        };

        // RFC 4271 §6.3: on eBGP with fixed peer_as, leftmost AS in AS_PATH MUST match peer_as
        if self.is_ebgp()
            && self.cfg.peer_as != 0
            && as_path_first_as(&as_path) != Some(self.cfg.peer_as)
        {
            warn!(
                protocol = %self.cfg.name,
                expected_as = self.cfg.peer_as,
                got = ?as_path_first_as(&as_path),
                "RFC 7606 treat-as-withdraw: eBGP UPDATE leftmost AS does not match peer_as"
            );
            for (pfx, pid) in withdraw_announced(adj_rib_in, &announced_prefixes) {
                let source_id = RouteSourceId::new(self.cfg.name.clone(), u64::from(pid));
                let _ = ctx.channel.withdraw(pfx, source_id).await;
            }
            return Ok(());
        }

        // eBGP AS_PATH loop detection (RFC 4271 §9.1.2 + BIRD `allow local as`) with implicit withdrawal
        let local_as_occurrences: usize = as_path
            .iter()
            .flat_map(|seg| seg.asns().iter())
            .filter(|&&a| a == self.cfg.local_as)
            .count();
        if self.is_ebgp() && local_as_occurrences > usize::from(self.cfg.allow_local_as) {
            debug!(
                protocol = %self.cfg.name,
                local_as = self.cfg.local_as,
                occurrences = local_as_occurrences,
                allowed = self.cfg.allow_local_as,
                "dropping/withdrawing BGP update due to AS_PATH loop"
            );
            for (pfx, pid) in withdraw_announced(adj_rib_in, &announced_prefixes) {
                let source_id = RouteSourceId::new(self.cfg.name.clone(), u64::from(pid));
                let _ = ctx.channel.withdraw(pfx, source_id).await;
            }
            return Ok(());
        }

        // RFC 8326 §4.2: routes tagged with GRACEFUL_SHUTDOWN (65535:0) get LOCAL_PREF = 0
        if communities.contains(&COMM_GRACEFUL_SHUTDOWN) {
            local_pref = Some(0);
        }

        // RFC 4456 Route Reflection loop detection with implicit withdrawal
        if originator_id == Some(ctx.router_id) {
            debug!(protocol = %self.cfg.name, "dropping/withdrawing BGP update: ORIGINATOR_ID equals local router_id");
            for (pfx, pid) in withdraw_announced(adj_rib_in, &announced_prefixes) {
                let source_id = RouteSourceId::new(self.cfg.name.clone(), u64::from(pid));
                let _ = ctx.channel.withdraw(pfx, source_id).await;
            }
            return Ok(());
        }
        let my_cluster = self.cfg.rr_cluster_id.unwrap_or(ctx.router_id);
        if cluster_list.contains(&my_cluster) {
            debug!(protocol = %self.cfg.name, %my_cluster, "dropping/withdrawing BGP update: CLUSTER_LIST loop");
            for (pfx, pid) in withdraw_announced(adj_rib_in, &announced_prefixes) {
                let source_id = RouteSourceId::new(self.cfg.name.clone(), u64::from(pid));
                let _ = ctx.channel.withdraw(pfx, source_id).await;
            }
            return Ok(());
        }

        // RFC 9234 §5 OTC ingress leak detection and stamping
        if self.is_ebgp()
            && let Some(my_role) = self.cfg.local_role {
                let reject_on_present = matches!(
                    my_role,
                    BgpRole::Provider | BgpRole::Peer | BgpRole::RsServer
                );
                let stamp_on_absent = matches!(
                    my_role,
                    BgpRole::Customer | BgpRole::Peer | BgpRole::RsClient
                );
                // If receiving from Customer or RS-Client (our role is Provider/RsServer), OR
                // receiving from Peer with a foreign OTC (!= peer_as), drop/withdraw as route leak!
                let is_leak = match (my_role, otc) {
                    (BgpRole::Provider | BgpRole::RsServer, Some(_)) => true,
                    (BgpRole::Peer, Some(asn)) if asn != self.cfg.peer_as => true,
                    _ => false,
                };
                if reject_on_present && is_leak {
                    warn!(
                        protocol = %self.cfg.name,
                        %my_role,
                        ?otc,
                        "RFC 9234 route leak detected (unexpected OTC) -> withdrawing"
                    );
                    for (pfx, pid) in withdraw_announced(adj_rib_in, &announced_prefixes) {
                        let source_id = RouteSourceId::new(self.cfg.name.clone(), u64::from(pid));
                        let _ = ctx.channel.withdraw(pfx, source_id).await;
                    }
                    return Ok(());
                }
                if stamp_on_absent && otc.is_none() {
                    otc = Some(self.cfg.peer_as);
                }
            }

        let (dest, igp_metric) = self.resolve_bgp_nexthop(ctx, nh).await;

        let has_external_as = self.is_ebgp() || !as_path.is_empty();
        let mut attrs = RouteAttrs::new(self.cfg.preference, RouteSource::Bgp, dest);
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
            .insert(ExtAttrKey::BgpAsPath, ExtAttrValue::AsPath(as_path));
        attrs.ext_attrs.insert(
            ExtAttrKey::BgpLocalPref,
            ExtAttrValue::U32(local_pref.unwrap_or(100)),
        );
        attrs.ext_attrs.insert(
            ExtAttrKey::BgpIsEbgp,
            ExtAttrValue::Bool(self.is_ebgp()),
        );
        attrs.ext_attrs.insert(
            ExtAttrKey::BgpPeerRouterId,
            ExtAttrValue::Ipv4(peer_bgp_id),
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
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpCommunity, ExtAttrValue::Communities(communities));
        }
        if !ext_communities.is_empty() {
            attrs.ext_attrs.insert(
                ExtAttrKey::BgpExtCommunity,
                ExtAttrValue::ExtCommunities(ext_communities),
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
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpClusterList, ExtAttrValue::Ipv4List(cluster_list));
        }
        if let Some(otc_asn) = otc {
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpOtc, ExtAttrValue::U32(otc_asn));
        }
        if !unknown_transitive.is_empty() {
            attrs.ext_attrs.insert(
                ExtAttrKey::BgpUnknownTransitive,
                ExtAttrValue::RawAttrs(unknown_transitive),
            );
        }

        let shared_attrs = ctx.interner.intern(attrs);
        for (pfx, pid) in announced_prefixes {
            let Some(ch) = self.channel_for(pfx, &ctx.channel, secondary_ch) else {
                continue;
            };
            let source_id = RouteSourceId::new(self.cfg.name.clone(), u64::from(pid));
            let entry = RouteEntry::new(pfx, source_id, Arc::clone(&shared_attrs));
            if ch.update(entry.clone()).await.is_ok() {
                adj_rib_in.insert(
                    (pfx, pid),
                    ImportedBgpRoute {
                        raw_nexthop: nh,
                        base_entry: entry,
                    },
                );
                if let Some(ref mut set) = gr_refreshed {
                    set.insert((pfx, pid));
                }
            }
        }
        Ok(())
    }

    /// Re-resolves all Adj-RIB-In routes against `igp_table` when IGP routes change (BIRD `rt_schedule_nhu`).
    async fn refresh_recursive_nexthops(
        &self,
        ctx: &ProtocolContext,
        adj_rib_in: &mut HashMap<(NetAddr, u32), ImportedBgpRoute>,
    ) {
        if self.cfg.igp_table.is_none() || adj_rib_in.is_empty() {
            return;
        }
        for imp in adj_rib_in.values_mut() {
            let (new_dest, new_metric) = self.resolve_bgp_nexthop(ctx, imp.raw_nexthop).await;
            if imp.base_entry.attrs.dest != new_dest || imp.base_entry.attrs.igp_metric != new_metric
            {
                let mut updated = imp.base_entry.clone();
                let attrs = updated.attrs_mut();
                attrs.dest = new_dest;
                attrs.igp_metric = new_metric;
                updated.attrs = ctx.interner.intern_arc(updated.attrs);
                imp.base_entry = updated.clone();
                let _ = ctx.channel.update(updated).await;
            }
        }
    }

    async fn flush_adj_rib_in(
        &self,
        ctx: &ProtocolContext,
        secondary_ch: Option<&ChannelHandle>,
        adj_rib_in: &mut HashMap<(NetAddr, u32), ImportedBgpRoute>,
    ) {
        for ((pfx, pid), _) in adj_rib_in.drain() {
            if let Some(ch) = self.channel_for(pfx, &ctx.channel, secondary_ch) {
                let source_id = RouteSourceId::new(self.cfg.name.clone(), u64::from(pid));
                let _ = ch.withdraw(pfx, source_id).await;
            }
        }
    }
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
            && !tables.contains(sec) {
                tables.push(sec.clone());
            }
        if let Some(ref igp) = self.cfg.igp_table
            && !tables.contains(igp) {
                tables.push(igp.clone());
            }
        tables
    }

    fn channel_config(&self) -> ChannelConfig {
        ChannelConfig {
            name: self.cfg.name.clone(),
            in_filter: Arc::clone(&self.cfg.in_filter),
            out_filter: Arc::clone(&self.cfg.out_filter),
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
        // Key Adj-RIB-Out by `(prefix, optional source)` so Add-Path TX retains all paths cleanly
        type OutKey = (NetAddr, Option<RouteSourceId>);
        let out_key_of = |prefix: NetAddr, src: &RouteSourceId, multi: bool| -> OutKey {
            if multi {
                (prefix, Some(src.clone()))
            } else {
                (prefix, None)
            }
        };

        let mut adj_rib_out: HashMap<OutKey, RouteEntry> = HashMap::new();
        let mut adj_rib_in: HashMap<(NetAddr, u32), ImportedBgpRoute> = HashMap::new();
        let mut gr_deadline: Option<tokio::time::Instant> = None;
        let mut bfd_rx = ctx.bfd.subscribe();
        if self.cfg.bfd {
            ctx.bfd.request_session(
                &self.cfg.name,
                BfdSessionRequest {
                    peer: self.cfg.peer_addr,
                    port: 3784,
                    min_tx_ms: 100,
                    min_rx_ms: 100,
                    multiplier: 3,
                },
            );
        }
        let mut last_roa_gen = ctx.roa_table.generation();

        // Attach optional secondary RIB channel for dual-stack single-session MP-BGP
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
                        export_enabled: true,
                        export_mode: if self.cfg.add_path_tx {
                            ExportMode::All
                        } else {
                            ExportMode::Optimal
                        },
                        keep_filtered: self.cfg.keep_filtered,
                        import_limit: self.cfg.import_limit,
                    };
                    sec_tbl.attach_channel(sec_cfg).await.ok()
                } else {
                    None
                }
            } else {
                None
            };

        // Subscribe to IGP table changes for reactive Next-Hop Updates (BIRD `rt_schedule_nhu`)
        let mut igp_changes = match &self.cfg.igp_table {
            Some(name) => ctx.tables.get(name).await.map(|t| t.subscribe_changes()),
            None => None,
        };

        debug!(protocol = %self.cfg.name, state = %BgpFsmState::Idle, "BGP FSM initialized");

        let mut passive_sub = if let Some(addr) = self.cfg.listen_addr {
            match PassivePeerSubscription::register(addr, self.cfg.peer_addr, self.cfg.peer_range)
                .await
            {
                Ok(sub) => {
                    info!(protocol = %self.cfg.name, %addr, peer = %self.cfg.peer_addr, range = ?self.cfg.peer_range, "BGP registered on shared passive listener");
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

        let peer_sock = SocketAddr::new(self.cfg.peer_addr, self.cfg.peer_port);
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
            let open_msg = self.build_open(ctx.router_id);
            let mut dialing: Option<DialFuture> = None;
            let mut outgoing: Option<Handshake> = None;
            let mut incoming: Option<Handshake> = None;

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
                            next_dial = tokio::time::Instant::now() + CONNECT_RETRY;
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
                    let local_addr = self.cfg.local_addr;
                    dialing = Some(Box::pin(async move {
                        tokio::time::sleep_until(next_dial).await;
                        tokio::time::timeout(
                            HANDSHAKE_TIMEOUT,
                            dial_bgp_tcp(peer_sock, local_addr, desired_ttl),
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
                            match new {
                                Some(r) => {
                                    let key = out_key_of(prefix, &r.source, self.cfg.add_path_tx);
                                    adj_rib_out.insert(key, r);
                                }
                                None => {
                                    if let Some(old_r) = old {
                                        let key = out_key_of(prefix, &old_r.source, self.cfg.add_path_tx);
                                        adj_rib_out.remove(&key);
                                    } else {
                                        adj_rib_out.retain(|(p, _), _| *p != prefix);
                                    }
                                }
                            }
                        }
                    }
                    ev = ctx.channel.recv_event() => {
                        match ev {
                            Some(RouteEvent::RouteChanged { prefix, new, old }) => {
                                match new {
                                    Some(r) => {
                                        let key = out_key_of(prefix, &r.source, self.cfg.add_path_tx);
                                        adj_rib_out.insert(key, r);
                                    }
                                    None => {
                                        if let Some(old_r) = old {
                                            let key = out_key_of(prefix, &old_r.source, self.cfg.add_path_tx);
                                            adj_rib_out.remove(&key);
                                        } else {
                                            adj_rib_out.retain(|(p, _), _| *p != prefix);
                                        }
                                    }
                                }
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
                                    info: format!("{fsm_state}{gr_tag} peer={} AS{}", self.cfg.peer_addr, self.cfg.peer_as),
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
                                debug!(protocol = %self.cfg.name, %peer_sock, error = %err, "BGP connect failed, retrying");
                                next_dial = tokio::time::Instant::now() + CONNECT_RETRY;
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
                            next_dial = tokio::time::Instant::now() + CONNECT_RETRY;
                        }
                    }
                    msg = next_handshake_message(&mut incoming) => {
                        self.on_handshake_message(&mut incoming, msg, ctx.router_id).await;
                        if incoming.is_none() {
                            next_dial = tokio::time::Instant::now() + CONNECT_RETRY;
                        }
                    }
                }
            };

            let Handshake {
                local_ip,
                mut writer,
                reader: Some(reader),
                peer_open: Some(peer_open),
                ..
            } = established
            else {
                unreachable!("handshake completes only with an OPEN and a KEEPALIVE received");
            };
            let local_sock_ip = local_ip.unwrap_or(IpAddr::V4(ctx.router_id));

            let peer_bgp_id = peer_open.bgp_id;
            let use_4byte_asn = peer_open.supports_4byte_asn();
            let peer_route_refresh = peer_open.supports_route_refresh();
            let peer_enhanced_rr = peer_open.supports_enhanced_route_refresh();
            let peer_ap_flags = peer_open.add_path_flags(self.afi(), SAFI_UNICAST);
            let add_path_rx = self.cfg.add_path_rx && (peer_ap_flags & ADD_PATH_TX) != 0;
            let add_path_tx = self.cfg.add_path_tx && (peer_ap_flags & ADD_PATH_RX) != 0;
            let negotiated_ext_nh = self.cfg.extended_next_hop
                && (self.cfg.family == AddrFamily::Ipv4
                    || self.cfg.secondary_family == Some(AddrFamily::Ipv4))
                && peer_open.supports_extended_next_hop(AFI_IPV4, SAFI_UNICAST, AFI_IPV6);
            let sec_afi_negotiated = self
                .secondary_afi()
                .filter(|&sa| sa == AFI_IPV4 || peer_open.supports_mp(sa, SAFI_UNICAST));
            let rx_opts = BgpCodecOpts::new(use_4byte_asn, add_path_rx);
            let tx_opts = BgpCodecOpts::new(use_4byte_asn, add_path_tx);
            let peer_gr_time = peer_open.graceful_restart_time();
            let peer_gr_fwd_preserved =
                peer_open.graceful_restart_fwd_preserved(self.afi(), SAFI_UNICAST);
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
                peer_as = self.cfg.peer_as,
                peer_id = %peer_bgp_id,
                hold_time = negotiated_hold,
                four_byte_asn = use_4byte_asn,
                add_path_rx,
                add_path_tx,
                graceful_restart = peer_gr_time.is_some(),
                "BGP session Established"
            );

            // Track advertised `(OutKey -> tx_path_id)` over this TCP session so Withdraws are exact
            let mut advertised_to_peer: HashMap<OutKey, u32> = HashMap::new();
            let mut next_tx_path_id: u32 = 1;
            let mut alloc_tx_pid = |key: &OutKey, adv: &HashMap<OutKey, u32>| -> u32 {
                if !add_path_tx {
                    return 0;
                }
                if let Some(&pid) = adv.get(key) {
                    return pid;
                }
                let pid = next_tx_path_id;
                next_tx_path_id = next_tx_path_id.wrapping_add(1).max(1);
                pid
            };
            // RFC 4724 §4.2: on reconnect during Graceful Restart, verify the restarting peer
            // advertised GR with Forwarding State preserved (`F=1`) for our AFI/SAFI; otherwise
            // flush stale routes immediately!
            let mut gr_refreshed: Option<HashSet<(NetAddr, u32)>> = if gr_deadline.is_some() {
                if peer_gr_fwd_preserved {
                    Some(HashSet::new())
                } else {
                    warn!(
                        protocol = %self.cfg.name,
                        "reconnecting BGP peer did not preserve forwarding state (F=0 or no GR cap) -> flushing stale routes immediately"
                    );
                    let _ = ctx.channel.end_refresh().await;
                    adj_rib_in.clear();
                    gr_deadline = None;
                    None
                }
            } else {
                None
            };

            // Initial Adj-RIB-Out dump with NLRI packing (groups routes sharing identical attributes)
            let mut initial_updates = Vec::new();
            let mut pending_adv_keys = Vec::new();
            for (key, route) in &adj_rib_out {
                // If channel used ExportMode::All (config add_path_tx=true) but peer did not negotiate Add-Path,
                // only advertise one path per prefix.
                if !add_path_tx && pending_adv_keys.iter().any(|(k, _): &(OutKey, u32)| k.0 == key.0)
                {
                    continue;
                }
                let pid = alloc_tx_pid(key, &advertised_to_peer);
                if let Some(upd) = self.build_announce_update(
                    route,
                    pid,
                    local_sock_ip,
                    ctx.router_id,
                    tx_opts,
                    negotiated_ext_nh,
                ) {
                    initial_updates.push(upd);
                    pending_adv_keys.push((key.clone(), pid));
                }
            }
            let packed_initial = pack_announce_updates(initial_updates, tx_opts);
            let mut tx_ok = true;
            for upd in packed_initial {
                if write_message_opts(&mut writer, &BgpMessage::Update(upd), tx_opts)
                    .await
                    .is_err()
                {
                    tx_ok = false;
                    break;
                }
            }
            if tx_ok {
                for (key, pid) in pending_adv_keys {
                    advertised_to_peer.insert(key, pid);
                }
                let eor = self.build_end_of_rib();
                let _ = write_message_opts(&mut writer, &BgpMessage::Update(eor), tx_opts).await;
                if let Some(sa) = sec_afi_negotiated {
                    let sec_eor = Self::build_end_of_rib_for(sa);
                    let _ =
                        write_message_opts(&mut writer, &BgpMessage::Update(sec_eor), tx_opts).await;
                }
            }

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
                let nhu_timer_fut = async {
                    match nhu_debounce {
                        Some(dl) => tokio::time::sleep_until(dl).await,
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
                // RFC 4271 §6.8: monitor passive listener during Established to reject colliding duplicates
                let collision_accept_fut = async {
                    if let Some(ref mut sub) = passive_sub {
                        sub.accept().await
                    } else {
                        std::future::pending::<Option<TcpStream>>().await
                    }
                };

                tokio::select! {
                    _ = ctx.cancel.cancelled() => {
                        let _ = write_message(
                            &mut writer,
                            &BgpMessage::Notification(NotificationMessage {
                                code: 6,
                                subcode: 2,
                                data: Vec::new(),
                            }),
                            use_4byte_asn,
                        ).await;
                        self.flush_adj_rib_in(&ctx, secondary_ch.as_ref(), &mut adj_rib_in).await;
                        break 'outer;
                    }
                    colliding = collision_accept_fut => {
                        if let Some(mut dup_stream) = colliding {
                            debug!(protocol = %self.cfg.name, "RFC 4271 §6.8: rejecting colliding inbound BGP connection while Established");
                            let _ = write_message(
                                &mut dup_stream,
                                &BgpMessage::Notification(NotificationMessage {
                                    code: 6,
                                    subcode: 7, // Connection Collision Resolution
                                    data: Vec::new(),
                                }),
                                use_4byte_asn,
                            ).await;
                        }
                    }
                    _ = gr_timer_fut => {
                        warn!(protocol = %self.cfg.name, "Graceful Restart timer expired during Established; sweeping unrefreshed stale routes");
                        let _ = ctx.channel.end_refresh().await;
                        if let Some(refreshed) = gr_refreshed.take() {
                            adj_rib_in.retain(|key, _| refreshed.contains(key));
                        }
                        gr_deadline = None;
                    }
                    _ = &mut hold_sleep, if keepalive_enabled => {
                        warn!(protocol = %self.cfg.name, "BGP hold timer expired");
                        let _ = write_message(
                            &mut writer,
                            &BgpMessage::Notification(NotificationMessage {
                                code: 4,
                                subcode: 0,
                                data: Vec::new(),
                            }),
                            use_4byte_asn,
                        ).await;
                        break;
                    }
                    _ = ka_interval.tick(), if keepalive_enabled => {
                        if write_message(&mut writer, &BgpMessage::Keepalive, use_4byte_asn).await.is_err() {
                            break;
                        }
                    }
                    igp_res = igp_fut => {
                        // Filter out self-originated / BGP-only churn to prevent O(N^2) storms,
                        // handle RecvError::Lagged without dropping updates, and disable on Closed.
                        let is_relevant = |ev: &TableChangeEvent| {
                            ev.source_proto.as_deref() != Some(self.cfg.name.as_str())
                                && ev.source_type != Some(RouteSource::Bgp)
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
                    _ = nhu_timer_fut => {
                        nhu_debounce = None;
                        self.refresh_recursive_nexthops(&ctx, &mut adj_rib_in).await;
                    }
                    _ = rpki_poll.tick(), if self.cfg.rpki_reload => {
                        let cur_gen = ctx.roa_table.generation();
                        if cur_gen != last_roa_gen {
                            last_roa_gen = cur_gen;
                            if peer_route_refresh {
                                info!(protocol = %self.cfg.name, roa_gen = cur_gen, "RPKI ROA table changed -> triggering BGP Route-Refresh");
                                let _ = write_message(
                                    &mut writer,
                                    &BgpMessage::RouteRefresh {
                                        afi: self.afi(),
                                        subtype: RR_SUBTYPE_NORMAL,
                                        safi: SAFI_UNICAST,
                                    },
                                    use_4byte_asn,
                                ).await;
                            } else {
                                debug!(protocol = %self.cfg.name, "RPKI ROA table changed, skipping Route-Refresh (peer did not negotiate RFC 2918)");
                            }
                        }
                    }
                    bfd_ev = bfd_rx.recv(), if self.cfg.bfd => {
                        if let Ok(ev) = bfd_ev
                            && ev.peer == self.cfg.peer_addr && !ev.up {
                                warn!(protocol = %self.cfg.name, peer = %ev.peer, "BFD signaled peer Down -> tearing down BGP immediately");
                                clean_shutdown = true;
                                break;
                            }
                    }
                    (reader, msg) = &mut reading => {
                        reading.set(read_owned(reader, rx_opts));
                        match msg {
                            Ok(BgpMessage::Keepalive) => {
                                if keepalive_enabled {
                                    hold_sleep.as_mut().reset(tokio::time::Instant::now() + hold_duration);
                                }
                            }
                            Ok(BgpMessage::Update(upd)) => {
                                if keepalive_enabled {
                                    hold_sleep.as_mut().reset(tokio::time::Instant::now() + hold_duration);
                                }
                                if upd.is_end_of_rib_for(self.afi(), SAFI_UNICAST) {
                                    if gr_deadline.take().is_some() {
                                        info!(protocol = %self.cfg.name, "received End-of-RIB -> sweeping remaining GR stale routes");
                                        let _ = ctx.channel.end_refresh().await;
                                        if let Some(refreshed) = gr_refreshed.take() {
                                            adj_rib_in.retain(|key, _| refreshed.contains(key));
                                        }
                                    }
                                } else if let Err((code, subcode)) = self
                                    .process_incoming_update(
                                        upd,
                                        peer_bgp_id,
                                        local_sock_ip,
                                        &ctx,
                                        secondary_ch.as_ref(),
                                        &mut adj_rib_in,
                                        gr_refreshed.as_mut(),
                                    )
                                    .await
                                {
                                    let _ = write_message(
                                        &mut writer,
                                        &BgpMessage::Notification(NotificationMessage {
                                            code,
                                            subcode,
                                            data: Vec::new(),
                                        }),
                                        use_4byte_asn,
                                    )
                                    .await;
                                    break;
                                }
                            }
                            Ok(BgpMessage::RouteRefresh { afi, subtype, safi }) => {
                                if keepalive_enabled {
                                    hold_sleep.as_mut().reset(tokio::time::Instant::now() + hold_duration);
                                }
                                if afi == self.afi() && safi == SAFI_UNICAST {
                                    match subtype {
                                        RR_SUBTYPE_NORMAL => {
                                            if peer_enhanced_rr {
                                                let _ = write_message(
                                                    &mut writer,
                                                    &BgpMessage::RouteRefresh {
                                                        afi,
                                                        subtype: RR_SUBTYPE_BORR,
                                                        safi,
                                                    },
                                                    use_4byte_asn,
                                                )
                                                .await;
                                            }
                                            let mut rr_updates = Vec::new();
                                            let mut rr_keys = Vec::new();
                                            for (key, route) in &adj_rib_out {
                                                if !add_path_tx
                                                    && rr_keys
                                                        .iter()
                                                        .any(|(k, _): &(OutKey, u32)| k.0 == key.0)
                                                {
                                                    continue;
                                                }
                                                let pid = alloc_tx_pid(key, &advertised_to_peer);
                                                if let Some(upd) = self.build_announce_update(
                                                    route,
                                                    pid,
                                                    local_sock_ip,
                                                    ctx.router_id,
                                                    tx_opts,
                                                    negotiated_ext_nh,
                                                ) {
                                                    rr_updates.push(upd);
                                                    rr_keys.push((key.clone(), pid));
                                                }
                                            }
                                            for upd in pack_announce_updates(rr_updates, tx_opts) {
                                                let _ = write_message_opts(
                                                    &mut writer,
                                                    &BgpMessage::Update(upd),
                                                    tx_opts,
                                                )
                                                .await;
                                            }
                                            for (key, pid) in rr_keys {
                                                advertised_to_peer.insert(key, pid);
                                            }
                                            if peer_enhanced_rr {
                                                let _ = write_message(
                                                    &mut writer,
                                                    &BgpMessage::RouteRefresh {
                                                        afi,
                                                        subtype: RR_SUBTYPE_EORR,
                                                        safi,
                                                    },
                                                    use_4byte_asn,
                                                )
                                                .await;
                                            } else {
                                                let eor = self.build_end_of_rib();
                                                let _ = write_message_opts(
                                                    &mut writer,
                                                    &BgpMessage::Update(eor),
                                                    tx_opts,
                                                )
                                                .await;
                                            }
                                        }
                                        RR_SUBTYPE_BORR => {
                                            debug!(protocol = %self.cfg.name, "received RFC 7313 BoRR -> marking Adj-RIB-In stale");
                                            let _ = ctx.channel.begin_refresh().await;
                                        }
                                        RR_SUBTYPE_EORR => {
                                            debug!(protocol = %self.cfg.name, "received RFC 7313 EoRR -> sweeping stale routes");
                                            let _ = ctx.channel.end_refresh().await;
                                        }
                                        other => {
                                            debug!(protocol = %self.cfg.name, subtype = other, "ignoring unknown ROUTE_REFRESH subtype");
                                        }
                                    }
                                }
                            }
                            Ok(BgpMessage::Notification(n)) => {
                                if let Some(reason) = n.shutdown_comm() {
                                    warn!(protocol = %self.cfg.name, code = n.code, subcode = n.subcode, reason, "received BGP NOTIFICATION");
                                } else {
                                    warn!(protocol = %self.cfg.name, code = n.code, subcode = n.subcode, "received BGP NOTIFICATION");
                                }
                                clean_shutdown = true;
                                break;
                            }
                            Ok(BgpMessage::Open(_)) => {
                                warn!(protocol = %self.cfg.name, "unexpected OPEN in Established state");
                                let _ = write_message(
                                    &mut writer,
                                    &BgpMessage::Notification(NotificationMessage {
                                        code: 5,
                                        subcode: 0, // FSM Error
                                        data: Vec::new(),
                                    }),
                                    use_4byte_asn,
                                )
                                .await;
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
                                    let _ = write_message(
                                        &mut writer,
                                        &BgpMessage::Notification(NotificationMessage {
                                            code,
                                            subcode,
                                            data: Vec::new(),
                                        }),
                                        use_4byte_asn,
                                    )
                                    .await;
                                }
                                warn!(protocol = %self.cfg.name, error = %err, "BGP TCP session closed");
                                break;
                            }
                        }
                    }
                    ev = sec_ev_fut => {
                        if let Some(RouteEvent::RouteChanged { prefix, new, old }) = ev {
                            match new {
                                Some(route) => {
                                    let key = out_key_of(prefix, &route.source, self.cfg.add_path_tx);
                                    let pid = alloc_tx_pid(&key, &advertised_to_peer);
                                    let upd = if sec_afi_negotiated.is_some() {
                                        self.build_announce_update(
                                            &route,
                                            pid,
                                            local_sock_ip,
                                            ctx.router_id,
                                            tx_opts,
                                            negotiated_ext_nh,
                                        )
                                    } else {
                                        None
                                    };
                                    adj_rib_out.insert(key.clone(), route);
                                    match upd {
                                        Some(upd) => {
                                            if write_message_opts(&mut writer, &BgpMessage::Update(upd), tx_opts).await.is_err() {
                                                break;
                                            }
                                            advertised_to_peer.insert(key, pid);
                                        }
                                        None => {
                                            if let Some(old_pid) = advertised_to_peer.remove(&key) {
                                                let wd = self.build_withdraw_update(prefix, old_pid, add_path_tx);
                                                if write_message_opts(&mut writer, &BgpMessage::Update(wd), tx_opts).await.is_err() {
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                                None => {
                                    let removed_keys: Vec<(OutKey, Option<u32>)> = if let Some(old_r) = old {
                                        let key = out_key_of(prefix, &old_r.source, self.cfg.add_path_tx);
                                        adj_rib_out.remove(&key);
                                        vec![(key.clone(), advertised_to_peer.remove(&key))]
                                    } else {
                                        adj_rib_out.retain(|(p, _), _| *p != prefix);
                                        let keys: Vec<OutKey> = advertised_to_peer
                                            .keys()
                                            .filter(|(p, _)| *p == prefix)
                                            .cloned()
                                            .collect();
                                        keys.into_iter()
                                            .map(|k| {
                                                let pid = advertised_to_peer.remove(&k);
                                                (k, pid)
                                            })
                                            .collect()
                                    };
                                    for (_, maybe_pid) in removed_keys {
                                        if let Some(old_pid) = maybe_pid {
                                            let upd = self.build_withdraw_update(prefix, old_pid, add_path_tx);
                                            if write_message_opts(&mut writer, &BgpMessage::Update(upd), tx_opts).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    ev = ctx.channel.recv_event() => {
                        match ev {
                            Some(RouteEvent::RouteChanged { prefix, new, old }) => {
                                match new {
                                    Some(route) => {
                                        let key = out_key_of(prefix, &route.source, self.cfg.add_path_tx);
                                        let pid = alloc_tx_pid(&key, &advertised_to_peer);
                                        let upd = self.build_announce_update(
                                            &route,
                                            pid,
                                            local_sock_ip,
                                            ctx.router_id,
                                            tx_opts,
                                            negotiated_ext_nh,
                                        );
                                        adj_rib_out.insert(key.clone(), route);
                                        match upd {
                                            Some(upd) => {
                                                if write_message_opts(&mut writer, &BgpMessage::Update(upd), tx_opts).await.is_err() {
                                                    break;
                                                }
                                                advertised_to_peer.insert(key, pid);
                                            }
                                            None => {
                                                // Optimal route switched to a non-exportable route (e.g. peer's own
                                                // route or NO_EXPORT/iBGP split-horizon) -> MUST withdraw if previously sent!
                                                if let Some(old_pid) = advertised_to_peer.remove(&key) {
                                                    let wd = self.build_withdraw_update(prefix, old_pid, add_path_tx);
                                                    if write_message_opts(&mut writer, &BgpMessage::Update(wd), tx_opts).await.is_err() {
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    None => {
                                        let removed_keys: Vec<(OutKey, Option<u32>)> = if let Some(old_r) = old {
                                            let key = out_key_of(prefix, &old_r.source, self.cfg.add_path_tx);
                                            adj_rib_out.remove(&key);
                                            vec![(key.clone(), advertised_to_peer.remove(&key))]
                                        } else {
                                            adj_rib_out.retain(|(p, _), _| *p != prefix);
                                            let keys: Vec<OutKey> = advertised_to_peer
                                                .keys()
                                                .filter(|(p, _)| *p == prefix)
                                                .cloned()
                                                .collect();
                                            keys.into_iter()
                                                .map(|k| {
                                                    let pid = advertised_to_peer.remove(&k);
                                                    (k, pid)
                                                })
                                                .collect()
                                        };
                                        for (_, maybe_pid) in removed_keys {
                                            if let Some(old_pid) = maybe_pid {
                                                let upd = self.build_withdraw_update(prefix, old_pid, add_path_tx);
                                                if write_message_opts(&mut writer, &BgpMessage::Update(upd), tx_opts).await.is_err() {
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            None => break 'outer,
                            _ => {}
                        }
                    }
                    cmd = cmd_rx.recv() => {
                        match cmd {
                            Some(ProtoCmd::GetStatus(reply)) => {
                                let _ = reply.send(ProtoStatus {
                                    name: self.cfg.name.clone(),
                                    class: ProtoClass::Bgp,
                                    table: self.cfg.table.clone(),
                                    state: ProtoState::Up,
                                    info: format!(
                                        "{fsm_state} AS{} (rx:{}, tx:{})",
                                        self.cfg.peer_as,
                                        adj_rib_in.len(),
                                        advertised_to_peer.len()
                                    ),
                                    since,
                                });
                            }
                            Some(ProtoCmd::Reload(reply)) => {
                                if peer_route_refresh {
                                    let _ = write_message(
                                        &mut writer,
                                        &BgpMessage::RouteRefresh {
                                            afi: self.afi(),
                                            subtype: RR_SUBTYPE_NORMAL,
                                            safi: SAFI_UNICAST,
                                        },
                                        use_4byte_asn,
                                    ).await;
                                } else {
                                    debug!(protocol = %self.cfg.name, "skipping Route-Refresh on reload (peer did not negotiate RFC 2918)");
                                }
                                let _ = reply.send(Ok(()));
                            }
                            Some(ProtoCmd::Shutdown) | None => {
                                let cease = NotificationMessage::shutdown_comm_message(
                                    2,
                                    "Iris administrative shutdown",
                                );
                                let _ = write_message(
                                    &mut writer,
                                    &BgpMessage::Notification(cease),
                                    use_4byte_asn,
                                )
                                .await;
                                self.flush_adj_rib_in(&ctx, secondary_ch.as_ref(), &mut adj_rib_in).await;
                                break 'outer;
                            }
                        }
                    }
                }
            }

            if !clean_shutdown
                && self.cfg.graceful_restart
                && peer_gr_time.is_some()
                && !adj_rib_in.is_empty()
            {
                let gr_secs = u64::from(peer_gr_time.unwrap_or(self.cfg.gr_time).max(1));
                info!(protocol = %self.cfg.name, gr_secs, "preserving BGP routes as STALE during Graceful Restart");
                let _ = ctx.channel.begin_refresh().await;
                gr_deadline = Some(tokio::time::Instant::now() + Duration::from_secs(gr_secs));
            } else {
                self.flush_adj_rib_in(&ctx, secondary_ch.as_ref(), &mut adj_rib_in).await;
                gr_deadline = None;
            }

            next_dial = tokio::time::Instant::now() + CONNECT_RETRY;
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
