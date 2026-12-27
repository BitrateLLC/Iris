//! Bidirectional Forwarding Detection (BFD) protocol (RFC 5880).
//!
//! Runs asynchronous UDP control sessions with millisecond-level liveness detection
//! and state-change watch notifications.

mod echo;
pub mod packet;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use iris_auth::BfdAuth;
use iris_core::{
    BfdDetails, BfdRegistry, BfdSessionSnapshot, ProtoCmd, ProtoState, ProtoStatus, Protocol,
    ProtocolContext,
};
use iris_rib::ChannelConfig;
use iris_types::ProtoClass;
use socket2::{Domain, Protocol as SockProtocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tracing::{debug, info, warn};

use crate::echo::EchoTask;
use crate::packet::{BFD_VERSION, BfdControlPacket, BfdState};

#[derive(Debug, Clone)]
pub struct BfdNeighborConfig {
    pub peer_addr: SocketAddr,
    pub min_tx_ms: u32,
    pub min_rx_ms: u32,
    pub multiplier: u8,
    /// `None` uses that of the protocol.
    pub auth: Option<BfdAuth>,
    /// `None` uses that of the protocol.
    pub demand: Option<Duration>,
    /// The neighbor has no BFD, but sends packets back (RFC 9747).
    pub echo: bool,
    /// The interface to it. Only matters for echoes.
    pub interface: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BfdConfig {
    pub name: String,
    pub table: String,
    pub bind_addr: SocketAddr,
    pub neighbors: Vec<BfdNeighborConfig>,
    pub auth: Option<BfdAuth>,
    /// Demand mode: do without periodic packets, but check the path this often.
    pub demand: Option<Duration>,
}

struct SessionState {
    peer: SocketAddr,
    state: BfdState,
    diag: u8,
    my_disc: u32,
    your_disc: u32,
    desired_min_tx_us: u32,
    required_min_rx_us: u32,
    peer_desired_min_tx_us: u32,
    peer_min_rx_us: u32,
    detect_mult: u8,
    peer_detect_mult: u8,
    last_rx: Option<Instant>,
    next_tx: Instant,
    tx_seq: u32,
    auth: Option<BfdAuth>,
    /// `bfd.XmitAuthSeq`, and the packet that it was last used for
    auth_tx: (u32, Option<BfdControlPacket>),
    /// `bfd.RcvAuthSeq`, and when it was received
    auth_rx: Option<(u32, Instant)>,
    demand: Option<Duration>,
    /// The state and the Demand bit that the peer last sent.
    peer_state: BfdState,
    peer_demand: bool,
    /// When the running Poll Sequence began.
    poll_since: Option<Instant>,
    next_poll: Instant,
}

impl SessionState {
    fn new(
        peer: SocketAddr,
        my_disc: u32,
        (min_tx_ms, min_rx_ms, multiplier): (u32, u32, u8),
        auth: Option<BfdAuth>,
        demand: Option<Duration>,
    ) -> Self {
        let min_tx_us = min_tx_ms.saturating_mul(1000).max(10_000);
        let min_rx_us = min_rx_ms.saturating_mul(1000).max(10_000);
        Self {
            peer,
            state: BfdState::Down,
            diag: 0,
            my_disc,
            your_disc: 0,
            desired_min_tx_us: min_tx_us,
            required_min_rx_us: min_rx_us,
            peer_desired_min_tx_us: min_tx_us,
            peer_min_rx_us: min_rx_us,
            detect_mult: multiplier.max(1),
            peer_detect_mult: multiplier.max(1),
            last_rx: None,
            next_tx: Instant::now() - Duration::from_secs(1),
            tx_seq: 0,
            auth,
            auth_tx: (u32::from_ne_bytes(iris_auth::random()), None),
            auth_rx: None,
            demand,
            peer_state: BfdState::Down,
            peer_demand: false,
            poll_since: None,
            next_poll: Instant::now(),
        }
    }

    fn snapshot(&self) -> BfdSessionSnapshot {
        BfdSessionSnapshot {
            peer: self.peer,
            state: self.state.to_string(),
            local_disc: self.my_disc,
            remote_disc: self.your_disc,
            min_tx_ms: self.desired_min_tx_us / 1000,
            min_rx_ms: self.required_min_rx_us / 1000,
            multiplier: self.detect_mult,
            dynamic: false,
            vrf: None,
            details: BfdDetails {
                remote_state: self.peer_state.to_string(),
                diag: self.diag,
                remote_multiplier: self.peer_detect_mult,
                tx_us: self.tx_interval().as_micros() as u32,
                rx_us: self.required_min_rx_us.max(self.peer_desired_min_tx_us),
                detection_us: self.detect_timeout().as_micros() as u32,
                demand: self.in_demand_mode(),
            },
        }
    }

    /// The next packet to send.
    fn packet(&mut self, final_flag: bool) -> Vec<u8> {
        let pkt = self.build_packet(final_flag);
        let meticulous = self.auth.as_ref().is_some_and(|a| a.kind.is_meticulous());
        if meticulous || self.auth_tx.1 != Some(pkt) {
            self.auth_tx = (self.auth_tx.0.wrapping_add(1), Some(pkt));
        }
        pkt.encode_with_auth(self.auth.as_ref(), self.auth_tx.0)
    }

    /// RFC 5880 6.7: whether a received packet is authentic and not a replay.
    fn authenticate(&mut self, buf: &[u8]) -> bool {
        let Some(seq) = BfdControlPacket::authenticate(buf, self.auth.as_ref()) else {
            debug!(peer = %self.peer, "dropping BFD packet that fails authentication");
            return false;
        };
        let (Some(seq), Some(auth)) = (seq, &self.auth) else {
            return true;
        };
        let now = Instant::now();
        // After twice the detection time, the other side may have started again.
        if let Some((last, at)) = self.auth_rx
            && now.duration_since(at) < self.detect_timeout() * 2
        {
            let ahead = seq.wrapping_sub(last);
            if ahead > 3 * u32::from(self.detect_mult) || (ahead == 0 && auth.kind.is_meticulous())
            {
                debug!(peer = %self.peer, seq, last, "dropping replayed BFD packet");
                return false;
            }
        }
        self.auth_rx = Some((seq, now));
        true
    }

    fn tx_interval(&self) -> Duration {
        let us = if self.state == BfdState::Up {
            self.desired_min_tx_us.max(self.peer_min_rx_us)
        } else {
            // BFD-3 / RFC 5880 §6.8.3: transmit no faster than once per second until Up
            self.desired_min_tx_us.max(1_000_000)
        };
        Duration::from_micros(u64::from(us.max(10_000)))
    }

    /// RFC 5880 §6.8.7: periodic transmission ceases when the peer advertises
    /// `required_min_rx_us == 0` or is in Demand mode (Poll/Final exchanges still proceed).
    fn should_transmit_periodic(&self) -> bool {
        self.poll_since.is_some()
            || ((self.peer_min_rx_us > 0 || self.last_rx.is_none())
                && !(self.peer_demand && self.both_up()))
    }

    fn both_up(&self) -> bool {
        self.state == BfdState::Up && self.peer_state == BfdState::Up
    }

    /// Whether this side is in Demand mode. It may only be while both sides are up.
    fn in_demand_mode(&self) -> bool {
        self.demand.is_some() && self.both_up()
    }

    /// Starts a Poll Sequence when it is time to check the path in Demand mode.
    fn poll_if_due(&mut self, now: Instant) {
        if self.in_demand_mode() && self.poll_since.is_none() && now >= self.next_poll {
            self.poll_since = Some(now);
            self.next_tx = now;
        }
    }

    /// Whether the peer is gone. In Demand mode only an unanswered Poll Sequence can tell
    /// (RFC 5880, 6.8.4).
    fn expired(&self, now: Instant) -> bool {
        if self.in_demand_mode() {
            let limit = self.tx_interval() * u32::from(self.detect_mult);
            return self
                .poll_since
                .is_some_and(|t| now.duration_since(t) > limit);
        }
        matches!(self.state, BfdState::Up | BfdState::Init)
            && self
                .last_rx
                .is_some_and(|t| now.duration_since(t) > self.detect_timeout())
    }

    /// RFC 5880 §6.8.7: applies 0–25% jitter (75%..=100% of negotiated TX interval; 75%..=90%
    /// when `detect_mult == 1`) so periodic transmissions do not synchronize or miss deadlines.
    fn schedule_next_tx(&mut self, now: Instant) {
        self.tx_seq = self.tx_seq.wrapping_add(1);
        let base_us = self.tx_interval().as_micros() as u64;
        // Lightweight deterministic pseudo-random mix in [0..=25] (or [10..=25] when detect_mult == 1)
        let hash = self
            .my_disc
            .wrapping_mul(0x9E37_79B9)
            .wrapping_add(self.tx_seq.wrapping_mul(0x85EB_CA6B));
        let max_pct = if self.detect_mult <= 1 { 90u64 } else { 100u64 };
        let span = max_pct - 75 + 1;
        let pct = 75 + (u64::from(hash) % span);
        let jittered_us = (base_us * pct / 100).max(5_000);
        self.next_tx = now + Duration::from_micros(jittered_us);
    }

    /// RFC 5880 §6.8.4: Detection Time = peer.DetectMult * max(local.RequiredMinRx, peer.DesiredMinTx).
    fn detect_timeout(&self) -> Duration {
        let mult = u64::from(self.peer_detect_mult.max(1));
        let interval_us = u64::from(
            self.required_min_rx_us
                .max(self.peer_desired_min_tx_us)
                .max(10_000),
        );
        Duration::from_micros(mult * interval_us)
    }

    fn build_packet(&self, final_flag: bool) -> BfdControlPacket {
        BfdControlPacket {
            version: BFD_VERSION,
            diag: self.diag,
            state: self.state,
            poll: self.poll_since.is_some() && !final_flag,
            final_flag,
            control_plane_independent: false,
            demand: self.in_demand_mode(),
            detect_mult: self.detect_mult,
            my_discriminator: self.my_disc,
            your_discriminator: self.your_disc,
            desired_min_tx_us: self.desired_min_tx_us,
            required_min_rx_us: self.required_min_rx_us,
            required_min_echo_rx_us: 0,
        }
    }

    /// RFC 5880 §6.8.6 state machine transition on receiving a peer control packet.
    /// Returns `Some((prev_state, new_state))` when the session state changes.
    fn on_receive(&mut self, pkt: &BfdControlPacket) -> Option<(BfdState, BfdState)> {
        let prev = self.state;
        let was_in_demand_mode = self.in_demand_mode();
        self.your_disc = pkt.my_discriminator;
        self.peer_state = pkt.state;
        self.peer_demand = pkt.demand;
        if pkt.final_flag && self.poll_since.take().is_some() {
            self.next_poll = Instant::now() + self.demand.unwrap_or_default();
        }
        self.peer_desired_min_tx_us = pkt.desired_min_tx_us;
        self.peer_min_rx_us = pkt.required_min_rx_us;
        self.peer_detect_mult = pkt.detect_mult.max(1);
        self.last_rx = Some(Instant::now());

        match self.state {
            BfdState::AdminDown => {}
            BfdState::Down => match pkt.state {
                BfdState::Down => self.state = BfdState::Init,
                BfdState::Init => self.state = BfdState::Up,
                _ => {}
            },
            BfdState::Init => match pkt.state {
                BfdState::Init | BfdState::Up => self.state = BfdState::Up,
                BfdState::AdminDown => {
                    self.diag = 3; // Neighbor Signaled Session Down
                    self.state = BfdState::Down;
                }
                BfdState::Down => {}
            },
            BfdState::Up => match pkt.state {
                BfdState::AdminDown | BfdState::Down => {
                    self.diag = 3;
                    self.state = BfdState::Down;
                }
                BfdState::Init | BfdState::Up => {}
            },
        }

        if !self.both_up() {
            self.poll_since = None;
        } else if self.in_demand_mode() && !was_in_demand_mode {
            // The peer has to hear of the Demand bit.
            self.next_poll = Instant::now();
        }

        if self.state != prev {
            Some((prev, self.state))
        } else {
            None
        }
    }
}

pub struct BfdProtocol {
    cfg: BfdConfig,
    /// Optional watch channel broadcasting live `peer_ip -> BfdState` map for external subscribers.
    state_tx: Option<watch::Sender<HashMap<IpAddr, BfdState>>>,
}

impl BfdProtocol {
    pub fn new(cfg: BfdConfig) -> Self {
        Self {
            cfg,
            state_tx: None,
        }
    }

    pub fn with_state_watcher(
        cfg: BfdConfig,
    ) -> (Self, watch::Receiver<HashMap<IpAddr, BfdState>>) {
        let (tx, rx) = watch::channel(HashMap::new());
        (
            Self {
                cfg,
                state_tx: Some(tx),
            },
            rx,
        )
    }

    fn publish_states(
        &self,
        sessions: &HashMap<SocketAddr, SessionState>,
        echoes: &HashMap<IpAddr, (BfdState, BfdSessionSnapshot)>,
        static_peers: &HashSet<SocketAddr>,
        bfd: &BfdRegistry,
    ) {
        if let Some(ref tx) = self.state_tx {
            let map = sessions
                .values()
                .map(|s| (s.peer.ip(), s.state))
                .chain(echoes.iter().map(|(peer, (state, _))| (*peer, *state)))
                .collect();
            let _ = tx.send(map);
        }
        let mut snaps: Vec<BfdSessionSnapshot> = sessions
            .values()
            .map(|s| BfdSessionSnapshot {
                dynamic: !static_peers.contains(&s.peer),
                ..s.snapshot()
            })
            .chain(echoes.values().map(|(_, snapshot)| snapshot.clone()))
            .collect();
        snaps.sort_by_key(|s| s.peer);
        bfd.update_snapshots(&self.cfg.name, snaps);
    }

    async fn sync_dynamic_requests(
        &self,
        bfd: &BfdRegistry,
        tx_socket: &UdpSocket,
        tx_is_v6: bool,
        static_peers: &HashSet<SocketAddr>,
        sessions: &mut HashMap<SocketAddr, SessionState>,
        disc_seed: &mut u64,
    ) -> bool {
        let reqs = bfd.active_requests();
        let mut wanted_ips: HashSet<IpAddr> = HashSet::new();
        let mut changed = false;

        for req in reqs {
            wanted_ips.insert(req.peer);
            let mut echoes = self.cfg.neighbors.iter().filter(|n| n.echo);
            let already_tracked = sessions.values().any(|s| s.peer.ip() == req.peer)
                || echoes.any(|n| n.peer_addr.ip() == req.peer);
            if !already_tracked {
                let peer_addr = SocketAddr::new(req.peer, req.port);
                let my_disc = next_random_disc(disc_seed);
                info!(
                    protocol = %self.cfg.name,
                    peer = %peer_addr,
                    "adding dynamic BFD session on protocol request"
                );
                sessions.insert(
                    peer_addr,
                    SessionState::new(
                        peer_addr,
                        my_disc,
                        (
                            req.timers.min_tx_ms,
                            req.timers.min_rx_ms,
                            req.timers.multiplier,
                        ),
                        self.cfg.auth.clone(),
                        self.cfg.demand,
                    ),
                );
                changed = true;
            }
        }

        // Tear down dynamic sessions no longer requested by any protocol
        let to_remove: Vec<SocketAddr> = sessions
            .keys()
            .copied()
            .filter(|addr| !static_peers.contains(addr) && !wanted_ips.contains(&addr.ip()))
            .collect();
        for addr in to_remove {
            if let Some(mut sess) = sessions.remove(&addr) {
                let was_up = sess.state == BfdState::Up;
                sess.state = BfdState::AdminDown;
                let pkt = sess.packet(false);
                let _ = tx_socket
                    .send_to(&pkt, target_addr_for_socket(tx_is_v6, sess.peer))
                    .await;
                if was_up {
                    bfd.notify(sess.peer.ip(), false);
                }
                info!(protocol = %self.cfg.name, peer = %addr, "removed dynamic BFD session");
                changed = true;
            }
        }

        changed
    }
}

/// Generates a non-sequential pseudo-random non-zero BFD discriminator (P0-10).
fn next_random_disc(seed: &mut u64) -> u32 {
    // xorshift64*
    let mut x = *seed;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *seed = x;
    let d = (x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 32) as u32;
    if d == 0 { 1 } else { d }
}

fn init_disc_seed() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15);
    let pid = u64::from(std::process::id());
    let mut s = nanos ^ (pid.wrapping_mul(0xBF58_476D_1CE4_E5B9)) ^ 0x94D0_49BB_1331_11EB;
    if s == 0 {
        s = 0xD1B5_4A32_D192_ED03;
    }
    s
}

/// Applies Linux kernel receive-side GTSM (`IP_MINTTL = 255` / `IPV6_MINHOPCOUNT = 255`) so
/// packets arriving with TTL / Hop Limit < 255 are dropped by the kernel (P0-10 / RFC 5881 §5).
#[cfg(target_os = "linux")]
fn enable_rx_gtsm(sock: &Socket, is_v6: bool) {
    use std::os::unix::io::AsRawFd;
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
            // Also enforce IPv4 IP_MINTTL for dual-stack IPv6 sockets receiving IPv4-mapped packets
            setsockopt(
                sock.as_raw_fd(),
                IPPROTO_IP,
                IP_MINTTL,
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

const BFD_MULTIHOP_PORT: u16 = 4784;

/// Binds a BFD UDP socket. Single-hop sockets (`gtsm = true`) enforce RFC 5881 §5 GTSM
/// (TX TTL/Hop Limit = 255 + RX MINTTL = 255). Multihop sockets (`gtsm = false`, RFC 5883
/// port 4784) skip RX MINTTL so multi-hop BFD packets traversing routers are accepted (REV-7).
fn bind_bfd_socket_opts(
    bind_addr: SocketAddr,
    dual_stack: bool,
    gtsm: bool,
    vrf: Option<&str>,
) -> anyhow::Result<UdpSocket> {
    let domain = match bind_addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(SockProtocol::UDP))?;
    let _ = sock.set_reuse_address(true);
    match bind_addr {
        SocketAddr::V4(_) => {
            if gtsm {
                let _ = sock.set_ttl_v4(255);
                #[cfg(target_os = "linux")]
                enable_rx_gtsm(&sock, false);
            }
        }
        SocketAddr::V6(_) => {
            if dual_stack {
                let _ = sock.set_only_v6(false);
            }
            if gtsm {
                let _ = sock.set_unicast_hops_v6(255);
                let _ = sock.set_ttl_v4(255);
                #[cfg(target_os = "linux")]
                enable_rx_gtsm(&sock, true);
            }
        }
    }
    if let Some(vrf) = vrf {
        sock.bind_device(Some(vrf.as_bytes()))?;
    }
    sock.set_nonblocking(true)?;
    sock.bind(&bind_addr.into())?;
    let std_sock: std::net::UdpSocket = sock.into();
    Ok(UdpSocket::from_std(std_sock)?)
}

/// Binds an RFC 5881 §4 ephemeral source-port TX socket in `49152..=65535` (BFD-5).
fn bind_bfd_tx_socket(bind_addr: SocketAddr, gtsm: bool, vrf: Option<&str>) -> Option<UdpSocket> {
    if bind_addr.port() != crate::packet::BFD_DEFAULT_PORT && bind_addr.port() != BFD_MULTIHOP_PORT
    {
        return None;
    }
    for port in 49152u16..=65535u16 {
        let tx_addr = SocketAddr::new(bind_addr.ip(), port);
        if let Ok(sock) = bind_bfd_socket_opts(
            tx_addr,
            tx_addr.is_ipv6() && tx_addr.ip().is_unspecified(),
            gtsm,
            vrf,
        ) {
            return Some(sock);
        }
    }
    None
}

fn normalize_peer_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

fn target_addr_for_socket(sock_is_v6: bool, peer: SocketAddr) -> SocketAddr {
    match (sock_is_v6, peer) {
        (true, SocketAddr::V4(v4)) => SocketAddr::V6(std::net::SocketAddrV6::new(
            v4.ip().to_ipv6_mapped(),
            v4.port(),
            0,
            0,
        )),
        _ => peer,
    }
}

#[async_trait]
impl Protocol for BfdProtocol {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Bfd
    }

    fn table_name(&self) -> &str {
        &self.cfg.table
    }

    fn channel_config(&self) -> ChannelConfig {
        ChannelConfig {
            name: self.cfg.name.clone(),
            export_enabled: false,
            ..ChannelConfig::new(self.cfg.name.clone())
        }
    }

    async fn run(
        self: Box<Self>,
        ctx: ProtocolContext,
        mut cmd_rx: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        let since = SystemTime::now();
        // BFD-1: When binding wildcard `0.0.0.0:port`, prefer dual-stack `[::]:port` (only_v6=false)
        // so both IPv4 and IPv6 BFD peers are served on a single listener.
        let effective_bind =
            if self.cfg.bind_addr.ip() == IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED) {
                SocketAddr::new(
                    IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                    self.cfg.bind_addr.port(),
                )
            } else {
                self.cfg.bind_addr
            };
        let vrf = ctx.vrf.device();
        let primary_gtsm = self.cfg.bind_addr.port() != BFD_MULTIHOP_PORT;
        let socket = bind_bfd_socket_opts(
            effective_bind,
            effective_bind.is_ipv6() && effective_bind.ip().is_unspecified(),
            primary_gtsm,
            vrf,
        )
        .or_else(|_| bind_bfd_socket_opts(self.cfg.bind_addr, false, primary_gtsm, vrf))?;
        let sock_is_v6 = socket.local_addr()?.is_ipv6();
        // BFD-5: Use an RFC 5881 ephemeral source port (49152-65535) for TX when bound to port 3784/4784
        let tx_ephemeral = bind_bfd_tx_socket(socket.local_addr()?, primary_gtsm, vrf);
        let tx_sock = tx_ephemeral.as_ref().unwrap_or(&socket);
        let tx_is_v6 = tx_sock
            .local_addr()
            .map(|a| a.is_ipv6())
            .unwrap_or(sock_is_v6);

        // REV-7 / RFC 5883: When running on the default single-hop port 3784, ALSO open a
        // multihop listener + TX socket on port 4784 WITHOUT RX GTSM so multihop BGP BFD works!
        let mh_socket = if self.cfg.bind_addr.port() == crate::packet::BFD_DEFAULT_PORT {
            let mh_bind = SocketAddr::new(effective_bind.ip(), BFD_MULTIHOP_PORT);
            bind_bfd_socket_opts(
                mh_bind,
                mh_bind.is_ipv6() && mh_bind.ip().is_unspecified(),
                false,
                vrf,
            )
            .or_else(|_| {
                bind_bfd_socket_opts(
                    SocketAddr::new(self.cfg.bind_addr.ip(), BFD_MULTIHOP_PORT),
                    false,
                    false,
                    vrf,
                )
            })
            .ok()
        } else {
            None
        };
        let mh_tx_ephemeral = mh_socket
            .as_ref()
            .and_then(|s| s.local_addr().ok())
            .and_then(|a| bind_bfd_tx_socket(a, false, vrf));
        let send_for_peer = |peer: SocketAddr| -> (&UdpSocket, bool) {
            if peer.port() == BFD_MULTIHOP_PORT
                && let Some(ref mhs) = mh_socket
            {
                let s = mh_tx_ephemeral.as_ref().unwrap_or(mhs);
                let v6 = s.local_addr().map(|a| a.is_ipv6()).unwrap_or(sock_is_v6);
                return (s, v6);
            }
            (tx_sock, tx_is_v6)
        };
        info!(
            protocol = %self.cfg.name,
            bind = %socket.local_addr()?,
            multihop_4784 = mh_socket.is_some(),
            peers = self.cfg.neighbors.len(),
            "BFD UDP engine started"
        );

        let mut sessions: HashMap<SocketAddr, SessionState> = HashMap::new();
        let mut static_peers: HashSet<SocketAddr> = HashSet::new();
        let mut disc_seed = init_disc_seed();
        let mut echoes: HashMap<IpAddr, (BfdState, BfdSessionSnapshot)> = HashMap::new();
        let (echo_tx, mut echo_rx) = mpsc::channel(16);
        for nb in &self.cfg.neighbors {
            let my_disc = next_random_disc(&mut disc_seed);
            if nb.echo {
                let mut config = nb.clone();
                config.auth = config.auth.or_else(|| self.cfg.auth.clone());
                let task = EchoTask {
                    config,
                    discriminator: my_disc,
                    kernel: Arc::clone(&ctx.kernel),
                    vrf: ctx.vrf.clone(),
                    states: echo_tx.clone(),
                };
                tokio::spawn(task.run());
                continue;
            }
            static_peers.insert(nb.peer_addr);
            sessions.insert(
                nb.peer_addr,
                SessionState::new(
                    nb.peer_addr,
                    my_disc,
                    (nb.min_tx_ms, nb.min_rx_ms, nb.multiplier),
                    nb.auth.clone().or_else(|| self.cfg.auth.clone()),
                    nb.demand.or(self.cfg.demand),
                ),
            );
        }
        let mut req_rx = ctx.bfd.subscribe_requests();
        let _ = self
            .sync_dynamic_requests(
                &ctx.bfd,
                tx_sock,
                tx_is_v6,
                &static_peers,
                &mut sessions,
                &mut disc_seed,
            )
            .await;
        self.publish_states(&sessions, &echoes, &static_peers, &ctx.bfd);

        // Adapt driver tick resolution to the fastest configured neighbor timer (clamped 2ms..=20ms)
        let min_timer_ms = self
            .cfg
            .neighbors
            .iter()
            .map(|n| n.min_tx_ms.min(n.min_rx_ms).max(10))
            .min()
            .unwrap_or(100);
        let tick_ms = (u64::from(min_timer_ms) / 4).clamp(2, 20);
        let mut tick = tokio::time::interval(Duration::from_millis(tick_ms));
        let mut rx_buf = [0u8; 256];
        let mut mh_rx_buf = [0u8; 256];

        loop {
            let mh_recv_fut = async {
                match mh_socket.as_ref() {
                    Some(s) => s.recv_from(&mut mh_rx_buf).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = ctx.cancel.cancelled() => {
                    break;
                }
                Ok(()) = req_rx.changed() => {
                    if self
                        .sync_dynamic_requests(&ctx.bfd, tx_sock, tx_is_v6, &static_peers, &mut sessions, &mut disc_seed)
                        .await
                    {
                        self.publish_states(&sessions, &echoes, &static_peers, &ctx.bfd);
                    }
                }
                Some((state, snapshot)) = echo_rx.recv() => {
                    let peer = snapshot.peer.ip();
                    let before = echoes.insert(peer, (state, snapshot)).map(|(state, _)| state);
                    if state == BfdState::Up {
                        ctx.bfd.notify(peer, true);
                    } else if before == Some(BfdState::Up) {
                        ctx.bfd.notify(peer, false);
                    }
                    self.publish_states(&sessions, &echoes, &static_peers, &ctx.bfd);
                }
                _ = tick.tick() => {
                    let now = Instant::now();
                    let mut changed = false;
                    for sess in sessions.values_mut() {
                        sess.poll_if_due(now);
                        // Check detection timeout
                        if sess.expired(now) {
                                    let was_up = sess.state == BfdState::Up;
                                    warn!(
                                        protocol = %self.cfg.name,
                                        peer = %sess.peer,
                                        "BFD control detection time expired -> Down"
                                    );
                                    sess.state = BfdState::Down;
                                    sess.diag = 1; // Control Detection Time Expired
                                    sess.your_disc = 0;
                                    // BFD-4: Reset peer_min_rx_us & last_rx on timeout so TX resumes
                                    sess.peer_min_rx_us = sess.required_min_rx_us;
                                    sess.last_rx = None;
                                    sess.poll_since = None;
                                    if was_up {
                                        ctx.bfd.notify(sess.peer.ip(), false);
                                    }
                                    changed = true;
                                }

                        // Transmit periodic BFD control packet with RFC 5880 §6.8.7 jitter
                        if now >= sess.next_tx && sess.should_transmit_periodic() {
                            let pkt = sess.packet(false);
                            let (s, s_is_v6) = send_for_peer(sess.peer);
                            if let Err(err) = s.send_to(&pkt, target_addr_for_socket(s_is_v6, sess.peer)).await {
                                debug!(protocol = %self.cfg.name, peer = %sess.peer, error = %err, "BFD send failed");
                            }
                            sess.schedule_next_tx(now);
                        }
                    }
                    if changed {
                        self.publish_states(&sessions, &echoes, &static_peers, &ctx.bfd);
                    }
                }
                recv = mh_recv_fut => {
                    if let Ok((n, raw_src)) = recv
                        && let Ok(pkt) = BfdControlPacket::decode(&mh_rx_buf[..n])
                    {
                        let src_ip = normalize_peer_ip(raw_src.ip());
                        let src = SocketAddr::new(src_ip, BFD_MULTIHOP_PORT);
                        if pkt.your_discriminator == 0
                            && !matches!(pkt.state, BfdState::Down | BfdState::AdminDown)
                        {
                            continue;
                        }
                        let sess_key = if pkt.your_discriminator != 0 {
                            sessions
                                .iter()
                                .find(|(_, s)| {
                                    s.my_disc == pkt.your_discriminator && s.peer.ip() == src_ip
                                })
                                .map(|(k, _)| *k)
                        } else if sessions
                            .get(&src)
                            .is_some_and(|s| matches!(s.state, BfdState::Down | BfdState::AdminDown))
                        {
                            Some(src)
                        } else {
                            sessions
                                .iter()
                                .find(|(_, s)| {
                                    s.peer.ip() == src_ip
                                        && s.peer.port() == BFD_MULTIHOP_PORT
                                        && matches!(s.state, BfdState::Down | BfdState::AdminDown)
                                })
                                .map(|(k, _)| *k)
                        };
                        if let Some(key) = sess_key
                            && let Some(sess) = sessions.get_mut(&key)
                        {
                            if !sess.authenticate(&mh_rx_buf[..n]) {
                                continue;
                            }
                            if matches!(sess.state, BfdState::Up | BfdState::Init)
                                && sess.your_disc != 0
                                && pkt.my_discriminator != sess.your_disc
                            {
                                continue;
                            }
                            let transition = sess.on_receive(&pkt);
                            let (s, s_is_v6) = send_for_peer(sess.peer);
                            if pkt.poll {
                                let reply = sess.packet(true);
                                let _ = s
                                    .send_to(&reply, target_addr_for_socket(s_is_v6, sess.peer))
                                    .await;
                                sess.schedule_next_tx(Instant::now());
                            } else if transition.is_some() {
                                let reply = sess.packet(false);
                                let _ = s
                                    .send_to(&reply, target_addr_for_socket(s_is_v6, sess.peer))
                                    .await;
                                sess.schedule_next_tx(Instant::now());
                            }
                            if let Some((prev_state, new_state)) = transition {
                                info!(
                                    protocol = %self.cfg.name,
                                    peer = %sess.peer,
                                    from = %prev_state,
                                    to = %new_state,
                                    "BFD multihop session state changed"
                                );
                                if new_state == BfdState::Up {
                                    ctx.bfd.notify(sess.peer.ip(), true);
                                } else if prev_state == BfdState::Up {
                                    ctx.bfd.notify(sess.peer.ip(), false);
                                }
                                self.publish_states(&sessions, &echoes, &static_peers, &ctx.bfd);
                            }
                        }
                    }
                }
                recv = socket.recv_from(&mut rx_buf) => {
                    if let Ok((n, raw_src)) = recv
                        && let Ok(pkt) = BfdControlPacket::decode(&rx_buf[..n]) {
                            let src_ip = normalize_peer_ip(raw_src.ip());
                            let src = SocketAddr::new(src_ip, raw_src.port());
                            // RFC 5880 §6.8.6: Your Discriminator == 0 is only valid in Down/AdminDown
                            if pkt.your_discriminator == 0
                                && !matches!(pkt.state, BfdState::Down | BfdState::AdminDown)
                            {
                                continue;
                            }
                            // P0-10: Strict session demux with source IP verification & Up-session protection:
                            // - When your_disc != 0: require matching my_disc AND matching source IP.
                            // - When your_disc == 0: ONLY match a session in Down/AdminDown (never tear down
                            //   an established Init/Up session with a spoofed your_disc==0 Down packet!).
                            let sess_key = if pkt.your_discriminator != 0 {
                                sessions
                                    .iter()
                                    .find(|(_, s)| {
                                        s.my_disc == pkt.your_discriminator
                                            && s.peer.ip() == src_ip
                                    })
                                    .map(|(k, _)| *k)
                            } else if sessions
                                .get(&src)
                                .is_some_and(|s| matches!(s.state, BfdState::Down | BfdState::AdminDown))
                            {
                                Some(src)
                            } else {
                                sessions
                                    .iter()
                                    .find(|(_, s)| {
                                        s.peer.ip() == src_ip
                                            && matches!(s.state, BfdState::Down | BfdState::AdminDown)
                                    })
                                    .map(|(k, _)| *k)
                            };

                            if let Some(key) = sess_key
                                && let Some(sess) = sessions.get_mut(&key) {
                                    if !sess.authenticate(&rx_buf[..n]) {
                                        continue;
                                    }
                                    // P0-10: When Up/Init and peer discriminator is already known, require it to match
                                    if matches!(sess.state, BfdState::Up | BfdState::Init)
                                        && sess.your_disc != 0
                                        && pkt.my_discriminator != sess.your_disc
                                    {
                                        debug!(
                                            protocol = %self.cfg.name,
                                            peer = %sess.peer,
                                            got = pkt.my_discriminator,
                                            expected = sess.your_disc,
                                            "dropping BFD packet with mismatched peer discriminator (P0-10)"
                                        );
                                        continue;
                                    }
                                    let transition = sess.on_receive(&pkt);
                                    // RFC 5880 §6.8.7: Poll (P) requires immediate Final (F) reply
                                    if pkt.poll {
                                        let reply = sess.packet(true);
                                        let _ = tx_sock
                                            .send_to(&reply, target_addr_for_socket(tx_is_v6, sess.peer))
                                            .await;
                                        sess.schedule_next_tx(Instant::now());
                                    } else if transition.is_some() {
                                        let reply = sess.packet(false);
                                        let _ = tx_sock
                                            .send_to(&reply, target_addr_for_socket(tx_is_v6, sess.peer))
                                            .await;
                                        sess.schedule_next_tx(Instant::now());
                                    }

                                    if let Some((prev_state, new_state)) = transition {
                                        info!(
                                            protocol = %self.cfg.name,
                                            peer = %sess.peer,
                                            from = %prev_state,
                                            to = %new_state,
                                            "BFD session state changed"
                                        );
                                        if new_state == BfdState::Up {
                                            ctx.bfd.notify(sess.peer.ip(), true);
                                        } else if prev_state == BfdState::Up {
                                            ctx.bfd.notify(sess.peer.ip(), false);
                                        }
                                        self.publish_states(&sessions, &echoes, &static_peers, &ctx.bfd);
                                    }
                                }
                        }
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(ProtoCmd::GetStatus(reply)) => {
                            let states = sessions.values().map(|s| s.state);
                            let states = states.chain(echoes.values().map(|(state, _)| *state));
                            let up = states.filter(|s| *s == BfdState::Up).count();
                            let _ = reply.send(ProtoStatus {
                                name: self.cfg.name.clone(),
                                class: ProtoClass::Bfd,
                                table: self.cfg.table.clone(),
                                state: ProtoState::Up,
                                info: format!("{up}/{} sessions Up", sessions.len() + echoes.len()),
                                since,
                            });
                        }
                        Some(ProtoCmd::Reload(reply)) => { let _ = reply.send(Ok(())); }
                        Some(ProtoCmd::Shutdown) | None => break,
                    }
                }
            }
        }

        // Send AdminDown notification on BOTH daemon cancellation and explicit ProtoCmd::Shutdown
        for sess in sessions.values_mut() {
            sess.state = BfdState::AdminDown;
            let pkt = sess.packet(false);
            let (s, s_is_v6) = send_for_peer(sess.peer);
            let _ = s
                .send_to(&pkt, target_addr_for_socket(s_is_v6, sess.peer))
                .await;
        }
        ctx.bfd.update_snapshots(&self.cfg.name, Vec::new());

        let _ = ctx.channel.detach().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_core::IrisDaemon;
    use iris_sys::memory::MemoryKernelBackend;
    use iris_types::AddrFamily;
    use std::net::{Ipv4Addr, UdpSocket as StdUdp};

    #[tokio::test]
    async fn two_bfd_peers_converge_to_up_and_detect_shutdown() {
        let p1 = StdUdp::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let p2 = StdUdp::bind("127.0.0.1:0").unwrap().local_addr().unwrap();

        let d1 = IrisDaemon::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Arc::new(MemoryKernelBackend::new()),
        );
        let d2 = IrisDaemon::new(
            Ipv4Addr::new(10, 0, 0, 2),
            Arc::new(MemoryKernelBackend::new()),
        );
        d1.create_table("main4", AddrFamily::Ipv4).await.unwrap();
        d2.create_table("main4", AddrFamily::Ipv4).await.unwrap();

        let auth = None::<BfdAuth>;
        let (bfd1, rx1) = BfdProtocol::with_state_watcher(BfdConfig {
            name: "bfd1".into(),
            table: "main4".into(),
            bind_addr: p1,
            neighbors: vec![BfdNeighborConfig {
                peer_addr: p2,
                min_tx_ms: 50,
                min_rx_ms: 50,
                multiplier: 3,
                auth: None,
                demand: None,
                echo: false,
                interface: None,
            }],
            auth: auth.clone(),
            demand: None,
        });
        let bfd2 = BfdProtocol::new(BfdConfig {
            name: "bfd2".into(),
            table: "main4".into(),
            bind_addr: p2,
            neighbors: vec![BfdNeighborConfig {
                peer_addr: p1,
                min_tx_ms: 50,
                min_rx_ms: 50,
                multiplier: 3,
                auth: None,
                demand: None,
                echo: false,
                interface: None,
            }],
            auth: auth.clone(),
            demand: None,
        });

        d1.spawn_protocol(Box::new(bfd1)).await.unwrap();
        d2.spawn_protocol(Box::new(bfd2)).await.unwrap();

        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(rx1.borrow().get(&p2.ip()), Some(&BfdState::Up));

        // Stop peer 2 -> peer 1 receives AdminDown and drops session to Down
        d2.shutdown().await;
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(rx1.borrow().get(&p2.ip()), Some(&BfdState::Down));

        d1.shutdown().await;
    }

    #[test]
    fn bfd_session_suppresses_periodic_tx_when_peer_min_rx_is_zero() {
        let mut sess = SessionState::new(
            "127.0.0.1:3784".parse().unwrap(),
            100,
            (50, 50, 3),
            None,
            None,
        );
        assert!(sess.should_transmit_periodic());
        let pkt = BfdControlPacket {
            version: BFD_VERSION,
            diag: 0,
            state: BfdState::Init,
            poll: false,
            final_flag: false,
            control_plane_independent: false,
            demand: false,
            detect_mult: 3,
            my_discriminator: 200,
            your_discriminator: 100,
            desired_min_tx_us: 50_000,
            required_min_rx_us: 0,
            required_min_echo_rx_us: 0,
        };
        assert_eq!(sess.on_receive(&pkt), Some((BfdState::Down, BfdState::Up)));
        assert!(!sess.should_transmit_periodic());
    }

    #[test]
    fn rfc5880_demand_mode_polls_instead_of_listening() {
        let peer = "127.0.0.1:3784".parse().unwrap();
        let interval = Some(Duration::from_secs(5));
        let mut a = SessionState::new(peer, 1, (50, 50, 3), None, interval);
        let mut b = SessionState::new(peer, 2, (50, 50, 3), None, None);
        for _ in 0..3 {
            b.on_receive(&a.build_packet(false));
            a.on_receive(&b.build_packet(false));
        }
        let start = Instant::now();
        assert!(a.in_demand_mode() && !b.in_demand_mode());
        a.poll_if_due(start);
        let poll = a.build_packet(false);
        assert!(poll.poll && poll.demand);
        b.on_receive(&poll);
        assert!(!b.should_transmit_periodic());
        let reply = b.build_packet(true);
        assert!(reply.final_flag && !reply.poll);
        a.on_receive(&reply);

        // Silence is fine until a poll stays without an answer.
        let later = start + Duration::from_secs(4);
        a.poll_if_due(later);
        assert!(!a.expired(later) && a.poll_since.is_none());
        let due = start + Duration::from_secs(6);
        a.poll_if_due(due);
        assert!(a.should_transmit_periodic() && !a.expired(due + Duration::from_millis(100)));
        assert!(a.expired(due + Duration::from_millis(200)));
    }

    #[tokio::test]
    async fn dynamic_bfd_session_request_starts_and_cleans_up_session() {
        let p1 = StdUdp::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let p2 = StdUdp::bind("127.0.0.1:0").unwrap().local_addr().unwrap();

        let d1 = IrisDaemon::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Arc::new(MemoryKernelBackend::new()),
        );
        let d2 = IrisDaemon::new(
            Ipv4Addr::new(10, 0, 0, 2),
            Arc::new(MemoryKernelBackend::new()),
        );
        d1.create_table("main4", AddrFamily::Ipv4).await.unwrap();
        d2.create_table("main4", AddrFamily::Ipv4).await.unwrap();

        let auth = Some(BfdAuth {
            kind: iris_auth::BfdAuthType::MeticulousSha1,
            key_id: 1,
            key: "secret".into(),
        });
        // Daemon 1 starts BFD with NO static neighbors; BGP/OSPF will request a dynamic session
        let (bfd1, rx1) = BfdProtocol::with_state_watcher(BfdConfig {
            name: "bfd1".into(),
            table: "main4".into(),
            bind_addr: p1,
            neighbors: Vec::new(),
            auth: auth.clone(),
            demand: None,
        });
        let bfd2 = BfdProtocol::new(BfdConfig {
            name: "bfd2".into(),
            table: "main4".into(),
            bind_addr: p2,
            neighbors: vec![BfdNeighborConfig {
                peer_addr: p1,
                min_tx_ms: 40,
                min_rx_ms: 40,
                multiplier: 3,
                auth: None,
                demand: None,
                echo: false,
                interface: None,
            }],
            auth: auth.clone(),
            demand: None,
        });
        d1.spawn_protocol(Box::new(bfd1)).await.unwrap();
        d2.spawn_protocol(Box::new(bfd2)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(d1.bfd().list_sessions().is_empty());

        // Client protocol requests dynamic session to p2
        d1.bfd().request_session(
            "bgp1",
            iris_core::BfdSessionRequest {
                peer: p2.ip(),
                port: p2.port(),
                timers: iris_types::BfdTimers {
                    min_tx_ms: 40,
                    min_rx_ms: 40,
                    multiplier: 3,
                },
            },
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(rx1.borrow().get(&p2.ip()), Some(&BfdState::Up));
        assert_eq!(d1.bfd().list_sessions().len(), 1);
        assert!(d1.bfd().list_sessions()[0].dynamic);

        // Client protocol shuts down and releases session -> BFD tears it down cleanly
        d1.bfd().release_sessions("bgp1");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(d1.bfd().list_sessions().is_empty());

        d1.shutdown().await;
        d2.shutdown().await;
    }

    #[tokio::test]
    async fn spoofed_down_packet_cannot_tear_down_up_session() {
        let p1 = StdUdp::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let p2 = StdUdp::bind("127.0.0.1:0").unwrap().local_addr().unwrap();

        let d1 = IrisDaemon::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Arc::new(MemoryKernelBackend::new()),
        );
        let d2 = IrisDaemon::new(
            Ipv4Addr::new(10, 0, 0, 2),
            Arc::new(MemoryKernelBackend::new()),
        );
        d1.create_table("main4", AddrFamily::Ipv4).await.unwrap();
        d2.create_table("main4", AddrFamily::Ipv4).await.unwrap();

        let auth = None::<BfdAuth>;
        let (bfd1, rx1) = BfdProtocol::with_state_watcher(BfdConfig {
            name: "bfd1".into(),
            table: "main4".into(),
            bind_addr: p1,
            neighbors: vec![BfdNeighborConfig {
                peer_addr: p2,
                min_tx_ms: 40,
                min_rx_ms: 40,
                multiplier: 3,
                auth: None,
                demand: None,
                echo: false,
                interface: None,
            }],
            auth: auth.clone(),
            demand: None,
        });
        let bfd2 = BfdProtocol::new(BfdConfig {
            name: "bfd2".into(),
            table: "main4".into(),
            bind_addr: p2,
            neighbors: vec![BfdNeighborConfig {
                peer_addr: p1,
                min_tx_ms: 40,
                min_rx_ms: 40,
                multiplier: 3,
                auth: None,
                demand: None,
                echo: false,
                interface: None,
            }],
            auth: auth.clone(),
            demand: None,
        });
        d1.spawn_protocol(Box::new(bfd1)).await.unwrap();
        d2.spawn_protocol(Box::new(bfd2)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(rx1.borrow().get(&p2.ip()), Some(&BfdState::Up));

        // P0-10: Attacker sends a Down packet with your_disc=0 and TTL=64 (and even TTL=255!)
        let attacker = StdUdp::bind("127.0.0.1:0").unwrap();
        let spoof_zero_disc = BfdControlPacket {
            version: BFD_VERSION,
            diag: 0,
            state: BfdState::Down,
            poll: false,
            final_flag: false,
            control_plane_independent: false,
            demand: false,
            detect_mult: 3,
            my_discriminator: 0xDEAD_BEEF,
            your_discriminator: 0,
            desired_min_tx_us: 100_000,
            required_min_rx_us: 100_000,
            required_min_echo_rx_us: 0,
        }
        .encode();
        attacker.set_ttl(64).unwrap();
        attacker.send_to(&spoof_zero_disc, p1).unwrap();
        attacker.set_ttl(255).unwrap();
        attacker.send_to(&spoof_zero_disc, p1).unwrap();

        // Even guessing my_disc with wrong peer my_discriminator MUST be rejected while Up!
        let local_disc = d1.bfd().list_sessions()[0].local_disc;
        let spoof_wrong_peer_disc = BfdControlPacket {
            version: BFD_VERSION,
            diag: 0,
            state: BfdState::Down,
            poll: false,
            final_flag: false,
            control_plane_independent: false,
            demand: false,
            detect_mult: 3,
            my_discriminator: 0xCAFE_BABE,
            your_discriminator: local_disc,
            desired_min_tx_us: 100_000,
            required_min_rx_us: 100_000,
            required_min_echo_rx_us: 0,
        }
        .encode();
        attacker.send_to(&spoof_wrong_peer_disc, p1).unwrap();

        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(
            rx1.borrow().get(&p2.ip()),
            Some(&BfdState::Up),
            "P0-10: spoofed Down packets must NOT tear down Up BFD session"
        );

        d1.shutdown().await;
        d2.shutdown().await;
    }
}
