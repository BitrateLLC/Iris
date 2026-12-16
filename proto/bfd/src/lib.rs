//! Bidirectional Forwarding Detection (BFD) protocol (RFC 5880).
//!
//! Analogous to BIRD's `proto/bfd`. Runs asynchronous UDP control sessions with
//! millisecond-level liveness detection and state-change watch notifications.

pub mod packet;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use iris_core::{
    BfdRegistry, BfdSessionSnapshot, ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext,
};
use iris_rib::ChannelConfig;
use iris_types::ProtoClass;
use socket2::{Domain, Protocol as SockProtocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tracing::{debug, info, warn};

use crate::packet::{BFD_VERSION, BfdControlPacket, BfdState};

#[derive(Debug, Clone)]
pub struct BfdNeighborConfig {
    pub peer_addr: SocketAddr,
    pub min_tx_ms: u32,
    pub min_rx_ms: u32,
    pub multiplier: u8,
}

#[derive(Debug, Clone)]
pub struct BfdConfig {
    pub name: String,
    pub table: String,
    pub bind_addr: SocketAddr,
    pub neighbors: Vec<BfdNeighborConfig>,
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
}

impl SessionState {
    fn tx_interval(&self) -> Duration {
        let us = if self.state == BfdState::Up {
            self.desired_min_tx_us.max(self.peer_min_rx_us)
        } else {
            self.desired_min_tx_us.max(100_000)
        };
        Duration::from_micros(u64::from(us.max(10_000)))
    }

    /// RFC 5880 §6.8.7: periodic transmission ceases when the peer advertises
    /// `required_min_rx_us == 0` (Poll/Final exchanges still proceed).
    fn should_transmit_periodic(&self) -> bool {
        self.peer_min_rx_us > 0 || self.last_rx.is_none()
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
            poll: false,
            final_flag,
            control_plane_independent: false,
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
        self.your_disc = pkt.my_discriminator;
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

    fn publish_states(&self, sessions: &HashMap<SocketAddr, SessionState>, static_peers: &HashSet<SocketAddr>, bfd: &BfdRegistry) {
        if let Some(ref tx) = self.state_tx {
            let map = sessions
                .values()
                .map(|s| (s.peer.ip(), s.state))
                .collect();
            let _ = tx.send(map);
        }
        let mut snaps: Vec<BfdSessionSnapshot> = sessions
            .values()
            .map(|s| BfdSessionSnapshot {
                peer: s.peer,
                state: s.state.to_string(),
                local_disc: s.my_disc,
                remote_disc: s.your_disc,
                min_tx_ms: s.desired_min_tx_us / 1000,
                min_rx_ms: s.required_min_rx_us / 1000,
                multiplier: s.detect_mult,
                dynamic: !static_peers.contains(&s.peer),
            })
            .collect();
        snaps.sort_by_key(|s| s.peer);
        bfd.update_snapshots(snaps);
    }

    async fn sync_dynamic_requests(
        &self,
        bfd: &BfdRegistry,
        socket: &UdpSocket,
        static_peers: &HashSet<SocketAddr>,
        sessions: &mut HashMap<SocketAddr, SessionState>,
        next_disc: &mut u32,
    ) -> bool {
        let reqs = bfd.active_requests();
        let mut wanted_ips: HashSet<IpAddr> = HashSet::new();
        let mut changed = false;

        for req in reqs {
            wanted_ips.insert(req.peer);
            let already_tracked = sessions.values().any(|s| s.peer.ip() == req.peer);
            if !already_tracked {
                let peer_addr = SocketAddr::new(req.peer, req.port);
                let my_disc = *next_disc;
                *next_disc = next_disc.wrapping_add(1).max(1);
                info!(
                    protocol = %self.cfg.name,
                    peer = %peer_addr,
                    "adding dynamic BFD session on protocol request"
                );
                sessions.insert(
                    peer_addr,
                    SessionState {
                        peer: peer_addr,
                        state: BfdState::Down,
                        diag: 0,
                        my_disc,
                        your_disc: 0,
                        desired_min_tx_us: req.min_tx_ms.saturating_mul(1000).max(10_000),
                        required_min_rx_us: req.min_rx_ms.saturating_mul(1000).max(10_000),
                        peer_desired_min_tx_us: req.min_tx_ms.saturating_mul(1000).max(10_000),
                        peer_min_rx_us: req.min_rx_ms.saturating_mul(1000).max(10_000),
                        detect_mult: req.multiplier.max(1),
                        peer_detect_mult: req.multiplier.max(1),
                        last_rx: None,
                        next_tx: Instant::now() - Duration::from_secs(1),
                        tx_seq: 0,
                    },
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
                let pkt = sess.build_packet(false).encode();
                let _ = socket.send_to(&pkt, sess.peer).await;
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

/// Binds a BFD UDP socket with RFC 5881 §5 GTSM (IPv4 TTL=255 / IPv6 Hop Limit=255).
fn bind_bfd_socket(bind_addr: SocketAddr) -> anyhow::Result<UdpSocket> {
    let domain = match bind_addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(SockProtocol::UDP))?;
    let _ = sock.set_reuse_address(true);
    match bind_addr {
        SocketAddr::V4(_) => {
            let _ = sock.set_ttl_v4(255);
        }
        SocketAddr::V6(_) => {
            let _ = sock.set_unicast_hops_v6(255);
        }
    }
    sock.set_nonblocking(true)?;
    sock.bind(&bind_addr.into())?;
    let std_sock: std::net::UdpSocket = sock.into();
    Ok(UdpSocket::from_std(std_sock)?)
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
        let socket = bind_bfd_socket(self.cfg.bind_addr)?;
        info!(
            protocol = %self.cfg.name,
            bind = %socket.local_addr()?,
            peers = self.cfg.neighbors.len(),
            "BFD UDP engine started"
        );

        let mut sessions: HashMap<SocketAddr, SessionState> = HashMap::new();
        let mut static_peers: HashSet<SocketAddr> = HashSet::new();
        let mut next_disc = 0x4952_0001u32;
        for nb in &self.cfg.neighbors {
            let my_disc = next_disc;
            next_disc = next_disc.wrapping_add(1).max(1);
            static_peers.insert(nb.peer_addr);
            sessions.insert(
                nb.peer_addr,
                SessionState {
                    peer: nb.peer_addr,
                    state: BfdState::Down,
                    diag: 0,
                    my_disc,
                    your_disc: 0,
                    desired_min_tx_us: nb.min_tx_ms.saturating_mul(1000).max(10_000),
                    required_min_rx_us: nb.min_rx_ms.saturating_mul(1000).max(10_000),
                    peer_desired_min_tx_us: nb.min_tx_ms.saturating_mul(1000).max(10_000),
                    peer_min_rx_us: nb.min_rx_ms.saturating_mul(1000).max(10_000),
                    detect_mult: nb.multiplier.max(1),
                    peer_detect_mult: nb.multiplier.max(1),
                    last_rx: None,
                    next_tx: Instant::now() - Duration::from_secs(1),
                    tx_seq: 0,
                },
            );
        }
        let _ = self
            .sync_dynamic_requests(&ctx.bfd, &socket, &static_peers, &mut sessions, &mut next_disc)
            .await;
        self.publish_states(&sessions, &static_peers, &ctx.bfd);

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

        loop {
            tokio::select! {
                _ = ctx.cancel.cancelled() => {
                    break;
                }
                _ = ctx.bfd.wait_requests_changed() => {
                    if self
                        .sync_dynamic_requests(&ctx.bfd, &socket, &static_peers, &mut sessions, &mut next_disc)
                        .await
                    {
                        self.publish_states(&sessions, &static_peers, &ctx.bfd);
                    }
                }
                _ = tick.tick() => {
                    let now = Instant::now();
                    let mut changed = false;
                    for sess in sessions.values_mut() {
                        // Check detection timeout
                        if (sess.state == BfdState::Up || sess.state == BfdState::Init)
                            && let Some(last) = sess.last_rx
                                && now.duration_since(last) > sess.detect_timeout() {
                                    let was_up = sess.state == BfdState::Up;
                                    warn!(
                                        protocol = %self.cfg.name,
                                        peer = %sess.peer,
                                        "BFD control detection time expired -> Down"
                                    );
                                    sess.state = BfdState::Down;
                                    sess.diag = 1; // Control Detection Time Expired
                                    sess.your_disc = 0;
                                    if was_up {
                                        ctx.bfd.notify(sess.peer.ip(), false);
                                    }
                                    changed = true;
                                }

                        // Transmit periodic BFD control packet with RFC 5880 §6.8.7 jitter
                        if now >= sess.next_tx && sess.should_transmit_periodic() {
                            let pkt = sess.build_packet(false).encode();
                            if let Err(err) = socket.send_to(&pkt, sess.peer).await {
                                debug!(protocol = %self.cfg.name, peer = %sess.peer, error = %err, "BFD send failed");
                            }
                            sess.schedule_next_tx(now);
                        }
                    }
                    if changed {
                        self.publish_states(&sessions, &static_peers, &ctx.bfd);
                    }
                }
                recv = socket.recv_from(&mut rx_buf) => {
                    if let Ok((n, src)) = recv
                        && let Ok(pkt) = BfdControlPacket::decode(&rx_buf[..n]) {
                            // RFC 5880 §6.8.6: Your Discriminator == 0 is only valid in Down/AdminDown
                            if pkt.your_discriminator == 0
                                && !matches!(pkt.state, BfdState::Down | BfdState::AdminDown)
                            {
                                continue;
                            }
                            // Demultiplex by Your Discriminator first (supports RFC 5881 ephemeral
                            // source ports 49152-65535); when 0, fall back to exact src or peer IP.
                            let sess_key = if pkt.your_discriminator != 0 {
                                sessions
                                    .iter()
                                    .find(|(_, s)| s.my_disc == pkt.your_discriminator)
                                    .map(|(k, _)| *k)
                            } else if sessions.contains_key(&src) {
                                Some(src)
                            } else {
                                sessions
                                    .iter()
                                    .find(|(_, s)| s.peer.ip() == src.ip())
                                    .map(|(k, _)| *k)
                            };

                            if let Some(key) = sess_key
                                && let Some(sess) = sessions.get_mut(&key) {
                                    let transition = sess.on_receive(&pkt);
                                    // RFC 5880 §6.8.7: Poll (P) requires immediate Final (F) reply
                                    if pkt.poll {
                                        let reply = sess.build_packet(true).encode();
                                        let _ = socket.send_to(&reply, sess.peer).await;
                                        sess.schedule_next_tx(Instant::now());
                                    } else if transition.is_some() {
                                        let reply = sess.build_packet(false).encode();
                                        let _ = socket.send_to(&reply, sess.peer).await;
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
                                        self.publish_states(&sessions, &static_peers, &ctx.bfd);
                                    }
                                }
                        }
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(ProtoCmd::GetStatus(reply)) => {
                            let up = sessions.values().filter(|s| s.state == BfdState::Up).count();
                            let _ = reply.send(ProtoStatus {
                                name: self.cfg.name.clone(),
                                class: ProtoClass::Bfd,
                                table: self.cfg.table.clone(),
                                state: ProtoState::Up,
                                info: format!("{up}/{} sessions Up", sessions.len()),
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
            let pkt = sess.build_packet(false).encode();
            let _ = socket.send_to(&pkt, sess.peer).await;
        }
        ctx.bfd.update_snapshots(Vec::new());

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
    use std::sync::Arc;

    #[tokio::test]
    async fn two_bfd_peers_converge_to_up_and_detect_shutdown() {
        let p1 = StdUdp::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let p2 = StdUdp::bind("127.0.0.1:0").unwrap().local_addr().unwrap();

        let d1 = IrisDaemon::new(Ipv4Addr::new(10, 0, 0, 1), Arc::new(MemoryKernelBackend::new()));
        let d2 = IrisDaemon::new(Ipv4Addr::new(10, 0, 0, 2), Arc::new(MemoryKernelBackend::new()));
        d1.create_table("master4", AddrFamily::Ipv4).await.unwrap();
        d2.create_table("master4", AddrFamily::Ipv4).await.unwrap();

        let (bfd1, rx1) = BfdProtocol::with_state_watcher(BfdConfig {
            name: "bfd1".into(),
            table: "master4".into(),
            bind_addr: p1,
            neighbors: vec![BfdNeighborConfig {
                peer_addr: p2,
                min_tx_ms: 50,
                min_rx_ms: 50,
                multiplier: 3,
            }],
        });
        let bfd2 = BfdProtocol::new(BfdConfig {
            name: "bfd2".into(),
            table: "master4".into(),
            bind_addr: p2,
            neighbors: vec![BfdNeighborConfig {
                peer_addr: p1,
                min_tx_ms: 50,
                min_rx_ms: 50,
                multiplier: 3,
            }],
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
        let mut sess = SessionState {
            peer: "127.0.0.1:3784".parse().unwrap(),
            state: BfdState::Down,
            diag: 0,
            my_disc: 100,
            your_disc: 0,
            desired_min_tx_us: 50_000,
            required_min_rx_us: 50_000,
            peer_desired_min_tx_us: 50_000,
            peer_min_rx_us: 50_000,
            detect_mult: 3,
            peer_detect_mult: 3,
            last_rx: None,
            next_tx: Instant::now(),
            tx_seq: 0,
        };
        assert!(sess.should_transmit_periodic());
        let pkt = BfdControlPacket {
            version: BFD_VERSION,
            diag: 0,
            state: BfdState::Init,
            poll: false,
            final_flag: false,
            control_plane_independent: false,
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

    #[tokio::test]
    async fn dynamic_bfd_session_request_starts_and_cleans_up_session() {
        let p1 = StdUdp::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let p2 = StdUdp::bind("127.0.0.1:0").unwrap().local_addr().unwrap();

        let d1 = IrisDaemon::new(Ipv4Addr::new(10, 0, 0, 1), Arc::new(MemoryKernelBackend::new()));
        let d2 = IrisDaemon::new(Ipv4Addr::new(10, 0, 0, 2), Arc::new(MemoryKernelBackend::new()));
        d1.create_table("master4", AddrFamily::Ipv4).await.unwrap();
        d2.create_table("master4", AddrFamily::Ipv4).await.unwrap();

        // Daemon 1 starts BFD with NO static neighbors; BGP/OSPF will request a dynamic session
        let (bfd1, rx1) = BfdProtocol::with_state_watcher(BfdConfig {
            name: "bfd1".into(),
            table: "master4".into(),
            bind_addr: p1,
            neighbors: Vec::new(),
        });
        let bfd2 = BfdProtocol::new(BfdConfig {
            name: "bfd2".into(),
            table: "master4".into(),
            bind_addr: p2,
            neighbors: vec![BfdNeighborConfig {
                peer_addr: p1,
                min_tx_ms: 40,
                min_rx_ms: 40,
                multiplier: 3,
            }],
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
                min_tx_ms: 40,
                min_rx_ms: 40,
                multiplier: 3,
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
}
