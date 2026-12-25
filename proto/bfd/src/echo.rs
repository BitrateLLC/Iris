//! RFC 9747: finds out whether a neighbor without BFD is there, by sending it packets for this
//! router, which it forwards like any others.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use iris_core::BfdSessionSnapshot;
use iris_sys::{KernelBackend, SockFilter, internet_checksum, link::PacketSocket};
use iris_types::{InterfaceInfo, NetAddr, Vrf};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::packet::{BfdControlPacket, BfdState};
use crate::{BfdNeighborConfig, SessionState};

const PORT: u16 = 3785;
const UDP: u8 = 17;
/// How often to look for the interface and the MAC address of the neighbor
const LOOK_AGAIN: Duration = Duration::from_secs(5);
/// What the intervals in the packets say, which means nothing
const UNUSED_INTERVAL_US: u32 = 1_000_000;

/// The packet from this router to itself
fn wrap(own: IpAddr, source_port: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let mut udp = Vec::new();
    udp.extend(source_port.to_be_bytes());
    udp.extend(PORT.to_be_bytes());
    udp.extend(udp_len.to_be_bytes());
    udp.extend([0, 0]);
    udp.extend(payload);
    let mut packet = Vec::new();
    let mut pseudo = Vec::new();
    match own {
        IpAddr::V4(ip) => {
            packet.extend([0x45, 0xc0]);
            packet.extend((20 + udp_len).to_be_bytes());
            packet.extend([0, 0, 0x40, 0, 255, UDP, 0, 0]);
            packet.extend(ip.octets());
            packet.extend(ip.octets());
            let checksum = internet_checksum(&[&packet]);
            packet[10..12].copy_from_slice(&checksum.to_be_bytes());
            pseudo.extend(ip.octets());
            pseudo.extend(ip.octets());
        }
        IpAddr::V6(ip) => {
            packet.extend([0x6c, 0, 0, 0]);
            packet.extend(udp_len.to_be_bytes());
            packet.extend([UDP, 255]);
            packet.extend(ip.octets());
            packet.extend(ip.octets());
            pseudo.extend(ip.octets());
            pseudo.extend(ip.octets());
        }
    }
    pseudo.extend([0, UDP]);
    pseudo.extend(udp_len.to_be_bytes());
    let checksum = match internet_checksum(&[&pseudo, &udp]) {
        0 => 0xffff,
        sum => sum,
    };
    udp[6..8].copy_from_slice(&checksum.to_be_bytes());
    packet.extend(udp);
    packet
}

/// The content of a packet that has come back from a neighbor, which is one hop away
fn unwrap(own: IpAddr, source_port: u16, packet: &[u8]) -> Option<&[u8]> {
    let (ttl, udp) = match own {
        IpAddr::V4(ip) => {
            let (header, _) = packet.split_first_chunk::<20>()?;
            let start = usize::from(header[0] & 0xf) * 4;
            if header[12..16] != ip.octets() || header[16..20] != ip.octets() || header[9] != UDP {
                return None;
            }
            (header[8], packet.get(start..)?)
        }
        IpAddr::V6(ip) => {
            let (header, udp) = packet.split_first_chunk::<40>()?;
            if header[8..24] != ip.octets() || header[24..40] != ip.octets() || header[6] != UDP {
                return None;
            }
            (header[7], udp)
        }
    };
    let (header, payload) = udp.split_first_chunk::<8>()?;
    let field = |i: usize| u16::from_be_bytes([header[i], header[i + 1]]);
    let len = usize::from(field(4)).checked_sub(8)?;
    let is_ours = ttl == 254 && field(0) == source_port && field(2) == PORT;
    payload.get(..len).filter(|_| is_ours)
}

/// Lets only UDP packets for the port of echoes pass, without IP options.
fn filter(ipv6: bool) -> [SockFilter; 6] {
    const LOAD_BYTE: u16 = 0x30;
    const LOAD_HALF: u16 = 0x28;
    const JUMP_IF_EQUAL: u16 = 0x15;
    const RETURN: u16 = 0x06;
    let (protocol, port) = if ipv6 { (6, 42) } else { (9, 22) };
    [
        SockFilter::new(LOAD_BYTE, 0, 0, protocol),
        SockFilter::new(JUMP_IF_EQUAL, 0, 3, UDP.into()),
        SockFilter::new(LOAD_HALF, 0, 0, port),
        SockFilter::new(JUMP_IF_EQUAL, 0, 1, PORT.into()),
        SockFilter::new(RETURN, 0, 0, u32::MAX),
        SockFilter::new(RETURN, 0, 0, 0),
    ]
}

/// The interface to a neighbor, and the own address there
fn way_to(peer: IpAddr, name: Option<&str>, all: &[InterfaceInfo]) -> Option<(u32, bool, IpAddr)> {
    let is_near = |net: &&NetAddr| match (net, peer) {
        (NetAddr::V4(net), IpAddr::V4(ip)) => net.contains(&ip),
        (NetAddr::V6(net), IpAddr::V6(ip)) => net.contains(&ip),
        _ => false,
    };
    let mut usable = all
        .iter()
        .filter(|i| i.up && name.is_none_or(|name| i.name == name));
    usable.find_map(|i| {
        let own = match i.addrs.iter().find(is_near)? {
            NetAddr::V4(net) => IpAddr::V4(net.addr()),
            NetAddr::V6(net) | NetAddr::V6From(net, _) => IpAddr::V6(net.addr()),
        };
        // Without a prefix in between, there may be a neighbor without a MAC address.
        Some((i.index, i.mac.is_some(), own))
    })
}

struct Link {
    socket: PacketSocket,
    index: u32,
    has_mac: bool,
    own: IpAddr,
    /// `None` until it is known, if there is one
    mac: Option<[u8; 6]>,
}

impl Link {
    fn can_send(&self) -> bool {
        self.mac.is_some() || !self.has_mac
    }
}

/// Looks at the packets that have come back; both states are those of this router.
struct Echo {
    session: SessionState,
}

impl Echo {
    fn new(config: &BfdNeighborConfig, discriminator: u32) -> Self {
        let timers = (config.min_tx_ms, config.min_tx_ms, config.multiplier);
        let auth = config.auth.clone();
        Self {
            session: SessionState::new(config.peer_addr, discriminator, timers, auth, None),
        }
    }

    fn packet(&mut self) -> Vec<u8> {
        let session = &mut self.session;
        let interval = std::mem::replace(&mut session.desired_min_tx_us, UNUSED_INTERVAL_US);
        let rx = std::mem::replace(&mut session.required_min_rx_us, UNUSED_INTERVAL_US);
        let packet = session.packet(false);
        (session.desired_min_tx_us, session.required_min_rx_us) = (interval, rx);
        packet
    }

    /// Returns whether the state has changed.
    fn receive(&mut self, payload: &[u8]) -> bool {
        let Ok(mut packet) = BfdControlPacket::decode(payload) else {
            return false;
        };
        let session = &mut self.session;
        let own = session.my_disc;
        if packet.my_discriminator != own
            || ![0, own].contains(&packet.your_discriminator)
            || !session.authenticate(payload)
        {
            return false;
        }
        packet.desired_min_tx_us = 0;
        packet.required_min_rx_us = session.desired_min_tx_us;
        packet.detect_mult = session.detect_mult;
        session.on_receive(&packet).is_some()
    }

    /// Returns whether the neighbor has been lost.
    fn check(&mut self, now: Instant) -> bool {
        let session = &mut self.session;
        // Before it is up, the packets are not sent that fast.
        session.peer_desired_min_tx_us = session.tx_interval().as_micros() as u32;
        if !session.expired(now) {
            return false;
        }
        session.state = BfdState::Down;
        session.diag = 2; // Echo Function Failed
        session.your_disc = 0;
        session.last_rx = None;
        true
    }
}

pub(crate) struct EchoTask {
    pub config: BfdNeighborConfig,
    pub discriminator: u32,
    pub kernel: Arc<dyn KernelBackend>,
    pub vrf: Vrf,
    /// Where to tell about the state
    pub states: mpsc::Sender<(BfdState, BfdSessionSnapshot)>,
}

impl EchoTask {
    /// Finds the interface, and asks the kernel for the MAC address of the neighbor.
    async fn find_link(&self, old: Option<Link>) -> Option<Link> {
        let peer = self.config.peer_addr.ip();
        let mut all = match self.kernel.list_interfaces().await {
            Ok(all) => all,
            Err(error) => {
                debug!(%peer, %error, "cannot list interfaces for BFD echoes");
                return old;
            }
        };
        all.retain(|i| self.vrf.has(i));
        let (index, has_mac, own) = way_to(peer, self.config.interface.as_deref(), &all)?;
        let mut link = match old {
            Some(old) if (old.index, old.has_mac, old.own) == (index, has_mac, own) => old,
            _ => {
                let protocol = if own.is_ipv6() { 0x86dd } else { 0x0800 };
                let filter = filter(own.is_ipv6());
                match PacketSocket::open(index, PacketSocket::PACKETS, protocol, &filter) {
                    Ok(socket) => Link {
                        socket,
                        index,
                        has_mac,
                        own,
                        mac: None,
                    },
                    Err(error) => {
                        warn!(%peer, %error, "cannot open a socket for BFD echoes");
                        return None;
                    }
                }
            }
        };
        if has_mac {
            let found = self.kernel.neighbor_mac(index, peer).await;
            link.mac = found.ok().flatten().or(link.mac);
            // Makes the kernel look for the neighbor, or see whether it is still there.
            let any = SocketAddr::new(own, 0);
            if let Ok(socket) = UdpSocket::bind(any).await {
                let _ = socket.send_to(&[], SocketAddr::new(peer, 9)).await;
            }
        }
        Some(link)
    }

    async fn tell(&self, echo: &Echo) {
        let mut snapshot = echo.session.snapshot();
        snapshot.min_rx_ms = 0;
        let _ = self.states.send((echo.session.state, snapshot)).await;
    }

    pub async fn run(self) {
        let peer = self.config.peer_addr.ip();
        let mut echo = Echo::new(&self.config, self.discriminator);
        // Tells the sessions apart before the discriminator is known (RFC 9747, 2).
        let source_port = 49152 | (self.discriminator as u16);
        let mut link = None;
        let mut look = tokio::time::interval(LOOK_AGAIN);
        look.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let step = Duration::from_millis(u64::from(self.config.min_tx_ms / 4).clamp(2, 100));
        let mut tick = tokio::time::interval(step);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        self.tell(&echo).await;
        loop {
            let received = async {
                match &link {
                    Some(Link { socket, .. }) => socket.recv().await,
                    None => std::future::pending().await,
                }
            };
            let before = echo.session.state;
            tokio::select! {
                () = self.states.closed() => return,
                _ = look.tick() => {
                    let old = link.take();
                    let was_ready = old.as_ref().is_some_and(Link::can_send);
                    link = self.find_link(old).await;
                    if !was_ready && link.as_ref().is_none_or(|l| !l.can_send()) {
                        // The kernel may need a moment to find the MAC address.
                        look.reset_after(Duration::from_secs(1));
                    }
                }
                _ = tick.tick() => {
                    let now = Instant::now();
                    if echo.check(now) {
                        warn!(%peer, "no BFD echoes come back any more");
                        look.reset_immediately();
                    }
                    if now >= echo.session.next_tx && let Some(link) = &link && link.can_send() {
                        let packet = wrap(link.own, source_port, &echo.packet());
                        if let Err(error) = link.socket.send_to(&packet, link.mac) {
                            debug!(%peer, %error, "cannot send a BFD echo");
                        }
                        echo.session.schedule_next_tx(now);
                    }
                }
                packet = received => {
                    let (Some(link), Ok(packet)) = (&link, packet) else {
                        // Such as when the interface goes down
                        tokio::time::sleep(step).await;
                        continue;
                    };
                    let payload = unwrap(link.own, source_port, &packet);
                    if payload.is_some_and(|p| echo.receive(p)) {
                        // The next one has something new to say.
                        echo.session.next_tx = Instant::now();
                    }
                }
            }
            let state = echo.session.state;
            if state != before {
                info!(%peer, from = %before, to = %state, "BFD echo session state changed");
                self.tell(&echo).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use iris_auth::{BfdAuth, BfdAuthType};

    use super::*;

    fn echo(auth: Option<BfdAuth>) -> Echo {
        let config = BfdNeighborConfig {
            peer_addr: "192.0.2.2:3784".parse().unwrap(),
            min_tx_ms: 50,
            min_rx_ms: 50,
            multiplier: 3,
            auth,
            demand: None,
            echo: true,
            interface: None,
        };
        Echo::new(&config, 77)
    }

    #[test]
    fn rfc9747_a_session_with_itself() {
        let auth = BfdAuth {
            kind: BfdAuthType::MeticulousSha1,
            key_id: 1,
            key: "k".into(),
        };
        let mut echo = echo(Some(auth));
        for state in [BfdState::Init, BfdState::Up] {
            let packet = echo.packet();
            assert!(echo.receive(&packet));
            assert_eq!(echo.session.state, state);
            assert!(!echo.receive(&packet), "a replay");
        }
        let packet = echo.packet();
        let decoded = BfdControlPacket::decode(&packet).unwrap();
        assert_eq!(
            (decoded.my_discriminator, decoded.your_discriminator),
            (77, 77)
        );
        assert_eq!(decoded.desired_min_tx_us, 1_000_000);
        assert!(!echo.receive(&packet));

        let last = echo.session.last_rx.unwrap();
        assert!(!echo.check(last + Duration::from_millis(149)));
        assert!(echo.check(last + Duration::from_millis(151)));
        assert_eq!((echo.session.state, echo.session.diag), (BfdState::Down, 2));
        // Now that it is slow again, the packets may take longer.
        let packet = echo.packet();
        assert!(echo.receive(&packet));
        let last = echo.session.last_rx.unwrap();
        assert!(!echo.check(last + Duration::from_secs(2)));
        assert!(echo.check(last + Duration::from_secs(4)));
    }

    #[test]
    fn only_echoes_of_the_neighbor_count() {
        for own in ["192.0.2.1", "2001:db8::1"] {
            let own: IpAddr = own.parse().unwrap();
            let sent = wrap(own, 50000, b"odd");
            assert_eq!(unwrap(own, 50000, &sent), None, "it came from this router");
            let mut back = sent.clone();
            back[if own.is_ipv4() { 8 } else { 7 }] = 254;
            assert_eq!(unwrap(own, 50000, &back), Some(b"odd".as_slice()));
            assert_eq!(unwrap(own, 50001, &back), None);
            for end in 0..back.len() {
                assert_eq!(unwrap(own, 50000, &back[..end]), None);
            }
            if own.is_ipv4() {
                assert_eq!(internet_checksum(&[&sent[..20]]), 0);
            }
        }
    }
}
