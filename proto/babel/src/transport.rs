//! The UDP socket of one Babel instance, and the MACs of RFC 8967 on what passes through it.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use iris_auth::BabelAuth;
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tracing::debug;

use crate::packet::{BABEL_SAFE_MTU, TLV_PAD1};

/// Where other implementations send their Hellos to (RFC 8966, 4).
const GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 6);

const TLV_MAC: u8 = 16;
const TLV_PC: u8 = 17;
const TLV_CHALLENGE_REQUEST: u8 = 18;
const TLV_CHALLENGE_REPLY: u8 = 19;

const MAX_INDEX: usize = 32;
const MAX_NONCE: usize = 192;
/// Between two challenges, or two replies, to one neighbor
const CHALLENGE_INTERVAL: Duration = Duration::from_millis(300);
const CHALLENGE_TIMEOUT: Duration = Duration::from_secs(30);
/// After this time without an accepted packet, a neighbor has to pass a challenge again.
const COUNTER_LIFETIME: Duration = Duration::from_secs(300);

pub struct Transport {
    socket: UdpSocket,
    vrf: Option<String>,
    auth: Option<Mutex<Authenticator>>,
}

impl Transport {
    pub async fn bind(
        addr: SocketAddr,
        vrf: Option<&str>,
        auth: BabelAuth,
    ) -> std::io::Result<Self> {
        let domain = Domain::for_address(addr);
        let socket = Socket::new(domain, Type::DGRAM.nonblocking(), Some(Protocol::UDP))?;
        if let Some(vrf) = vrf {
            socket.bind_device(Some(vrf.as_bytes()))?;
        }
        socket.bind(&addr.into())?;
        let socket = UdpSocket::from_std(socket.into())?;
        if addr.is_ipv6() {
            // Else this router would be a neighbor of its own.
            socket.set_multicast_loop_v6(false)?;
            iris_sys::report_interface_v6(SockRef::from(&socket))?;
        }
        let auth = (!auth.keys.is_empty()).then(|| Mutex::new(Authenticator::new(auth)));
        Ok(Self {
            socket,
            vrf: vrf.map(Into::into),
            auth,
        })
    }

    /// Hears the multicast packets on an interface.
    pub fn join(&self, index: u32) -> std::io::Result<()> {
        match self.socket.join_multicast_v6(&GROUP_V6, index) {
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => Ok(()),
            result => result,
        }
    }

    /// Where to send what all neighbors on an interface should get
    pub fn group(&self, index: u32) -> Option<SocketAddr> {
        let port = self.socket.local_addr().ok()?.port();
        Some(SocketAddrV6::new(GROUP_V6, port, 0, index).into())
    }

    /// Makes a neighbor prove again that it is there.
    pub fn forget(&self, neighbor: &SocketAddr) {
        if let Some(auth) = &self.auth {
            lock(auth).neighbors.remove(neighbor);
        }
    }

    /// The longest packet to hand to [`Self::send_to`], which may add a trailer.
    pub fn max_packet(&self) -> usize {
        BABEL_SAFE_MTU - self.auth.as_ref().map_or(0, |a| lock(a).overhead())
    }

    /// Errors are temporary, such as an interface that is down, and only logged.
    pub async fn send_to(&self, packet: &[u8], to: SocketAddr) {
        let signed = self.auth.as_ref().and_then(|a| {
            let from = self.local_addr(to)?;
            Some(lock(a).sign(packet, from, to))
        });
        if self.auth.is_some() && signed.is_none() {
            debug!(%to, "no route to Babel neighbor");
            return;
        }
        let packet = signed.as_deref().unwrap_or(packet);
        if let Err(e) = self.socket.send_to(packet, to).await {
            debug!(%to, error = %e, "cannot send Babel packet");
        }
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        if self.socket.local_addr()?.is_ipv4() {
            return self.socket.recv_from(buf).await;
        }
        let receive = || iris_sys::receive_v6(&SockRef::from(&self.socket));
        let packet = self.socket.async_io(Interest::READABLE, receive).await?;
        let len = packet.data.len().min(buf.len());
        buf[..len].copy_from_slice(&packet.data[..len]);
        Ok((len, packet.source))
    }

    /// Whether a packet may be processed. Answers challenges, and sends them if necessary.
    ///
    /// Remembers each source that knows a key.
    pub async fn accept(&self, packet: &[u8], from: SocketAddr) -> bool {
        let Some(auth) = &self.auth else { return true };
        let Some(to) = self.local_addr(from) else {
            return false;
        };
        let (accepted, answer) = lock(auth).check(packet, from, to, Instant::now());
        if let Some(answer) = answer {
            self.send_to(&answer, from).await;
        }
        accepted
    }

    /// The address and port that packets to `peer` come from.
    pub fn local_addr(&self, peer: SocketAddr) -> Option<SocketAddr> {
        let own = self.socket.local_addr().ok()?;
        if !own.ip().is_unspecified() {
            return Some(own);
        }
        // Connecting a UDP socket sends nothing, but makes the kernel choose the address.
        let probe = std::net::UdpSocket::bind(SocketAddr::new(own.ip(), 0)).ok()?;
        if let Some(vrf) = &self.vrf {
            let probe = SockRef::from(&probe);
            probe.bind_device(Some(vrf.as_bytes())).ok()?;
        }
        probe.connect(peer).ok()?;
        Some(SocketAddr::new(probe.local_addr().ok()?.ip(), own.port()))
    }
}

fn lock(auth: &Mutex<Authenticator>) -> std::sync::MutexGuard<'_, Authenticator> {
    auth.lock().expect("nothing panics while holding it")
}

/// The packet counters received last, so that packets may overtake each other (RFC 9467, 3.2).
#[derive(Debug, Default, Clone, Copy)]
struct Window {
    highest: u32,
    /// Bit n is for the counter `highest - n`.
    seen: u128,
}

impl Window {
    fn starting_at(pc: u32) -> Self {
        Self {
            highest: pc,
            seen: 1,
        }
    }

    /// `false` for a counter that was used before or is too old to know.
    fn accept(&mut self, pc: u32) -> bool {
        if pc > self.highest {
            self.seen = self.seen.checked_shl(pc - self.highest).unwrap_or(0) | 1;
            self.highest = pc;
            return true;
        }
        let bit = 1u128.checked_shl(self.highest - pc).unwrap_or(0);
        let new = bit != 0 && self.seen & bit == 0;
        self.seen |= bit;
        new
    }
}

/// What is known about the packets of one neighbor.
#[derive(Default)]
struct Neighbor {
    index: Option<Vec<u8>>,
    unicast: Window,
    multicast: Window,
    accepted: Option<Instant>,
    /// Sent in a challenge, and not answered yet
    nonce: Option<([u8; 16], Instant)>,
    challenged: Option<Instant>,
    replied: Option<Instant>,
}

struct Authenticator {
    auth: BabelAuth,
    /// Tells the counters of this run from those of others.
    index: [u8; 8],
    pc: u32,
    neighbors: HashMap<SocketAddr, Neighbor>,
}

impl Authenticator {
    fn new(auth: BabelAuth) -> Self {
        Self {
            auth,
            index: iris_auth::random(),
            pc: 0,
            neighbors: HashMap::new(),
        }
    }

    fn overhead(&self) -> usize {
        let macs: usize = self.auth.keys.iter().map(|(alg, _)| 2 + alg.size()).sum();
        2 + 4 + self.index.len() + macs
    }

    /// Adds a packet counter to the body and the MACs as a trailer.
    fn sign(&mut self, packet: &[u8], from: SocketAddr, to: SocketAddr) -> Vec<u8> {
        if self.pc == u32::MAX {
            self.index = iris_auth::random();
            self.pc = 0;
        }
        self.pc += 1;
        let mut out = packet.to_vec();
        out.extend([TLV_PC, 4 + self.index.len() as u8]);
        out.extend(self.pc.to_be_bytes());
        out.extend(self.index);
        let body_len = (out.len() - 4) as u16;
        out[2..4].copy_from_slice(&body_len.to_be_bytes());
        let macs = self.macs(&out, from, to);
        for mac in macs {
            out.extend([TLV_MAC, mac.len() as u8]);
            out.extend(mac);
        }
        out
    }

    /// The MACs with all keys, over a pseudo-header and the packet without its trailer.
    fn macs(&self, packet: &[u8], from: SocketAddr, to: SocketAddr) -> Vec<Vec<u8>> {
        let mut pseudo = Vec::with_capacity(36);
        for addr in [from, to] {
            match addr.ip() {
                IpAddr::V4(ip) => pseudo.extend(ip.octets()),
                IpAddr::V6(ip) => pseudo.extend(ip.octets()),
            }
            pseudo.extend(addr.port().to_be_bytes());
        }
        let keys = self.auth.keys.iter();
        keys.map(|(alg, key)| alg.mac(key.as_bytes(), &[&pseudo, packet]))
            .collect()
    }

    /// RFC 8967 4.3: whether to accept a packet, and one to send back.
    fn check(
        &mut self,
        packet: &[u8],
        from: SocketAddr,
        to: SocketAddr,
        now: Instant,
    ) -> (bool, Option<Vec<u8>>) {
        let (fresh, answer) = self.verify(packet, from, to, now);
        (fresh || self.auth.permissive, answer)
    }

    fn verify(
        &mut self,
        packet: &[u8],
        from: SocketAddr,
        to: SocketAddr,
        now: Instant,
    ) -> (bool, Option<Vec<u8>>) {
        const DROP: (bool, Option<Vec<u8>>) = (false, None);
        let Some(end) = packet
            .get(2..4)
            .map(|len| 4 + usize::from(u16::from_be_bytes([len[0], len[1]])))
            .filter(|end| *end <= packet.len())
        else {
            return DROP;
        };
        let (signed, trailer) = packet.split_at(end);
        let received: Vec<&[u8]> = tlvs(trailer)
            .filter_map(|(kind, data)| (kind == TLV_MAC).then_some(data))
            .collect();
        let valid = |to| {
            let macs = self.macs(signed, from, to);
            macs.iter()
                .any(|mac| received.iter().any(|r| iris_auth::equal(mac, r)))
        };
        // The socket does not tell which of its addresses a packet was for, but the MAC does.
        let group = SocketAddr::V6(SocketAddrV6::new(GROUP_V6, to.port(), 0, 0));
        let multicast = if received.is_empty() {
            debug!(%from, "dropping Babel packet without a MAC");
            return DROP;
        } else if valid(to) {
            false
        } else if to.is_ipv6() && valid(group) {
            true
        } else {
            debug!(%from, "dropping Babel packet with a wrong MAC");
            return DROP;
        };

        let (mut counter, mut request, mut reply) = (None, None, None);
        for (kind, data) in tlvs(&signed[4..]) {
            match kind {
                TLV_PC if counter.is_none() && (4..=4 + MAX_INDEX).contains(&data.len()) => {
                    let (pc, index) = data.split_at(4);
                    counter = Some((u32::from_be_bytes([pc[0], pc[1], pc[2], pc[3]]), index));
                }
                TLV_CHALLENGE_REQUEST if !multicast && data.len() <= MAX_NONCE => {
                    request = Some(data);
                }
                TLV_CHALLENGE_REPLY => reply = Some(data),
                _ => {}
            }
        }
        let nb = self.neighbors.entry(from).or_default();
        let mut answer = Vec::new();
        let due = |last: Option<Instant>| {
            last.is_none_or(|at| now.duration_since(at) >= CHALLENGE_INTERVAL)
        };
        if let Some(nonce) = request
            && due(nb.replied)
        {
            nb.replied = Some(now);
            answer.extend([TLV_CHALLENGE_REPLY, nonce.len() as u8]);
            answer.extend(nonce);
        }
        let proven = nb.nonce.is_some_and(|(nonce, at)| {
            reply == Some(&nonce) && now.duration_since(at) < CHALLENGE_TIMEOUT
        });
        if nb
            .accepted
            .is_some_and(|at| now.duration_since(at) >= COUNTER_LIFETIME)
        {
            nb.index = None;
        }

        let mut fresh = false;
        if let Some((pc, index)) = counter {
            if proven {
                nb.nonce = None;
                nb.index = Some(index.to_vec());
                nb.unicast = Window::starting_at(pc);
                nb.multicast = nb.unicast;
                fresh = true;
            } else if nb.index.as_deref() == Some(index) {
                let window = if multicast {
                    &mut nb.multicast
                } else {
                    &mut nb.unicast
                };
                fresh = window.accept(pc);
            } else if due(nb.challenged) {
                let nonce = iris_auth::random();
                nb.nonce = Some((nonce, now));
                nb.challenged = Some(now);
                answer.extend([TLV_CHALLENGE_REQUEST, nonce.len() as u8]);
                answer.extend(nonce);
            }
        }
        if fresh {
            nb.accepted = Some(now);
        }
        let answer = (!answer.is_empty()).then(|| crate::packet::wrap_babel_packet(&answer));
        (fresh, answer)
    }
}

/// The type and data of all TLVs, up to the first that is cut off.
fn tlvs(mut buf: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    std::iter::from_fn(move || {
        while buf.first() == Some(&TLV_PAD1) {
            buf = &buf[1..];
        }
        let (&[kind, len], rest) = buf.split_first_chunk()?;
        let data = rest.get(..len.into())?;
        buf = &rest[len.into()..];
        Some((kind, data))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_auth::MacAlgorithm;

    fn node(keys: &[&str]) -> Authenticator {
        let keys = keys
            .iter()
            .map(|k| (MacAlgorithm::HmacSha256, k.to_string()));
        Authenticator::new(BabelAuth {
            keys: keys.collect(),
            permissive: false,
        })
    }

    #[test]
    fn rfc8967_accepts_fresh_packets_after_a_challenge() {
        let [a, b]: [SocketAddr; 2] =
            ["[fe80::a]:6696", "[fe80::b]:6696"].map(|s| s.parse().unwrap());
        let group: SocketAddr = "[ff02::1:6]:6696".parse().unwrap();
        // Rotating keys: only the old one is known to both.
        let (mut alice, mut bob) = (node(&["new", "old"]), node(&["old"]));
        let t0 = Instant::now();
        let later = |ms| t0 + Duration::from_millis(ms);
        let hello = [42, 2, 0, 2, 1, 0];

        // Bob does not know Alice's index, so he asks; there is only one challenge at a time.
        let first = alice.sign(&hello, a, group);
        let (ok, challenge) = bob.check(&first, a, b, t0);
        assert!(!ok);
        let challenge = bob.sign(&challenge.unwrap(), b, a);
        let second = alice.sign(&hello, a, b);
        assert_eq!(bob.check(&second, a, b, later(100)), (false, None));
        // Alice answers although she does not know Bob either, and challenges him in turn.
        let (ok, answer) = alice.check(&challenge, b, a, t0);
        assert!(!ok);
        let answer = alice.sign(&answer.unwrap(), a, b);
        let (ok, answer2) = bob.check(&answer, a, b, later(200));
        assert!(ok);
        let answer2 = bob.sign(&answer2.unwrap(), b, a);
        assert_eq!(alice.check(&answer2, b, a, t0), (true, None));

        // Packets may overtake each other, but nothing is accepted twice.
        let packets: Vec<_> = (0..4)
            .map(|i| alice.sign(&hello, a, if i < 2 { group } else { b }))
            .collect();
        for i in [3, 1, 2, 0] {
            assert_eq!(
                bob.check(&packets[i], a, b, later(300)),
                (true, None),
                "{i}"
            );
        }
        for old in packets.iter().chain([&answer]) {
            assert!(!bob.check(old, a, b, later(9000)).0);
        }

        // Nobody else can send in their name, change a packet or reflect it.
        let packet = alice.sign(&hello, a, b);
        assert!(!bob.check(&packet, b, a, t0).0);
        let mut changed = packet.clone();
        changed[4] = 0;
        assert!(!bob.check(&changed, a, b, t0).0);
        assert!(!bob.check(&hello, a, b, t0).0);
        assert!(!node(&["other"]).check(&packet, a, b, t0).0);
        assert!(bob.check(&packet, a, b, t0).0);

        bob.auth.permissive = true;
        assert!(bob.check(&hello, a, b, t0).0);
        // A restart needs a new challenge, and so does a long silence.
        bob.auth.permissive = false;
        let packet = node(&["old"]).sign(&hello, a, b);
        assert!(matches!(
            bob.check(&packet, a, b, later(20_000)),
            (false, Some(_))
        ));
        let packet = alice.sign(&hello, a, b);
        let silent = bob.check(&packet, a, b, later(400_000));
        assert!(matches!(silent, (false, Some(_))));
    }

    #[test]
    fn rfc9467_window() {
        let mut w = Window::starting_at(200);
        for (pc, ok) in [
            (200, false),
            (199, true),
            (199, false),
            (73, true),
            (72, false),
            (500, true),
            (373, true),
            (372, false),
            (499, true),
            (u32::MAX, true),
            (500, false),
        ] {
            assert_eq!(w.accept(pc), ok, "{pc}");
        }
    }
}
