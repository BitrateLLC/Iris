//! MSDP (RFC 3618): rendezvous points tell each other about the sources that they know, so that
//! receivers of one can join sources of another one. Only for IPv4.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use iris_auth::TcpAuth;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

pub const PORT: u16 = 639;

const ADVERTISEMENT: Duration = Duration::from_secs(60);
/// The advertisement period, with some time for messages that are late
const CACHE_TIME: Duration = Duration::from_secs(150);
const HOLD_TIME: Duration = Duration::from_secs(75);
const KEEPALIVE: Duration = Duration::from_secs(60);
pub const RETRY: Duration = Duration::from_secs(30);
/// After an error, such as if there is no route to it yet
pub const SOON: Duration = Duration::from_secs(5);

const SOURCE_ACTIVE: u8 = 1;
const RESPONSE: u8 = 3;
const KEEPALIVE_KIND: u8 = 4;

const MAX_MESSAGE: usize = 9192;
/// So many sources are in one message; the RFC allows 255.
const MAX_ENTRIES: usize = 120;
/// No peer can make us remember more than that.
const MAX_CACHE: usize = 65536;

#[derive(Debug, Clone)]
pub struct PeerSettings {
    pub address: Ipv4Addr,
    /// Everybody in it tells everybody else there.
    pub mesh: Option<String>,
    /// Believe everything that it says.
    pub is_default: bool,
    pub auth: TcpAuth,
}

#[derive(Debug, Clone)]
pub struct MsdpSettings {
    pub address: Ipv4Addr,
    /// Who we are in messages, which is important if others use the same rendezvous point
    pub originator: Ipv4Addr,
    pub peers: Vec<PeerSettings>,
}

/// A source and a group
pub type Pair = (Ipv4Addr, Ipv4Addr);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Active {
    pub point: Ipv4Addr,
    pub pairs: Vec<Pair>,
}

impl Active {
    fn write(&self) -> Vec<u8> {
        let mut out = vec![SOURCE_ACTIVE, 0, 0, self.pairs.len() as u8];
        out.extend(self.point.octets());
        for (source, group) in &self.pairs {
            out.extend([0, 0, 0, 32]);
            out.extend(group.octets());
            out.extend(source.octets());
        }
        let len = out.len() as u16;
        out[1..3].copy_from_slice(&len.to_be_bytes());
        out
    }

    /// Reads what follows kind and length. There can be a packet behind the sources.
    fn read(data: &[u8]) -> Option<Self> {
        let (count, rest) = data.split_first()?;
        let address = |data: &[u8]| Some(Ipv4Addr::from(*data.first_chunk::<4>()?));
        let pairs = rest.get(4..)?.get(..usize::from(*count) * 12)?;
        let pairs = pairs
            .as_chunks::<12>()
            .0
            .iter()
            .map(|p| Some((address(&p[8..])?, address(&p[4..])?, p[3] == 32)))
            .collect::<Option<Vec<_>>>()?;
        let is_usable = |source: &Ipv4Addr, group: &Ipv4Addr| {
            let [a, b, c, _] = group.octets();
            // Not those that belong to a link or have no rendezvous point (RFC 4611)
            group.is_multicast()
                && (a, b, c) != (224, 0, 0)
                && a != 232
                && !(source.is_multicast() || source.is_loopback() || source.is_unspecified())
        };
        let pairs = pairs
            .into_iter()
            .filter(|(s, g, ok)| *ok && is_usable(s, g));
        Some(Self {
            point: address(rest)?,
            pairs: pairs.map(|(s, g, _)| (s, g)).collect(),
        })
    }
}

/// What happens to a connection
#[derive(Debug)]
pub enum Event {
    Up(mpsc::Sender<Vec<u8>>),
    Active(Active),
    Down(String),
    /// Could not be made
    Failed(String),
}

struct Entry {
    until: Instant,
    from: Ipv4Addr,
}

pub struct Msdp {
    pub cfg: MsdpSettings,
    /// Those that are up, since when, and how to write to them
    pub sessions: BTreeMap<Ipv4Addr, (Instant, mpsc::Sender<Vec<u8>>)>,
    /// What others have said, with their rendezvous points
    cache: BTreeMap<(Pair, Ipv4Addr), Entry>,
    /// Our own sources, and when to say so again
    own: BTreeMap<Pair, Instant>,
}

impl Msdp {
    pub fn new(cfg: MsdpSettings) -> Self {
        Self {
            cfg,
            sessions: BTreeMap::new(),
            cache: BTreeMap::new(),
            own: BTreeMap::new(),
        }
    }

    pub fn peer(&self, address: Ipv4Addr) -> Option<&PeerSettings> {
        self.cfg.peers.iter().find(|p| p.address == address)
    }

    pub fn cache_size(&self) -> usize {
        self.cache.len()
    }

    fn tell(&self, active: &Active, is_for: impl Fn(&PeerSettings) -> bool) {
        for pairs in active.pairs.chunks(MAX_ENTRIES) {
            let message = Active {
                point: active.point,
                pairs: pairs.to_vec(),
            };
            let message = message.write();
            for peer in self.cfg.peers.iter().filter(|p| is_for(p)) {
                if let Some((_, session)) = self.sessions.get(&peer.address) {
                    // It gets the next one if it is too slow.
                    let _ = session.try_send(message.clone());
                }
            }
        }
    }

    pub fn up(&mut self, peer: Ipv4Addr, session: mpsc::Sender<Vec<u8>>, now: Instant) {
        self.sessions.insert(peer, (now, session));
        let mut all: BTreeMap<Ipv4Addr, Vec<Pair>> = BTreeMap::new();
        all.insert(self.cfg.originator, self.own.keys().copied().collect());
        let mesh = self.peer(peer).and_then(|p| p.mesh.clone());
        for ((pair, point), entry) in &self.cache {
            let theirs = self.peer(entry.from).and_then(|p| p.mesh.clone());
            if entry.from != peer && (mesh.is_none() || theirs != mesh) {
                all.entry(*point).or_default().push(*pair);
            }
        }
        for (point, pairs) in all {
            self.tell(&Active { point, pairs }, |p| p.address == peer);
        }
    }

    /// Section 10. `ways` are those who have told us how to get to the rendezvous point, or
    /// that are on the way.
    pub fn is_accepted(&self, from: Ipv4Addr, point: Ipv4Addr, ways: &[IpAddr]) -> bool {
        let Some(peer) = self.peer(from) else {
            return false;
        };
        if point == self.cfg.originator {
            return false;
        }
        let is_only = self.cfg.peers.len() == 1;
        from == point
            || peer.mesh.is_some()
            || peer.is_default
            || is_only
            || ways.contains(&from.into())
    }

    /// Remembers and passes on what a peer has said. Returns until when that counts.
    pub fn accept(&mut self, from: Ipv4Addr, active: &Active, now: Instant) -> Instant {
        let until = now + CACHE_TIME;
        for pair in &active.pairs {
            let key = (*pair, active.point);
            if self.cache.len() < MAX_CACHE || self.cache.contains_key(&key) {
                self.cache.insert(key, Entry { until, from });
            }
        }
        let mesh = self.peer(from).and_then(|p| p.mesh.clone());
        self.tell(active, |p| {
            p.address != from && p.address != active.point && (mesh.is_none() || p.mesh != mesh)
        });
        until
    }

    /// Tells others about our sources, if they are new or it is time to do so again.
    pub fn tick(&mut self, sources: &BTreeSet<Pair>, now: Instant) {
        self.cache.retain(|_, entry| entry.until > now);
        self.own.retain(|pair, _| sources.contains(pair));
        let mut due = Vec::new();
        for pair in sources {
            let next = self.own.entry(*pair).or_insert(now);
            if *next <= now {
                *next = now + ADVERTISEMENT;
                due.push(*pair);
            }
        }
        if !due.is_empty() {
            let active = Active {
                point: self.cfg.originator,
                pairs: due,
            };
            self.tell(&active, |_| true);
        }
    }

    pub fn rows(&self, now: Instant) -> [Vec<Vec<String>>; 2] {
        let peers = self.cfg.peers.iter().map(|p| {
            let session = self.sessions.get(&p.address);
            let since = session.map(|(since, _)| now.saturating_duration_since(*since));
            let count = self.cache.values().filter(|e| e.from == p.address).count();
            vec![
                p.address.to_string(),
                if session.is_some() { "up" } else { "down" }.into(),
                since.map_or("-".into(), |t| format!("{}s", t.as_secs())),
                p.mesh.clone().unwrap_or("-".into()),
                count.to_string(),
            ]
        });
        let cache = self.cache.iter().map(|(((source, group), point), e)| {
            let left = e.until.saturating_duration_since(now);
            vec![
                group.to_string(),
                source.to_string(),
                point.to_string(),
                e.from.to_string(),
                format!("{}s", left.as_secs()),
            ]
        });
        [peers.collect(), cache.collect()]
    }
}

/// Talks to a peer until something goes wrong.
pub async fn talk(stream: TcpStream, peer: Ipv4Addr, events: mpsc::Sender<(Ipv4Addr, Event)>) {
    let (sender, letters) = mpsc::channel(256);
    if events.send((peer, Event::Up(sender))).await.is_ok() {
        let result = exchange(stream, peer, &events, letters).await;
        let reason = result.err().map_or("closed".into(), |e| e.to_string());
        let _ = events.send((peer, Event::Down(reason))).await;
    }
}

async fn exchange(
    stream: TcpStream,
    peer: Ipv4Addr,
    events: &mpsc::Sender<(Ipv4Addr, Event)>,
    mut letters: mpsc::Receiver<Vec<u8>>,
) -> io::Result<()> {
    let invalid = |what: &str| io::Error::new(io::ErrorKind::InvalidData, what);
    let (mut reader, mut writer) = stream.into_split();
    let read = async {
        loop {
            let mut header = [0; 3];
            let next = reader.read_exact(&mut header);
            let next = tokio::time::timeout(HOLD_TIME, next).await;
            next.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "hold time expired"))??;
            let len = usize::from(u16::from_be_bytes([header[1], header[2]]));
            if !(3..=MAX_MESSAGE).contains(&len) {
                return Err(invalid("a message with an invalid length"));
            }
            let mut data = vec![0; len - 3];
            let rest = tokio::time::timeout(HOLD_TIME, reader.read_exact(&mut data)).await;
            rest.map_err(|_| io::ErrorKind::TimedOut)??;
            if matches!(header[0], SOURCE_ACTIVE | RESPONSE) {
                let active = Active::read(&data).ok_or_else(|| invalid("a broken message"))?;
                let event = (peer, Event::Active(active));
                if events.send(event).await.is_err() {
                    return Ok(());
                }
            }
        }
    };
    let write = async {
        loop {
            writer.write_all(&[KEEPALIVE_KIND, 0, 3]).await?;
            // Everything else that is written says as well that we are there.
            while let Ok(letter) = tokio::time::timeout(KEEPALIVE, letters.recv()).await {
                match letter {
                    Some(letter) => writer.write_all(&letter).await?,
                    None => return Ok(()),
                }
            }
        }
    };
    tokio::select! {
        result = read => result,
        result = write => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u8) -> Ipv4Addr {
        Ipv4Addr::new(10, 0, 0, n)
    }

    #[test]
    fn rfc3618_messages() {
        let group = Ipv4Addr::new(239, 1, 1, 1);
        let active = Active {
            point: ip(1),
            pairs: vec![(ip(5), group), (ip(6), group)],
        };
        let mut data = active.write();
        assert_eq!(data[..4], [1, 0, 32, 2]);
        // With a packet of the source
        data.extend([1, 2, 3]);
        assert_eq!(Active::read(&data[3..]), Some(active));
        for end in 0..29 {
            assert_eq!(Active::read(&data[3..3 + end]), None);
        }
    }

    #[test]
    fn rfc3618_flooding() {
        let now = Instant::now();
        let peer = |n, mesh: Option<&str>| PeerSettings {
            address: ip(n),
            mesh: mesh.map(Into::into),
            is_default: false,
            auth: TcpAuth::None,
        };
        let peers = vec![peer(2, Some("a")), peer(3, Some("a")), peer(4, None)];
        let mut msdp = Msdp::new(MsdpSettings {
            address: ip(1),
            originator: ip(1),
            peers,
        });
        let mut sessions = Vec::new();
        for n in 2..5 {
            let (sender, letters) = mpsc::channel(8);
            msdp.up(ip(n), sender, now);
            sessions.push(letters);
        }
        let mut heard = || {
            let heard = sessions.iter_mut().map(|s| {
                let mut letters = Vec::new();
                while let Ok(letter) = s.try_recv() {
                    letters.push(Active::read(&letter[3..]).unwrap());
                }
                letters
            });
            heard.map(|letters| letters.len()).collect::<Vec<_>>()
        };
        let pair = (ip(9), Ipv4Addr::new(239, 1, 1, 1));
        let active = |point| Active {
            point: ip(point),
            pairs: vec![pair],
        };
        assert!(msdp.is_accepted(ip(2), ip(7), &[]));
        msdp.accept(ip(2), &active(7), now);
        assert_eq!(heard(), [0, 0, 1]);
        // Only from there if it is on the way
        assert!(!msdp.is_accepted(ip(4), ip(8), &[]));
        assert!(msdp.is_accepted(ip(4), ip(8), &[ip(4).into()]));
        assert!(!msdp.is_accepted(ip(2), ip(1), &[]));
        msdp.accept(ip(4), &active(8), now);
        assert_eq!(heard(), [1, 1, 0]);
        // Our own ones, once in a minute
        let own = BTreeSet::from([pair]);
        for second in 0..61 {
            msdp.tick(&own, now + Duration::from_secs(second));
        }
        assert_eq!(heard(), [2, 2, 2]);
        assert_eq!(msdp.cache_size(), 2);
        // Somebody new gets everything.
        let (sender, mut letters) = mpsc::channel(8);
        msdp.up(ip(3), sender, now);
        letters.close();
        assert_eq!(letters.len(), 2);
        msdp.tick(&own, now + CACHE_TIME);
        assert_eq!(msdp.cache_size(), 0);
    }
}
