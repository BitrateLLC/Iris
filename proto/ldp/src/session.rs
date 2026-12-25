//! One TCP connection to a neighbor (RFC 5036, 2.5).

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsFd, AsRawFd};
use std::time::Duration;

use iris_auth::TcpAuth;
use iris_sys::tcp_auth;
use iris_types::NetAddr;
use socket2::SockRef;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep_until, timeout};

use crate::packet::{self, Body, MAX_PDU, Message, Restart, Session, Status, status};

pub const PORT: u16 = 646;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// What sessions tell the protocol
pub enum Event {
    Up {
        peer: Ipv4Addr,
        session: u64,
        /// What the neighbor said about itself
        theirs: Session,
        /// Dropping it ends the session.
        out: mpsc::UnboundedSender<Vec<Body>>,
    },
    Message {
        session: u64,
        message: Message,
    },
    Down {
        peer: Ipv4Addr,
        session: u64,
        /// Whether the neighbor turned the parameters down
        rejected: bool,
        /// Whether the neighbor will not come back soon
        shutdown: bool,
        reason: String,
    },
}

#[derive(Debug, Clone)]
pub struct Parameters {
    pub session: u64,
    pub own: Ipv4Addr,
    pub peer: Ipv4Addr,
    /// This router begins to talk.
    pub active: bool,
    pub keep_alive: u16,
    pub restart: Restart,
}

#[derive(Debug)]
enum End {
    Io(io::Error),
    /// The neighbor closed the connection or said why.
    Closed(Option<Status>),
    /// This router ends it, and says why.
    Local(Status),
}

impl From<io::Error> for End {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<Status> for End {
    fn from(status: Status) -> Self {
        Self::Local(status)
    }
}

impl std::fmt::Display for End {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Closed(None) => write!(f, "closed by the neighbor"),
            Self::Closed(Some(status)) => write!(f, "the neighbor says: {status}"),
            Self::Local(status) => write!(f, "{status}"),
        }
    }
}

pub fn host(ip: IpAddr) -> NetAddr {
    NetAddr::from(ipnet::IpNet::from(ip))
}

/// Connects from one transport address to the other.
pub async fn connect(
    from: IpAddr,
    to: IpAddr,
    auth: &TcpAuth,
    gtsm: bool,
) -> io::Result<TcpStream> {
    let socket = if from.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.bind(SocketAddr::new(from, 0))?;
    tcp_auth::protect(&socket, host(to), auth, true)?;
    secure(&socket, to.is_ipv6(), gtsm)?;
    timeout(CONNECT_TIMEOUT, socket.connect(SocketAddr::new(to, PORT)))
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
}

/// Neighbors are on the same link, so nobody else can send packets with the highest TTL
/// (RFC 6720).
pub fn secure(stream: &(impl AsFd + AsRawFd), v6: bool, gtsm: bool) -> io::Result<()> {
    const HIGHEST: u32 = 255;
    let socket = SockRef::from(stream);
    if v6 {
        socket.set_unicast_hops_v6(HIGHEST)?;
    } else {
        socket.set_ttl_v4(HIGHEST)?;
    }
    if gtsm {
        tcp_auth::set_min_ttl(stream, v6, HIGHEST as u8)?;
    }
    Ok(())
}

/// Reads one PDU at a time.
struct Reader<R> {
    stream: R,
    max_pdu: usize,
}

impl<R: AsyncRead + Unpin> Reader<R> {
    /// Returns its messages, which all come from `peer`.
    async fn read(&mut self, peer: Ipv4Addr) -> Result<Vec<Message>, End> {
        let mut header = [0; 4];
        match self.stream.read_exact(&mut header).await {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Err(End::Closed(None)),
            result => result?,
        };
        let mut pdu = vec![0; packet::pdu_length(header, self.max_pdu)?];
        self.stream.read_exact(&mut pdu).await?;
        let (from, messages) = packet::decode(&pdu)?;
        if from != peer {
            return Err(Status::fatal(status::BAD_ID).into());
        }
        for message in &messages {
            match message.body {
                Body::Notification(status) if status.fatal => {
                    return Err(End::Closed(Some(status)));
                }
                Body::Invalid(status) if status.fatal => return Err(status.into()),
                _ => {}
            }
        }
        Ok(messages)
    }
}

struct Writer<W> {
    stream: W,
    own: Ipv4Addr,
    next_id: u32,
    max_pdu: usize,
}

impl<W: AsyncWrite + Unpin> Writer<W> {
    async fn write(&mut self, bodies: &[Body]) -> io::Result<()> {
        let raw = packet::encode(self.own, &mut self.next_id, bodies, self.max_pdu);
        self.stream.write_all(&raw).await
    }
}

/// Runs a session until it ends, which is the last thing that `events` hears of it.
pub async fn run<S>(stream: S, parameters: Parameters, events: mpsc::Sender<Event>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (read, write) = tokio::io::split(stream);
    let mut reader = Reader {
        stream: read,
        max_pdu: MAX_PDU,
    };
    let mut writer = Writer {
        stream: write,
        own: parameters.own,
        next_id: 1,
        max_pdu: MAX_PDU,
    };
    let end = exchange(&mut reader, &mut writer, &parameters, &events).await;
    if let End::Local(status) = end {
        let bye = [Body::Notification(status)];
        let _ = timeout(Duration::from_secs(1), writer.write(&bye)).await;
        let _ = writer.stream.shutdown().await;
    }
    let rejected = matches!(
        end,
        End::Closed(Some(Status {
            code: 0x11..=0x13 | 0x18,
            ..
        }))
    );
    let shutdown = matches!(&end, End::Closed(Some(s)) if s.code == status::SHUTDOWN);
    let down = Event::Down {
        shutdown,
        peer: parameters.peer,
        session: parameters.session,
        rejected,
        reason: end.to_string(),
    };
    let _ = events.send(down).await;
}

async fn exchange<R, W>(
    reader: &mut Reader<R>,
    writer: &mut Writer<W>,
    parameters: &Parameters,
    events: &mpsc::Sender<Event>,
) -> End
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let greeted = timeout(HANDSHAKE_TIMEOUT, greet(reader, writer, parameters)).await;
    let (theirs, keep_alive, early) = match greeted {
        Ok(Ok(greeted)) => greeted,
        Ok(Err(end)) => return end,
        Err(_) => return Status::fatal(status::KEEP_ALIVE).into(),
    };
    let (out, mut to_send) = mpsc::unbounded_channel();
    let session = parameters.session;
    let peer = parameters.peer;
    let up = Event::Up {
        peer,
        session,
        theirs,
        out,
    };
    if events.send(up).await.is_err() {
        return Status::fatal(status::SHUTDOWN).into();
    }

    // Both directions run on their own: a neighbor may not read before it has sent everything.
    let receive = async {
        let mut messages = early;
        loop {
            for message in messages {
                if matches!(message.body, Body::KeepAlive | Body::Ignored) {
                    continue;
                }
                if events
                    .send(Event::Message { session, message })
                    .await
                    .is_err()
                {
                    return Status::fatal(status::SHUTDOWN).into();
                }
            }
            messages = match timeout(keep_alive, reader.read(peer)).await {
                Ok(Ok(messages)) => messages,
                Ok(Err(end)) => return end,
                Err(_) => return Status::fatal(status::KEEP_ALIVE).into(),
            };
        }
    };
    let send = async {
        let mut next = Instant::now() + keep_alive / 3;
        loop {
            let mut bodies = tokio::select! {
                bodies = to_send.recv() => match bodies {
                    Some(bodies) => bodies,
                    None => return Status::fatal(status::SHUTDOWN).into(),
                },
                () = sleep_until(next) => vec![Body::KeepAlive],
            };
            while bodies.len() < 1000
                && let Ok(more) = to_send.try_recv()
            {
                bodies.extend(more);
            }
            match timeout(keep_alive, writer.write(&bodies)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return End::Io(e),
                Err(_) => return Status::fatal(status::KEEP_ALIVE).into(),
            }
            next = Instant::now() + keep_alive / 3;
        }
    };
    tokio::select! {
        end = receive => end,
        end = send => end,
    }
}

/// Agrees on the parameters. Returns those of the neighbor, the keepalive time, and messages that
/// came early.
async fn greet<R, W>(
    reader: &mut Reader<R>,
    writer: &mut Writer<W>,
    parameters: &Parameters,
) -> Result<(Session, Duration, Vec<Message>), End>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let own = Body::Initialization(Session {
        keep_alive: parameters.keep_alive,
        max_pdu: MAX_PDU as u16,
        receiver: parameters.peer,
        restart: Some(parameters.restart),
        end_of_labels: true,
    });
    if parameters.active {
        writer.write(std::slice::from_ref(&own)).await?;
    }
    let mut agreed = None;
    loop {
        let mut messages = reader.read(parameters.peer).await?.into_iter();
        while let Some(message) = messages.next() {
            match (message.body, agreed) {
                (Body::Initialization(session), None) => {
                    if session.receiver != parameters.own {
                        return Err(Status::fatal(status::NO_HELLO).into());
                    }
                    if session.keep_alive == 0 {
                        return Err(Status::fatal(status::BAD_KEEP_ALIVE).into());
                    }
                    let max_pdu = match session.max_pdu {
                        0..=255 => MAX_PDU,
                        len => MAX_PDU.min(len.into()),
                    };
                    reader.max_pdu = max_pdu;
                    writer.max_pdu = max_pdu;
                    let keep_alive = parameters.keep_alive.min(session.keep_alive);
                    agreed = Some((session, Duration::from_secs(keep_alive.into())));
                    if parameters.active {
                        writer.write(&[Body::KeepAlive]).await?;
                    } else {
                        writer.write(&[own.clone(), Body::KeepAlive]).await?;
                    }
                }
                (Body::KeepAlive, Some((theirs, keep_alive))) => {
                    return Ok((theirs, keep_alive, messages.collect()));
                }
                (Body::Ignored | Body::Notification(_), _) => {}
                // Nothing else is allowed yet.
                _ => return Err(Status::fatal(status::SHUTDOWN).into()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn two_routers_agree_and_talk() {
        let [a, b] = [1, 2].map(|n| Ipv4Addr::new(10, 0, 0, n));
        let (left, right) = tokio::io::duplex(MAX_PDU);
        let start = |stream, own, peer, active| {
            let (events, received) = mpsc::channel(16);
            let parameters = Parameters {
                session: 1,
                own,
                peer,
                active,
                keep_alive: 30,
                restart: Restart {
                    reconnect: 1,
                    recovery: 0,
                },
            };
            tokio::spawn(run(stream, parameters, events));
            received
        };
        let mut at_a = start(left, a, b, false);
        let mut at_b = start(right, b, a, true);
        let mut up = Vec::new();
        for (events, expected) in [(&mut at_a, b), (&mut at_b, a)] {
            match events.recv().await {
                Some(Event::Up {
                    peer, out, theirs, ..
                }) if peer == expected => {
                    assert!(theirs.end_of_labels && theirs.restart.is_some());
                    up.push(out);
                }
                _ => panic!("no session"),
            }
        }
        // More than fits into the connection, from both at once.
        let addresses = Body::Address {
            withdraw: false,
            addresses: vec![IpAddr::V4(a); 500],
        };
        for out in &up {
            for _ in 0..20 {
                out.send(vec![addresses.clone()]).unwrap();
            }
        }
        for events in [&mut at_a, &mut at_b] {
            for _ in 0..20 {
                match events.recv().await {
                    Some(Event::Message { message, .. }) => assert_eq!(message.body, addresses),
                    _ => panic!("no message"),
                }
            }
        }
        up.remove(0);
        let mut reasons = Vec::new();
        for events in [&mut at_a, &mut at_b] {
            match events.recv().await {
                Some(Event::Down { reason, .. }) => reasons.push(reason),
                _ => panic!("still up"),
            }
        }
        assert_eq!(
            reasons,
            ["shutdown (0xa)", "the neighbor says: shutdown (0xa)"]
        );
    }
}
