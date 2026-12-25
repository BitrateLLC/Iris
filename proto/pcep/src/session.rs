//! A session with another PCEP speaker (RFC 5440 4.2 and appendix A)

use std::io;
use std::net::IpAddr;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep_until, timeout};

use crate::lsp::Abilities;
use crate::packet::{CLOSE, ERROR, HEADER, Kind, Message, OPEN, Object, Open};

/// How long the other side has for its Open and Keepalive
const PATIENCE: Duration = Duration::from_secs(60);
const SEND_TIMEOUT: Duration = Duration::from_secs(10);
/// How many unknown messages may come within a minute
const MAX_UNKNOWN: u32 = 5;

/// Reasons to close
const NO_REASON: u8 = 1;
const IS_DEAD: u8 = 2;
const MALFORMED: u8 = 3;
pub const UNKNOWN_REPLIES: u8 = 4;
const UNKNOWN_MESSAGES: u8 = 5;

/// Problems before the session is up
const SETUP: u8 = 1;
const INVALID_OPEN: u8 = 1;
const NO_OPEN: u8 = 2;
const IS_NEGOTIABLE: u8 = 4;
const BAD_PROPOSAL: u8 = 6;
const NO_KEEPALIVE: u8 = 7;
const NOT_SUPPORTED: u8 = 2;

pub enum Event {
    Up(Abilities),
    Message(Message),
    Down(String),
}

/// Which session it is about
pub type Report = (IpAddr, u64, Event);

pub struct Parameters {
    pub peer: IpAddr,
    /// Ours, to tell it from others with the same peer
    pub id: u64,
    pub open: Open,
}

pub fn close(reason: u8) -> Message {
    Message::new(Kind::Close, vec![Object::new(CLOSE, [0, 0, 0, reason])])
}

pub fn cease() -> Message {
    close(NO_REASON)
}

fn describe(message: &Message) -> String {
    let error = message.find(ERROR).map(|e| (e.body.get(2), e.body.get(3)));
    match error {
        Some((Some(kind), Some(value))) => format!("the neighbor says: error {kind}/{value}"),
        _ => "the neighbor says: error".into(),
    }
}

/// Collects messages. What has arrived is not lost if nobody waits for the rest.
#[derive(Default)]
struct Reader {
    buffer: Vec<u8>,
}

impl Reader {
    /// `Ok(None)` for something that is no message
    async fn read<R: AsyncRead + Unpin>(&mut self, stream: &mut R) -> io::Result<Option<Message>> {
        loop {
            if let Some(header) = self.buffer.first_chunk::<HEADER>() {
                let Some(len) = Message::length(*header) else {
                    return Ok(None);
                };
                if self.buffer.len() >= HEADER + len {
                    let rest = self.buffer.split_off(HEADER + len);
                    let message = std::mem::replace(&mut self.buffer, rest);
                    return Ok(Message::read(message[1], &message[HEADER..]));
                }
            }
            if stream.read_buf(&mut self.buffer).await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }
}

struct Session<S> {
    stream: S,
    reader: Reader,
    /// Our side
    open: Open,
    sent_at: Instant,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Session<S> {
    async fn send(&mut self, message: &Message) -> io::Result<()> {
        self.sent_at = Instant::now();
        timeout(SEND_TIMEOUT, self.stream.write_all(&message.write()))
            .await
            .map_err(|_| io::ErrorKind::TimedOut)?
    }

    /// Tells the other side why it is over.
    async fn end(&mut self, message: Message, reason: &str) -> String {
        let _ = self.send(&message).await;
        let _ = timeout(SEND_TIMEOUT, self.stream.shutdown()).await;
        reason.into()
    }

    /// Agrees on what the session is like, and returns what the other side has said.
    async fn agree(&mut self) -> Result<Open, String> {
        let gone = |e: io::Error| e.to_string();
        let open = Message::new(Kind::Open, vec![self.open.object()]);
        self.send(&open).await.map_err(gone)?;
        let mut theirs = None;
        let mut is_accepted = false;
        let mut has_changed = false;
        let mut until = Instant::now() + PATIENCE;
        loop {
            let message = tokio::select! {
                message = self.reader.read(&mut self.stream) => message.map_err(gone)?,
                () = sleep_until(until) => {
                    let (value, reason) = match theirs {
                        None => (NO_OPEN, "no Open message"),
                        Some(_) => (NO_KEEPALIVE, "no answer to our Open message"),
                    };
                    return Err(self.end(Message::error(SETUP, value), reason).await);
                }
            };
            let kind = message.as_ref().map(|m| m.kind);
            match (kind, message) {
                (Some(Ok(Kind::Open)), Some(message)) if theirs.is_none() => {
                    let is_single = message.objects.iter().filter(|o| o.class == OPEN).count() == 1;
                    let bad = (SETUP, INVALID_OPEN);
                    let open = message.find(OPEN).filter(|_| is_single).ok_or(bad);
                    let open = match open.and_then(Open::read) {
                        Ok(open) => open,
                        Err((kind, value)) => {
                            let error = Message::error(kind, value);
                            return Err(self.end(error, "bad Open message").await);
                        }
                    };
                    theirs = Some(open);
                    let keepalive = Message::new(Kind::Keepalive, Vec::new());
                    self.send(&keepalive).await.map_err(gone)?;
                }
                (Some(Ok(Kind::Keepalive)), _) => is_accepted = true,
                (Some(Ok(Kind::Error)), Some(message)) => {
                    let error = message
                        .find(ERROR)
                        .map(|e| e.body.get(2..4) == Some(&[SETUP, IS_NEGOTIABLE]));
                    let proposal = message.find(OPEN).and_then(|o| Open::read(o).ok());
                    let proposal = proposal.filter(|_| error == Some(true));
                    let Some(proposal) = proposal else {
                        return Err(describe(&message));
                    };
                    // Without Keepalives, nobody would notice that we are gone.
                    if proposal.keepalive == 0 || has_changed {
                        let error = Message::error(SETUP, BAD_PROPOSAL);
                        return Err(self.end(error, "cannot agree on timers").await);
                    }
                    has_changed = true;
                    self.open.keepalive = proposal.keepalive;
                    self.open.dead = proposal.dead;
                    let open = Message::new(Kind::Open, vec![self.open.object()]);
                    self.send(&open).await.map_err(gone)?;
                    until = Instant::now() + PATIENCE;
                }
                _ => {
                    let error = Message::error(SETUP, INVALID_OPEN);
                    return Err(self.end(error, "bad message instead of Open").await);
                }
            }
            if let Some(theirs) = theirs.take_if(|_| is_accepted) {
                return Ok(theirs);
            }
        }
    }
}

async fn talk<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    p: &Parameters,
    outgoing: &mut mpsc::Receiver<Message>,
    events: &mpsc::Sender<Report>,
) -> String {
    let mut session = Session {
        stream,
        reader: Reader::default(),
        open: p.open.clone(),
        sent_at: Instant::now(),
    };
    let theirs = tokio::select! {
        theirs = session.agree() => match theirs {
            Ok(theirs) => theirs,
            Err(reason) => return reason,
        },
        message = outgoing.recv() => {
            let _ = session.send(&message.unwrap_or_else(cease)).await;
            return "closed before it was up".into();
        }
    };
    let _ = events
        .send((p.peer, p.id, Event::Up(theirs.abilities)))
        .await;
    let seconds = |n: u8| Duration::from_secs(n.into());
    let far = Duration::from_secs(86_400);
    let has_dead = theirs.keepalive != 0 && theirs.dead != 0;
    let dead = if has_dead { seconds(theirs.dead) } else { far };
    let keepalive = match session.open.keepalive {
        0 => far,
        n => seconds(n),
    };
    let mut heard = Instant::now();
    let (mut unknown, mut unknown_since) = (0, Instant::now());
    loop {
        tokio::select! {
            message = session.reader.read(&mut session.stream) => {
                heard = Instant::now();
                let message = match message {
                    Ok(Some(message)) => message,
                    Ok(None) => return session.end(close(MALFORMED), "malformed message").await,
                    Err(e) => return e.to_string(),
                };
                match message.kind {
                    Ok(Kind::Keepalive | Kind::Open) => {}
                    Ok(Kind::Close) => return "closed by the neighbor".into(),
                    Ok(_) => {
                        let event = (p.peer, p.id, Event::Message(message));
                        if events.send(event).await.is_err() {
                            return String::new();
                        }
                    }
                    Err(_) => {
                        if unknown_since.elapsed() > Duration::from_secs(60) {
                            (unknown, unknown_since) = (0, heard);
                        }
                        unknown += 1;
                        if unknown >= MAX_UNKNOWN {
                            let close = close(UNKNOWN_MESSAGES);
                            return session.end(close, "too many unknown messages").await;
                        }
                        let error = Message::error(NOT_SUPPORTED, 0);
                        if let Err(e) = session.send(&error).await {
                            return e.to_string();
                        }
                    }
                }
            }
            message = outgoing.recv() => {
                let message = message.unwrap_or_else(cease);
                if message.kind == Ok(Kind::Close) {
                    return session.end(message, "closed").await;
                }
                if let Err(e) = session.send(&message).await {
                    return e.to_string();
                }
            }
            () = sleep_until(session.sent_at + keepalive) => {
                let message = Message::new(Kind::Keepalive, Vec::new());
                if let Err(e) = session.send(&message).await {
                    return e.to_string();
                }
            }
            () = sleep_until(heard + dead) => {
                return session.end(close(IS_DEAD), "nothing heard for too long").await;
            }
        }
    }
}

/// Runs a session until it is over. It ends if `outgoing` does, or after a Close.
pub async fn run<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    parameters: Parameters,
    mut outgoing: mpsc::Receiver<Message>,
    events: mpsc::Sender<Report>,
) {
    let reason = talk(stream, &parameters, &mut outgoing, &events).await;
    let event = Event::Down(reason);
    let _ = events.send((parameters.peer, parameters.id, event)).await;
}
