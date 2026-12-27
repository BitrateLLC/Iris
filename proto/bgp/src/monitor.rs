//! Tells those who watch (`iris_core::Watchers`) what a session receives and sends.

use std::time::Duration;

use iris_core::{WatchSender, WatchedUpdate, Watchers};
use iris_types::{AddrFamily, NetAddr};
use tokio::sync::watch;

use crate::packet::{
    AFI_IPV4, AFI_IPV6, BgpCodecOpts, BgpMessage, PathAttribute, UpdateMessage, encode_message_opts,
};

/// How many routes to tell about at a time
pub(crate) const CHUNK: usize = 256;

/// A prefix and its path ID (RFC 7911)
type PathKey = (NetAddr, u32);

pub(crate) const FAMILIES: [AddrFamily; 2] = [AddrFamily::Ipv4, AddrFamily::Ipv6];

/// The address families whose routes an UPDATE is about
fn families(update: &UpdateMessage) -> [bool; 2] {
    let mut found = [
        !update.nlri.is_empty() || !update.withdrawn_routes.is_empty(),
        false,
    ];
    // Without anything in it, it is the End-of-RIB for IPv4.
    found[0] |= update.attributes.is_empty();
    for attribute in &update.attributes {
        if let PathAttribute::MpReachNlri { afi, .. } | PathAttribute::MpUnreachNlri { afi, .. } =
            attribute
        {
            found[0] |= *afi == AFI_IPV4;
            found[1] |= *afi == AFI_IPV6;
        }
    }
    found
}

/// How far a watcher is with what the neighbor had already in one address family
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sent {
    /// The routes after this prefix, or all
    Next(Option<NetAddr>),
    /// The table was asked for some of them.
    Asked(Option<NetAddr>),
    Done,
}

struct Watcher {
    sender: WatchSender,
    /// Of the address families that this is about
    families: [bool; 2],
    /// What this session had when the watcher came
    received: Vec<PathKey>,
    sent: [Sent; 2],
    is_behind: bool,
}

impl Watcher {
    /// Whether to tell more about what this session had already.
    fn is_next(&self) -> bool {
        self.is_behind && !self.is_waiting() && self.sender.has_room()
    }

    fn is_waiting(&self) -> bool {
        self.sent.iter().any(|sent| matches!(sent, Sent::Asked(_)))
    }

    fn wants(&self, is_sent: bool) -> bool {
        let request = &self.sender.request;
        if is_sent {
            request.sent
        } else {
            request.received
        }
    }
}

pub(crate) struct Monitor {
    proto_name: String,
    session: u64,
    /// The table of each address family, as in `families`
    tables: [Option<String>; 2],
    rx_opts: BgpCodecOpts,
    tx_opts: BgpCodecOpts,
    all: Watchers,
    changes: watch::Receiver<()>,
    last_id: u64,
    watchers: Vec<Watcher>,
}

/// What to tell the watcher with this index
pub(crate) enum Backlog {
    Received(usize, Vec<PathKey>),
    /// Routes of the address family with this index in [`FAMILIES`], from [`Monitor::sent_after`] on
    Sent(u64, usize),
}

impl Monitor {
    /// At the beginning of a session, when it has no routes yet
    pub fn new(
        all: &Watchers,
        proto_name: &str,
        session: u64,
        tables: [Option<String>; 2],
        (rx_opts, tx_opts): (BgpCodecOpts, BgpCodecOpts),
    ) -> Self {
        let mut monitor = Self {
            proto_name: proto_name.to_string(),
            session,
            tables,
            rx_opts,
            tx_opts,
            changes: all.changes(),
            all: all.clone(),
            last_id: 0,
            watchers: Vec::new(),
        };
        monitor.update();
        for watcher in &mut monitor.watchers {
            watcher.is_behind = false;
        }
        monitor
    }

    /// Whether anybody new is there.
    fn update(&mut self) -> bool {
        self.changes.borrow_and_update();
        self.watchers.retain(|w| !w.sender.is_gone());
        let last_id = self.last_id;
        for sender in self.all.current() {
            self.last_id = self.last_id.max(sender.id());
            let uses = |table: &Option<String>| table.as_ref() == Some(&sender.request.table);
            let families = [uses(&self.tables[0]), uses(&self.tables[1])];
            if sender.id() > last_id && families != [false; 2] {
                self.watchers.push(Watcher {
                    sender,
                    families,
                    received: Vec::new(),
                    sent: [Sent::Done; 2],
                    is_behind: true,
                });
            }
        }
        self.last_id > last_id
    }

    /// Whether anybody wants to know what comes or goes.
    pub fn watches(&self, is_sent: bool) -> bool {
        self.watchers.iter().any(|w| w.wants(is_sent))
    }

    /// Ends when there is something to do for `update_backlog` and `backlog`.
    pub async fn ready(&mut self) {
        loop {
            if self.watchers.iter().any(Watcher::is_next) {
                return;
            }
            // Nobody tells when a queue has become shorter.
            let is_behind = self.watchers.iter().any(|w| w.is_behind && !w.is_waiting());
            let again = if is_behind { 20 } else { 3_600_000 };
            tokio::select! {
                _ = self.changes.changed() => {
                    self.changes.mark_changed();
                    return;
                }
                () = tokio::time::sleep(Duration::from_millis(again)) => {}
            }
        }
    }

    /// Notes what new watchers have to hear about.
    pub fn update_backlog(&mut self, received: impl Fn() -> Vec<PathKey>) {
        if !self.changes.has_changed().unwrap_or(false) || !self.update() {
            return;
        }
        for watcher in &mut self.watchers {
            if !watcher.is_behind || !watcher.received.is_empty() || watcher.sent != [Sent::Done; 2]
            {
                continue;
            }
            let wants = |prefix: &NetAddr| {
                watcher.families[usize::from(prefix.family() == AddrFamily::Ipv6)]
            };
            if watcher.sender.request.received {
                watcher.received = received();
                watcher.received.retain(|(prefix, _)| wants(prefix));
            }
            if watcher.sender.request.sent {
                watcher.sent = watcher.families.map(|is_wanted| match is_wanted {
                    true => Sent::Next(None),
                    false => Sent::Done,
                });
            }
        }
    }

    /// A part of what a watcher has to hear about, or nothing for now.
    pub fn backlog(&mut self) -> Option<Backlog> {
        let index = self.watchers.iter().position(Watcher::is_next)?;
        let watcher = &mut self.watchers[index];
        let rest = watcher.received.len().saturating_sub(CHUNK);
        if !watcher.received.is_empty() {
            return Some(Backlog::Received(index, watcher.received.split_off(rest)));
        }
        for (family, sent) in watcher.sent.iter_mut().enumerate() {
            if let Sent::Next(after) = *sent {
                *sent = Sent::Asked(after);
                return Some(Backlog::Sent(watcher.sender.id(), family));
            }
        }
        watcher.is_behind = false;
        let request = &watcher.sender.request;
        let ends = [(request.received, false), (request.sent, true)];
        let families = watcher.families;
        for is_sent in ends.iter().filter(|(wanted, _)| *wanted).map(|(_, s)| *s) {
            for (family, is_wanted) in FAMILIES.into_iter().zip(families) {
                if is_wanted {
                    let end = crate::record::end_of_rib(family);
                    self.tell(index, is_sent, end);
                }
            }
        }
        self.backlog()
    }

    fn index(&self, id: u64) -> Option<usize> {
        self.watchers.iter().position(|w| w.sender.id() == id)
    }

    /// The prefix after which this watcher has to hear about routes that were sent. Without it,
    /// that begins with the first one. `None` if nobody waits for that.
    pub fn sent_after(&self, id: u64, family: usize) -> Option<Option<NetAddr>> {
        match self.watchers[self.index(id)?].sent[family] {
            Sent::Asked(after) => Some(after),
            _ => None,
        }
    }

    /// The watcher was told about the routes up to `last`, or up to the end.
    pub fn told_sent(&mut self, id: u64, family: usize, last: Option<NetAddr>) {
        if let Some(index) = self.index(id) {
            let next = last.map_or(Sent::Done, |last| Sent::Next(Some(last)));
            self.watchers[index].sent[family] = next;
        }
    }

    /// Tells a watcher about a route that was sent before.
    pub fn tell_sent(&self, id: u64, update: UpdateMessage) {
        if let Some(index) = self.index(id) {
            self.tell(index, true, update);
        }
    }

    /// Tells a single watcher.
    pub fn tell(&self, index: usize, is_sent: bool, update: UpdateMessage) {
        if let Some((message, is_legacy)) = self.encode(is_sent, update) {
            self.watchers[index].sender.send(WatchedUpdate {
                proto_name: self.proto_name.clone(),
                session: self.session,
                is_sent,
                is_legacy,
                message,
            });
        }
    }

    fn encode(&self, is_sent: bool, update: UpdateMessage) -> Option<(Vec<u8>, bool)> {
        let opts = if is_sent { self.tx_opts } else { self.rx_opts };
        let message = encode_message_opts(&BgpMessage::Update(update), opts).ok()?;
        Some((message, !opts.use_4byte_asn))
    }

    /// Tells everybody who wants to know about messages that have just come or gone.
    pub fn tell_all(&self, is_sent: bool, updates: impl IntoIterator<Item = UpdateMessage>) {
        for update in updates {
            let about = families(&update);
            let is_about = |w: &Watcher| (0..2).any(|i| about[i] && w.families[i]);
            for index in 0..self.watchers.len() {
                if self.watchers[index].wants(is_sent) && is_about(&self.watchers[index]) {
                    self.tell(index, is_sent, update.clone());
                }
            }
        }
    }
}
