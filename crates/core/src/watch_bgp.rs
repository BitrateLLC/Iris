//! Lets others see the messages of BGP sessions (BMP does that).

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use iris_types::AddrFamily;
use tokio::sync::{mpsc, watch};

/// Bytes that may wait for a watcher. One that is slower than that is let go.
const MAX_WAITING: usize = 64 << 20;
/// While more than this waits, a session does not go on telling what it already has.
const LOW_WATER: usize = 1 << 20;

/// What somebody wants to see
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchRequest {
    /// The routing table that a session has to use for an address family
    pub table: String,
    /// What the neighbors send, before the import filter
    pub received: bool,
    /// What they get, after the export filter
    pub sent: bool,
}

/// An UPDATE of a session
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchedUpdate {
    pub proto_name: String,
    /// `BgpSessionInfo::session`
    pub session: u64,
    pub is_sent: bool,
    /// The message has AS numbers of 2 octets.
    pub is_legacy: bool,
    pub message: Vec<u8>,
}

impl WatchedUpdate {
    /// Memory in use while this waits
    fn size(&self) -> usize {
        size_of::<Self>() + self.proto_name.len() + self.message.len()
    }
}

#[derive(Default)]
struct Queue {
    waiting: AtomicUsize,
    has_lost: AtomicBool,
}

/// The end that the sessions write to
#[derive(Clone)]
pub struct WatchSender {
    id: u64,
    pub request: WatchRequest,
    queue: Arc<Queue>,
    tx: mpsc::UnboundedSender<WatchedUpdate>,
}

impl WatchSender {
    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn is_gone(&self) -> bool {
        self.tx.is_closed() || self.queue.has_lost.load(Ordering::Relaxed)
    }

    pub fn has_room(&self) -> bool {
        self.queue.waiting.load(Ordering::Relaxed) < LOW_WATER
    }

    pub fn send(&self, update: WatchedUpdate) {
        let len = update.size();
        if self.queue.waiting.load(Ordering::Relaxed) + len > MAX_WAITING {
            self.queue.has_lost.store(true, Ordering::Relaxed);
        }
        if !self.is_gone() {
            self.queue.waiting.fetch_add(len, Ordering::Relaxed);
            let _ = self.tx.send(update);
        }
    }
}

/// The end of the one who watches. Dropping it ends that.
pub struct WatchReceiver {
    queue: Arc<Queue>,
    rx: mpsc::UnboundedReceiver<WatchedUpdate>,
}

impl WatchReceiver {
    /// `None` when this was too slow and messages are missing.
    pub async fn recv(&mut self) -> Option<WatchedUpdate> {
        let update = self.rx.recv().await?;
        self.take(update)
    }

    /// One that is there already
    pub fn try_recv(&mut self) -> Option<WatchedUpdate> {
        let update = self.rx.try_recv().ok()?;
        self.take(update)
    }

    fn take(&self, update: WatchedUpdate) -> Option<WatchedUpdate> {
        self.queue
            .waiting
            .fetch_sub(update.size(), Ordering::Relaxed);
        (!self.queue.has_lost.load(Ordering::Relaxed)).then_some(update)
    }
}

/// All who watch
#[derive(Clone)]
pub struct Watchers {
    all: Arc<Mutex<Vec<WatchSender>>>,
    next_id: Arc<AtomicU64>,
    changed: Arc<watch::Sender<()>>,
}

impl Default for Watchers {
    fn default() -> Self {
        Self {
            all: Arc::default(),
            next_id: Arc::new(AtomicU64::new(1)),
            changed: Arc::new(watch::Sender::new(())),
        }
    }
}

impl Watchers {
    /// Sessions first tell what they already have.
    pub fn watch(&self, request: WatchRequest) -> WatchReceiver {
        let (tx, rx) = mpsc::unbounded_channel();
        let queue = Arc::new(Queue::default());
        let sender = WatchSender {
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            request,
            queue: Arc::clone(&queue),
            tx,
        };
        self.all
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(sender);
        self.changed.send_replace(());
        WatchReceiver { queue, rx }
    }

    /// Those that are still there, and a way to learn about new ones.
    pub fn current(&self) -> Vec<WatchSender> {
        let mut all = self.all.lock().unwrap_or_else(PoisonError::into_inner);
        all.retain(|w| !w.is_gone());
        all.clone()
    }

    pub fn changes(&self) -> watch::Receiver<()> {
        self.changed.subscribe()
    }
}

/// How many routes a session has at the moment, by address family
#[derive(Debug, Default)]
pub struct SessionCounts {
    received: [AtomicU64; 2],
    suppressed: [AtomicU64; 2],
    sent: [AtomicU64; 2],
}

/// A copy of `SessionCounts` for one address family
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FamilyCounts {
    /// Received, whatever the import filter says about them
    pub received: u64,
    /// Not used because of route flap damping
    pub suppressed: u64,
    /// Sent, after the export filter
    pub sent: u64,
}

impl SessionCounts {
    fn index(family: AddrFamily) -> usize {
        usize::from(family == AddrFamily::Ipv6)
    }

    pub fn set(&self, family: AddrFamily, counts: FamilyCounts) {
        let i = Self::index(family);
        self.received[i].store(counts.received, Ordering::Relaxed);
        self.suppressed[i].store(counts.suppressed, Ordering::Relaxed);
        self.sent[i].store(counts.sent, Ordering::Relaxed);
    }

    pub fn get(&self, family: AddrFamily) -> FamilyCounts {
        let i = Self::index(family);
        FamilyCounts {
            received: self.received[i].load(Ordering::Relaxed),
            suppressed: self.suppressed[i].load(Ordering::Relaxed),
            sent: self.sent[i].load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn slow_watchers_are_let_go() {
        let watchers = Watchers::default();
        let request = WatchRequest {
            table: "master4".into(),
            received: true,
            sent: false,
        };
        let mut slow = watchers.watch(request.clone());
        let mut fast = watchers.watch(request);
        let update = WatchedUpdate {
            proto_name: "p".into(),
            session: 1,
            is_sent: false,
            is_legacy: false,
            message: vec![0; MAX_WAITING / 5],
        };
        for _ in 0..5 {
            for watcher in watchers.current() {
                watcher.send(update.clone());
            }
            assert_eq!(fast.recv().await.as_ref(), Some(&update));
        }
        assert_eq!(slow.recv().await, None);
        assert_eq!(watchers.current().len(), 1);
        drop(fast);
        assert!(watchers.current().is_empty());
    }
}
