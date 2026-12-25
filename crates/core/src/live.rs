//! New options for protocols that keep running

use std::any::Any;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use tokio::sync::watch;

/// What it is depends on the protocol.
pub type Options = Arc<dyn Any + Send + Sync>;

#[derive(Clone, Default)]
pub struct LiveOptions(Arc<Mutex<BTreeMap<String, watch::Sender<Option<Options>>>>>);

impl LiveOptions {
    /// For the protocol with this name
    pub fn subscribe(&self, protocol: &str) -> watch::Receiver<Option<Options>> {
        let (sender, receiver) = watch::channel(None);
        let mut all = self.0.lock().expect("lock poisoned");
        all.insert(protocol.to_string(), sender);
        receiver
    }

    /// Returns `false` if the protocol is not running.
    pub fn send(&self, protocol: &str, options: Options) -> bool {
        let all = self.0.lock().expect("lock poisoned");
        let sender = all.get(protocol);
        sender.is_some_and(|sender| sender.send(Some(options)).is_ok())
    }
}
