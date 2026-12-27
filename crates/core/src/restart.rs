//! Restarts of the whole daemon during which the kernel keeps forwarding.
//!
//! The old process leaves its kernel routes behind, and the neighbors keep the routes through this
//! router (RFC 4724, RFC 3623). In the new process, the protocols first learn the routes again.
//! Until then, the kernel routes stay as they are, and the neighbors are not told anything that
//! may turn out to be wrong a moment later.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tracing::{info, warn};

#[derive(Debug, Clone, Default)]
struct State {
    /// This process is about to be replaced.
    leaving: bool,
    recovering: bool,
    /// Those who still have to learn their routes again
    waiting_for: BTreeSet<String>,
    /// The highest sequence number of a signed packet that this process or the one before it sent
    sequence: u64,
}

#[derive(Debug, Clone)]
pub struct GracefulRestart(Arc<watch::Sender<State>>);

impl Default for GracefulRestart {
    fn default() -> Self {
        Self(Arc::new(watch::Sender::default()))
    }
}

impl GracefulRestart {
    /// Longest time after which the routes learned so far have to do.
    pub const LIMIT: Duration = Duration::from_secs(240);

    /// Says that this process replaces another one. Recovery ends when the returned hold and all
    /// others are gone.
    pub fn begin_recovery(&self) -> Option<RestartHold> {
        self.0.send_modify(|s| s.recovering = true);
        let this = self.clone();
        tokio::spawn(async move {
            if tokio::time::timeout(Self::LIMIT, this.recovered())
                .await
                .is_err()
            {
                let missing = this.waiting_for().join(", ");
                warn!(%missing, "graceful restart: not waiting any longer");
                this.0.send_modify(|s| s.recovering = false);
            }
        });
        self.hold("irisd")
    }

    /// During a recovery, makes everybody wait until the returned value is dropped.
    pub fn hold(&self, name: &str) -> Option<RestartHold> {
        let held = self.0.send_if_modified(|s| {
            if s.recovering {
                s.waiting_for.insert(name.to_string());
            }
            s.recovering
        });
        held.then(|| RestartHold {
            restart: self.clone(),
            name: name.to_string(),
        })
    }

    /// Neighbors that stay up reject packets with lower numbers, so the next process has to go on
    /// from here.
    pub fn sent_sequence(&self, number: u64) {
        self.0.send_if_modified(|s| {
            let is_higher = number > s.sequence;
            s.sequence = s.sequence.max(number);
            is_higher
        });
    }

    pub fn sequence(&self) -> u64 {
        self.0.borrow().sequence
    }

    pub fn is_recovering(&self) -> bool {
        self.0.borrow().recovering
    }

    /// Returns when it is time to use the routes, which mostly is at once.
    pub async fn recovered(&self) {
        // Fails only without a sender, which `self` has.
        let _ = self.0.subscribe().wait_for(|s| !s.recovering).await;
    }

    pub fn waiting_for(&self) -> Vec<String> {
        self.0.borrow().waiting_for.iter().cloned().collect()
    }

    /// From now on, protocols that end leave everything in place for the next process.
    pub fn leave(&self) {
        self.0.send_modify(|s| s.leaving = true);
    }

    pub fn is_leaving(&self) -> bool {
        self.0.borrow().leaving
    }
}

/// See [`GracefulRestart::hold`].
#[derive(Debug)]
pub struct RestartHold {
    restart: GracefulRestart,
    name: String,
}

impl Drop for RestartHold {
    fn drop(&mut self) {
        self.restart.0.send_modify(|s| {
            s.waiting_for.remove(&self.name);
            if s.recovering && s.waiting_for.is_empty() {
                s.recovering = false;
                info!("graceful restart finished: all routes are back");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn recovery_ends_with_the_last_hold() {
        let restart = GracefulRestart::default();
        assert!(restart.hold("early").is_none());
        restart.recovered().await;

        let first = restart.begin_recovery();
        let second = restart.hold("bgp");
        drop(first);
        assert_eq!(restart.waiting_for(), ["bgp"]);
        assert!(restart.is_recovering());
        drop(second);
        restart.recovered().await;
        assert!(!restart.is_recovering());
    }
}
