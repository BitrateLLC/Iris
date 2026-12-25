//! Lets others ask a protocol for its state in detail, for those that have more to tell than a
//! line.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use tokio::sync::{mpsc, oneshot};

use crate::Section;

const TIMEOUT: Duration = Duration::from_secs(2);

type Query<T> = oneshot::Sender<T>;

/// The state in the terms of standard YANG modules
pub type StateQueries = Queries<Value>;
/// The same for `irisctl show details`
pub type DetailQueries = Queries<Vec<Section>>;

pub struct Queries<T> {
    protocols: Arc<StdMutex<BTreeMap<String, mpsc::Sender<Query<T>>>>>,
}

impl<T> Default for Queries<T> {
    fn default() -> Self {
        Self {
            protocols: Arc::default(),
        }
    }
}

impl<T> Clone for Queries<T> {
    fn clone(&self) -> Self {
        Self {
            protocols: Arc::clone(&self.protocols),
        }
    }
}

impl<T> Queries<T> {
    /// Where the questions for a protocol arrive.
    pub fn answer(&self, protocol: &str) -> mpsc::Receiver<Query<T>> {
        let (tx, rx) = mpsc::channel(4);
        let mut protocols = self.protocols.lock().expect("state queries poisoned");
        protocols.insert(protocol.into(), tx);
        rx
    }

    pub(crate) fn release(&self, protocol: &str) {
        let mut protocols = self.protocols.lock().expect("state queries poisoned");
        protocols.remove(protocol);
    }

    /// `None` if the protocol has nothing to tell.
    pub async fn ask(&self, protocol: &str) -> Option<T> {
        let protocol = {
            let protocols = self.protocols.lock().expect("state queries poisoned");
            protocols.get(protocol)?.clone()
        };
        let (reply, answer) = oneshot::channel();
        protocol.try_send(reply).ok()?;
        tokio::time::timeout(TIMEOUT, answer).await.ok()?.ok()
    }
}

/// `yang:date-and-time` (RFC 6991)
pub fn date_and_time(time: SystemTime) -> String {
    let seconds = time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    // Years that start in March have their leap day at the end; 719468 days before 1970, a cycle
    // of 400 of them began.
    let days = days + 719_468;
    let (cycle, day) = (days / 146_097, days % 146_097);
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let day = day - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    let year = year + cycle * 400 + u64::from(month <= 2);
    let (hour, minute, second) = (rest / 3600, rest / 60 % 60, rest % 60);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        let date = |seconds| date_and_time(UNIX_EPOCH + Duration::from_secs(seconds));
        assert_eq!(date(0), "1970-01-01T00:00:00Z");
        assert_eq!(date(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(date(1_798_113_599), "2026-12-24T11:59:59Z");
        assert_eq!(date(4_107_542_400), "2100-03-01T00:00:00Z");
    }
}
