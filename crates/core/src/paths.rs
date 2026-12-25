//! Lets a protocol ask another one for a path, which may know more of the network or of what
//! others want from it.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};

use crate::Constraints;

const TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq)]
pub struct PathQuestion {
    pub from: IpAddr,
    pub to: IpAddr,
    pub wanted: Constraints,
    /// Who may drive this one out: those with a lower number
    pub hold: u8,
    /// The path that the new one should replace, and its bandwidth
    pub existing: Option<(Vec<IpAddr>, f32)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathStep {
    pub address: IpAddr,
    /// There can be other routers before it.
    pub loose: bool,
}

pub type PathAnswer = Result<Vec<PathStep>, String>;
pub type PathRequest = (PathQuestion, oneshot::Sender<PathAnswer>);

#[derive(Clone, Default)]
pub struct PathService {
    servers: Arc<StdMutex<BTreeMap<String, mpsc::Sender<PathRequest>>>>,
}

impl PathService {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, mpsc::Sender<PathRequest>>> {
        self.servers.lock().expect("path service lock poisoned")
    }

    /// Where the questions for a protocol arrive.
    pub fn serve(&self, protocol: &str) -> mpsc::Receiver<PathRequest> {
        let (tx, rx) = mpsc::channel(64);
        self.lock().insert(protocol.into(), tx);
        rx
    }

    pub(crate) fn release(&self, protocol: &str) {
        self.lock().remove(protocol);
    }

    /// Asks one protocol after the other until one knows a path.
    pub async fn ask(&self, question: PathQuestion) -> PathAnswer {
        let servers: Vec<_> = self.lock().values().cloned().collect();
        let mut problem = "nobody to ask for a path".to_string();
        for server in servers {
            let (reply, answer) = oneshot::channel();
            if server.try_send((question.clone(), reply)).is_err() {
                continue;
            }
            match tokio::time::timeout(TIMEOUT, answer).await {
                Ok(Ok(Ok(path))) => return Ok(path),
                Ok(Ok(Err(reason))) => problem = reason,
                _ => problem = "no answer to the question for a path".into(),
            }
        }
        Err(problem)
    }
}
