//! The frame that many protocols have in common: they wait for something, deal with it, and
//! answer questions about their state.

use std::collections::BTreeMap;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use iris_types::{NetAddr, ProtoClass, RouteAttrs, RouteEntry, RouteSourceId};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::{ProtoCmd, ProtoState, ProtoStatus, ProtocolContext};

/// A table for `irisctl show details`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Section {
    pub title: String,
    pub header: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

impl Section {
    pub fn new(title: &str, header: &[&str], rows: impl IntoIterator<Item = Vec<String>>) -> Self {
        Self {
            title: title.into(),
            header: header.iter().map(ToString::to_string).collect(),
            rows: rows.into_iter().collect(),
        }
    }
}

#[async_trait]
pub trait Worker: Send {
    type Event: Send;

    /// The next thing to do. What has already arrived must not get lost if nobody waits for this
    /// any longer.
    async fn wait(&mut self) -> Self::Event;

    async fn handle(&mut self, event: Self::Event) -> anyhow::Result<()>;

    /// The state in a few words
    fn info(&self) -> String;

    fn state(&self) -> ProtoState {
        ProtoState::Up
    }

    fn details(&self) -> Vec<Section> {
        Vec::new()
    }

    /// Filters have changed, so that all routes have to go to the table again.
    async fn reload(&mut self) -> anyhow::Result<()> {
        Ok(())
    }

    async fn stop(&mut self) {}
}

/// What [`work`] needs to know about a protocol
pub struct Identity {
    pub name: String,
    pub class: ProtoClass,
    pub table: String,
}

/// Runs a protocol until it should stop. Its routes are removed once its context is dropped.
pub async fn work<W: Worker>(
    worker: &mut W,
    identity: Identity,
    ctx: &ProtocolContext,
    mut commands: mpsc::Receiver<ProtoCmd>,
) -> anyhow::Result<()> {
    let since = SystemTime::now();
    let mut questions = ctx.details.answer(&identity.name);
    let result = loop {
        tokio::select! {
            () = ctx.cancel.cancelled() => break Ok(()),
            event = worker.wait() => {
                if let Err(e) = worker.handle(event).await {
                    break Err(e);
                }
            }
            Some(reply) = questions.recv() => {
                let _ = reply.send(worker.details());
            }
            command = commands.recv() => match command {
                Some(ProtoCmd::GetStatus(reply)) => {
                    let _ = reply.send(ProtoStatus {
                        name: identity.name.clone(),
                        class: identity.class,
                        table: identity.table.clone(),
                        state: worker.state(),
                        info: worker.info(),
                        since,
                    });
                }
                Some(ProtoCmd::Reload(reply)) => {
                    let result = worker.reload().await;
                    let _ = reply.send(result.map_err(|e| e.to_string()));
                }
                Some(ProtoCmd::Shutdown) | None => break Ok(()),
            },
        }
    };
    worker.stop().await;
    result
}

/// Keeps the routes of a protocol in a table.
#[derive(Default)]
pub struct Publisher {
    published: BTreeMap<NetAddr, RouteAttrs>,
}

impl Publisher {
    pub fn len(&self) -> usize {
        self.published.len()
    }

    pub fn is_empty(&self) -> bool {
        self.published.is_empty()
    }

    /// Everything goes to the table again the next time.
    pub fn forget(&mut self) {
        self.published.clear();
    }

    /// Adds, changes and removes routes until there are only these.
    pub async fn publish(
        &mut self,
        ctx: &ProtocolContext,
        channel: &iris_rib::ChannelHandle,
        name: &str,
        wanted: BTreeMap<NetAddr, RouteAttrs>,
    ) -> anyhow::Result<()> {
        let source = || RouteSourceId::new(name, 0);
        for prefix in self.published.keys().filter(|p| !wanted.contains_key(p)) {
            channel.withdraw(*prefix, source()).await?;
        }
        for (prefix, attrs) in &wanted {
            if self.published.get(prefix) != Some(attrs) {
                let attrs = ctx.interner.intern(attrs.clone());
                channel
                    .update(RouteEntry::new(*prefix, source(), attrs))
                    .await?;
            }
        }
        self.published = wanted;
        Ok(())
    }
}

/// A number that nobody can guess
pub fn random() -> u64 {
    RandomState::new().build_hasher().finish()
}

/// Something between the two factors of a time, so that routers do not get into step
pub fn jitter(time: Duration, least: f64, most: f64) -> Duration {
    let share = random() as f64 / u64::MAX as f64;
    time.mul_f64(least + (most - least) * share)
}
