//! What has to happen after a protocol, however it ends.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::task::Poll;

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{error, info};

use crate::{
    Children, DetailQueries, FlowTable, GracefulRestart, LabelTable, LinkStateTable, OverlayTable,
    PathService, PolicyTable, ProtoCmd, Protocol, ProtocolContext, StateQueries, TeTable,
    TunnelTable, VrfTargets,
};

/// Removes what a protocol has said to others when it is dropped, so also if the task is aborted.
struct Cleanup {
    name: String,
    /// Ends the protocols that this one has started.
    cancel: CancellationToken,
    children: Children,
    labels: LabelTable,
    restart: GracefulRestart,
    link_state: LinkStateTable,
    flows: FlowTable,
    vrf_targets: VrfTargets,
    overlay: OverlayTable,
    policies: PolicyTable,
    te: TeTable,
    tunnels: TunnelTable,
    state_queries: StateQueries,
    details: DetailQueries,
    paths: PathService,
}

impl Cleanup {
    fn new(name: String, ctx: &ProtocolContext) -> Self {
        Self {
            name,
            cancel: ctx.cancel.clone(),
            children: ctx.children.clone(),
            labels: ctx.labels.clone(),
            restart: ctx.restart.clone(),
            link_state: ctx.link_state.clone(),
            flows: ctx.flows.clone(),
            vrf_targets: ctx.vrf_targets.clone(),
            overlay: ctx.overlay.clone(),
            policies: ctx.policies.clone(),
            te: ctx.te.clone(),
            tunnels: ctx.tunnels.clone(),
            state_queries: ctx.state_queries.clone(),
            details: ctx.details.clone(),
            paths: ctx.paths.clone(),
        }
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        let name = &self.name;
        self.cancel.cancel();
        if !self.restart.is_leaving() {
            self.labels.release_all(name);
        }
        self.link_state.release_all(name);
        self.flows.release_all(name);
        self.vrf_targets.release_all(name);
        self.overlay.release_all(name);
        self.policies.release_all(name);
        self.te.release(name);
        self.tunnels.release(name);
        self.state_queries.release(name);
        self.details.release(name);
        self.paths.release(name);
        self.children.remove(name);
    }
}

/// Runs a protocol to its end, or until it panics.
pub(crate) async fn run(
    proto: Box<dyn Protocol>,
    ctx: ProtocolContext,
    commands: mpsc::Receiver<ProtoCmd>,
) {
    let name = proto.name().to_string();
    let class = proto.proto_class();
    let _cleanup = Cleanup::new(name.clone(), &ctx);
    info!(protocol = %name, %class, "protocol task started");
    let mut running = proto.run(ctx, commands);
    let result = std::future::poll_fn(|cx| {
        // The panic must be over before the cleanup, as another one during it would end irisd.
        match catch_unwind(AssertUnwindSafe(|| running.as_mut().poll(cx))) {
            Ok(poll) => poll,
            Err(_) => Poll::Ready(Err(anyhow::anyhow!("it has panicked"))),
        }
    });
    match result.await {
        Ok(()) => info!(protocol = %name, "protocol task stopped"),
        Err(error) => error!(protocol = %name, %error, "protocol task exited with error"),
    }
}
