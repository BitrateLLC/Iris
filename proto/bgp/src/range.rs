//! `neighbor range`: every neighbor that connects gets a session of its own.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use iris_core::{Child, ProtoCmd, ProtoState, ProtoStatus, ProtocolContext};
use iris_rib::ChannelConfig;
use iris_types::{NetAddr, ProtoClass};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tracing::{info, warn};

use crate::damping::Damper;
use crate::fsm::{BgpPeerConfig, BgpProtocol};
use crate::listener::{Peer, Subscription};

struct Neighbor {
    child: Child,
    streams: mpsc::Sender<TcpStream>,
}

pub(crate) async fn run(
    cfg: BgpPeerConfig,
    range: NetAddr,
    mut ctx: ProtocolContext,
    mut cmd_rx: mpsc::Receiver<ProtoCmd>,
) -> anyhow::Result<()> {
    let since = SystemTime::now();
    // These only take part in changes of the configuration, for the sessions to come.
    let damper = Arc::new(Damper::new(&cfg.name, cfg.damping));
    ctx.damping
        .register(&cfg.name, Arc::<Damper>::downgrade(&damper));
    let second = match &cfg.secondary_table {
        Some(table) => match ctx.tables.get(table).await {
            Some(table) => Some(table.attach_channel(second_channel(&cfg)).await?),
            None => None,
        },
        None => None,
    };

    let addr = cfg
        .listen_addr
        .ok_or_else(|| anyhow::anyhow!("a range of neighbors needs an address to listen on"))?;
    let mut listener =
        Subscription::register(ctx.vrf.device(), addr, Peer::Range(range), &cfg.tcp_auth).await?;
    info!(protocol = %cfg.name, %addr, %range, "waiting for BGP neighbors");

    let mut neighbors: HashMap<IpAddr, Neighbor> = HashMap::new();
    // After a restart, nobody knows how many neighbors will come back. All of them drop our
    // routes after this time.
    let mut restart_hold = ctx.restart_hold.take();
    let give_up = tokio::time::sleep(Duration::from_secs(cfg.gr_time.into()));
    tokio::pin!(give_up);
    loop {
        tokio::select! {
            () = ctx.cancel.cancelled() => break,
            () = &mut give_up, if restart_hold.is_some() => restart_hold = None,
            event = ctx.channel.recv_event() => {
                if event.is_none() {
                    break;
                }
            }
            cmd = cmd_rx.recv() => match cmd {
                Some(ProtoCmd::GetStatus(reply)) => {
                    neighbors.retain(|_, n| !n.child.task.is_finished());
                    let _ = reply.send(ProtoStatus {
                        name: cfg.name.clone(),
                        class: ProtoClass::Bgp,
                        table: cfg.table.clone(),
                        state: ProtoState::Up,
                        info: format!("{} neighbors from {range}", neighbors.len()),
                        since,
                    });
                }
                Some(ProtoCmd::Reload(reply)) => {
                    let _ = reply.send(reload(&neighbors).await);
                }
                Some(ProtoCmd::Shutdown) | None => break,
            },
            stream = listener.accept() => {
                let Some(mut stream) = stream else {
                    break;
                };
                let Ok(remote) = stream.peer_addr() else {
                    continue;
                };
                let ip = remote.ip();
                if let Some(neighbor) = neighbors.get(&ip) {
                    match neighbor.streams.try_send(stream) {
                        Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => continue,
                        Err(mpsc::error::TrySendError::Closed(back)) => stream = back,
                    }
                }
                if let Some(old) = neighbors.remove(&ip) {
                    // It just gave up waiting for this connection.
                    let _ = old.child.task.await;
                }
                neighbors.retain(|_, n| !n.child.task.is_finished());
                match start(&cfg, ip, stream, &ctx, &damper).await {
                    Ok(neighbor) => {
                        neighbors.insert(ip, neighbor);
                    }
                    Err(error) => warn!(protocol = %cfg.name, %ip, %error, "cannot start a session with the neighbor"),
                }
            }
        }
    }

    listener.unregister().await;
    for neighbor in neighbors.values() {
        let _ = neighbor.child.cmd_tx.try_send(ProtoCmd::Shutdown);
    }
    for (_, neighbor) in neighbors {
        let _ = neighbor.child.task.await;
    }
    if let Some(second) = second {
        let _ = second.detach().await;
    }
    let _ = ctx.channel.detach().await;
    Ok(())
}

/// This channel carries no routes, but keeps the filters for the sessions.
pub(crate) fn channel(cfg: &BgpPeerConfig) -> ChannelConfig {
    ChannelConfig {
        in_filter: Arc::clone(&cfg.in_filter),
        out_filter: Arc::clone(&cfg.out_filter),
        export_enabled: false,
        ..ChannelConfig::new(&cfg.name)
    }
}

fn second_channel(cfg: &BgpPeerConfig) -> ChannelConfig {
    let (import, export) = (&cfg.secondary_in_filter, &cfg.secondary_out_filter);
    ChannelConfig {
        name: format!("{}:sec", cfg.name),
        in_filter: Arc::clone(import.as_ref().unwrap_or(&cfg.in_filter)),
        out_filter: Arc::clone(export.as_ref().unwrap_or(&cfg.out_filter)),
        ..channel(cfg)
    }
}

async fn start(
    cfg: &BgpPeerConfig,
    ip: IpAddr,
    stream: TcpStream,
    ctx: &ProtocolContext,
    damper: &Damper,
) -> anyhow::Result<Neighbor> {
    let mut own = BgpPeerConfig {
        name: format!("{}/{ip}", cfg.name),
        peer_addr: ip,
        peer_range: None,
        damping: damper.config(),
        ..cfg.clone()
    };
    if let Some(table) = ctx.tables.get(&cfg.table).await
        && let Some(filters) = table.channel_filters(&cfg.name).await
    {
        (own.in_filter, own.out_filter) = filters;
    }
    if let Some(table) = &cfg.secondary_table
        && let Some(table) = ctx.tables.get(table).await
        && let Some(filters) = table.channel_filters(&format!("{}:sec", cfg.name)).await
    {
        own.secondary_in_filter = Some(filters.0);
        own.secondary_out_filter = Some(filters.1);
    }
    let (streams, incoming) = mpsc::channel(8);
    streams.try_send(stream)?;
    let proto = BgpProtocol::for_connections(own, incoming);
    let child = ctx.spawn_child(&cfg.name, Box::new(proto)).await?;
    Ok(Neighbor { child, streams })
}

async fn reload(neighbors: &HashMap<IpAddr, Neighbor>) -> Result<(), String> {
    let mut errors = Vec::new();
    for (ip, neighbor) in neighbors {
        let (reply, answer) = oneshot::channel();
        let sent = neighbor.child.cmd_tx.send(ProtoCmd::Reload(reply)).await;
        if sent.is_ok()
            && let Ok(Err(error)) = answer.await
        {
            errors.push(format!("{ip}: {error}"));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}
