//! `irisd` - Iris Linux Routing Daemon (analogous to `bird`).
//!
//! Supports incremental hot-reconfigure via `SIGHUP` or `irisctl configure`.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use clap::Parser;
use ipnet::Ipv4Net;
use iris_config::{IrisConfig, ProtocolConfig};
use iris_core::{IrisDaemon, Protocol};
use iris_proto_aggregator::{AggregateRule, AggregatorConfig, AggregatorProtocol};
use iris_proto_babel::{BabelConfig, BabelPeerConfig, BabelProtocol};
use iris_proto_bfd::{BfdConfig, BfdNeighborConfig, BfdProtocol};
use iris_proto_bgp::{BgpPeerConfig, BgpProtocol};
use iris_proto_bmp::{BmpConfig, BmpProtocol};
use iris_proto_direct::DirectProtocol;
use iris_proto_kernel::KernelProtocol;
use iris_proto_mrt::{MrtConfig, MrtProtocol};
use iris_proto_ospf::{
    OspfConfig, OspfPeerConfig, OspfProtocol, OspfStubConfig, OspfTransportMode,
};
use iris_proto_pipe::PipeProtocol;
use iris_proto_rpki::{RpkiConfig, RpkiProtocol};
use iris_proto_static::{StaticProtocol, StaticRouteSpec};
use iris_rpc::ReconfigureHandler;
use iris_sys::KernelBackend;
use iris_sys::memory::MemoryKernelBackend;
use iris_types::NetAddr;
use tokio::sync::Mutex;
use tracing::{error, info, warn};

#[derive(Debug, Parser)]
#[command(name = "irisd", version, about = "Iris Linux Routing Daemon")]
struct Cli {
    /// Path to Iris TOML configuration file
    #[arg(short = 'c', long = "config", default_value = "/etc/iris/iris.toml")]
    config: PathBuf,

    /// Override Unix control socket path
    #[arg(short = 's', long = "socket")]
    socket: Option<PathBuf>,

    /// Parse & validate configuration file and exit (like `bird -p`)
    #[arg(short = 'p', long = "parse-only")]
    parse_only: bool,

    /// Run with an in-memory kernel backend instead of Linux Netlink
    #[arg(long = "dry-run")]
    dry_run: bool,
}

struct Reconfigurator {
    daemon: Arc<IrisDaemon>,
    default_config_path: PathBuf,
    active_control_socket: String,
    lock: Mutex<()>,
}

impl Reconfigurator {
    async fn apply_from_path(&self, path: &Path) -> Result<String> {
        let _guard = self.lock.lock().await;
        let cfg = IrisConfig::from_file(path)
            .with_context(|| format!("failed loading config from {}", path.display()))?;
        apply_config(&self.daemon, &cfg, Some(&self.active_control_socket)).await
    }
}

#[async_trait]
impl ReconfigureHandler for Reconfigurator {
    async fn reconfigure(&self, path: Option<&str>) -> Result<String, String> {
        let target = path
            .map(PathBuf::from)
            .unwrap_or_else(|| self.default_config_path.clone());
        self.apply_from_path(&target)
            .await
            .map_err(|e| format!("{e:#}"))
    }
}

/// Applies `cfg` incrementally against a running `IrisDaemon` (analogous to BIRD `config_commit`).
///
/// Validates immutable daemon/table settings and pre-builds all new/changed protocol instances
/// BEFORE stopping any active protocol so configuration errors roll back cleanly without
/// disrupting running sessions.
async fn apply_config(
    daemon: &IrisDaemon,
    cfg: &IrisConfig,
    active_control_socket: Option<&str>,
) -> Result<String> {
    // Phase 1: Validate immutable global & table properties before mutating daemon state
    if cfg.router_id != daemon.router_id() {
        anyhow::bail!(
            "live reconfigure cannot change router_id ({} -> {}); restart irisd",
            daemon.router_id(),
            cfg.router_id
        );
    }
    if let Some(active_sock) = active_control_socket {
        if cfg.control_socket != active_sock {
            anyhow::bail!(
                "live reconfigure cannot change control_socket ('{active_sock}' -> '{}'); restart irisd",
                cfg.control_socket
            );
        }
    }

    let existing_tables = daemon.table_families().await;
    for t in &cfg.tables {
        if let Some(&old_family) = existing_tables.get(&t.name) {
            if old_family != t.family {
                anyhow::bail!(
                    "live reconfigure cannot change address family of table '{}' ({old_family} -> {})",
                    t.name,
                    t.family
                );
            }
        }
    }

    // Phase 2: Create any new tables (tracking them for rollback if protocol build fails)
    let mut newly_created_tables: Vec<String> = Vec::new();
    for t in &cfg.tables {
        if !existing_tables.contains_key(&t.name) {
            if let Err(err) = daemon.ensure_table(t.name.clone(), t.family).await {
                for created in &newly_created_tables {
                    let _ = daemon.remove_table(created).await;
                }
                return Err(err).with_context(|| format!("failed creating table '{}'", t.name));
            }
            newly_created_tables.push(t.name.clone());
        }
    }

    // Phase 3: Compute diff and pre-build ALL new/modified protocols before stopping anything
    let current = daemon.protocol_fingerprints().await;
    let mut desired_map: BTreeMap<String, (&ProtocolConfig, String)> = BTreeMap::new();
    for p in &cfg.protocols {
        let fp = cfg.protocol_fingerprint(p);
        desired_map.insert(p.name().to_string(), (p, fp));
    }

    let desired_names: HashSet<&str> = desired_map.keys().map(String::as_str).collect();
    let to_stop: Vec<String> = current
        .keys()
        .filter(|name| !desired_names.contains(name.as_str()))
        .cloned()
        .collect();

    let mut staged_starts: Vec<(String, Box<dyn Protocol>, String, bool)> = Vec::new();
    let mut unchanged = 0usize;

    for (name, (proto_cfg, new_fp)) in &desired_map {
        match current.get(name) {
            Some(old_fp) if old_fp == new_fp => {
                unchanged += 1;
            }
            Some(_) => match build_protocol(daemon, cfg, proto_cfg).await {
                Ok(proto) => staged_starts.push((name.clone(), proto, new_fp.clone(), true)),
                Err(err) => {
                    for created in &newly_created_tables {
                        let _ = daemon.remove_table(created).await;
                    }
                    return Err(err)
                        .with_context(|| format!("failed staging protocol '{name}'; aborted reconfigure without stopping active protocols"));
                }
            },
            None => match build_protocol(daemon, cfg, proto_cfg).await {
                Ok(proto) => staged_starts.push((name.clone(), proto, new_fp.clone(), false)),
                Err(err) => {
                    for created in &newly_created_tables {
                        let _ = daemon.remove_table(created).await;
                    }
                    return Err(err)
                        .with_context(|| format!("failed staging new protocol '{name}'; aborted reconfigure without stopping active protocols"));
                }
            },
        }
    }

    // Phase 4: Commit protocol stops, restarts, and starts
    let mut stopped = 0usize;
    for name in &to_stop {
        daemon.stop_protocol(name).await?;
        stopped += 1;
    }

    let mut restarted = 0usize;
    let mut started = 0usize;
    for (name, proto, new_fp, is_restart) in staged_starts {
        if is_restart {
            daemon.stop_protocol(&name).await?;
            daemon
                .spawn_protocol_with_fingerprint(proto, new_fp)
                .await?;
            restarted += 1;
        } else {
            daemon
                .spawn_protocol_with_fingerprint(proto, new_fp)
                .await?;
            started += 1;
        }
    }

    // Phase 5: Remove tables deleted from config (now that removed protocols are stopped)
    let desired_tables: HashSet<&str> = cfg.tables.iter().map(|t| t.name.as_str()).collect();
    let mut removed_tables = 0usize;
    for old_table in existing_tables.keys() {
        if !desired_tables.contains(old_table.as_str()) {
            match daemon.remove_table(old_table).await {
                Ok(true) => removed_tables += 1,
                Ok(false) => {}
                Err(err) => {
                    warn!(table = %old_table, error = %err, "could not remove table after reconfigure");
                }
            }
        }
    }

    let created_tables = newly_created_tables.len();
    let summary = format!(
        "reconfigured: tables+{created_tables}/-{removed_tables}, protocols started={started} restarted={restarted} stopped={stopped} unchanged={unchanged}"
    );
    info!("{summary}");
    Ok(summary)
}

async fn build_protocol(
    daemon: &IrisDaemon,
    cfg: &IrisConfig,
    proto_cfg: &ProtocolConfig,
) -> Result<Box<dyn Protocol>> {
    let roa = Some(daemon.roa_table());
    match proto_cfg {
        ProtocolConfig::Static(s) => {
            let in_filter = cfg.build_filter(s.import_filter.as_deref(), roa)?;
            let mut specs = Vec::with_capacity(s.routes.len());
            for r in &s.routes {
                let (prefix, dest) = r.to_prefix_and_dest()?;
                specs.push(StaticRouteSpec {
                    prefix,
                    dest,
                    preference: r.preference,
                });
            }
            Ok(Box::new(StaticProtocol::new(
                s.name.clone(),
                s.table.clone(),
                s.preference,
                in_filter,
                specs,
            )))
        }
        ProtocolConfig::Direct(d) => {
            let table = daemon
                .get_table(&d.table)
                .await
                .with_context(|| format!("unknown table '{}'", d.table))?;
            let in_filter = cfg.build_filter(d.import_filter.as_deref(), roa)?;
            Ok(Box::new(DirectProtocol::new(
                d.name.clone(),
                d.table.clone(),
                table.family(),
                d.preference,
                Duration::from_secs(d.scan_interval_secs.max(1)),
                d.interfaces.clone(),
                d.exclude.clone(),
                in_filter,
            )))
        }
        ProtocolConfig::Pipe(p) => {
            let in_filter = cfg.build_filter(p.import_filter.as_deref(), roa.clone())?;
            let out_filter = cfg.build_filter(p.export_filter.as_deref(), roa)?;
            Ok(Box::new(PipeProtocol::new(
                p.name.clone(),
                p.table.clone(),
                p.peer_table.clone(),
                in_filter,
                out_filter,
            )))
        }
        ProtocolConfig::Bgp(b) => {
            let table = daemon
                .get_table(&b.table)
                .await
                .with_context(|| format!("unknown table '{}'", b.table))?;
            let in_filter = cfg.build_filter(b.import_filter.as_deref(), roa.clone())?;
            let out_filter = cfg.build_filter(b.export_filter.as_deref(), roa)?;
            Ok(Box::new(BgpProtocol::new(BgpPeerConfig {
                name: b.name.clone(),
                table: b.table.clone(),
                family: table.family(),
                local_as: b.local_as,
                peer_as: b.peer_as,
                peer_addr: b.peer_addr,
                peer_port: b.peer_port,
                listen_addr: b.listen_addr,
                passive: b.passive,
                local_addr: b.local_addr,
                hold_time: b.hold_time,
                preference: b.preference,
                next_hop_self: b.next_hop_self,
                igp_table: b.igp_table.clone(),
                rr_client: b.rr_client,
                rr_cluster_id: b.rr_cluster_id,
                graceful_restart: b.graceful_restart,
                gr_time: b.gr_time,
                bfd: b.bfd,
                rpki_reload: b.rpki_reload,
                import_limit: b.import_limit,
                in_filter,
                out_filter,
            })))
        }
        ProtocolConfig::Ospf(o) => {
            let in_filter = cfg.build_filter(o.import_filter.as_deref(), roa.clone())?;
            let export_filter = match o.export_filter.as_deref() {
                Some(name) => Some(cfg.build_filter(Some(name), roa)?),
                None => None,
            };
            let transport = if let Some(local_ip) = o.raw_local_ip {
                OspfTransportMode::RawIp {
                    local_ip,
                    interface: o.raw_interface.clone(),
                }
            } else if let Some(addr) = o.bind_addr {
                OspfTransportMode::Udp(addr)
            } else {
                anyhow::bail!("ospf '{}' missing transport config", o.name);
            };
            let mut stubs = Vec::with_capacity(o.stubs.len());
            for s in &o.stubs {
                stubs.push(OspfStubConfig {
                    prefix: Ipv4Net::from_str(&s.prefix)?,
                    cost: s.cost,
                });
            }
            let peers = o
                .peers
                .iter()
                .map(|p| OspfPeerConfig {
                    peer_router_id: p.peer_router_id,
                    peer_endpoint: p.peer_endpoint,
                    gateway: p.gateway,
                    interface: p.interface.clone(),
                    cost: p.cost,
                })
                .collect();
            Ok(Box::new(OspfProtocol::new(OspfConfig {
                name: o.name.clone(),
                table: o.table.clone(),
                area_id: o.area_id,
                transport,
                hello_interval_secs: o.hello_interval_secs,
                dead_interval_secs: o.dead_interval_secs,
                preference: o.preference,
                router_priority: o.router_priority,
                broadcast: o.broadcast,
                network_mask: o.network_mask,
                bfd: o.bfd,
                stubs,
                peers,
                in_filter,
                export_filter,
            })))
        }
        ProtocolConfig::Bfd(b) => {
            let neighbors = b
                .neighbors
                .iter()
                .map(|n| BfdNeighborConfig {
                    peer_addr: n.peer_addr,
                    min_tx_ms: n.min_tx_ms,
                    min_rx_ms: n.min_rx_ms,
                    multiplier: n.multiplier,
                })
                .collect();
            Ok(Box::new(BfdProtocol::new(BfdConfig {
                name: b.name.clone(),
                table: b.table.clone(),
                bind_addr: b.bind_addr,
                neighbors,
            })))
        }
        ProtocolConfig::Rpki(r) => {
            let mut static_roas = Vec::with_capacity(r.static_roas.len());
            for entry in &r.static_roas {
                static_roas.push(entry.to_record()?);
            }
            Ok(Box::new(RpkiProtocol::new(RpkiConfig {
                name: r.name.clone(),
                table: r.table.clone(),
                remote: r.remote,
                refresh_secs: r.refresh_secs,
                retry_secs: r.retry_secs,
                static_roas,
            })))
        }
        ProtocolConfig::Mrt(m) => Ok(Box::new(MrtProtocol::new(MrtConfig {
            name: m.name.clone(),
            table: m.table.clone(),
            filename: PathBuf::from(&m.filename),
            period_secs: m.period_secs,
        }))),
        ProtocolConfig::Bmp(b) => Ok(Box::new(BmpProtocol::new(BmpConfig {
            name: b.name.clone(),
            table: b.table.clone(),
            collector: b.collector,
            sys_name: b.sys_name.clone(),
            local_as: b.local_as,
        }))),
        ProtocolConfig::Aggregator(a) => {
            let in_filter = cfg.build_filter(a.import_filter.as_deref(), roa.clone())?;
            let out_filter = cfg.build_filter(a.export_filter.as_deref(), roa)?;
            let mut summaries = Vec::with_capacity(a.summaries.len());
            for s in &a.summaries {
                summaries.push(AggregateRule {
                    summary_prefix: NetAddr::from_str(&s.prefix)?,
                    preference: s.preference,
                    as_set: s.as_set,
                    summary_only: s.summary_only,
                    min_contributors: s.min_contributors,
                });
            }
            Ok(Box::new(AggregatorProtocol::new(AggregatorConfig {
                name: a.name.clone(),
                table: a.table.clone(),
                default_preference: a.preference,
                local_as: a.local_as,
                summaries,
                in_filter,
                out_filter,
            })))
        }
        ProtocolConfig::Babel(b) => {
            let table = daemon
                .get_table(&b.table)
                .await
                .with_context(|| format!("unknown table '{}'", b.table))?;
            let in_filter = cfg.build_filter(b.import_filter.as_deref(), roa.clone())?;
            let out_filter = cfg.build_filter(b.export_filter.as_deref(), roa)?;
            let peers = b
                .peers
                .iter()
                .map(|p| BabelPeerConfig {
                    endpoint: p.endpoint,
                    gateway: p.gateway,
                    interface: p.interface.clone(),
                    rxcost: p.rxcost,
                })
                .collect();
            Ok(Box::new(BabelProtocol::new(BabelConfig {
                name: b.name.clone(),
                table: b.table.clone(),
                family: table.family(),
                bind_addr: b.bind_addr,
                hello_interval_secs: b.hello_interval_secs,
                update_interval_secs: b.update_interval_secs,
                preference: b.preference,
                peers,
                in_filter,
                out_filter,
            })))
        }
        ProtocolConfig::Kernel(k) => {
            let table = daemon
                .get_table(&k.table)
                .await
                .with_context(|| format!("unknown table '{}'", k.table))?;
            let in_filter = cfg.build_filter(k.import_filter.as_deref(), roa.clone())?;
            let out_filter = cfg.build_filter(k.export_filter.as_deref(), roa)?;
            Ok(Box::new(KernelProtocol::new(
                k.name.clone(),
                k.table.clone(),
                table.family(),
                k.kernel_table,
                k.preference,
                k.learn,
                k.persist,
                k.ecmp_limit,
                in_filter,
                out_filter,
            )))
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let cfg = IrisConfig::from_file(&cli.config)
        .with_context(|| format!("failed loading config from {}", cli.config.display()))?;

    if cli.parse_only {
        info!(config = %cli.config.display(), "configuration syntax is valid");
        return Ok(());
    }

    let kernel: Arc<dyn KernelBackend> = create_kernel_backend(cli.dry_run)?;
    let daemon = Arc::new(IrisDaemon::new(cfg.router_id, kernel));

    apply_config(&daemon, &cfg, None).await?;

    let reconf = Arc::new(Reconfigurator {
        daemon: Arc::clone(&daemon),
        default_config_path: cli.config.clone(),
        active_control_socket: cfg.control_socket.clone(),
        lock: Mutex::new(()),
    });

    let socket_path = cli
        .socket
        .unwrap_or_else(|| PathBuf::from(&cfg.control_socket));
    let rpc_daemon = Arc::clone(&daemon);
    let rpc_reconf: Arc<dyn ReconfigureHandler> = reconf.clone();
    let rpc_socket = socket_path.clone();
    let rpc_handle = tokio::spawn(async move {
        if let Err(err) = iris_rpc::serve_unix(rpc_daemon, Some(rpc_reconf), &rpc_socket).await {
            error!(socket = %rpc_socket.display(), error = %err, "control socket server exited");
        }
    });

    info!(
        router_id = %cfg.router_id,
        socket = %socket_path.display(),
        "irisd started"
    );

    run_signal_loop(daemon.cancel_token(), reconf).await;

    daemon.shutdown().await;
    let _ = rpc_handle.await;
    info!("irisd exited cleanly");
    Ok(())
}

fn create_kernel_backend(dry_run: bool) -> Result<Arc<dyn KernelBackend>> {
    if dry_run {
        warn!("running in --dry-run mode with in-memory kernel backend");
        return Ok(Arc::new(MemoryKernelBackend::new()));
    }

    #[cfg(target_os = "linux")]
    {
        let backend = iris_sys::netlink::LinuxNetlinkBackend::connect()
            .context("failed connecting to Linux Netlink")?;
        Ok(Arc::new(backend))
    }

    #[cfg(not(target_os = "linux"))]
    {
        anyhow::bail!(
            "Linux Netlink backend is only available on Linux; pass --dry-run for non-Linux testing"
        );
    }
}

async fn run_signal_loop(
    cancel: tokio_util::sync::CancellationToken,
    reconf: Arc<Reconfigurator>,
) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm =
            signal(SignalKind::terminate()).expect("failed installing SIGTERM handler");
        let mut sighup = signal(SignalKind::hangup()).expect("failed installing SIGHUP handler");

        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::signal::ctrl_c() => {
                    info!("received SIGINT");
                    break;
                }
                _ = sigterm.recv() => {
                    info!("received SIGTERM");
                    break;
                }
                _ = sighup.recv() => {
                    info!("received SIGHUP, reloading configuration");
                    let path = reconf.default_config_path.clone();
                    if let Err(err) = reconf.apply_from_path(&path).await {
                        error!(error = %err, "SIGHUP hot-reconfigure failed, keeping active config");
                    }
                }
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = reconf;
        tokio::select! {
            _ = cancel.cancelled() => {}
            _ = tokio::signal::ctrl_c() => {
                info!("received Ctrl-C");
            }
        }
    }
}
