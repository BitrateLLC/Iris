//! `irisd` - Iris Linux Routing Daemon (analogous to `bird`).
//!
//! Supports incremental hot-reconfigure via `SIGHUP` or `irisctl configure`.

use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use clap::{Parser, Subcommand};
use ipnet::{Ipv4Net, Ipv6Net};
use iris_aggregator::{AggregateRule, AggregatorConfig, AggregatorProtocol};
use iris_babel::{BabelConfig, BabelPeerConfig, BabelProtocol};
use iris_bfd::{BfdConfig, BfdNeighborConfig, BfdProtocol};
use iris_bgp::{BgpPeerConfig, BgpProtocol};
use iris_bmp::{BmpConfig, BmpProtocol};
use iris_config::{IrisConfig, ProtocolConfig};
use iris_core::{IrisDaemon, Protocol};
use iris_direct::DirectProtocol;
use iris_kernel::KernelProtocol;
use iris_mrt::{MrtConfig, MrtProtocol};
use iris_ospf::{OspfConfig, OspfPeerConfig, OspfProtocol, OspfStubConfig, OspfTransportMode};
use iris_pipe::PipeProtocol;
use iris_rpc::ReconfigureHandler;
use iris_rpki::{RpkiConfig, RpkiProtocol};
use iris_static::{StaticProtocol, StaticRouteSpec};
use iris_sys::KernelBackend;
use iris_sys::memory::MemoryKernelBackend;
use iris_types::{DampingConfig, NetAddr};
use iris_vrrp::{VrrpConfig, VrrpProtocol};
use tokio::sync::Mutex;
use tracing::{error, info, warn};

#[derive(Debug, Parser)]
#[command(name = "irisd", version, about = "Iris Linux Routing Daemon")]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    /// Path to the Iris configuration file
    #[arg(short = 'c', long = "config", default_value = "/etc/iris/iris.conf")]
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

#[derive(Debug, Subcommand)]
enum Command {
    /// Convert a BIRD2 configuration to the Iris format and list what could not be converted
    ///
    /// Exits with status 2 if something could not be converted.
    Convert {
        /// BIRD2 configuration file; its includes are merged into the result
        input: PathBuf,

        /// Write to this new file instead of standard output
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
    },
}

fn convert(input: &Path, output: Option<&Path>) -> Result<ExitCode> {
    let result = iris_config::convert_bird_file(input)
        .with_context(|| format!("failed converting {}", input.display()))?;
    match output {
        Some(output) => {
            // The configuration may hold passwords, so keep the original's permissions.
            let mode = std::fs::metadata(input)?.permissions();
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(output)
                .with_context(|| format!("failed creating {}", output.display()))?;
            file.set_permissions(mode)?;
            file.write_all(result.text.as_bytes())?;
        }
        None => match std::io::stdout().write_all(result.text.as_bytes()) {
            // Whoever reads the output may stop early, as `head` does.
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
            written => written.context("failed writing the result")?,
        },
    }

    let (lossy, harmless): (Vec<_>, Vec<_>) = result.notes.iter().partition(|n| n.lossy);
    for (title, notes) in [
        ("Left out, no effect on routing:", harmless),
        ("NOT CONVERTED, check each of these:", lossy.clone()),
    ] {
        if !notes.is_empty() {
            let mut report = format!("{title}\n");
            for note in notes {
                report.push_str(&format!("  {}: {}\n", note.at, note.text));
            }
            let _ = std::io::stderr().write_all(report.as_bytes());
        }
    }
    Ok(ExitCode::from(if lossy.is_empty() { 0 } else { 2 }))
}

struct Reconfigurator {
    daemon: Arc<IrisDaemon>,
    default_config_path: PathBuf,
    /// Config-derived control socket (None when overridden via `-s/--socket` CLI flag).
    active_control_socket: Option<String>,
    active_config: Mutex<IrisConfig>,
    /// CFG-12: Protocols administratively disabled via `irisctl disable <name>`; persists across `configure`.
    admin_disabled: Mutex<HashSet<String>>,
}

impl Reconfigurator {
    async fn apply_from_path(&self, path: &Path) -> Result<String> {
        let mut active = self.active_config.lock().await;
        let disabled = self.admin_disabled.lock().await.clone();
        let cfg = IrisConfig::from_file(path)
            .with_context(|| format!("failed loading config from {}", path.display()))?;
        let summary = apply_config(
            &self.daemon,
            &cfg,
            self.active_control_socket.as_deref(),
            &disabled,
        )
        .await?;
        *active = cfg;
        Ok(summary)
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

    async fn enable_protocol(&self, name: &str) -> Result<String, String> {
        let active = self.active_config.lock().await;
        let proto_cfg = active
            .protocols
            .iter()
            .find(|p| p.name() == name)
            .ok_or_else(|| format!("protocol '{name}' not found in active config"))?;
        self.admin_disabled.lock().await.remove(name);
        let running = self.daemon.protocol_fingerprints().await;
        if running.contains_key(name) {
            return Ok(format!("protocol '{name}' is already enabled"));
        }
        let fp = active.protocol_fingerprint(proto_cfg);
        let core_fp = active.protocol_core_fingerprint(proto_cfg);
        let proto = build_protocol(&self.daemon, &active, proto_cfg)
            .await
            .map_err(|e| format!("{e:#}"))?;
        self.daemon
            .spawn_protocol_with_fingerprints(proto, fp, core_fp)
            .await
            .map_err(|e| e.to_string())?;
        Ok(format!("enabled protocol '{name}'"))
    }

    async fn disable_protocol(&self, name: &str) -> Result<String, String> {
        let active = self.active_config.lock().await;
        if !active.protocols.iter().any(|p| p.name() == name) {
            return Err(format!("protocol '{name}' not found in active config"));
        }
        self.admin_disabled.lock().await.insert(name.to_string());
        match self.daemon.stop_protocol(name).await {
            Ok(()) => Ok(format!("disabled protocol '{name}'")),
            Err(iris_core::CoreError::ProtocolNotFound(_)) => {
                Ok(format!("protocol '{name}' is already disabled"))
            }
            Err(e) => Err(e.to_string()),
        }
    }

    async fn restart_protocol(&self, name: &str) -> Result<String, String> {
        let active = self.active_config.lock().await;
        let proto_cfg = active
            .protocols
            .iter()
            .find(|p| p.name() == name)
            .ok_or_else(|| format!("protocol '{name}' not found in active config"))?;
        self.admin_disabled.lock().await.remove(name);
        let fp = active.protocol_fingerprint(proto_cfg);
        let core_fp = active.protocol_core_fingerprint(proto_cfg);
        let proto = build_protocol(&self.daemon, &active, proto_cfg)
            .await
            .map_err(|e| format!("{e:#}"))?;
        let _ = self.daemon.stop_protocol(name).await;
        self.daemon
            .spawn_protocol_with_fingerprints(proto, fp, core_fp)
            .await
            .map_err(|e| e.to_string())?;
        Ok(format!("restarted protocol '{name}'"))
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
    admin_disabled: &HashSet<String>,
) -> Result<String> {
    // Phase 1: Validate immutable global & table properties before mutating daemon state
    if cfg.router_id != daemon.router_id() {
        anyhow::bail!(
            "live reconfigure cannot change router_id ({} -> {}); restart irisd",
            daemon.router_id(),
            cfg.router_id
        );
    }
    if let Some(active_sock) = active_control_socket
        && cfg.control_socket != active_sock
    {
        anyhow::bail!(
            "live reconfigure cannot change control_socket ('{active_sock}' -> '{}'); restart irisd",
            cfg.control_socket
        );
    }

    let existing_tables = daemon.table_families().await;
    for t in &cfg.tables {
        if let Some(&old_family) = existing_tables.get(&t.name)
            && old_family != t.family
        {
            anyhow::bail!(
                "live reconfigure cannot change address family of table '{}' ({old_family} -> {})",
                t.name,
                t.family
            );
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

    // Phase 3: Compute diff and pre-build ALL new/modified enabled protocols (and hitless filter swaps)
    let current = daemon.protocol_fingerprint_pairs().await;
    let mut desired_map: BTreeMap<String, (&ProtocolConfig, String, String)> = BTreeMap::new();
    for p in &cfg.protocols {
        if p.is_disabled() || admin_disabled.contains(p.name()) {
            continue;
        }
        let fp = cfg.protocol_fingerprint(p);
        let core_fp = cfg.protocol_core_fingerprint(p);
        desired_map.insert(p.name().to_string(), (p, fp, core_fp));
    }

    let desired_names: HashSet<&str> = desired_map.keys().map(String::as_str).collect();
    let to_stop: Vec<String> = current
        .keys()
        .filter(|name| !desired_names.contains(name.as_str()))
        .cloned()
        .collect();

    struct StagedFilterReload {
        name: String,
        table: String,
        peer_table: Option<String>,
        in_filter: Option<Arc<dyn iris_filter::RouteFilter>>,
        out_filter: Option<Arc<dyn iris_filter::RouteFilter>>,
        secondary_table: Option<String>,
        secondary_in_filter: Option<Arc<dyn iris_filter::RouteFilter>>,
        secondary_out_filter: Option<Arc<dyn iris_filter::RouteFilter>>,
        trigger_proto_reload: bool,
        /// Set for BGP sessions only.
        damping: Option<Option<DampingConfig>>,
        new_fp: String,
        new_core_fp: String,
    }

    type StagedStart = (String, Box<dyn Protocol>, String, String, bool);
    let mut staged_starts: Vec<StagedStart> = Vec::new();
    let mut staged_filter_reloads: Vec<StagedFilterReload> = Vec::new();
    let mut unchanged = 0usize;

    for (name, (proto_cfg, new_fp, new_core_fp)) in &desired_map {
        match current.get(name) {
            Some((old_fp, _)) if old_fp == new_fp => {
                unchanged += 1;
            }
            Some((_, old_core_fp)) if !old_core_fp.is_empty() && old_core_fp == new_core_fp => {
                // Only filter definitions or `damping` changed -> stage hitless swap (no session flap!)
                let roa = Some(daemon.roa_table());
                let mut sec_tbl = None;
                let mut sec_in = None;
                let mut sec_out = None;
                let (in_f, out_f, peer_tbl, trigger_reload) = match proto_cfg {
                    ProtocolConfig::Static(s) => (
                        Some(cfg.build_filter(s.import_filter.as_deref(), roa)?),
                        None,
                        None,
                        true,
                    ),
                    ProtocolConfig::Direct(d) => (
                        Some(cfg.build_filter(d.import_filter.as_deref(), roa)?),
                        None,
                        None,
                        true,
                    ),
                    ProtocolConfig::Pipe(p) => (
                        Some(cfg.build_filter(p.import_filter.as_deref(), roa.clone())?),
                        Some(cfg.build_export_filter(p.export_filter.as_deref(), roa)?),
                        Some(p.peer_table.clone()),
                        false,
                    ),
                    ProtocolConfig::Bgp(b) => {
                        if let Some(ref st) = b.secondary_table {
                            sec_tbl = Some(st.clone());
                            sec_in =
                                Some(cfg.build_filter(
                                    b.secondary_import_filter.as_deref(),
                                    roa.clone(),
                                )?);
                            sec_out = Some(cfg.build_export_filter(
                                b.secondary_export_filter.as_deref(),
                                roa.clone(),
                            )?);
                        }
                        (
                            Some(cfg.build_filter(b.import_filter.as_deref(), roa.clone())?),
                            Some(cfg.build_export_filter(b.export_filter.as_deref(), roa)?),
                            None,
                            !b.keep_filtered || b.secondary_keep_filtered == Some(false),
                        )
                    }
                    ProtocolConfig::Ospf(o) => (
                        Some(cfg.build_filter(o.import_filter.as_deref(), roa.clone())?),
                        match o.export_filter.as_deref() {
                            Some(f) => Some(cfg.build_export_filter(Some(f), roa)?),
                            None => None,
                        },
                        None,
                        true,
                    ),
                    ProtocolConfig::Aggregator(a) => (
                        Some(cfg.build_filter(a.import_filter.as_deref(), roa.clone())?),
                        Some(cfg.build_export_filter(a.export_filter.as_deref(), roa)?),
                        None,
                        false,
                    ),
                    ProtocolConfig::Babel(b) => (
                        Some(cfg.build_filter(b.import_filter.as_deref(), roa.clone())?),
                        Some(cfg.build_export_filter(b.export_filter.as_deref(), roa)?),
                        None,
                        true,
                    ),
                    ProtocolConfig::Kernel(k) => (
                        Some(cfg.build_filter(k.import_filter.as_deref(), roa.clone())?),
                        Some(cfg.build_export_filter(k.export_filter.as_deref(), roa)?),
                        None,
                        k.learn,
                    ),
                    _ => (None, None, None, false),
                };
                staged_filter_reloads.push(StagedFilterReload {
                    name: name.clone(),
                    table: proto_cfg.table().to_string(),
                    peer_table: peer_tbl,
                    in_filter: in_f,
                    out_filter: out_f,
                    secondary_table: sec_tbl,
                    secondary_in_filter: sec_in,
                    secondary_out_filter: sec_out,
                    trigger_proto_reload: trigger_reload,
                    damping: match proto_cfg {
                        ProtocolConfig::Bgp(b) => Some(b.damping),
                        _ => None,
                    },
                    new_fp: new_fp.clone(),
                    new_core_fp: new_core_fp.clone(),
                });
            }
            Some(_) => match build_protocol(daemon, cfg, proto_cfg).await {
                Ok(proto) => staged_starts.push((
                    name.clone(),
                    proto,
                    new_fp.clone(),
                    new_core_fp.clone(),
                    true,
                )),
                Err(err) => {
                    for created in &newly_created_tables {
                        let _ = daemon.remove_table(created).await;
                    }
                    return Err(err).with_context(|| {
                        format!(
                            "failed staging protocol '{name}'; aborted reconfigure without stopping active protocols"
                        )
                    });
                }
            },
            None => match build_protocol(daemon, cfg, proto_cfg).await {
                Ok(proto) => staged_starts.push((
                    name.clone(),
                    proto,
                    new_fp.clone(),
                    new_core_fp.clone(),
                    false,
                )),
                Err(err) => {
                    for created in &newly_created_tables {
                        let _ = daemon.remove_table(created).await;
                    }
                    return Err(err).with_context(|| {
                        format!(
                            "failed staging new protocol '{name}'; aborted reconfigure without stopping active protocols"
                        )
                    });
                }
            },
        }
    }

    // Phase 4: Commit protocol stops, hitless filter reloads, restarts, and starts
    let mut stopped = 0usize;
    for name in &to_stop {
        daemon.stop_protocol(name).await?;
        stopped += 1;
    }

    let mut reloaded = 0usize;
    for item in staged_filter_reloads {
        if let Some(peer_tbl_name) = item.peer_table {
            // Pipe protocol has two channels: `<name>:main` (out=export_filter) and `<name>:peer` (out=import_filter)
            if let Some(main_tbl) = daemon.get_table(&item.table).await {
                let _ = main_tbl
                    .update_channel_filters(format!("{}:main", item.name), None, item.out_filter)
                    .await;
            }
            if let Some(peer_tbl) = daemon.get_table(&peer_tbl_name).await {
                let _ = peer_tbl
                    .update_channel_filters(format!("{}:peer", item.name), None, item.in_filter)
                    .await;
            }
        } else if let Some(tbl) = daemon.get_table(&item.table).await {
            let _ = tbl
                .update_channel_filters(&item.name, item.in_filter, item.out_filter)
                .await;
            // CFG-1: Also swap secondary IPv6/IPv4 dual-stack BGP channel filters in-place
            if let Some(ref sec_tbl_name) = item.secondary_table
                && let Some(sec_tbl) = daemon.get_table(sec_tbl_name).await
            {
                let _ = sec_tbl
                    .update_channel_filters(
                        format!("{}:sec", item.name),
                        item.secondary_in_filter,
                        item.secondary_out_filter,
                    )
                    .await;
            }
        }
        if let Some(damping) = item.damping
            && !daemon.damping().configure(&item.name, damping)
        {
            // Keeps the old fingerprint, so that the next `configure` tries again.
            warn!(protocol = %item.name, "protocol is not ready, could not apply its damping options");
            continue;
        }
        daemon
            .update_protocol_fingerprints(&item.name, item.new_fp, item.new_core_fp)
            .await;
        if item.trigger_proto_reload {
            let _ = daemon.reload_protocol(&item.name).await;
        }
        info!(protocol = %item.name, "reloaded protocol options hitlessly");
        reloaded += 1;
    }

    let mut restarted = 0usize;
    let mut started = 0usize;
    for (name, proto, new_fp, new_core_fp, is_restart) in staged_starts {
        if is_restart {
            daemon.stop_protocol(&name).await?;
            daemon
                .spawn_protocol_with_fingerprints(proto, new_fp, new_core_fp)
                .await?;
            restarted += 1;
        } else {
            daemon
                .spawn_protocol_with_fingerprints(proto, new_fp, new_core_fp)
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
        "reconfigured: tables+{created_tables}/-{removed_tables}, protocols started={started} reloaded={reloaded} restarted={restarted} stopped={stopped} unchanged={unchanged}"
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
            Ok(Box::new(
                StaticProtocol::new(
                    s.name.clone(),
                    s.table.clone(),
                    s.preference,
                    in_filter,
                    specs,
                )
                .with_keep_filtered(s.keep_filtered)
                .with_import_limit(s.import_limit),
            ))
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
            let out_filter = cfg.build_export_filter(p.export_filter.as_deref(), roa)?;
            Ok(Box::new(
                PipeProtocol::new(
                    p.name.clone(),
                    p.table.clone(),
                    p.peer_table.clone(),
                    in_filter,
                    out_filter,
                )
                .with_transparent(p.transparent),
            ))
        }
        ProtocolConfig::Bgp(b) => {
            let table = daemon
                .get_table(&b.table)
                .await
                .with_context(|| format!("unknown table '{}'", b.table))?;
            let in_filter = cfg.build_filter(b.import_filter.as_deref(), roa.clone())?;
            let out_filter = cfg.build_export_filter(b.export_filter.as_deref(), roa.clone())?;
            let (secondary_family, secondary_in_filter, secondary_out_filter) =
                if let Some(ref sec_name) = b.secondary_table {
                    let sec_tbl = daemon
                        .get_table(sec_name)
                        .await
                        .with_context(|| format!("unknown secondary table '{sec_name}'"))?;
                    let sec_in =
                        cfg.build_filter(b.secondary_import_filter.as_deref(), roa.clone())?;
                    let sec_out =
                        cfg.build_export_filter(b.secondary_export_filter.as_deref(), roa)?;
                    (Some(sec_tbl.family()), Some(sec_in), Some(sec_out))
                } else {
                    (None, None, None)
                };
            Ok(Box::new(BgpProtocol::new(BgpPeerConfig {
                name: b.name.clone(),
                table: b.table.clone(),
                family: table.family(),
                local_as: b.local_as,
                peer_as: b.peer_as,
                peer_addr: b.peer_addr,
                peer_interface: b.peer_interface.clone(),
                peer_port: b.peer_port,
                listen_addr: Some(b.effective_listen_addr()),
                passive: b.passive,
                local_addr: b.local_addr,
                hold_time: b.hold_time,
                preference: b.preference,
                next_hop_self: b.next_hop_self,
                next_hop_keep: b.next_hop_keep,
                rs_client: b.rs_client,
                enforce_first_as: b.enforce_first_as,
                igp_table: b.igp_table.clone(),
                rr_client: b.rr_client,
                rr_cluster_id: b.rr_cluster_id,
                graceful_restart: b.graceful_restart,
                gr_time: b.gr_time,
                bfd: b.bfd,
                rpki_reload: b.rpki_reload,
                graceful_notification: b.graceful_notification,
                honor_blackhole: b.honor_blackhole,
                send_validation_state: b.send_validation_state,
                orf: b.orf.clone(),
                secondary_orf: b.secondary_orf.clone(),
                damping: b.damping,
                keep_filtered: b.keep_filtered,
                add_path_rx: b.add_path_rx,
                add_path_tx: b.add_path_tx,
                multihop: b.multihop,
                ttl_security: b.ttl_security,
                extended_next_hop: b.extended_next_hop,
                local_role: b.local_role,
                allow_local_as: b.allow_local_as,
                graceful_shutdown: b.graceful_shutdown,
                graceful_shutdown_auto_lp: b.graceful_shutdown_auto_lp,
                peer_range: b.peer_range.as_deref().map(NetAddr::from_str).transpose()?,
                secondary_table: b.secondary_table.clone(),
                secondary_family,
                secondary_local_addr: b.secondary_local_addr,
                secondary_igp_table: b.secondary_igp_table.clone(),
                secondary_preference: b.secondary_preference,
                secondary_next_hop_self: b.secondary_next_hop_self,
                secondary_next_hop_keep: b.secondary_next_hop_keep,
                secondary_add_path_rx: b.secondary_add_path_rx,
                secondary_add_path_tx: b.secondary_add_path_tx,
                secondary_keep_filtered: b.secondary_keep_filtered,
                secondary_import_limit: b.secondary_import_limit,
                secondary_in_filter,
                secondary_out_filter,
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
            if o.version == 3 {
                let bind_addr = o
                    .bind_addr
                    .with_context(|| format!("ospfv3 '{}' requires bind_addr", o.name))?;
                let mut stubs = Vec::with_capacity(o.stubs.len());
                for s in &o.stubs {
                    stubs.push(iris_ospf::v3::OspfV3StubConfig {
                        prefix: Ipv6Net::from_str(&s.prefix)?,
                        cost: s.cost,
                    });
                }
                let mut peers = Vec::with_capacity(o.peers.len());
                for p in &o.peers {
                    let gw = match p.gateway {
                        std::net::IpAddr::V6(v6) => v6,
                        std::net::IpAddr::V4(_) => {
                            anyhow::bail!("ospfv3 '{}' peer gateway must be IPv6", o.name);
                        }
                    };
                    peers.push(iris_ospf::v3::OspfV3PeerConfig {
                        peer_router_id: p.peer_router_id,
                        peer_endpoint: p.peer_endpoint,
                        gateway: gw,
                        interface: p.interface.clone(),
                        cost: p.cost,
                    });
                }
                return Ok(Box::new(iris_ospf::v3::OspfV3Protocol::new(
                    iris_ospf::v3::OspfV3Config {
                        name: o.name.clone(),
                        table: o.table.clone(),
                        area_id: o.area_id,
                        bind_addr,
                        hello_interval_secs: o.hello_interval_secs,
                        dead_interval_secs: o.dead_interval_secs.min(u32::from(u16::MAX)) as u16,
                        preference: o.preference,
                        stubs,
                        peers,
                        in_filter,
                        export_filter,
                    },
                )));
            }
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
            let mut summaries = Vec::with_capacity(o.summaries.len());
            for s in &o.summaries {
                summaries.push(OspfStubConfig {
                    prefix: Ipv4Net::from_str(&s.prefix)?,
                    cost: s.cost,
                });
            }
            let auth = match (&o.auth_password, o.auth_key_id) {
                (Some(key), Some(key_id)) => iris_ospf::packet::OspfAuth::Cryptographic {
                    key_id,
                    key: key.clone(),
                },
                (Some(pw), None) => iris_ospf::packet::OspfAuth::Simple(pw.clone()),
                _ => iris_ospf::packet::OspfAuth::None,
            };
            let mut peers = Vec::with_capacity(o.peers.len());
            for p in &o.peers {
                let gw = match p.gateway {
                    std::net::IpAddr::V4(v4) => v4,
                    std::net::IpAddr::V6(_) => {
                        anyhow::bail!("ospfv2 '{}' peer gateway must be IPv4", o.name);
                    }
                };
                peers.push(OspfPeerConfig {
                    peer_router_id: p.peer_router_id,
                    peer_endpoint: p.peer_endpoint,
                    gateway: gw,
                    interface: p.interface.clone(),
                    cost: p.cost,
                });
            }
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
                stub_area: o.stub_area,
                default_cost: o.default_cost,
                auth,
                stubs,
                summaries,
                asbr_summaries: Vec::new(),
                peers,
                in_filter,
                export_filter,
            })))
        }
        ProtocolConfig::Vrrp(v) => Ok(Box::new(VrrpProtocol::new(VrrpConfig {
            name: v.name.clone(),
            table: v.table.clone(),
            interface: v.interface.clone(),
            vrid: v.vrid,
            addresses: v.addresses.clone(),
            priority: v.priority,
            interval: (v.interval_ms / 10) as u16,
            preempt: v.preempt,
            version: v.version,
        }))),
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
        ProtocolConfig::Mrt(m) => {
            let inferred_as = m.local_as.or_else(|| {
                cfg.protocols.iter().find_map(|p| match p {
                    ProtocolConfig::Bgp(b) => Some(b.local_as),
                    _ => None,
                })
            });
            Ok(Box::new(MrtProtocol::new(MrtConfig {
                name: m.name.clone(),
                table: m.table.clone(),
                filename: PathBuf::from(&m.filename),
                period_secs: m.period_secs,
                local_as: inferred_as,
            })))
        }
        ProtocolConfig::Bmp(b) => Ok(Box::new(BmpProtocol::new(BmpConfig {
            name: b.name.clone(),
            table: b.table.clone(),
            collector: b.collector,
            sys_name: b.sys_name.clone(),
            local_as: b.local_as,
            loc_rib: b.loc_rib,
        }))),
        ProtocolConfig::Aggregator(a) => {
            let in_filter = cfg.build_filter(a.import_filter.as_deref(), roa.clone())?;
            let out_filter = cfg.build_export_filter(a.export_filter.as_deref(), roa)?;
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
            let out_filter = cfg.build_export_filter(b.export_filter.as_deref(), roa)?;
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
            let out_filter = cfg.build_export_filter(k.export_filter.as_deref(), roa)?;
            Ok(Box::new(
                KernelProtocol::new(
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
                )
                .with_metric(k.metric)
                .with_scan_time_secs(k.scan_time_secs),
            ))
        }
    }
}

#[tokio::main]
async fn main() -> Result<ExitCode> {
    let cli = Cli::parse();
    if let Some(Command::Convert { input, output }) = &cli.command {
        return convert(input, output.as_deref());
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cfg = IrisConfig::from_file(&cli.config)
        .with_context(|| format!("failed loading config from {}", cli.config.display()))?;

    if cli.parse_only {
        info!(config = %cli.config.display(), "configuration is valid");
        return Ok(ExitCode::SUCCESS);
    }

    let (socket_path, active_control_socket) = match cli.socket {
        Some(cli_sock) => (cli_sock, None),
        None => (
            PathBuf::from(&cfg.control_socket),
            Some(cfg.control_socket.clone()),
        ),
    };

    // REV-14 / P2-5: Bind control socket BEFORE starting protocols or touching kernel routes,
    // so a duplicate irisd instance fails immediately without interfering with the running daemon!
    let rpc_listener = iris_rpc::bind_unix_socket(&socket_path)
        .await
        .with_context(|| format!("failed binding control socket {}", socket_path.display()))?;

    let kernel: Arc<dyn KernelBackend> = create_kernel_backend(cli.dry_run)?;
    let daemon = Arc::new(IrisDaemon::new(cfg.router_id, kernel));

    let empty_disabled = HashSet::new();
    if let Err(err) = apply_config(&daemon, &cfg, None, &empty_disabled).await {
        drop(rpc_listener);
        let _ = std::fs::remove_file(&socket_path);
        return Err(err);
    }

    let reconf = Arc::new(Reconfigurator {
        daemon: Arc::clone(&daemon),
        default_config_path: cli.config.clone(),
        active_control_socket,
        active_config: Mutex::new(cfg.clone()),
        admin_disabled: Mutex::new(HashSet::new()),
    });

    let rpc_daemon = Arc::clone(&daemon);
    let rpc_reconf: Arc<dyn ReconfigureHandler> = reconf.clone();
    let rpc_socket = socket_path.clone();
    let rpc_handle = tokio::spawn(async move {
        if let Err(err) =
            iris_rpc::serve_unix_listener(rpc_daemon, Some(rpc_reconf), rpc_listener, &rpc_socket)
                .await
        {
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
    Ok(ExitCode::SUCCESS)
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

async fn run_signal_loop(cancel: tokio_util::sync::CancellationToken, reconf: Arc<Reconfigurator>) {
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
                    // P0-5: Spawn reload off the signal loop so SIGTERM/SIGINT stays responsive
                    let reconf_bg = Arc::clone(&reconf);
                    tokio::spawn(async move {
                        let path = reconf_bg.default_config_path.clone();
                        if let Err(err) = reconf_bg.apply_from_path(&path).await {
                            error!(error = %err, "SIGHUP hot-reconfigure failed, keeping active config");
                        }
                    });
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use iris_rpc::{RpcRequest, RpcResponse};
    use iris_types::{NetAddr, RoaStatus};

    #[tokio::test]
    async fn irisd_unix_rpc_lifecycle_and_hitless_reload() {
        let dir = std::env::temp_dir().join(format!("irisd-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let sock_path = dir.join("iris.ctl");
        let conf_path = dir.join("iris.conf");

        let make_conf = |pipe_accept_second: bool| {
            let allow_pfx = if pipe_accept_second {
                "198.51.100.0/24, 203.0.113.0/24"
            } else {
                "198.51.100.0/24"
            };
            format!(
                r#"
router-id 10.255.0.1;
control-socket "{}";
table vrf100 ipv4;

filter pipe_out {{
    if net ~ [ {allow_pfx} ] then accept;
    reject;
}}

rpki rpki1 {{
    roa 203.0.113.0/24 max 24 as 65001;
}}

static static4 {{
    ipv4;
    route 198.51.100.0/24 blackhole;
    route 203.0.113.0/24 blackhole;
}}

pipe p_vrf {{
    table master4;
    peer-table vrf100;
    import none;
    export filter pipe_out;
}}

kernel kernel4 {{
    ipv4 {{ import none; export all; }}
}}
"#,
                sock_path.display()
            )
        };

        std::fs::write(&conf_path, make_conf(false)).unwrap();
        let cfg = IrisConfig::from_file(&conf_path).unwrap();
        let daemon = Arc::new(IrisDaemon::new(
            cfg.router_id,
            Arc::new(MemoryKernelBackend::new()),
        ));
        let empty_disabled = HashSet::new();
        apply_config(&daemon, &cfg, None, &empty_disabled)
            .await
            .unwrap();

        let reconf = Arc::new(Reconfigurator {
            daemon: Arc::clone(&daemon),
            default_config_path: conf_path.clone(),
            active_control_socket: Some(sock_path.to_string_lossy().into_owned()),
            active_config: Mutex::new(cfg.clone()),
            admin_disabled: Mutex::new(HashSet::new()),
        });
        let rpc_d = Arc::clone(&daemon);
        let rpc_r: Arc<dyn ReconfigureHandler> = reconf.clone();
        let rpc_s = sock_path.clone();
        let rpc_task = tokio::spawn(async move {
            let _ = iris_rpc::serve_unix(rpc_d, Some(rpc_r), &rpc_s).await;
        });

        tokio::time::sleep(Duration::from_millis(120)).await;

        // 1. Status & Protocols
        let st = iris_rpc::send_unix(&sock_path, &RpcRequest::Status)
            .await
            .unwrap();
        assert!(
            matches!(st, RpcResponse::Status(s) if s.router_id == std::net::Ipv4Addr::new(10, 255, 0, 1))
        );

        let protos = iris_rpc::send_unix(&sock_path, &RpcRequest::ShowProtocols { name: None })
            .await
            .unwrap();
        match protos {
            RpcResponse::Protocols(list) => assert_eq!(list.len(), 4),
            other => panic!("unexpected: {other:?}"),
        }

        // 2. Pipe initially exports ONLY 198.51.100.0/24 into vrf100
        let vrf_routes = iris_rpc::send_unix(
            &sock_path,
            &RpcRequest::ShowRoutes {
                table: Some("vrf100".into()),
                prefix: None,
                in_subnet: None,
            },
        )
        .await
        .unwrap();
        match vrf_routes {
            RpcResponse::Routes(map) => {
                assert_eq!(map.get("vrf100").map(|v| v.len()), Some(1));
            }
            other => panic!("unexpected: {other:?}"),
        }

        // 3. RPKI ROA check via Unix RPC
        let roa_resp = iris_rpc::send_unix(
            &sock_path,
            &RpcRequest::CheckRoa {
                prefix: NetAddr::from_str("203.0.113.0/24").unwrap(),
                asn: 65001,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            roa_resp,
            RpcResponse::RoaCheck {
                status: RoaStatus::Valid,
                ..
            }
        ));

        // 4. Filter-only edit -> hitless reload MUST NOT restart p_vrf (restarted=0, reloaded=1)
        std::fs::write(&conf_path, make_conf(true)).unwrap();
        let reconf_resp = iris_rpc::send_unix(&sock_path, &RpcRequest::Configure { path: None })
            .await
            .unwrap();
        match reconf_resp {
            RpcResponse::Ack { message } => {
                assert!(
                    message.contains("restarted=0") && message.contains("reloaded=1"),
                    "expected hitless filter reload, got: {message}"
                );
            }
            other => panic!("unexpected reconfigure response: {other:?}"),
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
        let vrf_after = iris_rpc::send_unix(
            &sock_path,
            &RpcRequest::ShowRoutes {
                table: Some("vrf100".into()),
                prefix: None,
                in_subnet: None,
            },
        )
        .await
        .unwrap();
        match vrf_after {
            RpcResponse::Routes(map) => {
                assert_eq!(
                    map.get("vrf100").map(|v| v.len()),
                    Some(2),
                    "hitless filter reload must export second prefix into vrf100"
                );
            }
            other => panic!("unexpected: {other:?}"),
        }

        // 5. Disable & re-enable protocol via RPC
        let dis = iris_rpc::send_unix(
            &sock_path,
            &RpcRequest::DisableProtocol {
                name: "static4".into(),
            },
        )
        .await
        .unwrap();
        assert!(matches!(dis, RpcResponse::Ack { .. }));
        tokio::time::sleep(Duration::from_millis(80)).await;
        let vrf_empty = iris_rpc::send_unix(
            &sock_path,
            &RpcRequest::ShowRoutes {
                table: Some("vrf100".into()),
                prefix: None,
                in_subnet: None,
            },
        )
        .await
        .unwrap();
        match vrf_empty {
            RpcResponse::Routes(map) => assert!(map.get("vrf100").unwrap().is_empty()),
            other => panic!("unexpected: {other:?}"),
        }

        let ena = iris_rpc::send_unix(
            &sock_path,
            &RpcRequest::EnableProtocol {
                name: "static4".into(),
            },
        )
        .await
        .unwrap();
        assert!(matches!(ena, RpcResponse::Ack { .. }));
        tokio::time::sleep(Duration::from_millis(100)).await;

        // 6. Clean Shutdown via RPC
        let sd = iris_rpc::send_unix(&sock_path, &RpcRequest::Shutdown)
            .await
            .unwrap();
        assert!(matches!(sd, RpcResponse::Ack { .. }));
        daemon.shutdown().await;
        let _ = rpc_task.await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
