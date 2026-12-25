//! `irisd` - Iris Linux Routing Daemon (analogous to `bird`).
//!
//! Supports incremental hot-reconfigure via `SIGHUP` or `irisctl configure`.

mod more;

use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use clap::{Parser, Subcommand};
use iris_aggregator::{AggregateRule, AggregatorConfig, AggregatorProtocol};
use iris_auth::router_key::{self, RouterKey};
use iris_babel::{BabelChannel, BabelConfig, BabelInterfaceConfig, BabelPeerConfig, BabelProtocol};
use iris_bfd::{BfdConfig, BfdNeighborConfig, BfdProtocol};
use iris_bgp::{BgpPeerConfig, BgpProtocol, Bgpsec};
use iris_bmp::{BmpConfig, BmpProtocol};
use iris_config::{
    IrisConfig, OspfAreaConfig, OspfAreaKind, OspfInterfaceConfig, OspfNetworkType,
    OspfProtoConfig, ProtocolConfig,
};
use iris_core::{ChannelSettings, InVrf, IrisDaemon, Protocol};
use iris_direct::DirectProtocol;
use iris_flow::{FlowConfig, FlowProtocol};
use iris_kernel::KernelProtocol;
use iris_ldp::{LdpConfig, LdpProtocol};
use iris_mrt::{MrtConfig, MrtProtocol};
use iris_ospf::{OspfConfig, OspfProtocol};
use iris_pipe::PipeProtocol;
use iris_radv::{RadvConfig, RadvProtocol};
use iris_rpc::{ActiveConfig, Change, ReconfigureHandler};
use iris_rpki::{RpkiConfig, RpkiProtocol};
use iris_static::{StaticProtocol, StaticRouteSpec};
use iris_sys::memory::MemoryKernelBackend;
use iris_sys::{KernelBackend, MplsRoute};
use iris_types::te::AlgorithmDefinition;
use iris_types::{BgpsecConfig, DampingConfig, NetAddr, RouterKeyRecord, Vrf};
use iris_vrrp::{VrrpConfig, VrrpProtocol};
use tokio::sync::Mutex;
use tokio::time::Instant;
use tracing::{debug, error, info, warn};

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

    /// Take over from a process that has just ended, as `irisctl graceful-restart` does
    ///
    /// The routes that it left in the kernel stay until the neighbors have sent theirs again.
    #[arg(long = "recover")]
    recover: bool,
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
    active_config: Mutex<Active>,
    /// Only locked after `active_config`
    history: Mutex<History>,
    /// CFG-12: Protocols administratively disabled via `irisctl disable <name>`; persists across `configure`.
    admin_disabled: Mutex<HashSet<String>>,
}

/// A configuration and its text
#[derive(Clone)]
struct Active {
    cfg: IrisConfig,
    text: String,
}

impl Active {
    fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).map_err(Into::into);
        text.and_then(|text| Self::parse(path, text))
            .with_context(|| format!("failed loading config from {}", path.display()))
    }

    fn parse(path: &Path, text: String) -> Result<Self> {
        let cfg = IrisConfig::from_text_for(path, &text)?;
        // The text has to stand for itself.
        let is_whole = text.lines().all(|l| !l.trim_start().starts_with("include"));
        let text = if is_whole { text } else { cfg.to_text() };
        Ok(Self { cfg, text })
    }
}

#[derive(Default)]
struct History {
    /// What `rollback` goes back to
    previous: Option<Active>,
    /// When it does so by itself
    rollback_at: Option<Instant>,
    /// The name of the change that is not confirmed yet
    token: Option<String>,
}

impl Reconfigurator {
    fn load(&self, change: &Change) -> Result<Active> {
        let path = change.path.as_ref().map(PathBuf::from);
        let path = path.as_ref().unwrap_or(&self.default_config_path);
        match &change.text {
            Some(text) => Active::parse(path, text.clone()),
            None => Active::load(path),
        }
    }

    async fn apply_change(self: &Arc<Self>, change: Change) -> Result<String> {
        let confirm_within = change.confirm_within;
        let confirm_within = confirm_within.map(|secs| Duration::from_secs(secs.into()));
        let mut active = self.active_config.lock().await;
        let new = self.load(&change)?;
        let mut summary = self.apply(&new.cfg).await?;
        let old = std::mem::replace(&mut *active, new);
        let mut history = self.history.lock().await;
        // Without a confirmation in between, go back to the last one that was confirmed.
        if history.rollback_at.is_none() || confirm_within.is_none() {
            history.previous = Some(old);
        }
        history.rollback_at = confirm_within.map(|time| Instant::now() + time);
        history.token = change.token.filter(|_| confirm_within.is_some());
        if let Some(at) = history.rollback_at {
            summary.push_str("\nwill be taken back unless `irisctl confirm` follows in time");
            let this = Arc::clone(self);
            tokio::spawn(async move {
                tokio::time::sleep_until(at).await;
                this.rollback_unless_confirmed(at).await;
            });
        }
        Ok(summary)
    }

    async fn apply(&self, cfg: &IrisConfig) -> Result<String> {
        let disabled = self.admin_disabled.lock().await.clone();
        let socket = self.active_control_socket.as_deref();
        apply_config(&self.daemon, cfg, socket, &disabled).await
    }

    async fn go_back(&self, active: &mut Active, history: &mut History) -> Result<String> {
        let previous = history.previous.as_ref();
        let previous = previous.context("there is no earlier configuration since irisd started")?;
        let summary = self.apply(&previous.cfg).await?;
        history.rollback_at = None;
        if let Some(previous) = &mut history.previous {
            std::mem::swap(previous, active);
        }
        Ok(summary)
    }

    async fn rollback_unless_confirmed(&self, at: Instant) {
        let mut active = self.active_config.lock().await;
        let mut history = self.history.lock().await;
        if history.rollback_at != Some(at) {
            return;
        }
        warn!("the new configuration was not confirmed, going back to the last one");
        if let Err(err) = self.go_back(&mut active, &mut history).await {
            history.rollback_at = None;
            error!(error = %format!("{err:#}"), "cannot go back to the last configuration");
        }
    }
}

/// The handler of requests, which needs a counted reference for tasks of its own
struct Control(Arc<Reconfigurator>);

impl std::ops::Deref for Control {
    type Target = Arc<Reconfigurator>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[async_trait]
impl ReconfigureHandler for Control {
    async fn reconfigure(&self, change: Change) -> Result<String, String> {
        let result = self.apply_change(change).await;
        result.map_err(|e| format!("{e:#}"))
    }

    async fn active_config(&self) -> Result<ActiveConfig, String> {
        let text = self.active_config.lock().await.text.clone();
        let token = self.history.lock().await.token.clone();
        let confirm_within = self.confirm_within().await;
        Ok(ActiveConfig {
            text,
            path: self.default_config_path.display().to_string(),
            confirm_within,
            token: token.filter(|_| confirm_within.is_some()),
        })
    }

    async fn check(&self, change: Change) -> Result<String, String> {
        let active = self.active_config.lock().await;
        let cfg = self.load(&change).map_err(|e| format!("{e:#}"))?.cfg;
        let disabled = self.admin_disabled.lock().await.clone();
        let socket = self.active_control_socket.as_deref();
        check_fixed_settings(&self.daemon, &cfg, socket)
            .await
            .map_err(|e| format!("{e:#}"))?;
        let plan = Plan::new(&self.daemon, &cfg, &disabled).await;
        let changes = iris_config::differences(&active.cfg, &cfg);
        Ok(if changes.is_empty() {
            "no changes".to_string()
        } else {
            format!("{}\n{}", plan.describe(), changes.trim_end())
        })
    }

    async fn confirm(&self) -> Result<String, String> {
        let _active = self.active_config.lock().await;
        match self.history.lock().await.rollback_at.take() {
            Some(_) => Ok("the configuration stays".to_string()),
            None => Err("there is nothing to confirm".to_string()),
        }
    }

    async fn rollback(&self) -> Result<String, String> {
        let mut active = self.active_config.lock().await;
        let mut history = self.history.lock().await;
        let result = self.go_back(&mut active, &mut history).await;
        result.map_err(|e| format!("{e:#}"))
    }

    async fn confirm_within(&self) -> Option<u32> {
        let at = self.history.lock().await.rollback_at?;
        Some(at.saturating_duration_since(Instant::now()).as_secs() as u32)
    }

    async fn enable_protocol(&self, name: &str) -> Result<String, String> {
        let active = &self.active_config.lock().await.cfg;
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
        let proto = build_protocol(&self.daemon, active, proto_cfg)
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
        if !active.cfg.protocols.iter().any(|p| p.name() == name) {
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

    async fn graceful_restart(&self) -> Result<String, String> {
        if self.history.lock().await.rollback_at.is_some() {
            return Err("not restarting: `irisctl confirm` or `irisctl rollback` first".into());
        }
        // A program that cannot start again must not end.
        let path = &self.default_config_path;
        IrisConfig::from_file(path)
            .map_err(|e| format!("not restarting: {} is not usable: {e}", path.display()))?;
        let program = own_program().map_err(|e| format!("not restarting: {e}"))?;
        self.daemon.restart().leave();
        self.daemon.cancel_token().cancel();
        Ok(format!("restarting {}", program.display()))
    }

    async fn restart_protocol(&self, name: &str) -> Result<String, String> {
        let active = &self.active_config.lock().await.cfg;
        let proto_cfg = active
            .protocols
            .iter()
            .find(|p| p.name() == name)
            .ok_or_else(|| format!("protocol '{name}' not found in active config"))?;
        self.admin_disabled.lock().await.remove(name);
        let fp = active.protocol_fingerprint(proto_cfg);
        let core_fp = active.protocol_core_fingerprint(proto_cfg);
        let proto = build_protocol(&self.daemon, active, proto_cfg)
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

/// Fails if `cfg` changes something that cannot change while irisd runs.
async fn check_fixed_settings(
    daemon: &IrisDaemon,
    cfg: &IrisConfig,
    active_control_socket: Option<&str>,
) -> Result<()> {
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
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Start,
    Restart,
    /// New filters or options such as `damping`, which the protocol does not have to restart for
    Reload,
    Keep,
}

struct Step<'a> {
    protocol: &'a ProtocolConfig,
    action: Action,
    /// Of everything, and without what `Reload` can change
    fingerprints: (String, String),
}

/// What has to happen to the protocols for a new configuration
struct Plan<'a> {
    steps: Vec<Step<'a>>,
    to_stop: Vec<String>,
}

impl<'a> Plan<'a> {
    async fn new(
        daemon: &IrisDaemon,
        cfg: &'a IrisConfig,
        admin_disabled: &HashSet<String>,
    ) -> Self {
        let mut current = daemon.protocol_fingerprint_pairs().await;
        let mut wanted: Vec<_> = cfg.protocols.iter().collect();
        wanted.retain(|p| !p.is_disabled() && !admin_disabled.contains(p.name()));
        wanted.sort_by_key(|p| p.name());
        let steps = wanted.into_iter().map(|protocol| {
            let all = cfg.protocol_fingerprint(protocol);
            let core = cfg.protocol_core_fingerprint(protocol);
            let action = match current.remove(protocol.name()) {
                None => Action::Start,
                Some((old, _)) if old == all => Action::Keep,
                Some((_, old)) if !old.is_empty() && old == core => Action::Reload,
                Some(_) => Action::Restart,
            };
            Step {
                protocol,
                action,
                fingerprints: (all, core),
            }
        });
        let steps = steps.collect();
        let mut to_stop: Vec<String> = current.into_keys().collect();
        to_stop.sort();
        Self { steps, to_stop }
    }

    fn describe(&self) -> String {
        let with = |action| {
            let steps = self.steps.iter().filter(move |s| s.action == action);
            steps.map(|s| s.protocol.name()).collect::<Vec<_>>()
        };
        let stop = self.to_stop.iter().map(String::as_str).collect();
        let mut out = String::new();
        for (what, names) in [
            ("start", with(Action::Start)),
            ("stop", stop),
            ("restart", with(Action::Restart)),
            ("change without a restart", with(Action::Reload)),
        ] {
            if !names.is_empty() {
                out.push_str(&format!("would {what}: {}\n", names.join(", ")));
            }
        }
        out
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
    check_fixed_settings(daemon, cfg, active_control_socket).await?;
    let existing_tables = daemon.table_families().await;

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

    configure_segments(daemon, cfg).await;

    // Phase 3: Compute diff and pre-build ALL new/modified enabled protocols (and hitless filter swaps)
    let Plan { steps, to_stop } = Plan::new(daemon, cfg, admin_disabled).await;

    type StagedStart = (String, Box<dyn Protocol>, String, String, bool);
    let mut staged_starts: Vec<StagedStart> = Vec::new();
    let mut staged_filter_reloads: Vec<FilterReload> = Vec::new();
    let mut unchanged = 0usize;

    for step in &steps {
        let (proto_cfg, name) = (step.protocol, step.protocol.name());
        let (all, core) = &step.fingerprints;
        match step.action {
            Action::Keep => unchanged += 1,
            Action::Reload => staged_filter_reloads.push(FilterReload {
                fingerprints: Some(step.fingerprints.clone()),
                ..FilterReload::build(daemon, cfg, proto_cfg)?
            }),
            Action::Start | Action::Restart => match build_protocol(daemon, cfg, proto_cfg).await {
                Ok(proto) => staged_starts.push((
                    name.to_string(),
                    proto,
                    all.clone(),
                    core.clone(),
                    step.action == Action::Restart,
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
        let name = item.name.clone();
        if !item.apply(daemon).await {
            continue;
        }
        info!(protocol = %name, "reloaded protocol options hitlessly");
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

/// New filters and other options for a protocol that keeps running
struct FilterReload {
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
    /// Other options, for protocols that can change them
    live: Option<iris_core::Options>,
    /// If the configuration has changed
    fingerprints: Option<(String, String)>,
}

impl FilterReload {
    fn build(daemon: &IrisDaemon, cfg: &IrisConfig, proto_cfg: &ProtocolConfig) -> Result<Self> {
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
                        Some(cfg.build_filter(b.secondary_import_filter.as_deref(), roa.clone())?);
                    sec_out = Some(
                        cfg.build_export_filter(b.secondary_export_filter.as_deref(), roa.clone())?,
                    );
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
            ProtocolConfig::Babel(b) => {
                if let Some(c) = &b.second {
                    sec_tbl = Some(c.table.clone());
                    sec_in = Some(cfg.build_filter(c.import_filter.as_deref(), roa.clone())?);
                    sec_out =
                        Some(cfg.build_export_filter(c.export_filter.as_deref(), roa.clone())?);
                }
                let c = &b.channel;
                (
                    Some(cfg.build_filter(c.import_filter.as_deref(), roa.clone())?),
                    Some(cfg.build_export_filter(c.export_filter.as_deref(), roa)?),
                    None,
                    true,
                )
            }
            ProtocolConfig::More(more) => {
                if let Some(c) = more.channels.get(1) {
                    sec_tbl = Some(c.table.clone());
                    sec_in = Some(cfg.build_filter(c.import_filter.as_deref(), roa.clone())?);
                    sec_out =
                        Some(cfg.build_export_filter(c.export_filter.as_deref(), roa.clone())?);
                }
                match more.channels.first() {
                    Some(c) => (
                        Some(cfg.build_filter(c.import_filter.as_deref(), roa.clone())?),
                        Some(cfg.build_export_filter(c.export_filter.as_deref(), roa)?),
                        None,
                        true,
                    ),
                    None => (None, None, None, false),
                }
            }
            ProtocolConfig::Kernel(k) => (
                Some(cfg.build_filter(k.import_filter.as_deref(), roa.clone())?),
                Some(cfg.build_export_filter(k.export_filter.as_deref(), roa)?),
                None,
                k.learn,
            ),
            _ => (None, None, None, false),
        };
        Ok(Self {
            name: proto_cfg.name().to_string(),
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
            live: match proto_cfg {
                ProtocolConfig::Ospf(o) => Some(Arc::new(ospf_settings(o))),
                _ => None,
            },
            fingerprints: None,
        })
    }

    /// Returns `false` if that has to be tried again.
    async fn apply(self, daemon: &IrisDaemon) -> bool {
        if let Some(peer_tbl_name) = self.peer_table {
            // Pipe protocol has two channels: `<name>:main` (out=export_filter) and `<name>:peer` (out=import_filter)
            if let Some(main_tbl) = daemon.get_table(&self.table).await {
                let _ = main_tbl
                    .update_channel_filters(format!("{}:main", self.name), None, self.out_filter)
                    .await;
            }
            if let Some(peer_tbl) = daemon.get_table(&peer_tbl_name).await {
                let _ = peer_tbl
                    .update_channel_filters(format!("{}:peer", self.name), None, self.in_filter)
                    .await;
            }
        } else if let Some(tbl) = daemon.get_table(&self.table).await {
            let sec_tbl = match &self.secondary_table {
                Some(name) => daemon.get_table(name).await,
                None => None,
            };
            // The sessions of a `neighbor range` have filters of their own.
            let children = daemon.children().of(&self.name);
            for name in std::iter::once(&self.name).chain(&children) {
                let _ = tbl
                    .update_channel_filters(name, self.in_filter.clone(), self.out_filter.clone())
                    .await;
                if let Some(sec_tbl) = &sec_tbl {
                    let _ = sec_tbl
                        .update_channel_filters(
                            format!("{name}:sec"),
                            self.secondary_in_filter.clone(),
                            self.secondary_out_filter.clone(),
                        )
                        .await;
                }
                if name != &self.name
                    && let Some(damping) = self.damping
                {
                    daemon.damping().configure(name, damping);
                }
            }
        }
        if let Some(damping) = self.damping
            && !daemon.damping().configure(&self.name, damping)
        {
            // Keeps the old fingerprint, so that the next `configure` tries again.
            warn!(protocol = %self.name, "protocol is not ready, could not apply its damping options");
            return false;
        }
        if let Some(options) = self.live
            && !daemon.live().send(&self.name, options)
        {
            warn!(protocol = %self.name, "protocol is not ready, could not apply its options");
            return false;
        }
        if let Some((all, core)) = self.fingerprints {
            daemon
                .update_protocol_fingerprints(&self.name, all, core)
                .await;
        }
        if self.trigger_proto_reload {
            let _ = daemon.reload_protocol(&self.name).await;
        }
        true
    }
}

/// Runs the filters that check ROAs again whenever those have changed.
async fn follow_roas(state: Arc<Reconfigurator>) {
    let mut done = state.daemon.roa_table().generation();
    let mut seen = done;
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let now = state.daemon.roa_table().generation();
        // Several sources often change at the same time.
        if now != std::mem::replace(&mut seen, now) || now == done {
            continue;
        }
        done = now;
        let cfg = &state.active_config.lock().await.cfg;
        let running = state.daemon.protocol_fingerprints().await;
        let affected = cfg
            .protocols
            .iter()
            .filter(|p| running.contains_key(p.name()));
        for proto in affected.filter(|p| cfg.checks_roas(p)) {
            let Ok(mut reload) = FilterReload::build(&state.daemon, cfg, proto) else {
                continue;
            };
            if let ProtocolConfig::Bgp(bgp) = proto {
                if !bgp.rpki_reload {
                    continue;
                }
                // The session itself asks for the routes that it may have to filter differently.
                reload.trigger_proto_reload = false;
                reload.damping = None;
            }
            debug!(protocol = %proto.name(), "ROAs have changed, running filters again");
            reload.apply(&state.daemon).await;
        }
    }
}

async fn configure_segments(daemon: &IrisDaemon, cfg: &IrisConfig) {
    let (interfaces, (first, last), routes) = match &cfg.mpls {
        Some(c) => (c.interfaces.clone(), c.labels, c.routes.as_slice()),
        None => (Vec::new(), iris_config::DEFAULT_LABELS, [].as_slice()),
    };
    let routes = routes.iter().map(|r| MplsRoute {
        label: r.label,
        hops: r.nexthops.iter().map(|h| h.to_nexthop()).collect(),
    });
    let labels = daemon.labels().await;
    labels.configure(first..=last, interfaces, routes.collect());
    if let Some(c) = &cfg.srv6 {
        daemon
            .sids()
            .await
            .configure(c.interfaces.clone(), c.sids.clone());
    } else if !daemon.sids().await.list().is_empty() {
        daemon.sids().await.configure(Vec::new(), Vec::new());
    }
}

fn ospf_area(area: &OspfAreaConfig) -> iris_ospf::AreaConfig {
    let ranges = area.ranges.iter().map(|r| iris_ospf::Range {
        prefix: r.prefix.into(),
        cost: r.cost,
        advertise: !r.hide,
    });
    let interface = |i: &OspfInterfaceConfig| iris_ospf::InterfaceConfig {
        name: i.name.clone(),
        network_type: i.network_type.map(|kind| match kind {
            OspfNetworkType::Broadcast => iris_ospf::NetworkType::Broadcast,
            OspfNetworkType::PointToPoint => iris_ospf::NetworkType::PointToPoint,
            OspfNetworkType::NonBroadcast => iris_ospf::NetworkType::NonBroadcast,
            OspfNetworkType::PointToMultipoint => iris_ospf::NetworkType::PointToMultipoint,
        }),
        neighbors: i.neighbors.clone(),
        multi_area: i.multi_area,
        cost: i.cost,
        hello_interval: i.hello_interval_secs,
        dead_interval: i.dead_interval_secs,
        priority: i.priority,
        passive: i.passive,
        bfd: i.bfd,
        bfd_strict: i.bfd_strict,
        graceful_shutdown: i.graceful_shutdown,
        ldp_sync: i.ldp_sync,
        auth: i.auth.clone(),
        instance: i.instance,
        te: i.te.clone(),
    };
    let virtual_links =
        area.virtual_links
            .iter()
            .map(|(router, link)| iris_ospf::VirtualLinkConfig {
                router: *router,
                interface: interface(link),
            });
    let networks = area.networks.iter();
    iris_ospf::AreaConfig {
        id: area.id,
        kind: match area.kind {
            OspfAreaKind::Normal => iris_ospf::AreaKind::Normal,
            OspfAreaKind::Stub => iris_ospf::AreaKind::Stub,
            OspfAreaKind::Nssa => iris_ospf::AreaKind::Nssa,
        },
        summary: area.summary,
        default_cost: area.default_cost,
        always_translate: area.always_translate,
        ranges: ranges.collect(),
        networks: networks.map(|(net, cost)| ((*net).into(), *cost)).collect(),
        locators: area.locators.clone(),
        interfaces: area.interfaces.iter().map(interface).collect(),
        virtual_links: virtual_links.collect(),
    }
}

fn algorithms(all: &[(u8, Option<AlgorithmDefinition>)]) -> Vec<iris_ospf::AlgorithmConfig> {
    let all = all
        .iter()
        .map(|(number, definition)| iris_ospf::AlgorithmConfig {
            number: *number,
            definition: definition.clone(),
        });
    all.collect()
}

fn ospf_settings(o: &OspfProtoConfig) -> iris_ospf::Settings {
    iris_ospf::Settings {
        version: match (o.version, o.family) {
            (3, iris_types::AddrFamily::Ipv4) => iris_ospf::Version::V3Ipv4,
            (3, _) => iris_ospf::Version::V3,
            _ => iris_ospf::Version::V2,
        },
        spf_delay: o.spf_delay,
        areas: o.areas.iter().map(ospf_area).collect(),
        stub_router: o.stub_router,
        fast_reroute: o.fast_reroute,
        exports: o.export_filter.is_some(),
        algorithms: algorithms(&o.algorithms),
        traffic_engineering: o.traffic_engineering,
        segment_routing: o.segment_routing.as_ref().map(|sr| {
            let sids = sr.prefix_sids.iter();
            iris_ospf::SegmentRouting {
                global_block: sr.global_block.0..=sr.global_block.1,
                prefix_sids: sids
                    .map(
                        |&(prefix, index, algorithm, last_hop)| iris_ospf::PrefixSid {
                            algorithm,
                            prefix: prefix.into(),
                            index,
                            last_hop: match last_hop {
                                iris_config::SrLastHop::Pop => iris_ospf::LastHop::Pop,
                                iris_config::SrLastHop::Keep => iris_ospf::LastHop::Keep,
                                iris_config::SrLastHop::ExplicitNull => {
                                    iris_ospf::LastHop::ExplicitNull
                                }
                            },
                        },
                    )
                    .collect(),
            }
        }),
    }
}

fn read_key<T>(file: &str, read: impl Fn(&str) -> Result<T, String>) -> Result<T> {
    let text = std::fs::read_to_string(file).with_context(|| format!("cannot read {file}"))?;
    read(&text).map_err(|why| anyhow::anyhow!("{file}: {why}"))
}

fn read_bgpsec(c: &BgpsecConfig) -> Result<Bgpsec> {
    let key = c.key.as_deref();
    Ok(Bgpsec {
        key: key
            .map(|file| read_key(file, RouterKey::from_pem))
            .transpose()?,
        send_only: c.send_only,
        transparent_neighbor: c.transparent_neighbor,
    })
}

async fn build_protocol(
    daemon: &IrisDaemon,
    cfg: &IrisConfig,
    proto_cfg: &ProtocolConfig,
) -> Result<Box<dyn Protocol>> {
    let protocol = build_protocol_anywhere(daemon, cfg, proto_cfg).await?;
    let vrf = proto_cfg.vrf();
    Ok(match vrf {
        Vrf::Any => protocol,
        _ => Box::new(InVrf { protocol, vrf }),
    })
}

async fn build_protocol_anywhere(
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
                peer_external: b.peer_external,
                peer_addr: b.peer_addr,
                peer_interface: b.peer_interface.clone(),
                peer_port: b.peer_port,
                listen_addr: Some(b.effective_listen_addr()),
                passive: b.passive,
                local_addr: b.local_addr,
                tcp_auth: b.tcp_auth.clone(),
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
                long_lived_gr: b.long_lived_gr,
                long_lived_gr_time: b.long_lived_gr_time,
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
                extended_messages: b.extended_messages,
                link_state: b.link_state,
                flow_spec: b.flow_spec,
                overlays: b.overlays.clone(),
                confederation: b.confederation,
                confederation_member: b.confederation_member,
                aigp: b.aigp,
                prefer_older: b.prefer_older,
                local_role: b.local_role,
                allow_local_as: b.allow_local_as,
                allow_as_sets: b.allow_as_sets,
                previous_as: b.previous_as,
                bgpsec: b.bgpsec.as_ref().map(read_bgpsec).transpose()?,
                labels: b.labels.clone(),
                send_hold_time: b.send_hold_time,
                graceful_shutdown: b.graceful_shutdown,
                graceful_shutdown_auto_lp: b.graceful_shutdown_auto_lp,
                peer_range: b.peer_range.as_deref().map(NetAddr::from_str).transpose()?,
                labeled: b.labeled,
                secondary_labeled: b.secondary_labeled,
                srv6: b.srv6,
                srv6_sid: b.srv6_sid.clone(),
                secondary_srv6_sid: b.secondary_srv6_sid.clone(),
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
                secondary_receive_limit: b.secondary_receive_limit,
                secondary_export_limit: b.secondary_export_limit,
                secondary_in_filter,
                secondary_out_filter,
                import_limit: b.import_limit,
                receive_limit: b.receive_limit,
                export_limit: b.export_limit,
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
            Ok(Box::new(OspfProtocol::new(OspfConfig {
                name: o.name.clone(),
                table: o.table.clone(),
                preference: o.preference,
                link_state: o.link_state,
                settings: ospf_settings(o),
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
        ProtocolConfig::Radv(r) => Ok(Box::new(RadvProtocol::new(RadvConfig {
            name: r.name.clone(),
            table: r.table.clone(),
            interfaces: r.interfaces.clone(),
        }))),
        ProtocolConfig::More(more) => {
            let mut channels = Vec::new();
            for c in &more.channels {
                channels.push(ChannelSettings {
                    table: c.table.clone(),
                    family: c.family,
                    preference: c.preference,
                    in_filter: cfg.build_filter(c.import_filter.as_deref(), roa.clone())?,
                    out_filter: cfg.build_export_filter(c.export_filter.as_deref(), roa.clone())?,
                });
            }
            Ok(more::build(more, channels, cfg.router_id))
        }
        ProtocolConfig::Flowspec(f) => Ok(Box::new(FlowProtocol::new(FlowConfig {
            name: f.name.clone(),
            table: f.table.clone(),
            rules: f.rules.clone(),
            nftables: f.nftables,
        }))),
        ProtocolConfig::Bfd(b) => {
            let neighbors = b
                .neighbors
                .iter()
                .map(|n| BfdNeighborConfig {
                    peer_addr: n.peer_addr,
                    min_tx_ms: n.timers.min_tx_ms,
                    min_rx_ms: n.timers.min_rx_ms,
                    multiplier: n.timers.multiplier,
                    auth: n.auth.clone(),
                    demand: n.demand_secs.map(|s| Duration::from_secs(s.into())),
                    echo: n.echo,
                    interface: n.interface.clone(),
                })
                .collect();
            Ok(Box::new(BfdProtocol::new(BfdConfig {
                name: b.name.clone(),
                table: b.table.clone(),
                bind_addr: b.bind_addr,
                neighbors,
                auth: b.auth.clone(),
                demand: b.demand_secs.map(|s| Duration::from_secs(s.into())),
            })))
        }
        ProtocolConfig::Rpki(r) => {
            let mut static_roas = Vec::with_capacity(r.static_roas.len());
            for entry in &r.static_roas {
                static_roas.push(entry.to_record()?);
            }
            let mut static_keys = Vec::with_capacity(r.router_keys.len());
            for (asn, file) in &r.router_keys {
                let (id, key) = read_key(file, router_key::read_public)?;
                static_keys.push(RouterKeyRecord { asn: *asn, id, key });
            }
            let ssh = r.ssh.as_ref().map(|ssh| iris_rpki::Ssh {
                user: ssh.user.clone(),
                private_key: ssh.private_key.clone().into(),
                known_hosts: ssh.known_hosts.as_ref().map(PathBuf::from),
            });
            let interval = |i: iris_config::RpkiInterval| iris_rpki::Interval {
                secs: i.secs,
                keep: i.keep,
            };
            Ok(Box::new(RpkiProtocol::new(RpkiConfig {
                name: r.name.clone(),
                table: r.table.clone(),
                server: r
                    .server
                    .clone()
                    .map(|(host, port)| iris_rpki::Server { host, port, ssh }),
                refresh: interval(r.refresh),
                retry: interval(r.retry),
                expire: interval(r.expire),
                min_version: r.min_version,
                max_version: r.max_version,
                ignore_max_length: r.ignore_max_length,
                roa_tables: r.roa_tables.clone(),
                static_roas,
                static_keys,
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
            adj_rib_in: b.adj_rib_in,
            adj_rib_out: b.adj_rib_out,
            statistics_interval: b.statistics_interval.map(Duration::from_secs),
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
        ProtocolConfig::Ldp(l) => {
            let mut families = Vec::new();
            for ch in &l.channels {
                let table = daemon
                    .get_table(&ch.table)
                    .await
                    .with_context(|| format!("unknown table '{}'", ch.table))?;
                let filter = ch.export_filter.as_deref();
                families.push(iris_ldp::FamilyConfig {
                    family: table.family(),
                    table: ch.table.clone(),
                    filter: cfg.build_filter(filter, roa.clone())?,
                    transport: ch.transport_address,
                });
            }
            let interfaces = l.interfaces.iter().map(|i| iris_ldp::InterfaceConfig {
                name: i.name.clone(),
                hello_interval: i.hello_interval,
                hold_time: i.hold_time,
            });
            Ok(Box::new(LdpProtocol::new(LdpConfig {
                name: l.name.clone(),
                families,
                interfaces: interfaces.collect(),
                keep_alive: l.keepalive_time,
                prefer_ipv4: l.prefer_ipv4,
                targeted: l.targeted,
                passwords: l.passwords.clone(),
            })))
        }
        ProtocolConfig::Babel(b) => {
            let mut channels = Vec::new();
            for c in std::iter::once(&b.channel).chain(&b.second) {
                let table = daemon.get_table(&c.table).await;
                let table = table.with_context(|| format!("unknown table '{}'", c.table))?;
                channels.push(BabelChannel {
                    table: c.table.clone(),
                    family: table.family(),
                    preference: c.preference,
                    in_filter: cfg.build_filter(c.import_filter.as_deref(), roa.clone())?,
                    out_filter: cfg.build_export_filter(c.export_filter.as_deref(), roa.clone())?,
                });
            }
            let peers = b.peers.iter().map(|p| BabelPeerConfig {
                endpoint: p.endpoint,
                gateway: p.gateway,
                interface: p.interface.clone(),
                rxcost: p.rxcost,
                delay_cost: p.delay_cost,
            });
            let interfaces = b.interfaces.iter().map(|i| BabelInterfaceConfig {
                pattern: i.pattern.clone(),
                rxcost: i.rxcost,
                delay_cost: i.delay_cost,
            });
            Ok(Box::new(BabelProtocol::new(BabelConfig {
                name: b.name.clone(),
                bind_addr: b.bind_addr,
                hello_interval_secs: b.hello_interval_secs,
                update_interval_secs: b.update_interval_secs,
                channel: channels.remove(0),
                second: channels.pop(),
                peers: peers.collect(),
                interfaces: interfaces.collect(),
                auth: b.auth.clone(),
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
                .with_preferred_source(k.preferred_source)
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
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                tracing_subscriber::EnvFilter::new("info,netlink_packet_route=error")
            }),
        )
        .init();

    let active = Active::load(&cli.config)?;
    let cfg = active.cfg.clone();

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

    let starting = if cli.recover {
        info!("taking over the kernel routes of an earlier process");
        let sequence = std::env::var(SEQUENCE_ENV).ok();
        if let Some(sequence) = sequence.and_then(|s| s.parse().ok()) {
            daemon.restart().sent_sequence(sequence);
        }
        let path = label_file(&socket_path);
        if let Ok(text) = std::fs::read(&path) {
            let _ = std::fs::remove_file(&path);
            match serde_json::from_slice(&text) {
                Ok(labels) => daemon.labels().await.adopt(labels),
                Err(error) => warn!(%error, "cannot read the MPLS labels of the earlier process"),
            }
        }
        daemon.restart().begin_recovery()
    } else {
        None
    };
    let empty_disabled = HashSet::new();
    if let Err(err) = apply_config(&daemon, &cfg, None, &empty_disabled).await {
        drop(rpc_listener);
        let _ = std::fs::remove_file(&socket_path);
        return Err(err);
    }

    drop(starting);

    let reconf = Arc::new(Reconfigurator {
        daemon: Arc::clone(&daemon),
        default_config_path: cli.config.clone(),
        active_control_socket,
        active_config: Mutex::new(active),
        history: Mutex::default(),
        admin_disabled: Mutex::new(HashSet::new()),
    });

    let rpc_daemon = Arc::clone(&daemon);
    let rpc_reconf: Arc<dyn ReconfigureHandler> = Arc::new(Control(reconf.clone()));
    let rpc_socket = socket_path.clone();
    let rpc_handle = tokio::spawn(async move {
        if let Err(err) =
            iris_rpc::serve_unix_listener(rpc_daemon, Some(rpc_reconf), rpc_listener, &rpc_socket)
                .await
        {
            error!(socket = %rpc_socket.display(), error = %err, "control socket server exited");
        }
    });

    tokio::spawn(follow_roas(reconf.clone()));

    info!(
        router_id = %cfg.router_id,
        socket = %socket_path.display(),
        "irisd started"
    );

    run_signal_loop(daemon.cancel_token(), reconf).await;

    let labels = daemon.labels().await.list();
    daemon.shutdown().await;
    let _ = rpc_handle.await;
    if daemon.restart().is_leaving() {
        if !labels.is_empty()
            && let Ok(text) = serde_json::to_vec(&labels)
            && let Err(error) = std::fs::write(label_file(&socket_path), text)
        {
            warn!(%error, "cannot keep the MPLS labels over the restart");
        }
        return Err(replace_process(daemon.restart().sequence()));
    }
    info!("irisd exited cleanly");
    Ok(ExitCode::SUCCESS)
}

/// The file that this program came from, or the one that has taken its place since then.
fn own_program() -> Result<PathBuf> {
    let path = std::env::current_exe().context("cannot tell where irisd is")?;
    let name = path.to_string_lossy();
    let path = name
        .strip_suffix(" (deleted)")
        .map_or(path.clone(), PathBuf::from);
    anyhow::ensure!(path.is_file(), "there is no {}", path.display());
    Ok(path)
}

/// Where the MPLS labels are during a graceful restart
fn label_file(socket: &std::path::Path) -> PathBuf {
    let mut name = socket.as_os_str().to_owned();
    name.push(".labels");
    name.into()
}

/// Tells the next process [`GracefulRestart::sequence`].
const SEQUENCE_ENV: &str = "IRIS_SEQUENCE";

/// Goes on as a new process with the same process ID. Only returns if that fails.
fn replace_process(sequence: u64) -> anyhow::Error {
    use std::os::unix::process::CommandExt;
    let program = match own_program() {
        Ok(program) => program,
        Err(error) => return error,
    };
    info!(program = %program.display(), "restarting");
    let args = std::env::args_os().skip(1).filter(|a| a != "--recover");
    let error = std::process::Command::new(&program)
        .args(args)
        .arg("--recover")
        .env(SEQUENCE_ENV, sequence.to_string())
        .exec();
    anyhow::Error::from(error).context(format!("cannot start {}", program.display()))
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
                        if let Err(err) = reconf_bg.apply_change(Change::default()).await {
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
            active_config: Mutex::new(Active::load(&conf_path).unwrap()),
            history: Mutex::default(),
            admin_disabled: Mutex::new(HashSet::new()),
        });
        let rpc_d = Arc::clone(&daemon);
        let rpc_r: Arc<dyn ReconfigureHandler> = Arc::new(Control(reconf.clone()));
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
        let reconf_resp = iris_rpc::send_unix(
            &sock_path,
            &RpcRequest::Configure {
                path: None,
                text: None,
                check: false,
                confirm_within: None,
                token: None,
            },
        )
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
        // 5. A change that nobody confirms is taken back.
        let ask = async |request: RpcRequest| match iris_rpc::send_unix(&sock_path, &request)
            .await
            .unwrap()
        {
            RpcResponse::Ack { message } | RpcResponse::Error { message } => message,
            other => panic!("unexpected response: {other:?}"),
        };
        let configure = |check, confirm_within| RpcRequest::Configure {
            path: None,
            text: None,
            check,
            confirm_within,
            token: None,
        };
        assert_eq!(ask(configure(true, None)).await, "no changes");
        std::fs::write(&conf_path, make_conf(false)).unwrap();
        let preview = ask(configure(true, None)).await;
        assert!(
            preview.contains("would change without a restart: ") && preview.contains("\n- "),
            "{preview}"
        );
        assert!(ask(configure(false, Some(1))).await.contains("reloaded=1"));
        assert_eq!(ask(configure(true, None)).await, "no changes");
        assert!(
            ask(RpcRequest::GracefulRestart)
                .await
                .contains("not restarting")
        );
        tokio::time::sleep(Duration::from_millis(1300)).await;
        assert_eq!(ask(configure(true, None)).await, preview);
        assert!(
            ask(RpcRequest::Confirm)
                .await
                .contains("nothing to confirm")
        );
        // Back and forth by hand
        assert!(ask(configure(false, Some(60))).await.contains("reloaded=1"));
        assert!(ask(RpcRequest::Confirm).await.contains("stays"));
        assert!(ask(RpcRequest::Rollback).await.contains("reloaded=1"));
        assert_eq!(ask(configure(true, None)).await, preview);
        std::fs::write(&conf_path, make_conf(true)).unwrap();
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
