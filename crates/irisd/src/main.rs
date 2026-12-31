//! `irisd` - Iris Linux Routing Daemon.
//!
//! Supports incremental hot-reconfigure via `SIGHUP` or `irisctl configure`.

mod protocols;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use clap::Parser;
use iris_config::{IrisConfig, ProtocolConfig};
use iris_core::{IrisDaemon, MainTables, Protocol};
use iris_rpc::{ActiveConfig, Change, ReconfigureHandler};
use iris_sys::memory::MemoryKernelBackend;
use iris_sys::{KernelBackend, MplsRoute};
use iris_types::{AddrFamily, DampingConfig};
use tokio::sync::Mutex;
use tokio::time::Instant;
use tracing::{debug, error, info, warn};

#[derive(Debug, Parser)]
#[command(name = "irisd", version, about = "Iris Linux Routing Daemon")]
struct Cli {
    /// Path to the Iris configuration file
    #[arg(short = 'c', long = "config", default_value = "/etc/iris/iris.conf")]
    config: PathBuf,

    /// Override Unix control socket path
    #[arg(short = 's', long = "socket")]
    socket: Option<PathBuf>,

    /// Parse & validate configuration file and exit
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
        let (cfg, has_includes) = IrisConfig::from_text_with_includes(path, &text)?;
        protocols::check(&cfg)?;
        // The text has to stand for itself.
        let text = if has_includes { cfg.to_text() } else { text };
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
        let proto = protocols::build(&self.daemon, active, proto_cfg)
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
        check_start(path)
            .await
            .map_err(|e| format!("not restarting: {} is not usable: {e:#}", path.display()))?;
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
        let proto = protocols::build(&self.daemon, active, proto_cfg)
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

struct Start {
    name: String,
    protocol: Box<dyn Protocol>,
    fingerprints: (String, String),
    /// Whether another one with this name has to stop first
    is_restart: bool,
}

/// The protocols and filters of a new configuration, before anything of it is in use
#[derive(Default)]
struct Staged {
    starts: Vec<Start>,
    reloads: Vec<FilterReload>,
    unchanged: usize,
}

impl Staged {
    async fn build(daemon: &IrisDaemon, cfg: &IrisConfig, steps: &[Step<'_>]) -> Result<Self> {
        let mut out = Self::default();
        for step in steps {
            let (proto_cfg, name) = (step.protocol, step.protocol.name());
            let fingerprints = step.fingerprints.clone();
            let failed = || {
                format!(
                    "failed staging protocol '{name}'; aborted reconfigure without stopping active protocols"
                )
            };
            match step.action {
                Action::Keep => out.unchanged += 1,
                Action::Reload => {
                    let new = FilterReload::build(daemon, cfg, proto_cfg).with_context(failed)?;
                    out.reloads.push(FilterReload {
                        fingerprints: Some(fingerprints),
                        ..new
                    });
                }
                Action::Start | Action::Restart => {
                    let protocol = protocols::build(daemon, cfg, proto_cfg).await;
                    out.starts.push(Start {
                        name: name.to_string(),
                        protocol: protocol.with_context(failed)?,
                        fingerprints,
                        is_restart: step.action == Action::Restart,
                    });
                }
            }
        }
        Ok(out)
    }
}

/// Fails if irisd could not start with a file, such as because a key is missing.
async fn check_start(path: &Path) -> Result<()> {
    let cfg = Active::load(path)?.cfg;
    // One that has nothing to do with the system
    let daemon = IrisDaemon::new(cfg.router_id, Arc::new(MemoryKernelBackend::new()));
    for t in &cfg.tables {
        daemon.ensure_table(t.name.clone(), t.family).await?;
    }
    let wanted = cfg.protocols.iter().filter(|p| !p.is_disabled());
    let mut result = Ok(());
    for p in wanted {
        let built = protocols::build(&daemon, &cfg, p).await;
        result = built.map(drop).with_context(|| p.name().to_string());
        if result.is_err() {
            break;
        }
    }
    daemon.shutdown().await;
    result
}

/// Applies `cfg` incrementally against a running `IrisDaemon`.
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

    // Phase 3: Compute diff and pre-build ALL new/modified enabled protocols (and hitless filter swaps)
    let Plan { steps, to_stop } = Plan::new(daemon, cfg, admin_disabled).await;
    let staged = match Staged::build(daemon, cfg, &steps).await {
        Ok(staged) => staged,
        Err(err) => {
            for created in &newly_created_tables {
                let _ = daemon.remove_table(created).await;
            }
            return Err(err);
        }
    };
    let unchanged = staged.unchanged;

    // From here on, nothing in the configuration can be wrong.
    configure_segments(daemon, cfg).await;

    // Phase 4: Commit protocol stops, hitless filter reloads, restarts, and starts
    let main = |family| cfg.main_table(family).map(str::to_string);
    let main = MainTables {
        ipv4: main(AddrFamily::Ipv4),
        ipv6: main(AddrFamily::Ipv6),
    };
    daemon.tables().set_main(main);
    let mut stopped = 0usize;
    for name in &to_stop {
        daemon.stop_protocol(name).await?;
        stopped += 1;
    }

    let mut reloaded = 0usize;
    for item in staged.reloads {
        let name = item.name.clone();
        if !item.apply(daemon).await {
            continue;
        }
        info!(protocol = %name, "reloaded protocol options hitlessly");
        reloaded += 1;
    }

    let mut restarted = 0usize;
    let mut started = 0usize;
    for start in staged.starts {
        if start.is_restart {
            daemon.stop_protocol(&start.name).await?;
            restarted += 1;
        } else {
            started += 1;
        }
        let (all, core) = start.fingerprints;
        daemon
            .spawn_protocol_with_fingerprints(start.protocol, all, core)
            .await?;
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
            live: protocols::options(proto_cfg),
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

fn main() -> Result<()> {
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    // Filters run in these threads.
    runtime.thread_stack_size(iris_filter::dsl::STACK_SIZE);
    let runtime = runtime.enable_all().build()?;
    runtime.block_on(run())
}

async fn run() -> Result<()> {
    let cli = Cli::parse();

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
        return Ok(());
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
    Ok(())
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
    use iris_types::RoaStatus;

    #[tokio::test]
    async fn protocols_without_routes_need_no_table() {
        let cfg = IrisConfig::from_text("router-id 10.255.0.1; rpki r { roa 10.0.0.0/8 as 1; }");
        let cfg = cfg.unwrap();
        let kernel = Arc::new(MemoryKernelBackend::new());
        let daemon = IrisDaemon::new(cfg.router_id, kernel);
        let disabled = HashSet::new();
        apply_config(&daemon, &cfg, None, &disabled).await.unwrap();
        let protocols = daemon.list_protocols().await;
        assert_eq!((protocols.len(), protocols[0].table.as_str()), (1, ""));
        assert!(daemon.list_tables().await.is_empty());
        let address = "192.0.2.1".parse().unwrap();
        let error = daemon.lookup_lpm(None, address).await.unwrap_err();
        assert_eq!(error.to_string(), "there is no table for ipv4 routes");
        daemon.shutdown().await;
    }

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
filter pipe_out {{
    if net ~ [ {allow_pfx} ] then accept;
    reject;
}}

rpki rpki1 {{
    roa 203.0.113.0/24 max 24 as 65001;
}}

static static4 {{
    route 198.51.100.0/24 blackhole;
    route 203.0.113.0/24 blackhole;
}}

pipe p_vrf {{
    from vrf100 to main4 nothing;
    from main4 to vrf100 filter pipe_out;
}}

kernel kernel4 {{ kernel-table 254; }}

table main4 ipv4 {{
    receive from static4 all;
    send to kernel4 all;
}}
table vrf100 ipv4;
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
                prefix: "203.0.113.0/24".parse().unwrap(),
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
        // Nothing of a configuration is used if it cannot work, and irisd does not start again.
        let broken = "\nmpls { interfaces e*; route 100 via 192.0.2.1 interface e0; } table extra ipv4; \
                      bgp b { local 192.0.2.9 as 1; neighbor 192.0.2.7 as 2; ipv4; \
                      bgpsec { key \"/nowhere/key.pem\"; } } table more ipv4 { receive from b all; }";
        std::fs::write(&conf_path, make_conf(false) + broken).unwrap();
        for request in [configure(false, None), RpcRequest::GracefulRestart] {
            let answer = ask(request).await;
            assert!(answer.contains("cannot read /nowhere/key.pem"), "{answer}");
        }
        assert!(daemon.labels().await.list().is_empty());
        assert!(daemon.get_table("extra").await.is_none());
        // A long configuration fits into a request.
        let text = make_conf(false) + &"# more than 64 KiB\n".repeat(10_000);
        let long = RpcRequest::Configure {
            path: None,
            text: Some(text),
            check: true,
            confirm_within: None,
            token: None,
        };
        assert_eq!(ask(long).await, preview);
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
