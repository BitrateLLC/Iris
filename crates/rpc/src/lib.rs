//! Control-plane RPC protocol between `irisd` and `irisctl` over Linux Unix Domain Sockets.
//!
//! Analogous to BIRD's `nest/cli.c` + `client/` control socket.

mod yang;

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use async_trait::async_trait;
use iris_core::{BfdSessionSnapshot, DampedRoute, FlowEntry, OverlayEntry, PolicyEntry, IrisDaemon, Section, LabelEntry, LinkStateEntry, ProtoStatus};
pub use iris_rib::PrefixRoutes;
use iris_rib::{HostEntry, TableStats};
use iris_types::{AspaRecord, InterfaceInfo, NetAddr, OverlayFamily, RoaRecord, RoaStatus, RouteEntry, Sid};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum JSON-RPC request line length accepted over the control socket (64 KiB DoS guard).
#[cfg(unix)]
const MAX_RPC_LINE_BYTES: usize = 64 * 1024;

#[derive(Debug, Error)]
pub enum RpcError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("unix control socket is only supported on unix/linux targets")]
    UnsupportedPlatform,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum RpcRequest {
    Status,
    ShowProtocols {
        #[serde(default)]
        name: Option<String>,
    },
    ShowTables,
    ShowInterfaces,
    ShowBfdSessions,
    ShowDamping,
    ShowMpls,
    ShowSrv6,
    ShowLinkState,
    ShowFlowspec,
    /// Routes into virtual networks and the like
    ShowOverlay {
        family: Option<OverlayFamily>,
    },
    ShowPolicies,
    ShowDetails {
        protocol: String,
    },
    /// The state in the terms of standard YANG modules
    ShowYang {
        table: Option<String>,
        /// Leave out all routes, which take long if there are many.
        #[serde(default)]
        without_routes: bool,
    },
    /// The configuration that is in use
    ShowConfig,
    ShowMemory,
    ShowRoutes {
        table: Option<String>,
        prefix: Option<NetAddr>,
        in_subnet: Option<NetAddr>,
    },
    /// Longest Prefix Match query (`show route for <ip>`).
    LookupRoute {
        table: Option<String>,
        ip: IpAddr,
    },
    /// Recursive next-hop resolution through `HostCache` (`resolve <ip>`).
    ResolveNexthop {
        table: Option<String>,
        ip: IpAddr,
    },
    ShowRoa,
    ShowAspa,
    CheckRoa {
        prefix: NetAddr,
        asn: u32,
    },
    /// Soft reload a single protocol (e.g. BGP Route-Refresh, MRT immediate dump, Direct rescan).
    ReloadProtocol {
        name: String,
    },
    /// Enable an administratively disabled protocol instance (like `birdc enable <proto>`).
    EnableProtocol {
        name: String,
    },
    /// Disable a running protocol instance (like `birdc disable <proto>`).
    DisableProtocol {
        name: String,
    },
    /// Restart a protocol instance (like `birdc restart <proto>`).
    RestartProtocol {
        name: String,
    },
    /// Triggers live diff-based reconfiguration (analogous to `birdc configure`).
    Configure {
        path: Option<String>,
        /// The configuration itself, instead of a file
        #[serde(default)]
        text: Option<String>,
        /// Only tell what would change.
        #[serde(default)]
        check: bool,
        /// Go back unless `Confirm` follows within so many seconds.
        #[serde(default)]
        confirm_within: Option<u32>,
        /// A name for this change, shown until it is confirmed
        #[serde(default)]
        token: Option<String>,
    },
    /// Keeps a configuration that would be taken back otherwise.
    Confirm,
    /// Goes back to the configuration before the last one.
    Rollback,
    /// Replaces the running program by the one on disk while the kernel keeps forwarding.
    GracefulRestart,
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub version: String,
    pub router_id: Ipv4Addr,
    pub started_at: SystemTime,
    /// Seconds until the configuration is taken back
    #[serde(default)]
    pub confirm_within: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonMemoryStats {
    pub tables: usize,
    pub prefixes: usize,
    pub routes: usize,
    pub interned_attrs: usize,
    pub hostcache_entries: usize,
    pub roa_records: usize,
    pub bfd_sessions: usize,
    pub protocols: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum RpcResponse {
    Status(DaemonStatus),
    Protocols(Vec<ProtoStatus>),
    Tables(Vec<TableStats>),
    Interfaces(Vec<InterfaceInfo>),
    BfdSessions(Vec<BfdSessionSnapshot>),
    Damping(Vec<DampedRoute>),
    Mpls(Vec<LabelEntry>),
    Srv6(Vec<Sid>),
    LinkState(Vec<LinkStateEntry>),
    Flowspec(Vec<FlowEntry>),
    Overlay(Vec<OverlayEntry>),
    Policies(Vec<PolicyEntry>),
    Details(Vec<Section>),
    Yang(serde_json::Value),
    Config(ActiveConfig),
    Memory(DaemonMemoryStats),
    /// One of several parts that follow each other, up to `RoutesEnd`
    Routes(BTreeMap<String, Vec<PrefixRoutes>>),
    RoutesEnd,
    LpmHit {
        table: String,
        route: Option<RouteEntry>,
    },
    Resolved {
        table: String,
        entry: HostEntry,
    },
    Roa(Vec<RoaRecord>),
    Aspa(Vec<AspaRecord>),
    RoaCheck {
        prefix: NetAddr,
        asn: u32,
        status: RoaStatus,
    },
    Ack { message: String },
    Error { message: String },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ActiveConfig {
    pub text: String,
    /// The file that `irisd` starts with
    pub path: String,
    /// Seconds until it is taken back
    pub confirm_within: Option<u32>,
    pub token: Option<String>,
}

/// A new configuration
#[derive(Debug, Clone, Default)]
pub struct Change {
    /// The usual file if not set
    pub path: Option<String>,
    /// Instead of what is in the file
    pub text: Option<String>,
    pub confirm_within: Option<u32>,
    pub token: Option<String>,
}

/// Hook implemented by `irisd` to execute hot-reconfiguration and protocol enable/disable/restart.
#[async_trait]
pub trait ReconfigureHandler: Send + Sync {
    /// With `confirm_within`, the change is taken back after so many seconds unless `confirm` is
    /// called.
    async fn reconfigure(&self, change: Change) -> Result<String, String>;

    async fn active_config(&self) -> Result<ActiveConfig, String> {
        Err("reading the configuration is not supported".to_string())
    }

    /// Tells what `reconfigure` would do.
    async fn check(&self, _change: Change) -> Result<String, String> {
        Err("checking a configuration is not supported".to_string())
    }

    async fn confirm(&self) -> Result<String, String> {
        Err("confirming a configuration is not supported".to_string())
    }

    async fn rollback(&self) -> Result<String, String> {
        Err("rollback is not supported".to_string())
    }

    /// Seconds until the configuration is taken back
    async fn confirm_within(&self) -> Option<u32> {
        None
    }

    async fn enable_protocol(&self, name: &str) -> Result<String, String> {
        Err(format!("enable protocol '{name}' not supported"))
    }

    async fn disable_protocol(&self, name: &str) -> Result<String, String> {
        Err(format!("disable protocol '{name}' not supported"))
    }

    async fn graceful_restart(&self) -> Result<String, String> {
        Err("graceful restart not supported".to_string())
    }

    async fn restart_protocol(&self, name: &str) -> Result<String, String> {
        Err(format!("restart protocol '{name}' not supported"))
    }
}

/// Dispatches an incoming `RpcRequest` against the live `IrisDaemon`.
pub async fn handle_request(
    daemon: &Arc<IrisDaemon>,
    reconf: Option<&Arc<dyn ReconfigureHandler>>,
    req: RpcRequest,
) -> RpcResponse {
    match req {
        RpcRequest::Status => RpcResponse::Status(DaemonStatus {
            version: env!("CARGO_PKG_VERSION").to_string(),
            router_id: daemon.router_id(),
            started_at: daemon.started_at(),
            confirm_within: match reconf {
                Some(handler) => handler.confirm_within().await,
                None => None,
            },
        }),
        RpcRequest::ShowProtocols { name } => {
            let mut protos = daemon.list_protocols().await;
            if let Some(target) = name {
                protos.retain(|p| p.name == target);
                if protos.is_empty() {
                    return RpcResponse::Error {
                        message: format!("protocol '{target}' not found"),
                    };
                }
            }
            RpcResponse::Protocols(protos)
        }
        RpcRequest::ShowTables => RpcResponse::Tables(daemon.list_tables().await),
        RpcRequest::ShowInterfaces => match daemon.list_interfaces().await {
            Ok(ifaces) => RpcResponse::Interfaces(ifaces),
            Err(e) => RpcResponse::Error {
                message: e.to_string(),
            },
        },
        RpcRequest::ShowBfdSessions => RpcResponse::BfdSessions(daemon.bfd().list_sessions()),
        RpcRequest::ShowMpls => RpcResponse::Mpls(daemon.labels().await.list()),
        RpcRequest::ShowLinkState => RpcResponse::LinkState(daemon.link_state().list()),
        RpcRequest::ShowFlowspec => RpcResponse::Flowspec(daemon.flows().list()),
        RpcRequest::ShowPolicies => RpcResponse::Policies(daemon.policies().list()),
        RpcRequest::ShowDetails { protocol } => {
            let details = daemon.details().ask(&protocol).await;
            details.map_or_else(
                || RpcResponse::Error {
                    message: format!("protocol '{protocol}' has no details to show"),
                },
                RpcResponse::Details,
            )
        }
        RpcRequest::ShowOverlay { family } => {
            let mut entries = daemon.overlay().list();
            entries.retain(|e| family.is_none_or(|f| f == e.family));
            RpcResponse::Overlay(entries)
        }
        RpcRequest::ShowYang {
            table,
            without_routes,
        } => match yang::state(daemon, table.as_deref(), !without_routes).await {
            Ok(state) => RpcResponse::Yang(state),
            Err(message) => RpcResponse::Error { message },
        },
        RpcRequest::ShowConfig => match reconf {
            Some(handler) => match handler.active_config().await {
                Ok(config) => RpcResponse::Config(config),
                Err(message) => RpcResponse::Error { message },
            },
            None => RpcResponse::Error {
                message: "control handler not registered".to_string(),
            },
        },
        RpcRequest::ShowSrv6 => RpcResponse::Srv6(daemon.sids().await.list()),
        RpcRequest::ShowDamping => {
            // Sorting a long list would keep the sessions on this worker thread waiting.
            let damping = daemon.damping().clone();
            match tokio::task::spawn_blocking(move || damping.list()).await {
                Ok(routes) => RpcResponse::Damping(routes),
                Err(e) => RpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        RpcRequest::ShowMemory => {
            let tables = daemon.list_tables().await;
            let protocols = daemon.list_protocols().await;
            let prefixes: usize = tables.iter().map(|t| t.prefix_count).sum();
            let routes: usize = tables.iter().map(|t| t.route_count).sum();
            let hostcache_entries: usize = tables.iter().map(|t| t.hostcache_entries).sum();
            RpcResponse::Memory(DaemonMemoryStats {
                tables: tables.len(),
                prefixes,
                routes,
                interned_attrs: daemon.interner_len(),
                hostcache_entries,
                roa_records: daemon.roa_table().snapshot().len(),
                bfd_sessions: daemon.bfd().list_sessions().len(),
                protocols: protocols.len(),
            })
        }
        RpcRequest::ShowRoutes {
            table,
            prefix,
            in_subnet,
        } => match daemon
            .query_routes(table.as_deref(), prefix, in_subnet)
            .await
        {
            Ok(routes) => RpcResponse::Routes(routes),
            Err(e) => RpcResponse::Error {
                message: e.to_string(),
            },
        },
        RpcRequest::ShowAspa => RpcResponse::Aspa(daemon.roa_table().aspas()),
        RpcRequest::ShowRoa => RpcResponse::Roa(daemon.roa_table().snapshot()),
        RpcRequest::CheckRoa { prefix, asn } => {
            let status = daemon.roa_table().validate(prefix, asn);
            RpcResponse::RoaCheck {
                prefix,
                asn,
                status,
            }
        }
        RpcRequest::LookupRoute { table, ip } => {
            match daemon.lookup_lpm(table.as_deref(), ip).await {
                Ok(Some((tbl, route))) => RpcResponse::LpmHit {
                    table: tbl,
                    route: Some(route),
                },
                Ok(None) => RpcResponse::LpmHit {
                    table: table.unwrap_or_else(|| {
                        if ip.is_ipv4() { "master4" } else { "master6" }.to_string()
                    }),
                    route: None,
                },
                Err(e) => RpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        RpcRequest::ResolveNexthop { table, ip } => {
            match daemon.resolve_nexthop(table.as_deref(), ip).await {
                Ok((tbl, entry)) => RpcResponse::Resolved { table: tbl, entry },
                Err(e) => RpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        RpcRequest::ReloadProtocol { name } => match daemon.reload_protocol(&name).await {
            Ok(()) => RpcResponse::Ack {
                message: format!("reloaded protocol '{name}'"),
            },
            Err(e) => RpcResponse::Error {
                message: e.to_string(),
            },
        },
        RpcRequest::EnableProtocol { name } => match reconf {
            Some(handler) => match handler.enable_protocol(&name).await {
                Ok(msg) => RpcResponse::Ack { message: msg },
                Err(err) => RpcResponse::Error { message: err },
            },
            None => RpcResponse::Error {
                message: "control handler not registered".to_string(),
            },
        },
        RpcRequest::DisableProtocol { name } => match reconf {
            Some(handler) => match handler.disable_protocol(&name).await {
                Ok(msg) => RpcResponse::Ack { message: msg },
                Err(err) => RpcResponse::Error { message: err },
            },
            None => RpcResponse::Error {
                message: "control handler not registered".to_string(),
            },
        },
        RpcRequest::RestartProtocol { name } => match reconf {
            Some(handler) => match handler.restart_protocol(&name).await {
                Ok(msg) => RpcResponse::Ack { message: msg },
                Err(err) => RpcResponse::Error { message: err },
            },
            None => RpcResponse::Error {
                message: "control handler not registered".to_string(),
            },
        },
        RpcRequest::GracefulRestart => match reconf {
            Some(handler) => match handler.graceful_restart().await {
                Ok(message) => RpcResponse::Ack { message },
                Err(message) => RpcResponse::Error { message },
            },
            None => RpcResponse::Error {
                message: "control handler not registered".to_string(),
            },
        },
        RpcRequest::Configure { .. } | RpcRequest::Confirm | RpcRequest::Rollback => {
            let Some(handler) = reconf else {
                return RpcResponse::Error {
                    message: "reconfigure handler not registered".to_string(),
                };
            };
            let result = match req {
                RpcRequest::Configure {
                    path,
                    text,
                    check,
                    confirm_within,
                    token,
                } => {
                    let change = Change {
                        path,
                        text,
                        confirm_within,
                        token,
                    };
                    if check {
                        handler.check(change).await
                    } else {
                        handler.reconfigure(change).await
                    }
                }
                RpcRequest::Confirm => handler.confirm().await,
                _ => handler.rollback().await,
            };
            match result {
                Ok(message) => RpcResponse::Ack { message },
                Err(message) => RpcResponse::Error { message },
            }
        }
        RpcRequest::Shutdown => {
            daemon.cancel_token().cancel();
            RpcResponse::Ack {
                message: "shutdown initiated".to_string(),
            }
        }
    }
}

/// P2-5: Binds the Unix control socket safely — refuses to unlink a socket that another live
/// `irisd` instance is currently listening on!
#[cfg(unix)]
pub async fn bind_unix_socket(socket_path: &Path) -> Result<tokio::net::UnixListener, RpcError> {
    use tokio::net::{UnixListener, UnixStream};
    use tracing::info;

    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    if socket_path.exists() {
        // Probe whether another live daemon owns this socket
        if UnixStream::connect(socket_path).await.is_ok() {
            return Err(RpcError::Io(std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                format!(
                    "control socket '{}' is already in use by another running irisd instance",
                    socket_path.display()
                ),
            )));
        }
        std::fs::remove_file(socket_path)?;
    }
    let listener = UnixListener::bind(socket_path)?;
    info!(socket = %socket_path.display(), "control socket listening");
    Ok(listener)
}

/// Starts the Linux Unix Domain Socket JSON-line RPC server (binding the socket first).
#[cfg(unix)]
pub async fn serve_unix(
    daemon: Arc<IrisDaemon>,
    reconf: Option<Arc<dyn ReconfigureHandler>>,
    socket_path: &Path,
) -> Result<(), RpcError> {
    let listener = bind_unix_socket(socket_path).await?;
    serve_unix_listener(daemon, reconf, listener, socket_path).await
}

#[cfg(unix)]
async fn send_response(
    response: &RpcResponse,
    to: &mut (impl tokio::io::AsyncWrite + Unpin),
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;

    let mut line = serde_json::to_vec(response).unwrap_or_else(|err| {
        tracing::error!(error = %err, "failed serializing RPC response");
        br#"{"kind":"error","data":{"message":"serialization error"}}"#.to_vec()
    });
    line.push(b'\n');
    to.write_all(&line).await
}

/// Sends the routes of a table, or of all, in parts that do not take much memory.
#[cfg(unix)]
async fn send_routes(
    daemon: &IrisDaemon,
    table: Option<&str>,
    within: Option<NetAddr>,
    to: &mut (impl tokio::io::AsyncWrite + Unpin),
) -> std::io::Result<()> {
    let tables = match daemon.select_tables(table).await {
        Ok(tables) => tables,
        Err(err) => {
            let message = err.to_string();
            return send_response(&RpcResponse::Error { message }, to).await;
        }
    };
    for (name, table) in tables {
        let mut walk = table.walk(within);
        let mut is_empty = true;
        loop {
            let part = match walk.next().await {
                Ok(Some(part)) => part,
                Ok(None) if is_empty => Vec::new(),
                Ok(None) => break,
                Err(err) => {
                    let message = err.to_string();
                    return send_response(&RpcResponse::Error { message }, to).await;
                }
            };
            is_empty = false;
            let part = BTreeMap::from([(name.clone(), part)]);
            send_response(&RpcResponse::Routes(part), to).await?;
        }
    }
    send_response(&RpcResponse::RoutesEnd, to).await
}

/// Runs the Unix Domain Socket JSON-line RPC server on an already-bound `UnixListener` (P2-17).
#[cfg(unix)]
pub async fn serve_unix_listener(
    daemon: Arc<IrisDaemon>,
    reconf: Option<Arc<dyn ReconfigureHandler>>,
    listener: tokio::net::UnixListener,
    socket_path: &Path,
) -> Result<(), RpcError> {
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tracing::{debug, error};

    let cancel = daemon.cancel_token();
    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                debug!("control socket server stopping");
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let daemon = Arc::clone(&daemon);
                        let reconf = reconf.clone();
                        tokio::spawn(async move {
                            use tokio::io::AsyncReadExt;
                            let (read_half, mut write_half) = stream.into_split();
                            let mut reader = BufReader::new(read_half);
                            let mut buf = Vec::new();
                            loop {
                                buf.clear();
                                let mut limited = (&mut reader).take((MAX_RPC_LINE_BYTES + 1) as u64);
                                let Ok(n) = limited.read_until(b'\n', &mut buf).await else {
                                    break;
                                };
                                if n == 0 {
                                    break;
                                }
                                let request = if buf.len() > MAX_RPC_LINE_BYTES {
                                    Err(format!(
                                        "RPC request exceeds maximum line length ({MAX_RPC_LINE_BYTES} bytes)"
                                    ))
                                } else {
                                    let line = String::from_utf8_lossy(&buf);
                                    serde_json::from_str::<RpcRequest>(line.trim())
                                        .map_err(|err| format!("invalid request: {err}"))
                                };
                                let sent = match request {
                                    Ok(RpcRequest::ShowRoutes { table, prefix: None, in_subnet }) => {
                                        send_routes(&daemon, table.as_deref(), in_subnet, &mut write_half).await
                                    }
                                    Ok(request) => {
                                        let is_routes = matches!(request, RpcRequest::ShowRoutes { .. });
                                        let response = handle_request(&daemon, reconf.as_ref(), request).await;
                                        let has_end = is_routes && matches!(response, RpcResponse::Routes(_));
                                        let mut sent = send_response(&response, &mut write_half).await;
                                        if has_end && sent.is_ok() {
                                            sent = send_response(&RpcResponse::RoutesEnd, &mut write_half).await;
                                        }
                                        sent
                                    }
                                    Err(message) => {
                                        send_response(&RpcResponse::Error { message }, &mut write_half).await
                                    }
                                };
                                if sent.is_err() {
                                    break;
                                }
                            }
                        });
                    }
                    Err(err) => {
                        error!(error = %err, "failed accepting control socket connection");
                    }
                }
            }
        }
    }

    let _ = std::fs::remove_file(socket_path);
    Ok(())
}

#[cfg(not(unix))]
pub async fn serve_unix(
    _daemon: Arc<IrisDaemon>,
    _reconf: Option<Arc<dyn ReconfigureHandler>>,
    _socket_path: &Path,
) -> Result<(), RpcError> {
    Err(RpcError::UnsupportedPlatform)
}

/// Sends a single RPC request to `irisd` over a Linux Unix Domain Socket.
#[cfg(unix)]
pub async fn send_unix(socket_path: &Path, req: &RpcRequest) -> Result<RpcResponse, RpcError> {
    let mut all: Option<BTreeMap<String, Vec<PrefixRoutes>>> = None;
    let last = send_unix_in_parts(socket_path, req, |part| {
        for (table, routes) in part {
            let tables = all.get_or_insert_default();
            tables.entry(table).or_default().extend(routes);
        }
    });
    let last = last.await?;
    Ok(match last {
        RpcResponse::RoutesEnd => RpcResponse::Routes(all.unwrap_or_default()),
        other => other,
    })
}

/// Like [`send_unix`], but hands out routes as they come in. The result is `RoutesEnd` then.
#[cfg(unix)]
pub async fn send_unix_in_parts(
    socket_path: &Path,
    req: &RpcRequest,
    mut on_routes: impl FnMut(BTreeMap<String, Vec<PrefixRoutes>>),
) -> Result<RpcResponse, RpcError> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    let stream = UnixStream::connect(socket_path).await?;
    let (read_half, mut write_half) = stream.into_split();

    let mut payload = serde_json::to_string(req)?;
    payload.push('\n');
    write_half.write_all(payload.as_bytes()).await?;
    write_half.flush().await?;

    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    loop {
        line.clear();
        reader.read_line(&mut line).await?;
        match serde_json::from_str(line.trim())? {
            RpcResponse::Routes(part) => on_routes(part),
            last => return Ok(last),
        }
    }
}

#[cfg(not(unix))]
pub async fn send_unix(_socket_path: &Path, _req: &RpcRequest) -> Result<RpcResponse, RpcError> {
    Err(RpcError::UnsupportedPlatform)
}

#[cfg(not(unix))]
pub async fn send_unix_in_parts(
    _socket_path: &Path,
    _req: &RpcRequest,
    _on_routes: impl FnMut(BTreeMap<String, Vec<PrefixRoutes>>),
) -> Result<RpcResponse, RpcError> {
    Err(RpcError::UnsupportedPlatform)
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_sys::memory::MemoryKernelBackend;
    use iris_types::{AddrFamily, InterfaceInfo};
    use std::str::FromStr;

    #[tokio::test]
    async fn rpc_handles_status_interfaces_and_unknown_protocol_reload() {
        let backend = Arc::new(MemoryKernelBackend::with_interfaces(vec![InterfaceInfo {
            index: 2,
            name: "eth0".into(),
            up: true,
            mtu: 1500,
            carrier: true,
            addrs: vec![NetAddr::from_str("192.0.2.1/24").unwrap()],
            ..Default::default()
        }]));
        let daemon = Arc::new(IrisDaemon::new(Ipv4Addr::new(10, 0, 0, 1), backend));
        daemon.create_table("master4", AddrFamily::Ipv4).await.unwrap();

        let resp = handle_request(&daemon, None, RpcRequest::ShowInterfaces).await;
        match resp {
            RpcResponse::Interfaces(ifaces) => {
                assert_eq!(ifaces.len(), 1);
                assert_eq!(ifaces[0].name, "eth0");
            }
            other => panic!("unexpected response: {other:?}"),
        }

        let err_resp = handle_request(
            &daemon,
            None,
            RpcRequest::ReloadProtocol {
                name: "nonexistent".into(),
            },
        )
        .await;
        assert!(matches!(err_resp, RpcResponse::Error { .. }));

        // Verify ROA check, BFD sessions, and Memory stats RPC endpoints
        daemon.roa_table().insert(RoaRecord {
            prefix: NetAddr::from_str("203.0.113.0/24").unwrap(),
            max_len: 24,
            asn: 65001,
        });
        let roa_ok = handle_request(
            &daemon,
            None,
            RpcRequest::CheckRoa {
                prefix: NetAddr::from_str("203.0.113.0/24").unwrap(),
                asn: 65001,
            },
        )
        .await;
        assert!(matches!(
            roa_ok,
            RpcResponse::RoaCheck {
                status: RoaStatus::Valid,
                ..
            }
        ));

        let mem = handle_request(&daemon, None, RpcRequest::ShowMemory).await;
        match mem {
            RpcResponse::Memory(m) => {
                assert_eq!(m.tables, 1);
                assert_eq!(m.roa_records, 1);
            }
            other => panic!("unexpected response: {other:?}"),
        }

        let bfd = handle_request(&daemon, None, RpcRequest::ShowBfdSessions).await;
        assert!(matches!(bfd, RpcResponse::BfdSessions(v) if v.is_empty()));

        // Verify JSON wire roundtrip for sequence-bearing & struct RpcResponse variants
        for req in [
            RpcRequest::Status,
            RpcRequest::ShowProtocols { name: None },
            RpcRequest::ShowTables,
            RpcRequest::ShowInterfaces,
            RpcRequest::ShowBfdSessions,
            RpcRequest::ShowDamping,
            RpcRequest::ShowMemory,
            RpcRequest::ShowRoa,
        ] {
            let resp = handle_request(&daemon, None, req).await;
            let json = serde_json::to_string(&resp).expect("RpcResponse must serialize to JSON");
            let _: RpcResponse =
                serde_json::from_str(&json).expect("RpcResponse must deserialize from JSON");
        }

        daemon.shutdown().await;
    }
}
