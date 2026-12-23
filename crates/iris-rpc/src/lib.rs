//! Control-plane RPC protocol between `irisd` and `irisctl` over Linux Unix Domain Sockets.
//!
//! Analogous to BIRD's `nest/cli.c` + `client/` control socket.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use async_trait::async_trait;
use iris_core::{BfdSessionSnapshot, DampedRoute, IrisDaemon, ProtoStatus};
use iris_rib::{HostEntry, PrefixRoutes, TableStats};
use iris_types::{InterfaceInfo, NetAddr, RoaRecord, RoaStatus, RouteEntry};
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
    },
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub version: String,
    pub router_id: Ipv4Addr,
    pub started_at: SystemTime,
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
    Memory(DaemonMemoryStats),
    Routes(BTreeMap<String, Vec<PrefixRoutes>>),
    LpmHit {
        table: String,
        route: Option<RouteEntry>,
    },
    Resolved {
        table: String,
        entry: HostEntry,
    },
    Roa(Vec<RoaRecord>),
    RoaCheck {
        prefix: NetAddr,
        asn: u32,
        status: RoaStatus,
    },
    Ack { message: String },
    Error { message: String },
}

/// Hook implemented by `irisd` to execute hot-reconfiguration and protocol enable/disable/restart.
#[async_trait]
pub trait ReconfigureHandler: Send + Sync {
    async fn reconfigure(&self, path: Option<&str>) -> Result<String, String>;

    async fn enable_protocol(&self, name: &str) -> Result<String, String> {
        Err(format!("enable protocol '{name}' not supported"))
    }

    async fn disable_protocol(&self, name: &str) -> Result<String, String> {
        Err(format!("disable protocol '{name}' not supported"))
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
        RpcRequest::Configure { path } => match reconf {
            Some(handler) => match handler.reconfigure(path.as_deref()).await {
                Ok(summary) => RpcResponse::Ack { message: summary },
                Err(err) => RpcResponse::Error { message: err },
            },
            None => RpcResponse::Error {
                message: "reconfigure handler not registered".to_string(),
            },
        },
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

/// Runs the Unix Domain Socket JSON-line RPC server on an already-bound `UnixListener` (P2-17).
#[cfg(unix)]
pub async fn serve_unix_listener(
    daemon: Arc<IrisDaemon>,
    reconf: Option<Arc<dyn ReconfigureHandler>>,
    listener: tokio::net::UnixListener,
    socket_path: &Path,
) -> Result<(), RpcError> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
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
                                let resp = if buf.len() > MAX_RPC_LINE_BYTES {
                                    RpcResponse::Error {
                                        message: format!(
                                            "RPC request exceeds maximum line length ({MAX_RPC_LINE_BYTES} bytes)"
                                        ),
                                    }
                                } else {
                                    let line = String::from_utf8_lossy(&buf);
                                    match serde_json::from_str::<RpcRequest>(line.trim()) {
                                        Ok(req) => handle_request(&daemon, reconf.as_ref(), req).await,
                                        Err(err) => RpcResponse::Error {
                                            message: format!("invalid request: {err}"),
                                        },
                                    }
                                };
                                let mut payload = match serde_json::to_string(&resp) {
                                    Ok(s) => s,
                                    Err(err) => {
                                        error!(error = %err, "failed serializing RPC response");
                                        serde_json::to_string(&RpcResponse::Error {
                                            message: format!("internal RPC serialization error: {err}"),
                                        })
                                        .unwrap_or_else(|_| {
                                            r#"{"kind":"error","data":{"message":"serialization error"}}"#
                                                .to_string()
                                        })
                                    }
                                };
                                payload.push('\n');
                                if write_half.write_all(payload.as_bytes()).await.is_err() {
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
    reader.read_line(&mut line).await?;
    Ok(serde_json::from_str(line.trim())?)
}

#[cfg(not(unix))]
pub async fn send_unix(_socket_path: &Path, _req: &RpcRequest) -> Result<RpcResponse, RpcError> {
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
            peer_addrs: Vec::new(),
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
