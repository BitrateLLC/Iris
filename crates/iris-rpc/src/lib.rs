//! Control-plane RPC protocol between `irisd` and `irisctl` over Linux Unix Domain Sockets.
//!
//! Analogous to BIRD's `nest/cli.c` + `client/` control socket.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use async_trait::async_trait;
use iris_core::{IrisDaemon, ProtoStatus};
use iris_rib::{HostEntry, PrefixRoutes, TableStats};
use iris_types::{NetAddr, RoaRecord, RouteEntry};
use serde::{Deserialize, Serialize};
use thiserror::Error;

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
    ShowProtocols,
    ShowTables,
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
    /// Soft reload a single protocol (e.g. BGP Route-Refresh, MRT immediate dump, Direct rescan).
    ReloadProtocol {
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
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RpcResponse {
    Status(DaemonStatus),
    Protocols(Vec<ProtoStatus>),
    Tables(Vec<TableStats>),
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
    Ack { message: String },
    Error { message: String },
}

/// Hook implemented by `irisd` to execute hot-reconfiguration when requested via RPC.
#[async_trait]
pub trait ReconfigureHandler: Send + Sync {
    async fn reconfigure(&self, path: Option<&str>) -> Result<String, String>;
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
        RpcRequest::ShowProtocols => RpcResponse::Protocols(daemon.list_protocols().await),
        RpcRequest::ShowTables => RpcResponse::Tables(daemon.list_tables().await),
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

/// Starts the Linux Unix Domain Socket JSON-line RPC server.
#[cfg(unix)]
pub async fn serve_unix(
    daemon: Arc<IrisDaemon>,
    reconf: Option<Arc<dyn ReconfigureHandler>>,
    socket_path: &Path,
) -> Result<(), RpcError> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;
    use tracing::{debug, error, info};

    if let Some(parent) = socket_path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }

    let listener = UnixListener::bind(socket_path)?;
    info!(socket = %socket_path.display(), "control socket listening");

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
                            let (read_half, mut write_half) = stream.into_split();
                            let mut reader = BufReader::new(read_half);
                            let mut line = String::new();
                            while let Ok(n) = reader.read_line(&mut line).await {
                                if n == 0 {
                                    break;
                                }
                                let resp = match serde_json::from_str::<RpcRequest>(line.trim()) {
                                    Ok(req) => handle_request(&daemon, reconf.as_ref(), req).await,
                                    Err(err) => RpcResponse::Error {
                                        message: format!("invalid request: {err}"),
                                    },
                                };
                                if let Ok(mut payload) = serde_json::to_string(&resp) {
                                    payload.push('\n');
                                    if write_half.write_all(payload.as_bytes()).await.is_err() {
                                        break;
                                    }
                                }
                                line.clear();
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
