//! `irisctl` - Command-line & interactive REPL control client for `irisd` (analogous to `birdc`).

use std::io::{self, BufRead, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use iris_rpc::{RpcRequest, RpcResponse};
use iris_types::NetAddr;

#[derive(Debug, Parser)]
#[command(name = "irisctl", version, about = "Iris Routing Daemon Control Client")]
struct Cli {
    /// Path to `irisd` Unix control socket
    #[arg(short = 's', long = "socket", default_value = "/run/iris/iris.ctl")]
    socket: PathBuf,

    /// Subcommand to execute (omit to launch interactive `iris>` REPL shell like `birdc`)
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show daemon status and router ID
    Status,
    /// Inspect routing tables, protocols, routes, or RPKI ROAs
    Show {
        #[command(subcommand)]
        target: ShowTarget,
    },
    /// Recursively resolve an IP next-hop via `HostCache`
    Resolve {
        /// Destination IP address to resolve
        ip: IpAddr,
        /// Optional routing table name (defaults to master4/master6)
        #[arg(short = 't', long = "table")]
        table: Option<String>,
    },
    /// Soft-reload a running protocol (e.g. BGP Route-Refresh, MRT immediate dump, Direct rescan)
    Reload {
        /// Protocol instance name
        name: String,
    },
    /// Hot-reload configuration without restarting unaffected protocols (like `birdc configure`)
    Configure {
        /// Optional alternative config file path
        #[arg(short = 'c', long = "config")]
        config: Option<String>,
    },
    /// Request graceful shutdown of `irisd`
    Shutdown,
}

#[derive(Debug, Subcommand)]
enum ShowTarget {
    /// List protocol instances and their states
    Protocols,
    /// List routing tables and statistics
    Tables,
    /// Display routes in RIB tables
    Route {
        /// Filter by routing table name
        #[arg(short = 't', long = "table")]
        table: Option<String>,
        /// Filter by exact prefix (e.g. 10.10.0.0/16)
        #[arg(short = 'p', long = "prefix")]
        prefix: Option<String>,
        /// Show all subnets contained inside supernet (like `birdc show route in <prefix>`)
        #[arg(long = "in")]
        in_subnet: Option<String>,
        /// Longest Prefix Match lookup for an IP (like `birdc show route for <ip>`)
        #[arg(long = "for")]
        for_ip: Option<IpAddr>,
    },
    /// Display RPKI Validated ROA Payloads (VRPs)
    Roa,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    let Some(command) = cli.command else {
        return run_repl(&cli.socket).await;
    };

    let req = command_to_request(command)?;
    let resp = iris_rpc::send_unix(&cli.socket, &req)
        .await
        .with_context(|| format!("failed communicating with {}", cli.socket.display()))?;

    print_response(resp);
    Ok(())
}

fn command_to_request(command: Command) -> Result<RpcRequest> {
    Ok(match command {
        Command::Status => RpcRequest::Status,
        Command::Show {
            target: ShowTarget::Protocols,
        } => RpcRequest::ShowProtocols,
        Command::Show {
            target: ShowTarget::Tables,
        } => RpcRequest::ShowTables,
        Command::Show {
            target:
                ShowTarget::Route {
                    table,
                    prefix,
                    in_subnet,
                    for_ip,
                },
        } => {
            if let Some(ip) = for_ip {
                return Ok(RpcRequest::LookupRoute { table, ip });
            }
            let parsed_prefix = match prefix {
                Some(s) => Some(
                    NetAddr::from_str(&s)
                        .with_context(|| format!("invalid prefix '{s}'"))?,
                ),
                None => None,
            };
            let parsed_in = match in_subnet {
                Some(s) => Some(
                    NetAddr::from_str(&s)
                        .with_context(|| format!("invalid supernet '{s}'"))?,
                ),
                None => None,
            };
            RpcRequest::ShowRoutes {
                table,
                prefix: parsed_prefix,
                in_subnet: parsed_in,
            }
        }
        Command::Show {
            target: ShowTarget::Roa,
        } => RpcRequest::ShowRoa,
        Command::Resolve { ip, table } => RpcRequest::ResolveNexthop { table, ip },
        Command::Reload { name } => RpcRequest::ReloadProtocol { name },
        Command::Configure { config } => RpcRequest::Configure { path: config },
        Command::Shutdown => RpcRequest::Shutdown,
    })
}

async fn run_repl(socket: &Path) -> Result<()> {
    println!("Iris {} interactive console (type 'help' or 'quit')", env!("CARGO_PKG_VERSION"));
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    loop {
        print!("iris> ");
        stdout.flush()?;

        let mut line = String::new();
        if stdin.lock().read_line(&mut line)? == 0 {
            println!();
            break;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        match parts[0] {
            "quit" | "exit" => break,
            "help" => {
                println!("Commands:");
                println!("  status                          Show daemon status");
                println!("  show protocols                  List protocol states");
                println!("  show tables                     List routing tables");
                println!("  show roa                        List RPKI ROA records");
                println!("  show route [table]              Show routes");
                println!("  show route for <ip> [table]     Longest Prefix Match lookup");
                println!("  show route in <prefix> [table]  Subnet range lookup");
                println!("  resolve <ip> [table]            Recursive HostCache resolution");
                println!("  reload <proto>                  Reload protocol (e.g. BGP Route-Refresh)");
                println!("  configure [path]                Hot-reconfigure daemon");
                println!("  shutdown                        Shut down irisd");
                println!("  quit / exit                     Exit console");
                continue;
            }
            _ => {}
        }

        match parse_repl_request(&parts) {
            Ok(req) => match iris_rpc::send_unix(socket, &req).await {
                Ok(resp) => print_response(resp),
                Err(err) => eprintln!("RPC error: {err}"),
            },
            Err(msg) => eprintln!("Syntax error: {msg}"),
        }
    }
    Ok(())
}

fn parse_repl_request(parts: &[&str]) -> Result<RpcRequest, String> {
    match parts {
        ["status"] => Ok(RpcRequest::Status),
        ["shutdown"] => Ok(RpcRequest::Shutdown),
        ["configure"] => Ok(RpcRequest::Configure { path: None }),
        ["configure", path] => Ok(RpcRequest::Configure {
            path: Some((*path).to_string()),
        }),
        ["reload", name] => Ok(RpcRequest::ReloadProtocol {
            name: (*name).to_string(),
        }),
        ["resolve", ip] => Ok(RpcRequest::ResolveNexthop {
            table: None,
            ip: ip.parse().map_err(|_| format!("invalid IP '{ip}'"))?,
        }),
        ["resolve", ip, table] => Ok(RpcRequest::ResolveNexthop {
            table: Some((*table).to_string()),
            ip: ip.parse().map_err(|_| format!("invalid IP '{ip}'"))?,
        }),
        ["show", "protocols"] => Ok(RpcRequest::ShowProtocols),
        ["show", "tables"] => Ok(RpcRequest::ShowTables),
        ["show", "roa"] => Ok(RpcRequest::ShowRoa),
        ["show", "route"] => Ok(RpcRequest::ShowRoutes {
            table: None,
            prefix: None,
            in_subnet: None,
        }),
        ["show", "route", "for", ip] => Ok(RpcRequest::LookupRoute {
            table: None,
            ip: ip.parse().map_err(|_| format!("invalid IP '{ip}'"))?,
        }),
        ["show", "route", "for", ip, table] => Ok(RpcRequest::LookupRoute {
            table: Some((*table).to_string()),
            ip: ip.parse().map_err(|_| format!("invalid IP '{ip}'"))?,
        }),
        ["show", "route", "in", pfx] => Ok(RpcRequest::ShowRoutes {
            table: None,
            prefix: None,
            in_subnet: Some(NetAddr::from_str(pfx).map_err(|_| format!("invalid prefix '{pfx}'"))?),
        }),
        ["show", "route", "in", pfx, table] => Ok(RpcRequest::ShowRoutes {
            table: Some((*table).to_string()),
            prefix: None,
            in_subnet: Some(NetAddr::from_str(pfx).map_err(|_| format!("invalid prefix '{pfx}'"))?),
        }),
        ["show", "route", table] => Ok(RpcRequest::ShowRoutes {
            table: Some((*table).to_string()),
            prefix: None,
            in_subnet: None,
        }),
        _ => Err("unrecognized command (type 'help')".to_string()),
    }
}

fn print_response(resp: RpcResponse) {
    match resp {
        RpcResponse::Status(s) => {
            println!("Iris {}", s.version);
            println!("Router ID: {}", s.router_id);
        }
        RpcResponse::Protocols(protos) => {
            println!(
                "{:<16} {:<10} {:<18} {:<8} {}",
                "Name", "Proto", "Table", "State", "Info"
            );
            for p in protos {
                println!(
                    "{:<16} {:<10} {:<18} {:<8} {}",
                    p.name, p.class, p.table, p.state, p.info
                );
            }
        }
        RpcResponse::Tables(tables) => {
            println!(
                "{:<14} {:<8} {:<10} {:<8} {:<10} {:<12} {}",
                "Table", "Family", "Prefixes", "Routes", "Channels", "SharedAttrs", "HostCache"
            );
            for t in tables {
                println!(
                    "{:<14} {:<8} {:<10} {:<8} {:<10} {:<12} {}",
                    t.name,
                    t.family,
                    t.prefix_count,
                    t.route_count,
                    t.channel_count,
                    t.interned_attrs,
                    t.hostcache_entries
                );
            }
        }
        RpcResponse::Routes(by_table) => {
            for (table_name, entries) in by_table {
                println!("Table {table_name}:");
                if entries.is_empty() {
                    println!("  (empty)");
                    continue;
                }
                for pr in entries {
                    for (idx, r) in pr.routes.iter().enumerate() {
                        let best_mark = if idx == 0 && r.is_valid() { "*" } else { " " };
                        let pfx_col = if idx == 0 {
                            pr.prefix.to_string()
                        } else {
                            String::new()
                        };
                        println!(
                            "  {:<22} {:<1} [{} pref={}] {}",
                            pfx_col, best_mark, r.source, r.attrs.preference, r.attrs.dest
                        );
                    }
                }
            }
        }
        RpcResponse::LpmHit { table, route } => match route {
            Some(r) => {
                println!(
                    "Table {table}: {} [{} pref={}] {}",
                    r.prefix, r.source, r.attrs.preference, r.attrs.dest
                );
            }
            None => println!("Table {table}: Network not in table"),
        },
        RpcResponse::Resolved { table, entry } => {
            println!("Table {table} HostCache resolution for {}:", entry.target);
            println!(
                "  resolving_prefix: {}",
                entry
                    .resolving_prefix
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "none".to_string())
            );
            println!("  dest: {}", entry.dest);
            println!(
                "  igp_metric: {}",
                entry
                    .igp_metric
                    .map(|m| m.to_string())
                    .unwrap_or_else(|| "n/a".to_string())
            );
        }
        RpcResponse::Roa(roas) => {
            println!("{:<26} {:<10} {}", "Prefix", "MaxLen", "OriginASN");
            for r in roas {
                println!("{:<26} {:<10} AS{}", r.prefix, r.max_len, r.asn);
            }
        }
        RpcResponse::Ack { message } => {
            println!("{message}");
        }
        RpcResponse::Error { message } => {
            eprintln!("Error: {message}");
        }
    }
}
