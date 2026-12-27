//! `irisctl` - Command-line & interactive REPL control client for `irisd`.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::SystemTime;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use iris_core::{PolicyOrigin, Segments};
use iris_rpc::{PrefixRoutes, RpcRequest, RpcResponse};
use iris_types::{
    AsPathSegment, ExtAttrKey, ExtAttrValue, NetAddr, OverlayFamily, RouteDest, RouteEntry,
    format_ext_community,
};

#[derive(Debug, Parser)]
#[command(
    name = "irisctl",
    version,
    about = "Iris Routing Daemon Control Client"
)]
struct Cli {
    /// Path to `irisd` Unix control socket
    #[arg(short = 's', long = "socket", default_value = "/run/iris/iris.ctl")]
    socket: PathBuf,

    /// Subcommand to execute (omit to launch interactive `iris>` REPL shell)
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show daemon status and router ID
    Status,
    /// Inspect routing tables, protocols, interfaces, routes, or RPKI ROAs
    Show {
        #[command(subcommand)]
        target: ShowTarget,
    },
    /// Recursively resolve an IP next-hop via `HostCache`
    Resolve {
        /// Destination IP address to resolve
        ip: IpAddr,
        /// Optional routing table name (the main table by default)
        #[arg(short = 't', long = "table")]
        table: Option<String>,
    },
    /// Soft-reload a running protocol (e.g. BGP Route-Refresh, MRT immediate dump, Direct rescan)
    Reload {
        /// Protocol instance name
        name: String,
    },
    /// Enable an administratively disabled protocol
    Enable {
        /// Protocol instance name
        name: String,
    },
    /// Disable a running protocol
    Disable {
        /// Protocol instance name
        name: String,
    },
    /// Restart a protocol instance
    Restart {
        /// Protocol instance name
        name: String,
    },
    /// Hot-reload configuration without restarting unaffected protocols
    Configure {
        /// Optional alternative config file path
        #[arg(short = 'c', long = "config")]
        config: Option<String>,
        /// Only show what would change
        #[arg(long, conflicts_with = "confirm_within")]
        check: bool,
        /// Go back to the last configuration unless `irisctl confirm` follows within this time,
        /// such as 5m or 90s
        #[arg(long, value_name = "TIME", value_parser = parse_time)]
        confirm_within: Option<u32>,
    },
    /// Keep the configuration applied with `configure --confirm-within`
    Confirm,
    /// Go back to the configuration before the last `configure`
    Rollback,
    /// Restart `irisd`, for example after an update, while the kernel keeps forwarding packets
    GracefulRestart,
    /// Request graceful shutdown of `irisd`
    Shutdown,
    /// Speak NETCONF over standard input and output, as a subsystem of the SSH server
    #[cfg(unix)]
    Netconf,
    /// Serve RESTCONF on a Unix socket, for a web server in front of it
    #[cfg(unix)]
    Restconf {
        #[arg(
            short = 'l',
            long = "listen",
            default_value = "/run/iris/restconf.sock"
        )]
        listen: PathBuf,
        /// A group that may use it as well, such as that of the web server
        #[arg(long)]
        group: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum ShowTarget {
    /// List protocol instances and their states
    Protocols {
        /// Optional specific protocol name
        name: Option<String>,
    },
    /// List routing tables and statistics
    Tables,
    /// List OS network interfaces and addresses
    Interfaces,
    /// List active BFD sessions and negotiated timers
    Bfd,
    /// List BGP routes that flapped recently and the ones suppressed for it
    Damping,
    /// Display MPLS labels and what happens to packets that come in with them
    Mpls,
    /// Display the SRv6 segments of this router
    Srv6,
    /// Display the topology of the network, from OSPF with `link-state` and from BGP-LS
    LinkState,
    /// Show the flow specifications: rules for packets, from here and from BGP neighbors
    Flowspec,
    /// List BGP routes into virtual networks, and what else is not a plain route
    Bgp {
        /// `vpn4`, `vpn6`, `evpn`, `route-targets`, `sr-policy4` or `sr-policy6`
        #[arg(value_parser = parse_family)]
        family: Option<OverlayFamily>,
    },
    /// List the paths of SR policies, and which ones are in use
    SrPolicy,
    /// Show what a protocol knows, such as its neighbors
    Details { protocol: String },
    /// Print interfaces, protocols and routes as JSON for standard YANG modules (RFC 7951)
    Yang {
        /// Only the routes of this table
        #[arg(short = 't', long = "table")]
        table: Option<String>,
    },
    /// Print the configuration that is in use
    Config,
    /// Display daemon RIB/ROA/HostCache memory & object counts
    Memory,
    /// Display routes in RIB tables
    Route {
        /// Filter by routing table name
        #[arg(short = 't', long = "table")]
        table: Option<String>,
        /// Filter by exact prefix (e.g. 10.10.0.0/16)
        #[arg(short = 'p', long = "prefix")]
        prefix: Option<String>,
        /// Show all subnets contained inside supernet
        #[arg(long = "in")]
        in_subnet: Option<String>,
        /// Longest Prefix Match lookup for an IP
        #[arg(long = "for")]
        for_ip: Option<IpAddr>,
        /// Show all extended route attributes (AS_PATH, communities, OSPF metrics, etc.)
        #[arg(short = 'a', long = "all")]
        all: bool,
    },
    /// Display RPKI Validated ROA Payloads (VRPs) or validate a `(prefix, asn)` pair
    Roa {
        /// Optional prefix to validate via RFC 6811 `roa_check`
        #[arg(long = "check")]
        check: Option<String>,
        /// Origin ASN used together with `--check`
        #[arg(long = "asn")]
        asn: Option<u32>,
    },
    /// Display which providers the ASes have authorized (ASPA)
    Aspa,
}

#[cfg(unix)]
fn reset_sigpipe() {
    // P2-7: Restore default SIGPIPE behavior so `irisctl show route | head` exits cleanly
    // instead of panicking on BrokenPipe!
    const SIGPIPE: i32 = 13;
    const SIG_DFL: usize = 0;
    unsafe extern "C" {
        fn signal(sig: i32, handler: usize) -> usize;
    }
    unsafe {
        signal(SIGPIPE, SIG_DFL);
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    #[cfg(unix)]
    reset_sigpipe();
    let cli = Cli::parse();

    let Some(command) = cli.command else {
        return run_repl(&cli.socket).await;
    };

    #[cfg(unix)]
    match &command {
        Command::Netconf => {
            let (input, output) = (tokio::io::stdin(), tokio::io::stdout());
            iris_mgmt::netconf::serve(iris_mgmt::Store::new(&cli.socket), input, output).await?;
            // Reading from standard input cannot be interrupted.
            std::process::exit(0);
        }
        Command::Restconf { listen, group } => {
            let listener = iris_mgmt::restconf::listen(listen, group.as_deref()).await?;
            return iris_mgmt::restconf::serve(iris_mgmt::Store::new(&cli.socket), listener).await;
        }
        _ => {}
    }

    let (req, show_all) = command_to_request(command)?;
    let _lock = lock_config(&cli.socket, &req)?;
    let resp = ask(&cli.socket, &req, show_all)
        .await
        .with_context(|| format!("failed communicating with {}", cli.socket.display()))?;

    if let RpcResponse::Error { message } = resp {
        bail!("{message}");
    }
    print_response(resp, show_all);
    Ok(())
}

fn parse_family(name: &str) -> Result<OverlayFamily, String> {
    let mut all = OverlayFamily::ALL.into_iter();
    all.find(|f| f.name() == name).ok_or_else(|| {
        let names = OverlayFamily::ALL.map(OverlayFamily::name);
        format!("expected one of {}", names.join(", "))
    })
}

/// NETCONF sessions can keep others from changing the configuration.
fn lock_config(socket: &Path, request: &RpcRequest) -> Result<Option<iris_mgmt::Lock>> {
    match request {
        RpcRequest::Configure { check: false, .. } | RpcRequest::Rollback => {}
        _ => return Ok(None),
    }
    match iris_mgmt::Store::new(socket).lock("running") {
        Ok(lock) => Ok(Some(lock)),
        Err(iris_mgmt::LockError::HeldBy(session)) => {
            bail!("the configuration is locked by NETCONF session {session}")
        }
        // Such as a read-only file system
        Err(iris_mgmt::LockError::Other(_)) => Ok(None),
    }
}

fn command_to_request(command: Command) -> Result<(RpcRequest, bool)> {
    Ok(match command {
        Command::Status => (RpcRequest::Status, false),
        Command::Show {
            target: ShowTarget::Protocols { name },
        } => (RpcRequest::ShowProtocols { name }, false),
        Command::Show {
            target: ShowTarget::Tables,
        } => (RpcRequest::ShowTables, false),
        Command::Show {
            target: ShowTarget::Interfaces,
        } => (RpcRequest::ShowInterfaces, false),
        Command::Show {
            target: ShowTarget::Bfd,
        } => (RpcRequest::ShowBfdSessions, false),
        Command::Show {
            target: ShowTarget::Damping,
        } => (RpcRequest::ShowDamping, false),
        Command::Show {
            target: ShowTarget::Mpls,
        } => (RpcRequest::ShowMpls, false),
        Command::Show {
            target: ShowTarget::Srv6,
        } => (RpcRequest::ShowSrv6, false),
        Command::Show {
            target: ShowTarget::Yang { table },
        } => (
            RpcRequest::ShowYang {
                table,
                without_routes: false,
            },
            false,
        ),
        Command::Show {
            target: ShowTarget::LinkState,
        } => (RpcRequest::ShowLinkState, false),
        Command::Show {
            target: ShowTarget::Flowspec,
        } => (RpcRequest::ShowFlowspec, false),
        Command::Show {
            target: ShowTarget::SrPolicy,
        } => (RpcRequest::ShowPolicies, false),
        Command::Show {
            target: ShowTarget::Details { protocol },
        } => (RpcRequest::ShowDetails { protocol }, false),
        Command::Show {
            target: ShowTarget::Bgp { family },
        } => (RpcRequest::ShowOverlay { family }, false),
        Command::Show {
            target: ShowTarget::Config,
        } => (RpcRequest::ShowConfig, false),
        Command::Show {
            target: ShowTarget::Memory,
        } => (RpcRequest::ShowMemory, false),
        Command::Show {
            target:
                ShowTarget::Route {
                    table,
                    prefix,
                    in_subnet,
                    for_ip,
                    all,
                },
        } => {
            if for_ip.is_some() && (prefix.is_some() || in_subnet.is_some()) {
                bail!("--for cannot be combined with --prefix or --in");
            }
            if prefix.is_some() && in_subnet.is_some() {
                bail!("--prefix cannot be combined with --in");
            }
            if let Some(ip) = for_ip {
                return Ok((RpcRequest::LookupRoute { table, ip }, all));
            }
            let parsed_prefix = match prefix {
                Some(s) => {
                    Some(NetAddr::from_str(&s).with_context(|| format!("invalid prefix '{s}'"))?)
                }
                None => None,
            };
            let parsed_in = match in_subnet {
                Some(s) => {
                    Some(NetAddr::from_str(&s).with_context(|| format!("invalid supernet '{s}'"))?)
                }
                None => None,
            };
            (
                RpcRequest::ShowRoutes {
                    table,
                    prefix: parsed_prefix,
                    in_subnet: parsed_in,
                },
                all,
            )
        }
        Command::Show {
            target: ShowTarget::Aspa,
        } => (RpcRequest::ShowAspa, false),
        Command::Show {
            target: ShowTarget::Roa { check, asn },
        } => match (check, asn) {
            (Some(pfx), Some(asn)) => (
                RpcRequest::CheckRoa {
                    prefix: NetAddr::from_str(&pfx)
                        .with_context(|| format!("invalid prefix '{pfx}'"))?,
                    asn,
                },
                false,
            ),
            (Some(_), None) | (None, Some(_)) => {
                bail!("--check and --asn must be specified together");
            }
            (None, None) => (RpcRequest::ShowRoa, false),
        },
        Command::Resolve { ip, table } => (RpcRequest::ResolveNexthop { table, ip }, false),
        Command::Reload { name } => (RpcRequest::ReloadProtocol { name }, false),
        Command::Enable { name } => (RpcRequest::EnableProtocol { name }, false),
        Command::Disable { name } => (RpcRequest::DisableProtocol { name }, false),
        Command::Restart { name } => (RpcRequest::RestartProtocol { name }, false),
        Command::Configure {
            config,
            check,
            confirm_within,
        } => (configure(config, check, confirm_within)?, false),
        Command::Confirm => (RpcRequest::Confirm, false),
        Command::Rollback => (RpcRequest::Rollback, false),
        Command::GracefulRestart => (RpcRequest::GracefulRestart, false),
        Command::Shutdown => (RpcRequest::Shutdown, false),
        #[cfg(unix)]
        Command::Netconf | Command::Restconf { .. } => bail!("not a request"),
    })
}

fn parse_time(text: &str) -> Result<u32, String> {
    let (digits, scale) = match text.char_indices().next_back() {
        Some((at, 's')) => (&text[..at], 1),
        Some((at, 'm')) => (&text[..at], 60),
        Some((at, 'h')) => (&text[..at], 3600),
        _ => (text, 1),
    };
    let secs = digits
        .parse::<u32>()
        .ok()
        .and_then(|n| n.checked_mul(scale));
    secs.filter(|n| *n > 0)
        .ok_or_else(|| "expected a time such as 5m or 90s".to_string())
}

/// irisd has a working directory of its own.
fn configure(path: Option<String>, check: bool, confirm_within: Option<u32>) -> Result<RpcRequest> {
    let path = path.map(std::path::absolute).transpose()?;
    Ok(RpcRequest::Configure {
        path: path.map(|p| p.to_string_lossy().into_owned()),
        text: None,
        check,
        confirm_within,
        token: None,
    })
}

async fn run_repl(socket: &Path) -> Result<()> {
    println!(
        "Iris {} interactive console (type 'help' or 'quit')",
        env!("CARGO_PKG_VERSION")
    );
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
                println!("  status                              Show daemon status");
                println!("  show protocols [name]               List protocol states");
                println!("  show tables                         List routing tables");
                println!("  show interfaces                     List OS interfaces & addresses");
                println!("  show bfd [sessions]                 List active BFD sessions");
                println!("  show config                         Print the configuration in use");
                println!(
                    "  show bgp [vpn4|vpn6|evpn|...]       List BGP routes into virtual networks"
                );
                println!("  show memory                         Show RIB/ROA/HostCache statistics");
                println!(
                    "  show aspa                          List the authorized providers of ASes"
                );
                println!(
                    "  show roa [check <prefix> <asn>]     List VRPs or run RFC 6811 roa_check"
                );
                println!(
                    "  show route [table|prefix] [all]     Show routes (add 'all' for full attrs)"
                );
                println!("  show route for <ip> [table] [all]   Longest Prefix Match lookup");
                println!("  show route in <prefix> [table] [all] Subnet range lookup");
                println!("  resolve <ip> [table]                Recursive HostCache resolution");
                println!("  reload <proto>                      Soft-reload protocol");
                println!("  enable <proto>                      Enable protocol instance");
                println!("  disable <proto>                     Disable protocol instance");
                println!("  restart <proto>                     Restart protocol instance");
                println!("  configure [path]                    Apply a changed configuration");
                println!("  configure check [path]              Show what it would change");
                println!(
                    "  configure confirm-within <t> [path] Apply it, but take it back without `confirm`"
                );
                println!("  confirm                             Keep the new configuration");
                println!("  rollback                            Go back to the last configuration");
                println!("  shutdown                            Shut down irisd");
                println!("  quit / exit                         Exit console");
                continue;
            }
            _ => {}
        }

        match parse_repl_request(&parts) {
            Ok((req, show_all)) => match ask(socket, &req, show_all).await {
                Ok(resp) => print_response(resp, show_all),
                Err(err) => eprintln!("RPC error: {err}"),
            },
            Err(msg) => eprintln!("Syntax error: {msg}"),
        }
    }
    Ok(())
}

/// Asks irisd and prints the answer.
async fn ask(
    socket: &Path,
    request: &RpcRequest,
    show_all: bool,
) -> Result<RpcResponse, iris_rpc::RpcError> {
    let mut printer = RoutePrinter {
        show_all,
        ..RoutePrinter::default()
    };
    iris_rpc::send_unix_in_parts(socket, request, |part| printer.print(part)).await
}

/// Prints the parts of a long list of routes below each other.
#[derive(Default)]
struct RoutePrinter {
    show_all: bool,
    table: String,
    /// The widths of the first two columns, which grow with later parts if they have to
    widths: (usize, usize),
}

impl RoutePrinter {
    fn print(&mut self, part: BTreeMap<String, Vec<PrefixRoutes>>) {
        let tag = |r: &RouteEntry| {
            let flag = match (r.flags.filtered, r.flags.stale) {
                (true, _) => " [filtered]",
                (false, true) => " [stale]",
                (false, false) => "",
            };
            format!("[{} pref={}{flag}]", r.source, r.attrs.preference)
        };
        for (table, entries) in part {
            if self.table != table {
                println!("Table {table}:");
                self.table = table;
                self.widths = (0, 0);
            }
            if entries.is_empty() {
                println!("  (empty)");
                continue;
            }
            let (mut first, mut second) = self.widths;
            for pr in &entries {
                first = first.max(pr.prefix.to_string().len());
                let tags = pr.routes.iter().map(|r| tag(r).len());
                second = tags.fold(second, usize::max);
            }
            self.widths = (first, second);
            for pr in entries {
                for (idx, r) in pr.routes.iter().enumerate() {
                    let best = if idx == 0 && r.is_valid() { "*" } else { " " };
                    let prefix = match idx {
                        0 => pr.prefix.to_string(),
                        _ => String::new(),
                    };
                    println!(
                        "  {prefix:<first$} {best} {:<second$} {}",
                        tag(r),
                        r.attrs.dest
                    );
                    if self.show_all {
                        print_route_details(r);
                    }
                }
            }
        }
    }
}

fn parse_repl_request(parts: &[&str]) -> Result<(RpcRequest, bool), String> {
    let mut show_all = false;
    let mut filtered: Vec<&str> = parts.to_vec();
    if filtered.len() >= 3
        && filtered[0] == "show"
        && filtered[1] == "route"
        && let Some(pos) = filtered.iter().position(|&w| w == "all")
    {
        show_all = true;
        filtered.remove(pos);
    }

    let req = match filtered.as_slice() {
        ["status"] => RpcRequest::Status,
        ["shutdown"] => RpcRequest::Shutdown,
        ["configure", rest @ ..] => {
            let (path, check, time) = match rest {
                [] => (None, false, None),
                ["check"] => (None, true, None),
                ["check", path] => (Some(*path), true, None),
                ["confirm-within", time] => (None, false, Some(parse_time(time)?)),
                ["confirm-within", time, path] => (Some(*path), false, Some(parse_time(time)?)),
                [path] => (Some(*path), false, None),
                _ => return Err("configure [check | confirm-within <time>] [path]".to_string()),
            };
            configure(path.map(str::to_string), check, time).map_err(|e| e.to_string())?
        }
        ["confirm"] => RpcRequest::Confirm,
        ["rollback"] => RpcRequest::Rollback,
        ["graceful-restart"] => RpcRequest::GracefulRestart,
        ["reload", name] => RpcRequest::ReloadProtocol {
            name: (*name).to_string(),
        },
        ["enable", name] => RpcRequest::EnableProtocol {
            name: (*name).to_string(),
        },
        ["disable", name] => RpcRequest::DisableProtocol {
            name: (*name).to_string(),
        },
        ["restart", name] => RpcRequest::RestartProtocol {
            name: (*name).to_string(),
        },
        ["resolve", ip] => RpcRequest::ResolveNexthop {
            table: None,
            ip: ip.parse().map_err(|_| format!("invalid IP '{ip}'"))?,
        },
        ["resolve", ip, table] => RpcRequest::ResolveNexthop {
            table: Some((*table).to_string()),
            ip: ip.parse().map_err(|_| format!("invalid IP '{ip}'"))?,
        },
        ["show", "protocols"] => RpcRequest::ShowProtocols { name: None },
        ["show", "protocols", name] => RpcRequest::ShowProtocols {
            name: Some((*name).to_string()),
        },
        ["show", "tables"] => RpcRequest::ShowTables,
        ["show", "interfaces"] => RpcRequest::ShowInterfaces,
        ["show", "bfd"] | ["show", "bfd", "sessions"] => RpcRequest::ShowBfdSessions,
        ["show", "damping"] => RpcRequest::ShowDamping,
        ["show", "mpls"] => RpcRequest::ShowMpls,
        ["show", "srv6"] => RpcRequest::ShowSrv6,
        ["show", "yang"] => RpcRequest::ShowYang {
            table: None,
            without_routes: false,
        },
        ["show", "link-state"] => RpcRequest::ShowLinkState,
        ["show", "flowspec"] => RpcRequest::ShowFlowspec,
        ["show", "sr-policy"] => RpcRequest::ShowPolicies,
        ["show", "details", protocol] => RpcRequest::ShowDetails {
            protocol: (*protocol).into(),
        },
        ["show", "bgp"] => RpcRequest::ShowOverlay { family: None },
        ["show", "bgp", family] => RpcRequest::ShowOverlay {
            family: Some(parse_family(family)?),
        },
        ["show", "memory"] => RpcRequest::ShowMemory,
        ["show", "config"] => RpcRequest::ShowConfig,
        ["show", "aspa"] => RpcRequest::ShowAspa,
        ["show", "roa"] => RpcRequest::ShowRoa,
        ["show", "roa", "check", pfx, asn] => RpcRequest::CheckRoa {
            prefix: NetAddr::from_str(pfx).map_err(|_| format!("invalid prefix '{pfx}'"))?,
            asn: asn.parse().map_err(|_| format!("invalid ASN '{asn}'"))?,
        },
        ["show", "route"] => RpcRequest::ShowRoutes {
            table: None,
            prefix: None,
            in_subnet: None,
        },
        ["show", "route", "for", ip] => RpcRequest::LookupRoute {
            table: None,
            ip: ip.parse().map_err(|_| format!("invalid IP '{ip}'"))?,
        },
        ["show", "route", "for", ip, table] => RpcRequest::LookupRoute {
            table: Some((*table).to_string()),
            ip: ip.parse().map_err(|_| format!("invalid IP '{ip}'"))?,
        },
        ["show", "route", "in", pfx] => RpcRequest::ShowRoutes {
            table: None,
            prefix: None,
            in_subnet: Some(NetAddr::from_str(pfx).map_err(|_| format!("invalid prefix '{pfx}'"))?),
        },
        ["show", "route", "in", pfx, table] => RpcRequest::ShowRoutes {
            table: Some((*table).to_string()),
            prefix: None,
            in_subnet: Some(NetAddr::from_str(pfx).map_err(|_| format!("invalid prefix '{pfx}'"))?),
        },
        ["show", "route", arg] => {
            if arg.contains('/') {
                RpcRequest::ShowRoutes {
                    table: None,
                    prefix: Some(
                        NetAddr::from_str(arg).map_err(|_| format!("invalid prefix '{arg}'"))?,
                    ),
                    in_subnet: None,
                }
            } else {
                RpcRequest::ShowRoutes {
                    table: Some((*arg).to_string()),
                    prefix: None,
                    in_subnet: None,
                }
            }
        }
        ["show", "route", arg, table] if arg.contains('/') => RpcRequest::ShowRoutes {
            table: Some((*table).to_string()),
            prefix: Some(NetAddr::from_str(arg).map_err(|_| format!("invalid prefix '{arg}'"))?),
            in_subnet: None,
        },
        _ => return Err("unrecognized command (type 'help')".to_string()),
    };
    Ok((req, show_all))
}

fn format_elapsed(since: SystemTime) -> String {
    let secs = since.elapsed().unwrap_or_default().as_secs();
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h >= 24 {
        format!("{}d{:02}h{:02}m", h / 24, h % 24, m)
    } else {
        format!("{h:02}:{m:02}:{s:02}")
    }
}

fn print_route_details(r: &RouteEntry) {
    let mut flags = Vec::new();
    if r.flags.filtered {
        flags.push("filtered");
    }
    if r.flags.stale {
        flags.push("stale");
    }
    if !flags.is_empty() {
        println!("    Flags: {}", flags.join(", "));
    }
    if let Some(from) = r.attrs.from {
        println!("    From: {from}");
    }
    if let Some(m) = r.attrs.igp_metric {
        println!("    IGP metric: {m}");
    }
    for (k, v) in r.attrs.ext_attrs.iter() {
        match (k, v) {
            (ExtAttrKey::BgpOrigin, ExtAttrValue::U32(o)) => {
                let s = match o {
                    0 => "IGP",
                    1 => "EGP",
                    _ => "Incomplete",
                };
                println!("    BGP.origin: {s}");
            }
            (ExtAttrKey::BgpAsPath, ExtAttrValue::AsPath(segs)) => {
                let parts: Vec<String> = segs
                    .iter()
                    .map(|s| {
                        let asns: Vec<_> = s.asns().iter().map(ToString::to_string).collect();
                        let asns = asns.join(" ");
                        match s {
                            AsPathSegment::AsSequence(_) => asns,
                            AsPathSegment::AsSet(_) => format!("{{{asns}}}"),
                            AsPathSegment::ConfedSequence(_) => format!("({asns})"),
                            AsPathSegment::ConfedSet(_) => format!("[{asns}]"),
                        }
                    })
                    .collect();
                println!("    BGP.as_path: {}", parts.join(" "));
            }
            (ExtAttrKey::BgpNextHop, ExtAttrValue::Ip(ip)) => {
                println!("    BGP.next_hop: {ip}");
            }
            (ExtAttrKey::BgpLocalPref, ExtAttrValue::U32(lp)) => {
                println!("    BGP.local_pref: {lp}");
            }
            (ExtAttrKey::BgpMed, ExtAttrValue::U32(med)) => {
                println!("    BGP.med: {med}");
            }
            (ExtAttrKey::BgpAtomicAggregate, ExtAttrValue::Bool(true)) => {
                println!("    BGP.atomic_aggr:");
            }
            (ExtAttrKey::BgpAggregator, ExtAttrValue::Aggregator(asn, ip)) => {
                println!("    BGP.aggregator: {ip} AS{asn}");
            }
            (ExtAttrKey::BgpCommunity, ExtAttrValue::Communities(comms)) => {
                let parts: Vec<String> = comms.iter().map(|(a, b)| format!("({a},{b})")).collect();
                println!("    BGP.community: {}", parts.join(" "));
            }
            (ExtAttrKey::BgpExtCommunity, ExtAttrValue::ExtCommunities(comms)) => {
                let parts: Vec<String> = comms.iter().map(|c| format_ext_community(*c)).collect();
                println!("    BGP.ext_community: {}", parts.join(" "));
            }
            (ExtAttrKey::BgpIpv6ExtCommunity, ExtAttrValue::Ipv6ExtCommunities(all)) => {
                let parts: Vec<String> = all.iter().map(ToString::to_string).collect();
                println!("    BGP.ext_community: {}", parts.join(" "));
            }
            (ExtAttrKey::BgpLargeCommunity, ExtAttrValue::LargeCommunities(comms)) => {
                let parts: Vec<String> = comms
                    .iter()
                    .map(|(a, b, c)| format!("({a},{b},{c})"))
                    .collect();
                println!("    BGP.large_community: {}", parts.join(" "));
            }
            (ExtAttrKey::BgpOriginatorId, ExtAttrValue::Ipv4(id)) => {
                println!("    BGP.originator_id: {id}");
            }
            (ExtAttrKey::BgpClusterList, ExtAttrValue::Ipv4List(cl)) => {
                let parts: Vec<String> = cl.iter().map(ToString::to_string).collect();
                println!("    BGP.cluster_list: {}", parts.join(" "));
            }
            (ExtAttrKey::BgpAigp, ExtAttrValue::U64(metric)) => {
                println!("    BGP.aigp: {metric}");
            }
            (ExtAttrKey::BgpLabel, ExtAttrValue::U32(label)) => {
                println!("    BGP.label: {label}");
            }
            (ExtAttrKey::BgpsecValid, ExtAttrValue::Bool(valid)) => {
                println!(
                    "    BGP.signatures: {}",
                    if *valid { "valid" } else { "invalid" }
                );
            }
            (ExtAttrKey::BgpOtc, ExtAttrValue::U32(asn)) => {
                println!("    BGP.otc: {asn}");
            }
            (ExtAttrKey::OspfRouteType, ExtAttrValue::U32(rt)) => {
                let name = match rt {
                    1 => "I (Intra-Area)",
                    2 => "IA (Inter-Area)",
                    3 => "E1 (External Type-1)",
                    4 => "E2 (External Type-2)",
                    _ => "Unknown",
                };
                println!("    OSPF.type: {name}");
            }
            (ExtAttrKey::OspfMetric1, ExtAttrValue::U32(m)) => {
                println!("    OSPF.metric1: {m}");
            }
            (ExtAttrKey::OspfMetric2, ExtAttrValue::U32(m)) => {
                println!("    OSPF.metric2: {m}");
            }
            (ExtAttrKey::OspfTag, ExtAttrValue::U32(t)) => {
                println!("    OSPF.tag: 0x{t:08x}");
            }
            (ExtAttrKey::RipMetric, ExtAttrValue::U32(m)) => println!("    RIP.metric: {m}"),
            (ExtAttrKey::RipTag, ExtAttrValue::U32(t)) => println!("    RIP.tag: {t}"),
            (ExtAttrKey::IsisMetric, ExtAttrValue::U32(m)) => println!("    ISIS.metric: {m}"),
            (ExtAttrKey::IsisLevel, ExtAttrValue::U32(l)) => println!("    ISIS.level: {l}"),
            (ExtAttrKey::IsisTag, ExtAttrValue::U32(t)) => println!("    ISIS.tag: {t}"),
            _ => {}
        }
    }
}

/// Lays rows out in columns as wide as their longest cell.
fn format_rows(header: &[String], rows: &[Vec<String>]) -> String {
    let mut widths = vec![0; header.len()];
    let all = || std::iter::once(header).chain(rows.iter().map(Vec::as_slice));
    for row in all() {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let mut out = String::new();
    for row in all() {
        let mut line = String::new();
        for (cell, width) in row.iter().zip(&widths) {
            line.push_str(&format!("{cell:<width$}  "));
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

fn print_rows(header: &[String], rows: &[Vec<String>]) {
    print!("{}", format_rows(header, rows));
}

fn print_table<const N: usize>(header: [&str; N], rows: impl Iterator<Item = [String; N]>) {
    print_rows(
        &header.map(str::to_string),
        &rows.map(Vec::from).collect::<Vec<_>>(),
    );
}

fn print_response(resp: RpcResponse, show_all: bool) {
    match resp {
        RpcResponse::Status(s) => {
            println!("Iris {}", s.version);
            println!("Router ID: {}", s.router_id);
            println!("Uptime:    {}", format_elapsed(s.started_at));
            if let Some(secs) = s.confirm_within {
                println!(
                    "The configuration will be taken back in {secs} s without `irisctl confirm`"
                );
            }
        }
        RpcResponse::Protocols(protos) => print_table(
            ["Name", "Proto", "Table", "State", "Since", "Info"],
            protos.into_iter().map(|p| {
                [
                    p.name,
                    p.class.to_string(),
                    if p.table.is_empty() {
                        "-".into()
                    } else {
                        p.table
                    },
                    p.state.to_string(),
                    format_elapsed(p.since),
                    p.info,
                ]
            }),
        ),
        RpcResponse::Tables(tables) => print_table(
            [
                "Table",
                "Family",
                "Prefixes",
                "Routes",
                "Channels",
                "SharedAttrs",
                "HostCache",
            ],
            tables.into_iter().map(|t| {
                [
                    t.name,
                    t.family.to_string(),
                    t.prefix_count.to_string(),
                    t.route_count.to_string(),
                    t.channel_count.to_string(),
                    t.interned_attrs.to_string(),
                    t.hostcache_entries.to_string(),
                ]
            }),
        ),
        RpcResponse::Interfaces(ifaces) => print_table(
            ["Interface", "State", "MTU", "VRF", "Addresses"],
            ifaces.into_iter().map(|iface| {
                let addrs: Vec<String> = iface.addrs.iter().map(ToString::to_string).collect();
                [
                    iface.name,
                    if iface.up { "UP" } else { "DOWN" }.to_string(),
                    iface.mtu.to_string(),
                    iface.vrf.unwrap_or_default(),
                    if addrs.is_empty() {
                        "(none)".to_string()
                    } else {
                        addrs.join(", ")
                    },
                ]
            }),
        ),
        RpcResponse::BfdSessions(sessions) => print_table(
            [
                "Peer",
                "VRF",
                "State",
                "LocalDisc",
                "RemoteDisc",
                "Tx/Rx(ms)",
                "Mult",
                "Mode",
            ],
            sessions.into_iter().map(|s| {
                [
                    s.peer.to_string(),
                    s.vrf.unwrap_or_default(),
                    s.state.to_string(),
                    s.local_disc.to_string(),
                    s.remote_disc.to_string(),
                    format!("{}/{}", s.min_tx_ms, s.min_rx_ms),
                    s.multiplier.to_string(),
                    if s.dynamic { "dynamic" } else { "static" }.to_string(),
                ]
            }),
        ),
        RpcResponse::Damping(routes) => print_table(
            [
                "Protocol", "Prefix", "Path ID", "Penalty", "Flaps", "State", "Reuse in",
            ],
            routes.into_iter().map(|r| {
                [
                    r.protocol,
                    r.prefix.to_string(),
                    r.path_id.to_string(),
                    r.penalty.to_string(),
                    r.flaps.to_string(),
                    r.state.to_string(),
                    r.reuse_in_secs
                        .map_or_else(|| "-".into(), |s| format!("{}m{:02}s", s / 60, s % 60)),
                ]
            }),
        ),
        RpcResponse::Mpls(labels) => print_table(
            ["Label", "Protocol", "For", "Action"],
            labels.into_iter().map(|l| {
                let action = match l.hops.as_deref() {
                    None => "none yet".to_string(),
                    Some([]) => "local".to_string(),
                    Some(hops) => RouteDest::Unicast(hops.to_vec().into()).to_string(),
                };
                [l.label.to_string(), l.protocol, l.purpose, action]
            }),
        ),
        RpcResponse::LinkState(entries) => print_table(
            ["Protocol", "Object", "Attributes"],
            entries
                .into_iter()
                .map(|e| [e.protocol, e.object, e.attributes]),
        ),
        RpcResponse::Overlay(entries) => print_table(
            [
                "Family", "Route", "Next hop", "Label", "Targets", "Protocol", "State",
            ],
            entries.into_iter().map(|e| {
                [
                    e.family.name().into(),
                    e.route,
                    e.next_hop.map_or("this router".into(), |ip| ip.to_string()),
                    iris_types::label_stack(&e.labels),
                    e.targets.join(" "),
                    e.protocol,
                    if e.is_best { "best" } else { "" }.into(),
                ]
            }),
        ),
        RpcResponse::Details(sections) => {
            for (i, section) in sections.iter().enumerate() {
                if i > 0 {
                    println!();
                }
                println!("{}:", section.title);
                print_rows(&section.header, &section.rows);
            }
        }
        RpcResponse::Policies(entries) => print_table(
            [
                "Policy",
                "Path",
                "Preference",
                "Segments",
                "Binding",
                "State",
            ],
            entries.into_iter().map(|e| {
                let from = match e.id.origin {
                    PolicyOrigin::Config => "config".to_string(),
                    PolicyOrigin::Pcep => format!("PCEP {}", e.id.originator.1),
                    PolicyOrigin::Bgp => format!("BGP {}", e.id.originator.1),
                };
                let name = e.candidate.name.unwrap_or(e.id.discriminator.to_string());
                let lists = e.candidate.lists.iter().map(|list| {
                    let segments = match &list.segments {
                        Segments::Labels(all) => iris_types::label_stack(all),
                        Segments::Sids(all) => {
                            let all = all.iter().map(|s| s.address.to_string());
                            all.collect::<Vec<_>>().join(",")
                        }
                    };
                    match e.candidate.lists.len() {
                        1 => segments,
                        _ => format!("{segments} weight {}", list.weight),
                    }
                });
                let state = match (e.is_active, e.is_valid) {
                    (true, true) => "active",
                    (true, false) => "drops",
                    (false, true) => "",
                    (false, false) => "invalid",
                };
                [
                    e.key.to_string(),
                    format!("{name} ({from})"),
                    e.candidate.preference.to_string(),
                    lists.collect::<Vec<_>>().join(" | "),
                    e.binding.map_or(String::new(), |b| b.to_string()),
                    state.into(),
                ]
            }),
        ),
        RpcResponse::Flowspec(entries) => print_table(
            ["Protocol", "Packets", "Actions", "State"],
            entries.into_iter().map(|e| {
                let state = match (e.is_feasible, e.is_best) {
                    (false, _) => "invalid",
                    (true, true) => "best",
                    (true, false) => "",
                };
                [e.protocol, e.rule, e.actions, state.to_string()]
            }),
        ),
        RpcResponse::Yang(state) => println!("{state:#}"),
        RpcResponse::Config(config) => println!("{}", config.text.trim_end()),
        RpcResponse::Srv6(sids) => print_table(
            ["Segment", "Action"],
            sids.into_iter()
                .map(|s| [s.address.to_string(), s.action.to_string()]),
        ),
        RpcResponse::Memory(m) => {
            println!("Iris daemon summary:");
            println!("  Routing tables:    {}", m.tables);
            println!("  Protocols:         {}", m.protocols);
            println!("  Total prefixes:    {}", m.prefixes);
            println!("  Total routes:      {}", m.routes);
            println!("  Interned attrs:    {}", m.interned_attrs);
            println!("  HostCache entries: {}", m.hostcache_entries);
            println!("  ROA VRP records:   {}", m.roa_records);
            println!("  BFD sessions:      {}", m.bfd_sessions);
        }
        // Printed by `RoutePrinter` as they come in
        RpcResponse::Routes(_) | RpcResponse::RoutesEnd => {}
        RpcResponse::LpmHit { table, route } => match route {
            Some(r) => {
                println!(
                    "Table {table}: {} [{} pref={}] {}",
                    r.prefix, r.source, r.attrs.preference, r.attrs.dest
                );
                if show_all {
                    print_route_details(&r);
                }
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
        RpcResponse::Roa(roas) => print_table(
            ["Prefix", "MaxLen", "OriginASN"],
            roas.into_iter().map(|r| {
                [
                    r.prefix.to_string(),
                    r.max_len.to_string(),
                    format!("AS{}", r.asn),
                ]
            }),
        ),
        RpcResponse::Aspa(records) => print_table(
            ["Customer", "Providers"],
            records.into_iter().map(|r| {
                let providers: Vec<_> = r.providers.iter().map(|p| format!("AS{p}")).collect();
                let providers = match r.providers.first() {
                    Some(0) => "none".to_string(),
                    _ => providers.join(" "),
                };
                [format!("AS{}", r.customer), providers]
            }),
        ),
        RpcResponse::RoaCheck {
            prefix,
            asn,
            status,
        } => {
            println!("ROA check {prefix} AS{asn}: {status}");
        }
        RpcResponse::Ack { message } => {
            println!("{message}");
        }
        RpcResponse::Error { message } => {
            eprintln!("Error: {message}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_columns_fit_their_longest_cell() {
        let rows = [
            ["a-rather-long-protocol-name", "bgp", "up"],
            ["k4", "kernel", ""],
        ]
        .map(|row| row.map(str::to_string).to_vec());
        assert_eq!(
            format_rows(&["Name", "Proto", "Info"].map(str::to_string), &rows),
            "Name                         Proto   Info\n\
             a-rather-long-protocol-name  bgp     up\n\
             k4                           kernel\n"
        );
    }

    #[test]
    fn repl_parses_route_prefix_all_and_lifecycle_commands() {
        let (req, all) = parse_repl_request(&["show", "route", "10.0.0.0/8", "all"]).unwrap();
        assert!(all);
        assert!(matches!(
            req,
            RpcRequest::ShowRoutes {
                table: None,
                prefix: Some(_),
                in_subnet: None,
            }
        ));

        let (req, _) = parse_repl_request(&["disable", "bgp_upstream"]).unwrap();
        assert!(matches!(req, RpcRequest::DisableProtocol { name } if name == "bgp_upstream"));

        let (req, _) = parse_repl_request(&["enable", "bgp_upstream"]).unwrap();
        assert!(matches!(req, RpcRequest::EnableProtocol { name } if name == "bgp_upstream"));

        let (req, _) = parse_repl_request(&["restart", "ospf4"]).unwrap();
        assert!(matches!(req, RpcRequest::RestartProtocol { name } if name == "ospf4"));

        let (req, _) = parse_repl_request(&["show", "interfaces"]).unwrap();
        assert!(matches!(req, RpcRequest::ShowInterfaces));

        let (req, _) = parse_repl_request(&["show", "bfd", "sessions"]).unwrap();
        assert!(matches!(req, RpcRequest::ShowBfdSessions));

        let (req, _) = parse_repl_request(&["show", "memory"]).unwrap();
        assert!(matches!(req, RpcRequest::ShowMemory));

        let (req, _) = parse_repl_request(&["show", "protocols", "bgp1"]).unwrap();
        assert!(matches!(req, RpcRequest::ShowProtocols { name: Some(n) } if n == "bgp1"));

        let (req, _) =
            parse_repl_request(&["show", "roa", "check", "203.0.113.0/24", "65001"]).unwrap();
        assert!(matches!(req, RpcRequest::CheckRoa { asn: 65001, .. }));
    }
}
