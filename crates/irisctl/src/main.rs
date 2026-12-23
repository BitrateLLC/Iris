//! `irisctl` - Command-line & interactive REPL control client for `irisd` (analogous to `birdc`).

use std::io::{self, BufRead, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::SystemTime;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use iris_rpc::{RpcRequest, RpcResponse};
use iris_types::{
    AsPathSegment, ExtAttrKey, ExtAttrValue, NetAddr, RouteEntry, format_ext_community,
};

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
    /// Inspect routing tables, protocols, interfaces, routes, or RPKI ROAs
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
    /// Enable an administratively disabled protocol (like `birdc enable <proto>`)
    Enable {
        /// Protocol instance name
        name: String,
    },
    /// Disable a running protocol (like `birdc disable <proto>`)
    Disable {
        /// Protocol instance name
        name: String,
    },
    /// Restart a protocol instance (like `birdc restart <proto>`)
    Restart {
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
        /// Show all subnets contained inside supernet (like `birdc show route in <prefix>`)
        #[arg(long = "in")]
        in_subnet: Option<String>,
        /// Longest Prefix Match lookup for an IP (like `birdc show route for <ip>`)
        #[arg(long = "for")]
        for_ip: Option<IpAddr>,
        /// Show full BIRD-style extended route attributes (AS_PATH, communities, OSPF metrics, etc.)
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

    let (req, show_all) = command_to_request(command)?;
    let resp = iris_rpc::send_unix(&cli.socket, &req)
        .await
        .with_context(|| format!("failed communicating with {}", cli.socket.display()))?;

    if let RpcResponse::Error { message } = resp {
        bail!("{message}");
    }
    print_response(resp, show_all);
    Ok(())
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
                Some(s) => Some(
                    NetAddr::from_str(&s).with_context(|| format!("invalid prefix '{s}'"))?,
                ),
                None => None,
            };
            let parsed_in = match in_subnet {
                Some(s) => Some(
                    NetAddr::from_str(&s).with_context(|| format!("invalid supernet '{s}'"))?,
                ),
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
        Command::Configure { config } => (RpcRequest::Configure { path: config }, false),
        Command::Shutdown => (RpcRequest::Shutdown, false),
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
                println!("  show memory                         Show RIB/ROA/HostCache statistics");
                println!("  show roa [check <prefix> <asn>]     List VRPs or run RFC 6811 roa_check");
                println!("  show route [table|prefix] [all]     Show routes (add 'all' for full attrs)");
                println!("  show route for <ip> [table] [all]   Longest Prefix Match lookup");
                println!("  show route in <prefix> [table] [all] Subnet range lookup");
                println!("  resolve <ip> [table]                Recursive HostCache resolution");
                println!("  reload <proto>                      Soft-reload protocol");
                println!("  enable <proto>                      Enable protocol instance");
                println!("  disable <proto>                     Disable protocol instance");
                println!("  restart <proto>                     Restart protocol instance");
                println!("  configure [path]                    Hot-reconfigure daemon");
                println!("  shutdown                            Shut down irisd");
                println!("  quit / exit                         Exit console");
                continue;
            }
            _ => {}
        }

        match parse_repl_request(&parts) {
            Ok((req, show_all)) => match iris_rpc::send_unix(socket, &req).await {
                Ok(resp) => print_response(resp, show_all),
                Err(err) => eprintln!("RPC error: {err}"),
            },
            Err(msg) => eprintln!("Syntax error: {msg}"),
        }
    }
    Ok(())
}

fn parse_repl_request(parts: &[&str]) -> Result<(RpcRequest, bool), String> {
    let mut show_all = false;
    let mut filtered: Vec<&str> = parts.to_vec();
    if filtered.len() >= 3 && filtered[0] == "show" && filtered[1] == "route"
        && let Some(pos) = filtered.iter().position(|&w| w == "all") {
            show_all = true;
            filtered.remove(pos);
        }

    let req = match filtered.as_slice() {
        ["status"] => RpcRequest::Status,
        ["shutdown"] => RpcRequest::Shutdown,
        ["configure"] => RpcRequest::Configure { path: None },
        ["configure", path] => RpcRequest::Configure {
            path: Some((*path).to_string()),
        },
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
        ["show", "memory"] => RpcRequest::ShowMemory,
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
            in_subnet: Some(
                NetAddr::from_str(pfx).map_err(|_| format!("invalid prefix '{pfx}'"))?,
            ),
        },
        ["show", "route", "in", pfx, table] => RpcRequest::ShowRoutes {
            table: Some((*table).to_string()),
            prefix: None,
            in_subnet: Some(
                NetAddr::from_str(pfx).map_err(|_| format!("invalid prefix '{pfx}'"))?,
            ),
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
    for (k, v) in &r.attrs.ext_attrs {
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
                    .map(|s| match s {
                        AsPathSegment::AsSequence(v) => v
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(" "),
                        AsPathSegment::AsSet(v) => format!(
                            "{{{}}}",
                            v.iter()
                                .map(ToString::to_string)
                                .collect::<Vec<_>>()
                                .join(" ")
                        ),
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
            _ => {}
        }
    }
}

/// Lays rows out in columns as wide as their longest cell.
fn format_table<const N: usize>(header: [&str; N], rows: &[[String; N]]) -> String {
    let header = header.map(str::to_string);
    let mut widths = [0; N];
    for row in std::iter::once(&header).chain(rows) {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let mut out = String::new();
    for row in std::iter::once(&header).chain(rows) {
        let mut line = String::new();
        for (cell, width) in row.iter().zip(widths) {
            line.push_str(&format!("{cell:<width$}  "));
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

fn print_table<const N: usize>(header: [&str; N], rows: impl Iterator<Item = [String; N]>) {
    print!("{}", format_table(header, &rows.collect::<Vec<_>>()));
}

fn print_response(resp: RpcResponse, show_all: bool) {
    match resp {
        RpcResponse::Status(s) => {
            println!("Iris {}", s.version);
            println!("Router ID: {}", s.router_id);
            println!("Uptime:    {}", format_elapsed(s.started_at));
        }
        RpcResponse::Protocols(protos) => print_table(
            ["Name", "Proto", "Table", "State", "Since", "Info"],
            protos.into_iter().map(|p| {
                [
                    p.name,
                    p.class.to_string(),
                    p.table,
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
            ["Interface", "State", "MTU", "Addresses"],
            ifaces.into_iter().map(|iface| {
                let addrs: Vec<String> = iface.addrs.iter().map(ToString::to_string).collect();
                [
                    iface.name,
                    if iface.up { "UP" } else { "DOWN" }.to_string(),
                    iface.mtu.to_string(),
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
        RpcResponse::Routes(by_table) => {
            for (table_name, entries) in by_table {
                println!("Table {table_name}:");
                if entries.is_empty() {
                    println!("  (empty)");
                    continue;
                }
                let tag = |r: &RouteEntry| {
                    let flag = match (r.flags.filtered, r.flags.stale) {
                        (true, _) => " [filtered]",
                        (false, true) => " [stale]",
                        (false, false) => "",
                    };
                    format!("[{} pref={}{flag}]", r.source, r.attrs.preference)
                };
                let pfx_width = entries.iter().map(|pr| pr.prefix.to_string().len()).max();
                let pfx_width = pfx_width.unwrap_or(0);
                let tag_width = entries.iter().flat_map(|pr| &pr.routes);
                let tag_width = tag_width.map(|r| tag(r).len()).max().unwrap_or(0);
                for pr in entries {
                    for (idx, r) in pr.routes.iter().enumerate() {
                        let best_mark = if idx == 0 && r.is_valid() { "*" } else { " " };
                        let pfx_col = if idx == 0 {
                            pr.prefix.to_string()
                        } else {
                            String::new()
                        };
                        println!(
                            "  {pfx_col:<pfx_width$} {best_mark} {:<tag_width$} {}",
                            tag(r),
                            r.attrs.dest
                        );
                        if show_all {
                            print_route_details(r);
                        }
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
        .map(|row| row.map(str::to_string));
        assert_eq!(
            format_table(["Name", "Proto", "Info"], &rows),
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

        let (req, _) = parse_repl_request(&["show", "roa", "check", "203.0.113.0/24", "65001"]).unwrap();
        assert!(matches!(req, RpcRequest::CheckRoa { asn: 65001, .. }));
    }
}
