//! Writes an [`IrisConfig`] in the native format. Options at their default are left out.

use std::fmt::{Display, Write};
use std::net::SocketAddr;

use iris_rib::{ChannelLimit, LimitAction};
use iris_sys::{KRT_DEFAULT_METRIC, RT_TABLE_MAIN};
use iris_types::{AddrFamily, BgpRole, DampingConfig, GracefulRestart, OrfConfig};

use crate::*;

pub(crate) fn emit(cfg: &IrisConfig) -> String {
    let mut w = Writer::default();
    w.line(format!("router-id {}", cfg.router_id));
    if cfg.control_socket != "/run/iris/iris.ctl" {
        w.line(format!("control-socket {}", quote(&cfg.control_socket)));
    }
    let tables: Vec<_> = cfg
        .tables
        .iter()
        .filter(|t| !["master4", "master6"].contains(&t.name.as_str()))
        .collect();
    if !tables.is_empty() {
        w.out.push('\n');
    }
    for t in tables {
        w.line(format!("table {} {}", t.name, t.family));
    }
    for f in &cfg.functions {
        w.out.push('\n');
        w.out.push_str(f.trim());
        w.out.push('\n');
    }
    for (name, f) in &cfg.filters {
        if !is_builtin(name) && !is_inline(name) {
            w.out.push('\n');
            w.script(&format!("filter {name}"), &f.script);
        }
    }
    for p in &cfg.protocols {
        w.out.push('\n');
        protocol(&mut w, cfg, p);
    }
    w.out
}

fn is_builtin(name: &str) -> bool {
    name == ACCEPT_ALL_FILTER || name == REJECT_ALL_FILTER
}

/// Filters written in place get a name with a space, which no named filter can have.
fn is_inline(name: &str) -> bool {
    name.contains(' ')
}

fn quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Quotes a name only if it has characters that end a word.
fn word(s: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "_-.:*?@+".contains(c);
    if !s.is_empty() && s.chars().all(plain) && s != "interface" {
        s.to_string()
    } else {
        quote(s)
    }
}

fn endpoint(addr: &SocketAddr) -> String {
    match addr {
        SocketAddr::V6(v6) if v6.scope_id() != 0 => {
            format!("{}%{} port {}", v6.ip(), v6.scope_id(), v6.port())
        }
        _ => format!("{} port {}", addr.ip(), addr.port()),
    }
}

#[derive(Default)]
struct Writer {
    out: String,
    depth: usize,
}

impl Writer {
    fn indent(&mut self) {
        self.out.push_str(&"    ".repeat(self.depth));
    }

    fn line(&mut self, statement: impl Display) {
        self.indent();
        let _ = writeln!(self.out, "{statement};");
    }

    /// Writes `key value;` unless `value` is the default.
    fn opt<T: Display + PartialEq>(&mut self, key: &str, value: T, default: T) {
        if value != default {
            self.line(format!("{key} {value}"));
        }
    }

    fn some<T: Display>(&mut self, key: &str, value: Option<T>) {
        if let Some(value) = value {
            self.line(format!("{key} {value}"));
        }
    }

    fn flag(&mut self, key: &str, value: bool) {
        if value {
            self.line(key);
        }
    }

    fn block(&mut self, header: &str, body: impl FnOnce(&mut Self)) {
        self.indent();
        let _ = writeln!(self.out, "{header} {{");
        let start = self.out.len();
        self.depth += 1;
        body(self);
        self.depth -= 1;
        if self.out.len() == start {
            // Nothing inside: `header;` means the same.
            self.out.truncate(start - " {\n".len());
            self.out.push_str(";\n");
            return;
        }
        self.indent();
        self.out.push_str("}\n");
    }

    /// Writes filter language, moved to the current indentation.
    fn script(&mut self, header: &str, script: &str) {
        self.indent();
        let _ = writeln!(self.out, "{header} {{");
        let script = script.trim();
        let indent_of = |l: &str| l.len() - l.trim_start().len();
        // The first line has already lost its indentation.
        let common = script
            .lines()
            .skip(1)
            .filter(|l| !l.trim().is_empty())
            .map(indent_of)
            .min()
            .unwrap_or(0);
        self.depth += 1;
        for (i, line) in script.lines().enumerate() {
            let cut = if i == 0 {
                0
            } else {
                common.min(indent_of(line))
            };
            let line = line[cut..].trim_end();
            if !line.is_empty() {
                self.indent();
                self.out.push_str(line);
            }
            self.out.push('\n');
        }
        self.depth -= 1;
        self.indent();
        self.out.push_str("}\n");
    }

    fn policy(&mut self, cfg: &IrisConfig, key: &str, filter: &Option<String>) {
        let Some(name) = filter else { return };
        if is_builtin(name) {
            return self.line(format!("{key} {name}"));
        }
        match cfg.filters.get(name) {
            Some(f) if is_inline(name) => match where_condition(&f.script) {
                Some(condition) => self.line(format!("{key} where {condition}")),
                None => self.script(&format!("{key} filter"), &f.script),
            },
            _ => self.line(format!("{key} filter {name}")),
        }
    }

    fn channel(&mut self, cfg: &IrisConfig, table: &str, body: impl FnOnce(&mut Self)) {
        let family = cfg
            .tables
            .iter()
            .find(|t| t.name == table)
            .map_or(AddrFamily::Ipv4, |t| t.family);
        self.block(&family.to_string(), |w| {
            if table != "master4" && table != "master6" {
                w.line(format!("table {table}"));
            }
            body(w);
        });
    }

    fn import_limit(&mut self, limit: Option<ChannelLimit>) {
        if let Some(l) = limit {
            let action = match l.action {
                LimitAction::Block => "",
                LimitAction::Warn => " action warn",
            };
            self.line(format!("import-limit {}{action}", l.max_routes));
        }
    }
}

/// The condition of a script that came from a `where` clause.
fn where_condition(script: &str) -> Option<&str> {
    let condition = script
        .strip_prefix("if ")?
        .strip_suffix(" then accept;\nreject;")?;
    let simple = [" then ", ";", "#", "//", "/*"]
        .iter()
        .all(|s| !condition.contains(s));
    simple.then_some(condition)
}

fn protocol(w: &mut Writer, cfg: &IrisConfig, p: &ProtocolConfig) {
    let kind = match p {
        ProtocolConfig::Static(_) => "static",
        ProtocolConfig::Direct(_) => "direct",
        ProtocolConfig::Pipe(_) => "pipe",
        ProtocolConfig::Bgp(_) => "bgp",
        ProtocolConfig::Ospf(_) => "ospf",
        ProtocolConfig::Bfd(_) => "bfd",
        ProtocolConfig::Rpki(_) => "rpki",
        ProtocolConfig::Mrt(_) => "mrt",
        ProtocolConfig::Bmp(_) => "bmp",
        ProtocolConfig::Aggregator(_) => "aggregate",
        ProtocolConfig::Babel(_) => "babel",
        ProtocolConfig::Vrrp(_) => "vrrp",
        ProtocolConfig::Kernel(_) => "kernel",
    };
    let header = format!("{kind} {}", p.name());
    let start = w.out.len();
    w.block(&header, |w| {
        w.flag("disabled", p.is_disabled());
        match p {
            ProtocolConfig::Static(c) => static_routes(w, cfg, c),
            ProtocolConfig::Direct(c) => direct(w, cfg, c),
            ProtocolConfig::Pipe(c) => pipe(w, cfg, c),
            ProtocolConfig::Bgp(c) => bgp(w, cfg, c),
            ProtocolConfig::Ospf(c) => ospf(w, cfg, c),
            ProtocolConfig::Bfd(c) => bfd(w, c),
            ProtocolConfig::Rpki(c) => rpki(w, c),
            ProtocolConfig::Mrt(c) => mrt(w, c),
            ProtocolConfig::Bmp(c) => bmp(w, c),
            ProtocolConfig::Aggregator(c) => aggregate(w, cfg, c),
            ProtocolConfig::Babel(c) => babel(w, cfg, c),
            ProtocolConfig::Vrrp(c) => vrrp(w, c),
            ProtocolConfig::Kernel(c) => kernel(w, cfg, c),
        }
    });
    // A protocol always has its braces, even with nothing in them.
    if w.out[start..] == format!("{header};\n") {
        w.out.truncate(start);
        let _ = writeln!(w.out, "{header} {{\n}}");
    }
}

fn static_routes(w: &mut Writer, cfg: &IrisConfig, c: &StaticProtoConfig) {
    w.channel(cfg, &c.table, |w| {
        w.opt("preference", c.preference, 200);
        w.flag("keep-filtered", c.keep_filtered);
        w.import_limit(c.import_limit);
        w.policy(cfg, "import", &c.import_filter);
    });
    for r in &c.routes {
        let mut s = format!("route {}", r.prefix);
        if let Some(dest) = &r.dest {
            let _ = write!(s, " {dest}");
        }
        for nh in &r.nexthops {
            s.push_str(" via");
            if let Some(gateway) = nh.nexthop {
                let _ = write!(s, " {gateway}");
            }
            if let Some(interface) = &nh.interface {
                let _ = write!(s, " interface {}", word(interface));
            }
            if nh.weight != 1 {
                let _ = write!(s, " weight {}", nh.weight);
            }
            if nh.onlink {
                s.push_str(" onlink");
            }
        }
        if let Some(preference) = r.preference {
            let _ = write!(s, " preference {preference}");
        }
        w.line(s);
    }
}

fn direct(w: &mut Writer, cfg: &IrisConfig, c: &DirectProtoConfig) {
    let list = |names: &[String]| names.iter().map(|n| word(n)).collect::<Vec<_>>().join(" ");
    w.opt("scan-interval", c.scan_interval_secs, 10);
    w.opt("interfaces", list(&c.interfaces), String::new());
    w.opt("exclude-interfaces", list(&c.exclude), String::new());
    w.channel(cfg, &c.table, |w| {
        w.opt("preference", c.preference, 240);
        w.policy(cfg, "import", &c.import_filter);
    });
}

fn kernel(w: &mut Writer, cfg: &IrisConfig, c: &KernelProtoConfig) {
    w.opt("kernel-table", c.kernel_table, RT_TABLE_MAIN);
    w.opt("metric", c.metric, KRT_DEFAULT_METRIC);
    w.opt("scan-interval", c.scan_time_secs, 20);
    w.flag("learn", c.learn);
    w.flag("persist", c.persist);
    w.some("ecmp-limit", c.ecmp_limit);
    w.channel(cfg, &c.table, |w| {
        w.opt("preference", c.preference, 10);
        w.policy(cfg, "import", &c.import_filter);
        w.policy(cfg, "export", &c.export_filter);
    });
}

fn pipe(w: &mut Writer, cfg: &IrisConfig, c: &PipeProtoConfig) {
    w.line(format!("table {}", c.table));
    w.line(format!("peer-table {}", c.peer_table));
    w.flag("mode opaque", !c.transparent);
    w.policy(cfg, "import", &c.import_filter);
    w.policy(cfg, "export", &c.export_filter);
}

fn bgp(w: &mut Writer, cfg: &IrisConfig, c: &BgpProtoConfig) {
    let local = c.local_addr.map_or_else(String::new, |ip| format!("{ip} "));
    w.line(format!("local {local}as {}", c.local_as));
    if let Some(range) = &c.peer_range {
        let asn = if c.peer_as == 0 {
            String::new()
        } else {
            format!(" as {}", c.peer_as)
        };
        w.line(format!("neighbor range {range}{asn}"));
    } else {
        let port = if c.peer_port == 179 {
            String::new()
        } else {
            format!(" port {}", c.peer_port)
        };
        let interface = c
            .peer_interface
            .as_ref()
            .map_or_else(String::new, |name| format!("%{name}"));
        w.line(format!(
            "neighbor {}{interface}{port} as {}",
            c.peer_addr, c.peer_as
        ));
    }
    w.some("listen", c.listen_addr.as_ref().map(endpoint));
    w.flag("passive", c.passive && c.peer_range.is_none());
    w.opt("hold-time", c.hold_time, 90);
    w.some("multihop", c.multihop);
    w.flag("ttl-security", c.ttl_security);
    w.some(
        "role",
        c.local_role.map(|r| match r {
            BgpRole::Provider => "provider",
            BgpRole::RsServer => "rs-server",
            BgpRole::RsClient => "rs-client",
            BgpRole::Customer => "customer",
            BgpRole::Peer => "peer",
        }),
    );
    w.flag("rs-client", c.rs_client);
    w.flag("rr-client", c.rr_client);
    w.some("rr-cluster-id", c.rr_cluster_id);
    w.flag("enforce-first-as", c.enforce_first_as);
    w.opt("allow-local-as", c.allow_local_as, 0);
    match c.graceful_restart {
        GracefulRestart::Off => w.line("graceful-restart off"),
        GracefulRestart::Aware => w.line("graceful-restart aware"),
        GracefulRestart::On => {}
    }
    w.opt("graceful-restart-time", c.gr_time, 120);
    w.flag("graceful-notification", c.graceful_notification);
    w.flag("graceful-shutdown", c.graceful_shutdown);
    w.flag("honor-graceful-shutdown", c.graceful_shutdown_auto_lp);
    w.flag("honor-blackhole", c.honor_blackhole);
    w.flag("bfd", c.bfd);
    w.flag("rpki-reload", c.rpki_reload);
    w.flag("send-validation-state", c.send_validation_state);
    if let Some(d) = &c.damping {
        let default = DampingConfig::default();
        w.block("damping", |w| {
            w.opt("suppress", d.suppress, default.suppress);
            w.opt("reuse", d.reuse, default.reuse);
            w.opt("half-life", d.half_life_secs, default.half_life_secs);
            w.opt(
                "max-suppress-time",
                d.max_suppress_secs,
                default.max_suppress_secs,
            );
            w.flag("monitor-only", d.monitor_only);
        });
    }
    w.flag("extended-next-hop", c.extended_next_hop);
    w.channel(cfg, &c.table, |w| {
        w.opt("preference", c.preference, 100);
        w.flag("next-hop-self", c.next_hop_self);
        // `rs-client` implies it.
        w.flag("next-hop-keep", c.next_hop_keep && !c.rs_client);
        w.some("igp-table", c.igp_table.as_ref());
        add_paths(w, c.add_path_rx, c.add_path_tx);
        w.flag("keep-filtered", c.keep_filtered);
        w.import_limit(c.import_limit);
        orf(w, &c.orf);
        w.policy(cfg, "import", &c.import_filter);
        w.policy(cfg, "export", &c.export_filter);
    });
    if let Some(table) = &c.secondary_table {
        let on = |v: Option<bool>| v == Some(true);
        w.channel(cfg, table, |w| {
            w.opt("preference", c.secondary_preference.unwrap_or(100), 100);
            w.some("next-hop-address", c.secondary_local_addr);
            w.flag("next-hop-self", on(c.secondary_next_hop_self));
            w.flag(
                "next-hop-keep",
                on(c.secondary_next_hop_keep) && !c.rs_client,
            );
            w.some("igp-table", c.secondary_igp_table.as_ref());
            add_paths(w, on(c.secondary_add_path_rx), on(c.secondary_add_path_tx));
            w.flag("keep-filtered", on(c.secondary_keep_filtered));
            w.import_limit(c.secondary_import_limit);
            orf(w, &c.secondary_orf);
            w.policy(cfg, "import", &c.secondary_import_filter);
            w.policy(cfg, "export", &c.secondary_export_filter);
        });
    }
}

fn orf(w: &mut Writer, c: &OrfConfig) {
    w.flag("orf-receive", c.receive);
    for p in &c.send {
        let limit = |key, len: Option<u8>| len.map_or_else(String::new, |n| format!(" {key} {n}"));
        w.line(format!(
            "orf-send {}{}{}",
            p.prefix,
            limit("min", p.min_len),
            limit("max", p.max_len)
        ));
    }
}

fn add_paths(w: &mut Writer, rx: bool, tx: bool) {
    match (rx, tx) {
        (true, true) => w.line("add-paths both"),
        (true, false) => w.line("add-paths rx"),
        (false, true) => w.line("add-paths tx"),
        (false, false) => {}
    }
}

fn ospf(w: &mut Writer, cfg: &IrisConfig, c: &OspfProtoConfig) {
    w.opt("version", c.version, 2);
    if let Some(ip) = c.raw_local_ip {
        let interface = c
            .raw_interface
            .as_ref()
            .map_or_else(String::new, |i| format!(" interface {}", word(i)));
        w.line(format!("transport raw {ip}{interface}"));
    } else if let Some(addr) = &c.bind_addr {
        w.line(format!("transport udp {}", endpoint(addr)));
    }
    w.line(format!("area {}", c.area_id));
    w.flag("stub-area", c.stub_area);
    w.some("default-cost", c.default_cost);
    w.opt("hello-interval", c.hello_interval_secs, 10);
    w.opt(
        "dead-interval",
        c.dead_interval_secs,
        u32::from(c.hello_interval_secs) * 4,
    );
    w.opt("priority", c.router_priority, 1);
    w.flag("network-type broadcast", c.broadcast);
    w.some("network-mask", c.network_mask);
    w.flag("bfd", c.bfd);
    match (&c.auth_password, c.auth_key_id) {
        (Some(p), Some(id)) => w.line(format!("authentication md5 key {id} {}", quote(p))),
        (Some(p), None) => w.line(format!("authentication simple {}", quote(p))),
        (None, _) => {}
    }
    for (key, entries) in [("network", &c.stubs), ("summary", &c.summaries)] {
        for e in entries {
            w.line(format!("{key} {} cost {}", e.prefix, e.cost));
        }
    }
    for p in &c.peers {
        w.block(&format!("neighbor {}", p.peer_router_id), |w| {
            w.line(format!("address {}", endpoint(&p.peer_endpoint)));
            w.opt("gateway", p.gateway, p.peer_endpoint.ip());
            w.some("interface", p.interface.as_ref().map(|i| word(i)));
            w.opt("cost", p.cost, 10);
        });
    }
    w.channel(cfg, &c.table, |w| {
        w.opt("preference", c.preference, 150);
        w.policy(cfg, "import", &c.import_filter);
        w.policy(cfg, "export", &c.export_filter);
    });
}

fn bfd(w: &mut Writer, c: &BfdProtoConfig) {
    w.opt(
        "listen",
        endpoint(&c.bind_addr),
        "0.0.0.0 port 3784".to_string(),
    );
    for n in &c.neighbors {
        w.block(&format!("neighbor {}", endpoint(&n.peer_addr)), |w| {
            w.opt("min-tx", format!("{}ms", n.min_tx_ms), "100ms".to_string());
            w.opt("min-rx", format!("{}ms", n.min_rx_ms), "100ms".to_string());
            w.opt("multiplier", n.multiplier, 3);
        });
    }
}

fn rpki(w: &mut Writer, c: &RpkiProtoConfig) {
    w.some("server", c.remote.as_ref().map(endpoint));
    w.opt("refresh", c.refresh_secs, 600);
    w.opt("retry", c.retry_secs, 30);
    for r in &c.static_roas {
        w.line(format!("roa {} max {} as {}", r.prefix, r.max_len, r.asn));
    }
}

fn mrt(w: &mut Writer, c: &MrtProtoConfig) {
    w.line(format!("table {}", c.table));
    w.line(format!("file {}", quote(&c.filename)));
    w.opt("interval", c.period_secs, 300);
    w.some("local-as", c.local_as);
}

fn bmp(w: &mut Writer, c: &BmpProtoConfig) {
    w.line(format!("table {}", c.table));
    w.line(format!("collector {}", endpoint(&c.collector)));
    w.opt("system-name", quote(&c.sys_name), quote("irisd"));
    w.some("local-as", c.local_as);
    w.flag("loc-rib", c.loc_rib);
}

fn aggregate(w: &mut Writer, cfg: &IrisConfig, c: &AggregatorProtoConfig) {
    w.some("local-as", c.local_as);
    for s in &c.summaries {
        w.block(&format!("summary {}", s.prefix), |w| {
            w.some("preference", s.preference);
            w.flag("as-set", s.as_set);
            w.flag("summary-only", s.summary_only);
            w.opt("min-contributors", s.min_contributors, 1);
        });
    }
    w.channel(cfg, &c.table, |w| {
        w.opt("preference", c.preference, 190);
        w.policy(cfg, "import", &c.import_filter);
        w.policy(cfg, "export", &c.export_filter);
    });
}

fn vrrp(w: &mut Writer, c: &VrrpProtoConfig) {
    w.line(format!("interface {}", word(&c.interface)));
    w.line(format!("vrid {}", c.vrid));
    for addr in &c.addresses {
        w.line(format!("address {addr}"));
    }
    w.opt("priority", c.priority, 100);
    w.opt("interval", format!("{}ms", c.interval_ms), "1000ms".into());
    w.flag("preempt off", !c.preempt);
    w.opt("version", c.version, 3);
}

fn babel(w: &mut Writer, cfg: &IrisConfig, c: &BabelProtoConfig) {
    w.line(format!("listen {}", endpoint(&c.bind_addr)));
    w.opt("hello-interval", c.hello_interval_secs, 4);
    w.opt("update-interval", c.update_interval_secs, 16);
    for p in &c.peers {
        w.block(&format!("neighbor {}", endpoint(&p.endpoint)), |w| {
            w.opt("gateway", p.gateway, p.endpoint.ip());
            w.some("interface", p.interface.as_ref().map(|i| word(i)));
            w.opt("rx-cost", p.rxcost, 96);
        });
    }
    w.channel(cfg, &c.table, |w| {
        w.opt("preference", c.preference, 130);
        w.policy(cfg, "import", &c.import_filter);
        w.policy(cfg, "export", &c.export_filter);
    });
}
