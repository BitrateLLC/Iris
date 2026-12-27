//! Writes an [`IrisConfig`] in the native format. Options at their default are left out.

use std::collections::HashMap;
use std::fmt::{Display, Write};
use std::net::SocketAddr;

use iris_auth::{BfdAuth, OspfAuth, TcpAuth};
use iris_rib::{ChannelLimit, LimitAction};
use iris_sys::{KRT_DEFAULT_METRIC, RT_TABLE_MAIN};
use iris_types::{
    AdvertisementConfig, AigpMode, BfdTimers, BgpRole, DampingConfig, DelayCost, FlowPart,
    FlowSpecMode, GracefulRestart, OrfConfig, OverlayFamily, SidAction, SpfDelay, Vrf, label_stack,
};

use crate::native::{NAMED_SOURCES, SOURCES};
use crate::*;

mod isis;
mod more;
mod nhrp;
mod pcep;
mod pim;
mod rift;
mod rip;
mod rsvp;
mod te;

pub(crate) fn emit(cfg: &IrisConfig) -> String {
    let mut w = Writer {
        families: cfg
            .tables
            .iter()
            .map(|t| (t.name.clone(), t.family))
            .collect(),
        ..Writer::default()
    };
    w.line(format!("router-id {}", cfg.router_id));
    if cfg.control_socket != "/run/iris/iris.ctl" {
        w.line(format!("control-socket {}", quote(&cfg.control_socket)));
    }
    if let Some(c) = &cfg.mpls {
        w.out.push('\n');
        w.out.push_str("mpls {\n");
        w.depth += 1;
        w.opt("interfaces", word_list(&c.interfaces), String::new());
        if c.labels != DEFAULT_LABELS {
            w.line(format!("labels {}-{}", c.labels.0, c.labels.1));
        }
        for r in &c.routes {
            let to = match r.nexthops.as_slice() {
                [] => " local".to_string(),
                hops => next_hops(hops),
            };
            w.line(format!("route {}{to}", r.label));
        }
        w.depth -= 1;
        w.out.push_str("}\n");
    }
    if let Some(c) = &cfg.srv6 {
        w.out.push_str("\nsrv6 {\n");
        w.depth += 1;
        w.opt("interfaces", word_list(&c.interfaces), String::new());
        for sid in &c.sids {
            let action = match &sid.action {
                SidAction::EndX(hop) => sid_neighbor("end-x", hop),
                SidAction::EndDx4(hop) => sid_neighbor("end-dx4", hop),
                SidAction::EndDx6(hop) => sid_neighbor("end-dx6", hop),
                other => other.to_string(),
            };
            let psp = if sid.psp { " psp" } else { "" };
            let next = sid.next.map(|s| format!(" next-csid {s}"));
            let next = next.unwrap_or_default();
            w.line(format!("sid {} {action}{psp}{next}", sid.address));
        }
        w.depth -= 1;
        w.out.push_str("}\n");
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
    for t in &cfg.tables {
        w.out.push('\n');
        let flows = w.flows.remove(&t.name).unwrap_or_default();
        w.block(&format!("table {} {}", t.name, t.family), |w| {
            for mut all in [flows.received, flows.sent] {
                // The order of the protocols does not matter for them.
                all.sort();
                all.iter().for_each(|(_, text)| w.out.push_str(text));
            }
        });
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

/// What the block of a table has inside, with the names of the protocols
#[derive(Default)]
struct Flows {
    received: Vec<(String, String)>,
    sent: Vec<(String, String)>,
}

#[derive(Default)]
struct Writer {
    out: String,
    depth: usize,
    /// Of the tables
    families: HashMap<String, AddrFamily>,
    flows: HashMap<String, Flows>,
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
            Some(f) if is_inline(name) => {
                if let Some(sources) = source_list(&f.script) {
                    self.line(format!("{key} {sources}"));
                } else if let Some(condition) = where_condition(&f.script) {
                    self.line(format!("{key} where {condition}"));
                } else {
                    self.script(&format!("{key} filter"), &f.script);
                }
            }
            _ => self.line(format!("{key} filter {name}")),
        }
    }

    /// Writes the options for the routes of a table, if there are any.
    fn channel(&mut self, table: &str, body: impl FnOnce(&mut Self)) {
        let start = self.out.len();
        self.family(table, body);
        if self.out[start..].ends_with(";\n") {
            self.out.truncate(start);
        }
    }

    /// The same, but also without options
    fn family(&mut self, table: &str, body: impl FnOnce(&mut Self)) {
        let family = self.families[table];
        self.block(&family.to_string(), body);
    }

    /// Notes for the block of a table which routes it exchanges with a protocol.
    fn flow(
        &mut self,
        cfg: &IrisConfig,
        (table, name): (&str, &str),
        receive: &Option<String>,
        send: &Option<String>,
    ) {
        let mut w = Writer {
            depth: 1,
            ..Writer::default()
        };
        w.policy(cfg, &format!("send to {name}"), send);
        let sent = std::mem::take(&mut w.out);
        // This is what happens without a statement, but there has to be one.
        if receive.as_deref() != Some(REJECT_ALL_FILTER) || sent.is_empty() {
            w.policy(cfg, &format!("receive from {name}"), receive);
        }
        let flows = self.flows.entry(table.to_string()).or_default();
        flows.received.push((name.to_string(), w.out));
        flows.sent.push((name.to_string(), sent));
    }

    fn limit(&mut self, key: &str, limit: Option<ChannelLimit>) {
        if let Some(l) = limit {
            let action = match l.action {
                LimitAction::Block => "",
                LimitAction::Warn => " action warn",
                LimitAction::Restart => " action restart",
                LimitAction::Disable => " action disable",
            };
            self.line(format!("{key} {}{action}", l.max_routes));
        }
    }
}

/// The list of a script that came from one like `static, my-peer`
fn source_list(script: &str) -> Option<String> {
    let named = script.strip_prefix(NAMED_SOURCES);
    let list = named.unwrap_or(script).strip_prefix("if ")?;
    let mut words = Vec::new();
    for part in list.strip_suffix(" then accept; reject;")?.split(" || ") {
        if let Some(kinds) = part.strip_prefix("source ~ [ ") {
            for constant in kinds.strip_suffix(" ]")?.split(", ") {
                let (kind, _) = SOURCES.iter().find(|(_, known)| *known == constant)?;
                words.push(*kind);
            }
        } else {
            named?;
            let name = part.split('"').nth(1)?;
            words.push(name.strip_suffix("/*").unwrap_or(name));
        }
    }
    Some(words.join(", "))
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
    let kind = p.kind();
    let header = format!("{kind} {}", p.name());
    let start = w.out.len();
    w.block(&header, |w| {
        w.flag("disabled", p.is_disabled());
        match p.vrf() {
            Vrf::Any => {}
            Vrf::Outside => w.line("vrf default"),
            Vrf::Named(name) => w.line(format!("vrf {}", word(&name))),
        }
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
            ProtocolConfig::Radv(c) => c.interfaces.iter().for_each(|i| advertisement(w, i)),
            ProtocolConfig::Ldp(c) => ldp(w, cfg, c),
            ProtocolConfig::Flowspec(c) => flowspec(w, c),
            ProtocolConfig::More(c) => more::more(w, cfg, c),
            ProtocolConfig::Kernel(c) => kernel(w, cfg, c),
        }
    });
    // A protocol always has its braces, even with nothing in them.
    if w.out[start..] == format!("{header};\n") {
        w.out.truncate(start);
        let _ = writeln!(w.out, "{header} {{\n}}");
    }
}

fn word_list(names: &[String]) -> String {
    names.iter().map(|n| word(n)).collect::<Vec<_>>().join(" ")
}

fn sid_neighbor(action: &str, hop: &Nexthop) -> String {
    let mut s = action.to_string();
    if let Some(gateway) = hop.gateway {
        let _ = write!(s, " via {gateway}");
    }
    if let Some(interface) = &hop.interface {
        let _ = write!(s, " interface {}", word(interface));
    }
    s
}

fn next_hops(hops: &[StaticNexthopConfig]) -> String {
    let mut s = String::new();
    for nh in hops {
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
        if !nh.labels.is_empty() {
            let _ = write!(s, " label {}", label_stack(&nh.labels));
        }
        if !nh.segments.is_empty() {
            s.push_str(" segments");
            for segment in &nh.segments {
                let _ = write!(s, " {segment}");
            }
        }
    }
    s
}

fn static_routes(w: &mut Writer, cfg: &IrisConfig, c: &StaticProtoConfig) {
    w.channel(&c.table, |w| {
        w.opt("preference", c.preference, 200);
        w.flag("keep-filtered", c.keep_filtered);
        w.limit("accept-limit", c.import_limit);
    });
    w.flow(cfg, (&c.table, &c.name), &c.import_filter, &None);
    for r in &c.routes {
        let mut s = format!("route {}", r.prefix);
        if let Some(dest) = &r.dest {
            let _ = write!(s, " {dest}");
        }
        s.push_str(&next_hops(&r.nexthops));
        if let Some(preference) = r.preference {
            let _ = write!(s, " preference {preference}");
        }
        w.line(s);
    }
}

fn direct(w: &mut Writer, cfg: &IrisConfig, c: &DirectProtoConfig) {
    w.opt("scan-interval", c.scan_interval_secs, 10);
    w.opt("interfaces", word_list(&c.interfaces), String::new());
    w.opt("exclude-interfaces", word_list(&c.exclude), String::new());
    w.channel(&c.table, |w| {
        w.opt("preference", c.preference, 240);
    });
    w.flow(cfg, (&c.table, &c.name), &c.import_filter, &None);
}

fn kernel(w: &mut Writer, cfg: &IrisConfig, c: &KernelProtoConfig) {
    w.opt("kernel-table", c.kernel_table, RT_TABLE_MAIN);
    w.opt("metric", c.metric, KRT_DEFAULT_METRIC);
    w.opt("scan-interval", c.scan_time_secs, 20);
    w.flag("learn", c.learn);
    w.flag("persist", c.persist);
    w.some("ecmp-limit", c.ecmp_limit);
    w.some("preferred-source", c.preferred_source);
    w.channel(&c.table, |w| {
        w.opt("preference", c.preference, 10);
    });
    w.flow(cfg, (&c.table, &c.name), &c.import_filter, &c.export_filter);
}

fn pipe(w: &mut Writer, cfg: &IrisConfig, c: &PipeProtoConfig) {
    let (table, peer) = (&c.table, &c.peer_table);
    w.flag("mode opaque", !c.transparent);
    w.policy(cfg, &format!("from {table} to {peer}"), &c.export_filter);
    w.policy(cfg, &format!("from {peer} to {table}"), &c.import_filter);
}

fn bgp(w: &mut Writer, cfg: &IrisConfig, c: &BgpProtoConfig) {
    let local = c.local_addr.map_or_else(String::new, |ip| format!("{ip} "));
    w.line(format!("local {local}as {}", c.local_as));
    let asn = match c.peer_as {
        0 if c.peer_external => " external".to_string(),
        0 => String::new(),
        asn => format!(" as {asn}"),
    };
    if let Some(range) = &c.peer_range {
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
        w.line(format!("neighbor {}{interface}{port}{asn}", c.peer_addr));
    }
    match &c.tcp_auth {
        TcpAuth::None => {}
        TcpAuth::Md5(password) => w.line(format!("password {}", quote(password))),
        TcpAuth::Ao(keys) => {
            for k in keys {
                let receive_id = if k.receive_id == k.send_id {
                    String::new()
                } else {
                    format!(" receive-id {}", k.receive_id)
                };
                let (algorithm, id, key) = (k.algorithm.name(), k.send_id, quote(&k.key));
                w.line(format!("tcp-ao {algorithm} key {id} {key}{receive_id}"));
            }
        }
    }
    w.some("listen", c.listen_addr.as_ref().map(endpoint));
    w.flag("passive", c.passive && c.peer_range.is_none());
    w.opt("hold-time", c.hold_time, 90);
    w.some("send-hold-time", c.send_hold_time);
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
    w.flag("allow-as-sets", c.allow_as_sets);
    w.some("previous-as", c.previous_as);
    if let Some(bgpsec) = &c.bgpsec {
        w.block("bgpsec", |w| {
            w.some("key", bgpsec.key.as_deref().map(quote));
            w.flag("send-only", bgpsec.send_only);
            w.flag("transparent-neighbor", bgpsec.transparent_neighbor);
        });
    }
    for label in &c.labels {
        w.line(format!("label {}", quote(label)));
    }
    match c.graceful_restart {
        GracefulRestart::Off => w.line("graceful-restart off"),
        GracefulRestart::Aware => w.line("graceful-restart aware"),
        GracefulRestart::On => {}
    }
    w.opt("graceful-restart-time", c.gr_time, 120);
    match c.long_lived_gr {
        GracefulRestart::Off => {}
        GracefulRestart::Aware => w.line("long-lived-graceful-restart aware"),
        GracefulRestart::On => w.line("long-lived-graceful-restart on"),
    }
    w.opt(
        "long-lived-stale-time",
        c.long_lived_gr_time,
        LONG_LIVED_STALE_TIME,
    );
    w.flag("graceful-notification", c.graceful_notification);
    w.flag("graceful-shutdown", c.graceful_shutdown);
    w.flag("honor-graceful-shutdown", c.graceful_shutdown_auto_lp);
    w.flag("honor-blackhole", c.honor_blackhole);
    bfd_request(w, c.bfd);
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
    w.flag("extended-messages", c.extended_messages);
    w.flag("link-state", c.link_state);
    let has = |family| c.overlays.contains(&family);
    w.flag("route-targets", has(OverlayFamily::RouteTargets));
    for (key, v4, v6) in [
        ("vpn", OverlayFamily::Vpn4, OverlayFamily::Vpn6),
        ("sr-policy", OverlayFamily::Policy4, OverlayFamily::Policy6),
    ] {
        let own = match key == "vpn" && c.vpn_next_hop_self {
            true => " next-hop-self",
            false => "",
        };
        match (has(v4), has(v6)) {
            (false, false) => {}
            (true, false) => w.line(format!("{key} ipv4{own}")),
            (false, true) => w.line(format!("{key} ipv6{own}")),
            (true, true) => w.line(format!("{key}{own}")),
        }
    }
    te::segment_routing(w, c.segment_routing.as_ref());
    w.flag("evpn", has(OverlayFamily::Evpn));
    match c.flow_spec {
        FlowSpecMode::Off => {}
        FlowSpecMode::On => w.line("flowspec"),
        FlowSpecMode::Unchecked => w.line("flowspec unchecked"),
    }
    w.some("confederation", c.confederation);
    w.flag("confederation-member", c.confederation_member);
    w.some(
        "aigp",
        c.aigp.map(|mode| match mode {
            AigpMode::Off => "off",
            AigpMode::On => "on",
            AigpMode::Originate => "originate",
        }),
    );
    w.flag("prefer-older", c.prefer_older);
    w.flag("srv6", c.srv6);
    w.family(&c.table, |w| {
        w.opt("preference", c.preference, 100);
        w.flag("labeled", c.labeled);
        w.some("srv6-sid", c.srv6_sid.as_ref().map(|s| s.address));
        next_hop(w, "next-hop-self", c.next_hop_self);
        if !c.rs_client {
            next_hop(w, "next-hop-keep", c.next_hop_keep);
        }
        w.some("igp-table", c.igp_table.as_ref());
        add_paths(w, c.add_path_rx, c.add_path_tx);
        w.flag("keep-filtered", c.keep_filtered);
        w.limit("accept-limit", c.import_limit);
        w.limit("receive-limit", c.receive_limit);
        w.limit("send-limit", c.export_limit);
        orf(w, &c.orf);
    });
    w.flow(cfg, (&c.table, &c.name), &c.import_filter, &c.export_filter);
    if let Some(table) = &c.secondary_table {
        let on = |v: Option<bool>| v == Some(true);
        w.family(table, |w| {
            w.opt("preference", c.secondary_preference.unwrap_or(100), 100);
            w.some("next-hop-address", c.secondary_local_addr);
            w.flag("labeled", c.secondary_labeled);
            w.some("srv6-sid", c.secondary_srv6_sid.as_ref().map(|s| s.address));
            next_hop(
                w,
                "next-hop-self",
                c.secondary_next_hop_self.unwrap_or_default(),
            );
            if !c.rs_client {
                next_hop(
                    w,
                    "next-hop-keep",
                    c.secondary_next_hop_keep.unwrap_or_default(),
                );
            }
            w.some("igp-table", c.secondary_igp_table.as_ref());
            add_paths(w, on(c.secondary_add_path_rx), on(c.secondary_add_path_tx));
            w.flag("keep-filtered", on(c.secondary_keep_filtered));
            w.limit("accept-limit", c.secondary_import_limit);
            w.limit("receive-limit", c.secondary_receive_limit);
            w.limit("send-limit", c.secondary_export_limit);
            orf(w, &c.secondary_orf);
        });
        w.flow(
            cfg,
            (table, &c.name),
            &c.secondary_import_filter,
            &c.secondary_export_filter,
        );
    }
}

fn next_hop(w: &mut Writer, key: &str, scope: NextHopScope) {
    match scope {
        NextHopScope::Never => {}
        NextHopScope::Always => w.line(key),
        NextHopScope::FromEbgp => w.line(format!("{key} ebgp")),
        NextHopScope::FromIbgp => w.line(format!("{key} ibgp")),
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

fn spf_delay(w: &mut Writer, delay: SpfDelay) {
    let default = SpfDelay::default();
    if delay == default {
        return;
    }
    w.block("spf-delay", |w| {
        let ms = |n| format!("{n}ms");
        for (key, value, default) in [
            ("initial", delay.initial_ms, default.initial_ms),
            ("short", delay.short_ms, default.short_ms),
            ("long", delay.long_ms, default.long_ms),
            ("learn", delay.learn_ms, default.learn_ms),
            ("hold-down", delay.hold_down_ms, default.hold_down_ms),
        ] {
            w.opt(key, ms(value), ms(default));
        }
    });
}

fn ospf(w: &mut Writer, cfg: &IrisConfig, c: &OspfProtoConfig) {
    w.opt("version", c.version, 2);
    w.flag("stub-router", c.stub_router);
    w.flag("fast-reroute", c.fast_reroute);
    spf_delay(w, c.spf_delay);
    match c.link_state {
        Some(0) => w.line("link-state"),
        Some(instance) => w.line(format!("link-state instance {instance}")),
        None => {}
    }
    w.some("traffic-engineering", c.traffic_engineering);
    te::algorithms(w, &c.algorithms);
    te::segment_routing(w, c.segment_routing.as_ref());
    let instance = c.default_instance();
    for area in &c.areas {
        w.block(&format!("area {}", area.id), |w| {
            w.flag("stub-area", area.kind == OspfAreaKind::Stub);
            w.flag("nssa", area.kind == OspfAreaKind::Nssa);
            w.flag("no-summary", !area.summary);
            w.some("default-cost", area.default_cost);
            w.flag("always-translate", area.always_translate);
            for r in &area.ranges {
                let hide = if r.hide { " hide" } else { "" };
                let cost = r.cost.map_or_else(String::new, |c| format!(" cost {c}"));
                w.line(format!("range {}{hide}{cost}", r.prefix));
            }
            for (prefix, cost) in &area.networks {
                w.line(format!("network {prefix} cost {cost}"));
            }
            te::locators(w, &area.locators);
            for (router, link) in &area.virtual_links {
                w.block(&format!("virtual-link {router}"), |w| {
                    ospf_interface(w, link, instance)
                });
            }
            for i in &area.interfaces {
                w.block(&format!("interface {}", word(&i.name)), |w| {
                    ospf_interface(w, i, instance);
                });
            }
        });
    }
    w.channel(&c.table, |w| {
        w.opt("preference", c.preference, 150);
    });
    w.flow(cfg, (&c.table, &c.name), &c.import_filter, &c.export_filter);
}

fn ospf_interface(w: &mut Writer, i: &OspfInterfaceConfig, instance: u8) {
    let kind = OspfNetworkType::ALL
        .iter()
        .find(|k| Some(k.1) == i.network_type);
    w.some("network-type", kind.map(|k| k.0));
    for neighbor in &i.neighbors {
        w.line(format!("neighbor {neighbor}"));
    }
    w.flag("multi-area", i.multi_area);
    w.opt("cost", i.cost, 10);
    w.opt("hello-interval", i.hello_interval_secs, 10);
    let dead = u32::from(i.hello_interval_secs) * 4;
    w.opt("dead-interval", i.dead_interval_secs, dead);
    w.opt("priority", i.priority, 1);
    w.flag("passive", i.passive);
    if let Some(timers) = i.bfd {
        w.block("bfd", |w| {
            bfd_timers(w, timers);
            w.flag("strict", i.bfd_strict);
        });
    }
    w.flag("graceful-shutdown", i.graceful_shutdown);
    w.flag("ldp-sync", i.ldp_sync);
    te::link(w, &i.te);
    match &i.auth {
        OspfAuth::None => {}
        OspfAuth::Simple(p) => w.line(format!("authentication simple {}", quote(p))),
        OspfAuth::Cryptographic {
            key_id,
            key,
            algorithm,
            extended,
        } => {
            let kind = algorithm.map_or("md5", |a| a.name());
            let extended = if *extended { " extended-sequence" } else { "" };
            let key = quote(key);
            w.line(format!(
                "authentication {kind} key {key_id} {key}{extended}"
            ));
        }
    }
    w.opt("instance", i.instance, instance);
}

fn bfd(w: &mut Writer, c: &BfdProtoConfig) {
    w.opt(
        "listen",
        endpoint(&c.bind_addr),
        "0.0.0.0 port 3784".to_string(),
    );
    for n in &c.neighbors {
        w.block(&format!("neighbor {}", endpoint(&n.peer_addr)), |w| {
            bfd_timers(w, n.timers);
            bfd_auth(w, &n.auth);
            w.some("demand", n.demand_secs);
            w.flag("echo", n.echo);
            w.some("interface", n.interface.as_ref().map(|i| word(i)));
        });
    }
    bfd_auth(w, &c.auth);
    w.some("demand", c.demand_secs);
}

fn bfd_request(w: &mut Writer, timers: Option<BfdTimers>) {
    if let Some(timers) = timers {
        w.block("bfd", |w| bfd_timers(w, timers));
    }
}

fn bfd_timers(w: &mut Writer, timers: BfdTimers) {
    let default = BfdTimers::default();
    let ms = |n| format!("{n}ms");
    w.opt("min-tx", ms(timers.min_tx_ms), ms(default.min_tx_ms));
    w.opt("min-rx", ms(timers.min_rx_ms), ms(default.min_rx_ms));
    w.opt("multiplier", timers.multiplier, default.multiplier);
}

fn bfd_auth(w: &mut Writer, auth: &Option<BfdAuth>) {
    if let Some(BfdAuth { kind, key_id, key }) = auth {
        let (kind, key) = (kind.name(), quote(key));
        w.line(format!("authentication {kind} key {key_id} {key}"));
    }
}

fn rpki(w: &mut Writer, c: &RpkiProtoConfig) {
    if let Some((host, port)) = &c.server {
        w.line(format!("server {} port {port}", quote(host)));
    }
    if let Some(ssh) = &c.ssh {
        w.block("ssh", |w| {
            w.line(format!("user {}", quote(&ssh.user)));
            w.line(format!("private-key {}", quote(&ssh.private_key)));
            w.some("known-hosts", ssh.known_hosts.as_deref().map(quote));
        });
    }
    for (key, interval, default) in [
        ("refresh", c.refresh, 600),
        ("retry", c.retry, 30),
        ("expire", c.expire, 7200),
    ] {
        if interval.keep {
            w.line(format!("{key} {} keep", interval.secs));
        } else {
            w.opt(key, interval.secs, default);
        }
    }
    w.opt("min-version", c.min_version, 0);
    w.opt("max-version", c.max_version, RTR_VERSION);
    w.flag("ignore-max-length", c.ignore_max_length);
    for table in &c.roa_tables {
        w.line(format!("roa-table {table}"));
    }
    for r in &c.static_roas {
        w.line(format!("roa {} max {} as {}", r.prefix, r.max_len, r.asn));
    }
    for (customer, providers) in &c.static_aspas {
        let providers: Vec<_> = providers.iter().map(u32::to_string).collect();
        w.line(format!("aspa {customer} providers {}", providers.join(" ")));
    }
    for (asn, file) in &c.router_keys {
        w.line(format!("router-key {asn} {}", quote(file)));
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
    w.flag("adj-rib-in", c.adj_rib_in);
    w.flag("adj-rib-out", c.adj_rib_out);
    w.some("statistics-interval", c.statistics_interval);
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
    w.channel(&c.table, |w| {
        w.opt("preference", c.preference, 190);
    });
    w.flow(cfg, (&c.table, &c.name), &c.import_filter, &c.export_filter);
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

fn advertisement(w: &mut Writer, c: &AdvertisementConfig) {
    let max = c.max_interval;
    let on_off = |b: bool| if b { "on" } else { "off" };
    let seconds = |s: u32| format!("{s}s");
    w.block(&format!("interface {}", word(&c.interface)), |w| {
        w.some("vrrp", c.vrrp);
        w.opt("max-interval", max, 600);
        let min = AdvertisementConfig::default_min_interval(max);
        w.opt("min-interval", c.min_interval, min);
        w.opt("lifetime", c.lifetime, max * 3);
        w.opt("preference", c.preference.name(), "medium");
        w.flag("managed", c.managed);
        w.flag("other-config", c.other_config);
        w.opt("hop-limit", c.hop_limit, 64);
        for (name, ms) in [
            ("reachable-time", c.reachable_ms),
            ("retransmit-time", c.retransmit_ms),
        ] {
            w.opt(name, format!("{ms}ms"), "0ms".into());
        }
        w.some("mtu", c.mtu);
        w.flag("own-prefixes off", !c.own_prefixes);
        w.opt("valid-lifetime", seconds(c.valid), seconds(30 * 86400));
        let preferred = seconds(c.valid.min(7 * 86400));
        w.opt("preferred-lifetime", seconds(c.preferred), preferred);
        for p in &c.prefixes {
            w.block(&format!("prefix {}", p.prefix), |w| {
                w.opt("valid-lifetime", p.valid, c.valid);
                w.opt("preferred-lifetime", p.preferred, c.preferred.min(p.valid));
                w.opt("on-link", on_off(p.on_link), "on");
                w.opt("autonomous", on_off(p.autonomous), "on");
            });
        }
        for r in &c.routes {
            w.block(&format!("route {}", r.prefix), |w| {
                w.opt("preference", r.preference.name(), "medium");
                w.opt("lifetime", r.lifetime, u32::from(max) * 3);
            });
        }
        for server in &c.dns_servers {
            w.line(format!("dns-server {server}"));
        }
        for name in &c.dns_search {
            w.line(format!("dns-search {name}"));
        }
        w.opt("dns-lifetime", c.dns_lifetime, u32::from(max) * 3);
        w.some("nat64-prefix", c.nat64);
    });
}

fn flowspec(w: &mut Writer, c: &FlowspecProtoConfig) {
    w.flag("nftables", c.nftables);
    for (rule, actions) in &c.rules {
        w.block("rule", |w| {
            let parts = rule.parts();
            let is_prefix = |p: &FlowPart| !matches!(p, FlowPart::Tests(..));
            if !parts.iter().any(is_prefix) {
                w.line(format!(
                    "family {}",
                    if rule.is_v6() { "ipv6" } else { "ipv4" }
                ));
            }
            parts.iter().for_each(|part| w.line(part));
            w.line(format!("then {actions}"));
        });
    }
}

fn ldp(w: &mut Writer, cfg: &IrisConfig, c: &LdpProtoConfig) {
    w.opt("keepalive-time", c.keepalive_time, 180);
    w.flag("prefer-ipv4", c.prefer_ipv4);
    w.flag("targeted", c.targeted);
    for i in &c.interfaces {
        w.block(&format!("interface {}", word(&i.name)), |w| {
            w.opt(
                "hello-interval",
                i.hello_interval,
                (i.hold_time / 3).clamp(1, 5),
            );
            w.opt("hold-time", i.hold_time, 15);
        });
    }
    for (id, password) in &c.passwords {
        w.block(&format!("neighbor {id}"), |w| {
            w.line(format!("password {}", quote(password)));
        });
    }
    for ch in &c.channels {
        w.channel(&ch.table, |w| {
            w.some("transport-address", ch.transport_address);
        });
        w.flow(cfg, (&ch.table, &c.name), &None, &ch.export_filter);
    }
}

fn delay_cost(c: &DelayCost) -> String {
    let DelayCost {
        penalty,
        min_ms,
        max_ms,
    } = c;
    format!("{penalty} min {min_ms}ms max {max_ms}ms")
}

fn babel(w: &mut Writer, cfg: &IrisConfig, c: &BabelProtoConfig) {
    let any = SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 6696));
    if c.interfaces.is_empty() || c.bind_addr != any {
        w.line(format!("listen {}", endpoint(&c.bind_addr)));
    }
    for i in &c.interfaces {
        w.block(&format!("interface {}", word(&i.pattern)), |w| {
            w.opt("rx-cost", i.rxcost, 96);
            w.some("delay-cost", i.delay_cost.as_ref().map(delay_cost));
        });
    }
    w.opt("hello-interval", c.hello_interval_secs, 4);
    w.opt("update-interval", c.update_interval_secs, 16);
    for (algorithm, key) in &c.auth.keys {
        w.line(format!(
            "authentication {} {}",
            algorithm.name(),
            quote(key)
        ));
    }
    w.flag("accept-unauthenticated", c.auth.permissive);
    for p in &c.peers {
        w.block(&format!("neighbor {}", endpoint(&p.endpoint)), |w| {
            w.opt("gateway", p.gateway, p.endpoint.ip());
            w.some("interface", p.interface.as_ref().map(|i| word(i)));
            w.opt("rx-cost", p.rxcost, 96);
            w.some("delay-cost", p.delay_cost.as_ref().map(delay_cost));
        });
    }
    for ch in std::iter::once(&c.channel).chain(&c.second) {
        w.channel(&ch.table, |w| {
            w.opt("preference", ch.preference, 130);
        });
        w.flow(
            cfg,
            (&ch.table, &c.name),
            &ch.import_filter,
            &ch.export_filter,
        );
    }
}
