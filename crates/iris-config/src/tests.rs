use super::*;

/// Every protocol, with every option away from its default.
const FULL: &str = r#"
router-id 10.0.0.1;
control-socket "/tmp/iris \"x\".ctl";
table cust4 ipv4;
define MY_AS = 65001;
define BOGONS = [ 10.0.0.0/8+,   # private
                  192.168.0.0/16{16,24} ];

function is_bogon() -> bool { return net ~ $BOGONS; }
filter upstream-in {
    # an unbalanced { and a quote in a comment: don't care
    if is_bogon() || bgp_path.last = $MY_AS then reject;
    accept;
}

static s4 {
    ipv4 { table cust4; preference 50; keep-filtered; import-limit 10 action warn; import all; }
    route 198.51.100.0/24 via 10.0.0.2 interface eth0 weight 2 onlink via interface eth1;
    route 203.0.113.0/24 blackhole preference 7;
}
direct d6 { disabled; scan-interval 1m; interfaces "eth*" lo; exclude-interfaces docker0; ipv6 { import none; } }
kernel k4 {
    kernel-table 100; metric 64; scan-interval 5; learn; persist; ecmp-limit 8;
    ipv4 { preference 11; import all; export where proto != "k4"; }
}
pipe p { table master4; peer-table cust4; mode opaque; import none; export filter upstream-in; }
bgp up {
    local 192.0.2.1 as $MY_AS;
    neighbor 192.0.2.2 port 1790 as 65002;
    listen 192.0.2.1 port 1179; passive; hold-time 30; multihop 3; ttl-security; role rs-client;
    rr-cluster-id 1.2.3.4; enforce-first-as; allow-local-as 2; graceful-restart off;
    graceful-restart-time 60; graceful-shutdown; honor-graceful-shutdown; honor-blackhole; bfd; rpki-reload;
    damping { suppress 5000; reuse 700; half-life 10m; max-suppress-time 40m; monitor-only; }
    extended-next-hop;
    ipv4 {
        preference 120; next-hop-self; next-hop-keep; igp-table cust4; add-paths both;
        keep-filtered; import-limit 1000; import filter upstream-in; export static bgp;
    }
    ipv6 {
        preference 90; next-hop-address 2001:db8::1; igp-table master6; add-paths rx;
        orf-send ::/0 max 48; orf-send 2001:db8::/32;
        import-limit 5 action warn; import filter { if net.len > 48 then reject; accept; } export none;
    }
}
bgp dyn {
    local as 1;//no space before this comment
    neighbor range 192.0.2.0/24; rs-client; rr-client; graceful-restart aware;
    graceful-notification;
    ipv6 { import none; export none; orf-receive; } ipv4 { import none; export none; }
}
ospf o2 {
    transport raw 10.0.0.1 interface eth0; area 1; stub-area; default-cost 25; hello-interval 5;
    priority 9; network-type broadcast; network-mask 255.255.254.0; bfd;
    authentication md5 key 7 "a\"b"; network 10.1.0.0/24 cost 5; summary 10.0.0.0/8;
    neighbor 10.0.0.9 { address 10.0.0.9 port 89; gateway 10.0.0.8; interface eth0; cost 3; }
    ipv4 { preference 151; import all; export all; }
}
ospf o3 { version 3; transport udp fe80::1%2 port 10089; area 0; dead-interval 99; ipv6; }
bfd b { listen :: port 3785; neighbor 10.0.0.2 { min-tx 300ms; min-rx 1s; multiplier 5; } }
rpki r { server 192.0.2.9; refresh 60; retry 10; roa 203.0.113.0/24 as 0; roa 10.0.0.0/8 max 24 as 1; }
mrt m { table cust4; file "/tmp/%Y.mrt"; interval 1h; local-as 1; }
bmp t { table master4; collector 192.0.2.9 port 11019; system-name "core 1"; local-as 1; loc-rib; }
aggregate a {
    local-as 1; summary 10.0.0.0/8 { preference 5; as-set; summary-only; min-contributors 2; }
    ipv4 { preference 191; import all; export all; }
}
vrrp v4 {
    interface eth0.10; vrid 5; address 10.0.0.1 10.0.0.2; address 10.0.0.3; priority 255;
    interval 2s; preempt off; version 2;
}
vrrp v6 { interface eth0.10; vrid 5; address 2001:db8::1; interval 250ms; }
babel l {
    listen ::; hello-interval 2; update-interval 8;
    neighbor fe80::2%3 port 7000 { gateway 10.0.0.9; interface eth0; rx-cost 5; }
    ipv6 { preference 131; import all; export all; }
}
bgp ll { local fe80::1 as 1; neighbor fe80::2%wg-peer0 port 1790 as 1; ipv4; }
"#;

#[test]
fn every_option_survives_being_written_out_and_read_back() {
    let cfg = IrisConfig::from_text(FULL).unwrap();
    assert_eq!(cfg.protocols.len(), 17);
    let text = emit::emit(&cfg);
    let again = IrisConfig::from_text(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    assert_eq!(convert::differences(&cfg, &again), [""; 0], "{text}");

    let ProtocolConfig::Bgp(up) = &cfg.protocols[4] else {
        panic!("expected bgp")
    };
    assert_eq!((up.local_as, up.peer_port, up.hold_time), (65001, 1790, 30));
    assert_eq!(up.table, "master4");
    assert_eq!(up.secondary_table.as_deref(), Some("master6"));
    assert_eq!(
        up.secondary_next_hop_self,
        Some(false),
        "families must not share options"
    );
    let ProtocolConfig::Bgp(dynamic) = &cfg.protocols[5] else {
        panic!("expected bgp")
    };
    assert_eq!(
        dynamic.table, "master6",
        "the first family written is the first channel"
    );
    assert!(dynamic.passive && dynamic.peer_as == 0);
    assert_eq!(
        dynamic.effective_listen_addr(),
        "0.0.0.0:179".parse().unwrap()
    );
    let ProtocolConfig::Ospf(o2) = &cfg.protocols[6] else {
        panic!("expected ospf")
    };
    assert_eq!(o2.dead_interval_secs, 20, "four hellos by default");
    let ProtocolConfig::Bgp(ll) = &cfg.protocols[16] else {
        panic!("expected bgp")
    };
    assert_eq!(ll.peer_addr, "fe80::2".parse::<IpAddr>().unwrap());
    assert_eq!(ll.peer_interface.as_deref(), Some("wg-peer0"));
}

#[test]
fn errors_name_the_line_and_the_problem() {
    // Each snippet starts on line 2, after the router ID.
    let bgp =
        |options: &str| format!("bgp up {{\nlocal as 1; neighbor 10.0.0.2 as 1;\n{options}\n}}");
    for (text, line, want) in [
        (bgp("hold-tme 30; ipv4;"), 4, "did you mean `hold-time`"),
        (bgp("password \"x\"; ipv4;"), 4, "unknown option `password`"),
        (bgp("hold-time 30\npassive;\nipv4;"), 5, "is a `;` missing"),
        (
            bgp("passive;\npassive off; ipv4;"),
            5,
            "already set on line 4",
        ),
        (bgp("hold-time 99999; ipv4;"), 4, "`99999` is not"),
        (bgp("hold-time 2; ipv4;"), 2, "RFC 4271"),
        (bgp("damping; ipv4;"), 2, "only works with eBGP"),
        (
            "bgp x { local as 1; neighbor 10.0.0.2 as 2; ipv4 { import all; export none; }\n\
             damping { suppress 12001; } }"
                .into(),
            2,
            "`suppress` can be at most 12000",
        ),
        (bgp("passive;"), 2, "needs an `ipv4` or `ipv6` block"),
        (
            "vrrp x { interface eth0; vrid 1; address 10.0.0.1 2001:db8::1; }".into(),
            2,
            "a `vrrp` block for each family",
        ),
        (
            "vrrp x { interface eth0; vrid 1; address 10.0.0.1; }\n\
             vrrp y { interface eth0; vrid 1; address 10.0.0.2; }"
                .into(),
            2,
            "same interface, vrid and family",
        ),
        (bgp("ipv4 {\nimport filter nope; }"), 5, "no filter `nope`"),
        (bgp("ipv4 {\nimport where\nbogus = 1; }"), 6, "bogus"),
        (
            bgp("ipv4 { import where bgp_med = $X; }"),
            4,
            "`$X` is not defined",
        ),
        (bgp("ipv4 { table master6; }"), 4, "holds ipv6 routes"),
        (
            "bgp x { local as 1; neighbor 10.0.0.2 as 2; ipv4 { import all; } }".into(),
            2,
            "export",
        ),
        (
            "bgp x { local as 1; neighbor range 10.0.0.0/8; ipv4; }".into(),
            2,
            "explicit import policy",
        ),
        (
            "bgp x { local 2001:db8::1 as 1; neighbor 10.0.0.2 as 1; ipv4; }".into(),
            2,
            "both be IPv4",
        ),
        (
            "bgp x { local as 1; neighbor 2001:db8::1%eth0 as 1; ipv4; }".into(),
            2,
            "only a link-local neighbor",
        ),
        (
            "bgp x { local as 1;\nneighbor fe80::1% as 1; ipv4; }".into(),
            3,
            "such as fe80::1%eth0",
        ),
        (
            "template bgp t { ipv4 { import all; } }\nbgp x from t { local as 1;\n\
             neighbor 10.0.0.2 as 1; ipv4 { import none; }\nipv4 { export none; } }"
                .into(),
            5,
            "already set on line 4",
        ),
        (
            "function g() { return true; }\nfilter f {\naccept;\nrejct;\n}".into(),
            5,
            "rejct",
        ),
        (
            "function g() {\nreturn bogus; }\nfilter f { accept; }".into(),
            3,
            "bogus",
        ),
        (
            "static s { ipv4;\nroute 10.0.0.1/24 blackhole; }".into(),
            3,
            "did you mean 10.0.0.0/24",
        ),
        (
            "static s { ipv4;\nroute 2001:db8::/32 blackhole; }".into(),
            3,
            "ipv4 `static s`",
        ),
        (
            "static a { ipv4; }\ndirect a { ipv4; }".into(),
            3,
            "already used on line 2",
        ),
        (
            "bfd b {\nneighbor 10.0.0.2 { min-tx 100; } }".into(),
            3,
            "with a unit",
        ),
        (
            "rpki r {\nroa 203.0.113.0/24 max 16 as 1; }".into(),
            3,
            "from 24 to 32",
        ),
        (
            "ospf o { version 3; transport udp :: port 1; area 0;\nbfd; ipv6; }".into(),
            3,
            "version 2",
        ),
        (
            "kernel a { ipv4; }\nkernel b { ipv4; }".into(),
            3,
            "duplicate kernel",
        ),
        ("static s {\nipv4;".into(), 2, "never closed"),
        ("protocol static { ipv4; }".into(), 2, "irisd convert"),
    ] {
        let e = IrisConfig::from_text(&format!("router-id 10.0.0.1;\n{text}")).expect_err(&text);
        let msg = e.to_string();
        let at = format!("<config>:{line}: ");
        assert!(
            msg.starts_with(&at) && msg.contains(want),
            "{text}\ngave: {msg}\nwanted {at}{want}"
        );
    }
}

#[test]
fn templates_defines_and_includes_combine() {
    let dir = std::env::temp_dir().join(format!("iris-native-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("peers")).unwrap();
    let main = dir.join("iris.conf");
    std::fs::write(
        &main,
        "router-id 10.0.0.1; define AS = 65001;
         template bgp ibgp { local as $AS; hold-time 30; ipv4 { next-hop-self; import all; export none; } }
         include \"peers/*.conf\";",
    )
    .unwrap();
    std::fs::write(
        dir.join("peers/a.conf"),
        "bgp a from ibgp { neighbor 10.0.0.2 as $AS; hold-time 60; ipv4 { export static; } }",
    )
    .unwrap();
    let cfg = IrisConfig::from_file(&main);
    std::fs::write(dir.join("peers/b.conf"), "\ninclude \"../iris.conf\";").unwrap();
    let cycle = IrisConfig::from_file(&main).unwrap_err().to_string();
    std::fs::remove_dir_all(&dir).unwrap();

    let cfg = cfg.unwrap();
    let ProtocolConfig::Bgp(a) = &cfg.protocols[0] else {
        panic!("expected bgp")
    };
    assert_eq!(
        (a.local_as, a.hold_time, a.next_hop_self),
        (65001, 60, true)
    );
    assert_eq!(a.import_filter.as_deref(), Some("all"));
    assert_eq!(a.export_filter.as_deref(), Some("bgp a ipv4 export"));
    assert!(
        cycle.contains("b.conf:2: ") && cycle.contains("includes itself"),
        "{cycle}"
    );
}

fn try_convert(name: &str, text: &str) -> Result<Conversion, ConfigError> {
    let path = std::env::temp_dir().join(format!("iris-{name}-{}.conf", std::process::id()));
    std::fs::write(&path, text).unwrap();
    let result = convert_bird_file(&path);
    std::fs::remove_file(&path).unwrap();
    result
}

/// What was not converted, as `line text`.
fn lossy(c: &Conversion) -> Vec<String> {
    let lossy = c.notes.iter().filter(|n| n.lossy);
    lossy
        .map(|n| format!("{} {}", n.at.rsplit(':').next().unwrap(), n.text))
        .collect()
}

/// Options that are not written must do what they do in BIRD, not take Iris's own defaults.
#[test]
fn converting_keeps_bird_defaults() {
    let out = try_convert(
        "defaults",
        r#"router id 10.0.0.1;
ipv4 table cust;
define limit = 24;
function valid(int limit) { return net.len <= limit && roa_check(r4, net, bgp_path.last) = ROA_VALID; }
filter checked { if valid(limit) then accept; reject; }
protocol pipe p { table master4; peer table cust; }
protocol kernel k { ipv4 { import none; export filter checked; }; }
protocol rpki r { remote 192.0.2.9 port 323; }
protocol bfd b { neighbor 10.0.0.2; }
template bgp t { local as 1; ipv4 { import limit 10; }; } # last { comment
protocol bgp ebgp from t {
    neighbor 10.0.0.2 as 2;
    ipv4 { import limit off; import filter checked; export where net ~ [ 10.0.0.0/8 ] # why
    ; };
}
protocol bgp ibgp from t { neighbor 10.0.0.3 as 1; ipv4 { table cust; import limit 20 action block; }; }
protocol bgp direct_ibgp from t { neighbor 10.0.0.4 as 1; direct; ipv4 { import limit 10 action warn; }; graceful restart; # end
}
protocol bgp ll1 { local as 1; neighbor fe80::1%wg1 as 2; ipv4 { import all; export all; }; }
protocol bgp ll2 { local as 1; neighbor fe80::1 as 2; interface "wg2"; ipv4 { import all; export all; }; }
protocol ospf o {
    area 0 {
        networks { 10.1.0.0/16; }; default cost 5;
        interface "eth0" { password "x"; };
    };
}
"#,
    )
    .unwrap();
    let cfg = IrisConfig::from_text(&out.text).unwrap_or_else(|e| panic!("{e}\n{}", out.text));
    let notes = lossy(&out);
    assert!(
        notes.len() == 3 && notes[0].contains("'k': its filter checks ROAs"),
        "{notes:?}"
    );
    assert!(
        notes[1..].iter().all(|n| n.contains("ospf 'o'")),
        "{notes:?}"
    );
    assert!(
        cfg.functions[0].contains("(int limit)") && cfg.filters["checked"].script.contains("(24)")
    );

    let mut bgp = Vec::new();
    for p in &cfg.protocols {
        match p {
            ProtocolConfig::Pipe(p) => assert_eq!(p.export_filter.as_deref(), Some("all")),
            ProtocolConfig::Kernel(k) => assert_eq!(k.scan_time_secs, 60),
            ProtocolConfig::Rpki(r) => assert_eq!((r.refresh_secs, r.retry_secs), (3600, 600)),
            ProtocolConfig::Bfd(b) => {
                let n = &b.neighbors[0];
                assert_eq!((n.min_tx_ms, n.min_rx_ms, n.multiplier), (100, 10, 5));
            }
            ProtocolConfig::Ospf(o) => {
                assert!(o.broadcast && o.auth_password.is_none());
                assert!(o.summaries.is_empty() && o.default_cost.is_none());
            }
            ProtocolConfig::Bgp(b) => bgp.push(b),
            other => panic!("unexpected {other:?}"),
        }
    }
    let [ebgp, ibgp, direct, ll1, ll2] = bgp[..] else {
        panic!("expected five bgp")
    };
    assert_eq!(ebgp.hold_time, 240);
    assert_eq!(ebgp.graceful_restart, GracefulRestart::Aware);
    assert!(ebgp.import_limit.is_none() && ebgp.rpki_reload);
    assert!(ebgp.igp_table.is_none() && ebgp.multihop.is_none());
    assert!(ibgp.import_limit.is_some() && !ibgp.rpki_reload);
    assert_eq!(ibgp.multihop, Some(64));
    assert_eq!(ibgp.igp_table.as_deref(), Some("cust"));
    assert!(direct.igp_table.is_none() && direct.multihop.is_none());
    assert_eq!(direct.graceful_restart, GracefulRestart::On);
    assert_eq!(ll1.peer_interface.as_deref(), Some("wg1"));
    assert_eq!(ll2.peer_interface.as_deref(), Some("wg2"));
}

#[test]
fn refuses_to_convert_a_file_with_unbalanced_braces() {
    for (text, want) in [
        ("router id 1.1.1.1;\n}", ":2: unexpected `}`"),
        (
            "router id 1.1.1.1;\nprotocol device {\n",
            ":2: `{` is never closed",
        ),
        (
            "router id 1.1.1.1;\nlog \"x;\n",
            ":2: string is never closed",
        ),
    ] {
        let e = try_convert("unbalanced", text).unwrap_err().to_string();
        assert!(e.contains(want), "{text}\ngave: {e}");
    }
    // Braces that balance overall can still leave a statement at a `}`.
    let c = try_convert(
        "misplaced",
        "router id 1.1.1.1;
protocol static s { ipv4 { import where net.len > 8 }; route 10.0.0.0/8 blackhole; }",
    )
    .unwrap();
    assert!(lossy(&c)[0].contains("missing ';'"), "{:?}", c.notes);
    assert!(c.text.contains("route 10.0.0.0/8"), "{}", c.text);
}

#[test]
fn converts_bird_and_lists_what_it_cannot() {
    let convert = |name: &str, text: &str| try_convert(name, text).unwrap();

    let clean = convert(
        "clean",
        r#"router id 10.0.0.1;
define MY_AS = 65001;
filter f {
    # don't break define expansion
    if bgp_path.last = MY_AS then reject;
    accept;
}
protocol device { }
template bgp t { local as MY_AS; ipv4 { next hop self; import keep filtered; }; }
protocol bgp up from t {
    neighbor 10.0.0.2 as 65002;
    ipv4 { import filter f; export where source = RTS_STATIC; };
    ipv6 { import all; export none; };
}
protocol direct { ipv4; ipv6; }
protocol static s { ipv6; route 2001:db8::/32 via fe80::1 % eth0; }
"#,
    );
    assert_eq!(lossy(&clean), [""; 0]);
    let cfg = IrisConfig::from_text(&clean.text).unwrap();
    assert_eq!(cfg.protocols.len(), 4);
    let ProtocolConfig::Bgp(up) = &cfg.protocols[0] else {
        panic!("expected bgp")
    };
    assert!(up.next_hop_self && up.keep_filtered);
    assert_eq!(up.secondary_next_hop_self, Some(false));
    assert!(cfg.filters["f"].script.contains("65001"));

    let partial = convert(
        "partial",
        "router id 10.0.0.1;
protocol bgp up {
    local as 1; neighbor 10.0.0.2 as 1;
    password \"s3cret\";
    ipv4 { import all; import limit 5 action restart; };
}
protocol static s { ipv4;
    route 10.1.0.0/16 blackhole { bgp_med = 5; };
    route 10.2.0.0/16 blackhole;
}
protocol rip r { ipv4; }
filter broken {
    nonsense;
}",
    );
    let notes = lossy(&partial);
    for want in [
        "4 unsupported bgp option 'password'",
        "5 'up' ipv4: import limit 5",
        "8 this route",
        "11 uns",
    ] {
        assert!(
            notes.iter().any(|n| n.starts_with(want)),
            "no {want:?} in {notes:?}"
        );
    }
    assert!(!partial.text.contains("s3cret") && partial.text.contains("route 10.2.0.0/16"));
    // The last note points at a line of the output.
    let at = partial
        .notes
        .last()
        .unwrap()
        .at
        .strip_prefix("output line ")
        .unwrap();
    let line: usize = at.parse().unwrap();
    assert_eq!(
        partial.text.lines().nth(line - 1).unwrap().trim(),
        "nonsense;"
    );
}
