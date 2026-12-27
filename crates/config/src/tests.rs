use super::*;

/// Every protocol, with every option away from its default.
const FULL: &str = r#"
router-id 10.0.0.1;
control-socket "/tmp/iris \"x\".ctl";
table main4 ipv4;
table main6 ipv6;
table cust4 ipv4;
let MY_AS = 65001;
let BOGONS = [ 10.0.0.0/8+,   # private
                  192.168.0.0/16{16,24} ];

function is_bogon() -> bool { return net ~ $BOGONS; }
filter upstream-in {
    # an unbalanced { and a quote in a comment: don't care
    if is_bogon() || bgp_path.last = $MY_AS then reject;
    accept;
}

static s4 {
    table cust4 { preference 50; keep-filtered; accept-limit 10 action warn; receive all; }
    route 198.51.100.0/24 via 10.0.0.2 interface eth0 weight 2 onlink via interface eth1;
    route 203.0.113.0/24 blackhole preference 7;
}
direct d6 { disabled; scan-interval 1m; interfaces "eth*" lo; exclude-interfaces docker0; table main6 { receive nothing; } }
kernel k4 {
    kernel-table 100; metric 64; scan-interval 5; learn; persist; ecmp-limit 8;
    preferred-source 192.0.2.7;
    table main4 { preference 11; receive all; send where proto != "k4"; }
}
pipe p { mode opaque; from cust4 to main4 nothing; from main4 to cust4 filter upstream-in; }
bgp up {
    local 192.0.2.1 as $MY_AS;
    neighbor 192.0.2.2 port 1790 as 65002;
    listen 192.0.2.1 port 1179; passive; hold-time 30; multihop 3; ttl-security; role rs-client;
    rr-cluster-id 1.2.3.4; enforce-first-as; allow-local-as 2; graceful-restart off;
    graceful-restart-time 60; graceful-shutdown; honor-graceful-shutdown; honor-blackhole; bfd; rpki-reload;
    damping { suppress 5000; reuse 700; half-life 10m; max-suppress-time 40m; monitor-only; }
    extended-next-hop; vpn ipv6 next-hop-self; segment-routing { global-block 900000-900999; prefix-sid 2001:db8::9/128 index 9 no-php; } password "s3 \"cret"; extended-messages; link-state; flowspec unchecked; aigp originate; prefer-older; srv6;
    allow-as-sets; previous-as 65009; send-hold-time 5m; label "a=b"; label "c \" d";
    table main4 {
        srv6-sid fc00::46; preference 120; next-hop-self; next-hop-keep; igp-table cust4; add-paths both;
        keep-filtered; accept-limit 1000; receive filter upstream-in; send only static, bgp;
    }
    table main6 {
        labeled; preference 90; next-hop-address 2001:db8::1; igp-table main6; add-paths rx;
        orf-send ::/0 max 48; orf-send 2001:db8::/32;
        accept-limit 5 action warn; receive filter { if net.len > 48 then reject; accept; } send nothing;
    }
}
bgp dyn {
    local as 1;//no space before this comment
    neighbor range 192.0.2.0/24; rs-client; rr-client; graceful-restart aware;
    graceful-notification; confederation 65000; confederation-member; aigp off;
    long-lived-graceful-restart; long-lived-stale-time 2h;
    table main6 { receive nothing; send nothing; orf-receive; } table main4 { receive nothing; send nothing; }
}
ospf o2 {
    stub-router;
    area 0 {
        interface eth0 {
            cost 7; hello-interval 5; priority 9; network-type broadcast; bfd;
            authentication hmac-sha384 key 7 "a\"b" extended-sequence;
        }
        interface "wg*" { network-type ptp; authentication md5 key 1 "k"; }
        interface lo { passive; authentication simple "k"; }
        network 10.1.0.0/24 cost 5;
    }
    area 1 { stub-area; default-cost 25; no-summary; interface eth1; range 10.2.0.0/16; }
    area 0.0.0.2 {
        nssa; always-translate; interface eth2;
        range 10.3.0.0/16 cost 9; range 10.4.0.0/16 hide;
    }
    area 3 {
        interface eth3; virtual-link 10.0.0.9;
        virtual-link 10.0.0.8 { hello-interval 5; dead-interval 60; authentication md5 key 1 "k"; }
    }
    table main4 { preference 151; receive all; send all; }
}
ospf o3 { version 3; area 0 { locator fc00::/64; locator fc00:1::/48; interface eth0 { instance 5; dead-interval 99; authentication hmac-sha256 key 1 "k"; } } table main6; }
bgp ao {
    local as 65001; neighbor 192.0.2.3 as 65001;
    tcp-ao aes-128-cmac key 1 "new"; tcp-ao hmac-sha256 key 2 "old" receive-id 3; table main4;
}
bfd b { listen :: port 3785; neighbor 10.0.0.2 { min-tx 300ms; min-rx 1s; multiplier 5; authentication simple key 0 "x"; demand 5s; } neighbor 10.0.0.3 { echo; interface eth0; }
    neighbor 10.0.0.3 { } authentication meticulous-sha1 key 255 "y z"; demand 1m; }
rpki r2 {
    server rpki.example.net; refresh 60 keep; expire 1h; min-version 1; ignore-max-length;
    roa-table t4; roa-table t6;
    ssh { user rpki; private-key "/etc/iris/key"; known-hosts "/etc/iris/known hosts"; }
}
rpki r { server 192.0.2.9; refresh 60; retry 10; roa 203.0.113.0/24 as 0; roa 10.0.0.0/8 max 24 as 1; router-key 1 "/etc/iris/as1 public.pem"; }
mrt m { table cust4; file "/tmp/%Y.mrt"; interval 1h; local-as 1; }
bmp t { table main4; collector 192.0.2.9 port 11019; system-name "core 1"; local-as 1; loc-rib; adj-rib-in; adj-rib-out; statistics-interval 1m; }
aggregate a {
    local-as 1; summary 10.0.0.0/8 { preference 5; as-set; summary-only; min-contributors 2; }
    table main4 { preference 191; receive all; send all; }
}
vrrp v4 {
    interface eth0.10; vrid 5; address 10.0.0.1 10.0.0.2; address 10.0.0.3; priority 255;
    interval 2s; preempt off; version 2;
}
vrrp v6 { interface eth0.10; vrid 5; address 2001:db8::1; interval 250ms; }
babel l {
    listen ::; hello-interval 2; update-interval 8; accept-unauthenticated;
    authentication hmac-sha256 "new"; authentication blake2s128 "old";
    neighbor fe80::2%3 port 7000 { gateway 10.0.0.9; interface eth0; rx-cost 5; delay-cost 150 max 2s; }
    table main6 { preference 131; receive all; send all; }
}
bgp ll { local fe80::1 as 1; neighbor fe80::2%wg-peer0 port 1790 as 1; bgpsec { key "/etc/iris/key.pem"; send-only; transparent-neighbor; } table main4; }
ldp l1 { targeted;
    keepalive-time 60; prefer-ipv4; interface eth*; interface wg0 { hello-interval 2; hold-time 9; }
    neighbor 10.0.0.2 { password "x y"; }
    table main6 { transport-address 2001:db8::1; } table main4 { send where net.len = 32; }
}
flowspec flows { nftables; rule { destination 192.0.2.0/24; protocol tcp; port 80 1000-2000; tcp-flags syn&!ack rst; then rate 125000 mark 10 continue; }
  rule { source 2001:db8::/32; flow-label >5&!=9; then discard; } rule { family ipv4; fragment later first/last; length <=60 >=1400; then packet-rate 100 redirect 65001:7 redirect 10.0.0.9 sample; }
  rule { destination ::1:0/64-112; then accept; } }
static in-blue { vrf blue; table main4; route 192.0.2.0/24 via 10.0.0.1; } bfd in-blue-bfd { vrf blue; }
kernel out { vrf default; kernel-table 77; table main4 { receive nothing; send all; } }
ospf o5 { version 3; fast-reroute; spf-delay { initial 10ms; learn 1s; hold-down 20s; } area 0 { interface eth0 { network-type nbma; neighbor fe80::2; neighbor fe80::3; bfd { strict; } graceful-shutdown; } interface eth1 { instance 70; network-type ptmp; ldp-sync; } } area 1 { interface eth1 { multi-area; } } table main4; }
ospf o4 { link-state instance 9; segment-routing { global-block 17000-17999; prefix-sid 10.9.0.1/32 index 0 no-php; prefix-sid 10.9.0.2/32 index 7 explicit-null; prefix-sid 10.9.1.0/24 index 8; } area 0 { interface lo; } table main4; }
srv6 { interfaces eth0; sid fc00::1 end; sid fc00::2 end-x via 2001:db8::2 interface eth0; sid fc00:1:5:e000:: end-x via 2001:db8::3 next-csid block 32 node 16 function 16; sid fc00::3 end-dx4 via 10.0.0.2; sid fc00::4 end-dt4 table 10; sid fc00::6 end-dt6 table 254; sid fc00::46 end-dt46 table 11; }
static seg { table main4; route 10.8.0.0/16 via fe80::1 interface eth0 segments fc00:2::1 fc00:3::1 preference 7; }
mpls { interfaces eth* wg0; labels 30000-39999; route 100 via 10.0.0.2 interface eth0 label 200/300; route 101 local; }
static sadr { table main6; route 2001:db8:2::/48 via fe80::1 interface eth0 label 100/200 via fe80::2 interface eth0; route 2001:db8::/32 from 2001:db8:1::/48 via fe80::1 interface eth0; }
"#;

#[test]
fn every_option_survives_being_written_out_and_read_back() {
    let cfg = IrisConfig::from_text(FULL).unwrap();
    assert_eq!(cfg.protocols.len(), 28);
    let text = emit::emit(&cfg);
    let again = IrisConfig::from_text(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    assert_eq!(changed(&cfg, &again), [""; 0], "{text}");

    let ProtocolConfig::Bgp(up) = &cfg.protocols[4] else {
        panic!("expected bgp")
    };
    assert_eq!((up.local_as, up.peer_port, up.hold_time), (65001, 1790, 30));
    assert_eq!(up.table, "main4");
    assert_eq!(up.secondary_table.as_deref(), Some("main6"));
    assert_eq!(
        up.secondary_next_hop_self,
        Some(NextHopScope::Never),
        "families must not share options"
    );
    let ProtocolConfig::Bgp(dynamic) = &cfg.protocols[5] else {
        panic!("expected bgp")
    };
    assert_eq!(
        dynamic.table, "main6",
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
    let eth0 = &o2.areas[0].interfaces[0];
    assert_eq!(eth0.dead_interval_secs, 20, "four hellos by default");
    let ProtocolConfig::Bgp(ll) = &cfg.protocols[18] else {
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
        (bgp("hold-tme 30; table main4;"), 4, "did you mean `hold-time`"),
        (bgp("passwords \"x\"; table main4;"), 4, "did you mean `password`"),
        (bgp("password \"\"; table main4;"), 2, "1 to 80 bytes"),
        (
            bgp("password \"a\"; tcp-ao hmac-sha1 key 1 \"b\"; table main4;"),
            2,
            "either `password` or `tcp-ao`",
        ),
        (bgp("confederation-member; table main4;"), 2, "`confederation <asn>`"),
        ("ldp l { vrf a; interface e; table main4; }".into(), 2, "cannot be in a VRF"),
        ("kernel k { vrf a; table main4; }".into(), 2, "`kernel-table` of its VRF"),
        ("flowspec f { rule { port 1; then discard; } }".into(), 2, "needs `family"),
        (bgp("srv6; table main4 { receive all; send all; srv6-sid fc00::1; }"), 4, "has no segment fc00::1 that unwraps ipv4"),
        (bgp("table main4 { receive all; send all; srv6-sid fc00::1; }"), 2, "needs `srv6;`"),
        (
            bgp("graceful-restart off; long-lived-graceful-restart aware; table main4;"),
            2,
            "needs `graceful-restart`",
        ),
        (
            "bgp a { local as 1; neighbor fe80::1%a as 1; password \"x\"; table main6; }
bgp b { local as 1; neighbor fe80::1%b as 1; table main6; }"
                .into(),
            2,
            "the same `password` or",
        ),
        (
            "ospf o { area 1 { nssa; stub-area; interface e; } table main4; }".into(),
            2,
            "either a `stub-area` or an `nssa`",
        ),
        (bgp("hold-time 30\npassive;\ntable main4;"), 5, "is a `;` missing"),
        (
            bgp("passive;\npassive off; table main4;"),
            5,
            "already set on line 4",
        ),
        (bgp("hold-time 99999; table main4;"), 4, "`99999` is not"),
        (bgp("hold-time 2; table main4;"), 2, "RFC 4271"),
        (bgp("damping; table main4;"), 2, "only works with eBGP"),
        (
            "bgp x { local as 1; neighbor 10.0.0.2 as 2; table main4 { receive all; send nothing; }\n\
             damping { suppress 12001; } }"
                .into(),
            2,
            "`suppress` can be at most 12000",
        ),
        (bgp("passive;"), 2, "needs a `table <name>;`"),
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
        (bgp("table main4 {\nreceive filter nope; }"), 5, "no filter `nope`"),
        (bgp("table main4 {\nreceive where\nbogus = 1; }"), 6, "bogus"),
        (
            bgp("table main4 { receive where bgp_med = $X; }"),
            4,
            "`$X` is not defined",
        ),
        (bgp("table main4 { igp-table main6; }"), 4, "holds ipv6 routes"),
        (
            "bgp x { local as 1; neighbor 10.0.0.2 as 2; table main4 { receive all; } }".into(),
            2,
            "needs a `send` policy",
        ),
        (
            "bgp x { local as 1; neighbor range 10.0.0.0/8; table main4; }".into(),
            2,
            "needs a `receive` policy",
        ),
        (
            "bgp x { local 2001:db8::1 as 1; neighbor 10.0.0.2 as 1; table main4; }".into(),
            2,
            "both be IPv4",
        ),
        (
            "bgp x { local as 1; neighbor 2001:db8::1%eth0 as 1; table main4; }".into(),
            2,
            "only a link-local neighbor",
        ),
        (
            "bgp x { local as 1;\nneighbor fe80::1% as 1; table main4; }".into(),
            3,
            "such as fe80::1%eth0",
        ),
        (
            "template bgp t { table main4 { receive all; } }\nbgp x from t { local as 1;\n\
             neighbor 10.0.0.2 as 1; table main4 { receive nothing; }\ntable main4 { send nothing; } }"
                .into(),
            5,
            "already is the ipv4 table `main4` on line 4",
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
            "static s { table main4;\nroute 10.0.0.1/24 blackhole; }".into(),
            3,
            "did you mean 10.0.0.0/24",
        ),
        (
            "static s { table main4;\nroute 2001:db8::/32 blackhole; }".into(),
            3,
            "the ipv4 table of `static s`",
        ),
        (
            "static a { table main4; }\ndirect a { table main4; }".into(),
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
            "ospf o { version 3; area 0 { interface e {\nauthentication md5 key 1 \"x\"; } } table main6; }".into(),
            3,
            "OSPFv3 needs one of the HMAC types",
        ),
        (
            "ospf o { area 0 { interface e;\nlocator fc00::/64; } table main4; }".into(),
            3,
            "SRv6 needs OSPF version 3",
        ),
        (
            "ospf o { version 3; area 0 { interface e;\nlocator fc00::/64; locator fc00::/64; } table main6; }"
                .into(),
            3,
            "cannot be a locator, or already is one",
        ),
        (
            "kernel a { table main4; }\nkernel b { table main4; }".into(),
            3,
            "duplicate kernel",
        ),
        (
            "kernel a { preferred-source 2001:db8::1; table main4; }".into(),
            2,
            "`preferred-source` cannot be 2001:db8::1",
        ),
        (
            "ospf o { area 0 { interface e {\nauthentication sha256 key 1 \"x\"; } } table main4; }"
                .into(),
            3,
            "one of hmac-sha1, hmac-sha256",
        ),
        (
            "ospf o { area 0 { interface e {\nauthentication simple \"123456789\"; } } table main4; }"
                .into(),
            3,
            "1 to 8 bytes",
        ),
        (
            "bfd b {\nauthentication sha1 \"x\"; }".into(),
            3,
            "expected `key <id> \"password\"`",
        ),
        ("static s {\ntable main4;".into(), 2, "never closed"),
        ("\ndefine A = 1;".into(), 3, "`define` is now written `let`"),
        ("let A 1;".into(), 2, "expected `let NAME = value;`"),
        ("let A = 1;\nlet A = 2;".into(), 3, "`A` is already defined"),
        (bgp("ipv4;"), 4, "now written `table <name> { ... }` with the name of an IPv4"),
        (bgp("table main4 { import all; }"), 4, "now written `receive`"),
        (bgp("table main4 { import-limit 5; }"), 4, "now written `accept-limit`"),
        (bgp("table main4 { export-limit 5; }"), 4, "now written `send-limit`"),
        ("pipe p { table main4; }".into(), 2, "now written `from <table> to"),
        (bgp("table main4 { receive none; }"), 4, "now written `nothing`"),
        (bgp("table main4 { send only static bgp; }"), 4, "put commas between"),
        (bgp("table main4 { send only statik; }"), 4, "did you mean `static`"),
        (bgp("table main5;"), 4, "did you mean `main"),
        (bgp("table x;"), 4, "create it with `table x ipv4;`"),
        (
            bgp("table main4;\ntable other;") + "\ntable other ipv4;",
            5,
            "already is the ipv4 table `main4` on line 4",
        ),
        ("pipe p { mode opaque; }".into(), 2, "needs `from <table> to"),
        (
            "table a ipv4; pipe p {\nfrom main4 to a all;\nfrom main4 to a all; }".into(),
            4,
            "the only other way possible here is `from a to main4`",
        ),
    ] {
        let e = IrisConfig::from_text(&format!("router-id 10.0.0.1; table main4 ipv4; table main6 ipv6;\n{text}")).expect_err(&text);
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
        "router-id 10.0.0.1; let AS = 65001; table main4 ipv4;
         template bgp ibgp { local as $AS; hold-time 30; table main4 { next-hop-self; receive all; send nothing; } }
         include \"peers/*.conf\";",
    )
    .unwrap();
    std::fs::write(
        dir.join("peers/a.conf"),
        "bgp a from ibgp { neighbor 10.0.0.2 as $AS; hold-time 60; table main4 { send only static; } }",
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
        (65001, 60, NextHopScope::Always)
    );
    assert_eq!(a.import_filter.as_deref(), Some("all"));
    assert_eq!(a.export_filter.as_deref(), Some("bgp a table main4 send"));
    assert!(
        cycle.contains("b.conf:2: ") && cycle.contains("includes itself"),
        "{cycle}"
    );
}

#[test]
fn templates_can_be_used_with_other_tables() {
    let cfg = IrisConfig::from_text(
        "router-id 10.0.0.1;
         template bgp t { local as 1; extended-next-hop; table main4 { receive all; preference 7; } }
         bgp a from t { neighbor 10.0.0.2 as 1; table cust4 { igp-table cust4; send only static, bgp; } }
         bgp b from t { neighbor 10.0.0.3 as 1; }
         pipe p { from main4 to cust4 all; }
         table main4 ipv4; table cust4 ipv4; table main6 ipv6;",
    )
    .unwrap();
    let ProtocolConfig::Bgp(a) = &cfg.protocols[0] else {
        panic!("expected bgp")
    };
    assert_eq!((a.table.as_str(), a.preference), ("cust4", 7));
    assert_eq!(a.import_filter.as_deref(), Some("all"));
    assert_eq!(a.secondary_table, None);
    assert_eq!(a.other_table.as_deref(), Some("main6"));
    let ProtocolConfig::Bgp(b) = &cfg.protocols[1] else {
        panic!("expected bgp")
    };
    assert_eq!(b.other_table, None, "or a new table would restart it");
    let ProtocolConfig::Pipe(p) = &cfg.protocols[2] else {
        panic!("expected a pipe")
    };
    assert_eq!((&*p.table, &*p.peer_table), ("main4", "cust4"));
    assert_eq!(p.export_filter.as_deref(), Some("all"));
    assert_eq!(p.import_filter.as_deref(), Some("nothing"));
    assert_eq!(cfg.main_table(AddrFamily::Ipv4), Some("main4"));
    let text = cfg.to_text();
    assert!(text.contains("send only static, bgp;"), "{text}");
}

#[test]
fn differences_are_shown_like_a_file() {
    let config = |hold: &str, rest: &str| {
        let text = format!(
            r#"router-id 10.0.0.1; table main4 ipv4;
bgp a {{ local as 1; neighbor 10.0.0.2 as 2; hold-time {hold}; password "secret {hold}";
    table main4 {{ receive all; send nothing; preference {hold}; }} }}
{rest}"#
        );
        IrisConfig::from_text(&text).unwrap()
    };
    let old = config(
        "30",
        "static s { table main4; route 10.0.0.0/8 blackhole; }\ndirect d { table main4; }",
    );
    let same = config(
        "30",
        "direct d { table main4; } static s { route 10.0.0.0/8 blackhole; table main4; }",
    );
    assert_eq!(differences(&old, &same), "");
    let new = config("60", "direct d { table main4; }\nfilter f { accept; }");
    let expected = r#"  bgp a {
-     password "***";
-     hold-time 30;
+     password "***";
+     hold-time 60;
      table main4 {
-         preference 30;
+         preference 60;
      }
  }
- static s {
-     table main4;
-     route 10.0.0.0/8 blackhole;
- }
+ filter f {
+     accept;
+ }
"#;
    assert_eq!(differences(&old, &new), expected);
}

#[test]
fn rift_survives_writing_and_reading() {
    let text = "router-id 10.0.0.1;\n\ntable main4 ipv4;\ntable main6 ipv6;\n\nrift r {\n    level top-of-fabric;\n    \
        system-id 0000.0000.0a00.0001;\n    hostname \"top1\";\n    pod 3;\n    overload;\n    \
        flood-reduction off;\n    discard-default off;\n    holding-time 6;\n    \
        lifetime 86400;\n    \
        authentication hmac-sha256 key 1 \"secret\";\n    \
        authentication hmac-sha512 key 255 \"another\";\n    \
        origin-authentication hmac-sha256 key 65536 \"secret\";\n    \
        interface eth* {\n        metric 10;\n        bandwidth 10000;\n        bfd;\n    }\n    \
        interface lo {\n        passive;\n    }\n    table main4;\n    table main6 {\n        \
        preference 130;\n    }\n}\n";
    let written = IrisConfig::from_text(text).unwrap().to_text();
    assert_eq!(written, text);
    for (inside, problem) in [
        ("table main4;", "needs `interface"),
        ("interface e*;", "needs a `table"),
        (
            "interface e*; table main4; level top;",
            "expected `top-of-fabric`",
        ),
        ("interface e*; table main4; level 25;", "0 to 24"),
        (
            "interface e*; table main4; system-id 1;",
            "a system ID such as",
        ),
        (
            "interface e*; table main4; authentication hmac-sha256 key 256 \"x\";",
            "1 to 255",
        ),
        (
            "interface e*; table main4; authentication hmac-sha1 key 1 \"x\";",
            "one of",
        ),
    ] {
        let error = IrisConfig::from_text(&format!(
            "router-id 10.0.0.1; table main4 ipv4; table main6 ipv6; \
             rift r {{ {inside} }}"
        ));
        let error = error.unwrap_err().to_string();
        assert!(error.contains(problem), "{inside}: {error}");
    }
}

#[test]
fn vpns_have_targets_and_belong_to_a_vrf() {
    let vpn = |inside: &str| {
        format!(
            "router-id 10.0.0.1; table red4 ipv4; table red6 ipv6;\
             srv6 {{ sid fc00::46 end-dt46 table 10; sid fc00::4 end-dt4 table 10; }}\
             l3vpn v {{ {inside} }}"
        )
    };
    let channels = "table red4 { send all; } table red6;";
    let good = vpn(&format!(
        "vrf red; rd 65001:1; target 65001:1 10.0.0.1:2; receive-target 65001:9; srv6-sid fc00::46;\
         {channels}"
    ));
    let cfg = IrisConfig::from_text(&good).unwrap();
    let ProtocolConfig::More(v) = &cfg.protocols[0] else {
        panic!("{cfg:?}");
    };
    let more::MoreKind::L3vpn(c) = &v.kind else {
        panic!("{v:?}");
    };
    let own = [0x0002_fde9_0000_0001, 0x0102_0a00_0001_0002];
    assert_eq!(c.export_targets, own.into());
    assert_eq!(c.import_targets.len(), 3);
    assert_eq!(
        c.sid.as_ref().unwrap().action.to_string(),
        "end-dt46 table 10"
    );
    let text = cfg.to_text();
    assert!(
        text.contains("receive-target 65001:1 65001:9 10.0.0.1:2;"),
        "{text}"
    );
    assert_eq!(IrisConfig::from_text(&text).unwrap().to_text(), text);
    for (inside, problem) in [
        (
            format!("rd 65001:1; target 65001:1; {channels}"),
            "needs `vrf",
        ),
        (
            format!("vrf red; target 65001:1; {channels}"),
            "needs an `rd",
        ),
        (
            format!("vrf red; rd 65001:1; {channels}"),
            "needs a `target",
        ),
        (
            "vrf red; rd 65001:1; target 65001:1;".into(),
            "needs a `table",
        ),
        (
            format!("vrf red; rd 65001; target 65001:1; {channels}"),
            "route distinguisher",
        ),
        (
            format!("vrf red; rd 1:1; target 1:1; srv6-sid fc00::4; {channels}"),
            "unwraps ipv6",
        ),
    ] {
        let error = IrisConfig::from_text(&vpn(&inside))
            .unwrap_err()
            .to_string();
        assert!(error.contains(problem), "{error}");
    }

    let text = "router-id 10.0.0.1;\n\nl3vpn red {\n    vrf red;\n    rd 65001:1;\n    \
                target 65001:1;\n    vxlan vx10;\n    table red4 {\n        send all;\n    }\n}\n\nevpn e {\n    as 65001;\n    interface vx*;\n    \
                advertise-gateway;\n    multicast-proxy;\n    without-tunnels;\n    vni 100 {\n        rd 10.0.0.1:7;\n        \
                receive-target 65001:1 65001:2;\n        send-target 65001:1;\n        \
                vlan 10;\n    }\n    network 200 {\n        mpls m200;\n    }\n    \
                segment bond0 {\n        esi 03:44:38:39:ff:ff:01:00:00:01;\n        \
                single-active;\n        election preference 7;\n    }\n}\n";
    let text = text.replacen("\n\n", "\n\ntable red4 ipv4;\n\n", 1);
    assert_eq!(IrisConfig::from_text(&text).unwrap().to_text(), text);
    for (inside, problem) in [
        ("", "needs `as"),
        ("vni 7;", "for vni 7"),
        ("as 1; vni 7; vni 7;", "already there"),
        ("as 1; vrf red;", "belongs to no VRF"),
        ("as 1; network 7;", "needs `mpls"),
        (
            "as 1; segment a { esi 00:00:00:00:00:00:00:00:00:00; }",
            "needs `esi",
        ),
        ("as 1; segment a { esi 1:2; }", "ten hexadecimal"),
        ("as 1; table main4;", "does not exchange"),
    ] {
        let error = IrisConfig::from_text(&format!(
            "router-id 10.0.0.1; table main4 ipv4; table main6 ipv6; \
             evpn e {{ {inside} }}"
        ));
        let error = error.unwrap_err().to_string();
        assert!(error.contains(problem), "{error}");
    }

    let text = "router-id 10.0.0.1;\n\nsr-policy p {\n    policy west {\n        \
                color 100;\n        endpoint 10.0.0.9;\n        headend 10.0.0.1 10.0.0.2;\n        \
                binding 900 only;\n        drop-if-invalid;\n        path {\n            \
                segments 16001 16002 weight 3;\n            segments fc00::1 fc00::2;\n            segments fc00:0:1:: fc00:0:2:: \
                next-csid block 32 node 16 weight 2;\n            segments fc00:0:1:1:: \
                fc00:0:1:2:: replace-csid block 48 node 0 function 16;\n        \
                }\n        path other {\n            preference 50;\n            \
                segments 16003;\n        }\n    }\n    policy east {\n        \
                color 101;\n        endpoint 10.0.0.9;\n        path {\n            \
                pce srv6;\n            exclude 1 2;\n            include-any 3;\n        \
                }\n    }\n}\n";
    assert_eq!(IrisConfig::from_text(text).unwrap().to_text(), text);
    for (inside, problem) in [
        (
            "policy a { endpoint ::; path { segments 16; } }",
            "needs `color",
        ),
        (
            "policy a { color 1; path { segments 16; } }",
            "needs `endpoint",
        ),
        ("policy a { color 1; endpoint ::; }", "needs a `path`"),
        (
            "policy a { color 1; endpoint ::; path; }",
            "needs either `segments",
        ),
        (
            "policy a { color 1; endpoint ::; path { segments 16 ::1; } }",
            "both labels",
        ),
        (
            "policy a { color 1; endpoint ::; path { segments 3; } }",
            "16",
        ),
        (
            "policy a { color 1; endpoint ::; path { segments 16; } }
             policy b { color 1; endpoint ::; path { segments 16; } }",
            "of another policy",
        ),
    ] {
        let text = format!(
            "router-id 10.0.0.1; table main4 ipv4; table main6 ipv6; \
             sr-policy p {{ {inside} }}"
        );
        let error = IrisConfig::from_text(&text).unwrap_err().to_string();
        assert!(error.contains(problem), "{error}");
    }

    let text = "router-id 10.0.0.1;\n\ntable main6 ipv6;\n\nospf o {\n    version 3;\n    \
                traffic-engineering fc00::1;\n    flex-algorithm 128 {\n        \
                priority 9;\n        metric delay;\n        exclude 1 2;\n        \
                include-any 3;\n        include-all 4;\n        exclude-srlg 70000;\n        \
                prefix-metric;\n    }\n    flex-algorithm 129;\n    segment-routing {\n        \
                prefix-sid fc00::1/128 index 1;\n        \
                prefix-sid fc00::1/128 index 2 algorithm 128 no-php;\n    }\n    \
                area 0.0.0.0 {\n        locator fc00:1::/48 algorithm 129;\n        \
                interface eth0 {\n            te {\n                metric 5;\n                \
                groups 1 40;\n                srlg 7;\n                delay 100 200;\n                \
                bandwidth 1000;\n                reservable 800;\n            }\n        }\n    \
                }\n    table main6;\n}\n";
    assert_eq!(IrisConfig::from_text(text).unwrap().to_text(), text);
    for (inside, problem) in [
        ("flex-algorithm 128;", "needs `segment-routing`"),
        (
            "segment-routing { prefix-sid 1.1.1.1/32 index 1 algorithm 128; }",
            "needs `flex",
        ),
        ("traffic-engineering ::1;", "IPv4 address"),
        ("area 0 { interface a { te; } }", "te"),
        ("area 0 { interface a { te { delay 9 5; } } }", "9"),
    ] {
        let text = format!(
            "router-id 10.0.0.1; table main4 ipv4; table main6 ipv6; \
             ospf o {{ {inside} table main4; }}"
        );
        let error = IrisConfig::from_text(&text).unwrap_err().to_string();
        assert!(error.contains(problem), "{error}");
    }

    let text = "router-id 10.0.0.1;\n\ntable main4 ipv4;\n\nrsvp r {\n    address 10.9.0.1;\n    refresh 10;\n    \
                hello 5;\n    refresh-reduction off;\n    node-hello 3;\n    interface eth0 {\n        bandwidth 800;\n    }\n    \
                interface wg*;\n    tunnel west {\n        to 10.9.0.4;\n        \
                bandwidth 100;\n        priority 6 3;\n        \
                path 10.0.0.2 loose 10.9.0.3;\n        exclude 1 31;\n        \
                fast-reroute node bandwidth;\n        \
                route 10.20.0.0/16;\n    }\n    tunnel other {\n        \
                to 10.9.0.5;\n        pce;\n    }\n    table main4 {\n        preference 90;\n    }\n}\n";
    assert_eq!(IrisConfig::from_text(text).unwrap().to_text(), text);
    for (inside, problem) in [
        ("tunnel a { to 1.1.1.1; } table main4;", "needs `interface"),
        ("interface a; tunnel a; table main4;", "needs `to"),
        (
            "interface a; tunnel a { to 1.1.1.1; priority 3 4; } table main4;",
            "3",
        ),
        (
            "interface a; tunnel a { to 1.1.1.1; exclude 32; } table main4;",
            "0 to 31",
        ),
        (
            "interface a; tunnel a { to 1.1.1.1; pce; path 2.2.2.2; } table main4;",
            "not both",
        ),
        (
            "interface a; tunnel a { to 1.1.1.1; fast-reroute link; } table main4;",
            "`node` and `bandwidth`",
        ),
        ("interface a; table main6;", "only deals with IPv4"),
    ] {
        let error = IrisConfig::from_text(&format!(
            "router-id 10.0.0.1; table main4 ipv4; table main6 ipv6; \
             rsvp r {{ {inside} }}"
        ));
        let error = error.unwrap_err().to_string();
        assert!(error.contains(problem), "{error}");
    }

    let text = "router-id 10.0.0.1;\n\ntable main4 ipv4;\ntable main6 ipv6;\n\nrip r {\n    vrf red;\n    update-interval 10;\n    \
                timeout 40;\n    garbage-time 20;\n    interface eth0 {\n        metric 2;\n        \
                split-horizon off;\n        authentication md5 key 1 \"a\";\n        \
                authentication hmac-sha256 key 2 \"b\";\n    }\n    interface eth1 {\n        \
                passive;\n        split-horizon on;\n        authentication simple \"c\";\n    \
                }\n    interface wg*;\n    table main4;\n}\n\nrip ng {\n    interface eth0;\n    \
                table main6 {\n        preference 90;\n    }\n}\n";
    assert_eq!(IrisConfig::from_text(text).unwrap().to_text(), text);
    for (inside, problem) in [
        ("table main4;", "needs `interface"),
        (
            "interface a; table main4; table main6;",
            "one address family",
        ),
        (
            "interface a { authentication simple x; } table main6;",
            "RIPng has no",
        ),
        (
            "interface a { authentication simple x; authentication md5 key 1 y; } table main4;",
            "together",
        ),
        ("interface a; timeout 20; table main4;", "longer"),
    ] {
        let error = IrisConfig::from_text(&format!(
            "router-id 10.0.0.1; table main4 ipv4; table main6 ipv6; \
             rip r {{ {inside} }}"
        ));
        let error = error.unwrap_err().to_string();
        assert!(error.contains(problem), "{error}");
    }

    let text = "router-id 10.0.0.1;\n\ntable main4 ipv4;\ntable main6 ipv6;\n\nisis i {\n    area 49.0001.02;\n    area 47;\n    \
                system-id 0100.0000.0001;\n    level 1 2;\n    hostname \"a b\";\n    \
                multi-topology;\n    metric-style both;\n    \
                authentication hmac-sha1 key 300 \"x\";\n    \
                authentication hmac-sha256 key 1 \"y\";\n    \
                area-authentication hmac-md5 \"z\";\n    overload;\n    \
                overload-at-start 60;\n    lifetime 3600;\n    refresh 1000;\n    \
                lsp-size 1400;\n    leak 10.0.0.0/8 2001:db8::/32;\n    \
                traffic-engineering 10.9.0.1;\n    spf-delay {\n        initial 10ms;\n    }\n    \
                interface eth0 {\n        level 1;\n        network-type ptp;\n        \
                metric 20;\n        priority 3;\n        hello-interval 1;\n        \
                hello-multiplier 4;\n        padding off;\n        bfd {\n            \
                multiplier 5;\n        }\n        authentication simple \"w\";\n        \
                te {\n            metric 5;\n        }\n    }\n    interface lo {\n        \
                passive;\n    }\n    table main4 {\n        preference 90;\n    }\n    table main6;\n}\n";
    assert_eq!(IrisConfig::from_text(text).unwrap().to_text(), text);
    for (inside, problem) in [
        ("interface a; table main4;", "needs `area"),
        ("area 49.1; interface a; table main4;", "49.0001"),
        ("area 49; table main4;", "needs `interface"),
        ("area 49; interface a { level 1; } table main4;", "not in"),
        (
            "area 49; interface a; leak 10.0.0.0/8; table main4;",
            "level 1 2",
        ),
        (
            "area 49; interface a; lifetime 60; refresh 90; table main4;",
            "shorter",
        ),
        (
            "area 49; interface a { te { metric 5; } } table main4;",
            "traffic-eng",
        ),
        (
            "area 49; interface a; authentication simple x; authentication hmac-md5 y; table main4;",
            "together",
        ),
    ] {
        let error = IrisConfig::from_text(&format!(
            "router-id 10.0.0.1; table main4 ipv4; table main6 ipv6; \
             isis i {{ {inside} }}"
        ));
        let error = error.unwrap_err().to_string();
        assert!(error.contains(problem), "{error}");
    }

    let text = "router-id 10.0.0.1;\n\ntable main4 ipv4;\n\npim p {\n    rendezvous-point 10.9.0.1 {\n        \
                group 239.0.0.0/8 238.0.0.0/8;\n    }\n    rendezvous-point 10.9.0.2;\n    \
                source-specific 232.1.0.0/16;\n    shortest-path off;\n    join-interval 30;\n    \
                keepalive 100;\n    register-source 10.9.0.3;\n    interface eth0 {\n        \
                dr-priority 5;\n        hello-interval 10;\n        passive;\n        igmp {\n            \
                version 2;\n            query-interval 60;\n            response-interval 5;\n            \
                robustness 3;\n            last-member-interval 2;\n        }\n    }\n    \
                interface eth1 {\n        igmp;\n    }\n    interface eth2;\n    msdp {\n        \
                address 10.9.0.1;\n        originator 10.9.0.3;\n        peer 10.9.0.4 {\n            \
                mesh-group x;\n            default;\n            password \"y\";\n        }\n        \
                peer 10.9.0.5;\n    }\n    table main4;\n}\n";
    assert_eq!(IrisConfig::from_text(text).unwrap().to_text(), text);
    for (inside, problem) in [
        ("table main4;", "needs `interface"),
        ("interface a; table main4; table main6;", "either"),
        (
            "interface a; table main4 { preference 5; }",
            "has no options",
        ),
        (
            "interface a; rendezvous-point 2001:db8::1; table main4;",
            "cannot be",
        ),
        ("interface a { mld; } table main4;", "`igmp`"),
        (
            "interface a; source-specific 10.0.0.0/8; table main4;",
            "no range",
        ),
        (
            "interface a; msdp { address 10.0.0.1; } table main4;",
            "peer",
        ),
        (
            "interface a; msdp { address 10.0.0.1; peer 10.0.0.2; } table main6;",
            "only for",
        ),
        ("interface a; vrf x; table main4;", "VRF"),
    ] {
        let error = IrisConfig::from_text(&format!(
            "router-id 10.0.0.1; table main4 ipv4; table main6 ipv6; \
             pim p {{ {inside} }}"
        ));
        let error = error.unwrap_err().to_string();
        assert!(error.contains(problem), "{error}");
    }

    let text = "router-id 10.0.0.1;\n\ntable main4 ipv4;\n\nnhrp n {\n    interface gre1;\n    \
                server 10.255.0.1 at 192.0.2.1;\n    peer 10.255.0.9 at 192.0.2.9;\n    \
                source 192.0.2.2;\n    holding-time 600;\n    password \"abc\";\n    unique;\n    \
                shortcut off;\n    redirect;\n    table main4 {\n        preference 211;\n    }\n}\n";
    assert_eq!(IrisConfig::from_text(text).unwrap().to_text(), text);
    for (inside, problem) in [
        ("table main4;", "needs `interface"),
        ("interface g;", "needs a `table"),
        (
            "interface g; table main4; table main6;",
            "one address family",
        ),
        (
            "interface g; server 2001:db8::1 at 192.0.2.1; table main4;",
            "other IP version",
        ),
        (
            "interface g; server 10.0.0.1 192.0.2.1; table main4;",
            "needs `at",
        ),
        (
            "interface g; server 10.0.0.1 at 192.0.2.1; peer 10.0.0.1 at 192.0.2.2; table main4;",
            "twice",
        ),
    ] {
        let error = IrisConfig::from_text(&format!(
            "router-id 10.0.0.1; table main4 ipv4; table main6 ipv6; \
             nhrp n {{ {inside} }}"
        ));
        let error = error.unwrap_err().to_string();
        assert!(error.contains(problem), "{error}");
    }

    let text = "router-id 10.0.0.1;\n\npcep p {\n    address 10.9.0.1;\n    keepalive 10;\n    \
                server 10.9.0.9 {\n        password \"a b\";\n    }\n    server fc00::9;\n    \
                client 10.9.0.0/16;\n    accept-initiated;\n    initiate a {\n        \
                client 10.9.0.1;\n        from 10.0.0.1;\n        to 10.0.0.4;\n        \
                bandwidth 100;\n        priority 3 2;\n        exclude 1;\n        \
                via 10.0.0.2 10.0.0.3;\n    }\n    initiate b {\n        client 10.9.0.1;\n        \
                to fc00::4;\n        kind srv6;\n        color 7;\n        \
                preference 200;\n    }\n}\n";
    assert_eq!(IrisConfig::from_text(text).unwrap().to_text(), text);
    for (inside, problem) in [
        ("", "needs a `server"),
        ("server ::1; server ::1;", "twice"),
        ("client ::1/128; accept-initiated;", "is for the LSPs"),
        (
            "client ::1/128; initiate a { to 1.1.1.1; }",
            "needs `client",
        ),
        (
            "client ::1/128; initiate a { client ::1; to 1.1.1.1; color 1; }",
            "are for `kind",
        ),
        (
            "client ::1/128; initiate a { client ::1; to ::2; }",
            "only has LSPs",
        ),
        ("server ::1; table main4;", "does not exchange"),
        ("server ::1; vrf red;", "cannot be in a VRF"),
    ] {
        let error = IrisConfig::from_text(&format!(
            "router-id 10.0.0.1; table main4 ipv4; table main6 ipv6; \
             pcep p {{ {inside} }}"
        ));
        let error = error.unwrap_err().to_string();
        assert!(error.contains(problem), "{error}");
    }

    let bgp = "router-id 10.0.0.1; table main4 ipv4; bgp b { local as 65001; neighbor 10.0.0.2 as 65001;\
               route-targets; vpn ipv6; evpn; sr-policy; table main4; }";
    let cfg = IrisConfig::from_text(bgp).unwrap();
    let text = cfg.to_text();
    for line in ["route-targets;", "vpn ipv6;", "evpn;", "sr-policy;"] {
        assert!(text.contains(line), "{text}");
    }
    assert_eq!(IrisConfig::from_text(&text).unwrap().to_text(), text);
}

/// Names what `loaded` does differently from `wanted`.
fn changed(wanted: &IrisConfig, loaded: &IrisConfig) -> Vec<String> {
    let mut out = Vec::new();
    let globals = |c: &IrisConfig| {
        let mut tables: Vec<String> = c.tables.iter().map(|t| format!("{t:?}")).collect();
        tables.sort();
        let functions: Vec<String> = c.functions.iter().map(|f| words(f)).collect();
        format!(
            "{} {} {:?} {:?} {tables:?} {functions:?}",
            c.router_id, c.control_socket, c.mpls, c.srv6
        )
    };
    if globals(wanted) != globals(loaded) {
        out.push("a global setting".to_string());
    }
    if wanted.protocols.len() != loaded.protocols.len() {
        out.push("the list of protocols".to_string());
    }
    for (a, b) in wanted.protocols.iter().zip(&loaded.protocols) {
        if with_scripts(wanted, a) != with_scripts(loaded, b) {
            out.push(format!("'{}'", a.name()));
        }
    }
    out
}

/// A protocol with its filters written out, since inline filters are named differently.
fn with_scripts(cfg: &IrisConfig, protocol: &ProtocolConfig) -> String {
    let mut protocol = protocol.clone();
    for filter in protocol.filter_refs_mut() {
        if let Some(f) = filter.as_ref().and_then(|name| cfg.filters.get(name)) {
            *filter = Some(words(&f.script));
        }
    }
    format!("{protocol:?}")
}

fn words(script: &str) -> String {
    script.split_whitespace().collect::<Vec<_>>().join(" ")
}
