# Configuration reference

**English** | [简体中文](./config.zh-CN.md)

Iris reads one format, by default from `/etc/iris/iris.conf`. Check a file with `irisd -p -c <file>`.

- A statement ends in `;` or in a `{ ... }` block. Comments are `# ...`, `// ...` and `/* ... */`.
- Unknown options, repeated options and unusable values are errors, reported as `file:line`.
- Switches are written `bfd;` or `bfd on;`, and turned off with `bfd off;`.
- Times are in seconds unless they have a unit: `90`, `90s`, `5m`, `1h`. BFD times always need one: `300ms`.
- Every protocol is written `<kind> <name> { ... }`; names are unique. Any of them can have `disabled;`.

## Global settings, functions and filters

```
router-id 10.0.0.1;                      # required
control-socket "/run/iris/iris.ctl";     # default
table cust4 ipv4;                        # master4 and master6 always exist
define MY_AS = 65001;                    # use as $MY_AS; any filter expression works
include "peers/*.conf";                  # relative to this file; * and ? in the file name

function is_private() -> bool { return net ~ [ 10.0.0.0/8+ ]; }
filter upstream-in {
    if is_private() then reject;
    bgp_local_pref = 150;
    accept;                              # a route that gets no verdict is rejected
}
```

Filters use the BIRD-like language that Iris has always had.

## Address families

Protocols that exchange routes with a table have an `ipv4` or `ipv6` block. `ipv4;` alone takes the defaults. Only `bgp` can have both; for the others, write one protocol per family.

```
ipv4 {
    table cust4;                         # master4 / master6 by default
    preference 120;
    import all;                          # the default, except on eBGP
    export none;                         # the default, except on eBGP
    # Other policies:
    #   filter upstream-in;              a named filter
    #   filter { if net.len > 24 then reject; accept; }
    #   where net ~ [ 10.0.0.0/8+ ];     accept only what matches
    #   static direct;                   by source: static direct kernel bgp ospf pipe babel aggregate
}
```

`static` and `direct` only have `import`.

## BGP

```
bgp upstream {
    local 192.0.2.1 as $MY_AS;           # the address is optional
    neighbor 192.0.2.2 as 65002;         # or: 192.0.2.2 port 1790 as 65002, range 192.0.2.0/24 [as 65002]
    listen 0.0.0.0 port 179;             # default
    passive;                             # never dial
    hold-time 90;
    multihop 2;
    ttl-security;
    role customer;                       # provider, customer, peer, rs-server, rs-client (RFC 9234)
    bfd;
    rpki-reload;
    rs-client;
    rr-client;
    rr-cluster-id 10.0.0.1;
    enforce-first-as;
    allow-local-as 1;
    extended-next-hop;
    graceful-restart aware;              # on (default), off, or aware: only help neighbors restart
    graceful-restart-time 120;
    graceful-shutdown;                   # tag exported routes
    honor-graceful-shutdown;             # LOCAL_PREF 0 for tagged routes received

    ipv4 {
        import filter upstream-in;       # eBGP must state import and export
        export static;
        import-limit 1000 action warn;   # block (default) or warn
        keep-filtered;
        next-hop-self;
        next-hop-keep;
        igp-table master4;               # resolve next hops through this table
        add-paths both;                  # rx, tx, both, off
    }
    ipv6 {
        next-hop-address 2001:db8::1;    # only for the family written second
        import all;
        export none;
    }
}

# Options shared by several sessions. A session's own options win.
template bgp ibgp {
    local as $MY_AS;
    ipv4 { next-hop-self; import all; export all; }
}
bgp rr1 from ibgp { neighbor 10.0.0.2 as $MY_AS; }
```

A `range` without `as` accepts any AS, so it must state `import` and `export` too. A `local` address and the neighbor must be of the same family.

With `extended-next-hop`, IPv4 routes can have IPv6 next hops. If `igp-table` is set for `ipv4`, these are looked up in the `igp-table` of the `ipv6` block, else in that block's table, else in `master6`.

The two families do not share options: what `ipv4` sets does not apply to `ipv6`.

## OSPF, Babel and BFD

```
ospf core {
    version 2;                           # 2 (default) or 3
    transport raw 10.0.0.1 interface eth0;   # or: udp 0.0.0.0 port 10089 (the only choice for version 3)
    area 0.0.0.1;
    hello-interval 10;
    dead-interval 40;                    # four hellos by default
    network 10.1.0.0/24 cost 5;          # stub network to announce
    neighbor 10.0.0.9 {                  # router ID; only for static neighbors
        address 10.0.0.9 port 10089;
        gateway 10.0.0.9;
        interface eth0;
        cost 10;
    }
    # Version 2 only:
    priority 1;
    network-type broadcast;              # ptp (default) or broadcast
    network-mask 255.255.255.0;
    bfd;
    stub-area;
    default-cost 25;
    summary 10.0.0.0/8 cost 10;
    authentication md5 key 1 "secret";   # or: simple "secret"
    ipv4 { export static; }
}
babel mesh {
    listen :: port 6696;
    hello-interval 4;
    update-interval 16;
    neighbor fe80::2%3 { gateway fe80::2; interface eth0; rx-cost 96; }   # %3 is the interface index
    ipv6 { export direct; }
}
bfd peers {
    listen 0.0.0.0 port 3784;            # default
    neighbor 10.0.0.2 { min-tx 300ms; min-rx 300ms; multiplier 3; }
}
```

## Static, direct, kernel, pipe and aggregate

```
static routes4 {
    ipv4;
    route 198.51.100.0/24 via 10.0.0.2;
    route 198.51.101.0/24 via 10.0.0.2 interface eth0 weight 2 onlink via interface eth1 preference 50;
    route 203.0.113.0/24 blackhole;      # or: unreachable, prohibit
}
direct lan {
    interfaces eth* lo;                  # all by default
    exclude-interfaces docker0;
    scan-interval 10;
    ipv4;
}
kernel main4 {
    kernel-table 254;
    metric 32;
    scan-interval 20;
    ecmp-limit 8;
    learn;
    persist;                             # keep the routes on exit
    ipv4 { import none; export all; }
}
pipe to-cust {
    table master4;
    peer-table cust4;
    mode transparent;                    # or: opaque
    import none;                         # from peer-table into table
    export all;                          # from table into peer-table
}
aggregate summaries {
    local-as $MY_AS;
    summary 10.0.0.0/8 { preference 190; as-set; summary-only; min-contributors 1; }
    ipv4 { export all; }
}
```

## RPKI, MRT and BMP

```
rpki validator {
    server 192.0.2.10 port 323;
    refresh 10m;
    retry 30;
    roa 203.0.113.0/24 max 24 as 65001;  # static entry
}
mrt dumps {
    table master4;
    file "/var/log/iris/%Y%m%d-%H%M.mrt";
    interval 1h;
    local-as $MY_AS;
}
bmp monitor {
    table master4;
    collector 192.0.2.20 port 11019;
    system-name "core1";
    local-as $MY_AS;
}
```

## Converting from BIRD

```bash
irisd convert /etc/bird/bird.conf -o iris.conf
```

This is a one-off conversion; `irisd` does not load BIRD files. Includes are merged into the result, and `define`s and templates are expanded.

Whatever cannot be converted is listed on standard error and at the top of the result, with its line in the BIRD file. **Go through that list before using the result**: a BGP `password`, for example, is on it because Iris does not support it. Options that the BIRD file leaves out keep BIRD's defaults: where Iris's default differs, the result spells the value out, as in `hold-time 240;`. A file with unbalanced braces is not converted at all.

The exit status is 0 when everything was converted, 2 when the list is not empty, and 1 when there is no result.
