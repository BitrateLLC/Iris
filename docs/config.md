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
    damping {                            # route flap damping; `damping;` alone uses these defaults
        suppress 6000;                   # penalty from which on a route is suppressed
        reuse 750;                       # penalty at which it is used again
        half-life 15m;
        max-suppress-time 1h;
        # monitor-only;                  # only report what would be suppressed
    }
    rs-client;
    rr-client;
    rr-cluster-id 10.0.0.1;
    enforce-first-as;
    allow-local-as 1;
    extended-next-hop;
    graceful-restart aware;              # on (default), off, or aware: only help neighbors restart
    graceful-restart-time 120;
    graceful-notification;               # keep the routes after most NOTIFICATIONs, too (RFC 8538)
    graceful-shutdown;                   # tag exported routes
    honor-graceful-shutdown;             # LOCAL_PREF 0 for tagged routes received
    honor-blackhole;                     # discard traffic for routes tagged BLACKHOLE (RFC 7999)
    # send-validation-state;             # iBGP only: tell neighbors the RPKI state (RFC 8097)

    ipv4 {
        import filter upstream-in;       # eBGP must state import and export
        export static;
        import-limit 1000 action warn;   # block (default) or warn
        keep-filtered;
        next-hop-self;
        next-hop-keep;
        igp-table master4;               # resolve next hops through this table
        add-paths both;                  # rx, tx, both, off
        orf-receive;                     # let the neighbor filter what is sent to it (RFC 5291)
        orf-send 10.0.0.0/8 max 24;      # ask the neighbor for these prefixes only; repeatable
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

A link-local neighbor needs the name of its interface after a `%`, as in `neighbor fe80::1%wg0 as 65002;`. Its link-local next hops then use that interface. Several neighbors can have the same link-local address on different interfaces. Without the interface, Iris cannot connect to the neighbor, only accept its connections.

With `extended-next-hop`, IPv4 routes can have IPv6 next hops. If `igp-table` is set for `ipv4`, these are looked up in the `igp-table` of the `ipv6` block, else in that block's table, else in `master6`.

`damping` (RFC 2439, default thresholds from RFC 7196) works on eBGP sessions and is off by default. A withdrawal adds 1000 to the penalty of a route and a change of its attributes adds 500; announcing it again and losing the session add nothing. The penalty halves every `half-life`. A suppressed route is neither used nor passed on, and returns by itself at most `max-suppress-time` after its last flap. `irisctl show damping` lists the routes that flapped recently; `irisctl restart <name>` clears the history of a session. With `monitor-only` the penalties are counted but no route is suppressed: the session shows `would damp:N` instead of `damped:N`. `irisctl configure` turns `damping` on or off and changes its options, `monitor-only` included, without restarting the session; the history is kept unless damping is turned off, and routes are suppressed or returned at once where the new options say so. Each session keeps the history of at most 100000 routes and, beyond that, drops the unsuppressed ones with the lowest penalty first. BIRD has no such feature, so `irisd convert` never writes this option.

`graceful-notification` (RFC 8538) needs graceful restart on both sides and a neighbor that supports it. Routes then also survive an expired hold timer and most errors that end a session. They are still dropped at once after `irisctl disable` or `restart`, after a loss of BFD, and when the neighbor ends the session for good (Hard Reset).

`honor-blackhole` installs received routes with the community `65535:666` as blackholes and adds `no-export` to them. **Let the import policy accept such routes only for prefixes that belong to the neighbor**, or it can cut off anyone's traffic. Prefixes as long as /32 or /128 must be accepted as well.

`send-validation-state` attaches the origin validation state to every route sent and updates it when the ROAs change; as long as there are no ROAs, received states are passed on as they are. Filters can test and set it as `(ovs, ROA_VALID)`, `(ovs, ROA_UNKNOWN)` and `(ovs, ROA_INVALID)`, for example `if (ovs, ROA_INVALID) ~ bgp_ext_community then reject;`. States received over eBGP are always removed.

`orf-send PREFIX [min N] [max N]` asks the neighbor to announce only matching routes, which saves the work of sending and rejecting the others. It is a request: a neighbor without `orf-receive` (RFC 5291 and 5292) ignores it, so the import policy must still reject what is not wanted. Without `min` and `max` only the prefix itself matches; `max` includes longer ones, up to that length. With `orf-receive`, nothing is sent to a neighbor that announced filters until they arrive.

`irisd convert` never writes these five options, as BIRD does not have them.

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

## VRRP

A group of routers shares virtual addresses, which hosts use as their gateway (RFC 9568).
Linux only.

```
vrrp gw4 {
    interface eth0;
    vrid 5;                                 # 1 to 255, the same on all routers of the group
    address 10.0.2.1;                       # may be repeated; only one family per block
    priority 150;                           # default 100; 255 always takes over
    interval 1s;                            # default 1s; 10ms to 40.95s
    preempt off;                            # do not take over from a lower priority
    version 2;                              # RFC 3768, IPv4 only; the default is 3
}
vrrp gw6 { interface eth0; vrid 5; address 2001:db8:2::1; }
```

- While a router is Active, Iris puts the addresses on an interface of its own, `iris4-…` or
  `iris6-…`, with the virtual MAC address. It is removed again when another router takes over. Do not
  add the addresses to `eth0` yourself. `direct` ignores these interfaces unless one of its
  `interfaces` patterns matches them.
- `eth0` needs an address of its own. For IPv6, that is a link-local one, and a virtual link-local
  address (`fe80::200:5eff:fe00:2XX` with the VRID in hexadecimal) is added if none is given.
- Iris sets `arp_ignore` to 1 and `arp_announce` to 2 on `eth0` and leaves them like that.
- Turn on IP forwarding yourself. Iris does not send IPv6 Router Advertisements: give hosts the
  virtual link-local address as their gateway, or announce it with a program such as radvd.
- Routers of a group must agree on `version`, `address` and, with `version 2`, on `interval`.
  Differences are logged. There is no authentication.
- FRR and Keepalived include a pseudo-header in the checksum of version 3 over IPv4, but RFC 9568
  does not. Iris accepts both and sends what the first router it hears uses.
- Changing the options of a running `vrrp` block restarts it, so another router takes over briefly.
- If Iris is killed with `SIGKILL`, the interface stays until Iris runs again.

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
    loc-rib;                             # also report the table itself (RFC 9069)
}
```

By default, `bmp` reports the best BGP routes, each under the neighbor it came from. `loc-rib` adds the best routes of the table whatever their source, under a peer of its own (type 3); it needs `local-as`.

## Converting from BIRD

```bash
irisd convert /etc/bird/bird.conf -o iris.conf
```

This is a one-off conversion; `irisd` does not load BIRD files. Includes are merged into the result, and `define`s and templates are expanded.

Whatever cannot be converted is listed on standard error and at the top of the result, with its line in the BIRD file. **Go through that list before using the result**: a BGP `password`, for example, is on it because Iris does not support it. Options that the BIRD file leaves out keep BIRD's defaults: where Iris's default differs, the result spells the value out, as in `hold-time 240;`. A file with unbalanced braces is not converted at all.

The exit status is 0 when everything was converted, 2 when the list is not empty, and 1 when there is no result.
