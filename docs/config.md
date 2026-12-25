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

Extended communities are written as `(rt, 65001, 100)`, `(ro, 65001, 100)` or, with an IPv6 address, `(rt, 2001:db8::1, 100)`. `(link_bandwidth, 65001, 125000000)` tells the bandwidth in bytes per second (RFC 10005) and stays within the AS; `link_bandwidth_transitive` does not. When all routes of an ECMP group have one, traffic is divided accordingly. In comparisons and `delete`, `*` stands for any value: `(rt, *, *)`. `(color, 0, 100)` chooses an SR policy, see "Traffic engineering".

In filters, `source` is one of `RTS_STATIC`, `RTS_DIRECT`, `RTS_KERNEL`, `RTS_BGP`, `RTS_OSPF`, `RTS_BABEL`, `RTS_RIP`, `RTS_ISIS`, `RTS_RIFT`, `RTS_RSVP`, `RTS_NHRP`, `RTS_PIPE` and `RTS_AGGREGATED`.

## Address families

Protocols that exchange routes with a table have an `ipv4` or `ipv6` block. `ipv4;` alone takes the defaults. `bgp`, `babel`, `ldp`, `l3vpn`, `isis` and `rift` can have both; for the others, write one protocol per family.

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
    #                                    rip isis rift rsvp nhrp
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
    password "secret";                   # TCP MD5 signatures (RFC 2385), up to 80 bytes
    # tcp-ao hmac-sha256 key 1 "secret";  or this instead (RFC 5925), see below
    role customer;                       # provider, customer, peer, rs-server, rs-client (RFC 9234)
    bfd { min-tx 300ms; min-rx 300ms; multiplier 3; }   # `bfd;` alone: 100 ms and 3; also for OSPF
    rpki-reload;
    damping {                            # route flap damping; `damping;` alone uses these defaults
        suppress 6000;                   # penalty from which on a route is suppressed
        reuse 750;                       # penalty at which it is used again
        half-life 15m;
        max-suppress-time 1h;
        # monitor-only;                  # only report what would be suppressed
    }
    # link-state;                        # exchange the topology (BGP-LS), see "Topology for other programs"
    # srv6;                              # send packets to the segments of the neighbor, see "SRv6"
    # flowspec;                          # exchange rules for packets, see "Flow specifications"
    # vpn;                               # exchange routes of VPNs, see "VPNs"
    # evpn;                              # the same for Ethernet networks
    # segment-routing { global-block 16000-23999; prefix-sid 10.0.0.1/32 index 1; }   # see "MPLS"
    # sr-policy;                         # exchange SR policies, see "Traffic engineering"
    # bgpsec;                            # exchange signed paths, see "RPKI, MRT and BMP"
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
    # long-lived-graceful-restart;       # keep routes of a lost neighbor as a last resort (RFC 9494)
    # long-lived-stale-time 1h;          # for how long the neighbor should do so
    extended-messages;                   # messages of up to 65535 bytes (RFC 8654)
    prefer-older;                        # of equal eBGP routes keep the older one (RFC 5004)
    # allow-as-sets;                     # take and send paths with AS_SETs (RFC 9774)
    # previous-as 65009;                 # try this local AS if the neighbor refuses the other (RFC 7705)
    # send-hold-time 8m;                 # end the session if nothing can be sent (RFC 9687); 0: never
    # label "type=transit";              # tell BMP collectors about the neighbor; repeatable
    # confederation 65000;               # the AS that others see instead of the local one (RFC 5065)
    # confederation-member;              # the neighbor belongs to the same confederation
    # aigp originate;                    # on, off or originate (RFC 7311)

    ipv4 {
        import filter upstream-in;       # eBGP must state import and export
        export static;
        receive-limit 5000 action disable;  # what to do about too many routes, see below
        import-limit 1000 action warn;
        export-limit 100;
        keep-filtered;
        next-hop-self;                   # on, off, ebgp or ibgp: for routes from such neighbors only
        next-hop-keep;                   # likewise
        igp-table master4;               # resolve next hops through this table, see below
        add-paths both;                  # rx, tx, both, off
        # labeled;                       # routes with MPLS labels (RFC 8277), see "MPLS"
        # srv6-sid fc00:1::46;           # announce this segment with the routes, see "SRv6"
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

A `local` address and the neighbor must be of the same family.

With a `range`, Iris waits for connections from any number of neighbors in that prefix. Each gets a session of its own, called `<name>/<address>` in `irisctl show protocols`, with the options and filters of the block. The session disappears a few seconds after the connection is gone. `external` in place of an AS, as in `neighbor 192.0.2.2 external;`, accepts any AS but the own one. A `range` without `as` accepts any AS, so it must state `import` and `export` too. Several blocks can listen on the same address and port: a neighbor belongs to the block that names its address, else to the one with the longest matching `range`.

Three limits protect against too many routes, each with an `action`:

- `receive-limit` counts what the neighbor sends, before the import filter; `import-limit` counts what the filter accepts, and `export-limit` what is sent to the neighbor.
- `block` (the default) leaves out the routes beyond the limit, and `warn` only logs a message.
- `restart` ends the session and tries again after 60 seconds, then after ever longer times of up to 5 minutes. `disable` ends it until `irisctl restart <name>`. Both exist for BGP only; other protocols just have `import-limit`.

The next hops of routes from iBGP and `multihop` neighbors usually are not in a connected subnet. Iris looks them up in the table of the block, or in `igp-table` if that is set. While there is no route to a next hop, its routes are not used.

A link-local neighbor needs the name of its interface after a `%`, as in `neighbor fe80::1%wg0 as 65002;`. Its link-local next hops then use that interface. Several neighbors can have the same link-local address on different interfaces. Without the interface, Iris cannot connect to the neighbor, only accept its connections.

With `extended-next-hop`, IPv4 routes can have IPv6 next hops. If `igp-table` is set for `ipv4`, these are looked up in the `igp-table` of the `ipv6` block, else in that block's table, else in `master6`.

`damping` (RFC 2439, default thresholds from RFC 7196) works on eBGP sessions and is off by default. A withdrawal adds 1000 to the penalty of a route and a change of its attributes adds 500; announcing it again and losing the session add nothing. The penalty halves every `half-life`. A suppressed route is neither used nor passed on, and returns by itself at most `max-suppress-time` after its last flap. `irisctl show damping` lists the routes that flapped recently; `irisctl restart <name>` clears the history of a session. With `monitor-only` the penalties are counted but no route is suppressed: the session shows `would damp:N` instead of `damped:N`. `irisctl configure` turns `damping` on or off and changes its options, `monitor-only` included, without restarting the session; the history is kept unless damping is turned off, and routes are suppressed or returned at once where the new options say so. Each session keeps the history of at most 100000 routes and, beyond that, drops the unsuppressed ones with the lowest penalty first. BIRD has no such feature, so `irisd convert` never writes this option.

`graceful-notification` (RFC 8538) needs graceful restart on both sides and a neighbor that supports it. Routes then also survive an expired hold timer and most errors that end a session. They are still dropped at once after `irisctl disable` or `restart`, after a loss of BFD, and when the neighbor ends the session for good (Hard Reset).

`honor-blackhole` installs received routes with the community `65535:666` as blackholes and adds `no-export` to them. **Let the import policy accept such routes only for prefixes that belong to the neighbor**, or it can cut off anyone's traffic. Prefixes as long as /32 or /128 must be accepted as well.

`send-validation-state` attaches the origin validation state to every route sent and updates it when the ROAs change; as long as there are no ROAs, received states are passed on as they are. Filters can test and set it as `(ovs, ROA_VALID)`, `(ovs, ROA_UNKNOWN)` and `(ovs, ROA_INVALID)`, for example `if (ovs, ROA_INVALID) ~ bgp_ext_community then reject;`. States received over eBGP are always removed.

`orf-send PREFIX [min N] [max N]` asks the neighbor to announce only matching routes, which saves the work of sending and rejecting the others. It is a request: a neighbor without `orf-receive` (RFC 5291 and 5292) ignores it, so the import policy must still reject what is not wanted. Without `min` and `max` only the prefix itself matches; `max` includes longer ones, up to that length. With `orf-receive`, nothing is sent to a neighbor that announced filters until they arrive.

`irisd convert` never writes these five options, as BIRD does not have them.

`password` protects the TCP connection itself, so both sides need the same one; if they differ, the connection just times out. Changing it restarts the session. Sessions with the same neighbor address must have the same password.

`tcp-ao` is the successor of `password`, with the algorithms `aes-128-cmac`, `hmac-sha1`, `hmac-sha256`, `hmac-sha384` and `hmac-sha512`. It needs Linux 6.7 or later with `CONFIG_TCP_AO`; many distributions leave that out. `receive-id N` after the password is for neighbors that send another key number than they expect. To replace a key, give the new one as a second line on both sides, then move it to the first place on both, then remove the old one. When Iris connects, it always signs with the first key. A change of keys restarts the session.

`long-lived-graceful-restart` takes `on`, `aware` (only help the neighbor) or `off`, the default, and needs `graceful-restart`. With `on`, Iris also asks the neighbor to keep its routes for `long-lived-stale-time`. This works for all kinds of routes in the session, those of VPNs included. When a neighbor does not return within its restart time, its routes stay for the time it asked for, but any other route is better, and they are only passed on to neighbors that support this too. Routes with the community `NO_LLGR` (`65535:7`) are dropped.

In a confederation, `local as` is the member AS and `confederation` the AS of the whole. All routers of the confederation need `confederation`; set `confederation-member` towards neighbors in other member ASes. Routes from those count as internal, and LOCAL_PREF and MED are passed on to them.

`aigp` handles the accumulated IGP metric, by which routers of one administration compare paths across several ASes. By default it is on for iBGP and confederation neighbors and off for others, whose AIGP attributes are ignored. `originate` also attaches it to routes that do not have one, with their IGP metric. Filters can read and set `bgp_aigp`. **Do not turn it on towards other networks.**

The two families do not share options: what `ipv4` sets does not apply to `ipv6`.

## OSPF, Babel and BFD

```
ospf core {
    version 2;                           # 2 for IPv4 (default), or 3 for IPv6 or IPv4
    stub-router;                         # carry no traffic between other routers (RFC 6987)
    fast-reroute;                        # have a backup path ready for every route, see below
    spf-delay { initial 50ms; short 200ms; long 5s; learn 500ms; hold-down 10s; }   # RFC 8405, defaults
    area 0 {
        interface eth0 {
            network-type broadcast;      # or ptp, nbma, ptmp; by default it depends on the interface
            cost 10;
            hello-interval 10;
            dead-interval 40;            # four hellos by default
            priority 1;                  # for the election of the designated router; 0 never becomes one
            authentication hmac-sha256 key 1 "secret";   # see below
            bfd;                         # `bfd { strict; }` waits for it, see below
            graceful-shutdown;           # move the traffic away from this link, see below
            ldp-sync;                    # avoid this link until LDP has its labels (RFC 5443); set it
                                         # at both ends, as LDP does not check the TTL then
        }
        interface "wg*" { instance 1; }  # all whose names start like that; `instance` only in version 3
        interface lo { passive; }        # announce its networks, but have no neighbors there
        network 10.1.0.0/24 cost 5;      # a further network to announce
    }
    area 1 {
        nssa;                            # or `stub-area`
        default-cost 25;                 # metric of the default route into the area, see below
        no-summary;                      # tell the area about no other networks
        range 10.2.0.0/16 cost 20;       # for other areas, one network instead of many; or `hide`
        interface eth1;
    }
    ipv4 { export static; }              # or ipv6 in version 3; exported routes become external ones
}
babel mesh {
    interface eth0;                      # find the neighbors on it, see below
    interface "wg*" { rx-cost 200; }     # 96 by default
    hello-interval 4;
    update-interval 16;
    authentication hmac-sha256 "secret"; # may be repeated, see below
    ipv4 { export direct babel; }        # one block does for both families
    ipv6 { export direct babel; }
}
bfd peers {
    listen 0.0.0.0 port 3784;            # default
    neighbor 10.0.0.2 { min-tx 300ms; min-rx 300ms; multiplier 3; }
    neighbor 10.0.0.3 { echo; min-tx 50ms; }   # a neighbor without BFD, see below
    authentication meticulous-sha1 key 1 "secret";   # or inside a `neighbor` block
}
```

### Authentication

| Protocol | Types | Password |
| :--- | :--- | :--- |
| OSPF | `simple "…"` | up to 8 bytes, sent in the clear |
| | `md5 key N "…"` | up to 16 bytes |
| | `hmac-sha1`, `hmac-sha256`, `hmac-sha384` or `hmac-sha512`, then `key N "…"` (RFC 5709) | up to 255 bytes |
| BFD | `simple key N "…"`, `md5`, `meticulous-md5` | up to 16 bytes |
| | `sha1`, `meticulous-sha1` | up to 20 bytes |
| Babel | `hmac-sha1`, `hmac-sha256`, `hmac-sha384`, `hmac-sha512` or `blake2s128`, then `"…"` (RFC 8967) | up to 255 bytes |

Both sides need the same type, key number and password. Packets that fail the check are dropped.

- **OSPF**: version 3 only has the HMAC types (RFC 7166). In version 2, `extended-sequence` after an HMAC password (RFC 7474) also protects against packets repeated after a restart. It needs a neighbor that supports it and a clock that does not run backwards between two starts; version 3 always works like this.
- **BFD**: the setting in the `bfd` block also applies to the sessions that BGP and OSPF ask for. The meticulous types change the sequence number with every packet, so an old packet cannot be repeated.
- **Babel**: with several `authentication` lines, Iris signs with all of them and accepts any. To change a password, add the new one everywhere, then remove the old one everywhere. `accept-unauthenticated` signs packets but accepts those without a signature, for turning authentication on in a running network.

### OSPF interfaces and areas

An interface belongs to the first `interface` line that matches its name. Interfaces may appear and disappear while Iris runs. OSPF needs multicast on them; WireGuard passes it on only if the allowed IPs contain `224.0.0.5/32` (version 2) or `ff02::5/128` (version 3), and the packets of version 3 also need link-local addresses.

Networks that do not pass on multicast need one of two other types and the addresses of the neighbors, link-local ones in version 3:

- `network-type nbma;` works like `broadcast`, with a designated router. All routers must be able to reach each other. List all neighbors that can become the designated router; if there is a list, Iris ignores other routers.
- `network-type ptmp;` treats each neighbor as a link of its own, so not all of them need to reach each other. Without a `neighbor` line it uses multicast.

```
interface wg0 { network-type ptmp; neighbor 10.0.0.2; neighbor 10.0.0.3; }
```

A link can also carry a second adjacency for another area (RFC 5185), so that traffic inside that area may use it, too. Both ends need `interface eth0 { multi-area; }` in the second area, besides the ordinary `interface eth0` in the first one. There may be only one neighbor on the link.

**IPv4 with version 3** (RFC 5838): use an `ipv4` block instead of `ipv6`. The neighbors must support that, and find each other through link-local IPv6 addresses. `instance` is then 64 by default, and may go up to 95. Virtual links and SRv6 do not work with this.

**Changes without a restart**: `cost`, `graceful-shutdown`, `stub-router` and `spf-delay` change while the neighbors stay adjacent; other options of an `ospf` block restart it.

- `graceful-shutdown;` announces the highest cost for a link and asks the router at the other end to do so, too (RFC 8379), so traffic leaves the link before you take it down. Routers without support for this only see our own cost.
- `bfd { strict; }` becomes adjacent only once BFD works (RFC 9355), if the neighbor also has this turned on. With other neighbors it is an ordinary `bfd;`.
- `spf-delay` says how long to wait before calculating routes: `initial` after a first change, `short` if more follow, and `long` if that goes on for longer than `learn`. After `hold-down` without changes, it starts over. All routers of a network should have the same values.

**Fast reroute**: with `fast-reroute;`, Iris works out a second way for every route before anything fails, and switches to it as soon as a neighbor is lost (use `bfd` to notice that quickly). It only affects routes through this router, so each router that should do this needs the option. Which backup paths exist depends on the labels:

- With `segment-routing`, labels lead packets along the path that is used after the failure (TI-LFA, RFC 9855). This works for nearly every single failure.
- With LDP, a packet can go to a router further away that has a safe path (remote LFA, RFC 7490). Set `targeted;` in the `ldp` block of all routers, so that they accept sessions for this.
- Otherwise, only a neighbor that has a safe path of its own can help (LFA, RFC 5286).

`irisctl show protocols` says how many routes have a backup. Routes with several next hops use the remaining ones. With SRv6 segments in version 3, IPv6 packets take the same paths as with labels; the routers need an `end` segment for that, best with `psp`, and `end-x` segments for their links. Flexible algorithms have backup paths of their own. There are none in the backbone if there are virtual links. While the other routers calculate new routes, short loops are still possible (RFC 8333 is missing).

An instance with interfaces in several areas, one of them area 0, is a border router and tells each area about the networks of the others. Every area must touch area 0 or have a virtual link to it, see below. All routers of an area must agree on its type:

- A `stub-area` has no external routes. Its border routers announce a default route instead, with `default-cost` (1 if not set).
- An `nssa` (RFC 3101) can have its own external routes. One of its border routers, the one with the highest router ID, passes them on to the other areas; `always-translate` makes this router do so in any case. There is a default route only with `default-cost` or `no-summary`.

A border router without a connection to area 0 can get one through an ordinary area that it shares with another border router. Both need a `virtual-link` with the router ID of the other in that area:

```
area 1 {
    interface eth0;
    virtual-link 10.0.0.2 { hello-interval 10; dead-interval 40; authentication hmac-sha256 key 1 "secret"; }
}
area 2 { interface eth1; }
```

The block after the router ID is optional, and `authentication` is that of area 0. The link comes up by itself once the area has a route to the other router, and its cost is that of the route. In version 3, both routers need a global IPv6 address on an interface in this area.

When a neighbor announces a graceful restart (RFC 3623, RFC 5187), Iris keeps its routes until it is back, for at most 30 minutes. It stops waiting as soon as the topology changes. For restarts of Iris itself, see [Restarting Iris](#restarting-iris).

### BFD demand mode

With `demand 30s;` in the `bfd` block or in a `neighbor` block, Iris asks the other side to stop sending packets once the session is up (RFC 5880 6.6), and only checks every 30 seconds whether it is still there. A failure takes that long to be noticed.

### BFD without a peer

A neighbor that has no BFD can still be watched if it forwards packets: with `echo;` in its `neighbor` block, Iris sends it packets addressed to Iris itself, and the neighbor sends them back like any other traffic (RFC 9747). This only works on a directly connected Ethernet network. Iris finds the interface by the address of the neighbor; `interface <name>;` sets it, for example for link-local addresses. BGP and OSPF ask for ordinary sessions, not for this.

### Babel neighbors

Iris finds the neighbors on every `interface` by multicast. The first `interface` line that matches a name counts. The interfaces need a link-local IPv6 address and may appear and disappear while Iris runs. WireGuard passes multicast on only if the allowed IPs contain `ff02::1:6/128`; the neighbor's link-local address must be there, too.

Without multicast, or for a neighbor with other costs, name it: `neighbor fe80::2 { interface wg0; rx-cost 96; }`. If there is no `interface` line in the block, add `listen :: port 6696;`; Iris then only talks to the neighbors that are listed. Without `authentication`, everybody on an `interface` can announce routes.

`delay-cost 150 min 10ms max 120ms;` in an `interface` or `neighbor` block prefers near neighbors (RFC 9616). Iris measures how long packets take there and back, and adds a part of 150 to the cost: nothing up to `min`, all of it from `max` on. 10ms and 120ms are the defaults. The neighbor has to support the measurement; otherwise nothing is added.

IPv4 routes do not need IPv4 addresses between the neighbors. If the interface has one with a prefix shorter than /32, Iris announces that as the next hop, else its IPv6 address (RFC 9229), which the neighbor must support.

Routes can also depend on where packets come from (RFC 9079), for example when each uplink accepts only its own addresses. They exist for IPv6 only: `route ::/0 from 2001:db8:1::/48 via fe80::1 interface eth0;` in a `static` block makes one, and Babel and the `kernel` block pass them on like any other. Neighbors that do not support this ignore them.

## RIP

Version 2 for IPv4 (RFC 2453) and RIPng for IPv6 (RFC 2080), for small networks: no route can be longer than 15 hops.

```
rip lan {
    update-interval 30;                  # these three are the defaults
    timeout 180;                         # forget a route that nobody has mentioned for so long
    garbage-time 120;                    # and tell others for so long that it is gone
    interface eth* {
        metric 1;                        # what this link adds
        split-horizon poison;            # or `on`: say nothing to those a route comes from; or `off`
        authentication hmac-sha256 key 1 "secret";   # RFC 4822; not for IPv6
    }
    interface lo { passive; }            # only announce its networks
    ipv4 { export static; }              # or ipv6
}
```

`authentication` can also be `simple "…"` (up to 16 bytes, sent in the clear), `md5 key N "…"` or one of the other HMAC types of OSPF. With several lines, Iris signs with the first one and accepts all of them. Filters can read and set `rip_metric` and `rip_tag`.

## IS-IS

For IPv4 and IPv6 at once. It runs directly on Ethernet, without IP, so it does not work on tunnels such as WireGuard.

```
isis core {
    area 49.0001;                        # up to three
    system-id 0100.0000.0001;            # made from the router ID by default
    level 2;                             # default; or `1`, or `1 2` for both
    interface eth* {
        network-type ptp;                # `broadcast` by default; both ends must have the same
        metric 10;                       # default
        hello-interval 3;                # a neighbor is lost after `hello-multiplier` (10) of them
        bfd;
    }
    interface lo { passive; }            # announce its networks, but have no neighbors there
    authentication hmac-sha256 key 1 "secret";   # RFC 5310; or `hmac-md5 "…"`, `simple "…"`
    ipv4 { export static; }
    ipv6;
}
```

| Option | Meaning |
| :--- | :--- |
| `hostname "…"` | A name for this router that others show (RFC 5301) |
| `metric-style` | `wide` (default), `narrow` for old routers, or `both` while changing over |
| `multi-topology;` | Compute IPv6 routes on their own, for networks where not all links have both families (RFC 5120). All routers need it. |
| `area-authentication …` | For level 1, if it is not the same as `authentication` |
| `overload;`, `overload-at-start 60;` | Carry no traffic between others: always, or for so long after the start |
| `leak 10.0.0.0/8;` | Tell level 1 about these networks of level 2 (RFC 5302) |
| `lifetime 1200;`, `refresh 900;`, `lsp-size 1492;` | Of what this router says about itself |
| `spf-delay { … }` | As for OSPF |
| `level`, `priority`, `padding off`, `authentication` | In an `interface` block. `authentication` there is only for hellos. |

A router in both levels tells level 1 that it leads to everywhere else, and tells level 2 the networks of level 1. Filters can read and set `isis_metric`, `isis_level` and `isis_tag`. BFD needs IPv4 addresses on the link.

Segment routing (RFC 8667, RFC 9352), flexible algorithms and fast reroute work as in OSPF, but the options are directly in the `isis` block:

```
isis core {
    area 49.0001;
    fast-reroute;                        # have a backup path ready for every route
    segment-routing { prefix-sid 10.0.0.1/32 index 1; }   # an address of this router; the index must be unique
    locator fc00:1::/48;                 # for SRv6; the segments are those of the `srv6` block
    interface eth* { network-type ptp; }
    interface lo { passive; }
    ipv4;
    ipv6;
}
```

`flex-algorithm` is as in [Traffic engineering](#traffic-engineering). With SRv6 alone, only IPv6 has backup paths through other routers. When a neighbor restarts (RFC 5306, RFC 8706), Iris keeps its routes, and neighbors do the same during [`irisctl graceful-restart`](#restarting-iris).

## RIFT

RIFT (RFC 9692) is made for data centers in which each level of switches is connected to the ones above and below. A node knows everything below it, but only needs a default route towards what is above. If a link fails, the nodes above announce the networks that this affects.

```
rift fabric {
    interface eth* { bandwidth 10000; }  # in megabits per second; 100 by default
    interface lo { passive; }
    authentication hmac-sha256 key 1 "secret";        # between neighbors
    origin-authentication hmac-sha256 key 1 "secret"; # who says something about the fabric
    ipv4 { export static; }
    ipv6;
}
```

- Only the nodes at the top need `level top-of-fabric;`. All others find their level by themselves. `level leaf;` keeps a node at the bottom, `level leaf-to-leaf;` also uses links between leaves, and a number from 0 to 24 sets it.
- Nodes at the top drop packets to unknown destinations, as the standard asks for: they get an `unreachable` default route. **With another way out of the fabric, set `discard-default off;` there and export a default route.**
- Traffic is divided by the `bandwidth` of the way up. `metric` in an `interface` block makes a link worse.
- `overload;` lets no traffic between others through. `flood-reduction off;`, `holding-time`, `lifetime`, `pod`, `hostname` and `system-id 0000.0000.0a00.0001;` are rarely needed.
- Filters can read and set `rift_metric` and `rift_tag`. The ports are 914 and 915. BFD needs IPv4 addresses on the link; without any, IPv4 routes use IPv6 next hops.

No other implementation of RIFT was at hand for tests. The encoding was compared with the schema in the RFC.

`irisctl show details <name>` prints the neighbors and the database of a `rip`, `isis`, `rift`, `pim`, `nhrp`, `rsvp` or `pcep` block.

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
- Turn on IP forwarding yourself. For IPv6, let a `radv` block with `vrrp` tell hosts about the
  virtual router, see below.
- Routers of a group must agree on `version`, `address` and, with `version 2`, on `interval`.
  Differences are logged. There is no authentication.
- FRR and Keepalived include a pseudo-header in the checksum of version 3 over IPv4, but RFC 9568
  does not. Iris accepts both and sends what the first router it hears uses.
- Changing the options of a running `vrrp` block restarts it, so another router takes over briefly.
- If Iris is killed with `SIGKILL`, the interface stays until Iris runs again.

## Router advertisements

IPv6 hosts find their router and get addresses by router advertisements (RFC 4861).

```
radv lan {
    interface eth1 {                        # or a pattern such as "lan*"; may be repeated
        max-interval 10m;                   # 4s to 30m; the time between two of them is random
        lifetime 30m;                       # for how long hosts use the router; 0 for never
        preference high;                    # low, medium, high (RFC 4191)
        managed;                            # hosts get addresses from DHCPv6
        other-config;                       # hosts get only other settings from DHCPv6
        mtu 1480;
        valid-lifetime 30d;                 # for the networks of the interface itself
        preferred-lifetime 7d;
        prefix 2001:db8:7::/64 { autonomous off; }   # options for a prefix, or a further one
        route 2001:db8:f::/48 { preference low; lifetime 30m; }   # RFC 4191
        dns-server 2001:db8:1::53;          # RFC 8106
        dns-search example.org;
        nat64-prefix 64:ff9b::/96;          # RFC 8781
    }
    interface eth2 { vrrp 5; }              # speak for the virtual router with this VRID
}
```

- The `/64` networks of the interface are advertised by themselves; `own-prefixes off;` stops that.
  Hosts are told to give up a network that the interface no longer has.
- `lifetime`, `dns-lifetime` and the `lifetime` of a `route` are three times `max-interval` by
  default. Further options are `min-interval`, `hop-limit` (64), `reachable-time`,
  `retransmit-time`, `dns-lifetime` and, in a `prefix` block, `on-link off`.
- With `vrrp`, only the router that is Active sends, from the virtual link-local address. There has to
  be a `vrrp` block for IPv6 on the same interface.
- Turn on IPv6 forwarding yourself. When Iris stops, it tells hosts not to use this router any more.

## Multicast

PIM sparse mode (RFC 7761) forwards packets to groups of hosts, which tell their router with IGMP or MLD what they want to get.

```
pim groups {
    rendezvous-point 10.9.0.1 { group 239.0.0.0/8; }   # all groups without a block; may be repeated
    interface eth0;                      # towards other routers
    interface eth1 { igmp; }             # with hosts; `mld` for IPv6
    ipv4;                                # one family per block
}
```

- The table (`ipv4 { table …; }`) must have routes to the sources and the rendezvous points, also the connected ones: use `direct`. Turn on IP forwarding yourself. `rp_filter` in strict mode can drop packets.
- All routers must know the same rendezvous points. For groups in 232.0.0.0/8 or ff3x::/32 (`source-specific`), hosts name the source, and no rendezvous point is needed.
- Routers near the hosts change over to the shortest way from a source; `shortest-path off;` stays with the way through the rendezvous point.
- `igmp` and `mld` can have a block with `version`, `query-interval`, `response-interval`, `robustness` and `last-member-interval`. Further options of an `interface` are `dr-priority`, `hello-interval` and `passive`. Those of the block are `join-interval`, `keepalive` and `register-source`.
- Linux can do this once per address family, on up to 31 interfaces, and not in a VRF here. Iris does not learn rendezvous points from others (BSR) and has no bidirectional trees.

**MSDP** (RFC 3618) lets several rendezvous points tell each other about their sources. Several routers can then have the same rendezvous point address, and everybody uses the nearest one:

```
pim groups {
    rendezvous-point 10.9.0.100;         # also an address of this router
    interface eth*;
    msdp {
        address 10.9.0.1;                # of this router only
        originator 10.9.0.1;             # needed if others have the same rendezvous point
        peer 10.9.0.2 { mesh-group all; password "secret"; }
    }
    ipv4;
}
```

## NHRP

In a tunnel with many ends, routers register with a server and ask it where the others are, so that they can send packets to each other directly (RFC 2332). Together with `redirect`, this is what others call DMVPN phase 3. Create the tunnel yourself:

```bash
ip link add gre1 type gre local 192.0.2.2 key 42 ttl 64
ip addr add 10.255.0.2/32 dev gre1
ip link set gre1 up mtu 1400
```

```
nhrp spokes {                            # on the server: no `server` line, but `redirect;`
    interface gre1;
    server 10.255.0.1 at 192.0.2.1;      # its address in the tunnel, and where that is
    password "secret";                   # up to 8 bytes, sent in the clear
    holding-time 7200;                   # default
    ipv4;                                # one family per block
}
kernel out { ipv4 { import none; export all; } }   # also for the direct ways: RTS_NHRP
```

- Routes to the networks behind the others come from elsewhere: BGP through the tunnel, or a static route to the server.
- With `redirect`, the server tells a router when packets take a detour through it. That router then asks for the direct way and gets a route for it. `shortcut off;` ignores such hints. This needs the modules `nf_tables` and `nft_log`.
- `peer 10.255.0.9 at 192.0.2.9;` is for a router without NHRP, `unique;` keeps others from taking over the address of this one, and `source` sets the address on the outside.
- The outside is IPv4 only. **NHRP does not encrypt anything**; use IPsec for that.

## VRFs

`vrf <name>;` in a `bgp`, `ospf`, `babel`, `bfd`, `static`, `direct` or `kernel` block limits it to the interfaces of a VRF of Linux, and to connections through these. Different VRFs can use the same addresses. Create the VRF and its interfaces yourself, and give it tables of its own here:

```
table blue4 ipv4;
direct blue-links { vrf blue; ipv4 { table blue4; } }
kernel blue4-out { vrf blue; kernel-table 10; ipv4 { table blue4; import none; export all; } }   # `ip vrf` shows the number
bfd blue-bfd { vrf blue; }               # for the sessions with `bfd;` in this VRF
bgp blue-peer {
    vrf blue;
    local as 65001;
    neighbor 10.0.0.2 as 65002;
    bfd;
    ipv4 { table blue4; import all; export all; }
}
```

`vrf default;` means everything that is in no VRF. Without this option, a block sees all interfaces, but BGP, BFD and Babel only hear neighbors outside of VRFs: say `vrf default;` where interfaces in VRFs match the same pattern or have the same addresses. `vrrp` and `radv` name their interfaces, which may be in a VRF. A `pipe` between the tables of two VRFs makes routes of one known in the other.

## Static, direct, kernel, pipe and aggregate

```
static routes4 {
    ipv4;
    route 198.51.100.0/24 via 10.0.0.2;
    route 198.51.101.0/24 via 10.0.0.2 interface eth0 weight 2 onlink via interface eth1 preference 50;
    route 203.0.113.0/24 blackhole;      # or: unreachable, prohibit
    route 192.0.2.0/24 via 10.0.0.2 label 100/200;   # with MPLS labels, the outermost first
    route 192.0.3.0/24 via fe80::2 interface eth0 segments fc00:2::1 fc00:3::1;   # through SRv6 segments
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
    preferred-source 10.0.0.1;           # this host's own address for traffic along these routes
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

Routes with an AS_SET, as from `as-set`, only go to BGP neighbors with `allow-as-sets` (RFC 9774).

Without `preferred-source`, Linux picks the source address itself: one of the outgoing interface or, if that has none, of another interface. Set it when that is the wrong one, as on tunnels without addresses. The address must be on an interface that is up, any will do; until then the kernel refuses the routes, and `irisctl show protocols` says so. A change of this option removes the routes and installs them again.

## MPLS

The kernel needs its modules `mpls_router` and `mpls_iptunnel`. Iris does not load them; `modprobe -a mpls_router mpls_iptunnel` does, and a file in `/etc/modules-load.d` does so at every start. `irisctl show mpls` lists all labels of this router and what they are for.

```
mpls {                                   # optional
    interfaces eth* wg0;                 # accept labeled packets here, besides where LDP and OSPF do
    labels 30000-39999;                  # what Iris may assign by itself; 24000-65535 by default
    route 100 via 10.0.0.2 interface eth0 label 200/300;   # replace label 100 by these two
    route 101 via 10.0.0.2;              # remove the label
    route 102 local;                     # remove it, the packet is for this router
}
```

If a protocol already uses the label of a `route`, the route has to wait until that protocol is restarted; the log says which one.

Labels for routes come from one of these three. Routes in the table get them by themselves, so the `kernel` block needs nothing more.

**LDP** (RFC 5036, RFC 7552) gives a label to every route that has its next hop on one of these interfaces. It needs another protocol, such as OSPF, for the routes themselves.

```
ldp core {                               # only one
    interface eth* { hold-time 15; hello-interval 5; }
    neighbor 10.0.0.2 { password "secret"; }   # its router ID; TCP MD5
    keepalive-time 180;
    prefer-ipv4;                         # for sessions, when both families work
    targeted;                            # accept sessions from routers further away
    ipv4 {
        transport-address 10.0.0.1;      # by default the router ID, or a global address for IPv6
        export where net.len = 32;       # for which routes neighbors get labels; all by default
    }
    ipv6;
}
```

With both `ipv4` and `ipv6`, sessions run over IPv6. If the links only have IPv4 addresses, set `prefer-ipv4` on both sides, or there is no session.

Neighbors are found on directly connected links; `fast-reroute` of OSPF also asks for sessions with routers further away. Changing any option restarts the protocol. Loop detection and Downstream on Demand are missing.

`irisctl graceful-restart` keeps the labels, and neighbors with RFC 3478 go on using them. Iris does the same for neighbors that restart, for up to two minutes.

**OSPF segment routing** (RFC 8665, RFC 8666) does the same without a further protocol, in both versions. All routers of the network need it.

```
ospf core {
    segment-routing {
        global-block 16000-23999;        # default; best the same on all routers
        prefix-sid 10.0.0.1/32 index 1;  # an address of this router; the index must be unique in the network
        # ... index 1 no-php;            # keep the label up to this router; or `explicit-null`
    }
    area 0 { interface eth0; interface lo; }
    ipv4;
}
```

Packets to 10.0.0.1 then have label 16001. External routes have no labels of their own. For other ways than the shortest one, see [Traffic engineering](#traffic-engineering).

**Labeled BGP** (RFC 8277): `labeled;` in an `ipv4` or `ipv6` block exchanges routes with labels instead of plain ones. The neighbor needs the same setting. Interfaces towards such neighbors must be listed in `mpls { interfaces ...; }`. Each route has one label, and IPv6 routes need an IPv6 next hop (no 6PE).

With `segment-routing { global-block 16000-23999; prefix-sid 10.0.0.1/32 index 1; }` in the `bgp` block, labeled routes also carry the index of their label (RFC 8669), so that a prefix has the same label on all routers. OSPF, IS-IS and BGP can use the same block of labels.

If the kernel refuses a label route with several next hops, as Linux 6.19 does, Iris uses only the first of them.

## Traffic engineering

**What links are like.** OSPF and IS-IS can tell all routers more about a link than its cost (RFC 3630, RFC 5305). The following functions go by that.

```
ospf core {
    traffic-engineering 10.0.0.1;        # an address of this router that is always there
    area 0 {
        interface eth0 {
            te {
                metric 5;                # the cost by default
                groups 1 40;             # 0 to 255; what they mean is up to you
                srlg 7;                  # links with the same number may fail together
                delay 100 200;           # in microseconds: the least, and the most
                bandwidth 1000;          # in megabits per second
                reservable 800;
            }
        }
    }
    ipv4;
}
```

**Flexible algorithms** (RFC 9350) are further sets of shortest paths, for example the ones with the least delay. They need `segment-routing` or SRv6 in OSPF or IS-IS:

```
ospf core {
    flex-algorithm 128 {                 # 128 to 255
        metric delay;                    # or igp, te
        exclude 1;                       # groups; also include-any, include-all, and exclude-srlg
        priority 200;                    # the definition with the highest one counts
        prefix-metric;                   # also between areas
    }
    # flex-algorithm 128;                # take part, but leave the definition to others
    segment-routing {
        prefix-sid 10.0.0.1/32 index 1;
        prefix-sid 10.0.0.1/32 index 101 algorithm 128;
    }
    area 0 { interface eth0 { te { delay 100; } } interface lo; }
    ipv4;
}
```

With OSPF version 3, `locator fc00:1::/48 algorithm 128;` does the same for SRv6. These algorithms do not cross virtual links.

**SR policies** (RFC 9256) send routes with a certain color along a path of your choice:

```
sr-policy paths {
    policy west {
        color 100;
        endpoint 10.0.0.9;               # the next hop of the routes
        path {
            segments 16002 16009 weight 3;   # labels, the first of them known to this router
            segments 16003 16009 weight 1;   # or SRv6 segments: fc00:2::1 fc00:9::1
        }
        path spare { preference 50; segments 16009; }   # if the other one (100) does not work
        # binding 900;                   # packets with this label take the policy, too; or an SRv6
        #                                # segment, such as fc00:1::900, if the path has such ones
        # drop-if-invalid;               # rather drop packets than send them another way
        # headend 10.0.0.2;              # for another router: BGP sends it there
    }
}
bgp far-end {
    local as 65001;
    neighbor 10.0.0.9 as 65001;
    ipv4 { import filter { bgp_ext_community.add((color, 0, 100)); accept; }; export none; }
}
```

- The first number in `(color, 0, 100)` says which endpoints will do: 0 only the next hop, 1 also `0.0.0.0` or `::` of the same family, 2 those of either family.
- `sr-policy;` in a `bgp` block exchanges policies with neighbors (RFC 9830), so that a controller can set them. `irisctl show sr-policy` lists all paths and says which ones are in use.
- `next-csid block 32 node 16` after SRv6 segments packs several of them into one address (RFC 9800), and `replace-csid block 48 node 0 function 16` does it the other way. The segments must have been made for that, see "SRv6".

**RSVP-TE** (RFC 3209) sets up tunnels for which the routers on the way set aside bandwidth. All of them need an `rsvp` block, and `traffic-engineering` in OSPF or IS-IS.

```
rsvp tunnels {
    interface eth* { bandwidth 800; }    # what tunnels may have there, in megabits per second
    hello 5;                             # notice lost neighbors after 3 to 4 times that
    tunnel west {
        to 10.0.0.9;
        bandwidth 100;
        priority 6 3;                    # to get bandwidth, and to keep it: 0 beats 7
        path 10.0.0.2 loose 10.0.0.5;    # through these; computed by itself if left out
        exclude 1;                       # groups of links; also include-any and include-all
        fast-reroute node bandwidth;     # also around the next router, and with enough bandwidth
        route 10.20.0.0/16;              # what goes through it, besides packets to its end
    }
    ipv4;
}
```

BGP routes whose next hop is the end of a tunnel take it, too. Tunnels only carry IPv4.

- With `fast-reroute;` (RFC 4090), every router on the way sets up a bypass around the next link, or with `node` around the next router if there is a way. When something fails, packets take the bypass at once, and the router at the start then looks for a better path. The routers find bypasses with what OSPF or IS-IS says about `traffic-engineering`. `bandwidth` prefers bypasses that have the bandwidth of the tunnel. One bypass serves many tunnels; a separate one for each (one-to-one backup) is not supported.
- A failure is noticed when the interface goes down or `hello` gets no answers, so set `hello` to a low value.
- Messages are numbered and repeated until they arrive, and after that hardly at all (RFC 2961, RFC 8370), if the neighbor supports that. `refresh-reduction off;` turns this off. `node-hello 9;` says how often to check for routers further away.
- `irisctl show details <name>` lists tunnels, bypasses and neighbors.

**PCEP** (RFC 5440) lets another router or server compute the paths, for tunnels with `pce;` instead of `path`:

```
pcep servers {
    server 10.0.0.5 { password "secret"; }   # the first one that is there is asked
    accept-initiated;                    # servers may create tunnels and policies here
}
sr-policy paths {
    policy west {
        color 100;
        endpoint 10.0.0.9;
        path { pce labels; exclude 1; }   # the server computes this path, too
    }
}
```

```
pcep for-others {
    client 10.0.0.0/24 { password "secret"; }   # on the server: for whom to compute paths
    initiate north {                     # set this up at a client
        client 10.0.0.1;
        to 10.0.0.9;
        kind labels;                     # or `rsvp`, `srv6`
        color 7;
        bandwidth 50;
        via 10.0.0.3;
    }
}
```

- A block can have servers, clients or both. As a server, Iris computes paths from what its OSPF or IS-IS knows with `traffic-engineering`; paths of labels or SRv6 segments also need `segment-routing` or `locator` there.
- Tunnels with `pce;` are handed over to the server (RFC 8231), which changes their path when the network changes. If it goes away, they stay as they are.
- With `initiate`, a server sets up paths at its clients (RFC 8281): RSVP-TE tunnels, or SR policies (RFC 8664, RFC 9603), which have a `color` and may have a `preference`. `exclude`, `include-any`, `include-all` and `priority` are as for RSVP-TE. The client needs `accept-initiated;` and an `rsvp` or `sr-policy` block.
- `path { pce labels; }` and `path { pce srv6; }` need a server that supports RFC 8231. This works with `pathd` of FRR 10.3 as the client of Iris.

## SRv6

Packets to an address of the list `sid` do what it says (RFC 8986). Routes with `segments` send packets through such addresses. The kernel needs `CONFIG_IPV6_SEG6_LWTUNNEL`. `irisctl show srv6` lists the segments.

```
srv6 {
    interfaces eth0;                     # accept packets with a segment routing header here
    sid fc00:1::1 end;                   # continue to the next segment; `end psp` removes the header early
    sid fc00:1::2 end-x via 2001:db8::2 interface eth0;   # the same, but through this neighbor
    sid fc00:1::3 end-dx4 via 10.0.0.2;  # unpack an IPv4 packet and send it there; `end-dx6` for IPv6
    sid fc00:1::4 end-dt4 table 10;      # unpack and look it up in the table of a VRF
    sid fc00:1::6 end-dt6 table 254;     # any table for IPv6; 255 for addresses of this router
    sid fc00:1::7 end-dt46 table 11;     # either family, also in the table of a VRF
}
```

- Other routers need routes to these addresses. `locator` in OSPF version 3 and IS-IS announces them, see below; with other protocols, export a `static` route.
- `end-dt4` and `end-dt46` need a VRF device with that table (`ip link add ... type vrf table 10`), which Iris does not create.
- Link-local addresses cannot be used after `via` here.
- `sid fc00:0:1:: end next-csid block 32 node 16;` makes a segment that others can compress (RFC 9800), also with `end-x`. Linux needs whole bytes for both numbers.

**Announcing segments**: OSPF version 3 tells the network which segments a router has (RFC 9513), and BGP which segment leads to a route (RFC 9252). Here, IPv4 routes of a VRF cross a network that only has IPv6:

```
srv6 {
    interfaces eth0;
    sid fc00:1::1 end;
    sid fc00:1::46 end-dt46 table 10;
}
ospf core {
    version 3;
    area 0 {
        locator fc00:1::/48;             # the prefix of the segments; repeatable
        interface eth0;
        interface lo;
    }
    ipv6;
}
kernel main { ipv6 { import none; export ospf; } }
bgp other-end {
    local 2001:db8:f::1 as 65000;
    neighbor 2001:db8:f::2 as 65000;
    srv6;                                # use the segments of this neighbor
    extended-next-hop;                   # IPv4 routes with an IPv6 next hop
    ipv4 {
        srv6-sid fc00:1::46;             # routes from here lead to this segment
        import all;
        export static;
    }
}
```

- A `locator` is a prefix that contains addresses of the `sid` list. OSPF announces it as an ordinary network as well, so routers without SRv6 also pass the packets on. Packets to unused addresses in it are dropped.
- `end-x`, `end-dx4` and `end-dx6` segments are announced with the link to their neighbor. If there are several neighbors on the link, Iris recognizes the right one only by an address that it announces as a `/128`.
- OSPF and IS-IS use the segments of others for backup paths and flexible algorithms. `irisctl show link-state` lists them if the `ospf` block has `link-state;`.
- With `srv6;`, packets for a BGP route go to its segment in one more IPv6 header. The routing table needs a route to that segment, for example from OSPF, and the kernel needs it in its main table. Without one, the BGP route is unreachable.
- `srv6-sid` names an entry of the `sid` list that unpacks this address family: `end-dt4`, `end-dx4`, `end-dt6`, `end-dx6` or `end-dt46`. It goes along with the routes that have this router as their next hop. It cannot be combined with `labeled`.
- A route reflector passes segments on. Set `srv6;` only for neighbors in your own network: whoever knows a segment can send packets into the VRF behind it, so filter packets to these addresses at the borders.
- FRR 10.3 understands the segments of Iris in ordinary routes, but only sends its own ones with VPN routes: use `l3vpn` for these.

## VPNs

**L3VPN** (RFC 4364, RFC 4659) connects the VRFs of several routers through BGP. Routes say with their *targets* which VPN they belong to. The *route distinguisher* `rd` only keeps the same prefixes of different VPNs apart, and should be different for every VRF on every router.

```
mpls { interfaces eth0; }                # towards the other routers
table red4 ipv4;
direct red-links { vrf red; ipv4 { table red4; } }
kernel red-out { vrf red; kernel-table 10; ipv4 { table red4; import none; export bgp; } }
l3vpn red {
    vrf red;                             # create it yourself, with `ip link add red type vrf table 10`
    rd 10.0.0.1:1;
    target 65001:1;                      # or import-target and export-target; may be repeated
    ipv4 { table red4; export direct; }  # what others get to know; also ipv6
}
bgp pe2 {
    local 10.0.0.1 as 65001;
    neighbor 10.0.0.2 as 65001;
    vpn;                                 # `vpn ipv4;` for just one of them
    # route-targets;                     # only send what the other side wants (RFC 4684)
    ipv4 { import none; export none; }
}
```

- The routes of others come into the table with the source `bgp`. `irisctl show bgp` lists all of them, also those that no VRF wants. FRR 10.3 only uses IPv6 routes of a VPN if the session runs over IPv6.
- Packets need a labeled way to the other router: from LDP, segment routing, RSVP or an SR policy, or because it is directly connected. `without-tunnels;` in the `l3vpn` block does without, if you know that all routers on the way pass labels on.
- With `srv6-sid fc00:1::46;`, packets go to that segment instead of having a label (RFC 9252). It has to be in `srv6 { ... }`, such as `end-dt46 table 10`, and the `bgp` block needs `srv6;`.
- Between several ASes, there are three ways. VRFs can be connected back to back, each side as a customer of the other (option A). A router at the border can pass VPN routes on with labels of its own (option B): set `vpn next-hop-self;` as below, and list the interface in `mpls { interfaces ...; }`. Or the borders only exchange routes with labels for the routers themselves (`labeled;`), and these exchange the VPN routes directly with `multihop` (option C).

```
bgp other-as {                           # to the other AS
    local 192.0.2.1 as 65001;
    neighbor 192.0.2.2 as 65002;
    vpn next-hop-self;
    ipv4 { import none; export none; }
}
```

**EVPN** (RFC 7432, RFC 8365) connects Ethernet networks through VXLAN. BGP says where each host is, so nothing has to be flooded to find out. Create the devices yourself:

```bash
ip link add br10 type bridge
ip link add vx10 type vxlan id 10 local 10.0.0.1 dstport 4789 nolearning
ip link set vx10 master br10 up
ip link set br10 up
```

```
evpn lan { as 65001; }                   # the target of each network is 65001:<its number>
bgp leaf2 {
    local 10.0.0.1 as 65001;
    neighbor 10.0.0.2 as 65001;
    evpn;
    ipv4 { import none; export none; }
}
```

- Iris uses all VXLAN devices with a `local` address that are in a bridge; `interface vx*;` limits that. A block `vni 10 { rd …; target …; vlan 10; }` sets something else for a network. It needs `vlan` if the bridge has several VLANs, with one VXLAN device for each.
- `advertise-gateway;` also tells others the addresses that this router itself has in the networks. Do not use it if all routers have the same ones.
- To route between networks, or IP prefixes through EVPN (RFC 9135, RFC 9136), give the VRF a VXLAN device of its own, in a bridge that belongs to the VRF, and name it in the `l3vpn` block: `vxlan vx1000;` instead of a label. Then `evpn;` in the `bgp` block is enough.
- `multicast-proxy;` sends multicast only to routers whose hosts have asked for it with IGMP or MLD (RFC 9251). Packets of this kind need Linux 6.4 or later for VXLAN, and a bridge with `mcast_querier 1`.
- One VXLAN device for several networks is not supported.

**A host with links to several routers** (multihoming): the host sees one bundle of links, the routers a bridge port each, which they name with the same number.

```
evpn lan {
    as 65001;
    multicast-proxy;                     # only where hosts want it
    segment bond0 {                      # the link to the host
        esi 03:44:38:39:ff:ff:01:00:00:01;   # the same on all routers of the link
        # single-active;                 # only one router uses the link at a time
        # election preference 100;       # or `modulo` (default), `highest-weight`
    }
}
```

The routers agree on which of them sends packets for everybody to the host (RFC 8584); `election` says how. With `single-active`, the links must not be a bundle (LACP) for the host. After a router comes back, up to three seconds can pass until that is settled. A packet to an unknown host may arrive twice on such a link. FRR on Linux does not hold back such packets when it is not elected, so do not mix it with Iris on one link.

**EVPN over MPLS** needs no VXLAN device, but a pair of virtual interfaces for each network, one of them in the bridge. Packets need a labeled way to the other routers, as for L3VPN; `without-tunnels;` works here, too.

```bash
ip link add ev100 type veth peer name ev100-br
ip link set ev100-br up
ip link set ev100 master br100 up
```

```
mpls { interfaces eth0; }
evpn lan { as 65001; network 100 { mpls ev100; } }
```

## Flow specifications

Rules that say what happens to certain packets, for example to stop an attack (RFC 8955, RFC 8956). BGP passes them on, and Linux can apply them.

```
flowspec rules {
    nftables;                            # apply all rules, also those of neighbors, to the packets of this router
    rule {
        destination 192.0.2.0/24;
        protocol udp;                    # a name or a number
        source-port 53 123;              # one of these
        length >=1000&<=1500 >4000;      # `&`: both; 1000-1500 is the same
        then rate 125000;                # bytes per second; the rest is discarded
    }
    rule {
        destination 2001:db8:1::/48;
        protocol tcp;
        tcp-flags syn&!ack;              # syn+ack: both set; syn/ack: at least one of them
        then discard;
    }
}
bgp upstream {
    local as 65001;
    neighbor 10.0.0.2 as 65000;
    flowspec;                            # for the address families of the session
    ipv4 { import all; export all; }
}
```

| Condition | Values |
| :--- | :--- |
| `destination`, `source` | A prefix. For IPv6, `::1:0/64-112` compares only bits 64 to 111. |
| `protocol` | Numbers, `icmp`, `icmpv6`, `tcp`, `udp`, `gre`, `esp`, `ospf`, `sctp` |
| `port`, `destination-port`, `source-port` | Of TCP and UDP. `port` is either of them. |
| `icmp-type`, `icmp-code`, `length`, `dscp`, `flow-label` | Numbers |
| `tcp-flags` | `fin`, `syn`, `rst`, `psh`, `ack`, `urg`, `ece`, `cwr` |
| `fragment` | `dont-fragment`, `later` (any but the first), `first`, `last` |

A packet has to meet all conditions of a rule, but only one of the values after the name of a condition. Without a prefix, a rule needs `family ipv4;` or `family ipv6;`.

After `then` come one or more of these: `accept`, `discard`, `rate <bytes per second>`, `packet-rate <packets per second>`, `mark <dscp>`, `sample` (log the packets), `redirect <address>` (to another router, RFC 10085), `redirect <AS:number>` (into a VRF) and `continue`. Without `continue`, no other rule applies to the packet. The order of rules in the file does not matter: more specific ones come first, as the RFCs demand.

With `flowspec;`, a neighbor in another AS may only have rules for destinations that this router reaches through that neighbor (RFC 9117). Others are listed as `invalid` and neither applied nor passed on; that includes all rules without a destination. `flowspec unchecked;` accepts every rule. A rule in the configuration wins against one for the same packets from a neighbor. All rules of a neighbor end with its session. Import and export filters do not apply to them.

`nftables` creates the table `inet iris-flow`, which takes effect on packets that arrive, also those for this host, before it is decided where they go. It ends together with Iris, but stays during `irisctl graceful-restart`. `irisctl show flowspec` lists all rules, `nft list table inet iris-flow` shows counters. If another program has removed the table, `irisctl reload rules` puts it back.

`redirect <address>` sends packets along the best route to that address in `master4` or `master6`; rate limits do not apply to them. Without a route, the rule counts as if it had no `redirect`. Neighbors in another AS may only name routers in the AS that the rule comes from, unless `flowspec unchecked;` is set. A community that asks for copies of the packets is only passed on. `redirect <AS:number>` needs a VRF that imports this route target, see `l3vpn`; without one, the rule has no effect. For both, Iris uses the firewall marks 0x1f100000 to 0x1f10ffff, routing tables with the same numbers, and policy rules (`ip rule`) with priority 990.

## Topology for other programs

With `link-state;` in an `ospf` block and in a `bgp` block, BGP tells the neighbor about the routers, links and prefixes that OSPF knows (BGP-LS, RFC 9552, with segment routing according to RFC 9085 and RFC 9514). Controllers use that to compute paths.

```
ospf core { link-state instance 1; area 0 { interface eth0; } ipv4; }   # tells several networks apart; 0 by default
bgp controller {
    local as 65001;
    neighbor 10.0.0.9 as 65001;
    link-state;
    extended-messages;                   # for large networks
    ipv4 { import none; export none; }
}
```

`irisctl show link-state` lists the own topology and what neighbors sent. The latter is only shown, not used or passed on to other neighbors.

## State as YANG data

`irisctl show yang` prints interfaces, protocols and routes as JSON (RFC 7951) for standard modules: `ietf-interfaces`, `ietf-ip`, `ietf-routing` (RFC 8349), `ietf-ospf` (RFC 9129), `ietf-bfd` (RFC 9314) and `ietf-babel` (RFC 9647). `-t master4` limits the routes to one table. What these modules have no place for, such as the preference of a route, follows [iris-routing.yang](./yang/iris-routing.yang).

IS-IS, RIP and RIFT are only listed by name and state. LSAs of OSPF come with their headers and as raw data, not decoded. Missing are virtual links, BFD sessions in VRFs, routes of Babel that depend on the source address, and its neighbors without an `interface`.

## NETCONF and RESTCONF

`irisctl` serves both and talks to `irisd` through the control socket. The state is that of `irisctl show yang`. The configuration follows [iris-config.yang](./yang/iris-config.yang): it is one text in the format of this document, in the leaf `/iris-config:config/text`.

The SSH server starts NETCONF (RFC 6241). Add this to `/etc/ssh/sshd_config`:

```
Subsystem netconf /usr/local/bin/irisctl netconf
```

The user who logs in needs access to the control socket, which usually means root. NETCONF 1.0 and 1.1, subtree filters, edits of `running`, a candidate configuration, commits that must be confirmed, validation and locks are supported. Each session has a candidate configuration of its own. A commit only changes what is in use: copy `running` to `startup` to write the configuration file. While `running` is locked, `irisctl configure` and `irisctl rollback` fail. There are no XPath filters and no notifications.

RESTCONF (RFC 8040) is a process of its own that listens on a Unix socket. It has no encryption and no passwords, so it belongs behind a web server:

```
irisctl restconf --listen /run/iris/restconf.sock --group www-data
```

```
location ~ ^/(restconf|\.well-known/host-meta) {      # nginx, in a server with TLS
    auth_basic "Iris"; auth_basic_user_file /etc/nginx/iris.htpasswd;
    proxy_pass http://unix:/run/iris/restconf.sock;
}
```

Whoever can reach the socket can change the configuration. Changes through RESTCONF take effect at once and are written to the configuration file; `If-Match` keeps you from overwriting those of others. JSON and XML are supported, and the query parameters `depth`, `fields` and `content`. `/restconf/data/ietf-routing:routing/ribs/rib=master4` reads just one table.

`irisctl show config` prints the configuration in use. If the file has an `include`, this is the whole of it, without comments.

## RPKI, MRT and BMP

```
rpki validator {
    server rpki.example.net port 323;    # a name or an address; 323 is the default
    refresh 10m;                         # these three are the defaults; the server may change them,
    retry 30;                            # unless `keep` follows, as in `refresh 10m keep;`
    expire 2h;                           # drop the ROAs after so long without news
    # min-version 1;                     # of the protocol, 0 to 2
    # max-version 1;                     # 2 by default
    # ignore-max-length;                 # also accept more specific routes than the ROAs allow
    # roa-table dn42;                    # for filters that only want these ROAs, see below; repeatable
    roa 203.0.113.0/24 max 24 as 65001;  # static entry
    aspa 65001 providers 65010 65020;    # the providers of an AS, or `0` if it has none; see below
    # ssh {                              # connect through SSH; the default port is 22 then
    #     user rpki;
    #     private-key "/etc/iris/rpki";
    #     known-hosts "/etc/iris/known_hosts";
    # }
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
    # adj-rib-in;                        # also what neighbors send, before the import filter
    # adj-rib-out;                       # also what is sent to them (RFC 8671)
    # statistics-interval 5m;            # numbers of routes (RFC 9972)
}
```

In filters, `roa_check()` checks a route against the ROAs of all `rpki` blocks and returns `ROA_VALID`, `ROA_INVALID` or `ROA_UNKNOWN`. `roa_check(dn42)` only looks at the blocks with `roa-table dn42;`, and `roa_check(dn42, net, 65001)` checks another prefix or AS. When ROAs change, Iris runs the filters that use them again; for BGP, that takes `rpki-reload`. The neighbors are not asked for their routes (RFC 9324).

**ASPA** (from drafts that may still change) finds route leaks: an AS says who its providers are, and a path that does not fit cannot be right. Servers with version 2 of the protocol send this, and `irisctl show aspa` lists it. In filters, `aspa_check()` returns `ASPA_VALID`, `ASPA_INVALID` or `ASPA_UNKNOWN`:

```
filter from-neighbor { if aspa_check() = ASPA_INVALID then reject; accept; }
```

What is possible in a path depends on the `role` of the session. Without one, the neighbor is taken for a provider, the least strict case. `aspa_check_upstream()` checks a path as from a customer or peer, `aspa_check_downstream()` as from a provider. As with ROAs, `rpki-reload` checks the routes again after changes.

For `ssh`, Iris runs the program `ssh`, which has to be installed. The private key must not have a passphrase. The key of the server has to be in the `known-hosts` file, or without that option in `~/.ssh/known_hosts` of the user that runs Iris; otherwise, Iris does not connect.

By default, `bmp` reports the best BGP routes, each under the neighbor it came from. `loc-rib` adds the best routes of the table whatever their source, under a peer of its own (type 3); it needs `local-as`.

`adj-rib-in` and `adj-rib-out` report the messages of all sessions that use the table, without any attributes that Iris does not know. If a collector cannot keep up and 64 MB of messages are waiting, Iris closes the connection and starts again.

**BGPsec** (RFC 8205) signs the path of every route, so that no AS on the way can be left out or made up. It only helps as far as all neighbors on the path do it.

```
rpki keys {
    server rpki.example.net;             # validators know the public keys of others
    router-key 65002 "/etc/iris/as65002.pem";   # or read one from a file
}
bgp upstream {
    local as 65001;
    neighbor 192.0.2.2 as 65002;
    bgpsec {
        key "/etc/iris/router.pem";      # sign with this; without it, only check
        # send-only;                     # do not ask the neighbor for signed paths
        # transparent-neighbor;          # a route server that is not in the path
    }
    extended-messages;                   # signatures are long
    ipv4 {
        import filter { if bgpsec_check() = ROA_INVALID then reject; accept; };
        export static;
    }
}
```

`openssl ecparam -name prime256v1 -genkey -noout -out router.pem` makes a key. `bgpsec_check()` returns `ROA_VALID`, `ROA_INVALID` or, for paths without signatures, `ROA_UNKNOWN`. Iris rejects nothing by itself. It needs an eBGP session without `labeled` and without confederations. To use a changed key file, run `irisctl restart <name>`.

## Changing the configuration

`irisctl configure` reads the file again and only restarts what has changed. New filters and `damping` options take effect without a restart.

- `irisctl configure --check` changes nothing. It shows which protocols would start, stop or restart, and the lines that differ from the running configuration.
- `irisctl configure --confirm-within 5m` goes back to the last configuration unless `irisctl confirm` follows within that time, for changes that may cut you off.
- `irisctl rollback` goes back to the configuration before the last `configure`; a second one undoes the first. Iris only remembers that one, and forgets it when it restarts.

Going back does not touch the file: correct it before Iris reads it the next time. `router-id`, `control-socket` and the address family of a table only change with a restart of Iris.

## Restarting Iris

`irisctl graceful-restart` replaces the running process with the installed version of `irisd`, for example after an upgrade, while packets keep flowing. It first checks the configuration file and does nothing if that has errors.

The kernel routes stay in place. BGP neighbors with graceful restart (RFC 4724), OSPF neighbors (RFC 3623, RFC 5187) and IS-IS neighbors (RFC 5306) are asked to keep their routes as well. The new process waits until the neighbors have sent their routes again, for at most 4 minutes, and only then changes the kernel's routes and announces its own.

- BGP needs `graceful-restart on;`, which is the default, and a neighbor that supports it. Other neighbors drop their routes until the session is back.
- With BFD, a neighbor may notice the interruption and drop the routes anyway.
- MPLS labels stay the same. Only RSVP-TE tunnels are interrupted, as they are set up anew.
- `systemctl restart iris` is an ordinary restart: it removes the routes.

## Converting from BIRD

```bash
irisd convert /etc/bird/bird.conf -o iris.conf
```

This is a one-off conversion; `irisd` does not load BIRD files. Includes are merged into the result, templates are expanded, and `define`s and expressions such as `(A * 2)` are replaced by their value.

Whatever cannot be converted is listed on standard error and at the top of the result, with its line in the BIRD file. **Go through that list before using the result**: `krt_prefsrc` in a filter, for example, is on it, as `preferred-source` in the `kernel` block replaces it. Options that the BIRD file leaves out keep BIRD's defaults: where Iris's default differs, the result spells the value out, as in `hold-time 240;`. A file with unbalanced braces is not converted at all.

The exit status is 0 when everything was converted, 2 when the list is not empty, and 1 when there is no result.
