# BGP

```iris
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
        receive-limit 5000 action disable;  # what to do about too many routes, see below
        accept-limit 1000 action warn;
        send-limit 100;
        keep-filtered;
        next-hop-self;                   # on, off, ebgp or ibgp: for routes from such neighbors only
        next-hop-keep;                   # likewise
        igp-table main4;                 # resolve next hops through this table, see below
        add-paths both;                  # rx, tx, both, off
        # labeled;                       # routes with MPLS labels (RFC 8277), see "MPLS"
        # srv6-sid fc00:1::46;           # announce this segment with the routes, see "SRv6"
        orf-receive;                     # let the neighbor filter what is sent to it (RFC 5291)
        orf-send 10.0.0.0/8 max 24;      # ask the neighbor for these prefixes only; repeatable
    }
    ipv6 {
        next-hop-address 2001:db8::1;    # only for the family written second
    }
}

# Options shared by several sessions. A session's own options win.
template bgp ibgp {
    local as $MY_AS;
    ipv4 { next-hop-self; }
}
bgp rr1 from ibgp { neighbor 10.0.0.2 as $MY_AS; }

table main4 ipv4 {
    receive from upstream filter upstream-in;
    receive from ibgp all;
    send to upstream static;
    send to ibgp all;
}
table main6 ipv6 {
    receive from upstream all;
}
```

A `local` address and the neighbor must be of the same family.

`ipv4` and `ipv6` do not share options: what one sets does not apply to the other. If a template has the same block, the options of both are combined, and those of the session itself win.

## Neighbors

A link-local neighbor needs the name of its interface after a `%`, as in `neighbor fe80::1%wg0 as 65002;`. Its link-local next hops then use that interface. Several neighbors can have the same link-local address on different interfaces. Without the interface, Iris cannot connect to the neighbor, only accept its connections.

With a `range`, Iris waits for connections from any number of neighbors in that prefix. Each gets a session of its own, called `<name>/<address>` in `irisctl show protocols`, with the options and filters of the block. The session disappears a few seconds after the connection is gone. `external` in place of an AS, as in `neighbor 192.0.2.2 external;`, accepts any AS but the own one. A `range` without `as` accepts any AS, so take care what the table exchanges with it. Several blocks can listen on the same address and port: a neighbor belongs to the block that names its address, else to the one with the longest matching `range`.

## Next hops

The next hops of routes from iBGP and `multihop` neighbors usually are not in a connected subnet. Iris looks them up in the table that the routes go into, or in `igp-table` if that is set. While there is no route to a next hop, its routes are not used.

With `extended-next-hop`, IPv4 routes can have IPv6 next hops. If the `ipv4` block has an `igp-table`, these are looked up in the `igp-table` of the `ipv6` block. Without that, the IPv6 table of the session is used, or the main IPv6 table if the session has none.

## Too many routes

Three limits protect against too many routes, each with an `action`:

- `receive-limit` counts what the neighbor sends, before the filter; `accept-limit` counts what the filter accepts, and `send-limit` what is sent to the neighbor.
- `block` (the default) leaves out the routes beyond the limit, and `warn` only logs a message.
- `restart` ends the session and tries again after 60 seconds, then after ever longer times of up to 5 minutes. `disable` ends it until `irisctl restart <name>`. Both exist for BGP only; other protocols just have `accept-limit`.

## Route flap damping

`damping` (RFC 2439, default thresholds from RFC 7196) works on eBGP sessions and is off by default. A withdrawal adds 1000 to the penalty of a route and a change of its attributes adds 500; announcing it again and losing the session add nothing. The penalty halves every `half-life`. A suppressed route is neither used nor passed on, and returns by itself at most `max-suppress-time` after its last flap. `irisctl show damping` lists the routes that flapped recently; `irisctl restart <name>` clears the history of a session. With `monitor-only` the penalties are counted but no route is suppressed: the session shows `would damp:N` instead of `damped:N`. `irisctl configure` turns `damping` on or off and changes its options, `monitor-only` included, without restarting the session; the history is kept unless damping is turned off, and routes are suppressed or returned at once where the new options say so. Each session keeps the history of at most 100000 routes and, beyond that, drops the unsuppressed ones with the lowest penalty first.

## Restarts of neighbors

`graceful-notification` (RFC 8538) needs graceful restart on both sides and a neighbor that supports it. Routes then also survive an expired hold timer and most errors that end a session. They are still dropped at once after `irisctl disable` or `restart`, after a loss of BFD, and when the neighbor ends the session for good (Hard Reset).

`long-lived-graceful-restart` takes `on`, `aware` (only help the neighbor) or `off`, the default, and needs `graceful-restart`. With `on`, Iris also asks the neighbor to keep its routes for `long-lived-stale-time`. This works for all kinds of routes in the session, those of VPNs included. When a neighbor does not return within its restart time, its routes stay for the time it asked for, but any other route is better, and they are only passed on to neighbors that support this too. Routes with the community `NO_LLGR` (`65535:7`) are dropped.

## Passwords

`password` protects the TCP connection itself, so both sides need the same one; if they differ, the connection just times out. Changing it restarts the session. Sessions with the same neighbor address must have the same password.

`tcp-ao` is the successor of `password`, with the algorithms `aes-128-cmac`, `hmac-sha1`, `hmac-sha256`, `hmac-sha384` and `hmac-sha512`. It needs Linux 6.7 or later with `CONFIG_TCP_AO`; many distributions leave that out. `receive-id N` after the password is for neighbors that send another key number than they expect. To replace a key, give the new one as a second line on both sides, then move it to the first place on both, then remove the old one. When Iris connects, it always signs with the first key. A change of keys restarts the session.

## Outbound route filters

`orf-send PREFIX [min N] [max N]` asks the neighbor to announce only matching routes, which saves the work of sending and rejecting the others. It is a request: a neighbor without `orf-receive` (RFC 5291 and 5292) ignores it, so the policy after `receive from` must still reject what is not wanted. Without `min` and `max` only the prefix itself matches; `max` includes longer ones, up to that length. With `orf-receive`, nothing is sent to a neighbor that announced filters until they arrive.

## Blackholes

`honor-blackhole` installs received routes with the community `65535:666` as blackholes and adds `no-export` to them. **Let the policy after `receive from` accept such routes only for prefixes that belong to the neighbor**, or it can cut off anyone's traffic. Prefixes as long as /32 or /128 must be accepted as well.

## Validation state

`send-validation-state` attaches the origin validation state to every route sent and updates it when the ROAs change; as long as there are no ROAs, received states are passed on as they are. Filters can test and set it as `(ovs, ROA_VALID)`, `(ovs, ROA_UNKNOWN)` and `(ovs, ROA_INVALID)`, for example `if (ovs, ROA_INVALID) ~ bgp_ext_community then reject;`. States received over eBGP are always removed.

## Confederations

In a confederation, `local as` is the member AS and `confederation` the AS of the whole. All routers of the confederation need `confederation`; set `confederation-member` towards neighbors in other member ASes. Routes from those count as internal, and LOCAL_PREF and MED are passed on to them.

## AIGP

`aigp` handles the accumulated IGP metric, by which routers of one administration compare paths across several ASes. By default it is on for iBGP and confederation neighbors and off for others, whose AIGP attributes are ignored. `originate` also attaches it to routes that do not have one, with their IGP metric. Filters can read and set `bgp_aigp`. **Do not turn it on towards other networks.**
