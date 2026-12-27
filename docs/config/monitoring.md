# MRT, BMP and BGP-LS

## MRT

Writes the routes of a table to a file at regular intervals (RFC 6396). Programs such as `bgpdump` read these files.

```iris
mrt dumps {
    table main4;
    file "/var/log/iris/%Y%m%d-%H%M.mrt";
    interval 1h;
    local-as $MY_AS;
}
```

## BMP

Reports BGP routes to a collector as they change (RFC 7854).

```iris
bmp monitor {
    table main4;
    collector 192.0.2.20 port 11019;
    system-name "core1";
    local-as $MY_AS;
    loc-rib;                             # also report the table itself (RFC 9069)
    # adj-rib-in;                        # also what neighbors send, before the filter
    # adj-rib-out;                       # also what is sent to them (RFC 8671)
    # statistics-interval 5m;            # numbers of routes (RFC 9972)
}
```

By default, `bmp` reports the best BGP routes, each under the neighbor it came from. `loc-rib` adds the best routes of the table whatever their source, under a peer of its own (type 3); it needs `local-as`.

`adj-rib-in` and `adj-rib-out` report the messages of all sessions that use the table, without any attributes that Iris does not know. If a collector cannot keep up and 64 MB of messages are waiting, Iris closes the connection and starts again.

## Topology for other programs

With `link-state;` in an `ospf` block and in a `bgp` block, BGP tells the neighbor about the routers, links and prefixes that OSPF knows (BGP-LS, RFC 9552, with segment routing according to RFC 9085 and RFC 9514). Controllers use that to compute paths.

```iris
ospf core { link-state instance 1; area 0 { interface eth0; } }   # tells several networks apart; 0 by default
bgp controller {
    local as 65001;
    neighbor 10.0.0.9 as 65001;
    link-state;
    extended-messages;                   # for large networks
    ipv4;
}

table main4 ipv4 {
    receive from core all;
    receive from controller nothing;
}
```

`irisctl show link-state` lists the own topology and what neighbors sent. The latter is only shown, not used or passed on to other neighbors.
