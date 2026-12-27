# IS-IS

For IPv4 and IPv6 at once. It runs directly on Ethernet, without IP, so it does not work on tunnels such as WireGuard.

```iris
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
}

table main4 ipv4 {
    receive from core all;
    send to core static;
}
table main6 ipv6 {
    receive from core all;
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

## Segment routing and fast reroute

Segment routing (RFC 8667, RFC 9352), flexible algorithms and fast reroute work as in OSPF, but the options are directly in the `isis` block:

```iris
isis core {
    area 49.0001;
    fast-reroute;                        # have a backup path ready for every route
    segment-routing { prefix-sid 10.0.0.1/32 index 1; }   # an address of this router; the index must be unique
    locator fc00:1::/48;                 # for SRv6; the segments are those of the `srv6` block
    interface eth* { network-type ptp; }
    interface lo { passive; }
}

table main4 ipv4 {
    receive from core all;
}
table main6 ipv6 {
    receive from core all;
}
```

`flex-algorithm` is as in [Traffic engineering](./traffic-engineering). With SRv6 alone, only IPv6 has backup paths through other routers. When a neighbor restarts (RFC 5306, RFC 8706), Iris keeps its routes, and neighbors do the same during [`irisctl graceful-restart`](../guide/operation#restarting-iris).
