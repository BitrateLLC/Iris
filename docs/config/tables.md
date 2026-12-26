# Static, direct, kernel, pipe and aggregate

These blocks bring routes into the tables of Iris and out of them again without any neighbor.

## static

Routes that you write down yourself.

```iris
static routes4 {
    ipv4;
    route 198.51.100.0/24 via 10.0.0.2;
    route 198.51.101.0/24 via 10.0.0.2 interface eth0 weight 2 onlink via interface eth1 preference 50;
    route 203.0.113.0/24 blackhole;      # or: unreachable, prohibit
    route 192.0.2.0/24 via 10.0.0.2 label 100/200;   # with MPLS labels, the outermost first
    route 192.0.3.0/24 via fe80::2 interface eth0 segments fc00:2::1 fc00:3::1;   # through SRv6 segments
}
```

## direct

Routes for the subnets of the interfaces of this host.

```iris
direct lan {
    interfaces eth* lo;                  # all by default
    exclude-interfaces docker0;
    scan-interval 10;
    ipv4;
}
```

## kernel

Installs routes into a routing table of Linux. **Without a `kernel` block, Iris only learns and announces routes, and the packets of this host do not follow them.**

```iris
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
```

Without `preferred-source`, Linux picks the source address itself: one of the outgoing interface or, if that has none, of another interface. Set it when that is the wrong one, as on tunnels without addresses. The address must be on an interface that is up, any will do; until then the kernel refuses the routes, and `irisctl show protocols` says so. A change of this option removes the routes and installs them again.

## pipe

Passes routes between two tables.

```iris
pipe to-cust {
    table master4;
    peer-table cust4;
    mode transparent;                    # or: opaque
    import none;                         # from peer-table into table
    export all;                          # from table into peer-table
}
```

## aggregate

Announces a summary while there are more specific routes for it.

```iris
aggregate summaries {
    local-as $MY_AS;
    summary 10.0.0.0/8 { preference 190; as-set; summary-only; min-contributors 1; }
    ipv4 { export all; }
}
```

Routes with an AS_SET, as from `as-set`, only go to BGP neighbors with `allow-as-sets` (RFC 9774).
