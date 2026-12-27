# MPLS

The kernel needs its modules `mpls_router` and `mpls_iptunnel`. Iris does not load them; `modprobe -a mpls_router mpls_iptunnel` does, and a file in `/etc/modules-load.d` does so at every start. `irisctl show mpls` lists all labels of this router and what they are for.

```iris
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

## LDP

**LDP** (RFC 5036, RFC 7552) gives a label to every route that has its next hop on one of these interfaces. It needs another protocol, such as OSPF, for the routes themselves.

```iris
ldp core {                               # only one
    interface eth* { hold-time 15; hello-interval 5; }
    neighbor 10.0.0.2 { password "secret"; }   # its router ID; TCP MD5
    keepalive-time 180;
    prefer-ipv4;                         # for sessions, when both families work
    targeted;                            # accept sessions from routers further away
    ipv4 {
        transport-address 10.0.0.1;      # by default the router ID, or a global address for IPv6
    }
}

table main4 ipv4 {
    send to core where net.len = 32;     # for which routes neighbors get labels
}
table main6 ipv6 {
    send to core all;
}
```

With tables of both families, sessions run over IPv6. If the links only have IPv4 addresses, set `prefer-ipv4` on both sides, or there is no session.

Neighbors are found on directly connected links; `fast-reroute` of OSPF also asks for sessions with routers further away. Changing any option restarts the protocol. Loop detection and Downstream on Demand are missing.

`irisctl graceful-restart` keeps the labels, and neighbors with RFC 3478 go on using them. Iris does the same for neighbors that restart, for up to two minutes.

## OSPF segment routing

**OSPF segment routing** (RFC 8665, RFC 8666) does the same without a further protocol, in both versions. All routers of the network need it.

```iris
ospf core {
    segment-routing {
        global-block 16000-23999;        # default; best the same on all routers
        prefix-sid 10.0.0.1/32 index 1;  # an address of this router; the index must be unique in the network
        # ... index 1 no-php;            # keep the label up to this router; or `explicit-null`
    }
    area 0 { interface eth0; interface lo; }
}

table main4 ipv4 {
    receive from core all;
}
```

Packets to 10.0.0.1 then have label 16001. External routes have no labels of their own. For other ways than the shortest one, see [Traffic engineering](./traffic-engineering).

## Labeled BGP

**Labeled BGP** (RFC 8277): `labeled;` in an `ipv4` or `ipv6` block exchanges routes with labels instead of plain ones. The neighbor needs the same setting. Interfaces towards such neighbors must be listed in `mpls { interfaces ...; }`. Each route has one label, and IPv6 routes need an IPv6 next hop (no 6PE).

With `segment-routing { global-block 16000-23999; prefix-sid 10.0.0.1/32 index 1; }` in the `bgp` block, labeled routes also carry the index of their label (RFC 8669), so that a prefix has the same label on all routers. OSPF, IS-IS and BGP can use the same block of labels.

If the kernel refuses a label route with several next hops, as Linux 6.19 does, Iris uses only the first of them.
