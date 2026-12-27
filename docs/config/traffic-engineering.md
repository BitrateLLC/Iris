# Traffic engineering

## Properties of links

**What links are like.** OSPF and IS-IS can tell all routers more about a link than its cost (RFC 3630, RFC 5305). The following functions go by that.

```iris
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
}

table main4 ipv4 {
    receive from core all;
}
```

## Flexible algorithms

**Flexible algorithms** (RFC 9350) are further sets of shortest paths, for example the ones with the least delay. They need `segment-routing` or SRv6 in OSPF or IS-IS:

```iris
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
}

table main4 ipv4 {
    receive from core all;
}
```

With OSPF version 3, `locator fc00:1::/48 algorithm 128;` does the same for SRv6. These algorithms do not cross virtual links.

## SR policies

**SR policies** (RFC 9256) send routes with a certain color along a path of your choice:

```iris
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
    ipv4;
}

table main4 ipv4 {
    receive from far-end filter { bgp_ext_community.add((color, 0, 100)); accept; }
}
```

- The first number in `(color, 0, 100)` says which endpoints will do: 0 only the next hop, 1 also `0.0.0.0` or `::` of the same family, 2 those of either family.
- `sr-policy;` in a `bgp` block exchanges policies with neighbors (RFC 9830), so that a controller can set them. `irisctl show sr-policy` lists all paths and says which ones are in use.
- `next-csid block 32 node 16` after SRv6 segments packs several of them into one address (RFC 9800), and `replace-csid block 48 node 0 function 16` does it the other way. The segments must have been made for that, see [SRv6](./srv6).

## RSVP-TE

**RSVP-TE** (RFC 3209) sets up tunnels for which the routers on the way set aside bandwidth. All of them need an `rsvp` block, and `traffic-engineering` in OSPF or IS-IS.

```iris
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
}

table main4 ipv4 {
    receive from tunnels all;
}
```

BGP routes whose next hop is the end of a tunnel take it, too. Tunnels only carry IPv4.

- With `fast-reroute;` (RFC 4090), every router on the way sets up a bypass around the next link, or with `node` around the next router if there is a way. When something fails, packets take the bypass at once, and the router at the start then looks for a better path. The routers find bypasses with what OSPF or IS-IS says about `traffic-engineering`. `bandwidth` prefers bypasses that have the bandwidth of the tunnel. One bypass serves many tunnels; a separate one for each (one-to-one backup) is not supported.
- A failure is noticed when the interface goes down or `hello` gets no answers, so set `hello` to a low value.
- Messages are numbered and repeated until they arrive, and after that hardly at all (RFC 2961, RFC 8370), if the neighbor supports that. `refresh-reduction off;` turns this off. `node-hello 9;` says how often to check for routers further away.
- `irisctl show details <name>` lists tunnels, bypasses and neighbors.

## PCEP

**PCEP** (RFC 5440) lets another router or server compute the paths, for tunnels with `pce;` instead of `path`:

```iris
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

```iris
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
