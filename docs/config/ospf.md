# OSPF

```iris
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
}

table main4 ipv4 {
    receive from core all;
    send to core static;                 # or an IPv6 table in version 3; these routes become external ones
}
```

## Interfaces

An interface belongs to the first `interface` line that matches its name. Interfaces may appear and disappear while Iris runs. OSPF needs multicast on them; WireGuard passes it on only if the allowed IPs contain `224.0.0.5/32` (version 2) or `ff02::5/128` (version 3), and the packets of version 3 also need link-local addresses.

Networks that do not pass on multicast need one of two other types and the addresses of the neighbors, link-local ones in version 3:

- `network-type nbma;` works like `broadcast`, with a designated router. All routers must be able to reach each other. List all neighbors that can become the designated router; if there is a list, Iris ignores other routers.
- `network-type ptmp;` treats each neighbor as a link of its own, so not all of them need to reach each other. Without a `neighbor` line it uses multicast.

```iris
interface wg0 { network-type ptmp; neighbor 10.0.0.2; neighbor 10.0.0.3; }
```

A link can also carry a second adjacency for another area (RFC 5185), so that traffic inside that area may use it, too. Both ends need `interface eth0 { multi-area; }` in the second area, besides the ordinary `interface eth0` in the first one. There may be only one neighbor on the link.

## Areas

An instance with interfaces in several areas, one of them area 0, is a border router and tells each area about the networks of the others. Every area must touch area 0 or have a virtual link to it, see below. All routers of an area must agree on its type:

- A `stub-area` has no external routes. Its border routers announce a default route instead, with `default-cost` (1 if not set).
- An `nssa` (RFC 3101) can have its own external routes. One of its border routers, the one with the highest router ID, passes them on to the other areas; `always-translate` makes this router do so in any case. There is a default route only with `default-cost` or `no-summary`.

A border router without a connection to area 0 can get one through an ordinary area that it shares with another border router. Both need a `virtual-link` with the router ID of the other in that area:

```iris
area 1 {
    interface eth0;
    virtual-link 10.0.0.2 { hello-interval 10; dead-interval 40; authentication hmac-sha256 key 1 "secret"; }
}
area 2 { interface eth1; }
```

The block after the router ID is optional, and `authentication` is that of area 0. The link comes up by itself once the area has a route to the other router, and its cost is that of the route. In version 3, both routers need a global IPv6 address on an interface in this area.

## Authentication

| Types | Password |
| :--- | :--- |
| `simple "…"` | up to 8 bytes, sent in the clear |
| `md5 key N "…"` | up to 16 bytes |
| `hmac-sha1`, `hmac-sha256`, `hmac-sha384` or `hmac-sha512`, then `key N "…"` (RFC 5709) | up to 255 bytes |

Both sides need the same type, key number and password. Packets that fail the check are dropped.

Version 3 only has the HMAC types (RFC 7166). In version 2, `extended-sequence` after an HMAC password (RFC 7474) also protects against packets repeated after a restart. It needs a neighbor that supports it and a clock that does not run backwards between two starts; version 3 always works like this.

## Changes without a restart

**Changes without a restart**: `cost`, `graceful-shutdown`, `stub-router` and `spf-delay` change while the neighbors stay adjacent; other options of an `ospf` block restart it.

- `graceful-shutdown;` announces the highest cost for a link and asks the router at the other end to do so, too (RFC 8379), so traffic leaves the link before you take it down. Routers without support for this only see our own cost.
- `bfd { strict; }` becomes adjacent only once BFD works (RFC 9355), if the neighbor also has this turned on. With other neighbors it is an ordinary `bfd;`.
- `spf-delay` says how long to wait before calculating routes: `initial` after a first change, `short` if more follow, and `long` if that goes on for longer than `learn`. After `hold-down` without changes, it starts over. All routers of a network should have the same values.

## Fast reroute

**Fast reroute**: with `fast-reroute;`, Iris works out a second way for every route before anything fails, and switches to it as soon as a neighbor is lost (use `bfd` to notice that quickly). It only affects routes through this router, so each router that should do this needs the option. Which backup paths exist depends on the labels:

- With `segment-routing`, labels lead packets along the path that is used after the failure (TI-LFA, RFC 9855). This works for nearly every single failure.
- With LDP, a packet can go to a router further away that has a safe path (remote LFA, RFC 7490). Set `targeted;` in the `ldp` block of all routers, so that they accept sessions for this.
- Otherwise, only a neighbor that has a safe path of its own can help (LFA, RFC 5286).

`irisctl show protocols` says how many routes have a backup. Routes with several next hops use the remaining ones. With SRv6 segments in version 3, IPv6 packets take the same paths as with labels; the routers need an `end` segment for that, best with `psp`, and `end-x` segments for their links. Flexible algorithms have backup paths of their own. There are none in the backbone if there are virtual links. While the other routers calculate new routes, short loops are still possible (RFC 8333 is missing).

## Restarts of neighbors

When a neighbor announces a graceful restart (RFC 3623, RFC 5187), Iris keeps its routes until it is back, for at most 30 minutes. It stops waiting as soon as the topology changes. For restarts of Iris itself, see [Restarting Iris](../guide/operation#restarting-iris).

## IPv4 with version 3

**IPv4 with version 3** (RFC 5838): name an IPv4 table instead of an IPv6 one. The neighbors must support that, and find each other through link-local IPv6 addresses. `instance` is then 64 by default, and may go up to 95. Virtual links and SRv6 do not work with this.

## See also

- [MPLS](./mpls): segment routing, and LDP next to OSPF
- [Traffic engineering](./traffic-engineering): properties of links, flexible algorithms
- [SRv6](./srv6): announcing segments
