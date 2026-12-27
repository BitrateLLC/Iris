# SRv6

Packets to an address of the list `sid` do what it says (RFC 8986). Routes with `segments` send packets through such addresses. The kernel needs `CONFIG_IPV6_SEG6_LWTUNNEL`. `irisctl show srv6` lists the segments.

```iris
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

- Other routers need routes to these addresses. `locator` in OSPF version 3 and IS-IS announces them, see below; with other protocols, send a `static` route.
- `end-dt4` and `end-dt46` need a VRF device with that table (`ip link add ... type vrf table 10`), which Iris does not create.
- Link-local addresses cannot be used after `via` here.
- `sid fc00:0:1:: end next-csid block 32 node 16;` makes a segment that others can compress (RFC 9800), also with `end-x`. Linux needs whole bytes for both numbers.

## Announcing segments

**Announcing segments**: OSPF version 3 tells the network which segments a router has (RFC 9513), and BGP which segment leads to a route (RFC 9252). Here, IPv4 routes of a VRF cross a network that only has IPv6:

```iris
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
}
kernel linux6 { kernel-table 254; }
bgp other-end {
    local 2001:db8:f::1 as 65000;
    neighbor 2001:db8:f::2 as 65000;
    srv6;                                # use the segments of this neighbor
    extended-next-hop;                   # IPv4 routes with an IPv6 next hop
    ipv4 {
        srv6-sid fc00:1::46;             # routes from here lead to this segment
    }
}

table main6 ipv6 {
    receive from core all;
    send to linux6 ospf;
}
table main4 ipv4 {
    receive from other-end all;
    send to other-end static;
}
```

- A `locator` is a prefix that contains addresses of the `sid` list. OSPF announces it as an ordinary network as well, so routers without SRv6 also pass the packets on. Packets to unused addresses in it are dropped.
- `end-x`, `end-dx4` and `end-dx6` segments are announced with the link to their neighbor. If there are several neighbors on the link, Iris recognizes the right one only by an address that it announces as a `/128`.
- OSPF and IS-IS use the segments of others for backup paths and flexible algorithms. `irisctl show link-state` lists them if the `ospf` block has `link-state;`.
- With `srv6;`, packets for a BGP route go to its segment in one more IPv6 header. The routing table needs a route to that segment, for example from OSPF, and the kernel needs it in its main table. Without one, the BGP route is unreachable.
- `srv6-sid` names an entry of the `sid` list that unpacks this address family: `end-dt4`, `end-dx4`, `end-dt6`, `end-dx6` or `end-dt46`. It goes along with the routes that have this router as their next hop. It cannot be combined with `labeled`.
- A route reflector passes segments on. Set `srv6;` only for neighbors in your own network: whoever knows a segment can send packets into the VRF behind it, so filter packets to these addresses at the borders.
- FRR 10.3 understands the segments of Iris in ordinary routes, but only sends its own ones with VPN routes: use `l3vpn` for these.
