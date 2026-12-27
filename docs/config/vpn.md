# VPNs

## L3VPN

**L3VPN** (RFC 4364, RFC 4659) connects the VRFs of several routers through BGP. Routes say with their *targets* which VPN they belong to. The *route distinguisher* `rd` only keeps the same prefixes of different VPNs apart, and should be different for every VRF on every router.

```iris
mpls { interfaces eth0; }                # towards the other routers
direct red-links { vrf red; }
kernel red-out { vrf red; kernel-table 10; }
l3vpn red {
    vrf red;                             # create it yourself, with `ip link add red type vrf table 10`
    rd 10.0.0.1:1;
    target 65001:1;                      # or receive-target and send-target; may be repeated
}
bgp pe2 {
    local 10.0.0.1 as 65001;
    neighbor 10.0.0.2 as 65001;
    vpn;                                 # `vpn ipv4;` for just one of them
    # route-targets;                     # only send what the other side wants (RFC 4684)
    ipv4;
}

table red4 ipv4 {
    receive from red-links all;
    receive from red all;
    send to red-out bgp;
    send to red direct;                  # what others get to know; an IPv6 table, too
}
table main4 ipv4 {
    receive from pe2 nothing;
}
```

- The routes of others come into the table with the source `bgp`. `irisctl show bgp` lists all of them, also those that no VRF wants. FRR 10.3 only uses IPv6 routes of a VPN if the session runs over IPv6.
- Packets need a labeled way to the other router: from LDP, segment routing, RSVP or an SR policy, or because it is directly connected. `without-tunnels;` in the `l3vpn` block does without, if you know that all routers on the way pass labels on.
- With `srv6-sid fc00:1::46;`, packets go to that segment instead of having a label (RFC 9252). It has to be in `srv6 { ... }`, such as `end-dt46 table 10`, and the `bgp` block needs `srv6;`.
- Between several ASes, there are three ways. VRFs can be connected back to back, each side as a customer of the other (option A). A router at the border can pass VPN routes on with labels of its own (option B): set `vpn next-hop-self;` as below, and list the interface in `mpls { interfaces ...; }`. Or the borders only exchange routes with labels for the routers themselves (`labeled;`), and these exchange the VPN routes directly with `multihop` (option C).

```iris
bgp other-as {                           # to the other AS
    local 192.0.2.1 as 65001;
    neighbor 192.0.2.2 as 65002;
    vpn next-hop-self;
    ipv4;
}

table main4 ipv4 {
    receive from other-as nothing;
}
```

## EVPN

**EVPN** (RFC 7432, RFC 8365) connects Ethernet networks through VXLAN. BGP says where each host is, so nothing has to be flooded to find out. Create the devices yourself:

```bash
ip link add br10 type bridge
ip link add vx10 type vxlan id 10 local 10.0.0.1 dstport 4789 nolearning
ip link set vx10 master br10 up
ip link set br10 up
```

```iris
evpn lan { as 65001; }                   # the target of each network is 65001:<its number>
bgp leaf2 {
    local 10.0.0.1 as 65001;
    neighbor 10.0.0.2 as 65001;
    evpn;
    ipv4;
}

table main4 ipv4 {
    receive from leaf2 nothing;
}
```

- Iris uses all VXLAN devices with a `local` address that are in a bridge; `interface vx*;` limits that. A block `vni 10 { rd …; target …; vlan 10; }` sets something else for a network. It needs `vlan` if the bridge has several VLANs, with one VXLAN device for each.
- `advertise-gateway;` also tells others the addresses that this router itself has in the networks. Do not use it if all routers have the same ones.
- To route between networks, or IP prefixes through EVPN (RFC 9135, RFC 9136), give the VRF a VXLAN device of its own, in a bridge that belongs to the VRF, and name it in the `l3vpn` block: `vxlan vx1000;` instead of a label. Then `evpn;` in the `bgp` block is enough.
- `multicast-proxy;` sends multicast only to routers whose hosts have asked for it with IGMP or MLD (RFC 9251). Packets of this kind need Linux 6.4 or later for VXLAN, and a bridge with `mcast_querier 1`.
- One VXLAN device for several networks is not supported.

## Hosts with links to several routers

**A host with links to several routers** (multihoming): the host sees one bundle of links, the routers a bridge port each, which they name with the same number.

```iris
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

## EVPN over MPLS

**EVPN over MPLS** needs no VXLAN device, but a pair of virtual interfaces for each network, one of them in the bridge. Packets need a labeled way to the other routers, as for L3VPN; `without-tunnels;` works here, too.

```bash
ip link add ev100 type veth peer name ev100-br
ip link set ev100-br up
ip link set ev100 master br100 up
```

```iris
mpls { interfaces eth0; }
evpn lan { as 65001; network 100 { mpls ev100; } }
```
