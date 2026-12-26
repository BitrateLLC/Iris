# Multicast

PIM sparse mode (RFC 7761) forwards packets to groups of hosts, which tell their router with IGMP or MLD what they want to get.

```iris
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

## MSDP

**MSDP** (RFC 3618) lets several rendezvous points tell each other about their sources. Several routers can then have the same rendezvous point address, and everybody uses the nearest one:

```iris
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
