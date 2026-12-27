# VRFs

`vrf <name>;` in a `bgp`, `ospf`, `babel`, `bfd`, `static`, `direct` or `kernel` block limits it to the interfaces of a VRF of Linux, and to connections through these. Different VRFs can use the same addresses. Create the VRF and its interfaces yourself, and give it tables of its own here:

```iris
direct blue-links { vrf blue; }
kernel blue4-out { vrf blue; kernel-table 10; }   # `ip vrf` shows the number
bfd blue-bfd { vrf blue; }               # for the sessions with `bfd;` in this VRF
bgp blue-peer {
    vrf blue;
    local as 65001;
    neighbor 10.0.0.2 as 65002;
    bfd;
    ipv4;
}

table blue4 ipv4 {
    receive from blue-links all;
    receive from blue-peer all;
    send to blue4-out all;
    send to blue-peer all;
}
```

`vrf default;` means everything that is in no VRF. Without this option, a block sees all interfaces, but BGP, BFD and Babel only hear neighbors outside of VRFs: say `vrf default;` where interfaces in VRFs match the same pattern or have the same addresses. `vrrp` and `radv` name their interfaces, which may be in a VRF. A `pipe` between the tables of two VRFs makes routes of one known in the other.
