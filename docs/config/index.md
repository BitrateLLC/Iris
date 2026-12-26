# Configuration format

Iris reads one format, by default from `/etc/iris/iris.conf`. Check a file with `irisd -p -c <file>`.

- A statement ends in `;` or in a `{ ... }` block. Comments are `# ...`, `// ...` and `/* ... */`.
- Unknown options, repeated options and unusable values are errors, reported as `file:line`.
- Switches are written `bfd;` or `bfd on;`, and turned off with `bfd off;`.
- Times are in seconds unless they have a unit: `90`, `90s`, `5m`, `1h`. BFD times always need one: `300ms`.
- Every protocol is written `<kind> <name> { ... }`; names are unique. Any of them can have `disabled;`.

## Global settings

```iris
router-id 10.0.0.1;                      # required
control-socket "/run/iris/iris.ctl";     # default
table cust4 ipv4;                        # master4 and master6 always exist
define MY_AS = 65001;                    # use as $MY_AS; any filter expression works
include "peers/*.conf";                  # relative to this file; * and ? in the file name

function is_private() -> bool { return net ~ [ 10.0.0.0/8+ ]; }
filter upstream-in {
    if is_private() then reject;
    bgp_local_pref = 150;
    accept;                              # a route that gets no verdict is rejected
}
```

[Filter language](./filters) explains functions and filters.

## Address families

Protocols that exchange routes with a table have an `ipv4` or `ipv6` block. `ipv4;` alone takes the defaults. `bgp`, `babel`, `ldp`, `l3vpn`, `isis` and `rift` can have both; for the others, write one protocol per family.

```iris
ipv4 {
    table cust4;                         # master4 / master6 by default
    preference 120;
    import all;                          # the default, except on eBGP
    export none;                         # the default, except on eBGP
    # Other policies:
    #   filter upstream-in;              a named filter
    #   filter { if net.len > 24 then reject; accept; }
    #   where net ~ [ 10.0.0.0/8+ ];     accept only what matches
    #   static direct;                   by source: static direct kernel bgp ospf pipe babel aggregate
    #                                    rip isis rift rsvp nhrp
}
```

`static` and `direct` only have `import`.

## All blocks

| Block | For |
| :--- | :--- |
| `bgp` | [BGP neighbors](./bgp) |
| `ospf` | [OSPFv2 and OSPFv3](./ospf) |
| `isis` | [IS-IS](./isis) |
| `babel` | [Babel](./babel) |
| `rip` | [RIPv2 and RIPng](./rip) |
| `rift` | [RIFT, for data centers](./rift) |
| `static`, `direct`, `kernel`, `pipe`, `aggregate` | [Own routes, and the exchange with Linux and between tables](./tables) |
| `bfd` | [Detects failed neighbors quickly](./bfd) |
| `rpki` | [ROAs, ASPA and BGPsec keys](./rpki) |
| `vrrp` | [Shared gateway addresses](./vrrp) |
| `radv` | [IPv6 router advertisements](./radv) |
| `pim` | [Multicast, with IGMP, MLD and MSDP](./multicast) |
| `nhrp` | [Shortcuts between tunnels (DMVPN)](./nhrp) |
| `mpls`, `ldp` | [MPLS labels](./mpls) |
| `rsvp`, `sr-policy`, `pcep` | [Traffic engineering](./traffic-engineering) |
| `srv6` | [Segment routing over IPv6](./srv6) |
| `l3vpn`, `evpn` | [VPNs](./vpn) |
| `flowspec` | [Rules that drop or limit traffic](./flowspec) |
| `mrt`, `bmp` | [Dumps and monitoring of BGP](./monitoring) |

See [What Iris is](../guide/introduction#how-it-works) for their default preferences.
