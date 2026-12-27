# Configuration format

Iris reads one format, by default from `/etc/iris/iris.conf`. Check a file with `irisd -p -c <file>`.

- A statement ends in `;` or in a `{ ... }` block. Comments are `# ...`, `// ...` and `/* ... */`.
- Unknown options, repeated options and unusable values are errors, reported as `file:line`.
- Switches are written `bfd;` or `bfd on;`, and turned off with `bfd off;`.
- Times are in seconds unless they have a unit: `90`, `90s`, `5m`, `1h`. BFD times always need one: `300ms`.
- Every protocol is written `<kind> <name> { ... }`; names are unique, also among templates. Any of them can have `disabled;`.

## Global settings

```iris
router-id 10.0.0.1;                      # required
control-socket "/run/iris/iris.ctl";     # default
table main4 ipv4;                        # a routing table; the first one of a family is its main table
table main6 ipv6;
let MY_AS = 65001;                       # use as $MY_AS; any filter expression works
include "peers/*.conf";                  # relative to this file; * and ? in the file name

function is_private() -> bool { return net ~ [ 10.0.0.0/8+ ]; }
filter upstream-in {
    if is_private() then reject;
    bgp_local_pref = 150;
    accept;                              # a route that gets no verdict is rejected
}
```

[Filter language](./filters) explains functions and filters.

## Tables and policies {#tables}

There are no built-in tables: create each one with `table <name> ipv4 { ... }` or `table <name> ipv6 { ... }`. The names are up to you; the examples in this manual use `main4` and `main6`. The order in the file only matters among tables: **the first one of each address family is the main table**. Iris looks there for the way to other routers, and `irisctl` uses it when no table is named.

A protocol says what it is, and the tables say which routes go where:

```iris
bgp peer {
    local as $MY_AS;
    neighbor 192.0.2.2 as 65002;
    ipv4 {                               # options for IPv4 routes
        preference 120;
        accept-limit 1000;               # stop at this many routes
    }
}

table main4 ipv4 {
    receive from peer filter upstream-in;   # from the neighbor into main4
    send to peer static, bgp;            # from main4 to the neighbor
}
```

- **What is not written does not happen.** Without `receive from`, a table takes nothing from a protocol; without `send to`, it gives nothing to it.
- A protocol that no table mentions is an error, and so is a name that does not exist.
- The name of a `bgp` template stands for all sessions that use it. What is written for a session itself replaces this, separately for `receive` and `send`. A session without `ipv6;` skips what an IPv6 table says about its template, and the same goes for `ipv4;`.
- `bgp` needs `ipv4;` or `ipv6;` for each kind of route that it exchanges with the neighbor. Other protocols only need such a block for options.
- `bgp`, `babel`, `ldp`, `l3vpn`, `isis` and `rift` can use one IPv4 and one IPv6 table; for the others, write one protocol per family.

After the name comes one of these:

| Policy | Lets through |
| :--- | :--- |
| `all` | Everything |
| `nothing` | Nothing |
| `static, bgp` | Routes of all protocols of these kinds: `static`, `direct`, `kernel`, `bgp`, `ospf`, `babel`, `aggregate`, `rip`, `isis`, `rift`, `rsvp`, `nhrp` |
| `own4, my-peer` | Routes of the protocols with these names. The name of a template stands for all its sessions. |
| `where net ~ [ 10.0.0.0/8+ ]` | What meets the condition |
| `filter upstream-in` | What a filter with a name accepts |
| `filter { if net.len > 24 then reject; accept; }` | The same, written in place |

Lists only work after `send to` and in a `pipe`, and can mix kinds and names: `send to peer own4, bgp;`. A name must belong to a protocol that the table receives routes from, also through a `pipe`.

`static`, `direct`, `nhrp` and `rsvp` only work with `receive from`, `ldp` only with `send to`. `mrt`, `bmp` and `pim` have no routes of their own; they name the table that they read in their block, as in `table main4;`.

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
