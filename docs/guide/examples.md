# Example configurations

Each example is a complete file. The addresses and AS numbers are placeholders. Check yours with `irisd -p -c <file>` before you use it.

## Two providers

Announces your own prefix to two providers, prefers the routes of the first one, and makes the way through the second one look longer to others.

```iris
router-id 192.0.2.1;

let OWN_AS = 65001;
let OWN_NETS = [ 203.0.113.0/24 ];

rpki validator { server 127.0.0.1 port 3323; }
bfd sessions { }
kernel linux4 { kernel-table 254; }
static own { route 203.0.113.0/24 blackhole; }

function is_bogon() -> bool {
    return net ~ [ 0.0.0.0/8+, 10.0.0.0/8+, 100.64.0.0/10+, 127.0.0.0/8+, 169.254.0.0/16+,
                   172.16.0.0/12+, 192.0.2.0/24+, 192.168.0.0/16+, 198.18.0.0/15+,
                   198.51.100.0/24+, 203.0.113.0/24+, 224.0.0.0/3+ ];
}
function check() -> bool {
    if net.len < 8 || net.len > 24 || is_bogon() then return false;
    if bgp_path.len > 64 then return false;
    return roa_check() != ROA_INVALID;
}
filter from-main {
    if !check() then reject;
    bgp_local_pref = 200;
    accept;
}
filter from-backup {
    if !check() then reject;
    bgp_local_pref = 100;
    accept;
}
filter to-main { if net ~ $OWN_NETS then accept; reject; }
filter to-backup {
    if net !~ $OWN_NETS then reject;
    bgp_path.prepend($OWN_AS);
    bgp_path.prepend($OWN_AS);
    accept;
}

template bgp transit {
    local as $OWN_AS;
    role customer;
    rpki-reload;
    bfd;
}
bgp main from transit {
    neighbor 198.51.100.1 as 65010;
    ipv4 { accept-limit 1500000 action restart; }
}
bgp backup from transit {
    neighbor 198.51.100.5 as 65020;
    ipv4 { accept-limit 1500000 action restart; }
}

table main4 ipv4 {
    receive from own all;
    receive from main filter from-main;
    receive from backup filter from-backup;
    send to linux4 all;
    send to main filter to-main;
    send to backup filter to-backup;
}
```

- `role customer` says what you are to the neighbor. Routes from one provider then cannot leak to the other, even if a filter has a mistake (RFC 9234).
- `check` rejects what should never be on the Internet, very long AS paths, and routes that RPKI says are wrong. It needs a validator such as Routinator that serves RPKI-to-Router on port 3323 of this host. Until that has loaded its data, all routes count as unknown and get in.
- `rpki-reload` runs the filters again when the data of the validator changes.
- `bfd;` in the session needs the `bfd` block, even if that is empty, and a neighbor that uses BFD, too.

## dn42 {#dn42}

[dn42](https://dn42.dev) is a private network for experiments, mostly made of WireGuard tunnels. The neighbors here only have link-local addresses, and IPv4 routes use them as well (`extended-next-hop`).

```iris
router-id 172.20.0.1;

let OWN_AS = 4242420001;
let OWN_NET = 172.20.0.0/26;
let OWN_NET6 = fd00:1234:5678::/48;

rpki dn42 { server 127.0.0.1 port 8282; refresh 10m; }

kernel linux4 {
    kernel-table 254;
    preferred-source 172.20.0.1;
}
kernel linux6 {
    kernel-table 254;
    preferred-source fd00:1234:5678::1;
}
static own4 { route 172.20.0.0/26 unreachable; }
static own6 { route fd00:1234:5678::/48 unreachable; }

filter dn42-in4 {
    if net ~ $OWN_NET then reject;
    if net !~ [ 172.20.0.0/14{21,29}, 172.20.0.0/24{28,32}, 172.21.0.0/24{28,32},
                172.22.0.0/24{28,32}, 172.23.0.0/24{28,32}, 172.31.0.0/16+, 10.100.0.0/14+,
                10.127.0.0/16+, 10.0.0.0/8{15,24} ] then reject;
    if roa_check() != ROA_VALID then reject;
    accept;
}
filter dn42-in6 {
    if net ~ $OWN_NET6 then reject;
    if net !~ [ fd00::/8{44,64} ] then reject;
    if roa_check() != ROA_VALID then reject;
    accept;
}

template bgp dn42-peer {
    local as $OWN_AS;
    extended-next-hop;
    rpki-reload;
    enforce-first-as;
    ipv4 {
        accept-limit 10000 action block;
    }
    ipv6 {
        accept-limit 10000 action block;
    }
}

bgp peer1 from dn42-peer { neighbor fe80::2%wg-peer1 as 4242420002; }
bgp peer2 from dn42-peer { neighbor fe80::3%wg-peer2 as 4242420003; }

table main4 ipv4 {
    receive from own4 all;
    receive from dn42-peer filter dn42-in4;
    send to linux4 bgp;
    send to dn42-peer static, bgp;
}
table main6 ipv6 {
    receive from own6 all;
    receive from dn42-peer filter dn42-in6;
    send to linux6 bgp;
    send to dn42-peer static, bgp;
}
```

- The name of the interface follows the link-local address of the neighbor after a `%`. `wg-peer1` needs a link-local address of its own, and `AllowedIPs` that let everything through, with `Table = off` so that WireGuard sets no routes.
- `preferred-source` is the address that this host uses in dn42. It has to be on some interface:

  ```bash
  ip link add dn42 type dummy
  ip addr add 172.20.0.1/32 dev dn42
  ip addr add fd00:1234:5678::1/128 dev dn42
  ip link set dn42 up
  ```

- **`roa_check() != ROA_VALID` rejects everything until the ROAs are there.** They come from a program such as StayRTR that serves the ROA file of dn42, here on port 8282. If `show protocols` says `rx:900` but `show route` is empty, look at the line of `rpki` first.
- With several neighbors, routes from one are passed on to the others. To announce only your own prefix, write `send to dn42-peer own4;`, and `own6` in the other table.

## An internal network

OSPF finds the ways inside the network, and iBGP distributes the routes from outside. This router is the route reflector: the others only need a session with it, not with each other.

```iris
router-id 10.0.0.1;

let OWN_AS = 65001;

bfd sessions { }
kernel linux4 { kernel-table 254; }

ospf core {
    area 0 {
        interface lo { passive; }
        interface eth1 { network-type ptp; bfd; }
        interface eth2 { network-type ptp; bfd; }
    }
}

template bgp clients {
    local 10.0.0.1 as $OWN_AS;
    rr-client;
    ipv4 { next-hop-self ebgp; }
}
bgp r2 from clients { neighbor 10.0.0.2 as $OWN_AS; }
bgp r3 from clients { neighbor 10.0.0.3 as $OWN_AS; }

table main4 ipv4 {
    receive from core all;
    receive from clients all;
    send to linux4 all;
    send to clients bgp;
}
```

The other routers have the same `ospf` block and one session, without `rr-client`:

```iris
bgp rr {
    local 10.0.0.2 as 65001;
    neighbor 10.0.0.1 as 65001;
    ipv4 { next-hop-self ebgp; }
}

table main4 ipv4 {
    receive from rr all;
    send to rr static, bgp;
}
```

- The sessions use the addresses of `lo`, which stay reachable when a link fails. `interface lo { passive; }` tells the network about them.
- `next-hop-self ebgp` puts this router in as the next hop of routes from other ASes, as the others do not know the networks at the border.

## A gateway for hosts

Two routers share the addresses 10.0.2.1 and 2001:db8:2::1. The one with the higher priority has them until it fails. IPv6 hosts learn the gateway and a DNS server by themselves.

```iris
router-id 10.0.2.2;

vrrp gw4 { interface eth1; vrid 5; address 10.0.2.1; priority 150; }
vrrp gw6 { interface eth1; vrid 5; address 2001:db8:2::1; priority 150; }

radv lan {
    interface eth1 {
        vrrp 5;
        dns-server 2001:db8:1::53;
        dns-search example.org;
    }
}
```

The other router has the same configuration with a `router-id` of its own and `priority 100`. Each needs an address of its own on `eth1`, and [forwarding](./installation#let-linux-forward-packets) has to be on.
