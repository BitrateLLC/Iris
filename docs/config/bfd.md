# BFD

BFD (RFC 5880) notices within a fraction of a second that a neighbor is gone.

```iris
bfd peers {
    listen 0.0.0.0 port 3784;            # default
    neighbor 10.0.0.2 { min-tx 300ms; min-rx 300ms; multiplier 3; }
    neighbor 10.0.0.3 { echo; min-tx 50ms; }   # a neighbor without BFD, see below
    authentication meticulous-sha1 key 1 "secret";   # or inside a `neighbor` block
}
```

## For other protocols

BGP, OSPF, IS-IS and RIFT ask for BFD sessions with `bfd;`. **They only run if there is a `bfd` block**, even an empty one; `irisctl show bfd` lists them. In a [VRF](./vrf), it needs a block with `vrf` of its own.

```iris
bfd sessions { }

bgp peer {
    local as 65001;
    neighbor 192.0.2.2 as 65002;
    bfd;
    ipv4;
}

table main4 ipv4 {
    receive from peer nothing;
}
```

The neighbor must use BFD, too.

## Authentication

| Types | Password |
| :--- | :--- |
| `simple key N "…"`, `md5`, `meticulous-md5` | up to 16 bytes |
| `sha1`, `meticulous-sha1` | up to 20 bytes |

Both sides need the same type, key number and password. Packets that fail the check are dropped.

The setting in the `bfd` block also applies to the sessions that BGP and OSPF ask for. The meticulous types change the sequence number with every packet, so an old packet cannot be repeated.

## Demand mode

With `demand 30s;` in the `bfd` block or in a `neighbor` block, Iris asks the other side to stop sending packets once the session is up (RFC 5880 6.6), and only checks every 30 seconds whether it is still there. A failure takes that long to be noticed.

## Neighbors without BFD

A neighbor that has no BFD can still be watched if it forwards packets: with `echo;` in its `neighbor` block, Iris sends it packets addressed to Iris itself, and the neighbor sends them back like any other traffic (RFC 9747). This only works on a directly connected Ethernet network. Iris finds the interface by the address of the neighbor; `interface <name>;` sets it, for example for link-local addresses. BGP and OSPF ask for ordinary sessions, not for this.
