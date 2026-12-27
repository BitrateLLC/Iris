# Babel

```iris
babel mesh {
    interface eth0;                      # find the neighbors on it, see below
    interface "wg*" { rx-cost 200; }     # 96 by default
    hello-interval 4;
    update-interval 16;
    authentication hmac-sha256 "secret"; # may be repeated, see below
}

table main4 ipv4 {
    receive from mesh all;
    send to mesh direct, babel;          # one block does for both families
}
table main6 ipv6 {
    receive from mesh all;
    send to mesh direct, babel;
}
```

## Neighbors

Iris finds the neighbors on every `interface` by multicast. The first `interface` line that matches a name counts. The interfaces need a link-local IPv6 address and may appear and disappear while Iris runs. WireGuard passes multicast on only if the allowed IPs contain `ff02::1:6/128`; the neighbor's link-local address must be there, too.

Without multicast, or for a neighbor with other costs, name it: `neighbor fe80::2 { interface wg0; rx-cost 96; }`. If there is no `interface` line in the block, add `listen :: port 6696;`; Iris then only talks to the neighbors that are listed. Without `authentication`, everybody on an `interface` can announce routes.

`delay-cost 150 min 10ms max 120ms;` in an `interface` or `neighbor` block prefers near neighbors (RFC 9616). Iris measures how long packets take there and back, and adds a part of 150 to the cost: nothing up to `min`, all of it from `max` on. 10ms and 120ms are the defaults. The neighbor has to support the measurement; otherwise nothing is added.

## Authentication

| Types | Password |
| :--- | :--- |
| `hmac-sha1`, `hmac-sha256`, `hmac-sha384`, `hmac-sha512` or `blake2s128`, then `"…"` (RFC 8967) | up to 255 bytes |

Both sides need the same type, key number and password. Packets that fail the check are dropped.

With several `authentication` lines, Iris signs with all of them and accepts any. To change a password, add the new one everywhere, then remove the old one everywhere. `accept-unauthenticated` signs packets but accepts those without a signature, for turning authentication on in a running network.

## IPv4 without IPv4 addresses

IPv4 routes do not need IPv4 addresses between the neighbors. If the interface has one with a prefix shorter than /32, Iris announces that as the next hop, else its IPv6 address (RFC 9229), which the neighbor must support.

## Routes by source address

Routes can also depend on where packets come from (RFC 9079), for example when each uplink accepts only its own addresses. They exist for IPv6 only: `route ::/0 from 2001:db8:1::/48 via fe80::1 interface eth0;` in a `static` block makes one, and Babel and the `kernel` block pass them on like any other. Neighbors that do not support this ignore them.
