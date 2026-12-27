# RIFT

RIFT (RFC 9692) is made for data centers in which each level of switches is connected to the ones above and below. A node knows everything below it, but only needs a default route towards what is above. If a link fails, the nodes above announce the networks that this affects.

```iris
rift fabric {
    interface eth* { bandwidth 10000; }  # in megabits per second; 100 by default
    interface lo { passive; }
    authentication hmac-sha256 key 1 "secret";        # between neighbors
    origin-authentication hmac-sha256 key 1 "secret"; # who says something about the fabric
}

table main4 ipv4 {
    receive from fabric all;
    send to fabric static;
}
table main6 ipv6 {
    receive from fabric all;
}
```

- Only the nodes at the top need `level top-of-fabric;`. All others find their level by themselves. `level leaf;` keeps a node at the bottom, `level leaf-to-leaf;` also uses links between leaves, and a number from 0 to 24 sets it.
- Nodes at the top drop packets to unknown destinations, as the standard asks for: they get an `unreachable` default route. **With another way out of the fabric, set `discard-default off;` there and send a default route.**
- Traffic is divided by the `bandwidth` of the way up. `metric` in an `interface` block makes a link worse.
- `overload;` lets no traffic between others through. `flood-reduction off;`, `holding-time`, `lifetime`, `pod`, `hostname` and `system-id 0000.0000.0a00.0001;` are rarely needed.
- Filters can read and set `rift_metric` and `rift_tag`. The ports are 914 and 915. BFD needs IPv4 addresses on the link; without any, IPv4 routes use IPv6 next hops.

No other implementation of RIFT was at hand for tests. The encoding was compared with the schema in the RFC.

`irisctl show details <name>` prints the neighbors and the database of a `rip`, `isis`, `rift`, `pim`, `nhrp`, `rsvp` or `pcep` block.
