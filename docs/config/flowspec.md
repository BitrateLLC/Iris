# Flow specifications

Rules that say what happens to certain packets, for example to stop an attack (RFC 8955, RFC 8956). BGP passes them on, and Linux can apply them.

```iris
flowspec rules {
    nftables;                            # apply all rules, also those of neighbors, to the packets of this router
    rule {
        destination 192.0.2.0/24;
        protocol udp;                    # a name or a number
        source-port 53 123;              # one of these
        length >=1000&<=1500 >4000;      # `&`: both; 1000-1500 is the same
        then rate 125000;                # bytes per second; the rest is discarded
    }
    rule {
        destination 2001:db8:1::/48;
        protocol tcp;
        tcp-flags syn&!ack;              # syn+ack: both set; syn/ack: at least one of them
        then discard;
    }
}
bgp upstream {
    local as 65001;
    neighbor 10.0.0.2 as 65000;
    flowspec;                            # for the address families of the session
    ipv4;
}

table main4 ipv4 {
    receive from upstream all;
    send to upstream all;
}
```

## Conditions

| Condition | Values |
| :--- | :--- |
| `destination`, `source` | A prefix. For IPv6, `::1:0/64-112` compares only bits 64 to 111. |
| `protocol` | Numbers, `icmp`, `icmpv6`, `tcp`, `udp`, `gre`, `esp`, `ospf`, `sctp` |
| `port`, `destination-port`, `source-port` | Of TCP and UDP. `port` is either of them. |
| `icmp-type`, `icmp-code`, `length`, `dscp`, `flow-label` | Numbers |
| `tcp-flags` | `fin`, `syn`, `rst`, `psh`, `ack`, `urg`, `ece`, `cwr` |
| `fragment` | `dont-fragment`, `later` (any but the first), `first`, `last` |

A packet has to meet all conditions of a rule, but only one of the values after the name of a condition. Without a prefix, a rule needs `family ipv4;` or `family ipv6;`.

## Actions

After `then` come one or more of these: `accept`, `discard`, `rate <bytes per second>`, `packet-rate <packets per second>`, `mark <dscp>`, `sample` (log the packets), `redirect <address>` (to another router, RFC 10085), `redirect <AS:number>` (into a VRF) and `continue`. Without `continue`, no other rule applies to the packet. The order of rules in the file does not matter: more specific ones come first, as the RFCs demand.

## Rules of neighbors

With `flowspec;`, a neighbor in another AS may only have rules for destinations that this router reaches through that neighbor (RFC 9117). Others are listed as `invalid` and neither applied nor passed on; that includes all rules without a destination. `flowspec unchecked;` accepts every rule. A rule in the configuration wins against one for the same packets from a neighbor. All rules of a neighbor end with its session. Filters do not apply to them.

## How rules are applied

`nftables` creates the table `inet iris-flow`, which takes effect on packets that arrive, also those for this host, before it is decided where they go. It ends together with Iris, but stays during `irisctl graceful-restart`. `irisctl show flowspec` lists all rules, `nft list table inet iris-flow` shows counters. If another program has removed the table, `irisctl reload rules` puts it back.

`redirect <address>` sends packets along the best route to that address in the [main table](./index#tables) of its family; rate limits do not apply to them. Without a route, the rule counts as if it had no `redirect`. Neighbors in another AS may only name routers in the AS that the rule comes from, unless `flowspec unchecked;` is set. A community that asks for copies of the packets is only passed on. `redirect <AS:number>` needs a VRF that imports this route target, see [`l3vpn`](./vpn); without one, the rule has no effect. For both, Iris uses the firewall marks 0x1f100000 to 0x1f10ffff, routing tables with the same numbers, and policy rules (`ip rule`) with priority 990.
