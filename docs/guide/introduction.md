# What Iris is

Iris exchanges routes with other routers and writes the best ones into the routing table of Linux. The kernel then forwards the packets.

## How it works

Everything in Iris is about routing tables:

1. **Protocols** such as `bgp` and `ospf` learn routes from neighbors. `static` and `direct` add routes of this host.
2. What a protocol may `receive` decides which of them get into a **table**; a filter can also change them on the way. You create the tables yourself, usually one for IPv4 and one for IPv6.
3. For each prefix, the table picks the **best route**: first by `preference`, then by the rules of the protocol.
4. What a protocol may `send` decides which of the best routes it passes on. For `bgp`, that is what the neighbor gets to know. For `kernel`, it is what Linux uses for forwarding.

```iris
bgp peer {
    local as 65001;
    neighbor 192.0.2.2 as 65002;
    table main4 { receive all; send only static; }
}
```

So `receive` always means into the table, and `send` out of it.

When several protocols know the same prefix, the highest preference wins. These are the defaults:

| Block | Preference | Block | Preference |
| :--- | ---: | :--- | ---: |
| `direct` | 240 | `rift` | 125 |
| `nhrp` | 210 | `rip` | 120 |
| `static` | 200 | `isis` | 115 |
| `aggregate` | 190 | `bgp`, `l3vpn` | 100 |
| `rsvp` | 170 | `kernel` | 10 |
| `ospf` | 150 | | |
| `babel` | 130 | | |

## The two programs

- `irisd` is the daemon. It reads `/etc/iris/iris.conf`.
- `irisctl` shows what the daemon knows and tells it to read a changed configuration. They talk through the socket `/run/iris/iris.ctl`.

[Commands](../reference/commands) describes both.

## What to expect

Iris is young: it has not yet run on the public Internet for a long time. BGP with VPNs and EVPN, OSPF, IS-IS, Babel, RIP, LDP, VRRP, PIM, MSDP, NHRP and PCEP were tested against FRR 10.3. RIFT, RSVP-TE, SR policies, ASPA and BGPsec have only been tested between routers that run Iris. Try it on a machine that you can do without first.

[Protocols and RFCs](../reference/rfcs) lists what is implemented and what is missing.
