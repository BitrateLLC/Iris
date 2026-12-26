# What Iris is

Iris exchanges routes with other routers and writes the best ones into the routing table of Linux. The kernel then forwards the packets.

## How it works

Everything in Iris is about routing tables:

1. **Protocols** such as `bgp` and `ospf` learn routes from neighbors. `static` and `direct` add routes of this host.
2. An **import policy** decides which of them get into a **table**, and can change them on the way. There are always `master4` for IPv4 and `master6` for IPv6; you can add more.
3. For each prefix, the table picks the **best route**: first by `preference`, then by the rules of the protocol.
4. An **export policy** decides which of the best routes a protocol passes on. For `bgp`, that is what the neighbor gets to know. For `kernel`, it is what Linux uses for forwarding.

So "import" always means into the table of Iris, and "export" out of it.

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
