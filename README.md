# Iris

**English** | [简体中文](./README.zh-CN.md)

**Iris** is a routing daemon for Linux, written in pure Rust. It speaks BGP, OSPF, IS-IS, RIP, RIFT, Babel, LDP, RSVP-TE, BFD, VRRP, PIM, NHRP and RPKI-to-Router, connects VPNs through MPLS, SRv6 and VXLAN, and keeps the routing tables of the kernel in sync.

- **IPv4 and IPv6**, with any number of routing tables and pipes between them.
- **A strict configuration format.** A misspelled or repeated option is an error with a file and line number, never ignored.
- **Reloads without interruption.** Sessions that a change does not affect stay up.
- **A filter language** with functions, sets, and access to every common BGP attribute.
- **No C libraries for cryptography or anything else** beyond the system's libc.

Iris is young: it has not yet run on the public Internet for a long time. BGP with VPNs and EVPN, OSPF, IS-IS, LDP, VRRP, PIM, MSDP, NHRP and PCEP were tested against FRR 10.3, Babel and RIP against both FRR and BIRD 2.17, and parts of BGP and OSPF against BIRD, too. RIFT, RSVP-TE, SR policies, ASPA and BGPsec have only been tested between routers that run Iris. Try it on a machine that you can do without first.

## Contents

[Quick start](#quick-start) · [Protocols and RFCs](#protocols-and-rfcs) · [Other features](#other-features) · [Dependencies](#dependencies) · [Roadmap](#roadmap) · [Project layout](#project-layout) · [Development](#development)

## Quick start

### Install

```bash
curl -fsSL https://raw.githubusercontent.com/BitrateLLC/Iris/main/install.sh | sudo sh
```

This downloads the latest release for x86-64 or ARM64, checks its SHA-256 sum, and installs `irisd`, `irisctl` and a systemd service. Run it again to upgrade. It does not write a configuration or start or restart Iris; it prints what to do next. To install a certain version or to remove Iris, use `sudo sh -s -- v0.1.4` or `sudo sh -s -- uninstall`.

To build from source instead, use a current stable Rust:

```bash
cargo build --release --bin irisd --bin irisctl
```

### Configure

Iris reads `/etc/iris/iris.conf`. This announces one prefix to a neighbor and installs what the neighbor sends:

```
router-id 192.0.2.1;

kernel k4 { ipv4 { import none; export all; } }

static mine {
    ipv4;
    route 203.0.113.0/24 blackhole;
}

filter from-peer {
    if net.len < 8 || net.len > 24 then reject;
    if net ~ [ 10.0.0.0/8+, 172.16.0.0/12+, 192.168.0.0/16+, 203.0.113.0/24+ ] then reject;
    accept;
}

bgp peer {
    local 192.0.2.1 as 65001;
    neighbor 192.0.2.2 as 65002;
    ipv4 {
        import filter from-peer;
        export static;
        import-limit 1000 action block;
    }
}
```

The **[configuration reference](./docs/config.md)** has every option.

### Run

```bash
sudo irisd -p -c /etc/iris/iris.conf    # only check the configuration
sudo systemctl enable --now iris

sudo irisctl show protocols
sudo irisctl show route --all
sudo irisctl configure --check          # show what a changed configuration would do
sudo irisctl configure                  # apply it
sudo irisctl graceful-restart           # run the installed version without interrupting traffic
sudo irisctl                            # interactive console
```

`irisd --dry-run -c iris.conf -s /tmp/iris.ctl` runs without touching the kernel's routes. Reach it with `irisctl -s /tmp/iris.ctl`.

## Protocols and RFCs

### Routing and redundancy

| Protocol | What works | RFCs | Limits |
| :--- | :--- | :--- | :--- |
| **BGP-4** | IPv4 and IPv6 unicast in one session, iBGP and eBGP, route reflector, route server client, routes with MPLS labels, topology for controllers (BGP-LS), flow specifications, VPNs over MPLS and SRv6, EVPN over VXLAN and MPLS, SR policies, signed paths (BGPsec) | see [below](#bgp-in-detail) | |
| **OSPFv2** | Several areas, stub areas and NSSAs, border routers with ranges, virtual links, all network types, several areas on a link, ECMP, fast reroute (LFA, remote LFA, TI-LFA), stub router, graceful link shutdown, opaque LSAs, segment routing with MPLS, flexible algorithms, traffic engineering, graceful restart of Iris and its neighbors, simple, MD5 and HMAC-SHA authentication, BFD | [2328](https://www.rfc-editor.org/rfc/rfc2328), [1793](https://www.rfc-editor.org/rfc/rfc1793), [3101](https://www.rfc-editor.org/rfc/rfc3101), [3509](https://www.rfc-editor.org/rfc/rfc3509), [3623](https://www.rfc-editor.org/rfc/rfc3623), [5250](https://www.rfc-editor.org/rfc/rfc5250), [5709](https://www.rfc-editor.org/rfc/rfc5709), [6987](https://www.rfc-editor.org/rfc/rfc6987), [7474](https://www.rfc-editor.org/rfc/rfc7474), [7684](https://www.rfc-editor.org/rfc/rfc7684), [7770](https://www.rfc-editor.org/rfc/rfc7770), [8665](https://www.rfc-editor.org/rfc/rfc8665), [5185](https://www.rfc-editor.org/rfc/rfc5185), [5286](https://www.rfc-editor.org/rfc/rfc5286), [5613](https://www.rfc-editor.org/rfc/rfc5613), [7490](https://www.rfc-editor.org/rfc/rfc7490), [8042](https://www.rfc-editor.org/rfc/rfc8042), [8379](https://www.rfc-editor.org/rfc/rfc8379), [8405](https://www.rfc-editor.org/rfc/rfc8405), [9355](https://www.rfc-editor.org/rfc/rfc9355), [9855](https://www.rfc-editor.org/rfc/rfc9855) | |
| **OSPFv3** | For IPv6 or IPv4, the same as version 2, and segment routing also with SRv6; HMAC-SHA authentication | [5340](https://www.rfc-editor.org/rfc/rfc5340), [5187](https://www.rfc-editor.org/rfc/rfc5187), [7166](https://www.rfc-editor.org/rfc/rfc7166), [8362](https://www.rfc-editor.org/rfc/rfc8362), [9513](https://www.rfc-editor.org/rfc/rfc9513), [5838](https://www.rfc-editor.org/rfc/rfc5838), [8666](https://www.rfc-editor.org/rfc/rfc8666) | |
| **IS-IS** | IPv4 and IPv6, both levels, links and networks, several topologies, names, leaking of routes, traffic engineering attributes, segment routing with MPLS and SRv6, flexible algorithms, fast reroute (LFA, remote LFA, TI-LFA), graceful restart of Iris and its neighbors, authentication, BFD | [1195](https://www.rfc-editor.org/rfc/rfc1195), [5308](https://www.rfc-editor.org/rfc/rfc5308), [5120](https://www.rfc-editor.org/rfc/rfc5120), [5130](https://www.rfc-editor.org/rfc/rfc5130), [5301](https://www.rfc-editor.org/rfc/rfc5301), [5302](https://www.rfc-editor.org/rfc/rfc5302), [5303](https://www.rfc-editor.org/rfc/rfc5303), [5304](https://www.rfc-editor.org/rfc/rfc5304), [5305](https://www.rfc-editor.org/rfc/rfc5305), [5306](https://www.rfc-editor.org/rfc/rfc5306), [5309](https://www.rfc-editor.org/rfc/rfc5309), [5310](https://www.rfc-editor.org/rfc/rfc5310), [6232](https://www.rfc-editor.org/rfc/rfc6232), [7775](https://www.rfc-editor.org/rfc/rfc7775), [7987](https://www.rfc-editor.org/rfc/rfc7987), [8570](https://www.rfc-editor.org/rfc/rfc8570), [5286](https://www.rfc-editor.org/rfc/rfc5286), [7490](https://www.rfc-editor.org/rfc/rfc7490), [7794](https://www.rfc-editor.org/rfc/rfc7794), [8405](https://www.rfc-editor.org/rfc/rfc8405), [8491](https://www.rfc-editor.org/rfc/rfc8491), [8667](https://www.rfc-editor.org/rfc/rfc8667), [8706](https://www.rfc-editor.org/rfc/rfc8706), [9350](https://www.rfc-editor.org/rfc/rfc9350), [9352](https://www.rfc-editor.org/rfc/rfc9352), [9479](https://www.rfc-editor.org/rfc/rfc9479), [9855](https://www.rfc-editor.org/rfc/rfc9855) | Only on Ethernet |
| **RIP** | Version 2 for IPv4, RIPng for IPv6, passwords, MD5 and HMAC-SHA authentication | [2453](https://www.rfc-editor.org/rfc/rfc2453), [2080](https://www.rfc-editor.org/rfc/rfc2080), [2082](https://www.rfc-editor.org/rfc/rfc2082), [4822](https://www.rfc-editor.org/rfc/rfc4822) | No version 1 |
| **RIFT** | For data centers: finds the levels by itself, default routes upwards, disaggregation after failures, less flooding, division of traffic by bandwidth, authentication, BFD | [9692](https://www.rfc-editor.org/rfc/rfc9692) | No key-value store of its own, no mobility |
| **Babel** | IPv4 and IPv6 routes, IPv4 over IPv6 next hops, routes that depend on the source address, feasibility distance, route and seqno requests, triggered updates, metrics from measured delays, authentication | [8966](https://www.rfc-editor.org/rfc/rfc8966), [8967](https://www.rfc-editor.org/rfc/rfc8967), [9079](https://www.rfc-editor.org/rfc/rfc9079), [9229](https://www.rfc-editor.org/rfc/rfc9229), [9467](https://www.rfc-editor.org/rfc/rfc9467), [9616](https://www.rfc-editor.org/rfc/rfc9616) | |
| **BFD** | Asynchronous, demand and echo mode, single hop and multihop, IPv4 and IPv6, on demand for BGP and OSPF, all authentication types | [5880](https://www.rfc-editor.org/rfc/rfc5880), [5881](https://www.rfc-editor.org/rfc/rfc5881), [5883](https://www.rfc-editor.org/rfc/rfc5883), [9747](https://www.rfc-editor.org/rfc/rfc9747) | |
| **VRRP** | Version 3 for IPv4 and IPv6, version 2 for IPv4, virtual MAC address, preemption, interface tracking | [9568](https://www.rfc-editor.org/rfc/rfc9568), [3768](https://www.rfc-editor.org/rfc/rfc3768) | No authentication |
| **Router advertisements** | Prefixes, routes, DNS servers and NAT64 prefixes for IPv6 hosts, also for the virtual router of VRRP | [4861](https://www.rfc-editor.org/rfc/rfc4861), [4191](https://www.rfc-editor.org/rfc/rfc4191), [8106](https://www.rfc-editor.org/rfc/rfc8106), [8781](https://www.rfc-editor.org/rfc/rfc8781) | |
| **Flow specifications** | Rules for IPv4 and IPv6 packets from the configuration and from BGP, checked and applied with nftables: discard, limit, mark, log, send elsewhere or into a VRF | [8955](https://www.rfc-editor.org/rfc/rfc8955), [8956](https://www.rfc-editor.org/rfc/rfc8956), [9117](https://www.rfc-editor.org/rfc/rfc9117), [10085](https://www.rfc-editor.org/rfc/rfc10085) | |

### Multicast and tunnels

| Protocol | What works | RFCs | Limits |
| :--- | :--- | :--- | :--- |
| **PIM-SM** | Multicast for IPv4 and IPv6, shared and shortest path trees, source-specific groups, assert, IGMP and MLD for hosts | [7761](https://www.rfc-editor.org/rfc/rfc7761), [9776](https://www.rfc-editor.org/rfc/rfc9776), [9777](https://www.rfc-editor.org/rfc/rfc9777), [4607](https://www.rfc-editor.org/rfc/rfc4607) | Fixed rendezvous points only, no bidirectional trees, not in a VRF |
| **MSDP** | Sources of other rendezvous points, mesh groups, TCP MD5 | [3618](https://www.rfc-editor.org/rfc/rfc3618), [4611](https://www.rfc-editor.org/rfc/rfc4611) | IPv4 only |
| **NHRP** | Direct ways between routers in a GRE tunnel with many ends, as server or client, for IPv4 and IPv6 in the tunnel | [2332](https://www.rfc-editor.org/rfc/rfc2332) | IPv4 only on the outside, no encryption |

### MPLS and SRv6

| Protocol | What works | RFCs | Limits |
| :--- | :--- | :--- | :--- |
| **MPLS** | Static labels, routes that push labels, in the Linux kernel | [3031](https://www.rfc-editor.org/rfc/rfc3031), [3032](https://www.rfc-editor.org/rfc/rfc3032) | Kernel modules must be loaded |
| **LDP** | IPv4 and IPv6, Downstream Unsolicited, graceful restart, synchronization with OSPF, sessions for remote LFA, TCP MD5, TTL security | [5036](https://www.rfc-editor.org/rfc/rfc5036), [7552](https://www.rfc-editor.org/rfc/rfc7552), [6720](https://www.rfc-editor.org/rfc/rfc6720), [3478](https://www.rfc-editor.org/rfc/rfc3478), [5443](https://www.rfc-editor.org/rfc/rfc5443), [5561](https://www.rfc-editor.org/rfc/rfc5561), [5918](https://www.rfc-editor.org/rfc/rfc5918), [5919](https://www.rfc-editor.org/rfc/rfc5919) | |
| **SRv6** | Static segments (End, End.X, End.DX4, End.DX6, End.DT4, End.DT6, End.DT46), routes through segments, backup paths for IPv6; announced by OSPFv3, IS-IS and BGP; compressed segments | [8754](https://www.rfc-editor.org/rfc/rfc8754), [8986](https://www.rfc-editor.org/rfc/rfc8986), [9513](https://www.rfc-editor.org/rfc/rfc9513), [9252](https://www.rfc-editor.org/rfc/rfc9252), [9800](https://www.rfc-editor.org/rfc/rfc9800), [9352](https://www.rfc-editor.org/rfc/rfc9352) | No backup paths for IPv4 |

### VPNs and traffic engineering

| Protocol | What works | RFCs | Limits |
| :--- | :--- | :--- | :--- |
| **L3VPN** | IPv4 and IPv6 routes of VRFs through BGP, over MPLS, SRv6 or VXLAN; only the routes that somebody wants; between ASes with options A, B and C | [4364](https://www.rfc-editor.org/rfc/rfc4364), [4659](https://www.rfc-editor.org/rfc/rfc4659), [4684](https://www.rfc-editor.org/rfc/rfc4684), [9252](https://www.rfc-editor.org/rfc/rfc9252), [9135](https://www.rfc-editor.org/rfc/rfc9135), [9136](https://www.rfc-editor.org/rfc/rfc9136) | |
| **EVPN** | Ethernet networks through VXLAN or MPLS: hosts, their moves, packets for everybody; links to several routers (multihoming); multicast only where it is wanted (IGMP and MLD proxy); routing between networks | [7432](https://www.rfc-editor.org/rfc/rfc7432), [8365](https://www.rfc-editor.org/rfc/rfc8365), [9135](https://www.rfc-editor.org/rfc/rfc9135), [9136](https://www.rfc-editor.org/rfc/rfc9136), [8584](https://www.rfc-editor.org/rfc/rfc8584), [9251](https://www.rfc-editor.org/rfc/rfc9251) | One VXLAN device for each network |
| **SR policies** | Paths of MPLS labels or SRv6 segments for routes with a color, from the configuration, BGP or a PCEP server, with weights, alternatives and binding labels or segments | [9256](https://www.rfc-editor.org/rfc/rfc9256), [9830](https://www.rfc-editor.org/rfc/rfc9830), [9012](https://www.rfc-editor.org/rfc/rfc9012), [9800](https://www.rfc-editor.org/rfc/rfc9800) | |
| **Flexible algorithms** | Shortest paths by delay or another metric, or without certain links, with OSPF and IS-IS for MPLS and SRv6, also as backup paths | [9350](https://www.rfc-editor.org/rfc/rfc9350), [7308](https://www.rfc-editor.org/rfc/rfc7308), [7471](https://www.rfc-editor.org/rfc/rfc7471), [9492](https://www.rfc-editor.org/rfc/rfc9492) | |
| **RSVP-TE** | Tunnels with bandwidth and priorities along computed or given paths, bypasses around links and routers that fail (fast reroute), refresh reduction | [2205](https://www.rfc-editor.org/rfc/rfc2205), [3209](https://www.rfc-editor.org/rfc/rfc3209), [2210](https://www.rfc-editor.org/rfc/rfc2210), [3630](https://www.rfc-editor.org/rfc/rfc3630), [5329](https://www.rfc-editor.org/rfc/rfc5329), [5305](https://www.rfc-editor.org/rfc/rfc5305), [2961](https://www.rfc-editor.org/rfc/rfc2961), [4090](https://www.rfc-editor.org/rfc/rfc4090), [4558](https://www.rfc-editor.org/rfc/rfc4558), [8370](https://www.rfc-editor.org/rfc/rfc8370), [8796](https://www.rfc-editor.org/rfc/rfc8796), [9705](https://www.rfc-editor.org/rfc/rfc9705) | IPv4 only, no one-to-one backup |
| **PCEP** | Asks others for paths, or computes them for others; servers can change and create tunnels and SR policies | [5440](https://www.rfc-editor.org/rfc/rfc5440), [8231](https://www.rfc-editor.org/rfc/rfc8231), [8281](https://www.rfc-editor.org/rfc/rfc8281), [8408](https://www.rfc-editor.org/rfc/rfc8408), [8664](https://www.rfc-editor.org/rfc/rfc8664), [8697](https://www.rfc-editor.org/rfc/rfc8697), [9603](https://www.rfc-editor.org/rfc/rfc9603), [9604](https://www.rfc-editor.org/rfc/rfc9604), [9862](https://www.rfc-editor.org/rfc/rfc9862) | SR paths need a stateful server |

### Validation and monitoring

| Protocol | What works | RFCs | Limits |
| :--- | :--- | :--- | :--- |
| **RPKI-to-Router** | Versions 0 to 2, incremental updates, router keys for BGPsec, authorized providers of ASes (ASPA), several validators, separate tables, static ROAs and ASPAs, over TCP or SSH | [6810](https://www.rfc-editor.org/rfc/rfc6810), [8210](https://www.rfc-editor.org/rfc/rfc8210), [6811](https://www.rfc-editor.org/rfc/rfc6811) | Version 2 and ASPA follow drafts, as they are no RFCs yet |
| **BMP** | Version 3: best BGP routes for each neighbor, what it sends and gets, the local table, numbers of routes | [7854](https://www.rfc-editor.org/rfc/rfc7854), [9069](https://www.rfc-editor.org/rfc/rfc9069), [8671](https://www.rfc-editor.org/rfc/rfc8671), [9736](https://www.rfc-editor.org/rfc/rfc9736), [9972](https://www.rfc-editor.org/rfc/rfc9972) | One collector for each block |
| **MRT** | Periodic snapshots of a table (TABLE_DUMP_V2), also with several paths from one neighbor | [6396](https://www.rfc-editor.org/rfc/rfc6396), [8050](https://www.rfc-editor.org/rfc/rfc8050) | No record of single updates |
| **YANG** | State of interfaces, protocols, routes, OSPF, BFD and Babel as JSON or XML | [7951](https://www.rfc-editor.org/rfc/rfc7951), [8343](https://www.rfc-editor.org/rfc/rfc8343), [8344](https://www.rfc-editor.org/rfc/rfc8344), [8349](https://www.rfc-editor.org/rfc/rfc8349), [9647](https://www.rfc-editor.org/rfc/rfc9647), [9129](https://www.rfc-editor.org/rfc/rfc9129), [9314](https://www.rfc-editor.org/rfc/rfc9314) | |
| **NETCONF, RESTCONF** | Read the state, read and change the configuration. NETCONF: candidate configuration, commits that must be confirmed, validation, locks; started by the SSH server. RESTCONF: JSON and XML, behind a web server | [6241](https://www.rfc-editor.org/rfc/rfc6241), [6242](https://www.rfc-editor.org/rfc/rfc6242), [8040](https://www.rfc-editor.org/rfc/rfc8040), [8525](https://www.rfc-editor.org/rfc/rfc8525) | The configuration is one text, not a tree of YANG nodes. No notifications, no permissions per user |

### BGP in detail

| Topic | RFCs |
| :--- | :--- |
| Base protocol, multiprotocol and IPv6 | [4271](https://www.rfc-editor.org/rfc/rfc4271), [4760](https://www.rfc-editor.org/rfc/rfc4760), [2545](https://www.rfc-editor.org/rfc/rfc2545) |
| 4-byte AS numbers, change of the AS number, no AS_SETs by default, router ID | [6793](https://www.rfc-editor.org/rfc/rfc6793), [6286](https://www.rfc-editor.org/rfc/rfc6286), [7705](https://www.rfc-editor.org/rfc/rfc7705), [9774](https://www.rfc-editor.org/rfc/rfc9774) |
| Communities: standard, extended (also for IPv6 and link bandwidth), large | [1997](https://www.rfc-editor.org/rfc/rfc1997), [4360](https://www.rfc-editor.org/rfc/rfc4360), [5668](https://www.rfc-editor.org/rfc/rfc5668), [5701](https://www.rfc-editor.org/rfc/rfc5701), [8092](https://www.rfc-editor.org/rfc/rfc8092), [10005](https://www.rfc-editor.org/rfc/rfc10005) |
| Route reflection, confederations | [4456](https://www.rfc-editor.org/rfc/rfc4456), [5065](https://www.rfc-editor.org/rfc/rfc5065) |
| Route Refresh, also enhanced | [2918](https://www.rfc-editor.org/rfc/rfc2918), [7313](https://www.rfc-editor.org/rfc/rfc7313) |
| Several paths for each prefix (ADD-PATH) | [7911](https://www.rfc-editor.org/rfc/rfc7911) |
| IPv4 routes with IPv6 next hops | [8950](https://www.rfc-editor.org/rfc/rfc8950) |
| Prefix-based outbound route filtering | [5291](https://www.rfc-editor.org/rfc/rfc5291), [5292](https://www.rfc-editor.org/rfc/rfc5292) |
| Graceful restart of Iris and its neighbors, also after NOTIFICATIONs | [4724](https://www.rfc-editor.org/rfc/rfc4724), [8538](https://www.rfc-editor.org/rfc/rfc8538) |
| Graceful shutdown, shutdown messages, Cease codes | [8326](https://www.rfc-editor.org/rfc/rfc8326), [9003](https://www.rfc-editor.org/rfc/rfc9003), [4486](https://www.rfc-editor.org/rfc/rfc4486), [9384](https://www.rfc-editor.org/rfc/rfc9384) |
| Tolerant handling of broken updates, detailed error codes, end of sessions that cannot send | [7606](https://www.rfc-editor.org/rfc/rfc7606), [6608](https://www.rfc-editor.org/rfc/rfc6608), [9687](https://www.rfc-editor.org/rfc/rfc9687) |
| Protection against route leaks: roles and OTC, no eBGP without a policy | [9234](https://www.rfc-editor.org/rfc/rfc9234), [8212](https://www.rfc-editor.org/rfc/rfc8212) |
| Origin validation, also passed on to iBGP; AS 0 | [6811](https://www.rfc-editor.org/rfc/rfc6811), [8097](https://www.rfc-editor.org/rfc/rfc8097), [7607](https://www.rfc-editor.org/rfc/rfc7607), [9324](https://www.rfc-editor.org/rfc/rfc9324) |
| Blackholing on request | [7999](https://www.rfc-editor.org/rfc/rfc7999) |
| Route flap damping | [2439](https://www.rfc-editor.org/rfc/rfc2439), [7196](https://www.rfc-editor.org/rfc/rfc7196) |
| TTL security (GTSM), TCP MD5 signatures, TCP-AO | [5082](https://www.rfc-editor.org/rfc/rfc5082), [2385](https://www.rfc-editor.org/rfc/rfc2385), [5925](https://www.rfc-editor.org/rfc/rfc5925), [5926](https://www.rfc-editor.org/rfc/rfc5926) |
| Routes with MPLS labels, also with the same label everywhere (segment routing) | [8277](https://www.rfc-editor.org/rfc/rfc8277), [8669](https://www.rfc-editor.org/rfc/rfc8669) |
| Topology for controllers (BGP-LS), also with segment routing | [9552](https://www.rfc-editor.org/rfc/rfc9552), [9085](https://www.rfc-editor.org/rfc/rfc9085), [9514](https://www.rfc-editor.org/rfc/rfc9514) |
| VPN routes for IPv4 and IPv6, only those that somebody wants | [4364](https://www.rfc-editor.org/rfc/rfc4364), [4659](https://www.rfc-editor.org/rfc/rfc4659), [4684](https://www.rfc-editor.org/rfc/rfc4684) |
| EVPN | [7432](https://www.rfc-editor.org/rfc/rfc7432), [8365](https://www.rfc-editor.org/rfc/rfc8365), [8584](https://www.rfc-editor.org/rfc/rfc8584), [9135](https://www.rfc-editor.org/rfc/rfc9135), [9136](https://www.rfc-editor.org/rfc/rfc9136), [9251](https://www.rfc-editor.org/rfc/rfc9251) |
| SR policies, and routes that take them by their color | [9830](https://www.rfc-editor.org/rfc/rfc9830), [9012](https://www.rfc-editor.org/rfc/rfc9012) |
| Paths that the authorized providers of ASes allow (ASPA) | Draft |
| Signed paths (BGPsec) | [8205](https://www.rfc-editor.org/rfc/rfc8205), [8208](https://www.rfc-editor.org/rfc/rfc8208) |
| IPv4 and IPv6 routes over SRv6 | [9252](https://www.rfc-editor.org/rfc/rfc9252) |
| Flow specifications and their validation | [8955](https://www.rfc-editor.org/rfc/rfc8955), [8956](https://www.rfc-editor.org/rfc/rfc8956), [9117](https://www.rfc-editor.org/rfc/rfc9117) |
| Long-lived graceful restart of Iris and its neighbors | [9494](https://www.rfc-editor.org/rfc/rfc9494) |
| Messages and OPEN parameters beyond the old limits | [8654](https://www.rfc-editor.org/rfc/rfc8654), [9072](https://www.rfc-editor.org/rfc/rfc9072) |
| Accumulated IGP metric (AIGP), keeping the older of equal routes | [7311](https://www.rfc-editor.org/rfc/rfc7311), [5004](https://www.rfc-editor.org/rfc/rfc5004) |

## Other features

| Block | What it does |
| :--- | :--- |
| `kernel` | Installs routes into a Linux routing table and, if wanted, learns routes from it; ECMP, preferred source address |
| `static` | Static routes with several next hops, MPLS labels or SRv6 segments, or `blackhole`, `unreachable`, `prohibit` |
| `direct` | Routes for the subnets of the system's interfaces |
| `pipe` | Passes routes between two tables, with filters in both directions |
| `aggregate` | Originates summary routes while more specific ones exist |
| `vrf` option | Runs BGP, OSPF, IS-IS, RIP, RIFT, Babel and BFD in a VRF of Linux, also several with the same addresses |

## Dependencies

Iris is built with the 2024 edition of Rust. These are all its direct dependencies; the last column has the versions that Iris was last tested with, together with Rust 1.101.0.

| Crate | Used for | Requirement | Tested with |
| :--- | :--- | :--- | :--- |
| `tokio` | Asynchronous I/O, timers, tasks | 1 | 1.54.2 |
| `tokio-util` | Cancellation of tasks | 0.7 | 0.7.20 |
| `futures` | Streams of Netlink messages | 0.3 | 0.3.34 |
| `async-trait` | Asynchronous methods in traits | 0.1 | 0.1.92 |
| `socket2` | Raw sockets and socket options | 0.6 | 0.6.7 |
| `ipnet` | IP prefixes | 2 | 2.12.3 |
| `rtnetlink` | Routes, addresses and interfaces of the kernel | 0.24 | 0.24.0 |
| `netlink-packet-core` | Netlink messages | 0.9 | 0.9.0 |
| `netlink-packet-route` | Netlink messages about routes | 0.34 | 0.34.0 |
| `netlink-sys` | Netlink sockets | 0.9 | 0.9.0 |
| `hmac` | Authentication of packets | 0.13 | 0.13.0 |
| `sha1` | Authentication of packets | 0.11 | 0.11.0 |
| `sha2` | Authentication of packets | 0.11 | 0.11.3 |
| `md-5` | Authentication of packets | 0.11 | 0.11.0 |
| `blake2` | Authentication of Babel packets | 0.11 | 0.11.0 |
| `p256` | Signatures of BGPsec | 0.14 | 0.14.0 |
| `getrandom` | Random numbers for authentication | 0.4 | 0.4.4 |
| `serde` | Serialization | 1 | 1.0.230 |
| `serde_json` | Messages between `irisctl` and `irisd`, YANG data | 1 | 1.0.157 |
| `quick-xml` | Reading XML | 0.43 | 0.43.0 |
| `hyper` | HTTP for RESTCONF | 1 | 1.13.1 |
| `hyper-util` | Connects `hyper` with `tokio` | 0.1 | 0.1.22 |
| `http-body-util` | HTTP message bodies | 0.1 | 0.1.5 |
| `clap` | Command line options | 4 | 4.6.10 |
| `tracing` | Log messages | 0.1 | 0.1.45 |
| `tracing-subscriber` | Log output | 0.3 | 0.3.24 |
| `thiserror` | Error types | 2 | 2.0.21 |
| `anyhow` | Error reports | 1 | 1.0.105 |

CI rejects `ring`, `aws-lc`, `openssl`, `boring`, `mbedtls`, `cc` and `cmake` anywhere in the dependency tree.

## Roadmap

Everything that was planned is there now. The last column of the tables above says what is still missing. ASPA and version 2 of RPKI-to-Router will be adapted if they change before they become RFCs.

## Project layout

| Path | Content |
| :--- | :--- |
| `crates/irisd`, `crates/irisctl` | The daemon and its control client |
| `crates/core` | Life cycle of protocols and what they share |
| `crates/rib` | Routing tables, best path selection, next hop resolution |
| `crates/filter` | The filter language |
| `crates/config` | The configuration format |
| `crates/sys` | Access to the Linux kernel |
| `crates/rpc` | Messages between `irisctl` and `irisd` |
| `crates/mgmt` | NETCONF and RESTCONF |
| `crates/auth` | Authentication of packets, keys of BGPsec |
| `crates/types` | Types that all crates use |
| `docs/yang` | The YANG module for what the standard ones lack |
| `proto/*` | One crate for each protocol, such as `iris-bgp` in `proto/bgp` |

## Development

```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The tests need neither root nor a network.

## License

MIT or Apache-2.0, at your option.
