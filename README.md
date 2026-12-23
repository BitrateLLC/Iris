# Iris

**English** | [简体中文](./README.zh-CN.md)

**Iris** is a routing daemon for Linux, written in pure Rust. It speaks BGP, OSPF, Babel, BFD, VRRP and RPKI-to-Router, and keeps the routing tables of the kernel in sync.

- **IPv4 and IPv6**, with any number of routing tables and pipes between them.
- **A strict configuration format.** A misspelled or repeated option is an error with a file and line number, never ignored.
- **Reloads without interruption.** Sessions that a change does not affect stay up.
- **A filter language** with functions, sets, and access to every common BGP attribute.
- **No C libraries for cryptography or anything else** beyond the system's libc.

Iris is young: it has not yet run on the public Internet for a long time. BGP and VRRP were tested against FRR 10.3. Try it on a machine that you can do without first.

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
sudo irisctl configure                  # apply a changed configuration
sudo irisctl                            # interactive console
```

`irisd --dry-run -c iris.conf -s /tmp/iris.ctl` runs without touching the kernel's routes. Reach it with `irisctl -s /tmp/iris.ctl`.

## Protocols and RFCs

### Routing and redundancy

| Protocol | What works | RFCs | Limits |
| :--- | :--- | :--- | :--- |
| **BGP-4** | IPv4 and IPv6 unicast in one session, iBGP and eBGP, route reflector, route server client | see [below](#bgp-in-detail) | No TCP MD5 or TCP-AO |
| **OSPFv2** | Point-to-point and broadcast networks, DR/BDR, ECMP, LSA types 1 to 5, stub areas, simple and MD5 authentication, BFD | [2328](https://www.rfc-editor.org/rfc/rfc2328) | One interface per instance |
| **OSPFv3** | Experimental: only between Iris routers, over UDP | parts of [5340](https://www.rfc-editor.org/rfc/rfc5340) | Does not work with other implementations |
| **Babel** | IPv4 and IPv6 routes, feasibility distance, route and seqno requests, triggered updates | [8966](https://www.rfc-editor.org/rfc/rfc8966) | Neighbors must be configured; no authentication |
| **BFD** | Asynchronous mode, single hop and multihop, IPv4 and IPv6, on demand for BGP and OSPF | [5880](https://www.rfc-editor.org/rfc/rfc5880), [5881](https://www.rfc-editor.org/rfc/rfc5881), [5883](https://www.rfc-editor.org/rfc/rfc5883) | No authentication, echo or demand mode |
| **VRRP** | Version 3 for IPv4 and IPv6, version 2 for IPv4, virtual MAC address, preemption, interface tracking | [9568](https://www.rfc-editor.org/rfc/rfc9568), [3768](https://www.rfc-editor.org/rfc/rfc3768) | No authentication, no IPv6 Router Advertisements |

### Validation and monitoring

| Protocol | What works | RFCs | Limits |
| :--- | :--- | :--- | :--- |
| **RPKI-to-Router** | Versions 0 and 1, incremental updates, several validators, static ROAs | [6810](https://www.rfc-editor.org/rfc/rfc6810), [8210](https://www.rfc-editor.org/rfc/rfc8210), [6811](https://www.rfc-editor.org/rfc/rfc6811) | Plain TCP only |
| **BMP** | Version 3: best BGP routes for each neighbor, and the local table | [7854](https://www.rfc-editor.org/rfc/rfc7854), [9069](https://www.rfc-editor.org/rfc/rfc9069) | One collector for each block |
| **MRT** | Periodic snapshots of a table (TABLE_DUMP_V2) | [6396](https://www.rfc-editor.org/rfc/rfc6396) | No record of single updates |

### BGP in detail

| Topic | RFCs |
| :--- | :--- |
| Base protocol, multiprotocol and IPv6 | [4271](https://www.rfc-editor.org/rfc/rfc4271), [4760](https://www.rfc-editor.org/rfc/rfc4760), [2545](https://www.rfc-editor.org/rfc/rfc2545) |
| 4-byte AS numbers, router ID | [6793](https://www.rfc-editor.org/rfc/rfc6793), [6286](https://www.rfc-editor.org/rfc/rfc6286) |
| Communities: standard, extended, large | [1997](https://www.rfc-editor.org/rfc/rfc1997), [4360](https://www.rfc-editor.org/rfc/rfc4360), [5668](https://www.rfc-editor.org/rfc/rfc5668), [8092](https://www.rfc-editor.org/rfc/rfc8092) |
| Route reflection | [4456](https://www.rfc-editor.org/rfc/rfc4456) |
| Route Refresh, also enhanced | [2918](https://www.rfc-editor.org/rfc/rfc2918), [7313](https://www.rfc-editor.org/rfc/rfc7313) |
| Several paths for each prefix (ADD-PATH) | [7911](https://www.rfc-editor.org/rfc/rfc7911) |
| IPv4 routes with IPv6 next hops | [8950](https://www.rfc-editor.org/rfc/rfc8950) |
| Prefix-based outbound route filtering | [5291](https://www.rfc-editor.org/rfc/rfc5291), [5292](https://www.rfc-editor.org/rfc/rfc5292) |
| Graceful restart (helps restarting neighbors), also after NOTIFICATIONs | [4724](https://www.rfc-editor.org/rfc/rfc4724), [8538](https://www.rfc-editor.org/rfc/rfc8538) |
| Graceful shutdown, shutdown messages, Cease codes | [8326](https://www.rfc-editor.org/rfc/rfc8326), [9003](https://www.rfc-editor.org/rfc/rfc9003), [4486](https://www.rfc-editor.org/rfc/rfc4486), [9384](https://www.rfc-editor.org/rfc/rfc9384) |
| Tolerant handling of broken updates | [7606](https://www.rfc-editor.org/rfc/rfc7606) |
| Protection against route leaks: roles and OTC, no eBGP without a policy | [9234](https://www.rfc-editor.org/rfc/rfc9234), [8212](https://www.rfc-editor.org/rfc/rfc8212) |
| Origin validation, also passed on to iBGP; AS 0 | [6811](https://www.rfc-editor.org/rfc/rfc6811), [8097](https://www.rfc-editor.org/rfc/rfc8097), [7607](https://www.rfc-editor.org/rfc/rfc7607) |
| Blackholing on request | [7999](https://www.rfc-editor.org/rfc/rfc7999) |
| Route flap damping | [2439](https://www.rfc-editor.org/rfc/rfc2439), [7196](https://www.rfc-editor.org/rfc/rfc7196) |
| TTL security (GTSM) | [5082](https://www.rfc-editor.org/rfc/rfc5082) |

## Other features

| Block | What it does |
| :--- | :--- |
| `kernel` | Installs routes into a Linux routing table and, if wanted, learns routes from it; ECMP |
| `static` | Static routes with several next hops, or `blackhole`, `unreachable`, `prohibit` |
| `direct` | Routes for the subnets of the system's interfaces |
| `pipe` | Passes routes between two tables, with filters in both directions |
| `aggregate` | Originates summary routes while more specific ones exist |

## Dependencies

Iris is built with the 2024 edition of Rust. These are all its direct dependencies; the last column has the versions that Iris was last tested with, together with Rust 1.100.1.

| Crate | Used for | Requirement | Tested with |
| :--- | :--- | :--- | :--- |
| `tokio` | Asynchronous I/O, timers, tasks | 1 | 1.54.2 |
| `tokio-util` | Cancellation of tasks | 0.7 | 0.7.20 |
| `futures` | Streams of Netlink messages | 0.3 | 0.3.34 |
| `async-trait` | Asynchronous methods in traits | 0.1 | 0.1.92 |
| `socket2` | Raw sockets and socket options | 0.6 | 0.6.7 |
| `ipnet` | IP prefixes | 2 | 2.12.3 |
| `rtnetlink` | Routes, addresses and interfaces of the kernel | 0.14 | 0.14.1 |
| `netlink-packet-core` | Netlink messages | 0.7 | 0.7.0 |
| `netlink-packet-route` | Netlink messages about routes | 0.19 | 0.19.0 |
| `netlink-sys` | Netlink sockets | 0.8 | 0.8.8 |
| `serde` | Serialization | 1 | 1.0.230 |
| `serde_json` | Messages between `irisctl` and `irisd` | 1 | 1.0.157 |
| `clap` | Command line options | 4 | 4.6.10 |
| `tracing` | Log messages | 0.1 | 0.1.45 |
| `tracing-subscriber` | Log output | 0.3 | 0.3.24 |
| `thiserror` | Error types | 2 | 2.0.21 |
| `anyhow` | Error reports | 1 | 1.0.105 |

CI rejects `ring`, `aws-lc`, `openssl`, `boring`, `mbedtls`, `cc` and `cmake` anywhere in the dependency tree.

## Roadmap

Planned, in no fixed order and without dates:

- **BGP**
  - Session authentication: TCP MD5 ([RFC 2385](https://www.rfc-editor.org/rfc/rfc2385)) and TCP-AO ([RFC 5925](https://www.rfc-editor.org/rfc/rfc5925))
  - Several neighbors at once in one `neighbor range`, and neighbors with IPv6 link-local addresses
  - Messages longer than 4096 bytes ([RFC 8654](https://www.rfc-editor.org/rfc/rfc8654))
  - Graceful restart of Iris itself, and long-lived graceful restart ([RFC 9494](https://www.rfc-editor.org/rfc/rfc9494))
  - Flow specification ([RFC 8955](https://www.rfc-editor.org/rfc/rfc8955), [RFC 8956](https://www.rfc-editor.org/rfc/rfc8956))
- **OSPF**: several interfaces and areas in one instance; OSPFv3 that works with other implementations
- **Babel**: finding neighbors by multicast; authentication ([RFC 8967](https://www.rfc-editor.org/rfc/rfc8967))
- **IPv6 Router Advertisements** ([RFC 4861](https://www.rfc-editor.org/rfc/rfc4861)), also for virtual VRRP addresses
- **RPKI-to-Router** over SSH
- **Kernel**: VRFs, and a preferred source address for routes
- **Operation**: showing what a new configuration would change, confirming it within a time limit, and rolling back

## Project layout

| Path | Content |
| :--- | :--- |
| `crates/irisd`, `crates/irisctl` | The daemon and its control client |
| `crates/iris-core` | Life cycle of protocols and what they share |
| `crates/iris-rib` | Routing tables, best path selection, next hop resolution |
| `crates/iris-filter` | The filter language |
| `crates/iris-config` | The configuration format |
| `crates/iris-sys` | Access to the Linux kernel |
| `crates/iris-rpc` | Messages between `irisctl` and `irisd` |
| `crates/iris-types` | Types that all crates use |
| `proto/*` | One crate for each protocol, such as `iris-bgp` in `proto/bgp` |

## Development

```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The tests need neither root nor a network.

## License

MIT or Apache-2.0, at your option.
