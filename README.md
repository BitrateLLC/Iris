# Iris

**English** | [简体中文](./README.zh-CN.md)

**Iris** is a pure-Rust (Rust 2024 edition) rewrite of the [BIRD2](https://bird.network.cz/) Internet Routing Daemon, organized as a 21-crate Cargo workspace with zero C/OpenSSL/`ring` dependencies.

It supports both native BIRD2 configuration files (`bird.conf`, including `define`, `include` globs, `template ... from ...`, `function`, and `filter` blocks) and structured TOML (`iris.toml`), alongside an interactive `birdc`-style CLI/REPL (`irisctl`) and hitless live reconfiguration (`SIGHUP` / `irisctl configure`).

---

## Architecture (21 Crates)

| Layer | Crate | BIRD2 Analog | Responsibility |
| :--- | :--- | :--- | :--- |
| **Core** | `crates/iris-types` | `lib/net.h`, `nest/attrs.h` | `NetAddr`, `RouteEntry`, `RouteAttrs`, AS_PATH, Communities / RFC 4360 Extended Communities / RFC 8092 Large Communities, RPKI ROA/AS0 |
| **Core** | `crates/iris-filter` | `filter/` | Filter DSL v3 (`filter`, `function`, `case`, `if/else`, `return`, `print`, prefix/int/community sets, `roa_check()`, mutation & `accept`/`reject`) |
| **Core** | `crates/iris-rib` | `nest/rt-table.c`, `nest/rt-fib.c` | Per-table Tokio actor RIB, Radix-trie LPM, auto-pruning `AttrInterner`, ECMP `HostCache`, `RoaTable`, `ExportMode::All`, hitless channel filter reload |
| **Core** | `crates/iris-sys` | `sysdep/linux/` | Linux Netlink (`rtnetlink`) RIB/interface sync + `MemoryKernelBackend` for `--dry-run` and tests |
| **Core** | `crates/iris-core` | `nest/proto.c`, `nest/iface.c` | `IrisDaemon`, `Protocol` trait, `ProtocolContext`, dynamic `BfdRegistry`, lifecycle management |
| **Core** | `crates/iris-config` | `conf/` | Native BIRD2 `.conf` parser + TOML parser, validation, structural & core fingerprinting for hitless reloads |
| **Core** | `crates/iris-rpc` | `sysdep/unix/io.c` | JSON-over-Unix-socket RPC protocol (`irisd` <-> `irisctl`) |
| **Binaries** | `crates/irisd` | `bird` | Routing daemon (`-c`, `-s`, `-p/--parse-only`, `--dry-run`, `SIGHUP` hot-reconfigure) |
| **Binaries** | `crates/irisctl` | `birdc` | Control client & interactive `iris>` REPL |
| **Protocols** | `proto/bgp` | `proto/bgp/` | BGP-4 / MP-BGP (IPv4 + IPv6 dual-stack single session), 4-byte ASN (RFC 6793), Route Refresh / Enhanced RR (RFC 2918 / 7313), Add-Path (RFC 7911), Extended Next Hop (RFC 8950), BGP Roles & OTC (RFC 9234), Graceful Shutdown (RFC 8326, egress tagging + opt-in `graceful_shutdown_auto_lp`), Shutdown Communication (RFC 8203 / 9003), TX+RX GTSM (RFC 5082), `rs client`, `next hop keep`, `allow local as`, passive `neighbor range`, `Treat-as-Withdraw` (RFC 7606), dynamic BFD |
| **Protocols** | `proto/ospf` | `proto/ospf/` | OSPFv2 (RFC 2328, single-interface; multi-interface/multi-area planned): Hello/DBD/LSR/LSU/LSAck FSM, non-preemptive DR/BDR, ECMP Dijkstra SPF, Type-1/2/3/4/5 LSAs, ABR summaries & Stub Area, Simple & MD5 auth, dynamic BFD. *(OSPFv3 UDP transport is experimental and does not yet interoperate over raw IP proto 89)* |
| **Protocols** | `proto/bfd` | `proto/bfd/` | BFD (RFC 5880 / 5881): dual-stack IPv4/IPv6 async FSM, strict packet & discriminator validation, TX+RX GTSM TTL/Hop-Limit 255, RFC 5881 ephemeral TX port, dynamic session requests from BGP & OSPF |
| **Protocols** | `proto/babel` | `proto/babel/` | Babel (RFC 8966): feasibility distance, bidirectional IHU reachability, wildcard retractions, MTU chunking, triggered updates, startup route request |
| **Protocols** | `proto/rpki` | `proto/rpki/` | RPKI-to-Router v0/v1 (RFC 6810 / 8210): IPv4/IPv6 VRP + Router Key PDUs, atomic delta buffering, indexed O(prefix_len) `roa_check` |
| **Protocols** | `proto/kernel` | `sysdep/linux/netlink.c` | Bidirectional Linux kernel FIB synchronization (`RTPROT_IRIS=199`, BIRD-compatible default metric `32`, RFC 8950 `RTA_VIA`, `learn`, `persist`, `ecmp_limit`, real-time interface/route reconciliation) |
| **Protocols** | `proto/static` | `proto/static/` | IPv4/IPv6 static routes (`via`, `blackhole`, `unreachable`, `prohibit`, ECMP, gateway/interface reachability tracking) |
| **Protocols** | `proto/direct` | `proto/direct/` | Directly connected interface subnet routes (including non-loopback addresses on `lo` and P2P peer addresses) |
| **Protocols** | `proto/pipe` | `proto/pipe/` | Inter-table route piping (`transparent` & `opaque` modes, bidirectional filters) |
| **Protocols** | `proto/aggregator` | *(Iris extension)* | Incremental supernet route summary origination & `AS_SET` aggregation *(distinct from BIRD2's attribute-merging `aggregator`)* |
| **Protocols** | `proto/mrt` | `proto/mrt/` | MRT Table Dump v2 (RFC 6396) snapshots with `%Y/%m/%d/%H/%M/%S/%N` filename templates |
| **Protocols** | `proto/bmp` | `proto/bmp/` | BGP Monitoring Protocol (RFC 7854) BGP-route telemetry export with bounded I/O timeouts |

---

## Quick Start

### Build & Validate a Config

Save a minimal configuration as `bird.conf`:

```
router id 10.0.0.1;

protocol kernel k4 {
    ipv4 { import none; export all; };
}

protocol static s4 {
    ipv4;
    route 198.51.100.0/24 blackhole;
}

protocol bgp upstream {
    local 192.0.2.1 as 65001;
    neighbor 192.0.2.2 as 65002;
    ipv4 {
        import all;
        export where source = RTS_STATIC;
        next hop self;
    };
}
```

```bash
cargo build --bin irisd --bin irisctl

# Validate configuration syntax (like `bird -p`)
./target/debug/irisd -p -c ./bird.conf
```

### Run Locally (`--dry-run` with In-Memory Kernel Backend)

```bash
./target/debug/irisd --dry-run -c ./bird.conf -s /tmp/iris.ctl
```

In another terminal, inspect or control the running daemon with `irisctl`:

```bash
./target/debug/irisctl -s /tmp/iris.ctl status
./target/debug/irisctl -s /tmp/iris.ctl show protocols
./target/debug/irisctl -s /tmp/iris.ctl show tables
./target/debug/irisctl -s /tmp/iris.ctl show route --all
./target/debug/irisctl -s /tmp/iris.ctl show bfd
./target/debug/irisctl -s /tmp/iris.ctl show roa --check 203.0.113.0/24 --asn 65001
./target/debug/irisctl -s /tmp/iris.ctl show memory

# Hitless live reconfiguration (swaps channel filters in-place without flapping BGP)
./target/debug/irisctl -s /tmp/iris.ctl configure

# Interactive `iris>` REPL shell (like `birdc`)
./target/debug/irisctl -s /tmp/iris.ctl
```

---

## Configuration Formats

- **`bird.conf`** — Native BIRD2 configuration syntax (`router id`, `define`, `include`, `roa4`/`roa6` tables, `function`, `filter`, `template bgp`, dual-stack `protocol bgp`, `protocol ospf v2|v3` with stub area & MD5 auth, `protocol bfd`, `protocol rpki`, `protocol pipe`, `protocol kernel`, `protocol static`, `protocol direct`).
- **`iris.toml`** — Structured TOML configuration format with full parity across all 12 protocol crates.

`irisd` auto-detects `.toml` vs BIRD2 `.conf` format by file extension / content.

Like BIRD, BGP listens on port 179 of all local addresses by default. To change this, use `listen bgp address <ip> port <port>;` inside `protocol bgp` in `bird.conf`, or set `listen_addr` in TOML.

---

## Testing & Verification

```bash
# Strict lint check (0 warnings policy)
cargo clippy --workspace --all-targets -- -D warnings

# Run all unit & integration tests across all 21 crates
cargo test --workspace
```

---

## License

Dual-licensed under **MIT OR Apache-2.0**.
