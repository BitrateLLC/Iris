# Iris

[English](./README.md) | **简体中文**

**Iris** 是用纯 Rust（Rust 2024 edition）重写的 [BIRD2](https://bird.network.cz/) 互联网路由守护进程。整个项目是一个由 22 个 crate 组成的 Cargo workspace，不依赖任何 C 库、OpenSSL 或 `ring`。

Iris 使用自己的一套严格配置格式（`iris.conf`），并提供转换现有 BIRD2 配置的命令（`irisd convert`）、类似 `birdc` 的命令行与交互式工具 `irisctl`，还支持不中断会话的在线重载配置（`SIGHUP` 或 `irisctl configure`）。

---

## 架构（22 个 crate）

| 层 | Crate | 对应的 BIRD2 模块 | 职责 |
| :--- | :--- | :--- | :--- |
| **核心** | `crates/iris-types` | `lib/net.h`、`nest/attrs.h` | `NetAddr`、`RouteEntry`、`RouteAttrs`、AS_PATH、Communities / RFC 4360 扩展团体 / RFC 8092 大团体、RPKI ROA/AS0 |
| **核心** | `crates/iris-filter` | `filter/` | 过滤器 DSL v3（`filter`、`function`、`case`、`if/else`、`return`、`print`、前缀/整数/团体集合、`roa_check()`、属性修改，以及 `accept`/`reject`） |
| **核心** | `crates/iris-rib` | `nest/rt-table.c`、`nest/rt-fib.c` | 每张路由表一个 Tokio actor、基于 Radix trie 的最长前缀匹配、自动清理的 `AttrInterner`、支持 ECMP 的 `HostCache`、`RoaTable`、`ExportMode::All`、通道过滤器无中断重载 |
| **核心** | `crates/iris-sys` | `sysdep/linux/` | 通过 Linux Netlink（`rtnetlink`）同步路由表和接口；另有 `MemoryKernelBackend`，供 `--dry-run` 和测试使用 |
| **核心** | `crates/iris-core` | `nest/proto.c`、`nest/iface.c` | `IrisDaemon`、`Protocol` trait、`ProtocolContext`、动态 `BfdRegistry`、生命周期管理 |
| **核心** | `crates/iris-config` | `conf/` | 原生配置解析、BIRD2 配置转换、配置校验，以及用于无中断重载的结构指纹和核心指纹 |
| **核心** | `crates/iris-rpc` | `sysdep/unix/io.c` | 基于 Unix socket 的 JSON RPC 协议（`irisd` <-> `irisctl`） |
| **可执行程序** | `crates/irisd` | `bird` | 路由守护进程（`-c`、`-s`、`-p/--parse-only`、`--dry-run`、`convert`、`SIGHUP` 热重载） |
| **可执行程序** | `crates/irisctl` | `birdc` | 控制客户端与交互式 `iris>` REPL |
| **协议** | `proto/bgp` | `proto/bgp/` | BGP-4 / MP-BGP（单会话承载 IPv4 + IPv6 双栈）、4 字节 ASN（RFC 6793）、Route Refresh / 增强型 RR（RFC 2918 / 7313）、Add-Path（RFC 7911）、扩展下一跳（RFC 8950）、BGP 角色与 OTC（RFC 9234）、优雅关闭（RFC 8326，支持出口打标及可选开关 `honor-graceful-shutdown`）、关闭原因通告（RFC 8203 / 9003）、收发双向 GTSM（RFC 5082）、`rs-client`、`next-hop-keep`、`allow-local-as`、被动 `neighbor range`、`Treat-as-Withdraw`（RFC 7606）、路由抖动抑制（RFC 2439 / 7196）、Hard Reset 与 NOTIFICATION 优雅重启（RFC 8538）、前缀 ORF（RFC 5291 / 5292）、BLACKHOLE（RFC 7999）、源验证状态（RFC 8097）、动态 BFD（RFC 9384） |
| **协议** | `proto/ospf` | `proto/ospf/` | OSPFv2（RFC 2328，当前为单接口模型；多接口/多区域规划中）：Hello/DBD/LSR/LSU/LSAck 状态机、非抢占式 DR/BDR 选举、支持 ECMP 的 Dijkstra SPF、Type-1/2/3/4/5 LSA、ABR 汇总与 Stub 区域、明文与 MD5 认证、动态 BFD。*（OSPFv3 当前基于 UDP 传输，属实验性实现，暂不支持原生 IPv6 proto 89 互通）* |
| **协议** | `proto/bfd` | `proto/bfd/` | BFD（RFC 5880 / 5881）：IPv4/IPv6 双栈异步状态机、严格的报文与会话号校验、收发双向 GTSM（TTL/Hop Limit 255）、RFC 5881 高端口发送、支持 BGP 和 OSPF 动态请求会话 |
| **协议** | `proto/babel` | `proto/babel/` | Babel（RFC 8966）：可行距离、IHU 双向可达性验证、通配撤销、按 MTU 分块、触发更新、启动时请求路由 |
| **协议** | `proto/vrrp` | *（BIRD 没有）* | VRRP 版本 3（RFC 9568，IPv4 和 IPv6）与版本 2（RFC 3768）：用 macvlan 承载虚拟 MAC 地址、亚秒级切换、接口状态跟踪 |
| **协议** | `proto/rpki` | `proto/rpki/` | RPKI-to-Router v0/v1（RFC 6810 / 8210）：IPv4/IPv6 VRP 与 Router Key PDU、增量更新原子生效、O(前缀长度) 索引化 `roa_check` |
| **协议** | `proto/kernel` | `sysdep/linux/netlink.c` | 与 Linux 内核 FIB 双向同步（独立协议号 `RTPROT_IRIS=199`、BIRD 默认 metric `32`、RFC 8950 `RTA_VIA`、`learn`、`persist`、`ecmp-limit`、接口与路由事件实时同步） |
| **协议** | `proto/static` | `proto/static/` | IPv4/IPv6 静态路由（`via`、`blackhole`、`unreachable`、`prohibit`、ECMP、网关与接口可达性跟踪） |
| **协议** | `proto/direct` | `proto/direct/` | 直连接口的子网路由（支持 `lo` 非回环地址与点对点对端地址） |
| **协议** | `proto/pipe` | `proto/pipe/` | 路由表之间的路由传递（`transparent` 与 `opaque` 模式、双向过滤） |
| **协议** | `proto/aggregator` | *（Iris 扩展）* | 增量式超网路由汇总与 `AS_SET` 生成*（与 BIRD2 按属性合并同前缀的 `aggregator` 语义不同）* |
| **协议** | `proto/mrt` | `proto/mrt/` | MRT Table Dump v2（RFC 6396）快照（支持 `%Y/%m/%d/%H/%M/%S/%N` 文件名模板） |
| **协议** | `proto/bmp` | `proto/bmp/` | BGP 监控协议（RFC 7854，Loc-RIB：RFC 9069）BGP 路由遥测导出（带读写连接超时保护） |

---

## 快速开始

### 编译并校验配置

把下面的最小配置保存为 `iris.conf`：

```
router-id 10.0.0.1;

kernel k4 {
    ipv4 { import none; export all; }
}

static s4 {
    ipv4;
    route 198.51.100.0/24 blackhole;
}

bgp upstream {
    local 192.0.2.1 as 65001;
    neighbor 192.0.2.2 as 65002;
    ipv4 {
        import all;
        export static;
        next-hop-self;
    }
}
```

```bash
cargo build --bin irisd --bin irisctl

# 校验配置（类似 `bird -p`）
./target/debug/irisd -p -c ./iris.conf
```

### 本地运行（`--dry-run`，使用内存模拟的内核后端）

```bash
./target/debug/irisd --dry-run -c ./iris.conf -s /tmp/iris.ctl
```

在另一个终端里用 `irisctl` 查看或控制正在运行的守护进程：

```bash
./target/debug/irisctl -s /tmp/iris.ctl status
./target/debug/irisctl -s /tmp/iris.ctl show protocols
./target/debug/irisctl -s /tmp/iris.ctl show tables
./target/debug/irisctl -s /tmp/iris.ctl show route --all
./target/debug/irisctl -s /tmp/iris.ctl show bfd
./target/debug/irisctl -s /tmp/iris.ctl show damping
./target/debug/irisctl -s /tmp/iris.ctl show roa --check 203.0.113.0/24 --asn 65001
./target/debug/irisctl -s /tmp/iris.ctl show memory

# 在线重载配置（原地替换通道过滤器，BGP 会话不会中断）
./target/debug/irisctl -s /tmp/iris.ctl configure

# 进入交互式 `iris>` REPL（类似 `birdc`）
./target/debug/irisctl -s /tmp/iris.ctl
```

---

## 配置

Iris 只有一种配置格式：花括号分块，语句以 `;` 结尾，过滤器使用类 BIRD 的过滤语言。默认路径是 `/etc/iris/iris.conf`。拼错或重复的选项会报错并给出行号，不会被忽略。

全部 12 种协议的所有选项见 **[配置格式参考](./docs/config.zh-CN.md)**。

如果你正在用 BIRD，把配置转换一次即可，`irisd convert` 会列出所有转换不了的内容：

```bash
./target/debug/irisd convert /etc/bird/bird.conf -o iris.conf
```

与 BIRD 一样，BGP 默认在所有本地地址的 179 端口上监听。如需修改，在 `bgp` 块里写 `listen <ip> port <port>;`。

---

## 测试与验证

```bash
# 严格的 lint 检查（不允许任何警告）
cargo clippy --workspace --all-targets -- -D warnings

# 运行全部 22 个 crate 的单元测试和集成测试
cargo test --workspace
```

---

## 许可证

采用 **MIT OR Apache-2.0** 双许可证。
