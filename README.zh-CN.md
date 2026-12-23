# Iris

[English](./README.md) | **简体中文**

**Iris** 是用纯 Rust 编写的 Linux 路由守护进程，支持 BGP、OSPF、Babel、BFD、VRRP 和 RPKI-to-Router，并与内核路由表保持同步。

- **同时支持 IPv4 和 IPv6**，路由表数量不限，表之间可以用管道连接。
- **严格的配置格式**：拼错或重复的选项会报错，并给出文件名和行号，不会被忽略。
- **重载不中断**：没有受到改动影响的会话保持连接。
- **过滤语言**：支持函数和集合，可以读写常见的 BGP 属性。
- **除系统 libc 外不依赖任何 C 库**，包括加密库。

Iris 还很年轻，没有在公网上长期运行过。BGP 和 VRRP 与 FRR 10.3 做过互通测试。建议先在不重要的机器上试用。

## 目录

[快速开始](#快速开始) · [协议与 RFC](#协议与-rfc) · [其他功能](#其他功能) · [依赖](#依赖) · [路线图](#路线图) · [项目结构](#项目结构) · [开发](#开发)

## 快速开始

### 安装

```bash
curl -fsSL https://raw.githubusercontent.com/BitrateLLC/Iris/main/install.sh | sudo sh
```

脚本会下载最新的发布版（x86-64 或 ARM64），核对 SHA-256 校验和，然后安装 `irisd`、`irisctl` 和 systemd 服务。升级时重新运行即可。它不会写配置，也不会启动或重启 Iris，只提示接下来该做什么。要安装指定版本或卸载，把末尾换成 `sudo sh -s -- v0.1.4` 或 `sudo sh -s -- uninstall`。

也可以用较新的稳定版 Rust 从源码编译：

```bash
cargo build --release --bin irisd --bin irisctl
```

### 配置

Iris 读取 `/etc/iris/iris.conf`。下面的配置向一个邻居宣告一条前缀，并安装对方发来的路由：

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

全部选项见**[配置格式参考](./docs/config.zh-CN.md)**。

### 运行

```bash
sudo irisd -p -c /etc/iris/iris.conf    # 只检查配置
sudo systemctl enable --now iris

sudo irisctl show protocols
sudo irisctl show route --all
sudo irisctl configure                  # 应用修改后的配置
sudo irisctl                            # 交互式控制台
```

`irisd --dry-run -c iris.conf -s /tmp/iris.ctl` 运行时不会改动内核路由，用 `irisctl -s /tmp/iris.ctl` 连接它。

## 协议与 RFC

### 路由与冗余

| 协议 | 已实现 | RFC | 限制 |
| :--- | :--- | :--- | :--- |
| **BGP-4** | 单会话承载 IPv4 和 IPv6 单播、iBGP 和 eBGP、路由反射器、路由服务器客户端 | 见[下文](#bgp-细节) | 不支持 TCP MD5 和 TCP-AO |
| **OSPFv2** | 点对点和广播网络、DR/BDR、ECMP、1 到 5 类 LSA、Stub 区域、明文和 MD5 认证、BFD | [2328](https://www.rfc-editor.org/rfc/rfc2328) | 每个实例只能用一个接口 |
| **OSPFv3** | 实验性：只能在 Iris 之间使用，基于 UDP | [5340](https://www.rfc-editor.org/rfc/rfc5340) 的一部分 | 不能与其他实现互通 |
| **Babel** | IPv4 和 IPv6 路由、可行距离、路由请求和序号请求、触发更新 | [8966](https://www.rfc-editor.org/rfc/rfc8966) | 邻居必须手工配置；不支持认证 |
| **BFD** | 异步模式、单跳和多跳、IPv4 和 IPv6，可由 BGP 和 OSPF 按需建立 | [5880](https://www.rfc-editor.org/rfc/rfc5880)、[5881](https://www.rfc-editor.org/rfc/rfc5881)、[5883](https://www.rfc-editor.org/rfc/rfc5883) | 不支持认证、回声和查询模式 |
| **VRRP** | 版本 3（IPv4 和 IPv6）、版本 2（IPv4）、虚拟 MAC 地址、抢占、接口状态跟踪 | [9568](https://www.rfc-editor.org/rfc/rfc9568)、[3768](https://www.rfc-editor.org/rfc/rfc3768) | 不支持认证，不发送 IPv6 路由器通告 |

### 验证与监控

| 协议 | 已实现 | RFC | 限制 |
| :--- | :--- | :--- | :--- |
| **RPKI-to-Router** | 版本 0 和 1、增量更新、多个验证器、静态 ROA | [6810](https://www.rfc-editor.org/rfc/rfc6810)、[8210](https://www.rfc-editor.org/rfc/rfc8210)、[6811](https://www.rfc-editor.org/rfc/rfc6811) | 只支持明文 TCP |
| **BMP** | 版本 3：每个邻居的最优 BGP 路由，以及本地路由表 | [7854](https://www.rfc-editor.org/rfc/rfc7854)、[9069](https://www.rfc-editor.org/rfc/rfc9069) | 每个配置块对应一个采集器 |
| **MRT** | 定期导出路由表快照（TABLE_DUMP_V2） | [6396](https://www.rfc-editor.org/rfc/rfc6396) | 不记录单条更新 |

### BGP 细节

| 内容 | RFC |
| :--- | :--- |
| 基本协议、多协议扩展和 IPv6 | [4271](https://www.rfc-editor.org/rfc/rfc4271)、[4760](https://www.rfc-editor.org/rfc/rfc4760)、[2545](https://www.rfc-editor.org/rfc/rfc2545) |
| 4 字节 AS 号、路由器 ID | [6793](https://www.rfc-editor.org/rfc/rfc6793)、[6286](https://www.rfc-editor.org/rfc/rfc6286) |
| 标准、扩展和大型团体属性 | [1997](https://www.rfc-editor.org/rfc/rfc1997)、[4360](https://www.rfc-editor.org/rfc/rfc4360)、[5668](https://www.rfc-editor.org/rfc/rfc5668)、[8092](https://www.rfc-editor.org/rfc/rfc8092) |
| 路由反射 | [4456](https://www.rfc-editor.org/rfc/rfc4456) |
| 路由刷新及其增强版 | [2918](https://www.rfc-editor.org/rfc/rfc2918)、[7313](https://www.rfc-editor.org/rfc/rfc7313) |
| 每条前缀多条路径（ADD-PATH） | [7911](https://www.rfc-editor.org/rfc/rfc7911) |
| IPv4 路由使用 IPv6 下一跳 | [8950](https://www.rfc-editor.org/rfc/rfc8950) |
| 基于前缀的出方向路由过滤（ORF） | [5291](https://www.rfc-editor.org/rfc/rfc5291)、[5292](https://www.rfc-editor.org/rfc/rfc5292) |
| 优雅重启（协助正在重启的邻居），也用于收到 NOTIFICATION 之后 | [4724](https://www.rfc-editor.org/rfc/rfc4724)、[8538](https://www.rfc-editor.org/rfc/rfc8538) |
| 优雅关闭、关闭原因通告、Cease 代码 | [8326](https://www.rfc-editor.org/rfc/rfc8326)、[9003](https://www.rfc-editor.org/rfc/rfc9003)、[4486](https://www.rfc-editor.org/rfc/rfc4486)、[9384](https://www.rfc-editor.org/rfc/rfc9384) |
| 对错误更新的容错处理 | [7606](https://www.rfc-editor.org/rfc/rfc7606) |
| 防止路由泄漏：角色与 OTC，eBGP 必须有明确策略 | [9234](https://www.rfc-editor.org/rfc/rfc9234)、[8212](https://www.rfc-editor.org/rfc/rfc8212) |
| 源验证，结果可传给 iBGP；AS 0 | [6811](https://www.rfc-editor.org/rfc/rfc6811)、[8097](https://www.rfc-editor.org/rfc/rfc8097)、[7607](https://www.rfc-editor.org/rfc/rfc7607) |
| 按请求丢弃流量（黑洞） | [7999](https://www.rfc-editor.org/rfc/rfc7999) |
| 路由抖动抑制 | [2439](https://www.rfc-editor.org/rfc/rfc2439)、[7196](https://www.rfc-editor.org/rfc/rfc7196) |
| TTL 安全（GTSM） | [5082](https://www.rfc-editor.org/rfc/rfc5082) |

## 其他功能

| 配置块 | 作用 |
| :--- | :--- |
| `kernel` | 把路由写入 Linux 路由表，也可以从中学习路由；支持 ECMP |
| `static` | 静态路由，可以有多个下一跳，也可以是 `blackhole`、`unreachable`、`prohibit` |
| `direct` | 为系统接口所在的子网生成路由 |
| `pipe` | 在两张表之间传递路由，两个方向都可以过滤 |
| `aggregate` | 存在更具体的路由时，生成汇总路由 |

## 依赖

Iris 使用 Rust 2024 edition。下表是全部直接依赖；最后一列是最近一次测试使用的版本，当时的 Rust 版本是 1.100.1。

| Crate | 用途 | 版本要求 | 测试版本 |
| :--- | :--- | :--- | :--- |
| `tokio` | 异步 I/O、定时器、任务 | 1 | 1.54.2 |
| `tokio-util` | 取消任务 | 0.7 | 0.7.20 |
| `futures` | Netlink 消息流 | 0.3 | 0.3.34 |
| `async-trait` | trait 中的异步方法 | 0.1 | 0.1.92 |
| `socket2` | 原始套接字和套接字选项 | 0.6 | 0.6.7 |
| `ipnet` | IP 前缀 | 2 | 2.12.3 |
| `rtnetlink` | 内核的路由、地址和接口 | 0.14 | 0.14.1 |
| `netlink-packet-core` | Netlink 消息 | 0.7 | 0.7.0 |
| `netlink-packet-route` | 与路由有关的 Netlink 消息 | 0.19 | 0.19.0 |
| `netlink-sys` | Netlink 套接字 | 0.8 | 0.8.8 |
| `serde` | 序列化 | 1 | 1.0.230 |
| `serde_json` | `irisctl` 与 `irisd` 之间的消息 | 1 | 1.0.157 |
| `clap` | 命令行选项 | 4 | 4.6.10 |
| `tracing` | 日志消息 | 0.1 | 0.1.45 |
| `tracing-subscriber` | 日志输出 | 0.3 | 0.3.24 |
| `thiserror` | 错误类型 | 2 | 2.0.21 |
| `anyhow` | 错误报告 | 1 | 1.0.105 |

CI 不允许依赖树中出现 `ring`、`aws-lc`、`openssl`、`boring`、`mbedtls`、`cc` 和 `cmake`。

## 路线图

计划支持以下功能，不分先后，也没有确定日期：

- **BGP**
  - 会话认证：TCP MD5（[RFC 2385](https://www.rfc-editor.org/rfc/rfc2385)）和 TCP-AO（[RFC 5925](https://www.rfc-editor.org/rfc/rfc5925)）
  - 一个 `neighbor range` 同时接入多个邻居；使用 IPv6 链路本地地址的邻居
  - 超过 4096 字节的消息（[RFC 8654](https://www.rfc-editor.org/rfc/rfc8654)）
  - Iris 自身的优雅重启，以及长时间优雅重启（[RFC 9494](https://www.rfc-editor.org/rfc/rfc9494)）
  - 流规则 Flowspec（[RFC 8955](https://www.rfc-editor.org/rfc/rfc8955)、[RFC 8956](https://www.rfc-editor.org/rfc/rfc8956)）
- **OSPF**：一个实例支持多个接口和多个区域；能与其他实现互通的 OSPFv3
- **Babel**：通过组播发现邻居；认证（[RFC 8967](https://www.rfc-editor.org/rfc/rfc8967)）
- **IPv6 路由器通告**（[RFC 4861](https://www.rfc-editor.org/rfc/rfc4861)），也用于 VRRP 虚拟地址
- **RPKI-to-Router**：基于 SSH 的连接
- **内核**：VRF，以及为路由指定首选源地址
- **运维**：显示新配置会带来哪些变化、限时确认，以及回滚

## 项目结构

| 路径 | 内容 |
| :--- | :--- |
| `crates/irisd`、`crates/irisctl` | 守护进程和控制客户端 |
| `crates/iris-core` | 协议的生命周期和共用部分 |
| `crates/iris-rib` | 路由表、最优路径选择、下一跳解析 |
| `crates/iris-filter` | 过滤语言 |
| `crates/iris-config` | 配置格式 |
| `crates/iris-sys` | 访问 Linux 内核 |
| `crates/iris-rpc` | `irisctl` 与 `irisd` 之间的消息 |
| `crates/iris-types` | 所有 crate 共用的类型 |
| `proto/*` | 每个协议一个 crate，例如 `proto/bgp` 中的 `iris-bgp` |

## 开发

```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

测试不需要 root 权限，也不需要网络。

## 许可证

MIT 或 Apache-2.0，任选其一。
