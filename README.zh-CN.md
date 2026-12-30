# Iris

[English](./README.md) | **简体中文**

**Iris** 是用纯 Rust 编写的 Linux 路由守护进程，支持 BGP、OSPF、IS-IS、RIP、RIFT、Babel、LDP、RSVP-TE、BFD、VRRP、PIM、NHRP 和 RPKI-to-Router，可以通过 MPLS、SRv6 和 VXLAN 连接 VPN，并与内核路由表保持同步。

- **同时支持 IPv4 和 IPv6**，路由表数量不限，表之间可以用管道连接。
- **严格的配置格式**：拼错或重复的选项会报错，并给出文件名和行号，不会被忽略。
- **重载不中断**：没有受到改动影响的会话保持连接。
- **过滤语言**：支持函数和集合，可以读写常见的 BGP 属性。
- **除系统 libc 外不依赖任何 C 库**，包括加密库。

Iris 还很年轻，没有在公网上长期运行过。BGP（包括 VPN 和 EVPN）、OSPF、IS-IS、Babel、RIP、LDP、VRRP、PIM、MSDP、NHRP 和 PCEP 与 FRR 10.3 做过互通测试。RIFT、RSVP-TE、SR 策略、ASPA 和 BGPsec 只在运行 Iris 的路由器之间测试过。建议先在不重要的机器上试用。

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

不需要的协议可以不编译。下面的命令只保留 BGP、BFD 和 RPKI，`irisd` 的体积大约减半：

```bash
cargo build --release -p irisd -p irisctl --no-default-features --features bgp,bfd,rpki
```

每个协议对应一个 feature，名称与配置中的块名相同：`aggregate`、`babel`、`bfd`、`bgp`、`bmp`、`evpn`、`flowspec`、`isis`、`l3vpn`、`ldp`、`mrt`、`nhrp`、`ospf`、`pcep`、`pim`、`radv`、`rift`、`rip`、`rpki`、`rsvp`、`sr-policy` 和 `vrrp`，默认全部开启。`bmp`、`mrt`、`evpn` 和 `l3vpn` 会自动带上 `bgp`。`static`、`direct`、`kernel` 和 `pipe` 始终保留，静态 MPLS 标签和 SRv6 段也是如此。如果配置用到了没有编译的协议，Iris 会拒绝这份配置。

### 配置

Iris 读取 `/etc/iris/iris.conf`。下面的配置向一个邻居宣告一条前缀，并安装对方发来的路由：

```
router-id 192.0.2.1;

kernel linux4 { kernel-table 254; }

static mine {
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
        accept-limit 1000 action block;
    }
}

table main4 ipv4 {
    receive from mine all;
    receive from peer filter from-peer;
    send to linux4 all;
    send to peer static;
}
```

入门教程、配置示例和全部选项见**[使用手册](https://bitratellc.github.io/Iris/zh/)**，源文件在 [`docs/zh`](./docs/zh)。

### 运行

```bash
sudo irisd -p -c /etc/iris/iris.conf    # 只检查配置
sudo systemctl enable --now iris

sudo irisctl show protocols
sudo irisctl show route --all
sudo irisctl configure --check          # 显示修改后的配置会带来哪些变化
sudo irisctl configure                  # 应用修改后的配置
sudo irisctl graceful-restart           # 换用已安装的版本，转发不中断
sudo irisctl                            # 交互式控制台
```

`irisd --dry-run -c iris.conf -s /tmp/iris.ctl` 运行时不会改动内核路由，用 `irisctl -s /tmp/iris.ctl` 连接它。

## 协议与 RFC

<!-- 使用手册会引用这一部分。 -->
<!-- #region rfcs -->

基础 RFC 是协议运行所必需的；扩展 RFC 在它之上增加功能，没有它们协议也能运行。“依赖”是还需要的其他协议。有些扩展又是另一些扩展的基础，见 [RFC 之间的依赖](#rfc-之间的依赖)。

编译时可以去掉整个协议，但不能去掉单个 RFC，因为同一协议的各个 RFC 共用代码。许多扩展可以用配置选项开关，没有写进配置的协议也不会运行。

### 路由与冗余

| 协议 | 已实现 | RFC | 限制 |
| :--- | :--- | :--- | :--- |
| **BGP-4** | 单会话承载 IPv4 和 IPv6 单播、iBGP 和 eBGP、路由反射器、路由服务器客户端、带 MPLS 标签的路由、向控制器提供拓扑（BGP-LS）、流规则（Flowspec）、经由 MPLS 和 SRv6 的 VPN、经由 VXLAN 和 MPLS 的 EVPN、SR 策略、带签名的路径（BGPsec） | 见[下文](#bgp-细节) | |
| **OSPFv2** | 多区域、Stub 区域和 NSSA、边界路由器和地址汇总、虚链路、全部网络类型、一条链路属于多个区域、ECMP、快速重路由（LFA、远端 LFA、TI-LFA）、Stub 路由器、链路平滑下线、不透明 LSA、基于 MPLS 的分段路由、灵活算法、流量工程、Iris 自身和邻居的优雅重启、明文、MD5 和 HMAC-SHA 认证、BFD | **基础**：[2328](https://www.rfc-editor.org/rfc/rfc2328)<br>**扩展**：[1793](https://www.rfc-editor.org/rfc/rfc1793)、[3101](https://www.rfc-editor.org/rfc/rfc3101)、[3509](https://www.rfc-editor.org/rfc/rfc3509)、[3623](https://www.rfc-editor.org/rfc/rfc3623)、[5250](https://www.rfc-editor.org/rfc/rfc5250)、[5709](https://www.rfc-editor.org/rfc/rfc5709)、[6987](https://www.rfc-editor.org/rfc/rfc6987)、[7474](https://www.rfc-editor.org/rfc/rfc7474)、[7684](https://www.rfc-editor.org/rfc/rfc7684)、[7770](https://www.rfc-editor.org/rfc/rfc7770)、[8665](https://www.rfc-editor.org/rfc/rfc8665)、[5185](https://www.rfc-editor.org/rfc/rfc5185)、[5286](https://www.rfc-editor.org/rfc/rfc5286)、[5613](https://www.rfc-editor.org/rfc/rfc5613)、[7490](https://www.rfc-editor.org/rfc/rfc7490)、[8042](https://www.rfc-editor.org/rfc/rfc8042)、[8379](https://www.rfc-editor.org/rfc/rfc8379)、[8405](https://www.rfc-editor.org/rfc/rfc8405)、[9355](https://www.rfc-editor.org/rfc/rfc9355)、[9855](https://www.rfc-editor.org/rfc/rfc9855) | |
| **OSPFv3** | 用于 IPv6 或 IPv4，功能与版本 2 相同，分段路由还可以使用 SRv6；HMAC-SHA 认证 | **基础**：[5340](https://www.rfc-editor.org/rfc/rfc5340)<br>**扩展**：[5187](https://www.rfc-editor.org/rfc/rfc5187)、[7166](https://www.rfc-editor.org/rfc/rfc7166)、[8362](https://www.rfc-editor.org/rfc/rfc8362)、[9513](https://www.rfc-editor.org/rfc/rfc9513)、[5838](https://www.rfc-editor.org/rfc/rfc5838)、[8666](https://www.rfc-editor.org/rfc/rfc8666) | |
| **IS-IS** | IPv4 和 IPv6、两个 level、点到点和广播链路、多拓扑、主机名、路由泄漏、流量工程属性、MPLS 和 SRv6 分段路由、灵活算法、快速重路由（LFA、远端 LFA、TI-LFA）、Iris 自身和邻居的优雅重启、认证、BFD | **基础**：[1195](https://www.rfc-editor.org/rfc/rfc1195)<br>**扩展**：[5308](https://www.rfc-editor.org/rfc/rfc5308)、[5120](https://www.rfc-editor.org/rfc/rfc5120)、[5130](https://www.rfc-editor.org/rfc/rfc5130)、[5301](https://www.rfc-editor.org/rfc/rfc5301)、[5302](https://www.rfc-editor.org/rfc/rfc5302)、[5303](https://www.rfc-editor.org/rfc/rfc5303)、[5304](https://www.rfc-editor.org/rfc/rfc5304)、[5305](https://www.rfc-editor.org/rfc/rfc5305)、[5306](https://www.rfc-editor.org/rfc/rfc5306)、[5309](https://www.rfc-editor.org/rfc/rfc5309)、[5310](https://www.rfc-editor.org/rfc/rfc5310)、[6232](https://www.rfc-editor.org/rfc/rfc6232)、[7775](https://www.rfc-editor.org/rfc/rfc7775)、[7987](https://www.rfc-editor.org/rfc/rfc7987)、[8570](https://www.rfc-editor.org/rfc/rfc8570)、[5286](https://www.rfc-editor.org/rfc/rfc5286)、[7490](https://www.rfc-editor.org/rfc/rfc7490)、[7794](https://www.rfc-editor.org/rfc/rfc7794)、[8405](https://www.rfc-editor.org/rfc/rfc8405)、[8491](https://www.rfc-editor.org/rfc/rfc8491)、[8667](https://www.rfc-editor.org/rfc/rfc8667)、[8706](https://www.rfc-editor.org/rfc/rfc8706)、[9350](https://www.rfc-editor.org/rfc/rfc9350)、[9352](https://www.rfc-editor.org/rfc/rfc9352)、[9479](https://www.rfc-editor.org/rfc/rfc9479)、[9855](https://www.rfc-editor.org/rfc/rfc9855) | 只能在以太网上运行 |
| **RIP** | IPv4 使用版本 2，IPv6 使用 RIPng；明文、MD5 和 HMAC-SHA 认证 | **基础**：[2453](https://www.rfc-editor.org/rfc/rfc2453)、[2080](https://www.rfc-editor.org/rfc/rfc2080)<br>**扩展**：[2082](https://www.rfc-editor.org/rfc/rfc2082)、[4822](https://www.rfc-editor.org/rfc/rfc4822) | 不支持版本 1 |
| **RIFT** | 用于数据中心：自动确定层级、向上使用默认路由、故障后通告具体路由、减少泛洪、按带宽分配流量、认证、BFD | **基础**：[9692](https://www.rfc-editor.org/rfc/rfc9692) | 自身不发布键值信息，不支持移动性 |
| **Babel** | IPv4 和 IPv6 路由、IPv4 使用 IPv6 下一跳、按源地址区分的路由、可行距离、路由请求和序号请求、触发更新、按实测延迟计算开销、认证 | **基础**：[8966](https://www.rfc-editor.org/rfc/rfc8966)<br>**扩展**：[8967](https://www.rfc-editor.org/rfc/rfc8967)、[9079](https://www.rfc-editor.org/rfc/rfc9079)、[9229](https://www.rfc-editor.org/rfc/rfc9229)、[9467](https://www.rfc-editor.org/rfc/rfc9467)、[9616](https://www.rfc-editor.org/rfc/rfc9616) | |
| **BFD** | 异步、查询和回声模式、单跳和多跳、IPv4 和 IPv6，可由 BGP 和 OSPF 按需建立，支持全部认证类型 | **基础**：[5880](https://www.rfc-editor.org/rfc/rfc5880)、[5881](https://www.rfc-editor.org/rfc/rfc5881)<br>**扩展**：[5883](https://www.rfc-editor.org/rfc/rfc5883)、[9747](https://www.rfc-editor.org/rfc/rfc9747) | |
| **VRRP** | 版本 3（IPv4 和 IPv6）、版本 2（IPv4）、虚拟 MAC 地址、抢占、接口状态跟踪 | **基础**：[9568](https://www.rfc-editor.org/rfc/rfc9568)<br>**扩展**：[3768](https://www.rfc-editor.org/rfc/rfc3768) | 不支持认证 |
| **路由器通告** | 向 IPv6 主机通告前缀、路由、DNS 服务器和 NAT64 前缀，也用于 VRRP 的虚拟路由器 | **基础**：[4861](https://www.rfc-editor.org/rfc/rfc4861)<br>**扩展**：[4191](https://www.rfc-editor.org/rfc/rfc4191)、[8106](https://www.rfc-editor.org/rfc/rfc8106)、[8781](https://www.rfc-editor.org/rfc/rfc8781) | |
| **流规则（Flowspec）** | 针对 IPv4 和 IPv6 报文的规则，来自配置和 BGP；经校验后用 nftables 执行：丢弃、限速、标记、记录日志、转给另一台路由器或转入 VRF | **基础**：[8955](https://www.rfc-editor.org/rfc/rfc8955)<br>**扩展**：[8956](https://www.rfc-editor.org/rfc/rfc8956)、[9117](https://www.rfc-editor.org/rfc/rfc9117)、[10085](https://www.rfc-editor.org/rfc/rfc10085)<br>**依赖**：BGP（接收其他路由器的规则时） | |

### 组播与隧道

| 协议 | 已实现 | RFC | 限制 |
| :--- | :--- | :--- | :--- |
| **PIM-SM** | IPv4 和 IPv6 组播、共享树和最短路径树、指定源的组、断言机制，用 IGMP 和 MLD 管理主机 | **基础**：[7761](https://www.rfc-editor.org/rfc/rfc7761)<br>**扩展**：[9776](https://www.rfc-editor.org/rfc/rfc9776)、[9777](https://www.rfc-editor.org/rfc/rfc9777)、[4607](https://www.rfc-editor.org/rfc/rfc4607) | 汇聚点只能手工配置，不支持双向树，不能在 VRF 中运行 |
| **MSDP** | 获知其他汇聚点的组播源、mesh group、TCP MD5 | **基础**：[3618](https://www.rfc-editor.org/rfc/rfc3618)<br>**扩展**：[4611](https://www.rfc-editor.org/rfc/rfc4611)<br>**依赖**：PIM-SM | 仅限 IPv4 |
| **NHRP** | 在多个对端共用的 GRE 隧道中直接互通，可作服务器或客户端，隧道内支持 IPv4 和 IPv6 | **基础**：[2332](https://www.rfc-editor.org/rfc/rfc2332) | 隧道外部仅限 IPv4，不加密 |

### MPLS 与 SRv6

| 协议 | 已实现 | RFC | 限制 |
| :--- | :--- | :--- | :--- |
| **MPLS** | 静态标签、给路由加标签，由 Linux 内核转发 | **基础**：[3031](https://www.rfc-editor.org/rfc/rfc3031)、[3032](https://www.rfc-editor.org/rfc/rfc3032) | 需要自行加载内核模块 |
| **LDP** | IPv4 和 IPv6、Downstream Unsolicited、优雅重启、与 OSPF 同步、远端 LFA 所需的会话、TCP MD5、TTL 安全检查 | **基础**：[5036](https://www.rfc-editor.org/rfc/rfc5036)<br>**扩展**：[7552](https://www.rfc-editor.org/rfc/rfc7552)、[6720](https://www.rfc-editor.org/rfc/rfc6720)、[3478](https://www.rfc-editor.org/rfc/rfc3478)、[5443](https://www.rfc-editor.org/rfc/rfc5443)、[5561](https://www.rfc-editor.org/rfc/rfc5561)、[5918](https://www.rfc-editor.org/rfc/rfc5918)、[5919](https://www.rfc-editor.org/rfc/rfc5919)<br>**依赖**：MPLS，以及任意协议提供的路由 | |
| **SRv6** | 静态段（End、End.X、End.DX4、End.DX6、End.DT4、End.DT6、End.DT46）、经由段的路由、IPv6 的备份路径；由 OSPFv3、IS-IS 和 BGP 通告；压缩段 | **基础**：[8754](https://www.rfc-editor.org/rfc/rfc8754)、[8986](https://www.rfc-editor.org/rfc/rfc8986)<br>**扩展**：[9513](https://www.rfc-editor.org/rfc/rfc9513)、[9252](https://www.rfc-editor.org/rfc/rfc9252)、[9800](https://www.rfc-editor.org/rfc/rfc9800)、[9352](https://www.rfc-editor.org/rfc/rfc9352) | IPv4 没有备份路径 |

### VPN 与流量工程

| 协议 | 已实现 | RFC | 限制 |
| :--- | :--- | :--- | :--- |
| **L3VPN** | 通过 BGP 传递 VRF 的 IPv4 和 IPv6 路由，经由 MPLS、SRv6 或 VXLAN；只发送对方需要的路由；跨 AS 支持 option A、B 和 C | **基础**：[4364](https://www.rfc-editor.org/rfc/rfc4364)<br>**扩展**：[4659](https://www.rfc-editor.org/rfc/rfc4659)、[4684](https://www.rfc-editor.org/rfc/rfc4684)、[9252](https://www.rfc-editor.org/rfc/rfc9252)、[9135](https://www.rfc-editor.org/rfc/rfc9135)、[9136](https://www.rfc-editor.org/rfc/rfc9136)<br>**依赖**：BGP，以及 MPLS、SRv6 或 VXLAN | |
| **EVPN** | 通过 VXLAN 或 MPLS 连接以太网：主机位置、主机迁移、广播报文；一条链路接多台路由器（multihoming）；组播只发往需要的地方（IGMP 和 MLD 代理）；网络之间的路由 | **基础**：[7432](https://www.rfc-editor.org/rfc/rfc7432)<br>**扩展**：[8365](https://www.rfc-editor.org/rfc/rfc8365)、[9135](https://www.rfc-editor.org/rfc/rfc9135)、[9136](https://www.rfc-editor.org/rfc/rfc9136)、[8584](https://www.rfc-editor.org/rfc/rfc8584)、[9251](https://www.rfc-editor.org/rfc/rfc9251)<br>**依赖**：BGP，以及 VXLAN 或 MPLS | 每个网络需要一个 VXLAN 设备 |
| **SR 策略** | 让带颜色的路由走由 MPLS 标签或 SRv6 段组成的路径，来自配置、BGP 或 PCEP 服务器，支持权重、备选路径，以及绑定标签或绑定段 | **基础**：[9256](https://www.rfc-editor.org/rfc/rfc9256)<br>**扩展**：[9830](https://www.rfc-editor.org/rfc/rfc9830)、[9012](https://www.rfc-editor.org/rfc/rfc9012)、[9800](https://www.rfc-editor.org/rfc/rfc9800)<br>**依赖**：MPLS 或 SRv6 | |
| **灵活算法** | 按延迟等度量计算最短路径，或避开某些链路；由 OSPF 和 IS-IS 用于 MPLS 和 SRv6，也有备份路径 | **基础**：[9350](https://www.rfc-editor.org/rfc/rfc9350)<br>**扩展**：[7308](https://www.rfc-editor.org/rfc/rfc7308)、[7471](https://www.rfc-editor.org/rfc/rfc7471)、[9492](https://www.rfc-editor.org/rfc/rfc9492)<br>**依赖**：启用了分段路由的 OSPF 或 IS-IS | |
| **RSVP-TE** | 预留带宽、带优先级的隧道，路径可以自动计算或手工指定；用旁路隧道绕过故障的链路和路由器（快速重路由）；刷新缩减 | **基础**：[2205](https://www.rfc-editor.org/rfc/rfc2205)、[3209](https://www.rfc-editor.org/rfc/rfc3209)、[2210](https://www.rfc-editor.org/rfc/rfc2210)<br>**扩展**：[3630](https://www.rfc-editor.org/rfc/rfc3630)、[5329](https://www.rfc-editor.org/rfc/rfc5329)、[5305](https://www.rfc-editor.org/rfc/rfc5305)、[2961](https://www.rfc-editor.org/rfc/rfc2961)、[4090](https://www.rfc-editor.org/rfc/rfc4090)、[4558](https://www.rfc-editor.org/rfc/rfc4558)、[8370](https://www.rfc-editor.org/rfc/rfc8370)、[8796](https://www.rfc-editor.org/rfc/rfc8796)、[9705](https://www.rfc-editor.org/rfc/rfc9705)<br>**依赖**：MPLS，以及 OSPF 或 IS-IS（自动计算路径时） | 仅限 IPv4，不支持一对一备份 |
| **PCEP** | 向其他服务器查询路径，或为其他路由器计算路径；服务器可以修改和创建隧道及 SR 策略 | **基础**：[5440](https://www.rfc-editor.org/rfc/rfc5440)<br>**扩展**：[8231](https://www.rfc-editor.org/rfc/rfc8231)、[8281](https://www.rfc-editor.org/rfc/rfc8281)、[8408](https://www.rfc-editor.org/rfc/rfc8408)、[8664](https://www.rfc-editor.org/rfc/rfc8664)、[8697](https://www.rfc-editor.org/rfc/rfc8697)、[9603](https://www.rfc-editor.org/rfc/rfc9603)、[9604](https://www.rfc-editor.org/rfc/rfc9604)、[9862](https://www.rfc-editor.org/rfc/rfc9862)<br>**依赖**：作客户端时需要 RSVP-TE 或 SR 策略，作服务器时需要 OSPF 或 IS-IS | SR 路径需要有状态的服务器 |

### 验证与监控

| 协议 | 已实现 | RFC | 限制 |
| :--- | :--- | :--- | :--- |
| **RPKI-to-Router** | 版本 0 到 2、增量更新、BGPsec 路由器公钥、AS 授权的上游（ASPA）、多个验证器、可按来源分表、静态 ROA 和 ASPA、TCP 或 SSH 连接 | **基础**：[6810](https://www.rfc-editor.org/rfc/rfc6810)<br>**扩展**：[8210](https://www.rfc-editor.org/rfc/rfc8210)、[6811](https://www.rfc-editor.org/rfc/rfc6811) | 版本 2 和 ASPA 尚未成为 RFC，按草案实现 |
| **BMP** | 版本 3：每个邻居的最优 BGP 路由、邻居发来的和发给邻居的路由、本地路由表、路由数量统计 | **基础**：[7854](https://www.rfc-editor.org/rfc/rfc7854)<br>**扩展**：[9069](https://www.rfc-editor.org/rfc/rfc9069)、[8671](https://www.rfc-editor.org/rfc/rfc8671)、[9736](https://www.rfc-editor.org/rfc/rfc9736)、[9972](https://www.rfc-editor.org/rfc/rfc9972)<br>**依赖**：BGP | 每个配置块对应一个采集器 |
| **MRT** | 定期导出路由表快照（TABLE_DUMP_V2），也支持同一邻居的多条路径 | **基础**：[6396](https://www.rfc-editor.org/rfc/rfc6396)<br>**扩展**：[8050](https://www.rfc-editor.org/rfc/rfc8050)<br>**依赖**：BGP | 不记录单条更新 |
| **YANG** | 接口、协议、路由、OSPF、BFD 和 Babel 的状态，格式为 JSON 或 XML | **基础**：[8343](https://www.rfc-editor.org/rfc/rfc8343)、[8349](https://www.rfc-editor.org/rfc/rfc8349)<br>**扩展**：[7951](https://www.rfc-editor.org/rfc/rfc7951)、[8344](https://www.rfc-editor.org/rfc/rfc8344)、[9647](https://www.rfc-editor.org/rfc/rfc9647)、[9129](https://www.rfc-editor.org/rfc/rfc9129)、[9314](https://www.rfc-editor.org/rfc/rfc9314) | |
| **NETCONF、RESTCONF** | 读取状态，读取和修改配置；NETCONF 支持候选配置、待确认的提交、校验和锁，由 SSH 服务器启动；RESTCONF 支持 JSON 和 XML，由 Web 服务器转发 | **基础**：[6241](https://www.rfc-editor.org/rfc/rfc6241)、[6242](https://www.rfc-editor.org/rfc/rfc6242)、[8040](https://www.rfc-editor.org/rfc/rfc8040)、[8525](https://www.rfc-editor.org/rfc/rfc8525) | 配置是一整段文本，不是 YANG 树；没有事件通知和按用户的权限控制 |

### BGP 细节

只有 RFC 4271 是基础，其余都是扩展。最后一列是除它以外还依赖的 RFC：“A → B”表示 A 依赖 B，“RPKI”指 RPKI-to-Router 或静态配置的数据。

| 内容 | RFC | 依赖 |
| :--- | :--- | :--- |
| 基本协议、多协议扩展和 IPv6 | **基础**：[4271](https://www.rfc-editor.org/rfc/rfc4271)<br>**扩展**：[4760](https://www.rfc-editor.org/rfc/rfc4760)、[2545](https://www.rfc-editor.org/rfc/rfc2545) | 2545 → [4760](https://www.rfc-editor.org/rfc/rfc4760) |
| 4 字节 AS 号、更换 AS 号、默认不接受 AS_SET、路由器 ID | [6793](https://www.rfc-editor.org/rfc/rfc6793)、[6286](https://www.rfc-editor.org/rfc/rfc6286)、[7705](https://www.rfc-editor.org/rfc/rfc7705)、[9774](https://www.rfc-editor.org/rfc/rfc9774) | |
| 标准、扩展（含 IPv6 和链路带宽）和大型团体属性 | [1997](https://www.rfc-editor.org/rfc/rfc1997)、[4360](https://www.rfc-editor.org/rfc/rfc4360)、[5668](https://www.rfc-editor.org/rfc/rfc5668)、[5701](https://www.rfc-editor.org/rfc/rfc5701)、[8092](https://www.rfc-editor.org/rfc/rfc8092)、[10005](https://www.rfc-editor.org/rfc/rfc10005) | 5668、5701、10005 → [4360](https://www.rfc-editor.org/rfc/rfc4360) |
| 路由反射、联盟 | [4456](https://www.rfc-editor.org/rfc/rfc4456)、[5065](https://www.rfc-editor.org/rfc/rfc5065) | |
| 路由刷新及其增强版 | [2918](https://www.rfc-editor.org/rfc/rfc2918)、[7313](https://www.rfc-editor.org/rfc/rfc7313) | 7313 → [2918](https://www.rfc-editor.org/rfc/rfc2918) |
| 每条前缀多条路径（ADD-PATH） | [7911](https://www.rfc-editor.org/rfc/rfc7911) | |
| IPv4 路由使用 IPv6 下一跳 | [8950](https://www.rfc-editor.org/rfc/rfc8950) | 8950 → [4760](https://www.rfc-editor.org/rfc/rfc4760) |
| 基于前缀的出方向路由过滤（ORF） | [5291](https://www.rfc-editor.org/rfc/rfc5291)、[5292](https://www.rfc-editor.org/rfc/rfc5292) | 5292 → [5291](https://www.rfc-editor.org/rfc/rfc5291)<br>5291 → [2918](https://www.rfc-editor.org/rfc/rfc2918) |
| Iris 自身和邻居的优雅重启，也用于收到 NOTIFICATION 之后 | [4724](https://www.rfc-editor.org/rfc/rfc4724)、[8538](https://www.rfc-editor.org/rfc/rfc8538) | 8538 → [4724](https://www.rfc-editor.org/rfc/rfc4724) |
| 优雅关闭、关闭原因通告、Cease 代码 | [8326](https://www.rfc-editor.org/rfc/rfc8326)、[9003](https://www.rfc-editor.org/rfc/rfc9003)、[4486](https://www.rfc-editor.org/rfc/rfc4486)、[9384](https://www.rfc-editor.org/rfc/rfc9384) | 8326 → [1997](https://www.rfc-editor.org/rfc/rfc1997)<br>9003 → [4486](https://www.rfc-editor.org/rfc/rfc4486)<br>9384 → BFD |
| 对错误更新的容错处理、细分的错误码、发不出数据时断开会话 | [7606](https://www.rfc-editor.org/rfc/rfc7606)、[6608](https://www.rfc-editor.org/rfc/rfc6608)、[9687](https://www.rfc-editor.org/rfc/rfc9687) | |
| 防止路由泄漏：角色与 OTC，eBGP 必须有明确策略 | [9234](https://www.rfc-editor.org/rfc/rfc9234)、[8212](https://www.rfc-editor.org/rfc/rfc8212) | |
| 源验证，结果可传给 iBGP；AS 0 | [6811](https://www.rfc-editor.org/rfc/rfc6811)、[8097](https://www.rfc-editor.org/rfc/rfc8097)、[7607](https://www.rfc-editor.org/rfc/rfc7607)、[9324](https://www.rfc-editor.org/rfc/rfc9324) | 6811 → RPKI<br>8097、9324 → [6811](https://www.rfc-editor.org/rfc/rfc6811) |
| 按请求丢弃流量（黑洞） | [7999](https://www.rfc-editor.org/rfc/rfc7999) | 7999 → [1997](https://www.rfc-editor.org/rfc/rfc1997) |
| 路由抖动抑制 | [2439](https://www.rfc-editor.org/rfc/rfc2439)、[7196](https://www.rfc-editor.org/rfc/rfc7196) | 7196 → [2439](https://www.rfc-editor.org/rfc/rfc2439) |
| TTL 安全（GTSM）、TCP MD5 签名、TCP-AO | [5082](https://www.rfc-editor.org/rfc/rfc5082)、[2385](https://www.rfc-editor.org/rfc/rfc2385)、[5925](https://www.rfc-editor.org/rfc/rfc5925)、[5926](https://www.rfc-editor.org/rfc/rfc5926) | 5926 → [5925](https://www.rfc-editor.org/rfc/rfc5925) |
| 带 MPLS 标签的路由，也可以全网使用同一标签（分段路由） | [8277](https://www.rfc-editor.org/rfc/rfc8277)、[8669](https://www.rfc-editor.org/rfc/rfc8669) | 8277 → [4760](https://www.rfc-editor.org/rfc/rfc4760)<br>8669 → [8277](https://www.rfc-editor.org/rfc/rfc8277) |
| 向控制器提供拓扑（BGP-LS），包括分段路由 | [9552](https://www.rfc-editor.org/rfc/rfc9552)、[9085](https://www.rfc-editor.org/rfc/rfc9085)、[9514](https://www.rfc-editor.org/rfc/rfc9514) | 9552 → [4760](https://www.rfc-editor.org/rfc/rfc4760)<br>9085、9514 → [9552](https://www.rfc-editor.org/rfc/rfc9552) |
| IPv4 和 IPv6 的 VPN 路由，只发送对方需要的 | [4364](https://www.rfc-editor.org/rfc/rfc4364)、[4659](https://www.rfc-editor.org/rfc/rfc4659)、[4684](https://www.rfc-editor.org/rfc/rfc4684) | 4364 → [4760](https://www.rfc-editor.org/rfc/rfc4760)、[4360](https://www.rfc-editor.org/rfc/rfc4360)、[8277](https://www.rfc-editor.org/rfc/rfc8277)<br>4659、4684 → [4364](https://www.rfc-editor.org/rfc/rfc4364) |
| EVPN | [7432](https://www.rfc-editor.org/rfc/rfc7432)、[8365](https://www.rfc-editor.org/rfc/rfc8365)、[8584](https://www.rfc-editor.org/rfc/rfc8584)、[9135](https://www.rfc-editor.org/rfc/rfc9135)、[9136](https://www.rfc-editor.org/rfc/rfc9136)、[9251](https://www.rfc-editor.org/rfc/rfc9251) | 7432 → [4760](https://www.rfc-editor.org/rfc/rfc4760)、[4360](https://www.rfc-editor.org/rfc/rfc4360)<br>8365、8584、9135、9136、9251 → [7432](https://www.rfc-editor.org/rfc/rfc7432) |
| SR 策略，以及按颜色选择策略的路由 | [9830](https://www.rfc-editor.org/rfc/rfc9830)、[9012](https://www.rfc-editor.org/rfc/rfc9012) | 9830 → [4760](https://www.rfc-editor.org/rfc/rfc4760)、[9256](https://www.rfc-editor.org/rfc/rfc9256)、[9012](https://www.rfc-editor.org/rfc/rfc9012) |
| 检查路径是否符合各 AS 授权的上游（ASPA） | 草案 | ASPA → RPKI |
| 带签名的路径（BGPsec） | [8205](https://www.rfc-editor.org/rfc/rfc8205)、[8208](https://www.rfc-editor.org/rfc/rfc8208) | 8205 → [4760](https://www.rfc-editor.org/rfc/rfc4760)、[6793](https://www.rfc-editor.org/rfc/rfc6793)<br>8208 → [8205](https://www.rfc-editor.org/rfc/rfc8205) |
| 经由 SRv6 的 IPv4 和 IPv6 路由 | [9252](https://www.rfc-editor.org/rfc/rfc9252) | 9252 → [8986](https://www.rfc-editor.org/rfc/rfc8986)、[8669](https://www.rfc-editor.org/rfc/rfc8669) |
| 流规则及其校验 | [8955](https://www.rfc-editor.org/rfc/rfc8955)、[8956](https://www.rfc-editor.org/rfc/rfc8956)、[9117](https://www.rfc-editor.org/rfc/rfc9117) | 8955 → [4760](https://www.rfc-editor.org/rfc/rfc4760)、[4360](https://www.rfc-editor.org/rfc/rfc4360)<br>8956、9117 → [8955](https://www.rfc-editor.org/rfc/rfc8955) |
| Iris 自身和邻居的长时间优雅重启 | [9494](https://www.rfc-editor.org/rfc/rfc9494) | 9494 → [4724](https://www.rfc-editor.org/rfc/rfc4724) |
| 突破原有长度限制的消息和 OPEN 参数 | [8654](https://www.rfc-editor.org/rfc/rfc8654)、[9072](https://www.rfc-editor.org/rfc/rfc9072) | |
| 累计 IGP 度量（AIGP）、条件相同时保留较早的路由 | [7311](https://www.rfc-editor.org/rfc/rfc7311)、[5004](https://www.rfc-editor.org/rfc/rfc5004) | |

### RFC 之间的依赖

除本协议的基础 RFC 以外的依赖，“A → B”表示 A 依赖 B。BGP 的见上表。

| 协议 | 依赖 |
| :--- | :--- |
| **OSPFv2、OSPFv3** | 3623、3630、7684、7770 → [5250](https://www.rfc-editor.org/rfc/rfc5250)<br>5187 → [3623](https://www.rfc-editor.org/rfc/rfc3623)<br>7474 → [5709](https://www.rfc-editor.org/rfc/rfc5709)<br>8379 → [7684](https://www.rfc-editor.org/rfc/rfc7684)<br>8665 → [7684](https://www.rfc-editor.org/rfc/rfc7684)、[7770](https://www.rfc-editor.org/rfc/rfc7770)<br>8666 → [8362](https://www.rfc-editor.org/rfc/rfc8362)、[7770](https://www.rfc-editor.org/rfc/rfc7770)<br>9513 → [8362](https://www.rfc-editor.org/rfc/rfc8362)、[7770](https://www.rfc-editor.org/rfc/rfc7770)、[8986](https://www.rfc-editor.org/rfc/rfc8986)<br>5329、7471 → [3630](https://www.rfc-editor.org/rfc/rfc3630)<br>7490 → [5286](https://www.rfc-editor.org/rfc/rfc5286)、[5036](https://www.rfc-editor.org/rfc/rfc5036)<br>9855 → [8665](https://www.rfc-editor.org/rfc/rfc8665) 或 [8666](https://www.rfc-editor.org/rfc/rfc8666) 或 [9513](https://www.rfc-editor.org/rfc/rfc9513) |
| **IS-IS** | 8570、9479 → [5305](https://www.rfc-editor.org/rfc/rfc5305)<br>5310 → [5304](https://www.rfc-editor.org/rfc/rfc5304)<br>8706 → [5306](https://www.rfc-editor.org/rfc/rfc5306)<br>8667 → [5305](https://www.rfc-editor.org/rfc/rfc5305)、[7794](https://www.rfc-editor.org/rfc/rfc7794)<br>9352 → [5305](https://www.rfc-editor.org/rfc/rfc5305)、[8986](https://www.rfc-editor.org/rfc/rfc8986)<br>7490 → [5286](https://www.rfc-editor.org/rfc/rfc5286)、[5036](https://www.rfc-editor.org/rfc/rfc5036)<br>9855 → [8667](https://www.rfc-editor.org/rfc/rfc8667) 或 [9352](https://www.rfc-editor.org/rfc/rfc9352) |
| **灵活算法** | 9350 → [8665](https://www.rfc-editor.org/rfc/rfc8665) 或 [8666](https://www.rfc-editor.org/rfc/rfc8666) 或 [8667](https://www.rfc-editor.org/rfc/rfc8667) 或 [9352](https://www.rfc-editor.org/rfc/rfc9352) 或 [9513](https://www.rfc-editor.org/rfc/rfc9513) |
| **LDP** | 5918 → [5561](https://www.rfc-editor.org/rfc/rfc5561)<br>5919 → [5918](https://www.rfc-editor.org/rfc/rfc5918)<br>5443 → [2328](https://www.rfc-editor.org/rfc/rfc2328) 或 [5340](https://www.rfc-editor.org/rfc/rfc5340) |
| **RSVP-TE** | 8370 → [2961](https://www.rfc-editor.org/rfc/rfc2961)<br>8796 → [4090](https://www.rfc-editor.org/rfc/rfc4090)、[2961](https://www.rfc-editor.org/rfc/rfc2961)<br>9705 → [4090](https://www.rfc-editor.org/rfc/rfc4090)、[8370](https://www.rfc-editor.org/rfc/rfc8370) |
| **PCEP** | 8281、9604 → [8231](https://www.rfc-editor.org/rfc/rfc8231)<br>8664 → [8408](https://www.rfc-editor.org/rfc/rfc8408)<br>9603 → [8664](https://www.rfc-editor.org/rfc/rfc8664)<br>9862 → [8664](https://www.rfc-editor.org/rfc/rfc8664)、[8697](https://www.rfc-editor.org/rfc/rfc8697) |
| **Babel** | 9467 → [8967](https://www.rfc-editor.org/rfc/rfc8967) |
| **MRT** | 8050 → [7911](https://www.rfc-editor.org/rfc/rfc7911) |

<!-- #endregion rfcs -->

## 其他功能

| 配置块 | 作用 |
| :--- | :--- |
| `kernel` | 把路由写入 Linux 路由表，也可以从中学习路由；支持 ECMP 和首选源地址 |
| `static` | 静态路由，可以有多个下一跳、MPLS 标签或 SRv6 段，也可以是 `blackhole`、`unreachable`、`prohibit` |
| `direct` | 为系统接口所在的子网生成路由 |
| `pipe` | 在两张表之间传递路由，两个方向都可以过滤 |
| `aggregate` | 存在更具体的路由时，生成汇总路由 |
| `vrf` 选项 | 让 BGP、OSPF、IS-IS、RIP、RIFT、Babel 和 BFD 在 Linux 的 VRF 中运行，多个 VRF 可以使用相同的地址 |

## 依赖

Iris 使用 Rust 2024 edition。下表是全部直接依赖；最后一列是最近一次测试使用的版本，当时的 Rust 版本是 1.101.0。

| Crate | 用途 | 版本要求 | 测试版本 |
| :--- | :--- | :--- | :--- |
| `tokio` | 异步 I/O、定时器、任务 | 1 | 1.54.2 |
| `tokio-util` | 取消任务 | 0.7 | 0.7.20 |
| `futures` | Netlink 消息流 | 0.3 | 0.3.34 |
| `async-trait` | trait 中的异步方法 | 0.1 | 0.1.92 |
| `socket2` | 原始套接字和套接字选项 | 0.6 | 0.6.7 |
| `ipnet` | IP 前缀 | 2 | 2.12.3 |
| `rtnetlink` | 内核的路由、地址和接口 | 0.24 | 0.24.0 |
| `netlink-packet-core` | Netlink 消息 | 0.9 | 0.9.0 |
| `netlink-packet-route` | 与路由有关的 Netlink 消息 | 0.34 | 0.34.0 |
| `netlink-sys` | Netlink 套接字 | 0.9 | 0.9.0 |
| `hmac` | 报文认证 | 0.13 | 0.13.0 |
| `sha1` | 报文认证 | 0.11 | 0.11.0 |
| `sha2` | 报文认证 | 0.11 | 0.11.3 |
| `md-5` | 报文认证 | 0.11 | 0.11.0 |
| `blake2` | Babel 报文认证 | 0.11 | 0.11.0 |
| `p256` | BGPsec 签名 | 0.14 | 0.14.0 |
| `getrandom` | 认证所需的随机数 | 0.4 | 0.4.4 |
| `serde` | 序列化 | 1 | 1.0.230 |
| `serde_json` | `irisctl` 与 `irisd` 之间的消息、YANG 数据 | 1 | 1.0.157 |
| `quick-xml` | XML 的读取 | 0.43 | 0.43.0 |
| `hyper` | RESTCONF 所用的 HTTP | 1 | 1.13.1 |
| `hyper-util` | 连接 `hyper` 与 `tokio` | 0.1 | 0.1.22 |
| `http-body-util` | HTTP 消息正文 | 0.1 | 0.1.5 |
| `clap` | 命令行选项 | 4 | 4.6.10 |
| `tracing` | 日志消息 | 0.1 | 0.1.45 |
| `tracing-subscriber` | 日志输出 | 0.3 | 0.3.24 |
| `thiserror` | 错误类型 | 2 | 2.0.21 |
| `anyhow` | 错误报告 | 1 | 1.0.105 |

CI 不允许依赖树中出现 `ring`、`aws-lc`、`openssl`、`boring`、`mbedtls`、`cc` 和 `cmake`。

## 路线图

原先计划的功能都已完成，目前的限制见上面各表的最后一列。ASPA 和 RPKI-to-Router 版本 2 成为 RFC 之前如有变化，会随之调整。

## 项目结构

| 路径 | 内容 |
| :--- | :--- |
| `crates/irisd`、`crates/irisctl` | 守护进程和控制客户端 |
| `crates/core` | 协议的生命周期和共用部分 |
| `crates/rib` | 路由表、最优路径选择、下一跳解析 |
| `crates/filter` | 过滤语言 |
| `crates/config` | 配置格式 |
| `crates/sys` | 访问 Linux 内核 |
| `crates/rpc` | `irisctl` 与 `irisd` 之间的消息 |
| `crates/mgmt` | NETCONF 和 RESTCONF |
| `crates/auth` | 报文认证和 BGPsec 密钥 |
| `crates/types` | 所有 crate 共用的类型 |
| `docs` | 使用手册，有英文和中文（`docs/zh`） |
| `docs/yang` | 标准 YANG 模块未涵盖内容的补充模块 |
| `proto/*` | 每个协议一个 crate，例如 `proto/bgp` 中的 `iris-bgp` |

## 开发

```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p irisd --no-default-features --features ospf -- -D warnings   # 只保留一个协议
cargo test --workspace
```

测试不需要 root 权限，也不需要网络。

编辑手册时可以在本地预览，需要 Node.js 20 或更高版本：

```bash
cd docs && npm ci && npm run dev
```

## 许可证

GPL-3.0-only，见 [LICENSE](LICENSE)。
