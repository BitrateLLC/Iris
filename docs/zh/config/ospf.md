# OSPF

```iris
ospf core {
    version 2;                           # 2 用于 IPv4（默认），3 用于 IPv6 或 IPv4
    stub-router;                         # 不为其他路由器转发流量（RFC 6987）
    fast-reroute;                        # 为每条路由预先准备备份路径，见下文
    spf-delay { initial 50ms; short 200ms; long 5s; learn 500ms; hold-down 10s; }   # RFC 8405，均为默认值
    area 0 {
        interface eth0 {
            network-type broadcast;      # 也可写 ptp、nbma、ptmp；默认由接口类型决定
            cost 10;
            hello-interval 10;
            dead-interval 40;            # 默认为 hello 的四倍
            priority 1;                  # 用于选举指定路由器；0 表示不参选
            authentication hmac-sha256 key 1 "secret";   # 见下文
            bfd;                         # `bfd { strict; }` 会等待它，见下文
            graceful-shutdown;           # 把流量从这条链路上移走，见下文
            ldp-sync;                    # 在收到 LDP 标签之前避开这条链路（RFC 5443）；两端都要设置，
                                         # LDP 在这里不检查 TTL
        }
        interface "wg*" { instance 1; }  # 名称以此开头的所有接口；`instance` 仅 version 3 可用
        interface lo { passive; }        # 通告它的网络，但不在上面建立邻居
        network 10.1.0.0/24 cost 5;      # 额外通告的网络
    }
    area 1 {
        nssa;                            # 也可写 `stub-area`
        default-cost 25;                 # 通告给该区域的默认路由的度量，见下文
        no-summary;                      # 不向该区域通告其他网络
        range 10.2.0.0/16 cost 20;       # 对其他区域合并成一条通告；也可写 `hide`
        interface eth1;
    }
}

table main4 ipv4 {
    receive from core all;
    send to core static;                 # version 3 用 IPv6 表；这些路由成为外部路由
}
```

## 接口

接口使用第一条匹配其名称的 `interface`。接口可以在 Iris 运行期间出现或消失。OSPF 需要接口能传组播：WireGuard 的 AllowedIPs 里要有 `224.0.0.5/32`（version 2）或 `ff02::5/128`（version 3），version 3 还需要链路本地地址。

不能传组播的网络要改用下面两种类型之一，并写出邻居的地址（version 3 写链路本地地址）：

- `network-type nbma;` 与 `broadcast` 一样会选举指定路由器，所有路由器之间必须互相可达。要列出所有可能成为指定路由器的邻居；列出之后，Iris 会忽略其他路由器。
- `network-type ptmp;` 把每个邻居当作一条单独的链路，因此邻居之间不必全部互通。没有 `neighbor` 行时使用组播。

```iris
interface wg0 { network-type ptmp; neighbor 10.0.0.2; neighbor 10.0.0.3; }
```

一条链路还可以为另一个区域再建立一个邻接（RFC 5185），让该区域内部的流量也能走这条链路。除了第一个区域里普通的 `interface eth0` 之外，两端都要在第二个区域里写 `interface eth0 { multi-area; }`。链路上只能有一个邻居。

## 区域

一个实例的接口分属多个区域且其中包含区域 0 时，它就是边界路由器，会把其他区域的网络告诉每个区域。每个区域都必须与区域 0 相连，或者通过虚链路连到区域 0（见下文）。同一区域内所有路由器的区域类型必须一致：

- `stub-area` 里没有外部路由，由边界路由器通告一条默认路由代替，度量为 `default-cost`（默认 1）。
- `nssa`（RFC 3101）可以有自己的外部路由，由其中一台边界路由器（router ID 最大的那台）传给其他区域；写上 `always-translate` 则本机无论如何都会传。只有写了 `default-cost` 或 `no-summary` 才有默认路由。

没有接入区域 0 的边界路由器，可以借道一个普通区域，连到该区域内的另一台边界路由器。双方都要在这个区域里写 `virtual-link` 和对方的 router ID：

```iris
area 1 {
    interface eth0;
    virtual-link 10.0.0.2 { hello-interval 10; dead-interval 40; authentication hmac-sha256 key 1 "secret"; }
}
area 2 { interface eth1; }
```

router ID 后面的配置块可以省略，其中的 `authentication` 要与区域 0 一致。该区域内有了到对方的路由后，虚链路会自动建立，度量就是这条路由的度量。在 version 3 中，双方都要在这个区域的某个接口上有全局 IPv6 地址。

## 认证

| 类型 | 密码 |
| :--- | :--- |
| `simple "…"` | 最长 8 字节，明文发送 |
| `md5 key N "…"` | 最长 16 字节 |
| `hmac-sha1`、`hmac-sha256`、`hmac-sha384` 或 `hmac-sha512`，后接 `key N "…"`（RFC 5709） | 最长 255 字节 |

双方的类型、密钥编号和密码都必须一致，验证不通过的报文会被丢弃。

Version 3 只能用 HMAC 类型（RFC 7166）。version 2 可以在 HMAC 密码后面加上 `extended-sequence`（RFC 7474），还能防止有人在重启后重放旧报文，条件是邻居支持该功能，并且本机时钟在两次启动之间不会倒退；version 3 始终是这种方式。

## 不重启即可修改的选项

**不重启即可修改的选项**：修改 `cost`、`graceful-shutdown`、`stub-router` 和 `spf-delay` 时邻接保持不变；修改 `ospf` 块的其他选项会让它重启。

- `graceful-shutdown;` 以最大开销通告这条链路，并请对端也这样做（RFC 8379），于是在你关闭链路之前流量就已经移走。不支持该功能的路由器只能看到本机这一侧的开销。
- `bfd { strict; }` 在 BFD 正常之后才建立邻接（RFC 9355），前提是邻居也开启了该功能；对其他邻居则等同于普通的 `bfd;`。
- `spf-delay` 决定计算路由前等待多久：第一次变化后等 `initial`，后面接着有变化时等 `short`，变化持续超过 `learn` 后等 `long`；`hold-down` 时间内没有变化就重新开始。同一网络的所有路由器应使用相同的值。

## 快速重路由

**快速重路由**：写上 `fast-reroute;` 后，Iris 会在故障发生之前就为每条路由算好第二条路径，一旦失去邻居立即切换（配合 `bfd` 可以更快发现故障）。它只影响经过本机的路由，因此每台需要该功能的路由器都要写。能用哪种备份路径取决于标签：

- 有 `segment-routing` 时，用标签让报文沿故障后的新路径走（TI-LFA，RFC 9855），几乎能应对任何单点故障。
- 有 LDP 时，可以把报文送到更远处、有安全路径的路由器（远端 LFA，RFC 7490）。所有路由器的 `ldp` 块里都要写 `targeted;`，才会接受为此建立的会话。
- 两者都没有时，只有自身就有安全路径的邻居才能充当备份（LFA，RFC 5286）。

`irisctl show protocols` 会显示有多少条路由具备备份路径。有多个下一跳的路由直接使用剩下的下一跳。version 3 配合 SRv6 段时，IPv6 报文走的备份路径与使用标签时相同；为此各路由器需要有 `end` 段（最好带 `psp`），并为各条链路配置 `end-x` 段。灵活算法有各自的备份路径。存在虚链路时，骨干区域没有备份路径。其他路由器重新计算路由期间仍可能出现短暂环路（未实现 RFC 8333）。

## 邻居重启

邻居通告自己要优雅重启（RFC 3623、RFC 5187）时，Iris 会保留它的路由，直到它回来，最多 30 分钟；期间网络拓扑一旦变化就不再等待。Iris 自身的重启见[重启 Iris](../guide/operation#重启-iris)。

## 用 version 3 承载 IPv4

**用 version 3 承载 IPv4**（RFC 5838）：把 IPv6 表换成 IPv4 表即可。邻居也要支持该功能，邻居之间仍通过 IPv6 链路本地地址互相发现。这时 `instance` 默认为 64，最大 95。虚链路和 SRv6 不能与它一起使用。

## 另见

- [MPLS](./mpls)：分段路由，以及与 LDP 配合
- [流量工程](./traffic-engineering)：链路属性和灵活算法
- [SRv6](./srv6)：通告段
