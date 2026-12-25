# 配置格式参考

[English](./config.md) | **简体中文**

Iris 只读取一种格式，默认路径是 `/etc/iris/iris.conf`。用 `irisd -p -c <文件>` 检查配置。

- 语句以 `;` 或 `{ ... }` 块结尾。注释可以写成 `# ...`、`// ...` 或 `/* ... */`。
- 未知选项、重复选项和无效的值都会报错，并给出 `文件:行号`。
- 开关写成 `bfd;` 或 `bfd on;`，用 `bfd off;` 关闭。
- 时间默认以秒为单位，也可以带单位：`90`、`90s`、`5m`、`1h`。BFD 的时间必须带单位，例如 `300ms`。
- 每个协议都写成 `<类型> <名称> { ... }`，名称不能重复。所有协议都可以加 `disabled;`。

## 全局设置、函数和过滤器

```
router-id 10.0.0.1;                      # 必填
control-socket "/run/iris/iris.ctl";     # 默认值
table cust4 ipv4;                        # master4 和 master6 始终存在
define MY_AS = 65001;                    # 用 $MY_AS 引用；可以是任意过滤器表达式
include "peers/*.conf";                  # 相对于本文件；文件名里可用 * 和 ?

function is_private() -> bool { return net ~ [ 10.0.0.0/8+ ]; }
filter upstream-in {
    if is_private() then reject;
    bgp_local_pref = 150;
    accept;                              # 没有得到结论的路由会被拒绝
}
```

过滤器沿用 Iris 原有的类 BIRD 语言。

扩展团体属性写作 `(rt, 65001, 100)`、`(ro, 65001, 100)`，或者带 IPv6 地址的 `(rt, 2001:db8::1, 100)`。`(link_bandwidth, 65001, 125000000)` 表示带宽，单位是字节每秒（RFC 10005），不会传出本 AS；`link_bandwidth_transitive` 则会。一组 ECMP 路由都带有带宽时，流量按带宽分配。在比较和 `delete` 中可以用 `*` 表示任意值，例如 `(rt, *, *)`。`(color, 0, 100)` 用来选择 SR 策略，见“流量工程”。

在过滤器中，`source` 的取值有 `RTS_STATIC`、`RTS_DIRECT`、`RTS_KERNEL`、`RTS_BGP`、`RTS_OSPF`、`RTS_BABEL`、`RTS_RIP`、`RTS_ISIS`、`RTS_RIFT`、`RTS_RSVP`、`RTS_NHRP`、`RTS_PIPE` 和 `RTS_AGGREGATED`。

## 地址族

与路由表交换路由的协议都有一个 `ipv4` 或 `ipv6` 块，只写 `ipv4;` 表示全部用默认值。`bgp`、`babel`、`ldp`、`l3vpn`、`isis` 和 `rift` 可以同时写两个，其他协议每个地址族单独写一个。

```
ipv4 {
    table cust4;                         # 默认 master4 / master6
    preference 120;
    import all;                          # 默认值（eBGP 除外）
    export none;                         # 默认值（eBGP 除外）
    # 其他写法：
    #   filter upstream-in;              具名过滤器
    #   filter { if net.len > 24 then reject; accept; }
    #   where net ~ [ 10.0.0.0/8+ ];     只接受符合条件的
    #   static direct;                   按来源：static direct kernel bgp ospf pipe babel aggregate
    #                                    rip isis rift rsvp nhrp
}
```

`static` 和 `direct` 只有 `import`。

## BGP

```
bgp upstream {
    local 192.0.2.1 as $MY_AS;           # 地址可省略
    neighbor 192.0.2.2 as 65002;         # 也可写 192.0.2.2 port 1790 as 65002，或 range 192.0.2.0/24 [as 65002]
    listen 0.0.0.0 port 179;             # 默认值
    passive;                             # 不主动连接
    hold-time 90;
    multihop 2;
    ttl-security;
    password "secret";                   # TCP MD5 签名（RFC 2385），最长 80 字节
    # tcp-ao hmac-sha256 key 1 "secret";  也可以改用这种（RFC 5925），见下文
    role customer;                       # provider、customer、peer、rs-server、rs-client（RFC 9234）
    bfd { min-tx 300ms; min-rx 300ms; multiplier 3; }   # 只写 `bfd;` 时为 100 毫秒和 3 次；OSPF 同样适用
    rpki-reload;
    damping {                            # 路由抖动抑制；只写 `damping;` 就使用下面这些默认值
        suppress 6000;                   # 惩罚值达到多少就抑制
        reuse 750;                       # 惩罚值降到多少就恢复使用
        half-life 15m;                   # 惩罚值减半所需的时间
        max-suppress-time 1h;
        # monitor-only;                  # 只报告哪些路由会被抑制，不真的抑制
    }
    # link-state;                        # 交换网络拓扑（BGP-LS），见“向其他程序提供拓扑”
    # srv6;                              # 把报文发往邻居通告的段，见“SRv6”
    # flowspec;                          # 交换针对报文的规则，见“流规则”
    # vpn;                               # 交换 VPN 路由，见“VPN”
    # evpn;                              # 同上，用于以太网
    # segment-routing { global-block 16000-23999; prefix-sid 10.0.0.1/32 index 1; }   # 见“MPLS”
    # sr-policy;                         # 交换 SR 策略，见“流量工程”
    # bgpsec;                            # 交换带签名的路径，见“RPKI、MRT 和 BMP”
    rs-client;
    rr-client;
    rr-cluster-id 10.0.0.1;
    enforce-first-as;
    allow-local-as 1;
    extended-next-hop;
    graceful-restart aware;              # on（默认）、off 或 aware：只协助邻居重启
    graceful-restart-time 120;
    graceful-notification;               # 收发大多数 NOTIFICATION 后也保留路由（RFC 8538）
    graceful-shutdown;                   # 给导出的路由打标
    honor-graceful-shutdown;             # 收到打标的路由时把 LOCAL_PREF 设为 0
    honor-blackhole;                     # 丢弃发往带 BLACKHOLE 标记的路由的流量（RFC 7999）
    # send-validation-state;             # 仅限 iBGP：把 RPKI 验证状态告诉邻居（RFC 8097）
    # long-lived-graceful-restart;       # 邻居失联后保留它的路由，作为最后的选择（RFC 9494）
    # long-lived-stale-time 1h;          # 请邻居保留多久
    extended-messages;                   # 单条消息最长 65535 字节（RFC 8654）
    prefer-older;                        # eBGP 路由条件相同时保留较早的那条（RFC 5004）
    # allow-as-sets;                     # 接收和发送含 AS_SET 的路径（RFC 9774）
    # previous-as 65009;                 # 邻居拒绝本地 AS 号时改用这个（RFC 7705）
    # send-hold-time 8m;                 # 这么久发不出数据就断开会话（RFC 9687）；0 表示不断开
    # label "type=transit";              # 告诉 BMP 采集器的邻居标签；可以写多条
    # confederation 65000;               # 对外显示的联盟 AS 号，代替本地 AS 号（RFC 5065）
    # confederation-member;              # 邻居属于同一个联盟
    # aigp originate;                    # on、off 或 originate（RFC 7311）

    ipv4 {
        import filter upstream-in;       # eBGP 必须写明 import 和 export
        export static;
        receive-limit 5000 action disable;  # 路由过多时怎么办，见下文
        import-limit 1000 action warn;
        export-limit 100;
        keep-filtered;
        next-hop-self;                   # on、off、ebgp 或 ibgp；后两种只针对从这类邻居学到的路由
        next-hop-keep;                   # 同上
        igp-table master4;               # 通过这张表解析下一跳，见下文
        add-paths both;                  # rx, tx, both, off
        # labeled;                       # 带 MPLS 标签的路由（RFC 8277），见“MPLS”
        # srv6-sid fc00:1::46;           # 随路由通告这个段，见“SRv6”
        orf-receive;                     # 允许邻居决定向它发送哪些路由（RFC 5291）
        orf-send 10.0.0.0/8 max 24;      # 请邻居只发这些前缀；可以写多条
    }
    ipv6 {
        next-hop-address 2001:db8::1;    # 只能用在写在后面的那个地址族
        import all;
        export none;
    }
}

# 多个会话共用的选项；会话自己写的优先。
template bgp ibgp {
    local as $MY_AS;
    ipv4 { next-hop-self; import all; export all; }
}
bgp rr1 from ibgp { neighbor 10.0.0.2 as $MY_AS; }
```

`local` 地址和邻居地址必须属于同一地址族。

使用 `range` 时，Iris 等待该前缀内的邻居连接，数量不限。每个邻居都有自己的会话，沿用该配置块的选项和过滤器，在 `irisctl show protocols` 中显示为 `<名称>/<地址>`；连接断开几秒后，会话自动消失。用 `external` 代替 AS（例如 `neighbor 192.0.2.2 external;`）时，接受除本机 AS 以外的任何 AS。`range` 不写 `as` 时会接受任何 AS，因此同样必须写明 `import` 和 `export`。多个配置块可以监听同一个地址和端口：邻居优先归入写明其地址的配置块，否则归入匹配前缀最长的 `range`。

有三种限制可以防止路由过多，每种都可以用 `action` 指定处理方式：

- `receive-limit` 统计邻居发来的路由，在导入过滤器之前计数；`import-limit` 统计过滤器接受的路由；`export-limit` 统计发给邻居的路由。
- `block`（默认）丢弃超出限制的路由，`warn` 只记录日志。
- `restart` 断开会话，60 秒后重试，之后的间隔逐次延长，最长 5 分钟；`disable` 断开会话，直到执行 `irisctl restart <名称>`。这两种只能用于 BGP；其他协议只有 `import-limit`。

从 iBGP 邻居和 `multihop` 邻居学到的路由，下一跳通常不在直连子网内。Iris 会在该地址族的路由表中查找下一跳；设置了 `igp-table` 时则在那张表中查找。找不到去往下一跳的路由时，相应的路由不会被使用。

邻居使用链路本地地址时，要在 `%` 后面写上接口名，例如 `neighbor fe80::1%wg0 as 65002;`。它通告的链路本地下一跳也会走这个接口。不同接口上的邻居可以使用相同的链路本地地址。不写接口时，Iris 无法主动连接，只能等对方连过来。

开启 `extended-next-hop` 后，IPv4 路由可以使用 IPv6 下一跳。如果 `ipv4` 设置了 `igp-table`，这类下一跳会依次使用 `ipv6` 块的 `igp-table`、`ipv6` 块的路由表，最后是 `master6`。

`damping`（RFC 2439，默认阈值按 RFC 7196）只能用于 eBGP，默认关闭。路由每被撤销一次，惩罚值加 1000；属性每变化一次，加 500；重新通告和会话断开都不加。惩罚值每过一个 `half-life` 减半。被抑制的路由不参与选路，也不会再通告出去；最后一次抖动后最多过 `max-suppress-time` 就会自动恢复。`irisctl show damping` 列出最近抖动过的路由，`irisctl restart <名称>` 清空该会话的抖动记录。开启 `monitor-only` 后只累计惩罚值，不抑制任何路由，会话状态里显示的是 `would damp:N` 而不是 `damped:N`。用 `irisctl configure` 开关 `damping` 或修改它的选项（包括 `monitor-only`）都不会重启会话；只要没有关闭 `damping`，抖动记录就会保留，按新选项该抑制或该恢复的路由会立即处理。每个会话最多保留 100000 条路由的记录，超出时先丢弃未被抑制、惩罚值最低的。BIRD 没有这个功能，所以 `irisd convert` 不会写出这个选项。

`graceful-notification`（RFC 8538）要求双方都开启 graceful restart，且邻居支持该功能。开启后，hold timer 超时和大多数导致会话中断的错误也不会清掉路由。以下情况仍会立即删除路由：执行 `irisctl disable` 或 `restart`、BFD 断开、邻居明确要求彻底断开（Hard Reset）。

`honor-blackhole` 会把收到的带 `65535:666` 团体字的路由装成黑洞路由，并加上 `no-export`。**导入策略必须只接受属于该邻居的前缀**，否则它可以让任何人断网；同时要放行 /32、/128 这样的长前缀。

`send-validation-state` 会给发出的每条路由附上源验证状态，ROA 变化时自动更新；本机没有任何 ROA 时，收到的状态原样转发。过滤器里可以用 `(ovs, ROA_VALID)`、`(ovs, ROA_UNKNOWN)`、`(ovs, ROA_INVALID)` 判断或设置，例如 `if (ovs, ROA_INVALID) ~ bgp_ext_community then reject;`。从 eBGP 收到的状态一律删除。

`orf-send 前缀 [min N] [max N]` 请邻居只通告匹配的路由，省去先发送再拒绝的开销。这只是请求：邻居没有开启 `orf-receive`（RFC 5291 和 5292）时会忽略它，所以导入策略仍然要拒绝不需要的路由。不写 `min` 和 `max` 时只匹配该前缀本身；写了 `max` 就包含不超过该长度的更长前缀。开启 `orf-receive` 后，如果邻居声明要发过滤条件，在收到之前不会向它发送任何路由。

这五个选项 BIRD 都没有，所以 `irisd convert` 不会写出它们。

`password` 保护的是 TCP 连接本身，双方必须设成一样的；不一致时连接只会超时。修改它会重启会话。邻居地址相同的几个会话必须使用同一个密码。

`tcp-ao` 是 `password` 的后继，算法有 `aes-128-cmac`、`hmac-sha1`、`hmac-sha256`、`hmac-sha384` 和 `hmac-sha512`。它需要 Linux 6.7 以上且开启 `CONFIG_TCP_AO` 的内核，很多发行版没有开启。如果邻居发送用的密钥编号和它期望收到的不同，在密码后面写 `receive-id N`。更换密钥时，先在双方都把新密钥加为第二行，再在双方把它移到第一行，最后删除旧密钥。Iris 主动连接时总是用第一个密钥签名。修改密钥会重启会话。

`long-lived-graceful-restart` 可以是 `on`、`aware`（只协助邻居）或 `off`（默认），前提是开启了 `graceful-restart`。写 `on` 时，Iris 还会请邻居按 `long-lived-stale-time` 保留自己的路由。它对会话中的所有路由类型都有效，包括 VPN 路由。邻居在重启时间内没有回来时，它的路由会按它要求的时长继续保留，但只要有别的路由就不会选它，也只会通告给同样支持这个功能的邻居。带 `NO_LLGR` 团体字（`65535:7`）的路由会被删除。

使用联盟时，`local as` 写成员 AS 号，`confederation` 写整个联盟的 AS 号。联盟内所有路由器都要写 `confederation`；邻居属于其他成员 AS 时，再加上 `confederation-member`。从这类邻居收到的路由按内部路由处理，LOCAL_PREF 和 MED 也会传给它们。

`aigp` 处理累计 IGP 度量，同一管理方的路由器可以用它比较跨越多个 AS 的路径。默认对 iBGP 邻居和联盟内的邻居开启，对其他邻居关闭并忽略它们发来的 AIGP 属性。`originate` 还会给没有这个属性的路由加上它，值取路由的 IGP 度量。过滤器可以读取和设置 `bgp_aigp`。**不要对其他网络开启它。**

两个地址族的选项互不影响：`ipv4` 里的设置不会用到 `ipv6` 上。

## OSPF、Babel 和 BFD

```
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
    ipv4 { export static; }              # version 3 也可以用 ipv6；导出的路由成为外部路由
}
babel mesh {
    interface eth0;                      # 自动发现该接口上的邻居，见下文
    interface "wg*" { rx-cost 200; }     # 默认 96
    hello-interval 4;
    update-interval 16;
    authentication hmac-sha256 "secret"; # 可以写多条，见下文
    ipv4 { export direct babel; }        # 一个块可以同时处理两个地址族
    ipv6 { export direct babel; }
}
bfd peers {
    listen 0.0.0.0 port 3784;            # 默认值
    neighbor 10.0.0.2 { min-tx 300ms; min-rx 300ms; multiplier 3; }
    neighbor 10.0.0.3 { echo; min-tx 50ms; }   # 没有 BFD 的邻居，见下文
    authentication meticulous-sha1 key 1 "secret";   # 也可以写在 `neighbor` 块里
}
```

### 认证

| 协议 | 类型 | 密码 |
| :--- | :--- | :--- |
| OSPF | `simple "…"` | 最长 8 字节，明文发送 |
| | `md5 key N "…"` | 最长 16 字节 |
| | `hmac-sha1`、`hmac-sha256`、`hmac-sha384` 或 `hmac-sha512`，后接 `key N "…"`（RFC 5709） | 最长 255 字节 |
| BFD | `simple key N "…"`、`md5`、`meticulous-md5` | 最长 16 字节 |
| | `sha1`、`meticulous-sha1` | 最长 20 字节 |
| Babel | `hmac-sha1`、`hmac-sha256`、`hmac-sha384`、`hmac-sha512` 或 `blake2s128`，后接 `"…"`（RFC 8967） | 最长 255 字节 |

双方的类型、密钥编号和密码都必须一致，验证不通过的报文会被丢弃。

- **OSPF**：version 3 只能用 HMAC 类型（RFC 7166）。version 2 可以在 HMAC 密码后面加上 `extended-sequence`（RFC 7474），还能防止有人在重启后重放旧报文，条件是邻居支持该功能，并且本机时钟在两次启动之间不会倒退；version 3 始终是这种方式。
- **BFD**：写在 `bfd` 块里的设置也用于 BGP 和 OSPF 请求建立的会话。meticulous 类型的每个报文都会改变序列号，旧报文无法重放。
- **Babel**：写了多条 `authentication` 时，发送时用全部密码签名，接收时任意一个通过即可。更换密码时，先在所有路由器上加上新密码，再逐台删除旧密码。`accept-unauthenticated` 会签名，但也接受没有签名的报文，用于在运行中的网络里逐步开启认证。

### OSPF 接口与区域

接口使用第一条匹配其名称的 `interface`。接口可以在 Iris 运行期间出现或消失。OSPF 需要接口能传组播：WireGuard 的 AllowedIPs 里要有 `224.0.0.5/32`（version 2）或 `ff02::5/128`（version 3），version 3 还需要链路本地地址。

不能传组播的网络要改用下面两种类型之一，并写出邻居的地址（version 3 写链路本地地址）：

- `network-type nbma;` 与 `broadcast` 一样会选举指定路由器，所有路由器之间必须互相可达。要列出所有可能成为指定路由器的邻居；列出之后，Iris 会忽略其他路由器。
- `network-type ptmp;` 把每个邻居当作一条单独的链路，因此邻居之间不必全部互通。没有 `neighbor` 行时使用组播。

```
interface wg0 { network-type ptmp; neighbor 10.0.0.2; neighbor 10.0.0.3; }
```

一条链路还可以为另一个区域再建立一个邻接（RFC 5185），让该区域内部的流量也能走这条链路。除了第一个区域里普通的 `interface eth0` 之外，两端都要在第二个区域里写 `interface eth0 { multi-area; }`。链路上只能有一个邻居。

**用 version 3 承载 IPv4**（RFC 5838）：把 `ipv6` 块换成 `ipv4` 即可。邻居也要支持该功能，邻居之间仍通过 IPv6 链路本地地址互相发现。这时 `instance` 默认为 64，最大 95。虚链路和 SRv6 不能与它一起使用。

**不重启即可修改的选项**：修改 `cost`、`graceful-shutdown`、`stub-router` 和 `spf-delay` 时邻接保持不变；修改 `ospf` 块的其他选项会让它重启。

- `graceful-shutdown;` 以最大开销通告这条链路，并请对端也这样做（RFC 8379），于是在你关闭链路之前流量就已经移走。不支持该功能的路由器只能看到本机这一侧的开销。
- `bfd { strict; }` 在 BFD 正常之后才建立邻接（RFC 9355），前提是邻居也开启了该功能；对其他邻居则等同于普通的 `bfd;`。
- `spf-delay` 决定计算路由前等待多久：第一次变化后等 `initial`，后面接着有变化时等 `short`，变化持续超过 `learn` 后等 `long`；`hold-down` 时间内没有变化就重新开始。同一网络的所有路由器应使用相同的值。

**快速重路由**：写上 `fast-reroute;` 后，Iris 会在故障发生之前就为每条路由算好第二条路径，一旦失去邻居立即切换（配合 `bfd` 可以更快发现故障）。它只影响经过本机的路由，因此每台需要该功能的路由器都要写。能用哪种备份路径取决于标签：

- 有 `segment-routing` 时，用标签让报文沿故障后的新路径走（TI-LFA，RFC 9855），几乎能应对任何单点故障。
- 有 LDP 时，可以把报文送到更远处、有安全路径的路由器（远端 LFA，RFC 7490）。所有路由器的 `ldp` 块里都要写 `targeted;`，才会接受为此建立的会话。
- 两者都没有时，只有自身就有安全路径的邻居才能充当备份（LFA，RFC 5286）。

`irisctl show protocols` 会显示有多少条路由具备备份路径。有多个下一跳的路由直接使用剩下的下一跳。version 3 配合 SRv6 段时，IPv6 报文走的备份路径与使用标签时相同；为此各路由器需要有 `end` 段（最好带 `psp`），并为各条链路配置 `end-x` 段。灵活算法有各自的备份路径。存在虚链路时，骨干区域没有备份路径。其他路由器重新计算路由期间仍可能出现短暂环路（未实现 RFC 8333）。

一个实例的接口分属多个区域且其中包含区域 0 时，它就是边界路由器，会把其他区域的网络告诉每个区域。每个区域都必须与区域 0 相连，或者通过虚链路连到区域 0（见下文）。同一区域内所有路由器的区域类型必须一致：

- `stub-area` 里没有外部路由，由边界路由器通告一条默认路由代替，度量为 `default-cost`（默认 1）。
- `nssa`（RFC 3101）可以有自己的外部路由，由其中一台边界路由器（router ID 最大的那台）传给其他区域；写上 `always-translate` 则本机无论如何都会传。只有写了 `default-cost` 或 `no-summary` 才有默认路由。

没有接入区域 0 的边界路由器，可以借道一个普通区域，连到该区域内的另一台边界路由器。双方都要在这个区域里写 `virtual-link` 和对方的 router ID：

```
area 1 {
    interface eth0;
    virtual-link 10.0.0.2 { hello-interval 10; dead-interval 40; authentication hmac-sha256 key 1 "secret"; }
}
area 2 { interface eth1; }
```

router ID 后面的配置块可以省略，其中的 `authentication` 要与区域 0 一致。该区域内有了到对方的路由后，虚链路会自动建立，度量就是这条路由的度量。在 version 3 中，双方都要在这个区域的某个接口上有全局 IPv6 地址。

邻居通告自己要优雅重启（RFC 3623、RFC 5187）时，Iris 会保留它的路由，直到它回来，最多 30 分钟；期间网络拓扑一旦变化就不再等待。Iris 自身的重启见[重启 Iris](#重启-iris)。

### BFD 查询模式

在 `bfd` 块或 `neighbor` 块里写上 `demand 30s;` 后，会话建立完成时 Iris 会让对方停止发送报文（RFC 5880 6.6），只每隔 30 秒查询一次对方是否还在。发现故障也就需要这么久。

### 对端没有 BFD 时

邻居没有 BFD 但会转发报文时，同样可以监测：在它的 `neighbor` 块里写上 `echo;`，Iris 会把目的地址为自己的报文发给邻居，邻居再像转发普通流量一样送回来（RFC 9747）。这只适用于直连的以太网。Iris 根据邻居的地址查找接口，也可以用 `interface <name>;` 指定，例如使用链路本地地址时。BGP 和 OSPF 请求的是普通会话，不会使用这种方式。

### Babel 邻居

Iris 通过组播在每个 `interface` 上发现邻居，接口按名称匹配到的第一行 `interface` 生效。接口需要有 IPv6 链路本地地址，可以在 Iris 运行时出现或消失。使用 WireGuard 时，只有允许的 IP 包含 `ff02::1:6/128` 才会转发这些组播包，邻居的链路本地地址也要在其中。

没有组播，或者某个邻居需要不同的开销时，直接写出邻居：`neighbor fe80::2 { interface wg0; rx-cost 96; }`。如果块里没有 `interface` 行，还要加上 `listen :: port 6696;`，这时 Iris 只和列出的邻居通信。没有配置 `authentication` 时，`interface` 上的任何设备都可以宣告路由。

在 `interface` 或 `neighbor` 块里写 `delay-cost 150 min 10ms max 120ms;` 可以优先选择延迟低的邻居（RFC 9616）。Iris 会测量往返时间，并按比例把 150 的一部分加到开销上：不超过 `min` 时不加，达到 `max` 时全部加上。10ms 和 120ms 是默认值。邻居也要支持这种测量，否则不会增加开销。

IPv4 路由不要求邻居之间有 IPv4 地址。如果接口有前缀短于 /32 的 IPv4 地址，Iris 就把它作为下一跳宣告，否则宣告接口的 IPv6 地址（RFC 9229），这需要对方支持。

路由还可以限定报文的来源地址（RFC 9079），例如多个上游各自只接受自己分配的地址时。这种路由仅限 IPv6：在 `static` 块里写 `route ::/0 from 2001:db8:1::/48 via fe80::1 interface eth0;` 即可生成，Babel 和 `kernel` 块会像普通路由一样传递它。不支持该功能的邻居会忽略这些路由。

## RIP

IPv4 使用版本 2（RFC 2453），IPv6 使用 RIPng（RFC 2080）。适合小型网络：路由最长只能经过 15 跳。

```
rip lan {
    update-interval 30;                  # 这三个都是默认值
    timeout 180;                         # 这么久没有人再提到某条路由，就不再使用它
    garbage-time 120;                    # 之后这么长时间内告诉其他路由器它已失效
    interface eth* {
        metric 1;                        # 经过这条链路增加的度量
        split-horizon poison;            # 或 `on`：不向路由的来源方通告该路由；或 `off`
        authentication hmac-sha256 key 1 "secret";   # RFC 4822；IPv6 不支持
    }
    interface lo { passive; }            # 只通告它的网络
    ipv4 { export static; }              # 或 ipv6
}
```

`authentication` 还可以写 `simple "…"`（最长 16 字节，明文发送）、`md5 key N "…"` 或 OSPF 支持的其他 HMAC 类型。写多行时，Iris 用第一个签名，接受其中任何一个。过滤器可以读写 `rip_metric` 和 `rip_tag`。

## IS-IS

同时用于 IPv4 和 IPv6。它不经过 IP，直接在以太网上运行，所以不能用于 WireGuard 之类的隧道。

```
isis core {
    area 49.0001;                        # 最多三个
    system-id 0100.0000.0001;            # 默认由 router ID 得出
    level 2;                             # 默认值；也可写 `1`，或用 `1 2` 表示两者都要
    interface eth* {
        network-type ptp;                # 默认 `broadcast`；链路两端必须一致
        metric 10;                       # 默认值
        hello-interval 3;                # 连续 `hello-multiplier`（10）个没收到就认为邻居已断开
        bfd;
    }
    interface lo { passive; }            # 通告它的网络，但不在上面建立邻居
    authentication hmac-sha256 key 1 "secret";   # RFC 5310；也可写 `hmac-md5 "…"`、`simple "…"`
    ipv4 { export static; }
    ipv6;
}
```

| 选项 | 含义 |
| :--- | :--- |
| `hostname "…"` | 本机的名称，供其他路由器显示（RFC 5301） |
| `metric-style` | `wide`（默认）、供旧路由器使用的 `narrow`，或过渡期间使用的 `both` |
| `multi-topology;` | 单独计算 IPv6 路由，用于并非所有链路都有两种地址的网络（RFC 5120）。所有路由器都要开启。 |
| `area-authentication …` | level 1 的认证方式，与 `authentication` 不同时才需要写 |
| `overload;`、`overload-at-start 60;` | 不转发其他路由器之间的流量：始终如此，或仅在启动后的这段时间内 |
| `leak 10.0.0.0/8;` | 把 level 2 的这些网络告诉 level 1（RFC 5302） |
| `lifetime 1200;`、`refresh 900;`、`lsp-size 1492;` | 本机所发 LSP 的有效期、刷新间隔和大小 |
| `spf-delay { … }` | 与 OSPF 相同 |
| `level`、`priority`、`padding off`、`authentication` | 写在 `interface` 块里。此处的 `authentication` 只用于 hello 报文。 |

同时属于两个 level 的路由器会告诉 level 1 可以经由它到达其他区域，并把 level 1 的网络告诉 level 2。过滤器可以读写 `isis_metric`、`isis_level` 和 `isis_tag`。BFD 要求链路上有 IPv4 地址。

分段路由（RFC 8667、RFC 9352）、灵活算法和快速重路由与 OSPF 相同，只是选项直接写在 `isis` 块里：

```
isis core {
    area 49.0001;
    fast-reroute;                        # 为每条路由准备好备份路径
    segment-routing { prefix-sid 10.0.0.1/32 index 1; }   # 本机的一个地址；编号在全网不能重复
    locator fc00:1::/48;                 # 用于 SRv6；段来自 `srv6` 块
    interface eth* { network-type ptp; }
    interface lo { passive; }
    ipv4;
    ipv6;
}
```

`flex-algorithm` 的写法见[流量工程](#流量工程)。只使用 SRv6 时，只有 IPv6 具备经由其他路由器的备份路径。邻居重启时（RFC 5306、RFC 8706），Iris 会保留它的路由；执行 [`irisctl graceful-restart`](#重启-iris) 时，邻居也会这样做。

## RIFT

RIFT（RFC 9692）用于数据中心，其中每一层交换机都与上一层和下一层相连。每个节点知道自己下方的一切，对上方则只需要一条默认路由。某条链路断开时，上层节点会通告受影响的网络。

```
rift fabric {
    interface eth* { bandwidth 10000; }  # 单位是兆比特每秒，默认 100
    interface lo { passive; }
    authentication hmac-sha256 key 1 "secret";        # 用于邻居之间
    origin-authentication hmac-sha256 key 1 "secret"; # 用于确认网络信息的发布者
    ipv4 { export static; }
    ipv6;
}
```

- 只有顶层节点需要写 `level top-of-fabric;`，其他节点自动得出自己的层级。`level leaf;` 让节点固定在底层，`level leaf-to-leaf;` 还会使用底层节点之间的链路，写 0 到 24 的数字则直接指定层级。
- 按照标准的要求，顶层节点会丢弃发往未知目的地的报文：它们有一条 `unreachable` 默认路由。**如果顶层还有通往外部的出口，请在那里写 `discard-default off;` 并导出一条默认路由。**
- 向上的流量按 `bandwidth` 分配。`interface` 块里的 `metric` 可以降低某条链路的优先程度。
- `overload;` 表示不转发其他节点之间的流量。`flood-reduction off;`、`holding-time`、`lifetime`、`pod`、`hostname` 和 `system-id 0000.0000.0a00.0001;` 一般不需要写。
- 过滤器可以读写 `rift_metric` 和 `rift_tag`。使用 914 和 915 端口。BFD 要求链路上有 IPv4 地址；链路上没有 IPv4 地址时，IPv4 路由使用 IPv6 下一跳。

测试时没有其他 RIFT 实现可用，只将报文编码与 RFC 中的 schema 做了对照。

`irisctl show details <名称>` 显示 `rip`、`isis`、`rift`、`pim`、`nhrp`、`rsvp` 或 `pcep` 块的邻居和数据库。

## VRRP

一组路由器共用虚拟地址，主机把它当作网关（RFC 9568）。仅支持 Linux。

```
vrrp gw4 {
    interface eth0;
    vrid 5;                                 # 1 到 255，同组路由器必须一致
    address 10.0.2.1;                       # 可以写多个；一个块只能用一种地址族
    priority 150;                           # 默认 100；255 总是抢占
    interval 1s;                            # 默认 1s；10ms 到 40.95s
    preempt off;                            # 不抢占优先级更低的路由器
    version 2;                              # RFC 3768，仅 IPv4；默认是 3
}
vrrp gw6 { interface eth0; vrid 5; address 2001:db8:2::1; }
```

- 路由器处于 Active 时，Iris 把这些地址放在自己创建的接口 `iris4-…` 或 `iris6-…` 上，并使用虚拟 MAC
  地址；其他路由器接管后会删除该接口。不要自己把这些地址加到 `eth0` 上。`direct` 会忽略这些接口，除非
  `interfaces` 中的模式匹配到它们。
- `eth0` 必须有自己的地址；IPv6 需要的是链路本地地址。没有写虚拟链路本地地址时，会自动加上
  `fe80::200:5eff:fe00:2XX`（XX 是十六进制的 VRID）。
- Iris 会把 `eth0` 的 `arp_ignore` 设为 1、`arp_announce` 设为 2，之后不会恢复。
- IP 转发需要自己打开。IPv6 可以用带 `vrrp` 的 `radv` 块把虚拟路由器通告给主机，见下文。
- 同组路由器的 `version`、`address` 必须一致，`version 2` 还要求 `interval` 一致；不一致时会写日志。
  不支持认证。
- 对于 IPv4 上的版本 3，FRR 和 Keepalived 的校验和包含伪首部，而 RFC 9568 规定不包含。Iris 两种都接受，
  发送时采用收到的第一台路由器的格式。
- 修改运行中的 `vrrp` 块的选项会重启它，期间其他路由器会短暂接管。
- 如果 Iris 被 `SIGKILL` 杀死，该接口会一直保留到 Iris 再次运行。

## 路由器通告

IPv6 主机靠路由器通告找到路由器并获得地址（RFC 4861）。

```
radv lan {
    interface eth1 {                        # 也可以写 "lan*" 这样的模式；可以写多个
        max-interval 10m;                   # 4s 到 30m；两次通告的间隔是随机的
        lifetime 30m;                       # 主机把它当作默认路由器的时长；0 表示不作默认路由器
        preference high;                    # low、medium 或 high（RFC 4191）
        managed;                            # 主机从 DHCPv6 获取地址
        other-config;                       # 主机只从 DHCPv6 获取其他设置
        mtu 1480;
        valid-lifetime 30d;                 # 用于接口自己的网络
        preferred-lifetime 7d;
        prefix 2001:db8:7::/64 { autonomous off; }   # 某个前缀的选项，也可以是额外的前缀
        route 2001:db8:f::/48 { preference low; lifetime 30m; }   # RFC 4191
        dns-server 2001:db8:1::53;          # RFC 8106
        dns-search example.org;
        nat64-prefix 64:ff9b::/96;          # RFC 8781
    }
    interface eth2 { vrrp 5; }              # 代表这个 VRID 的虚拟路由器
}
```

- 接口上的 `/64` 网络会自动通告，用 `own-prefixes off;` 关闭。接口不再拥有某个网络时，会通知主机弃用它。
- `lifetime`、`dns-lifetime` 以及 `route` 的 `lifetime` 默认是 `max-interval` 的三倍。其他选项有
  `min-interval`、`hop-limit`（64）、`reachable-time`、`retransmit-time`、`dns-lifetime`，`prefix` 块里还有
  `on-link off`。
- 使用 `vrrp` 时，只有处于 Active 的路由器发送通告，源地址是虚拟链路本地地址。同一接口上必须有 IPv6 的
  `vrrp` 块。
- IPv6 转发需要自己打开。Iris 停止时会通知主机不再使用这台路由器。

## 组播

PIM 稀疏模式（RFC 7761）把报文转发给一组主机，主机通过 IGMP 或 MLD 告诉路由器自己要接收什么。

```
pim groups {
    rendezvous-point 10.9.0.1 { group 239.0.0.0/8; }   # 不写块表示所有组；可以重复
    interface eth0;                      # 通往其他路由器
    interface eth1 { igmp; }             # 连接主机；IPv6 用 `mld`
    ipv4;                                # 每个块一种地址族
}
```

- 路由表（`ipv4 { table …; }`）里必须有到组播源和汇聚点（RP）的路由，包括直连网络，可以用 `direct` 提供。IP 转发需要自行开启。`rp_filter` 处于严格模式时可能丢弃报文。
- 所有路由器配置的汇聚点必须相同。对于 232.0.0.0/8 或 ff3x::/32（可用 `source-specific` 修改）中的组，由主机指定源，不需要汇聚点。
- 靠近主机的路由器会切换到离源最近的路径；`shortest-path off;` 则一直使用经过汇聚点的路径。
- `igmp` 和 `mld` 后面可以带块，选项有 `version`、`query-interval`、`response-interval`、`robustness` 和 `last-member-interval`。`interface` 的其他选项有 `dr-priority`、`hello-interval` 和 `passive`，整个块的选项有 `join-interval`、`keepalive` 和 `register-source`。
- 每种地址族只能有一个这样的块，最多使用 31 个接口，不能在 VRF 中运行。Iris 不会从其他路由器学习汇聚点（BSR），也不支持双向树。

**MSDP**（RFC 3618）让多个汇聚点互相告知各自的组播源。这样几台路由器就可以使用同一个汇聚点地址，大家各自使用最近的一台：

```
pim groups {
    rendezvous-point 10.9.0.100;         # 这也是本机的一个地址
    interface eth*;
    msdp {
        address 10.9.0.1;                # 只属于本机的地址
        originator 10.9.0.1;             # 其他路由器使用同一个汇聚点地址时必须写
        peer 10.9.0.2 { mesh-group all; password "secret"; }
    }
    ipv4;
}
```

## NHRP

在有多个对端的隧道里，路由器向服务器登记自己，并向它查询其他路由器的位置，从而可以直接互发报文（RFC 2332）。配合 `redirect` 使用，就是通常所说的 DMVPN 第三阶段。隧道需要自行创建：

```bash
ip link add gre1 type gre local 192.0.2.2 key 42 ttl 64
ip addr add 10.255.0.2/32 dev gre1
ip link set gre1 up mtu 1400
```

```
nhrp spokes {                            # 服务器上不写 `server`，而是写 `redirect;`
    interface gre1;
    server 10.255.0.1 at 192.0.2.1;      # 服务器在隧道内的地址，以及它的外部地址
    password "secret";                   # 最长 8 字节，明文发送
    holding-time 7200;                   # 默认值
    ipv4;                                # 每个块一种地址族
}
kernel out { ipv4 { import none; export all; } }   # 直达路由也由它写入内核：RTS_NHRP
```

- 到其他路由器后方网络的路由要由别处提供：经由隧道的 BGP，或指向服务器的静态路由。
- 写了 `redirect` 的服务器发现报文经由自己绕路时，会通知发送方。发送方随后查询直达的路径，并得到一条相应的路由。`shortcut off;` 表示忽略这类通知。该功能需要 `nf_tables` 和 `nft_log` 模块。
- `peer 10.255.0.9 at 192.0.2.9;` 用于不支持 NHRP 的路由器，`unique;` 防止其他路由器占用本机的地址，`source` 指定本机的外部地址。
- 隧道外部只支持 IPv4。**NHRP 不做任何加密**，需要加密请使用 IPsec。

## VRF

在 `bgp`、`ospf`、`babel`、`bfd`、`static`、`direct` 或 `kernel` 块中写 `vrf <名称>;`，就只使用 Linux 中这个 VRF 的接口，连接也只经过这些接口。不同的 VRF 可以使用相同的地址。VRF 和其中的接口需要自行创建，并在这里为它准备单独的表：

```
table blue4 ipv4;
direct blue-links { vrf blue; ipv4 { table blue4; } }
kernel blue4-out { vrf blue; kernel-table 10; ipv4 { table blue4; import none; export all; } }   # 编号用 `ip vrf` 查看
bfd blue-bfd { vrf blue; }               # 用于这个 VRF 中写了 `bfd;` 的会话
bgp blue-peer {
    vrf blue;
    local as 65001;
    neighbor 10.0.0.2 as 65002;
    bfd;
    ipv4 { table blue4; import all; export all; }
}
```

`vrf default;` 表示不属于任何 VRF 的部分。不写这个选项时，配置块能看到所有接口，但 BGP、BFD 和 Babel 只能收到 VRF 之外的邻居；如果 VRF 里有名称匹配的接口或相同的地址，请写上 `vrf default;`。`vrrp` 和 `radv` 本来就指定接口，接口可以在 VRF 里。用 `pipe` 连接两个 VRF 的表，可以让一方的路由在另一方可见。

## 静态、直连、内核、管道和聚合

```
static routes4 {
    ipv4;
    route 198.51.100.0/24 via 10.0.0.2;
    route 198.51.101.0/24 via 10.0.0.2 interface eth0 weight 2 onlink via interface eth1 preference 50;
    route 203.0.113.0/24 blackhole;      # 也可写 unreachable、prohibit
    route 192.0.2.0/24 via 10.0.0.2 label 100/200;   # 加上 MPLS 标签，最外层写在最前
    route 192.0.3.0/24 via fe80::2 interface eth0 segments fc00:2::1 fc00:3::1;   # 依次经过这些 SRv6 段
}
direct lan {
    interfaces eth* lo;                  # 默认全部
    exclude-interfaces docker0;
    scan-interval 10;
    ipv4;
}
kernel main4 {
    kernel-table 254;
    metric 32;
    scan-interval 20;
    ecmp-limit 8;
    preferred-source 10.0.0.1;           # 本机沿这些路由发包时使用的源地址
    learn;
    persist;                             # 退出时保留路由
    ipv4 { import none; export all; }
}
pipe to-cust {
    table master4;
    peer-table cust4;
    mode transparent;                    # 或 opaque
    import none;                         # 从 peer-table 到 table
    export all;                          # 从 table 到 peer-table
}
aggregate summaries {
    local-as $MY_AS;
    summary 10.0.0.0/8 { preference 190; as-set; summary-only; min-contributors 1; }
    ipv4 { export all; }
}
```

带 AS_SET 的路由（例如用了 `as-set` 的聚合路由）只会发给设置了 `allow-as-sets` 的 BGP 邻居（RFC 9774）。

不写 `preferred-source` 时，由 Linux 自己选源地址：先看出口接口，出口接口没有地址就用其他接口的。选出来的不对时就需要写明，例如隧道接口没有配地址的情况。这个地址必须配在某个已启用的接口上，哪个接口都可以；在此之前内核会拒绝这些路由，`irisctl show protocols` 会提示。修改这个选项会先撤下路由，再重新安装。

## MPLS

内核需要 `mpls_router` 和 `mpls_iptunnel` 两个模块。Iris 不会加载它们，请用 `modprobe -a mpls_router mpls_iptunnel` 加载；写进 `/etc/modules-load.d` 下的文件则每次开机自动加载。`irisctl show mpls` 列出本机的所有标签及其用途。

```
mpls {                                   # 可以不写
    interfaces eth* wg0;                 # 除 LDP 和 OSPF 所用的接口外，还在这些接口上接收带标签的报文
    labels 30000-39999;                  # Iris 可以自行分配的标签；默认 24000-65535
    route 100 via 10.0.0.2 interface eth0 label 200/300;   # 把标签 100 换成这两个
    route 101 via 10.0.0.2;              # 去掉标签
    route 102 local;                     # 去掉标签，报文交给本机
}
```

如果 `route` 的标签已被某个协议占用，要等该协议重启后这条路由才会生效；日志会指出是哪个协议。

路由的标签来自下面三种方式之一。表里的路由会自动带上标签，`kernel` 块不需要额外设置。

**LDP**（RFC 5036、RFC 7552）为下一跳在这些接口上的每条路由分配标签。路由本身要由其他协议提供，例如 OSPF。

```
ldp core {                               # 只能有一个
    interface eth* { hold-time 15; hello-interval 5; }
    neighbor 10.0.0.2 { password "secret"; }   # 写对方的 router ID；使用 TCP MD5
    keepalive-time 180;
    prefer-ipv4;                         # 两种地址族都可用时，会话优先走 IPv4
    targeted;                            # 接受非直连路由器发起的会话
    ipv4 {
        transport-address 10.0.0.1;      # 默认为 router ID，IPv6 则为一个全局地址
        export where net.len = 32;       # 把哪些路由的标签发给邻居；默认全部
    }
    ipv6;
}
```

同时写了 `ipv4` 和 `ipv6` 时，会话走 IPv6。如果链路上只有 IPv4 地址，双方都要写 `prefer-ipv4`，否则会话无法建立。

邻居在直连链路上自动发现；OSPF 的 `fast-reroute` 还会与更远的路由器建立会话。修改任何选项都会重启该协议。不支持环路检测和 Downstream on Demand。

`irisctl graceful-restart` 会保留标签，支持 RFC 3478 的邻居会继续使用它们。邻居重启时 Iris 也会这样做，最长两分钟。

**OSPF 分段路由**（RFC 8665、RFC 8666）效果相同，但不需要额外的协议，两个版本都可用。网络中的所有路由器都要支持它。

```
ospf core {
    segment-routing {
        global-block 16000-23999;        # 默认值；最好所有路由器都一样
        prefix-sid 10.0.0.1/32 index 1;  # 本机的一个地址；index 在全网不能重复
        # ... index 1 no-php;            # 标签一直保留到本机；也可写 `explicit-null`
    }
    area 0 { interface eth0; interface lo; }
    ipv4;
}
```

这样发往 10.0.0.1 的报文就使用标签 16001。外部路由没有自己的标签。要走最短路径以外的路径，见[流量工程](#流量工程)。

**带标签的 BGP**（RFC 8277）：在 `ipv4` 或 `ipv6` 块里写 `labeled;`，就会交换带标签的路由，而不是普通路由。邻居也要有同样的设置。通往这类邻居的接口必须写在 `mpls { interfaces ...; }` 里。每条路由只有一个标签，IPv6 路由必须使用 IPv6 下一跳（不支持 6PE）。

在 `bgp` 块里写 `segment-routing { global-block 16000-23999; prefix-sid 10.0.0.1/32 index 1; }` 后，带标签的路由还会携带标签的编号（RFC 8669），这样同一前缀在所有路由器上的标签都相同。OSPF、IS-IS 和 BGP 可以共用同一个标签块。

如果内核拒绝带多个下一跳的标签路由（Linux 6.19 就是这样），Iris 只使用其中第一个。

## 流量工程

**链路属性。** 除了开销之外，OSPF 和 IS-IS 还可以把链路的更多信息告诉所有路由器（RFC 3630、RFC 5305）。下面的各项功能以此为依据。

```
ospf core {
    traffic-engineering 10.0.0.1;        # 本机一个始终可用的地址
    area 0 {
        interface eth0 {
            te {
                metric 5;                # 默认等于开销
                groups 1 40;             # 0 到 255，含义由你决定
                srlg 7;                  # 编号相同的链路可能同时故障
                delay 100 200;           # 单位是微秒：最小值和最大值
                bandwidth 1000;          # 单位是兆比特每秒
                reservable 800;
            }
        }
    }
    ipv4;
}
```

**灵活算法**（RFC 9350）是另外的几套最短路径，例如延迟最小的路径。它们需要 OSPF 或 IS-IS 开启 `segment-routing` 或 SRv6：

```
ospf core {
    flex-algorithm 128 {                 # 128 到 255
        metric delay;                    # 或 igp、te
        exclude 1;                       # 链路组；还有 include-any、include-all 和 exclude-srlg
        priority 200;                    # 以优先级最高的定义为准
        prefix-metric;                   # 也用于区域之间
    }
    # flex-algorithm 128;                # 参与该算法，但由其他路由器来定义它
    segment-routing {
        prefix-sid 10.0.0.1/32 index 1;
        prefix-sid 10.0.0.1/32 index 101 algorithm 128;
    }
    area 0 { interface eth0 { te { delay 100; } } interface lo; }
    ipv4;
}
```

在 OSPF version 3 中，`locator fc00:1::/48 algorithm 128;` 对 SRv6 起同样的作用。这些算法不能穿过虚链路。

**SR 策略**（RFC 9256）让带有某种颜色的路由走你指定的路径：

```
sr-policy paths {
    policy west {
        color 100;
        endpoint 10.0.0.9;               # 路由的下一跳
        path {
            segments 16002 16009 weight 3;   # 标签，第一个必须是本机已知的
            segments 16003 16009 weight 1;   # 也可以是 SRv6 段：fc00:2::1 fc00:9::1
        }
        path spare { preference 50; segments 16009; }   # 上面那条（100）不可用时使用
        # binding 900;                   # 带有这个标签的报文也走该策略；路径由 SRv6 段组成时，
        #                                # 也可以写一个段，例如 fc00:1::900
        # drop-if-invalid;               # 宁可丢弃报文，也不走其他路径
        # headend 10.0.0.2;              # 供另一台路由器使用，由 BGP 发给它
    }
}
bgp far-end {
    local as 65001;
    neighbor 10.0.0.9 as 65001;
    ipv4 { import filter { bgp_ext_community.add((color, 0, 100)); accept; }; export none; }
}
```

- `(color, 0, 100)` 中的第一个数字说明可以匹配哪些 endpoint：0 只匹配下一跳，1 还可以匹配同一地址族的 `0.0.0.0` 或 `::`，2 则两种地址族的都可以。
- 在 `bgp` 块里写 `sr-policy;` 会与邻居交换策略（RFC 9830），于是可以由控制器下发。`irisctl show sr-policy` 列出所有路径，并标明正在使用的路径。
- 在 SRv6 段后面写 `next-csid block 32 node 16`，会把多个段压缩进一个地址（RFC 9800）；`replace-csid block 48 node 0 function 16` 则使用另一种压缩方式。这些段本身必须支持压缩，见“SRv6”。

**RSVP-TE**（RFC 3209）建立隧道，并让沿途的路由器为其预留带宽。所有路由器都要有 `rsvp` 块，还要在 OSPF 或 IS-IS 中写 `traffic-engineering`。

```
rsvp tunnels {
    interface eth* { bandwidth 800; }    # 这里可供隧道使用的带宽，单位是兆比特每秒
    hello 5;                             # 超过该时间的 3 到 4 倍没有响应，就认为邻居已断开
    tunnel west {
        to 10.0.0.9;
        bandwidth 100;
        priority 6 3;                    # 抢占带宽和保住带宽的优先级：0 最高，7 最低
        path 10.0.0.2 loose 10.0.0.5;    # 经过这些路由器；不写则自动计算
        exclude 1;                       # 链路组；还有 include-any 和 include-all
        fast-reroute node bandwidth;     # 还要绕过下一台路由器，并保证带宽
        route 10.20.0.0/16;              # 除发往隧道终点的报文外，还有哪些走隧道
    }
    ipv4;
}
```

下一跳是隧道终点的 BGP 路由也会走隧道。隧道只能承载 IPv4。

- 写了 `fast-reroute;`（RFC 4090）时，沿途每台路由器都会建立一条绕过下一条链路的旁路隧道；加上 `node` 则尽可能绕过下一台路由器。发生故障时，报文立即改走旁路，随后由隧道起点另找更好的路径。路由器根据 OSPF 或 IS-IS 的 `traffic-engineering` 信息计算旁路。`bandwidth` 表示优先使用能满足隧道带宽的旁路。一条旁路供多条隧道共用，不支持为每条隧道单独建立（一对一备份）。
- 接口断开或 `hello` 没有响应时才会发现故障，所以 `hello` 应设得小一些。
- 如果邻居支持，消息会带编号，重发到对方收到为止，此后几乎不再重复发送（RFC 2961、RFC 8370）。`refresh-reduction off;` 关闭这一功能。`node-hello 9;` 是检查非直连路由器的间隔。
- `irisctl show details <名称>` 列出隧道、旁路和邻居。

**PCEP**（RFC 5440）让另一台路由器或服务器来计算路径，用于写了 `pce;` 而没有写 `path` 的隧道：

```
pcep servers {
    server 10.0.0.5 { password "secret"; }   # 向第一个可用的服务器查询
    accept-initiated;                    # 服务器可以在这里创建隧道和策略
}
sr-policy paths {
    policy west {
        color 100;
        endpoint 10.0.0.9;
        path { pce labels; exclude 1; }   # 这条路径也由服务器计算
    }
}
```

```
pcep for-others {
    client 10.0.0.0/24 { password "secret"; }   # 写在服务器上：为哪些路由器计算路径
    initiate north {                     # 在某个客户端上建立这条路径
        client 10.0.0.1;
        to 10.0.0.9;
        kind labels;                     # 也可以是 `rsvp`、`srv6`
        color 7;
        bandwidth 50;
        via 10.0.0.3;
    }
}
```

- 一个块里可以写服务器、客户端，或两者都写。作为服务器时，Iris 根据自己的 OSPF 或 IS-IS 通过 `traffic-engineering` 掌握的信息计算路径；计算由标签或 SRv6 段组成的路径时，那里还需要 `segment-routing` 或 `locator`。
- 写了 `pce;` 的隧道会委托给服务器（RFC 8231），网络变化时由服务器更改路径。服务器断开后，隧道保持原样。
- 服务器可以用 `initiate` 在客户端上建立路径（RFC 8281）：RSVP-TE 隧道或 SR 策略（RFC 8664、RFC 9603）；后者要写 `color`，还可以写 `preference`。`exclude`、`include-any`、`include-all` 和 `priority` 与 RSVP-TE 中相同。客户端需要写 `accept-initiated;`，并有 `rsvp` 或 `sr-policy` 块。
- `path { pce labels; }` 和 `path { pce srv6; }` 要求服务器支持 RFC 8231。FRR 10.3 的 `pathd` 可以作为 Iris 的客户端。

## SRv6

发往 `sid` 所列地址的报文按其后的动作处理（RFC 8986），带 `segments` 的路由则让报文依次经过这样的地址。内核需要开启 `CONFIG_IPV6_SEG6_LWTUNNEL`。`irisctl show srv6` 列出这些段。

```
srv6 {
    interfaces eth0;                     # 在这些接口上接收带分段路由头的报文
    sid fc00:1::1 end;                   # 继续前往下一个段；`end psp` 会提前去掉分段路由头
    sid fc00:1::2 end-x via 2001:db8::2 interface eth0;   # 同上，但经由这个邻居
    sid fc00:1::3 end-dx4 via 10.0.0.2;  # 解出 IPv4 报文并发往该地址；IPv6 用 `end-dx6`
    sid fc00:1::4 end-dt4 table 10;      # 解出报文后在某个 VRF 的路由表里查找
    sid fc00:1::6 end-dt6 table 254;     # IPv6 可用任意表；目的地址是本机时用 255
    sid fc00:1::7 end-dt46 table 11;     # 两种地址族都可以，同样要用 VRF 的表
}
```

- 其他路由器需要有到这些地址的路由。OSPF version 3 和 IS-IS 用 `locator` 通告（见下文）；使用其他协议时，导出一条 `static` 路由。
- `end-dt4` 和 `end-dt46` 需要一个使用该表的 VRF 设备（`ip link add ... type vrf table 10`），Iris 不会创建它。
- 这里的 `via` 后面不能写链路本地地址。
- `sid fc00:0:1:: end next-csid block 32 node 16;` 表示其他路由器可以压缩这个段（RFC 9800），`end-x` 也可以这样写。Linux 要求这两个数都是整字节。

**通告段**：OSPF version 3 告诉全网每台路由器有哪些段（RFC 9513），BGP 则说明一条路由对应哪个段（RFC 9252）。下面的例子让某个 VRF 的 IPv4 路由穿过只有 IPv6 的网络：

```
srv6 {
    interfaces eth0;
    sid fc00:1::1 end;
    sid fc00:1::46 end-dt46 table 10;
}
ospf core {
    version 3;
    area 0 {
        locator fc00:1::/48;             # 段所在的前缀，可以写多条
        interface eth0;
        interface lo;
    }
    ipv6;
}
kernel main { ipv6 { import none; export ospf; } }
bgp other-end {
    local 2001:db8:f::1 as 65000;
    neighbor 2001:db8:f::2 as 65000;
    srv6;                                # 使用这个邻居通告的段
    extended-next-hop;                   # IPv4 路由使用 IPv6 下一跳
    ipv4 {
        srv6-sid fc00:1::46;             # 发往本机路由的报文送到这个段
        import all;
        export static;
    }
}
```

- `locator` 是包含 `sid` 地址的前缀。OSPF 同时把它作为普通网络通告，所以不支持 SRv6 的路由器也能转发这些报文。发往其中未使用地址的报文会被丢弃。
- `end-x`、`end-dx4` 和 `end-dx6` 段随通往对应邻居的链路一起通告。链路上有多个邻居时，只有 `via` 后的地址是某个邻居以 `/128` 通告的地址，Iris 才能认出是哪一个。
- OSPF 和 IS-IS 把其他路由器的段用于备份路径和灵活算法。`ospf` 块里写了 `link-state;` 时，`irisctl show link-state` 会列出这些段。
- 写上 `srv6;` 后，BGP 路由的报文会外加一层 IPv6 头，发往路由所带的段。路由表里要有到这个段的路由（例如来自 OSPF），并且内核主表里也要有；否则这条 BGP 路由不可达。
- `srv6-sid` 指定 `sid` 列表里能解出该地址族报文的一项：`end-dt4`、`end-dx4`、`end-dt6`、`end-dx6` 或 `end-dt46`。它随下一跳为本机的路由一起通告，不能与 `labeled` 同时使用。
- 路由反射器会原样传递段。`srv6;` 只应该用于自己网络内的邻居：知道段地址的人可以把报文送进它背后的 VRF，所以要在网络边界过滤发往这些地址的报文。
- FRR 10.3 能识别 Iris 在普通路由里带的段，但它自己只在 VPN 路由里通告段：这种情况请使用 `l3vpn`。

## VPN

**L3VPN**（RFC 4364、RFC 4659）通过 BGP 把多台路由器上的 VRF 连接起来。路由所带的 *target* 说明它属于哪个 VPN。*路由区分符* `rd` 只用来区分不同 VPN 中的相同前缀，每台路由器上的每个 VRF 都应使用不同的值。

```
mpls { interfaces eth0; }                # 通往其他路由器的接口
table red4 ipv4;
direct red-links { vrf red; ipv4 { table red4; } }
kernel red-out { vrf red; kernel-table 10; ipv4 { table red4; import none; export bgp; } }
l3vpn red {
    vrf red;                             # 需自行创建：`ip link add red type vrf table 10`
    rd 10.0.0.1:1;
    target 65001:1;                      # 也可分别写 import-target 和 export-target；可以重复
    ipv4 { table red4; export direct; }  # 通告给其他路由器的路由；还可以写 ipv6
}
bgp pe2 {
    local 10.0.0.1 as 65001;
    neighbor 10.0.0.2 as 65001;
    vpn;                                 # 只要其中一种地址族时写 `vpn ipv4;`
    # route-targets;                     # 只发送对方需要的路由（RFC 4684）
    ipv4 { import none; export none; }
}
```

- 其他路由器的路由进入路由表后，来源是 `bgp`。`irisctl show bgp` 列出全部这类路由，包括没有任何 VRF 需要的。会话经由 IPv6 时，FRR 10.3 才能使用 VPN 的 IPv6 路由。
- 报文需要有一条带标签的路径到达对方路由器：由 LDP、分段路由、RSVP 或 SR 策略提供，或者双方直连。如果你确定沿途的路由器都会转发带标签的报文，可以在 `l3vpn` 块里写 `without-tunnels;` 跳过这项要求。
- 写了 `srv6-sid fc00:1::46;` 时，报文发往这个段，而不使用标签（RFC 9252）。这个段必须写在 `srv6 { ... }` 里，例如 `end-dt46 table 10`，并且 `bgp` 块要写 `srv6;`。
- 跨 AS 有三种方式。可以把双方的 VRF 背靠背相连，互相把对方当作客户（option A）；也可以由边界路由器换成自己的标签后再传递 VPN 路由（option B）：按下例写 `vpn next-hop-self;`，并把接口写进 `mpls { interfaces ...; }`；还可以让边界只交换通往各路由器的带标签路由（`labeled;`），再由这些路由器通过 `multihop` 直接交换 VPN 路由（option C）。

```
bgp other-as {                           # 通往另一个 AS
    local 192.0.2.1 as 65001;
    neighbor 192.0.2.2 as 65002;
    vpn next-hop-self;
    ipv4 { import none; export none; }
}
```

**EVPN**（RFC 7432、RFC 8365）通过 VXLAN 连接以太网。每台主机的位置由 BGP 通告，不需要靠泛洪来发现。相关设备需要自行创建：

```bash
ip link add br10 type bridge
ip link add vx10 type vxlan id 10 local 10.0.0.1 dstport 4789 nolearning
ip link set vx10 master br10 up
ip link set br10 up
```

```
evpn lan { as 65001; }                   # 每个网络的 target 是 65001:<网络编号>
bgp leaf2 {
    local 10.0.0.1 as 65001;
    neighbor 10.0.0.2 as 65001;
    evpn;
    ipv4 { import none; export none; }
}
```

- Iris 使用所有设置了 `local` 地址并加入了网桥的 VXLAN 设备，可以用 `interface vx*;` 限定范围。`vni 10 { rd …; target …; vlan 10; }` 块为某个网络单独设置。网桥包含多个 VLAN 时必须写 `vlan`，并且每个 VLAN 使用一个 VXLAN 设备。
- `advertise-gateway;` 还会通告本机在这些网络中的地址。所有路由器都使用相同地址时不要开启。
- 要在网络之间路由，或通过 EVPN 传递 IP 前缀（RFC 9135、RFC 9136），请为 VRF 单独准备一个 VXLAN 设备，把它加入属于该 VRF 的网桥，并在 `l3vpn` 块里用 `vxlan vx1000;` 指定它，代替标签。此时 `bgp` 块里只需要 `evpn;`。
- `multicast-proxy;` 只把组播发给有主机通过 IGMP 或 MLD 请求过的路由器（RFC 9251）。使用 VXLAN 时需要 Linux 6.4 或更高版本，并且网桥要设置 `mcast_querier 1`。
- 不支持多个网络共用一个 VXLAN 设备。

**一台主机连接多台路由器**（multihoming）：在主机看来这是一组聚合链路，在每台路由器上则是一个网桥端口，各路由器用相同的编号标识它。

```
evpn lan {
    as 65001;
    multicast-proxy;                     # 只发往有主机需要的地方
    segment bond0 {                      # 通往主机的链路
        esi 03:44:38:39:ff:ff:01:00:00:01;   # 链路上的所有路由器必须相同
        # single-active;                 # 同一时间只有一台路由器使用该链路
        # election preference 100;       # 或 `modulo`（默认）、`highest-weight`
    }
}
```

由哪台路由器把广播等报文发给主机，由这些路由器协商决定（RFC 8584），`election` 指定协商方式。使用 `single-active` 时，主机一侧不能把这些链路聚合（LACP）。一台路由器恢复后，最多需要三秒才能完成协商。发往未知主机的报文可能在这种链路上重复到达。FRR 在 Linux 上未当选时也不会停止发送这类报文，所以不要让它和 Iris 共用一条链路。

**基于 MPLS 的 EVPN** 不需要 VXLAN 设备，但每个网络需要一对虚拟接口，其中一个加入网桥。与 L3VPN 一样，需要有带标签的路径到达其他路由器；这里也可以写 `without-tunnels;`。

```bash
ip link add ev100 type veth peer name ev100-br
ip link set ev100-br up
ip link set ev100 master br100 up
```

```
mpls { interfaces eth0; }
evpn lan { as 65001; network 100 { mpls ev100; } }
```

## 流规则

流规则说明如何处理某些报文，例如用来阻止攻击（RFC 8955、RFC 8956）。BGP 负责传播，Linux 可以执行。

```
flowspec rules {
    nftables;                            # 对经过本机的报文执行全部规则，包括邻居发来的
    rule {
        destination 192.0.2.0/24;
        protocol udp;                    # 名称或编号
        source-port 53 123;              # 其中之一
        length >=1000&<=1500 >4000;      # `&` 表示同时满足；也可以写成 1000-1500
        then rate 125000;                # 每秒字节数；超出的部分丢弃
    }
    rule {
        destination 2001:db8:1::/48;
        protocol tcp;
        tcp-flags syn&!ack;              # syn+ack：两个都置位；syn/ack：至少一个置位
        then discard;
    }
}
bgp upstream {
    local as 65001;
    neighbor 10.0.0.2 as 65000;
    flowspec;                            # 用于本会话的各个地址族
    ipv4 { import all; export all; }
}
```

| 条件 | 取值 |
| :--- | :--- |
| `destination`、`source` | 一个前缀。IPv6 可以写成 `::1:0/64-112`，只比较第 64 到 111 位。 |
| `protocol` | 编号，或 `icmp`、`icmpv6`、`tcp`、`udp`、`gre`、`esp`、`ospf`、`sctp` |
| `port`、`destination-port`、`source-port` | TCP 和 UDP 的端口。`port` 表示源端口或目的端口。 |
| `icmp-type`、`icmp-code`、`length`、`dscp`、`flow-label` | 数字 |
| `tcp-flags` | `fin`、`syn`、`rst`、`psh`、`ack`、`urg`、`ece`、`cwr` |
| `fragment` | `dont-fragment`（不允许分片）、`later`（首片以外的分片）、`first`（首片）、`last`（末片） |

报文必须满足一条规则的全部条件，而每个条件后面的多个值只需满足一个。没有写前缀的规则需要 `family ipv4;` 或 `family ipv6;`。

`then` 后面可以写一个或多个动作：`accept`、`discard`、`rate <每秒字节数>`、`packet-rate <每秒报文数>`、`mark <dscp>`、`sample`（把报文记入日志）、`redirect <地址>`（转给另一台路由器，RFC 10085）、`redirect <AS:编号>`（转入 VRF）和 `continue`。没有 `continue` 时，报文不再匹配其他规则。规则在文件中的先后顺序不起作用：按 RFC 的规定，更具体的规则优先。

使用 `flowspec;` 时，其他 AS 的邻居只能针对本机经由该邻居到达的目的地址发布规则（RFC 9117）。其余规则显示为 `invalid`，既不执行也不转发，没有目的地址的规则也在其中。`flowspec unchecked;` 接受所有规则。对于同样的报文，配置文件中的规则优先于邻居的规则。会话断开后，该邻居的规则全部失效。导入和导出过滤器对流规则不起作用。

`nftables` 会创建表 `inet iris-flow`，在决定转发去向之前处理收到的报文，发给本机的报文也包括在内。Iris 退出时这张表随之删除，`irisctl graceful-restart` 期间则保留。`irisctl show flowspec` 列出全部规则，`nft list table inet iris-flow` 可以查看计数。如果其他程序删掉了这张表，用 `irisctl reload rules` 恢复。

`redirect <地址>` 按 `master4` 或 `master6` 中去往这个地址的最佳路由转发报文，速率限制不再起作用。没有这样的路由时，规则当作没有写 `redirect`。其他 AS 的邻居只能指向与规则来自同一个 AS 的路由器，`flowspec unchecked;` 不做这项检查。只要求转发副本的团体属性仅传播给其他邻居。`redirect <AS:编号>` 需要一个导入该路由目标的 VRF，见 `l3vpn`；没有这样的 VRF 时，规则不生效。Iris 为此使用防火墙标记 0x1f100000 至 0x1f10ffff 和同编号的路由表，并添加优先级为 990 的策略规则（`ip rule`）。

## 向其他程序提供拓扑

在 `ospf` 块和 `bgp` 块里都写上 `link-state;`，BGP 就会把 OSPF 知道的路由器、链路和前缀告诉邻居（BGP-LS，RFC 9552；分段路由信息依据 RFC 9085、RFC 9514）。控制器用这些信息计算路径。

```
ospf core { link-state instance 1; area 0 { interface eth0; } ipv4; }   # 用于区分多个网络；默认 0
bgp controller {
    local as 65001;
    neighbor 10.0.0.9 as 65001;
    link-state;
    extended-messages;                   # 网络较大时使用
    ipv4 { import none; export none; }
}
```

`irisctl show link-state` 列出本机的拓扑和邻居发来的拓扑。后者只用于显示，不会使用，也不会转发给其他邻居。

## 以 YANG 数据输出状态

`irisctl show yang` 按标准模块输出接口、协议和路由，格式为 JSON（RFC 7951）：`ietf-interfaces`、`ietf-ip`、`ietf-routing`（RFC 8349）、`ietf-ospf`（RFC 9129）、`ietf-bfd`（RFC 9314）和 `ietf-babel`（RFC 9647）。加上 `-t master4` 则只输出这一张表的路由。标准模块里没有位置的内容，例如路由的优先级，由 [iris-routing.yang](./yang/iris-routing.yang) 定义。

IS-IS、RIP 和 RIFT 只列出名称和状态。OSPF 的 LSA 只给出报文头和原始数据，不解码内容。不包含虚链路、VRF 中的 BFD 会话、限定来源地址的 Babel 路由，以及没有写 `interface` 的 Babel 邻居。

## NETCONF 与 RESTCONF

两者都由 `irisctl` 提供，通过控制套接字访问 `irisd`。状态的内容与 `irisctl show yang` 相同；配置由 [iris-config.yang](./yang/iris-config.yang) 定义，是本文所述格式的一整段文本（叶子节点 `/iris-config:config/text`）。

NETCONF（RFC 6241）由 SSH 服务器启动。在 `/etc/ssh/sshd_config` 中加入：

```
Subsystem netconf /usr/local/bin/irisctl netconf
```

登录的用户要能访问控制套接字，通常就是 root。支持 NETCONF 1.0 和 1.1、子树过滤器、直接修改 `running`、候选配置、待确认的提交、校验和锁。候选配置由每个会话单独持有。提交后的配置只在运行中生效；要写入配置文件，把 `running` 复制到 `startup`。`running` 锁定期间，`irisctl configure` 和 `irisctl rollback` 会报错。没有 XPath 过滤器和事件通知。

RESTCONF（RFC 8040）是一个单独的进程，监听 Unix 套接字，自身没有加密和密码，应放在 Web 服务器之后：

```
irisctl restconf --listen /run/iris/restconf.sock --group www-data
```

```
location ~ ^/(restconf|\.well-known/host-meta) {      # nginx，在启用 TLS 的 server 中
    auth_basic "Iris"; auth_basic_user_file /etc/nginx/iris.htpasswd;
    proxy_pass http://unix:/run/iris/restconf.sock;
}
```

能访问这个套接字的人都可以修改配置。通过 RESTCONF 修改的配置立即生效，并写入配置文件；`If-Match` 可以防止覆盖别人的修改。支持 JSON 和 XML，以及查询参数 `depth`、`fields` 和 `content`。`/restconf/data/ietf-routing:routing/ribs/rib=master4` 只读取一张表。

`irisctl show config` 输出正在使用的配置。如果配置文件里有 `include`，输出的是合并之后的内容，不含注释。

## RPKI、MRT 和 BMP

```
rpki validator {
    server rpki.example.net port 323;    # 域名或地址；默认端口 323
    refresh 10m;                         # 这三项写的都是默认值。服务器可以改动它们，
    retry 30;                            # 加上 `keep` 则不允许，例如 `refresh 10m keep;`
    expire 2h;                           # 这么久没有新消息就丢弃 ROA
    # min-version 1;                     # 协议版本，0 到 2
    # max-version 1;                     # 默认为 2
    # ignore-max-length;                 # 也接受比 ROA 允许的更具体的路由
    # roa-table dn42;                    # 供只想检查这些 ROA 的过滤器使用，见下文；可以写多条
    roa 203.0.113.0/24 max 24 as 65001;  # 静态条目
    aspa 65001 providers 65010 65020;    # 某个 AS 的上游，没有上游时写 `0`；见下文
    # ssh {                              # 通过 SSH 连接，此时默认端口是 22
    #     user rpki;
    #     private-key "/etc/iris/rpki";
    #     known-hosts "/etc/iris/known_hosts";
    # }
}
mrt dumps {
    table master4;
    file "/var/log/iris/%Y%m%d-%H%M.mrt";
    interval 1h;
    local-as $MY_AS;
}
bmp monitor {
    table master4;
    collector 192.0.2.20 port 11019;
    system-name "core1";
    local-as $MY_AS;
    loc-rib;                             # 同时上报路由表本身（RFC 9069）
    # adj-rib-in;                        # 同时上报邻居发来的路由（导入过滤之前）
    # adj-rib-out;                       # 同时上报发给邻居的路由（RFC 8671）
    # statistics-interval 5m;            # 上报路由数量（RFC 9972）
}
```

在过滤器中，`roa_check()` 用所有 `rpki` 块的 ROA 检查路由，返回 `ROA_VALID`、`ROA_INVALID` 或 `ROA_UNKNOWN`。`roa_check(dn42)` 只看写了 `roa-table dn42;` 的配置块，`roa_check(dn42, net, 65001)` 则可以检查其他前缀或 AS。ROA 变化后，Iris 会重新执行用到它的过滤器；BGP 需要开启 `rpki-reload`，而且不会让邻居重发路由（RFC 9324）。

**ASPA**（按草案实现，可能还会变化）用于发现路由泄漏：每个 AS 声明自己有哪些上游，与此不符的路径一定有问题。这些信息来自支持协议版本 2 的服务器，`irisctl show aspa` 会列出它们。在过滤器中，`aspa_check()` 返回 `ASPA_VALID`、`ASPA_INVALID` 或 `ASPA_UNKNOWN`：

```
filter from-neighbor { if aspa_check() = ASPA_INVALID then reject; accept; }
```

哪些路径合理取决于会话的 `role`。没有设置时，把邻居当作上游，这是最宽松的情况。`aspa_check_upstream()` 按来自客户或对等方的路径检查，`aspa_check_downstream()` 按来自上游的路径检查。与 ROA 一样，信息变化后由 `rpki-reload` 重新检查路由。

使用 `ssh` 时，Iris 会运行 `ssh` 程序，因此系统里要装有它。私钥不能设密码。服务器的公钥必须在 `known-hosts` 指定的文件中；没有写这个选项时，则要在运行 Iris 的用户的 `~/.ssh/known_hosts` 中。否则 Iris 不会连接。

`bmp` 默认上报最优的 BGP 路由，每条归在来源邻居名下。`loc-rib` 会额外上报该表里所有来源的最优路由，归在一个单独的对等体（类型 3）名下；它要求设置 `local-as`。

`adj-rib-in` 和 `adj-rib-out` 上报使用该表的所有会话的消息，其中不含 Iris 不认识的属性。采集器处理不过来、积压的消息达到 64 MB 时，Iris 会断开连接并重新开始。

**BGPsec**（RFC 8205）为每条路由的路径签名，使沿途的 AS 无法被去掉或伪造。只有路径上相邻的 AS 都支持时才有效。

```
rpki keys {
    server rpki.example.net;             # 验证器提供其他 AS 的公钥
    router-key 65002 "/etc/iris/as65002.pem";   # 也可以从文件读取
}
bgp upstream {
    local as 65001;
    neighbor 192.0.2.2 as 65002;
    bgpsec {
        key "/etc/iris/router.pem";      # 用这个私钥签名；不写则只验证
        # send-only;                     # 不要求邻居发送带签名的路径
        # transparent-neighbor;          # 邻居是不出现在路径中的路由服务器
    }
    extended-messages;                   # 签名很长
    ipv4 {
        import filter { if bgpsec_check() = ROA_INVALID then reject; accept; };
        export static;
    }
}
```

用 `openssl ecparam -name prime256v1 -genkey -noout -out router.pem` 生成私钥。`bgpsec_check()` 返回 `ROA_VALID` 或 `ROA_INVALID`，路径没有签名时返回 `ROA_UNKNOWN`。Iris 自身不会因此拒绝任何路由。BGPsec 只能用于 eBGP 会话，不能与 `labeled` 或联盟同时使用。更换私钥文件后，要执行 `irisctl restart <名称>` 才会生效。

## 修改配置

`irisctl configure` 重新读取配置文件，只重启有变化的协议。过滤器和 `damping` 选项的改动不需要重启协议。

- `irisctl configure --check` 不改动任何东西，只显示哪些协议会启动、停止或重启，以及与当前运行配置不同的行。
- `irisctl configure --confirm-within 5m` 应用新配置；如果 5 分钟内没有执行 `irisctl confirm`，就恢复上一份配置。适合可能让自己断线的改动。
- `irisctl rollback` 恢复上一次 `configure` 之前的配置，再执行一次则又换回来。Iris 只记住这一份，重启后不再保留。

恢复旧配置不会改动配置文件，请在 Iris 下次读取之前把文件改好。`router-id`、`control-socket` 和路由表的地址族只有重启 Iris 才能更改。

## 重启 Iris

`irisctl graceful-restart` 用已安装的 `irisd` 替换正在运行的进程，例如在升级之后，期间转发不中断。它会先检查配置文件，有错误时什么也不做。

内核中的路由保持不动，同时请支持优雅重启的 BGP 邻居（RFC 4724）、OSPF 邻居（RFC 3623、RFC 5187）和 IS-IS 邻居（RFC 5306）也保留路由。新进程等邻居重新发来路由后（最多等 4 分钟），才会改动内核路由并通告自己的路由。

- BGP 需要 `graceful-restart on;`（默认值），并且邻居支持该功能。其他邻居会先删除路由，等会话恢复后再学回来。
- 使用 BFD 时，邻居可能察觉到中断，仍然删除路由。
- MPLS 标签保持不变。只有 RSVP-TE 隧道会中断，因为需要重新建立。
- `systemctl restart iris` 是普通重启，会删除路由。

## 从 BIRD 转换

```bash
irisd convert /etc/bird/bird.conf -o iris.conf
```

这是一次性转换，`irisd` 不会直接加载 BIRD 配置。`include` 的文件会合并进结果，模板会被展开，`define` 和 `(A * 2)` 这样的表达式会换成算出的值。

转换不了的内容会列在标准错误输出和结果文件的开头，并注明在 BIRD 文件中的行号。**使用前请逐条处理**：例如过滤器里的 `krt_prefsrc` 会出现在列表里，要改用 `kernel` 块的 `preferred-source`。BIRD 文件里没写的选项会保持 BIRD 的默认行为：凡是 Iris 默认值不同的，结果里都会明确写出，例如 `hold-time 240;`。花括号不配对的文件不会转换。

退出码 0 表示全部转换成功，2 表示列表不为空，1 表示没有产出结果。
