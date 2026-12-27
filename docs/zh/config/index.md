# 配置格式

Iris 只读取一种格式，默认路径是 `/etc/iris/iris.conf`。用 `irisd -p -c <文件>` 检查配置。

- 语句以 `;` 或 `{ ... }` 块结尾。注释可以写成 `# ...`、`// ...` 或 `/* ... */`。
- 未知选项、重复选项和无效的值都会报错，并给出 `文件:行号`。
- 开关写成 `bfd;` 或 `bfd on;`，用 `bfd off;` 关闭。
- 时间默认以秒为单位，也可以带单位：`90`、`90s`、`5m`、`1h`。BFD 的时间必须带单位，例如 `300ms`。
- 每个协议都写成 `<类型> <名称> { ... }`，名称不能重复，也不能与模板相同。所有协议都可以加 `disabled;`。

## 全局设置

```iris
router-id 10.0.0.1;                      # 必填
control-socket "/run/iris/iris.ctl";     # 默认值
table main4 ipv4;                        # 路由表；每个地址族的第一张表是主表
table main6 ipv6;
let MY_AS = 65001;                       # 用 $MY_AS 引用；可以是任意过滤器表达式
include "peers/*.conf";                  # 相对于本文件；文件名里可用 * 和 ?

function is_private() -> bool { return net ~ [ 10.0.0.0/8+ ]; }
filter upstream-in {
    if is_private() then reject;
    bgp_local_pref = 150;
    accept;                              # 没有得到结论的路由会被拒绝
}
```

函数和过滤器的写法见[过滤器语言](./filters)。

## 路由表和策略 {#tables}

Iris 没有内置的路由表，每张表都要用 `table <名称> ipv4 { ... }` 或 `table <名称> ipv6 { ... }` 创建。名称可以自己取，本手册的示例使用 `main4` 和 `main6`。只有表与表之间的先后顺序有意义：**每个地址族写在最前面的那张表是主表**。Iris 在主表里查找通往其他路由器的路径，`irisctl` 没有指定表时也使用它。

协议里只写它是什么，哪些路由往哪里走全部写在路由表里：

```iris
bgp peer {
    local as $MY_AS;
    neighbor 192.0.2.2 as 65002;
    ipv4 {                               # IPv4 路由的选项
        preference 120;
        accept-limit 1000;               # 最多接受这么多条路由
    }
}

table main4 ipv4 {
    receive from peer filter upstream-in;   # 从邻居收进 main4
    send to peer static, bgp;            # 从 main4 发给邻居
}
```

- **没有写的就不会发生。** 没有 `receive from`，表就不从这个协议接收任何路由；没有 `send to`，就不向它发送任何路由。
- 没有任何一张表提到的协议会报错，写了不存在的名称也会报错。
- 写 `bgp` 模板的名称，就对所有使用它的会话生效。为某个会话单独写的内容会取代它，`receive` 和 `send` 分别计算。会话没有写 `ipv6;` 时，IPv6 表里针对模板的内容对它不起作用，`ipv4;` 同理。
- `bgp` 要用 `ipv4;` 或 `ipv6;` 写明与邻居交换哪种路由。其他协议只在需要写选项时才用这样的块。
- `bgp`、`babel`、`ldp`、`l3vpn`、`isis` 和 `rift` 可以各用一张 IPv4 表和一张 IPv6 表，其他协议每个地址族单独写一个。

名称后面可以写：

| 策略 | 放行 |
| :--- | :--- |
| `all` | 全部 |
| `nothing` | 全部拒绝 |
| `static, bgp` | 这些类型的所有协议的路由：`static`、`direct`、`kernel`、`bgp`、`ospf`、`babel`、`aggregate`、`rip`、`isis`、`rift`、`rsvp`、`nhrp` |
| `own4, my-peer` | 这几个名称对应的协议的路由；写模板名代表使用它的所有会话 |
| `where net ~ [ 10.0.0.0/8+ ]` | 符合条件的路由 |
| `filter upstream-in` | 具名过滤器接受的路由 |
| `filter { if net.len > 24 then reject; accept; }` | 同上，直接写在这里 |

列表只能用在 `send to` 后面和 `pipe` 里，类型和名称可以混写：`send to peer own4, bgp;`。写名称时，这张表必须接收该协议的路由，经 `pipe` 传来的也算。

`static`、`direct`、`nhrp` 和 `rsvp` 只能用 `receive from`，`ldp` 只能用 `send to`。`mrt`、`bmp` 和 `pim` 没有自己的路由，在自己的块里写明读取哪张表，例如 `table main4;`。

## 所有配置块

| 配置块 | 用途 |
| :--- | :--- |
| `bgp` | [BGP 邻居](./bgp) |
| `ospf` | [OSPFv2 和 OSPFv3](./ospf) |
| `isis` | [IS-IS](./isis) |
| `babel` | [Babel](./babel) |
| `rip` | [RIPv2 和 RIPng](./rip) |
| `rift` | [RIFT，用于数据中心](./rift) |
| `static`、`direct`、`kernel`、`pipe`、`aggregate` | [本机路由，以及与 Linux 和其他路由表交换路由](./tables) |
| `bfd` | [快速发现邻居失联](./bfd) |
| `rpki` | [ROA、ASPA 和 BGPsec 密钥](./rpki) |
| `vrrp` | [共享网关地址](./vrrp) |
| `radv` | [IPv6 路由器通告](./radv) |
| `pim` | [组播，包括 IGMP、MLD 和 MSDP](./multicast) |
| `nhrp` | [隧道之间的捷径（DMVPN）](./nhrp) |
| `mpls`、`ldp` | [MPLS 标签](./mpls) |
| `rsvp`、`sr-policy`、`pcep` | [流量工程](./traffic-engineering) |
| `srv6` | [基于 IPv6 的分段路由](./srv6) |
| `l3vpn`、`evpn` | [VPN](./vpn) |
| `flowspec` | [丢弃或限制流量的规则](./flowspec) |
| `mrt`、`bmp` | [BGP 的转储和监控](./monitoring) |

配置块之间的默认优先级见 [Iris 是什么](../guide/introduction#工作方式)。
