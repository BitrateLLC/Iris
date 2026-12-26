# 配置格式

Iris 只读取一种格式，默认路径是 `/etc/iris/iris.conf`。用 `irisd -p -c <文件>` 检查配置。

- 语句以 `;` 或 `{ ... }` 块结尾。注释可以写成 `# ...`、`// ...` 或 `/* ... */`。
- 未知选项、重复选项和无效的值都会报错，并给出 `文件:行号`。
- 开关写成 `bfd;` 或 `bfd on;`，用 `bfd off;` 关闭。
- 时间默认以秒为单位，也可以带单位：`90`、`90s`、`5m`、`1h`。BFD 的时间必须带单位，例如 `300ms`。
- 每个协议都写成 `<类型> <名称> { ... }`，名称不能重复。所有协议都可以加 `disabled;`。

## 全局设置

```iris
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

函数和过滤器的写法见[过滤器语言](./filters)。

## 地址族

与路由表交换路由的协议都有一个 `ipv4` 或 `ipv6` 块，只写 `ipv4;` 表示全部用默认值。`bgp`、`babel`、`ldp`、`l3vpn`、`isis` 和 `rift` 可以同时写两个，其他协议每个地址族单独写一个。

```iris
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
