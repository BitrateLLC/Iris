# IS-IS

同时用于 IPv4 和 IPv6。它不经过 IP，直接在以太网上运行，所以不能用于 WireGuard 之类的隧道。

```iris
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
}

table main4 ipv4 {
    receive from core all;
    send to core static;
}
table main6 ipv6 {
    receive from core all;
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

## 分段路由与快速重路由

分段路由（RFC 8667、RFC 9352）、灵活算法和快速重路由与 OSPF 相同，只是选项直接写在 `isis` 块里：

```iris
isis core {
    area 49.0001;
    fast-reroute;                        # 为每条路由准备好备份路径
    segment-routing { prefix-sid 10.0.0.1/32 index 1; }   # 本机的一个地址；编号在全网不能重复
    locator fc00:1::/48;                 # 用于 SRv6；段来自 `srv6` 块
    interface eth* { network-type ptp; }
    interface lo { passive; }
}

table main4 ipv4 {
    receive from core all;
}
table main6 ipv6 {
    receive from core all;
}
```

`flex-algorithm` 的写法见[流量工程](./traffic-engineering)。只使用 SRv6 时，只有 IPv6 具备经由其他路由器的备份路径。邻居重启时（RFC 5306、RFC 8706），Iris 会保留它的路由；执行 [`irisctl graceful-restart`](../guide/operation#重启-iris) 时，邻居也会这样做。
