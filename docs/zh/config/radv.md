# 路由器通告

IPv6 主机靠路由器通告找到路由器并获得地址（RFC 4861）。

```iris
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
