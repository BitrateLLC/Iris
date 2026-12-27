# RIP

IPv4 使用版本 2（RFC 2453），IPv6 使用 RIPng（RFC 2080）。适合小型网络：路由最长只能经过 15 跳。

```iris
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
}

table main4 ipv4 {
    receive from lan all;
    send to lan static;                  # 或 IPv6 表
}
```

`authentication` 还可以写 `simple "…"`（最长 16 字节，明文发送）、`md5 key N "…"` 或 OSPF 支持的其他 HMAC 类型。写多行时，Iris 用第一个签名，接受其中任何一个。过滤器可以读写 `rip_metric` 和 `rip_tag`。
