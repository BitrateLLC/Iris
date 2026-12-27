# RIFT

RIFT（RFC 9692）用于数据中心，其中每一层交换机都与上一层和下一层相连。每个节点知道自己下方的一切，对上方则只需要一条默认路由。某条链路断开时，上层节点会通告受影响的网络。

```iris
rift fabric {
    interface eth* { bandwidth 10000; }  # 单位是兆比特每秒，默认 100
    interface lo { passive; }
    authentication hmac-sha256 key 1 "secret";        # 用于邻居之间
    origin-authentication hmac-sha256 key 1 "secret"; # 用于确认网络信息的发布者
}

table main4 ipv4 {
    receive from fabric all;
    send to fabric static;
}
table main6 ipv6 {
    receive from fabric all;
}
```

- 只有顶层节点需要写 `level top-of-fabric;`，其他节点自动得出自己的层级。`level leaf;` 让节点固定在底层，`level leaf-to-leaf;` 还会使用底层节点之间的链路，写 0 到 24 的数字则直接指定层级。
- 按照标准的要求，顶层节点会丢弃发往未知目的地的报文：它们有一条 `unreachable` 默认路由。**如果顶层还有通往外部的出口，请在那里写 `discard-default off;` 并发送一条默认路由。**
- 向上的流量按 `bandwidth` 分配。`interface` 块里的 `metric` 可以降低某条链路的优先程度。
- `overload;` 表示不转发其他节点之间的流量。`flood-reduction off;`、`holding-time`、`lifetime`、`pod`、`hostname` 和 `system-id 0000.0000.0a00.0001;` 一般不需要写。
- 过滤器可以读写 `rift_metric` 和 `rift_tag`。使用 914 和 915 端口。BFD 要求链路上有 IPv4 地址；链路上没有 IPv4 地址时，IPv4 路由使用 IPv6 下一跳。

测试时没有其他 RIFT 实现可用，只将报文编码与 RFC 中的 schema 做了对照。

`irisctl show details <名称>` 显示 `rip`、`isis`、`rift`、`pim`、`nhrp`、`rsvp` 或 `pcep` 块的邻居和数据库。
