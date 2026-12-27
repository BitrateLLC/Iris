# MRT、BMP 与 BGP-LS

## MRT

定期把一张路由表写入文件（RFC 6396），可以用 `bgpdump` 等程序读取。

```iris
mrt dumps {
    table main4;
    file "/var/log/iris/%Y%m%d-%H%M.mrt";
    interval 1h;
    local-as $MY_AS;
}
```

## BMP

把 BGP 路由的变化实时上报给采集器（RFC 7854）。

```iris
bmp monitor {
    table main4;
    collector 192.0.2.20 port 11019;
    system-name "core1";
    local-as $MY_AS;
    loc-rib;                             # 同时上报路由表本身（RFC 9069）
    # adj-rib-in;                        # 同时上报邻居发来的路由（过滤之前）
    # adj-rib-out;                       # 同时上报发给邻居的路由（RFC 8671）
    # statistics-interval 5m;            # 上报路由数量（RFC 9972）
}
```

`bmp` 默认上报最优的 BGP 路由，每条归在来源邻居名下。`loc-rib` 会额外上报该表里所有来源的最优路由，归在一个单独的对等体（类型 3）名下；它要求设置 `local-as`。

`adj-rib-in` 和 `adj-rib-out` 上报使用该表的所有会话的消息，其中不含 Iris 不认识的属性。采集器处理不过来、积压的消息达到 64 MB 时，Iris 会断开连接并重新开始。

## 向其他程序提供拓扑

在 `ospf` 块和 `bgp` 块里都写上 `link-state;`，BGP 就会把 OSPF 知道的路由器、链路和前缀告诉邻居（BGP-LS，RFC 9552；分段路由信息依据 RFC 9085、RFC 9514）。控制器用这些信息计算路径。

```iris
ospf core { link-state instance 1; area 0 { interface eth0; } }   # 用于区分多个网络；默认 0
bgp controller {
    local as 65001;
    neighbor 10.0.0.9 as 65001;
    link-state;
    extended-messages;                   # 网络较大时使用
    ipv4;
}

table main4 ipv4 {
    receive from core all;
    receive from controller nothing;
}
```

`irisctl show link-state` 列出本机的拓扑和邻居发来的拓扑。后者只用于显示，不会使用，也不会转发给其他邻居。
