# MPLS

内核需要 `mpls_router` 和 `mpls_iptunnel` 两个模块。Iris 不会加载它们，请用 `modprobe -a mpls_router mpls_iptunnel` 加载；写进 `/etc/modules-load.d` 下的文件则每次开机自动加载。`irisctl show mpls` 列出本机的所有标签及其用途。

```iris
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

## LDP

**LDP**（RFC 5036、RFC 7552）为下一跳在这些接口上的每条路由分配标签。路由本身要由其他协议提供，例如 OSPF。

```iris
ldp core {                               # 只能有一个
    interface eth* { hold-time 15; hello-interval 5; }
    neighbor 10.0.0.2 { password "secret"; }   # 写对方的 router ID；使用 TCP MD5
    keepalive-time 180;
    prefer-ipv4;                         # 两种地址族都可用时，会话优先走 IPv4
    targeted;                            # 接受非直连路由器发起的会话
    ipv4 {
        transport-address 10.0.0.1;      # 默认为 router ID，IPv6 则为一个全局地址
    }
}

table main4 ipv4 {
    send to core where net.len = 32;     # 把哪些路由的标签发给邻居
}
table main6 ipv6 {
    send to core all;
}
```

两个地址族的表都写了时，会话走 IPv6。如果链路上只有 IPv4 地址，双方都要写 `prefer-ipv4`，否则会话无法建立。

邻居在直连链路上自动发现；OSPF 的 `fast-reroute` 还会与更远的路由器建立会话。修改任何选项都会重启该协议。不支持环路检测和 Downstream on Demand。

`irisctl graceful-restart` 会保留标签，支持 RFC 3478 的邻居会继续使用它们。邻居重启时 Iris 也会这样做，最长两分钟。

## OSPF 分段路由

**OSPF 分段路由**（RFC 8665、RFC 8666）效果相同，但不需要额外的协议，两个版本都可用。网络中的所有路由器都要支持它。

```iris
ospf core {
    segment-routing {
        global-block 16000-23999;        # 默认值；最好所有路由器都一样
        prefix-sid 10.0.0.1/32 index 1;  # 本机的一个地址；index 在全网不能重复
        # ... index 1 no-php;            # 标签一直保留到本机；也可写 `explicit-null`
    }
    area 0 { interface eth0; interface lo; }
}

table main4 ipv4 {
    receive from core all;
}
```

这样发往 10.0.0.1 的报文就使用标签 16001。外部路由没有自己的标签。要走最短路径以外的路径，见[流量工程](./traffic-engineering)。

## 带标签的 BGP

**带标签的 BGP**（RFC 8277）：在 `ipv4` 或 `ipv6` 块里写 `labeled;`，就会交换带标签的路由，而不是普通路由。邻居也要有同样的设置。通往这类邻居的接口必须写在 `mpls { interfaces ...; }` 里。每条路由只有一个标签，IPv6 路由必须使用 IPv6 下一跳（不支持 6PE）。

在 `bgp` 块里写 `segment-routing { global-block 16000-23999; prefix-sid 10.0.0.1/32 index 1; }` 后，带标签的路由还会携带标签的编号（RFC 8669），这样同一前缀在所有路由器上的标签都相同。OSPF、IS-IS 和 BGP 可以共用同一个标签块。

如果内核拒绝带多个下一跳的标签路由（Linux 6.19 就是这样），Iris 只使用其中第一个。
