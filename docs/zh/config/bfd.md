# BFD

BFD（RFC 5880）能在不到一秒内发现邻居已经失联。

```iris
bfd peers {
    listen 0.0.0.0 port 3784;            # 默认值
    neighbor 10.0.0.2 { min-tx 300ms; min-rx 300ms; multiplier 3; }
    neighbor 10.0.0.3 { echo; min-tx 50ms; }   # 没有 BFD 的邻居，见下文
    authentication meticulous-sha1 key 1 "secret";   # 也可以写在 `neighbor` 块里
}
```

## 供其他协议使用

BGP、OSPF、IS-IS 和 RIFT 用 `bfd;` 请求建立 BFD 会话。**配置里有 `bfd` 块时这些会话才会运行**，块可以是空的；用 `irisctl show bfd` 查看。[VRF](./vrf) 里需要另外写一个带 `vrf` 的 `bfd` 块。

```iris
bfd sessions { }

bgp peer {
    local as 65001;
    neighbor 192.0.2.2 as 65002;
    bfd;
    ipv4;
}

table main4 ipv4 {
    receive from peer nothing;
}
```

邻居也要开启 BFD。

## 认证

| 类型 | 密码 |
| :--- | :--- |
| `simple key N "…"`、`md5`、`meticulous-md5` | 最长 16 字节 |
| `sha1`、`meticulous-sha1` | 最长 20 字节 |

双方的类型、密钥编号和密码都必须一致，验证不通过的报文会被丢弃。

写在 `bfd` 块里的设置也用于 BGP 和 OSPF 请求建立的会话。meticulous 类型的每个报文都会改变序列号，旧报文无法重放。

## 查询模式

在 `bfd` 块或 `neighbor` 块里写上 `demand 30s;` 后，会话建立完成时 Iris 会让对方停止发送报文（RFC 5880 6.6），只每隔 30 秒查询一次对方是否还在。发现故障也就需要这么久。

## 没有 BFD 的邻居

邻居没有 BFD 但会转发报文时，同样可以监测：在它的 `neighbor` 块里写上 `echo;`，Iris 会把目的地址为自己的报文发给邻居，邻居再像转发普通流量一样送回来（RFC 9747）。这只适用于直连的以太网。Iris 根据邻居的地址查找接口，也可以用 `interface <name>;` 指定，例如使用链路本地地址时。BGP 和 OSPF 请求的是普通会话，不会使用这种方式。
