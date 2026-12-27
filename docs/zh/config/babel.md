# Babel

```iris
babel mesh {
    interface eth0;                      # 自动发现该接口上的邻居，见下文
    interface "wg*" { rx-cost 200; }     # 默认 96
    hello-interval 4;
    update-interval 16;
    authentication hmac-sha256 "secret"; # 可以写多条，见下文
}

table main4 ipv4 {
    receive from mesh all;
    send to mesh direct, babel;          # 一个块可以同时处理两个地址族
}
table main6 ipv6 {
    receive from mesh all;
    send to mesh direct, babel;
}
```

## 邻居

Iris 通过组播在每个 `interface` 上发现邻居，接口按名称匹配到的第一行 `interface` 生效。接口需要有 IPv6 链路本地地址，可以在 Iris 运行时出现或消失。使用 WireGuard 时，只有允许的 IP 包含 `ff02::1:6/128` 才会转发这些组播包，邻居的链路本地地址也要在其中。

没有组播，或者某个邻居需要不同的开销时，直接写出邻居：`neighbor fe80::2 { interface wg0; rx-cost 96; }`。如果块里没有 `interface` 行，还要加上 `listen :: port 6696;`，这时 Iris 只和列出的邻居通信。没有配置 `authentication` 时，`interface` 上的任何设备都可以宣告路由。

在 `interface` 或 `neighbor` 块里写 `delay-cost 150 min 10ms max 120ms;` 可以优先选择延迟低的邻居（RFC 9616）。Iris 会测量往返时间，并按比例把 150 的一部分加到开销上：不超过 `min` 时不加，达到 `max` 时全部加上。10ms 和 120ms 是默认值。邻居也要支持这种测量，否则不会增加开销。

## 认证

| 类型 | 密码 |
| :--- | :--- |
| `hmac-sha1`、`hmac-sha256`、`hmac-sha384`、`hmac-sha512` 或 `blake2s128`，后接 `"…"`（RFC 8967） | 最长 255 字节 |

双方的类型、密钥编号和密码都必须一致，验证不通过的报文会被丢弃。

写了多条 `authentication` 时，发送时用全部密码签名，接收时任意一个通过即可。更换密码时，先在所有路由器上加上新密码，再逐台删除旧密码。`accept-unauthenticated` 会签名，但也接受没有签名的报文，用于在运行中的网络里逐步开启认证。

## 没有 IPv4 地址时的 IPv4 路由

IPv4 路由不要求邻居之间有 IPv4 地址。如果接口有前缀短于 /32 的 IPv4 地址，Iris 就把它作为下一跳宣告，否则宣告接口的 IPv6 地址（RFC 9229），这需要对方支持。

## 限定来源地址的路由

路由还可以限定报文的来源地址（RFC 9079），例如多个上游各自只接受自己分配的地址时。这种路由仅限 IPv6：在 `static` 块里写 `route ::/0 from 2001:db8:1::/48 via fe80::1 interface eth0;` 即可生成，Babel 和 `kernel` 块会像普通路由一样传递它。不支持该功能的邻居会忽略这些路由。
