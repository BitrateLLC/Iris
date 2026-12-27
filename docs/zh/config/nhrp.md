# NHRP

在有多个对端的隧道里，路由器向服务器登记自己，并向它查询其他路由器的位置，从而可以直接互发报文（RFC 2332）。配合 `redirect` 使用，就是通常所说的 DMVPN 第三阶段。隧道需要自行创建：

```bash
ip link add gre1 type gre local 192.0.2.2 key 42 ttl 64
ip addr add 10.255.0.2/32 dev gre1
ip link set gre1 up mtu 1400
```

```iris
nhrp spokes {                            # 服务器上不写 `server`，而是写 `redirect;`
    interface gre1;
    server 10.255.0.1 at 192.0.2.1;      # 服务器在隧道内的地址，以及它的外部地址
    password "secret";                   # 最长 8 字节，明文发送
    holding-time 7200;                   # 默认值
}
kernel out { kernel-table 254; }   # 直达路由也由它写入内核：RTS_NHRP

table main4 ipv4 {
    receive from spokes all;             # 每个块一种地址族
    send to out all;
}
```

- 到其他路由器后方网络的路由要由别处提供：经由隧道的 BGP，或指向服务器的静态路由。
- 写了 `redirect` 的服务器发现报文经由自己绕路时，会通知发送方。发送方随后查询直达的路径，并得到一条相应的路由。`shortcut off;` 表示忽略这类通知。该功能需要 `nf_tables` 和 `nft_log` 模块。
- `peer 10.255.0.9 at 192.0.2.9;` 用于不支持 NHRP 的路由器，`unique;` 防止其他路由器占用本机的地址，`source` 指定本机的外部地址。
- 隧道外部只支持 IPv4。**NHRP 不做任何加密**，需要加密请使用 IPsec。
