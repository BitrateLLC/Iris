# SRv6

发往 `sid` 所列地址的报文按其后的动作处理（RFC 8986），带 `segments` 的路由则让报文依次经过这样的地址。内核需要开启 `CONFIG_IPV6_SEG6_LWTUNNEL`。`irisctl show srv6` 列出这些段。

```iris
srv6 {
    interfaces eth0;                     # 在这些接口上接收带分段路由头的报文
    sid fc00:1::1 end;                   # 继续前往下一个段；`end psp` 会提前去掉分段路由头
    sid fc00:1::2 end-x via 2001:db8::2 interface eth0;   # 同上，但经由这个邻居
    sid fc00:1::3 end-dx4 via 10.0.0.2;  # 解出 IPv4 报文并发往该地址；IPv6 用 `end-dx6`
    sid fc00:1::4 end-dt4 table 10;      # 解出报文后在某个 VRF 的路由表里查找
    sid fc00:1::6 end-dt6 table 254;     # IPv6 可用任意表；目的地址是本机时用 255
    sid fc00:1::7 end-dt46 table 11;     # 两种地址族都可以，同样要用 VRF 的表
}
```

- 其他路由器需要有到这些地址的路由。OSPF version 3 和 IS-IS 用 `locator` 通告（见下文）；使用其他协议时，发送一条 `static` 路由。
- `end-dt4` 和 `end-dt46` 需要一个使用该表的 VRF 设备（`ip link add ... type vrf table 10`），Iris 不会创建它。
- 这里的 `via` 后面不能写链路本地地址。
- `sid fc00:0:1:: end next-csid block 32 node 16;` 表示其他路由器可以压缩这个段（RFC 9800），`end-x` 也可以这样写。Linux 要求这两个数都是整字节。

## 通告段

**通告段**：OSPF version 3 告诉全网每台路由器有哪些段（RFC 9513），BGP 则说明一条路由对应哪个段（RFC 9252）。下面的例子让某个 VRF 的 IPv4 路由穿过只有 IPv6 的网络：

```iris
srv6 {
    interfaces eth0;
    sid fc00:1::1 end;
    sid fc00:1::46 end-dt46 table 10;
}
ospf core {
    version 3;
    area 0 {
        locator fc00:1::/48;             # 段所在的前缀，可以写多条
        interface eth0;
        interface lo;
    }
}
kernel linux6 { kernel-table 254; }
bgp other-end {
    local 2001:db8:f::1 as 65000;
    neighbor 2001:db8:f::2 as 65000;
    srv6;                                # 使用这个邻居通告的段
    extended-next-hop;                   # IPv4 路由使用 IPv6 下一跳
    ipv4 {
        srv6-sid fc00:1::46;             # 发往本机路由的报文送到这个段
    }
}

table main6 ipv6 {
    receive from core all;
    send to linux6 ospf;
}
table main4 ipv4 {
    receive from other-end all;
    send to other-end static;
}
```

- `locator` 是包含 `sid` 地址的前缀。OSPF 同时把它作为普通网络通告，所以不支持 SRv6 的路由器也能转发这些报文。发往其中未使用地址的报文会被丢弃。
- `end-x`、`end-dx4` 和 `end-dx6` 段随通往对应邻居的链路一起通告。链路上有多个邻居时，只有 `via` 后的地址是某个邻居以 `/128` 通告的地址，Iris 才能认出是哪一个。
- OSPF 和 IS-IS 把其他路由器的段用于备份路径和灵活算法。`ospf` 块里写了 `link-state;` 时，`irisctl show link-state` 会列出这些段。
- 写上 `srv6;` 后，BGP 路由的报文会外加一层 IPv6 头，发往路由所带的段。路由表里要有到这个段的路由（例如来自 OSPF），并且内核主表里也要有；否则这条 BGP 路由不可达。
- `srv6-sid` 指定 `sid` 列表里能解出该地址族报文的一项：`end-dt4`、`end-dx4`、`end-dt6`、`end-dx6` 或 `end-dt46`。它随下一跳为本机的路由一起通告，不能与 `labeled` 同时使用。
- 路由反射器会原样传递段。`srv6;` 只应该用于自己网络内的邻居：知道段地址的人可以把报文送进它背后的 VRF，所以要在网络边界过滤发往这些地址的报文。
- FRR 10.3 能识别 Iris 在普通路由里带的段，但它自己只在 VPN 路由里通告段：这种情况请使用 `l3vpn`。
