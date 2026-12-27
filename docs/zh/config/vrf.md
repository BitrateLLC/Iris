# VRF

在 `bgp`、`ospf`、`babel`、`bfd`、`static`、`direct` 或 `kernel` 块中写 `vrf <名称>;`，就只使用 Linux 中这个 VRF 的接口，连接也只经过这些接口。不同的 VRF 可以使用相同的地址。VRF 和其中的接口需要自行创建，并在这里为它准备单独的表：

```iris
direct blue-links { vrf blue; }
kernel blue4-out { vrf blue; kernel-table 10; }   # 编号用 `ip vrf` 查看
bfd blue-bfd { vrf blue; }               # 用于这个 VRF 中写了 `bfd;` 的会话
bgp blue-peer {
    vrf blue;
    local as 65001;
    neighbor 10.0.0.2 as 65002;
    bfd;
    ipv4;
}

table blue4 ipv4 {
    receive from blue-links all;
    receive from blue-peer all;
    send to blue4-out all;
    send to blue-peer all;
}
```

`vrf default;` 表示不属于任何 VRF 的部分。不写这个选项时，配置块能看到所有接口，但 BGP、BFD 和 Babel 只能收到 VRF 之外的邻居；如果 VRF 里有名称匹配的接口或相同的地址，请写上 `vrf default;`。`vrrp` 和 `radv` 本来就指定接口，接口可以在 VRF 里。用 `pipe` 连接两个 VRF 的表，可以让一方的路由在另一方可见。
