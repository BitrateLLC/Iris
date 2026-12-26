# 组播

PIM 稀疏模式（RFC 7761）把报文转发给一组主机，主机通过 IGMP 或 MLD 告诉路由器自己要接收什么。

```iris
pim groups {
    rendezvous-point 10.9.0.1 { group 239.0.0.0/8; }   # 不写块表示所有组；可以重复
    interface eth0;                      # 通往其他路由器
    interface eth1 { igmp; }             # 连接主机；IPv6 用 `mld`
    ipv4;                                # 每个块一种地址族
}
```

- 路由表（`ipv4 { table …; }`）里必须有到组播源和汇聚点（RP）的路由，包括直连网络，可以用 `direct` 提供。IP 转发需要自行开启。`rp_filter` 处于严格模式时可能丢弃报文。
- 所有路由器配置的汇聚点必须相同。对于 232.0.0.0/8 或 ff3x::/32（可用 `source-specific` 修改）中的组，由主机指定源，不需要汇聚点。
- 靠近主机的路由器会切换到离源最近的路径；`shortest-path off;` 则一直使用经过汇聚点的路径。
- `igmp` 和 `mld` 后面可以带块，选项有 `version`、`query-interval`、`response-interval`、`robustness` 和 `last-member-interval`。`interface` 的其他选项有 `dr-priority`、`hello-interval` 和 `passive`，整个块的选项有 `join-interval`、`keepalive` 和 `register-source`。
- 每种地址族只能有一个这样的块，最多使用 31 个接口，不能在 VRF 中运行。Iris 不会从其他路由器学习汇聚点（BSR），也不支持双向树。

## MSDP

**MSDP**（RFC 3618）让多个汇聚点互相告知各自的组播源。这样几台路由器就可以使用同一个汇聚点地址，大家各自使用最近的一台：

```iris
pim groups {
    rendezvous-point 10.9.0.100;         # 这也是本机的一个地址
    interface eth*;
    msdp {
        address 10.9.0.1;                # 只属于本机的地址
        originator 10.9.0.1;             # 其他路由器使用同一个汇聚点地址时必须写
        peer 10.9.0.2 { mesh-group all; password "secret"; }
    }
    ipv4;
}
```
