# Iris 是什么

Iris 与其他路由器交换路由，并把最优的路由写进 Linux 的路由表，由内核转发报文。

## 工作方式

Iris 的一切都围绕路由表展开：

1. `bgp`、`ospf` 等**协议**从邻居学习路由，`static` 和 `direct` 则加入本机的路由。
2. **路由表**用 `receive from` 写明接收哪些路由，过滤器还可以顺便修改它们。路由表由自己创建，通常 IPv4 和 IPv6 各一张。
3. 路由表为每个前缀选出**最优路由**：先比较 `preference`（优先级），再按各协议自己的规则比较。
4. 路由表用 `send to` 写明把哪些最优路由传出去。对 `bgp` 来说，这就是邻居能收到的路由；对 `kernel` 来说，这就是 Linux 转发时使用的路由。

```iris
bgp peer {
    local as 65001;
    neighbor 192.0.2.2 as 65002;
    ipv4;
}

table main4 ipv4 {
    receive from peer all;
    send to peer static;
}
```

路由表里没有写的就不会发生。

多个协议都有同一个前缀时，优先级高的胜出。默认值如下：

| 配置块 | 优先级 | 配置块 | 优先级 |
| :--- | ---: | :--- | ---: |
| `direct` | 240 | `rift` | 125 |
| `nhrp` | 210 | `rip` | 120 |
| `static` | 200 | `isis` | 115 |
| `aggregate` | 190 | `bgp`、`l3vpn` | 100 |
| `rsvp` | 170 | `kernel` | 10 |
| `ospf` | 150 | | |
| `babel` | 130 | | |

## 两个程序

- `irisd` 是守护进程，读取 `/etc/iris/iris.conf`。
- `irisctl` 用来查看守护进程的状态，以及让它重新读取配置。两者通过套接字 `/run/iris/iris.ctl` 通信。

用法见[命令](../reference/commands)。

## 成熟度

Iris 还很年轻，没有在公网上长期运行过。BGP（包括 VPN 和 EVPN）、OSPF、IS-IS、Babel、RIP、LDP、VRRP、PIM、MSDP、NHRP 和 PCEP 与 FRR 10.3 做过互通测试。RIFT、RSVP-TE、SR 策略、ASPA 和 BGPsec 只在运行 Iris 的路由器之间测试过。建议先在不重要的机器上试用。

已经实现和尚未实现的内容见[协议与 RFC](../reference/rfcs)。
