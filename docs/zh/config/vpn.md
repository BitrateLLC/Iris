# VPN

## L3VPN

**L3VPN**（RFC 4364、RFC 4659）通过 BGP 把多台路由器上的 VRF 连接起来。路由所带的 *target* 说明它属于哪个 VPN。*路由区分符* `rd` 只用来区分不同 VPN 中的相同前缀，每台路由器上的每个 VRF 都应使用不同的值。

```iris
mpls { interfaces eth0; }                # 通往其他路由器的接口
direct red-links { vrf red; }
kernel red-out { vrf red; kernel-table 10; }
l3vpn red {
    vrf red;                             # 需自行创建：`ip link add red type vrf table 10`
    rd 10.0.0.1:1;
    target 65001:1;                      # 也可分别写 receive-target 和 send-target；可以重复
}
bgp pe2 {
    local 10.0.0.1 as 65001;
    neighbor 10.0.0.2 as 65001;
    vpn;                                 # 只要其中一种地址族时写 `vpn ipv4;`
    # route-targets;                     # 只发送对方需要的路由（RFC 4684）
    ipv4;
}

table red4 ipv4 {
    receive from red-links all;
    receive from red all;
    send to red-out bgp;
    send to red direct;                  # 通告给其他路由器的路由；还可以写 IPv6 表
}
table main4 ipv4 {
    receive from pe2 nothing;
}
```

- 其他路由器的路由进入路由表后，来源是 `bgp`。`irisctl show bgp` 列出全部这类路由，包括没有任何 VRF 需要的。会话经由 IPv6 时，FRR 10.3 才能使用 VPN 的 IPv6 路由。
- 报文需要有一条带标签的路径到达对方路由器：由 LDP、分段路由、RSVP 或 SR 策略提供，或者双方直连。如果你确定沿途的路由器都会转发带标签的报文，可以在 `l3vpn` 块里写 `without-tunnels;` 跳过这项要求。
- 写了 `srv6-sid fc00:1::46;` 时，报文发往这个段，而不使用标签（RFC 9252）。这个段必须写在 `srv6 { ... }` 里，例如 `end-dt46 table 10`，并且 `bgp` 块要写 `srv6;`。
- 跨 AS 有三种方式。可以把双方的 VRF 背靠背相连，互相把对方当作客户（option A）；也可以由边界路由器换成自己的标签后再传递 VPN 路由（option B）：按下例写 `vpn next-hop-self;`，并把接口写进 `mpls { interfaces ...; }`；还可以让边界只交换通往各路由器的带标签路由（`labeled;`），再由这些路由器通过 `multihop` 直接交换 VPN 路由（option C）。

```iris
bgp other-as {                           # 通往另一个 AS
    local 192.0.2.1 as 65001;
    neighbor 192.0.2.2 as 65002;
    vpn next-hop-self;
    ipv4;
}

table main4 ipv4 {
    receive from other-as nothing;
}
```

## EVPN

**EVPN**（RFC 7432、RFC 8365）通过 VXLAN 连接以太网。每台主机的位置由 BGP 通告，不需要靠泛洪来发现。相关设备需要自行创建：

```bash
ip link add br10 type bridge
ip link add vx10 type vxlan id 10 local 10.0.0.1 dstport 4789 nolearning
ip link set vx10 master br10 up
ip link set br10 up
```

```iris
evpn lan { as 65001; }                   # 每个网络的 target 是 65001:<网络编号>
bgp leaf2 {
    local 10.0.0.1 as 65001;
    neighbor 10.0.0.2 as 65001;
    evpn;
    ipv4;
}

table main4 ipv4 {
    receive from leaf2 nothing;
}
```

- Iris 使用所有设置了 `local` 地址并加入了网桥的 VXLAN 设备，可以用 `interface vx*;` 限定范围。`vni 10 { rd …; target …; vlan 10; }` 块为某个网络单独设置。网桥包含多个 VLAN 时必须写 `vlan`，并且每个 VLAN 使用一个 VXLAN 设备。
- `advertise-gateway;` 还会通告本机在这些网络中的地址。所有路由器都使用相同地址时不要开启。
- 要在网络之间路由，或通过 EVPN 传递 IP 前缀（RFC 9135、RFC 9136），请为 VRF 单独准备一个 VXLAN 设备，把它加入属于该 VRF 的网桥，并在 `l3vpn` 块里用 `vxlan vx1000;` 指定它，代替标签。此时 `bgp` 块里只需要 `evpn;`。
- `multicast-proxy;` 只把组播发给有主机通过 IGMP 或 MLD 请求过的路由器（RFC 9251）。使用 VXLAN 时需要 Linux 6.4 或更高版本，并且网桥要设置 `mcast_querier 1`。
- 不支持多个网络共用一个 VXLAN 设备。

## 一台主机连接多台路由器

**一台主机连接多台路由器**（multihoming）：在主机看来这是一组聚合链路，在每台路由器上则是一个网桥端口，各路由器用相同的编号标识它。

```iris
evpn lan {
    as 65001;
    multicast-proxy;                     # 只发往有主机需要的地方
    segment bond0 {                      # 通往主机的链路
        esi 03:44:38:39:ff:ff:01:00:00:01;   # 链路上的所有路由器必须相同
        # single-active;                 # 同一时间只有一台路由器使用该链路
        # election preference 100;       # 或 `modulo`（默认）、`highest-weight`
    }
}
```

由哪台路由器把广播等报文发给主机，由这些路由器协商决定（RFC 8584），`election` 指定协商方式。使用 `single-active` 时，主机一侧不能把这些链路聚合（LACP）。一台路由器恢复后，最多需要三秒才能完成协商。发往未知主机的报文可能在这种链路上重复到达。FRR 在 Linux 上未当选时也不会停止发送这类报文，所以不要让它和 Iris 共用一条链路。

## 基于 MPLS 的 EVPN

**基于 MPLS 的 EVPN** 不需要 VXLAN 设备，但每个网络需要一对虚拟接口，其中一个加入网桥。与 L3VPN 一样，需要有带标签的路径到达其他路由器；这里也可以写 `without-tunnels;`。

```bash
ip link add ev100 type veth peer name ev100-br
ip link set ev100-br up
ip link set ev100 master br100 up
```

```iris
mpls { interfaces eth0; }
evpn lan { as 65001; network 100 { mpls ev100; } }
```
