# 配置示例

每个示例都是一份完整的配置，其中的地址和 AS 号只是占位。使用前请用 `irisd -p -c <文件>` 检查自己的配置。

## 接入两家上游

向两家上游宣告自己的前缀，优先使用第一家的路由，并让经过第二家的路径在外界看来更长。

```iris
router-id 192.0.2.1;

let OWN_AS = 65001;
let OWN_NETS = [ 203.0.113.0/24 ];

rpki validator { server 127.0.0.1 port 3323; }
bfd sessions { }
kernel linux4 { kernel-table 254; }
static own { route 203.0.113.0/24 blackhole; }

function is_bogon() -> bool {
    return net ~ [ 0.0.0.0/8+, 10.0.0.0/8+, 100.64.0.0/10+, 127.0.0.0/8+, 169.254.0.0/16+,
                   172.16.0.0/12+, 192.0.2.0/24+, 192.168.0.0/16+, 198.18.0.0/15+,
                   198.51.100.0/24+, 203.0.113.0/24+, 224.0.0.0/3+ ];
}
function check() -> bool {
    if net.len < 8 || net.len > 24 || is_bogon() then return false;
    if bgp_path.len > 64 then return false;
    return roa_check() != ROA_INVALID;
}
filter from-main {
    if !check() then reject;
    bgp_local_pref = 200;
    accept;
}
filter from-backup {
    if !check() then reject;
    bgp_local_pref = 100;
    accept;
}
filter to-main { if net ~ $OWN_NETS then accept; reject; }
filter to-backup {
    if net !~ $OWN_NETS then reject;
    bgp_path.prepend($OWN_AS);
    bgp_path.prepend($OWN_AS);
    accept;
}

template bgp transit {
    local as $OWN_AS;
    role customer;
    rpki-reload;
    bfd;
}
bgp main from transit {
    neighbor 198.51.100.1 as 65010;
    ipv4 { accept-limit 1500000 action restart; }
}
bgp backup from transit {
    neighbor 198.51.100.5 as 65020;
    ipv4 { accept-limit 1500000 action restart; }
}

table main4 ipv4 {
    receive from own all;
    receive from main filter from-main;
    receive from backup filter from-backup;
    send to linux4 all;
    send to main filter to-main;
    send to backup filter to-backup;
}
```

- `role customer` 表示自己是对方的客户。这样即使过滤器写错，一家上游的路由也不会泄漏给另一家（RFC 9234）。
- `check` 拒绝不该出现在公网上的前缀、过长的 AS 路径，以及 RPKI 判定为错误的路由。它需要一个验证器（例如 Routinator），在本机 3323 端口提供 RPKI-to-Router 服务。验证器的数据加载完之前，所有路由都算未知，会被放行。
- 验证器的数据变化后，`rpki-reload` 会重新执行过滤器。
- 会话里的 `bfd;` 需要有 `bfd` 块才会生效，哪怕块是空的；邻居也要开启 BFD。

## dn42 {#dn42}

[dn42](https://dn42.dev) 是一个用于实验的私有网络，大多由 WireGuard 隧道组成。示例中的邻居只有链路本地地址，IPv4 路由也用它作为下一跳（`extended-next-hop`）。

```iris
router-id 172.20.0.1;

let OWN_AS = 4242420001;
let OWN_NET = 172.20.0.0/26;
let OWN_NET6 = fd00:1234:5678::/48;

rpki dn42 { server 127.0.0.1 port 8282; refresh 10m; }

kernel linux4 {
    kernel-table 254;
    preferred-source 172.20.0.1;
}
kernel linux6 {
    kernel-table 254;
    preferred-source fd00:1234:5678::1;
}
static own4 { route 172.20.0.0/26 unreachable; }
static own6 { route fd00:1234:5678::/48 unreachable; }

filter dn42-in4 {
    if net ~ $OWN_NET then reject;
    if net !~ [ 172.20.0.0/14{21,29}, 172.20.0.0/24{28,32}, 172.21.0.0/24{28,32},
                172.22.0.0/24{28,32}, 172.23.0.0/24{28,32}, 172.31.0.0/16+, 10.100.0.0/14+,
                10.127.0.0/16+, 10.0.0.0/8{15,24} ] then reject;
    if roa_check() != ROA_VALID then reject;
    accept;
}
filter dn42-in6 {
    if net ~ $OWN_NET6 then reject;
    if net !~ [ fd00::/8{44,64} ] then reject;
    if roa_check() != ROA_VALID then reject;
    accept;
}

template bgp dn42-peer {
    local as $OWN_AS;
    extended-next-hop;
    rpki-reload;
    enforce-first-as;
    ipv4 {
        accept-limit 10000 action block;
    }
    ipv6 {
        accept-limit 10000 action block;
    }
}

bgp peer1 from dn42-peer { neighbor fe80::2%wg-peer1 as 4242420002; }
bgp peer2 from dn42-peer { neighbor fe80::3%wg-peer2 as 4242420003; }

table main4 ipv4 {
    receive from own4 all;
    receive from dn42-peer filter dn42-in4;
    send to linux4 bgp;
    send to dn42-peer static, bgp;
}
table main6 ipv6 {
    receive from own6 all;
    receive from dn42-peer filter dn42-in6;
    send to linux6 bgp;
    send to dn42-peer static, bgp;
}
```

- 邻居的链路本地地址后面用 `%` 接上接口名。`wg-peer1` 自身也要有链路本地地址；WireGuard 的 `AllowedIPs` 要放行所有地址，并设置 `Table = off`，不让 WireGuard 自己添加路由。
- `preferred-source` 是本机在 dn42 里使用的地址，必须配置在某个接口上：

  ```bash
  ip link add dn42 type dummy
  ip addr add 172.20.0.1/32 dev dn42
  ip addr add fd00:1234:5678::1/128 dev dn42
  ip link set dn42 up
  ```

- **在收到 ROA 之前，`roa_check() != ROA_VALID` 会拒绝所有路由。** ROA 由 StayRTR 之类的程序提供，它读取 dn42 的 ROA 文件，这里监听 8282 端口。如果 `show protocols` 显示 `rx:900`，`show route` 却是空的，先看 `rpki` 那一行。
- 有多个邻居时，一个邻居的路由会转发给其他邻居。只想宣告自己的前缀就写 `send to dn42-peer own4;`，IPv6 表里写 `own6`。

## 内部网络

OSPF 负责网络内部的路径，iBGP 负责分发外部路由。这台路由器是路由反射器，其他路由器只需要与它建立会话，彼此之间不必建立。

```iris
router-id 10.0.0.1;

let OWN_AS = 65001;

bfd sessions { }
kernel linux4 { kernel-table 254; }

ospf core {
    area 0 {
        interface lo { passive; }
        interface eth1 { network-type ptp; bfd; }
        interface eth2 { network-type ptp; bfd; }
    }
}

template bgp clients {
    local 10.0.0.1 as $OWN_AS;
    rr-client;
    ipv4 { next-hop-self ebgp; }
}
bgp r2 from clients { neighbor 10.0.0.2 as $OWN_AS; }
bgp r3 from clients { neighbor 10.0.0.3 as $OWN_AS; }

table main4 ipv4 {
    receive from core all;
    receive from clients all;
    send to linux4 all;
    send to clients bgp;
}
```

其他路由器使用同样的 `ospf` 块，再加一个会话，不写 `rr-client`：

```iris
bgp rr {
    local 10.0.0.2 as 65001;
    neighbor 10.0.0.1 as 65001;
    ipv4 { next-hop-self ebgp; }
}

table main4 ipv4 {
    receive from rr all;
    send to rr static, bgp;
}
```

- 会话使用 `lo` 上的地址，某条链路断开时它们仍然可达。`interface lo { passive; }` 负责把这些地址告诉全网。
- 其他路由器不知道边界上的网络，所以 `next-hop-self ebgp` 把来自其他 AS 的路由的下一跳改成本机。

## 局域网网关

两台路由器共用地址 10.0.2.1 和 2001:db8:2::1，平时由优先级高的那台持有，它失效后由另一台接管。IPv6 主机会自动得知网关和 DNS 服务器。

```iris
router-id 10.0.2.2;

vrrp gw4 { interface eth1; vrid 5; address 10.0.2.1; priority 150; }
vrrp gw6 { interface eth1; vrid 5; address 2001:db8:2::1; priority 150; }

radv lan {
    interface eth1 {
        vrrp 5;
        dns-server 2001:db8:1::53;
        dns-search example.org;
    }
}
```

另一台路由器的配置相同，只是 `router-id` 用自己的，并写 `priority 100`。两台都要在 `eth1` 上有自己的地址，并[开启转发](./installation#开启内核转发)。
