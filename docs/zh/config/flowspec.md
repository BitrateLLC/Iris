# 流规则

流规则说明如何处理某些报文，例如用来阻止攻击（RFC 8955、RFC 8956）。BGP 负责传播，Linux 可以执行。

```iris
flowspec rules {
    nftables;                            # 对经过本机的报文执行全部规则，包括邻居发来的
    rule {
        destination 192.0.2.0/24;
        protocol udp;                    # 名称或编号
        source-port 53 123;              # 其中之一
        length >=1000&<=1500 >4000;      # `&` 表示同时满足；也可以写成 1000-1500
        then rate 125000;                # 每秒字节数；超出的部分丢弃
    }
    rule {
        destination 2001:db8:1::/48;
        protocol tcp;
        tcp-flags syn&!ack;              # syn+ack：两个都置位；syn/ack：至少一个置位
        then discard;
    }
}
bgp upstream {
    local as 65001;
    neighbor 10.0.0.2 as 65000;
    flowspec;                            # 用于本会话的各个地址族
    ipv4;
}

table main4 ipv4 {
    receive from upstream all;
    send to upstream all;
}
```

## 条件

| 条件 | 取值 |
| :--- | :--- |
| `destination`、`source` | 一个前缀。IPv6 可以写成 `::1:0/64-112`，只比较第 64 到 111 位。 |
| `protocol` | 编号，或 `icmp`、`icmpv6`、`tcp`、`udp`、`gre`、`esp`、`ospf`、`sctp` |
| `port`、`destination-port`、`source-port` | TCP 和 UDP 的端口。`port` 表示源端口或目的端口。 |
| `icmp-type`、`icmp-code`、`length`、`dscp`、`flow-label` | 数字 |
| `tcp-flags` | `fin`、`syn`、`rst`、`psh`、`ack`、`urg`、`ece`、`cwr` |
| `fragment` | `dont-fragment`（不允许分片）、`later`（首片以外的分片）、`first`（首片）、`last`（末片） |

报文必须满足一条规则的全部条件，而每个条件后面的多个值只需满足一个。没有写前缀的规则需要 `family ipv4;` 或 `family ipv6;`。

## 动作

`then` 后面可以写一个或多个动作：`accept`、`discard`、`rate <每秒字节数>`、`packet-rate <每秒报文数>`、`mark <dscp>`、`sample`（把报文记入日志）、`redirect <地址>`（转给另一台路由器，RFC 10085）、`redirect <AS:编号>`（转入 VRF）和 `continue`。没有 `continue` 时，报文不再匹配其他规则。规则在文件中的先后顺序不起作用：按 RFC 的规定，更具体的规则优先。

## 邻居发来的规则

使用 `flowspec;` 时，其他 AS 的邻居只能针对本机经由该邻居到达的目的地址发布规则（RFC 9117）。其余规则显示为 `invalid`，既不执行也不转发，没有目的地址的规则也在其中。`flowspec unchecked;` 接受所有规则。对于同样的报文，配置文件中的规则优先于邻居的规则。会话断开后，该邻居的规则全部失效。过滤器对流规则不起作用。

## 规则如何生效

`nftables` 会创建表 `inet iris-flow`，在决定转发去向之前处理收到的报文，发给本机的报文也包括在内。Iris 退出时这张表随之删除，`irisctl graceful-restart` 期间则保留。`irisctl show flowspec` 列出全部规则，`nft list table inet iris-flow` 可以查看计数。如果其他程序删掉了这张表，用 `irisctl reload rules` 恢复。

`redirect <地址>` 按[主表](./index#tables)中去往这个地址的最佳路由转发报文，速率限制不再起作用。没有这样的路由时，规则当作没有写 `redirect`。其他 AS 的邻居只能指向与规则来自同一个 AS 的路由器，`flowspec unchecked;` 不做这项检查。只要求转发副本的团体属性仅传播给其他邻居。`redirect <AS:编号>` 需要一个导入该路由目标的 VRF，见 `l3vpn`；没有这样的 VRF 时，规则不生效。Iris 为此使用防火墙标记 0x1f100000 至 0x1f10ffff 和同编号的路由表，并添加优先级为 990 的策略规则（`ip rule`）。
