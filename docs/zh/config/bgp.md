# BGP

```iris
bgp upstream {
    local 192.0.2.1 as $MY_AS;           # 地址可省略
    neighbor 192.0.2.2 as 65002;         # 也可写 192.0.2.2 port 1790 as 65002，或 range 192.0.2.0/24 [as 65002]
    listen 0.0.0.0 port 179;             # 默认值
    passive;                             # 不主动连接
    hold-time 90;
    multihop 2;
    ttl-security;
    password "secret";                   # TCP MD5 签名（RFC 2385），最长 80 字节
    # tcp-ao hmac-sha256 key 1 "secret";  也可以改用这种（RFC 5925），见下文
    role customer;                       # provider、customer、peer、rs-server、rs-client（RFC 9234）
    bfd { min-tx 300ms; min-rx 300ms; multiplier 3; }   # 只写 `bfd;` 时为 100 毫秒和 3 次；OSPF 同样适用
    rpki-reload;
    damping {                            # 路由抖动抑制；只写 `damping;` 就使用下面这些默认值
        suppress 6000;                   # 惩罚值达到多少就抑制
        reuse 750;                       # 惩罚值降到多少就恢复使用
        half-life 15m;                   # 惩罚值减半所需的时间
        max-suppress-time 1h;
        # monitor-only;                  # 只报告哪些路由会被抑制，不真的抑制
    }
    # link-state;                        # 交换网络拓扑（BGP-LS），见“向其他程序提供拓扑”
    # srv6;                              # 把报文发往邻居通告的段，见“SRv6”
    # flowspec;                          # 交换针对报文的规则，见“流规则”
    # vpn;                               # 交换 VPN 路由，见“VPN”
    # evpn;                              # 同上，用于以太网
    # segment-routing { global-block 16000-23999; prefix-sid 10.0.0.1/32 index 1; }   # 见“MPLS”
    # sr-policy;                         # 交换 SR 策略，见“流量工程”
    # bgpsec;                            # 交换带签名的路径，见“RPKI、MRT 和 BMP”
    rs-client;
    rr-client;
    rr-cluster-id 10.0.0.1;
    enforce-first-as;
    allow-local-as 1;
    extended-next-hop;
    graceful-restart aware;              # on（默认）、off 或 aware：只协助邻居重启
    graceful-restart-time 120;
    graceful-notification;               # 收发大多数 NOTIFICATION 后也保留路由（RFC 8538）
    graceful-shutdown;                   # 给发出的路由打标
    honor-graceful-shutdown;             # 收到打标的路由时把 LOCAL_PREF 设为 0
    honor-blackhole;                     # 丢弃发往带 BLACKHOLE 标记的路由的流量（RFC 7999）
    # send-validation-state;             # 仅限 iBGP：把 RPKI 验证状态告诉邻居（RFC 8097）
    # long-lived-graceful-restart;       # 邻居失联后保留它的路由，作为最后的选择（RFC 9494）
    # long-lived-stale-time 1h;          # 请邻居保留多久
    extended-messages;                   # 单条消息最长 65535 字节（RFC 8654）
    prefer-older;                        # eBGP 路由条件相同时保留较早的那条（RFC 5004）
    # allow-as-sets;                     # 接收和发送含 AS_SET 的路径（RFC 9774）
    # previous-as 65009;                 # 邻居拒绝本地 AS 号时改用这个（RFC 7705）
    # send-hold-time 8m;                 # 这么久发不出数据就断开会话（RFC 9687）；0 表示不断开
    # label "type=transit";              # 告诉 BMP 采集器的邻居标签；可以写多条
    # confederation 65000;               # 对外显示的联盟 AS 号，代替本地 AS 号（RFC 5065）
    # confederation-member;              # 邻居属于同一个联盟
    # aigp originate;                    # on、off 或 originate（RFC 7311）

    ipv4 {
        receive-limit 5000 action disable;  # 路由过多时怎么办，见下文
        accept-limit 1000 action warn;
        send-limit 100;
        keep-filtered;
        next-hop-self;                   # on、off、ebgp 或 ibgp；后两种只针对从这类邻居学到的路由
        next-hop-keep;                   # 同上
        igp-table main4;                 # 通过这张表解析下一跳，见下文
        add-paths both;                  # rx, tx, both, off
        # labeled;                       # 带 MPLS 标签的路由（RFC 8277），见“MPLS”
        # srv6-sid fc00:1::46;           # 随路由通告这个段，见“SRv6”
        orf-receive;                     # 允许邻居决定向它发送哪些路由（RFC 5291）
        orf-send 10.0.0.0/8 max 24;      # 请邻居只发这些前缀；可以写多条
    }
    ipv6 {
        next-hop-address 2001:db8::1;    # 只能用在写在后面的那个地址族
    }
}

# 多个会话共用的选项；会话自己写的优先。
template bgp ibgp {
    local as $MY_AS;
    ipv4 { next-hop-self; }
}
bgp rr1 from ibgp { neighbor 10.0.0.2 as $MY_AS; }

table main4 ipv4 {
    receive from upstream filter upstream-in;
    receive from ibgp all;
    send to upstream static;
    send to ibgp all;
}
table main6 ipv6 {
    receive from upstream all;
}
```

`local` 地址和邻居地址必须属于同一地址族。

`ipv4` 和 `ipv6` 的选项互不影响。模板里有同样的块时，两边的选项合并，以会话自己写的为准。

## 邻居

邻居使用链路本地地址时，要在 `%` 后面写上接口名，例如 `neighbor fe80::1%wg0 as 65002;`。它通告的链路本地下一跳也会走这个接口。不同接口上的邻居可以使用相同的链路本地地址。不写接口时，Iris 无法主动连接，只能等对方连过来。

使用 `range` 时，Iris 等待该前缀内的邻居连接，数量不限。每个邻居都有自己的会话，沿用该配置块的选项和过滤器，在 `irisctl show protocols` 中显示为 `<名称>/<地址>`；连接断开几秒后，会话自动消失。用 `external` 代替 AS（例如 `neighbor 192.0.2.2 external;`）时，接受除本机 AS 以外的任何 AS。`range` 不写 `as` 时会接受任何 AS，因此要留意路由表与它交换哪些路由。多个配置块可以监听同一个地址和端口：邻居优先归入写明其地址的配置块，否则归入匹配前缀最长的 `range`。

## 下一跳

从 iBGP 邻居和 `multihop` 邻居学到的路由，下一跳通常不在直连子网内。Iris 会在该地址族的路由表中查找下一跳；设置了 `igp-table` 时则在那张表中查找。找不到去往下一跳的路由时，相应的路由不会被使用。

开启 `extended-next-hop` 后，IPv4 路由可以使用 IPv6 下一跳。如果 `ipv4` 块里写了 `igp-table`，这类下一跳会使用 `ipv6` 块里的 `igp-table`；没有写就使用会话的 IPv6 表，会话没有 IPv6 表时使用 IPv6 主表。

## 限制路由数量

有三种限制可以防止路由过多，每种都可以用 `action` 指定处理方式：

- `receive-limit` 统计邻居发来的路由，在过滤器之前计数；`accept-limit` 统计过滤器接受的路由；`send-limit` 统计发给邻居的路由。
- `block`（默认）丢弃超出限制的路由，`warn` 只记录日志。
- `restart` 断开会话，60 秒后重试，之后的间隔逐次延长，最长 5 分钟；`disable` 断开会话，直到执行 `irisctl restart <名称>`。这两种只能用于 BGP；其他协议只有 `accept-limit`。

## 路由抖动抑制

`damping`（RFC 2439，默认阈值按 RFC 7196）只能用于 eBGP，默认关闭。路由每被撤销一次，惩罚值加 1000；属性每变化一次，加 500；重新通告和会话断开都不加。惩罚值每过一个 `half-life` 减半。被抑制的路由不参与选路，也不会再通告出去；最后一次抖动后最多过 `max-suppress-time` 就会自动恢复。`irisctl show damping` 列出最近抖动过的路由，`irisctl restart <名称>` 清空该会话的抖动记录。开启 `monitor-only` 后只累计惩罚值，不抑制任何路由，会话状态里显示的是 `would damp:N` 而不是 `damped:N`。用 `irisctl configure` 开关 `damping` 或修改它的选项（包括 `monitor-only`）都不会重启会话；只要没有关闭 `damping`，抖动记录就会保留，按新选项该抑制或该恢复的路由会立即处理。每个会话最多保留 100000 条路由的记录，超出时先丢弃未被抑制、惩罚值最低的。

## 邻居重启

`graceful-notification`（RFC 8538）要求双方都开启 graceful restart，且邻居支持该功能。开启后，hold timer 超时和大多数导致会话中断的错误也不会清掉路由。以下情况仍会立即删除路由：执行 `irisctl disable` 或 `restart`、BFD 断开、邻居明确要求彻底断开（Hard Reset）。

`long-lived-graceful-restart` 可以是 `on`、`aware`（只协助邻居）或 `off`（默认），前提是开启了 `graceful-restart`。写 `on` 时，Iris 还会请邻居按 `long-lived-stale-time` 保留自己的路由。它对会话中的所有路由类型都有效，包括 VPN 路由。邻居在重启时间内没有回来时，它的路由会按它要求的时长继续保留，但只要有别的路由就不会选它，也只会通告给同样支持这个功能的邻居。带 `NO_LLGR` 团体字（`65535:7`）的路由会被删除。

## 密码

`password` 保护的是 TCP 连接本身，双方必须设成一样的；不一致时连接只会超时。修改它会重启会话。邻居地址相同的几个会话必须使用同一个密码。

`tcp-ao` 是 `password` 的后继，算法有 `aes-128-cmac`、`hmac-sha1`、`hmac-sha256`、`hmac-sha384` 和 `hmac-sha512`。它需要 Linux 6.7 以上且开启 `CONFIG_TCP_AO` 的内核，很多发行版没有开启。如果邻居发送用的密钥编号和它期望收到的不同，在密码后面写 `receive-id N`。更换密钥时，先在双方都把新密钥加为第二行，再在双方把它移到第一行，最后删除旧密钥。Iris 主动连接时总是用第一个密钥签名。修改密钥会重启会话。

## 出站路由过滤

`orf-send 前缀 [min N] [max N]` 请邻居只通告匹配的路由，省去先发送再拒绝的开销。这只是请求：邻居没有开启 `orf-receive`（RFC 5291 和 5292）时会忽略它，所以 `receive from` 后面的策略仍然要拒绝不需要的路由。不写 `min` 和 `max` 时只匹配该前缀本身；写了 `max` 就包含不超过该长度的更长前缀。开启 `orf-receive` 后，如果邻居声明要发过滤条件，在收到之前不会向它发送任何路由。

## 黑洞路由

`honor-blackhole` 会把收到的带 `65535:666` 团体字的路由装成黑洞路由，并加上 `no-export`。**`receive from` 后面的策略必须只接受属于该邻居的前缀**，否则它可以让任何人断网；同时要放行 /32、/128 这样的长前缀。

## 验证状态

`send-validation-state` 会给发出的每条路由附上源验证状态，ROA 变化时自动更新；本机没有任何 ROA 时，收到的状态原样转发。过滤器里可以用 `(ovs, ROA_VALID)`、`(ovs, ROA_UNKNOWN)`、`(ovs, ROA_INVALID)` 判断或设置，例如 `if (ovs, ROA_INVALID) ~ bgp_ext_community then reject;`。从 eBGP 收到的状态一律删除。

## 联盟

使用联盟时，`local as` 写成员 AS 号，`confederation` 写整个联盟的 AS 号。联盟内所有路由器都要写 `confederation`；邻居属于其他成员 AS 时，再加上 `confederation-member`。从这类邻居收到的路由按内部路由处理，LOCAL_PREF 和 MED 也会传给它们。

## AIGP

`aigp` 处理累计 IGP 度量，同一管理方的路由器可以用它比较跨越多个 AS 的路径。默认对 iBGP 邻居和联盟内的邻居开启，对其他邻居关闭并忽略它们发来的 AIGP 属性。`originate` 还会给没有这个属性的路由加上它，值取路由的 IGP 度量。过滤器可以读取和设置 `bgp_aigp`。**不要对其他网络开启它。**
