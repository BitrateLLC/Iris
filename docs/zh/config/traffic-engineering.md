# 流量工程

## 链路属性

**链路属性。** 除了开销之外，OSPF 和 IS-IS 还可以把链路的更多信息告诉所有路由器（RFC 3630、RFC 5305）。下面的各项功能以此为依据。

```iris
ospf core {
    traffic-engineering 10.0.0.1;        # 本机一个始终可用的地址
    area 0 {
        interface eth0 {
            te {
                metric 5;                # 默认等于开销
                groups 1 40;             # 0 到 255，含义由你决定
                srlg 7;                  # 编号相同的链路可能同时故障
                delay 100 200;           # 单位是微秒：最小值和最大值
                bandwidth 1000;          # 单位是兆比特每秒
                reservable 800;
            }
        }
    }
}

table main4 ipv4 {
    receive from core all;
}
```

## 灵活算法

**灵活算法**（RFC 9350）是另外的几套最短路径，例如延迟最小的路径。它们需要 OSPF 或 IS-IS 开启 `segment-routing` 或 SRv6：

```iris
ospf core {
    flex-algorithm 128 {                 # 128 到 255
        metric delay;                    # 或 igp、te
        exclude 1;                       # 链路组；还有 include-any、include-all 和 exclude-srlg
        priority 200;                    # 以优先级最高的定义为准
        prefix-metric;                   # 也用于区域之间
    }
    # flex-algorithm 128;                # 参与该算法，但由其他路由器来定义它
    segment-routing {
        prefix-sid 10.0.0.1/32 index 1;
        prefix-sid 10.0.0.1/32 index 101 algorithm 128;
    }
    area 0 { interface eth0 { te { delay 100; } } interface lo; }
}

table main4 ipv4 {
    receive from core all;
}
```

在 OSPF version 3 中，`locator fc00:1::/48 algorithm 128;` 对 SRv6 起同样的作用。这些算法不能穿过虚链路。

## SR 策略

**SR 策略**（RFC 9256）让带有某种颜色的路由走你指定的路径：

```iris
sr-policy paths {
    policy west {
        color 100;
        endpoint 10.0.0.9;               # 路由的下一跳
        path {
            segments 16002 16009 weight 3;   # 标签，第一个必须是本机已知的
            segments 16003 16009 weight 1;   # 也可以是 SRv6 段：fc00:2::1 fc00:9::1
        }
        path spare { preference 50; segments 16009; }   # 上面那条（100）不可用时使用
        # binding 900;                   # 带有这个标签的报文也走该策略；路径由 SRv6 段组成时，
        #                                # 也可以写一个段，例如 fc00:1::900
        # drop-if-invalid;               # 宁可丢弃报文，也不走其他路径
        # headend 10.0.0.2;              # 供另一台路由器使用，由 BGP 发给它
    }
}
bgp far-end {
    local as 65001;
    neighbor 10.0.0.9 as 65001;
    ipv4;
}

table main4 ipv4 {
    receive from far-end filter { bgp_ext_community.add((color, 0, 100)); accept; }
}
```

- `(color, 0, 100)` 中的第一个数字说明可以匹配哪些 endpoint：0 只匹配下一跳，1 还可以匹配同一地址族的 `0.0.0.0` 或 `::`，2 则两种地址族的都可以。
- 在 `bgp` 块里写 `sr-policy;` 会与邻居交换策略（RFC 9830），于是可以由控制器下发。`irisctl show sr-policy` 列出所有路径，并标明正在使用的路径。
- 在 SRv6 段后面写 `next-csid block 32 node 16`，会把多个段压缩进一个地址（RFC 9800）；`replace-csid block 48 node 0 function 16` 则使用另一种压缩方式。这些段本身必须支持压缩，见 [SRv6](./srv6)。

## RSVP-TE

**RSVP-TE**（RFC 3209）建立隧道，并让沿途的路由器为其预留带宽。所有路由器都要有 `rsvp` 块，还要在 OSPF 或 IS-IS 中写 `traffic-engineering`。

```iris
rsvp tunnels {
    interface eth* { bandwidth 800; }    # 这里可供隧道使用的带宽，单位是兆比特每秒
    hello 5;                             # 超过该时间的 3 到 4 倍没有响应，就认为邻居已断开
    tunnel west {
        to 10.0.0.9;
        bandwidth 100;
        priority 6 3;                    # 抢占带宽和保住带宽的优先级：0 最高，7 最低
        path 10.0.0.2 loose 10.0.0.5;    # 经过这些路由器；不写则自动计算
        exclude 1;                       # 链路组；还有 include-any 和 include-all
        fast-reroute node bandwidth;     # 还要绕过下一台路由器，并保证带宽
        route 10.20.0.0/16;              # 除发往隧道终点的报文外，还有哪些走隧道
    }
}

table main4 ipv4 {
    receive from tunnels all;
}
```

下一跳是隧道终点的 BGP 路由也会走隧道。隧道只能承载 IPv4。

- 写了 `fast-reroute;`（RFC 4090）时，沿途每台路由器都会建立一条绕过下一条链路的旁路隧道；加上 `node` 则尽可能绕过下一台路由器。发生故障时，报文立即改走旁路，随后由隧道起点另找更好的路径。路由器根据 OSPF 或 IS-IS 的 `traffic-engineering` 信息计算旁路。`bandwidth` 表示优先使用能满足隧道带宽的旁路。一条旁路供多条隧道共用，不支持为每条隧道单独建立（一对一备份）。
- 接口断开或 `hello` 没有响应时才会发现故障，所以 `hello` 应设得小一些。
- 如果邻居支持，消息会带编号，重发到对方收到为止，此后几乎不再重复发送（RFC 2961、RFC 8370）。`refresh-reduction off;` 关闭这一功能。`node-hello 9;` 是检查非直连路由器的间隔。
- `irisctl show details <名称>` 列出隧道、旁路和邻居。

## PCEP

**PCEP**（RFC 5440）让另一台路由器或服务器来计算路径，用于写了 `pce;` 而没有写 `path` 的隧道：

```iris
pcep servers {
    server 10.0.0.5 { password "secret"; }   # 向第一个可用的服务器查询
    accept-initiated;                    # 服务器可以在这里创建隧道和策略
}
sr-policy paths {
    policy west {
        color 100;
        endpoint 10.0.0.9;
        path { pce labels; exclude 1; }   # 这条路径也由服务器计算
    }
}
```

```iris
pcep for-others {
    client 10.0.0.0/24 { password "secret"; }   # 写在服务器上：为哪些路由器计算路径
    initiate north {                     # 在某个客户端上建立这条路径
        client 10.0.0.1;
        to 10.0.0.9;
        kind labels;                     # 也可以是 `rsvp`、`srv6`
        color 7;
        bandwidth 50;
        via 10.0.0.3;
    }
}
```

- 一个块里可以写服务器、客户端，或两者都写。作为服务器时，Iris 根据自己的 OSPF 或 IS-IS 通过 `traffic-engineering` 掌握的信息计算路径；计算由标签或 SRv6 段组成的路径时，那里还需要 `segment-routing` 或 `locator`。
- 写了 `pce;` 的隧道会委托给服务器（RFC 8231），网络变化时由服务器更改路径。服务器断开后，隧道保持原样。
- 服务器可以用 `initiate` 在客户端上建立路径（RFC 8281）：RSVP-TE 隧道或 SR 策略（RFC 8664、RFC 9603）；后者要写 `color`，还可以写 `preference`。`exclude`、`include-any`、`include-all` 和 `priority` 与 RSVP-TE 中相同。客户端需要写 `accept-initiated;`，并有 `rsvp` 或 `sr-policy` 块。
- `path { pce labels; }` 和 `path { pce srv6; }` 要求服务器支持 RFC 8231。FRR 10.3 的 `pathd` 可以作为 Iris 的客户端。
