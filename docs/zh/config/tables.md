# 静态、直连、内核、管道和聚合

这些配置块不涉及邻居，只负责把路由放进 Iris 的路由表，或者再从表里取出来。

## static

手工写出的路由。

```iris
static routes4 {
    route 198.51.100.0/24 via 10.0.0.2;
    route 198.51.101.0/24 via 10.0.0.2 interface eth0 weight 2 onlink via interface eth1 preference 50;
    route 203.0.113.0/24 blackhole;      # 也可写 unreachable、prohibit
    route 192.0.2.0/24 via 10.0.0.2 label 100/200;   # 加上 MPLS 标签，最外层写在最前
    route 192.0.3.0/24 via fe80::2 interface eth0 segments fc00:2::1 fc00:3::1;   # 依次经过这些 SRv6 段
}

table main4 ipv4 {
    receive from routes4 all;
}
```

## direct

本机各接口所在子网的路由。

```iris
direct lan {
    interfaces eth* lo;                  # 默认全部
    exclude-interfaces docker0;
    scan-interval 10;
}

table main4 ipv4 {
    receive from lan all;
}
```

## kernel

把路由写进 Linux 的路由表。**没有 `kernel` 块时，Iris 只会学习和宣告路由，本机的报文不会按这些路由转发。**

```iris
kernel linux4 {
    kernel-table 254;
    metric 32;
    scan-interval 20;
    ecmp-limit 8;
    preferred-source 10.0.0.1;           # 本机沿这些路由发包时使用的源地址
    learn;
    persist;                             # 退出时保留路由
}

table main4 ipv4 {
    receive from linux4 all;             # 只有用了 `learn` 才需要
    send to linux4 all;
}
```

不写 `preferred-source` 时，由 Linux 自己选源地址：先看出口接口，出口接口没有地址就用其他接口的。选出来的不对时就需要写明，例如隧道接口没有配地址的情况。这个地址必须配在某个已启用的接口上，哪个接口都可以；在此之前内核会拒绝这些路由，`irisctl show protocols` 会提示。修改这个选项会先撤下路由，再重新安装。

## pipe

在两张表之间传递路由。

```iris
pipe to-cust {
    mode transparent;                    # 或 opaque
    from cust4 to main4 nothing;         # 可以不写：不写就不往这个方向传
    from main4 to cust4 all;             # 或 `static, my-peer`、`where ...`、`filter ...`
}
```

## aggregate

有更具体的路由存在时，宣告一条汇总路由。

```iris
aggregate summaries {
    local-as $MY_AS;
    summary 10.0.0.0/8 { preference 190; as-set; summary-only; min-contributors 1; }
}

table main4 ipv4 {
    receive from summaries all;
    send to summaries all;
}
```

带 AS_SET 的路由（例如用了 `as-set` 的聚合路由）只会发给设置了 `allow-as-sets` 的 BGP 邻居（RFC 9774）。
