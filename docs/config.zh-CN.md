# 配置格式参考

[English](./config.md) | **简体中文**

Iris 只读取一种格式，默认路径是 `/etc/iris/iris.conf`。用 `irisd -p -c <文件>` 检查配置。

- 语句以 `;` 或 `{ ... }` 块结尾。注释可以写成 `# ...`、`// ...` 或 `/* ... */`。
- 未知选项、重复选项和无效的值都会报错，并给出 `文件:行号`。
- 开关写成 `bfd;` 或 `bfd on;`，用 `bfd off;` 关闭。
- 时间默认以秒为单位，也可以带单位：`90`、`90s`、`5m`、`1h`。BFD 的时间必须带单位，例如 `300ms`。
- 每个协议都写成 `<类型> <名称> { ... }`，名称不能重复。所有协议都可以加 `disabled;`。

## 全局设置、函数和过滤器

```
router-id 10.0.0.1;                      # 必填
control-socket "/run/iris/iris.ctl";     # 默认值
table cust4 ipv4;                        # master4 和 master6 始终存在
define MY_AS = 65001;                    # 用 $MY_AS 引用；可以是任意过滤器表达式
include "peers/*.conf";                  # 相对于本文件；文件名里可用 * 和 ?

function is_private() -> bool { return net ~ [ 10.0.0.0/8+ ]; }
filter upstream-in {
    if is_private() then reject;
    bgp_local_pref = 150;
    accept;                              # 没有得到结论的路由会被拒绝
}
```

过滤器沿用 Iris 原有的类 BIRD 语言。

## 地址族

与路由表交换路由的协议都有一个 `ipv4` 或 `ipv6` 块，只写 `ipv4;` 表示全部用默认值。只有 `bgp` 可以同时写两个，其他协议每个地址族单独写一个。

```
ipv4 {
    table cust4;                         # 默认 master4 / master6
    preference 120;
    import all;                          # 默认值（eBGP 除外）
    export none;                         # 默认值（eBGP 除外）
    # 其他写法：
    #   filter upstream-in;              具名过滤器
    #   filter { if net.len > 24 then reject; accept; }
    #   where net ~ [ 10.0.0.0/8+ ];     只接受符合条件的
    #   static direct;                   按来源：static direct kernel bgp ospf pipe babel aggregate
}
```

`static` 和 `direct` 只有 `import`。

## BGP

```
bgp upstream {
    local 192.0.2.1 as $MY_AS;           # 地址可省略
    neighbor 192.0.2.2 as 65002;         # 也可写 192.0.2.2 port 1790 as 65002，或 range 192.0.2.0/24 [as 65002]
    listen 0.0.0.0 port 179;             # 默认值
    passive;                             # 不主动连接
    hold-time 90;
    multihop 2;
    ttl-security;
    role customer;                       # provider、customer、peer、rs-server、rs-client（RFC 9234）
    bfd;
    rpki-reload;
    rs-client;
    rr-client;
    rr-cluster-id 10.0.0.1;
    enforce-first-as;
    allow-local-as 1;
    extended-next-hop;
    graceful-restart aware;              # on（默认）、off 或 aware：只协助邻居重启
    graceful-restart-time 120;
    graceful-shutdown;                   # 给导出的路由打标
    honor-graceful-shutdown;             # 收到打标的路由时把 LOCAL_PREF 设为 0

    ipv4 {
        import filter upstream-in;       # eBGP 必须写明 import 和 export
        export static;
        import-limit 1000 action warn;   # block（默认）或 warn
        keep-filtered;
        next-hop-self;
        next-hop-keep;
        igp-table master4;               # 通过这张表解析下一跳
        add-paths both;                  # rx, tx, both, off
    }
    ipv6 {
        next-hop-address 2001:db8::1;    # 只能用在写在后面的那个地址族
        import all;
        export none;
    }
}

# 多个会话共用的选项；会话自己写的优先。
template bgp ibgp {
    local as $MY_AS;
    ipv4 { next-hop-self; import all; export all; }
}
bgp rr1 from ibgp { neighbor 10.0.0.2 as $MY_AS; }
```

`range` 不写 `as` 时会接受任何 AS，因此同样必须写明 `import` 和 `export`。`local` 地址和邻居地址必须属于同一地址族。

开启 `extended-next-hop` 后，IPv4 路由可以使用 IPv6 下一跳。如果 `ipv4` 设置了 `igp-table`，这类下一跳会依次使用 `ipv6` 块的 `igp-table`、`ipv6` 块的路由表，最后是 `master6`。

两个地址族的选项互不影响：`ipv4` 里的设置不会用到 `ipv6` 上。

## OSPF、Babel 和 BFD

```
ospf core {
    version 2;                           # 2（默认）或 3
    transport raw 10.0.0.1 interface eth0;   # 也可写 udp 0.0.0.0 port 10089（version 3 只能用这种）
    area 0.0.0.1;
    hello-interval 10;
    dead-interval 40;                    # 默认为 hello 的四倍
    network 10.1.0.0/24 cost 5;          # 要通告的末梢网络
    neighbor 10.0.0.9 {                  # router ID；只用于静态邻居
        address 10.0.0.9 port 10089;
        gateway 10.0.0.9;
        interface eth0;
        cost 10;
    }
    # 仅 version 2 可用：
    priority 1;
    network-type broadcast;              # ptp（默认）或 broadcast
    network-mask 255.255.255.0;
    bfd;
    stub-area;
    default-cost 25;
    summary 10.0.0.0/8 cost 10;
    authentication md5 key 1 "secret";   # 也可写 simple "secret"
    ipv4 { export static; }
}
babel mesh {
    listen :: port 6696;
    hello-interval 4;
    update-interval 16;
    neighbor fe80::2%3 { gateway fe80::2; interface eth0; rx-cost 96; }   # %3 是接口序号
    ipv6 { export direct; }
}
bfd peers {
    listen 0.0.0.0 port 3784;            # 默认值
    neighbor 10.0.0.2 { min-tx 300ms; min-rx 300ms; multiplier 3; }
}
```

## 静态、直连、内核、管道和聚合

```
static routes4 {
    ipv4;
    route 198.51.100.0/24 via 10.0.0.2;
    route 198.51.101.0/24 via 10.0.0.2 interface eth0 weight 2 onlink via interface eth1 preference 50;
    route 203.0.113.0/24 blackhole;      # 也可写 unreachable、prohibit
}
direct lan {
    interfaces eth* lo;                  # 默认全部
    exclude-interfaces docker0;
    scan-interval 10;
    ipv4;
}
kernel main4 {
    kernel-table 254;
    metric 32;
    scan-interval 20;
    ecmp-limit 8;
    learn;
    persist;                             # 退出时保留路由
    ipv4 { import none; export all; }
}
pipe to-cust {
    table master4;
    peer-table cust4;
    mode transparent;                    # 或 opaque
    import none;                         # 从 peer-table 到 table
    export all;                          # 从 table 到 peer-table
}
aggregate summaries {
    local-as $MY_AS;
    summary 10.0.0.0/8 { preference 190; as-set; summary-only; min-contributors 1; }
    ipv4 { export all; }
}
```

## RPKI、MRT 和 BMP

```
rpki validator {
    server 192.0.2.10 port 323;
    refresh 10m;
    retry 30;
    roa 203.0.113.0/24 max 24 as 65001;  # 静态条目
}
mrt dumps {
    table master4;
    file "/var/log/iris/%Y%m%d-%H%M.mrt";
    interval 1h;
    local-as $MY_AS;
}
bmp monitor {
    table master4;
    collector 192.0.2.20 port 11019;
    system-name "core1";
    local-as $MY_AS;
}
```

## 从 BIRD 转换

```bash
irisd convert /etc/bird/bird.conf -o iris.conf
```

这是一次性转换，`irisd` 不会直接加载 BIRD 配置。`include` 的文件会合并进结果，`define` 和模板会被展开。

转换不了的内容会列在标准错误输出和结果文件的开头，并注明在 BIRD 文件中的行号。**使用前请逐条处理**：例如 BGP 的 `password` 会出现在列表里，因为 Iris 还不支持它。BIRD 文件里没写的选项会保持 BIRD 的默认行为：凡是 Iris 默认值不同的，结果里都会明确写出，例如 `hold-time 240;`。花括号不配对的文件不会转换。

退出码 0 表示全部转换成功，2 表示列表不为空，1 表示没有产出结果。
