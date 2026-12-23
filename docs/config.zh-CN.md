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
    damping {                            # 路由抖动抑制；只写 `damping;` 就使用下面这些默认值
        suppress 6000;                   # 惩罚值达到多少就抑制
        reuse 750;                       # 惩罚值降到多少就恢复使用
        half-life 15m;                   # 惩罚值减半所需的时间
        max-suppress-time 1h;
        # monitor-only;                  # 只报告哪些路由会被抑制，不真的抑制
    }
    rs-client;
    rr-client;
    rr-cluster-id 10.0.0.1;
    enforce-first-as;
    allow-local-as 1;
    extended-next-hop;
    graceful-restart aware;              # on（默认）、off 或 aware：只协助邻居重启
    graceful-restart-time 120;
    graceful-notification;               # 收发大多数 NOTIFICATION 后也保留路由（RFC 8538）
    graceful-shutdown;                   # 给导出的路由打标
    honor-graceful-shutdown;             # 收到打标的路由时把 LOCAL_PREF 设为 0
    honor-blackhole;                     # 丢弃发往带 BLACKHOLE 标记的路由的流量（RFC 7999）
    # send-validation-state;             # 仅限 iBGP：把 RPKI 验证状态告诉邻居（RFC 8097）

    ipv4 {
        import filter upstream-in;       # eBGP 必须写明 import 和 export
        export static;
        import-limit 1000 action warn;   # block（默认）或 warn
        keep-filtered;
        next-hop-self;
        next-hop-keep;
        igp-table master4;               # 通过这张表解析下一跳
        add-paths both;                  # rx, tx, both, off
        orf-receive;                     # 允许邻居决定向它发送哪些路由（RFC 5291）
        orf-send 10.0.0.0/8 max 24;      # 请邻居只发这些前缀；可以写多条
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

邻居使用链路本地地址时，要在 `%` 后面写上接口名，例如 `neighbor fe80::1%wg0 as 65002;`。它通告的链路本地下一跳也会走这个接口。不同接口上的邻居可以使用相同的链路本地地址。不写接口时，Iris 无法主动连接，只能等对方连过来。

开启 `extended-next-hop` 后，IPv4 路由可以使用 IPv6 下一跳。如果 `ipv4` 设置了 `igp-table`，这类下一跳会依次使用 `ipv6` 块的 `igp-table`、`ipv6` 块的路由表，最后是 `master6`。

`damping`（RFC 2439，默认阈值按 RFC 7196）只能用于 eBGP，默认关闭。路由每被撤销一次，惩罚值加 1000；属性每变化一次，加 500；重新通告和会话断开都不加。惩罚值每过一个 `half-life` 减半。被抑制的路由不参与选路，也不会再通告出去；最后一次抖动后最多过 `max-suppress-time` 就会自动恢复。`irisctl show damping` 列出最近抖动过的路由，`irisctl restart <名称>` 清空该会话的抖动记录。开启 `monitor-only` 后只累计惩罚值，不抑制任何路由，会话状态里显示的是 `would damp:N` 而不是 `damped:N`。用 `irisctl configure` 开关 `damping` 或修改它的选项（包括 `monitor-only`）都不会重启会话；只要没有关闭 `damping`，抖动记录就会保留，按新选项该抑制或该恢复的路由会立即处理。每个会话最多保留 100000 条路由的记录，超出时先丢弃未被抑制、惩罚值最低的。BIRD 没有这个功能，所以 `irisd convert` 不会写出这个选项。

`graceful-notification`（RFC 8538）要求双方都开启 graceful restart，且邻居支持该功能。开启后，hold timer 超时和大多数导致会话中断的错误也不会清掉路由。以下情况仍会立即删除路由：执行 `irisctl disable` 或 `restart`、BFD 断开、邻居明确要求彻底断开（Hard Reset）。

`honor-blackhole` 会把收到的带 `65535:666` 团体字的路由装成黑洞路由，并加上 `no-export`。**导入策略必须只接受属于该邻居的前缀**，否则它可以让任何人断网；同时要放行 /32、/128 这样的长前缀。

`send-validation-state` 会给发出的每条路由附上源验证状态，ROA 变化时自动更新；本机没有任何 ROA 时，收到的状态原样转发。过滤器里可以用 `(ovs, ROA_VALID)`、`(ovs, ROA_UNKNOWN)`、`(ovs, ROA_INVALID)` 判断或设置，例如 `if (ovs, ROA_INVALID) ~ bgp_ext_community then reject;`。从 eBGP 收到的状态一律删除。

`orf-send 前缀 [min N] [max N]` 请邻居只通告匹配的路由，省去先发送再拒绝的开销。这只是请求：邻居没有开启 `orf-receive`（RFC 5291 和 5292）时会忽略它，所以导入策略仍然要拒绝不需要的路由。不写 `min` 和 `max` 时只匹配该前缀本身；写了 `max` 就包含不超过该长度的更长前缀。开启 `orf-receive` 后，如果邻居声明要发过滤条件，在收到之前不会向它发送任何路由。

这五个选项 BIRD 都没有，所以 `irisd convert` 不会写出它们。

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

## VRRP

一组路由器共用虚拟地址，主机把它当作网关（RFC 9568）。仅支持 Linux。

```
vrrp gw4 {
    interface eth0;
    vrid 5;                                 # 1 到 255，同组路由器必须一致
    address 10.0.2.1;                       # 可以写多个；一个块只能用一种地址族
    priority 150;                           # 默认 100；255 总是抢占
    interval 1s;                            # 默认 1s；10ms 到 40.95s
    preempt off;                            # 不抢占优先级更低的路由器
    version 2;                              # RFC 3768，仅 IPv4；默认是 3
}
vrrp gw6 { interface eth0; vrid 5; address 2001:db8:2::1; }
```

- 路由器处于 Active 时，Iris 把这些地址放在自己创建的接口 `iris4-…` 或 `iris6-…` 上，并使用虚拟 MAC
  地址；其他路由器接管后会删除该接口。不要自己把这些地址加到 `eth0` 上。`direct` 会忽略这些接口，除非
  `interfaces` 中的模式匹配到它们。
- `eth0` 必须有自己的地址；IPv6 需要的是链路本地地址。没有写虚拟链路本地地址时，会自动加上
  `fe80::200:5eff:fe00:2XX`（XX 是十六进制的 VRID）。
- Iris 会把 `eth0` 的 `arp_ignore` 设为 1、`arp_announce` 设为 2，之后不会恢复。
- IP 转发需要自己打开。Iris 不发送 IPv6 路由器通告：请在主机上把虚拟链路本地地址配置为网关，或者用
  radvd 之类的程序通告。
- 同组路由器的 `version`、`address` 必须一致，`version 2` 还要求 `interval` 一致；不一致时会写日志。
  不支持认证。
- 对于 IPv4 上的版本 3，FRR 和 Keepalived 的校验和包含伪首部，而 RFC 9568 规定不包含。Iris 两种都接受，
  发送时采用收到的第一台路由器的格式。
- 修改运行中的 `vrrp` 块的选项会重启它，期间其他路由器会短暂接管。
- 如果 Iris 被 `SIGKILL` 杀死，该接口会一直保留到 Iris 再次运行。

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
    loc-rib;                             # 同时上报路由表本身（RFC 9069）
}
```

`bmp` 默认上报最优的 BGP 路由，每条归在来源邻居名下。`loc-rib` 会额外上报该表里所有来源的最优路由，归在一个单独的对等体（类型 3）名下；它要求设置 `local-as`。

## 从 BIRD 转换

```bash
irisd convert /etc/bird/bird.conf -o iris.conf
```

这是一次性转换，`irisd` 不会直接加载 BIRD 配置。`include` 的文件会合并进结果，`define` 和模板会被展开。

转换不了的内容会列在标准错误输出和结果文件的开头，并注明在 BIRD 文件中的行号。**使用前请逐条处理**：例如 BGP 的 `password` 会出现在列表里，因为 Iris 还不支持它。BIRD 文件里没写的选项会保持 BIRD 的默认行为：凡是 Iris 默认值不同的，结果里都会明确写出，例如 `hold-time 240;`。花括号不配对的文件不会转换。

退出码 0 表示全部转换成功，2 表示列表不为空，1 表示没有产出结果。
