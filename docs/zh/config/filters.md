# 过滤器语言

过滤器每次处理一条路由，可以修改它，最后用 `accept` 接受或用 `reject` 拒绝。

```iris
filter from-peer {
    if net.len > 24 then reject;         # 不要比 /24 更小的网段
    if (65002, 666) ~ bgp_community then {
        bgp_local_pref = 50;
        bgp_community.delete((65002, *));
    }
    accept;
}
```

**执行到末尾仍没有结论的路由会被拒绝。**

## 用在哪里

写在路由表的块里，跟在 `receive from <名称>` 或 `send to <名称>` 后面；也可以用在 `pipe` 里：

```iris
bgp peer {
    local as 65001;
    neighbor 192.0.2.2 as 65002;
    ipv4;
    ipv6;
}

table main4 ipv4 {
    receive from peer filter from-peer;  # 具名过滤器
    send to peer where net ~ [ 203.0.113.0/24 ];   # 只接受符合条件的
}
table main6 ipv6 {
    receive from peer filter { if net.len > 48 then reject; accept; }   # 直接写在这里
    send to peer static, direct;         # 按类型或名称，不用过滤器
}
```

`receive` 过滤器看到的是邻居发来的路由，`send` 过滤器看到的是表里的路由。`send` 过滤器所做的修改只影响发给这个邻居的内容。

执行 `irisctl configure` 后，修改过的过滤器会作用于现有的全部路由，不需要重启会话。必要时，BGP 会请邻居重新发送路由。

## 语句

| 语句 | 含义 |
| :--- | :--- |
| `accept;`、`reject;` | 结束过滤器，在函数里也一样。`reject "too long";` 会把文字写进日志。 |
| `if … then …; else …;` | 多条语句用 `{ … }` 括起来。 |
| `case … { … }` | 把一个值与多个值或[集合](#集合)比较，见下文。第一个匹配的生效。 |
| `int n = 5;`、`n = n + 1;` | 定义变量和修改变量。类型有 `int`、`bool`、`string`、`ip`、`prefix`、`pair`、`clist`、`eclist`、`lclist` 和 `bgppath`，不做类型检查。 |
| `print "med: ", bgp_med;` | 写进日志 |
| `bgp_med = 10;` | 修改路由，见[属性](#属性) |

```iris
filter by-origin {
    case bgp_path.last {
        65010, 65011: bgp_local_pref = 200;
        [ 65100..65199 ]: bgp_local_pref = 150;
        else: bgp_local_pref = 100;
    }
    accept;
}
```

## 函数

```iris
function is_private() -> bool {
    return net ~ [ 10.0.0.0/8+, 172.16.0.0/12+, 192.168.0.0/16+ ];
}
function shorter_than(int limit) -> bool {
    return net.len < limit;
}
filter sane {
    if is_private() || shorter_than(8) then reject;
    accept;
}
```

函数写在文件的最外层。函数里可以访问当前路由，但看不到调用它的过滤器里的变量。

## 运算符

| 运算符 | 含义 |
| :--- | :--- |
| `=`、`!=` | 相等、不相等 |
| `<`、`<=`、`>`、`>=` | 只能用于数字 |
| `~`、`!~` | 匹配、不匹配，见[集合](#集合) |
| `+`、`-`、`*`、`/` | 整数运算 |
| `!` | 取反，作用于后面的整个比较：`!net.len = 24` |
| `&&`、`\|\|` | 与、或 |

**`&&` 和 `||` 的优先级相同，从左到右计算。** `a || b && c` 等于 `(a || b) && c`，所以混用时请加括号。

### 嵌套深度

语句块、括号、函数调用和算术运算最多嵌套 100 层，合在一起计算。连写的 `+`、`-`、`*`、`/` 每个也算一层。`else if` 链以及 `&&`、`||` 链的长度没有限制，用脚本生成过滤器时不用担心。很长的列表建议用[集合](#集合)，更短也更快。

## 集合

| 表达式 | 匹配 |
| :--- | :--- |
| `net ~ [ 10.0.0.0/8 ]` | 正好是这个前缀 |
| `net ~ [ 10.0.0.0/8+ ]` | 这个前缀及其内部的所有前缀 |
| `net ~ [ 10.0.0.0/8- ]` | 这个前缀及包含它的所有前缀 |
| `net ~ [ 10.0.0.0/8{16,24} ]` | 在它内部，且长度为 16 到 24 |
| `net ~ 10.0.0.0/8` | 等同于 `[ 10.0.0.0/8+ ]` |
| `bgp_path ~ [ 65010, 65100..65199 ]` | 路径中任意位置有其中某个 AS |
| `65010 ~ bgp_path` | 路径中有这个 AS |
| `bgp_path.last ~ [ 65010, 65011 ]` | 路由由其中某个 AS 发起 |
| `(65001, 100) ~ bgp_community` | 带有这个团体属性；`*` 表示任意数字 |
| `bgp_community ~ [ (65001, 100), (65002, *) ]` | 带有其中某一个 |
| `source ~ [ RTS_STATIC, RTS_BGP ]` | 路由的来源 |
| `gw ~ [ 192.0.2.1, 192.0.2.2 ]`、`gw ~ 192.0.2.0/24` | 地址 |
| `proto ~ "peer*"` | 协议的名称，可以用 `*` 和 `?` |

一个集合里只能有同一种元素。要多次使用时，给它起个名字：

```iris
let MY_NETS = [ 203.0.113.0/24, 198.51.100.0/24{24,25} ];
filter to-peer { if net ~ $MY_NETS then accept; reject; }
```

## 属性

| 名称 | 含义 | 能否修改 |
| :--- | :--- | :--- |
| `net`、`net.len` | 前缀和前缀长度 | 否 |
| `source` | `RTS_STATIC`、`RTS_DIRECT`、`RTS_KERNEL`、`RTS_BGP`、`RTS_OSPF`、`RTS_BABEL`、`RTS_RIP`、`RTS_ISIS`、`RTS_RIFT`、`RTS_RSVP`、`RTS_NHRP`、`RTS_PIPE` 或 `RTS_AGGREGATED` | 否 |
| `proto` | 路由来自哪个配置块（名称） | 否 |
| `from` | 发来路由的邻居的地址 | 否 |
| `ifname` | 出接口 | 否 |
| `gw` | 下一跳 | 可以，改成某个地址 |
| `dest` | `RTD_UNICAST`、`RTD_BLACKHOLE`、`RTD_UNREACHABLE` 或 `RTD_PROHIBIT` | 可以 |
| `preference` | 协议之间的优先级，0 到 65535，越大越优先 | 可以 |
| `igp_metric` | 到下一跳的开销 | 可以 |
| `bgp_path` | AS 路径，可用 `.len`、`.first`（邻居）、`.last`（起源）和 `.empty` | 见下文 |
| `bgp_local_pref` | 越大越优先 | 可以 |
| `bgp_med` | 越小越优先 | 可以 |
| `bgp_origin` | `ORIGIN_IGP`、`ORIGIN_EGP` 或 `ORIGIN_INCOMPLETE` | 可以 |
| `bgp_next_hop` | BGP 消息中的下一跳 | 可以，改成某个地址 |
| `bgp_community`、`bgp_large_community`、`bgp_ext_community` | 团体属性，可用 `.len` 和 `.empty` | 见下文 |
| `bgp_aigp` | 累计度量 | 可以 |
| `bgp_otc` | “仅限客户”属性中的 AS（RFC 9234） | 否 |
| `ospf_metric1`、`ospf_metric2`、`ospf_tag` | | 可以 |
| `isis_metric`、`isis_level`、`isis_tag` | | 可以 |
| `rip_metric`、`rip_tag`、`rift_metric`、`rift_tag` | | 可以 |

路径和团体属性这样修改：

```iris
filter to-backup {
    bgp_path.prepend(65001);             # 在最前面再加一次
    bgp_path.delete(64512);              # 也可以是集合：[ 64512..65534 ]
    bgp_community.add((65001, 100));
    bgp_community.delete((65001, *));
    bgp_large_community.add((65001, 1, 100));
    bgp_ext_community.empty;             # 全部删除
    accept;
}
```

### 路由没有的属性

并不是每条路由都有全部属性。属性不存在时，`=` 的结果为假，`!=` 的结果为真，而 **`<` 和 `>` 会让路由被拒绝**，并在日志里写下 `filter runtime error`。应该先判断：

```iris
filter low-med { if defined(bgp_med) && bgp_med < 100 then accept; reject; }
```

`bgp_path` 和团体属性不存在时，只是当作空的。

### 扩展团体属性

扩展团体属性写作 `(rt, 65001, 100)`、`(ro, 65001, 100)`，或者带 IPv6 地址的 `(rt, 2001:db8::1, 100)`。`(link_bandwidth, 65001, 125000000)` 表示带宽，单位是字节每秒（RFC 10005），不会传出本 AS；`link_bandwidth_transitive` 则会。一组 ECMP 路由都带有带宽时，流量按带宽分配。在比较和 `delete` 中可以用 `*` 表示任意值，例如 `(rt, *, *)`。`(color, 0, 100)` 用来选择 SR 策略，见[流量工程](./traffic-engineering)。
