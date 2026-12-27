# 第一个 BGP 会话

本页的配置向一个邻居宣告一条前缀，并使用对方发来的路由。地址和 AS 号只是示例，请换成自己的。

| | 本机 | 邻居 |
| :--- | :--- | :--- |
| 地址 | 192.0.2.1 | 192.0.2.2 |
| AS | 65001 | 65002 |
| 前缀 | 203.0.113.0/24 | 198.51.100.0/24 |

## 编写配置

把下面的内容写入 `/etc/iris/iris.conf`：

```iris
router-id 192.0.2.1;
table main4 ipv4;

kernel k4 { table main4 { receive nothing; send all; } }

static mine {
    table main4;
    route 203.0.113.0/24 blackhole;
}

filter from-peer {
    if net.len < 8 || net.len > 24 then reject;
    if net ~ [ 10.0.0.0/8+, 172.16.0.0/12+, 192.168.0.0/16+, 203.0.113.0/24+ ] then reject;
    accept;
}

bgp peer {
    local 192.0.2.1 as 65001;
    neighbor 192.0.2.2 as 65002;
    table main4 {
        receive filter from-peer;
        send only static;
        accept-limit 1000 action block;
    }
}
```

- `router-id` 是标识本路由器的编号，写法与 IPv4 地址相同，一般用本机的某个地址。
- `table` 创建其他配置块使用的路由表，名称可以自己取。
- `kernel` 把 Iris 的路由写进 Linux 的路由表。`receive nothing` 表示不读取其他程序写入的路由。
- `static` 为自己的前缀生成路由。没有更具体的路由时，`blackhole` 会丢弃发往这些地址的报文，避免它们来回绕圈。
- `from-peer` 决定接受什么：不要过大或过小的前缀，不要私有地址，也不要自己的前缀。
- `bgp` 是会话本身。`send only static` 表示只宣告静态路由。**邻居属于其他 AS 时，`receive` 和 `send` 都必须写明**，以免误宣告。
- `accept-limit` 限制最多接受 1000 条路由，防止对方发来的路由远超预期。

## 检查并启动

```bash
sudo irisd -p -c /etc/iris/iris.conf
sudo systemctl enable --now iris
```

配置有错时，第一条命令会指出是哪一行：

```text
/etc/iris/iris.conf:23: unknown option `accept-limt` in `bgp peer table main4`; did you mean `accept-limit`?
```

## 查看会话

```text
$ sudo irisctl show protocols
Name  Proto   Table    State  Since     Info
k4    kernel  main4  up     00:00:10  table 254 (2 routes installed)
mine  static  main4  up     00:00:10  1/1 static routes active
peer  bgp     main4  up     00:00:09  Established AS65002 (rx:2, tx:1)
```

`Established` 表示会话已经建立。`rx` 是邻居发来的路由数，`tx` 是发给邻居的路由数。如果一直停在 `Connect`，见[故障排查](./troubleshooting#bgp-会话建立不起来)。

```text
$ sudo irisctl show route
Table main4:
  198.51.100.0/24 * [peer pref=100] via 192.0.2.2
  203.0.113.0/24  * [mine pref=200] blackhole
```

邻居发来了两条路由，表里只有一条，因为另一条被过滤器拒绝了。`*` 表示该前缀的最优路由。`irisctl show route --all` 还会显示 AS 路径和其他属性。

内核里也有了同样的路由：

```text
$ ip route
192.0.2.0/30 dev eth1 proto kernel scope link src 192.0.2.1
198.51.100.0/24 via 192.0.2.2 dev eth1 proto 199 metric 32
blackhole 203.0.113.0/24 proto 199 metric 32
```

## 修改配置

被拒绝的路由默认不保留。想看到它们，就在 `receive` 那一行下面加上 `keep-filtered;`，然后先看看这个改动会带来什么：

```text
$ sudo irisctl configure --check
would restart: peer

  bgp peer {
      table main4 {
+         keep-filtered;
      }
  }
```

应用改动：

```bash
sudo irisctl configure
```

现在被拒绝的路由也会列出来：

```text
$ sudo irisctl show route
Table main4:
  10.9.0.0/16       [peer pref=100 [filtered]] via 192.0.2.2
  198.51.100.0/24 * [peer pref=100]            via 192.0.2.2
  203.0.113.0/24  * [mine pref=200]            blackhole
```

## 接下来

- [配置示例](./examples)：接入两家上游、dn42、内部网络
- [过滤器语言](../config/filters)：编写自己的策略
- [BGP](../config/bgp)：会话的全部选项
