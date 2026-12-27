# RPKI、ASPA 与 BGPsec

```iris
rpki validator {
    server rpki.example.net port 323;    # 域名或地址；默认端口 323
    refresh 10m;                         # 这三项写的都是默认值。服务器可以改动它们，
    retry 30;                            # 加上 `keep` 则不允许，例如 `refresh 10m keep;`
    expire 2h;                           # 这么久没有新消息就丢弃 ROA
    # min-version 1;                     # 协议版本，0 到 2
    # max-version 1;                     # 默认为 2
    # ignore-max-length;                 # 也接受比 ROA 允许的更具体的路由
    # roa-table dn42;                    # 供只想检查这些 ROA 的过滤器使用，见下文；可以写多条
    roa 203.0.113.0/24 max 24 as 65001;  # 静态条目
    aspa 65001 providers 65010 65020;    # 某个 AS 的上游，没有上游时写 `0`；见下文
    # ssh {                              # 通过 SSH 连接，此时默认端口是 22
    #     user rpki;
    #     private-key "/etc/iris/rpki";
    #     known-hosts "/etc/iris/known_hosts";
    # }
}
```

## 源验证

在过滤器中，`roa_check()` 用所有 `rpki` 块的 ROA 检查路由，返回 `ROA_VALID`、`ROA_INVALID` 或 `ROA_UNKNOWN`。`roa_check(dn42)` 只看写了 `roa-table dn42;` 的配置块，`roa_check(dn42, net, 65001)` 则可以检查其他前缀或 AS。ROA 变化后，Iris 会重新执行用到它的过滤器；BGP 需要开启 `rpki-reload`，而且不会让邻居重发路由（RFC 9324）。

使用 `ssh` 时，Iris 会运行 `ssh` 程序，因此系统里要装有它。私钥不能设密码。服务器的公钥必须在 `known-hosts` 指定的文件中；没有写这个选项时，则要在运行 Iris 的用户的 `~/.ssh/known_hosts` 中。否则 Iris 不会连接。

## ASPA

**ASPA**（按草案实现，可能还会变化）用于发现路由泄漏：每个 AS 声明自己有哪些上游，与此不符的路径一定有问题。这些信息来自支持协议版本 2 的服务器，`irisctl show aspa` 会列出它们。在过滤器中，`aspa_check()` 返回 `ASPA_VALID`、`ASPA_INVALID` 或 `ASPA_UNKNOWN`：

```iris
filter from-neighbor { if aspa_check() = ASPA_INVALID then reject; accept; }
```

哪些路径合理取决于会话的 `role`。没有设置时，把邻居当作上游，这是最宽松的情况。`aspa_check_upstream()` 按来自客户或对等方的路径检查，`aspa_check_downstream()` 按来自上游的路径检查。与 ROA 一样，信息变化后由 `rpki-reload` 重新检查路由。

## BGPsec

**BGPsec**（RFC 8205）为每条路由的路径签名，使沿途的 AS 无法被去掉或伪造。只有路径上相邻的 AS 都支持时才有效。

```iris
rpki keys {
    server rpki.example.net;             # 验证器提供其他 AS 的公钥
    router-key 65002 "/etc/iris/as65002.pem";   # 也可以从文件读取
}
bgp upstream {
    local as 65001;
    neighbor 192.0.2.2 as 65002;
    bgpsec {
        key "/etc/iris/router.pem";      # 用这个私钥签名；不写则只验证
        # send-only;                     # 不要求邻居发送带签名的路径
        # transparent-neighbor;          # 邻居是不出现在路径中的路由服务器
    }
    extended-messages;                   # 签名很长
    ipv4;
}

table main4 ipv4 {
    receive from upstream filter { if bgpsec_check() = ROA_INVALID then reject; accept; }
    send to upstream static;
}
```

用 `openssl ecparam -name prime256v1 -genkey -noout -out router.pem` 生成私钥。`bgpsec_check()` 返回 `ROA_VALID` 或 `ROA_INVALID`，路径没有签名时返回 `ROA_UNKNOWN`。Iris 自身不会因此拒绝任何路由。BGPsec 只能用于 eBGP 会话，不能与 `labeled` 或联盟同时使用。更换私钥文件后，要执行 `irisctl restart <名称>` 才会生效。
