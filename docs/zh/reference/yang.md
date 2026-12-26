# YANG、NETCONF 与 RESTCONF

## 以 YANG 数据输出状态

`irisctl show yang` 按标准模块输出接口、协议和路由，格式为 JSON（RFC 7951）：`ietf-interfaces`、`ietf-ip`、`ietf-routing`（RFC 8349）、`ietf-ospf`（RFC 9129）、`ietf-bfd`（RFC 9314）和 `ietf-babel`（RFC 9647）。加上 `-t master4` 则只输出这一张表的路由。标准模块里没有位置的内容，例如路由的优先级，由 [iris-routing.yang](https://github.com/BitrateLLC/Iris/blob/main/docs/yang/iris-routing.yang) 定义。

IS-IS、RIP 和 RIFT 只列出名称和状态。OSPF 的 LSA 只给出报文头和原始数据，不解码内容。不包含虚链路、VRF 中的 BFD 会话、限定来源地址的 Babel 路由，以及没有写 `interface` 的 Babel 邻居。

## NETCONF

两者都由 `irisctl` 提供，通过控制套接字访问 `irisd`。状态的内容与 `irisctl show yang` 相同；配置由 [iris-config.yang](https://github.com/BitrateLLC/Iris/blob/main/docs/yang/iris-config.yang) 定义，是[Iris 配置格式](../config/)的一整段文本（叶子节点 `/iris-config:config/text`）。

NETCONF（RFC 6241）由 SSH 服务器启动。在 `/etc/ssh/sshd_config` 中加入：

```text
Subsystem netconf /usr/local/bin/irisctl netconf
```

登录的用户要能访问控制套接字，通常就是 root。支持 NETCONF 1.0 和 1.1、子树过滤器、直接修改 `running`、候选配置、待确认的提交、校验和锁。候选配置由每个会话单独持有。提交后的配置只在运行中生效；要写入配置文件，把 `running` 复制到 `startup`。`running` 锁定期间，`irisctl configure` 和 `irisctl rollback` 会报错。没有 XPath 过滤器和事件通知。

## RESTCONF

RESTCONF（RFC 8040）是一个单独的进程，监听 Unix 套接字，自身没有加密和密码，应放在 Web 服务器之后：

```bash
irisctl restconf --listen /run/iris/restconf.sock --group www-data
```

```nginx
location ~ ^/(restconf|\.well-known/host-meta) {      # nginx，在启用 TLS 的 server 中
    auth_basic "Iris"; auth_basic_user_file /etc/nginx/iris.htpasswd;
    proxy_pass http://unix:/run/iris/restconf.sock;
}
```

能访问这个套接字的人都可以修改配置。通过 RESTCONF 修改的配置立即生效，并写入配置文件；`If-Match` 可以防止覆盖别人的修改。支持 JSON 和 XML，以及查询参数 `depth`、`fields` 和 `content`。`/restconf/data/ietf-routing:routing/ribs/rib=master4` 只读取一张表。

`irisctl show config` 输出正在使用的配置。如果配置文件里有 `include`，输出的是合并之后的内容，不含注释。
