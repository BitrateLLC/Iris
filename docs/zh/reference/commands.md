# 命令

`irisctl` 需要访问守护进程的套接字，请以 root 身份或通过 `sudo` 运行。

## irisctl

不带命令时，`irisctl` 会打开控制台，见[下文](#控制台)。`irisctl <命令> --help` 会显示每个命令的说明。

### 查看路由

| 命令 | 显示内容 |
| :--- | :--- |
| `irisctl show route` | 所有路由表，`*` 表示该前缀的最优路由 |
| `… show route -t master6` | 某一张表 |
| `… show route -p 198.51.100.0/24` | 正好是这个前缀的路由 |
| `… show route --in 10.0.0.0/8` | 这个前缀内部的所有路由 |
| `… show route --for 198.51.100.7` | 发往这个地址时使用的路由 |
| `… show route --all` | 同时显示 AS 路径、团体属性和度量，可与上面的选项一起使用 |
| `irisctl show tables` | 所有路由表及路由数量 |
| `irisctl resolve 10.0.0.2` | Iris 如何到达某个下一跳 |

### 查看协议

| 命令 | 显示内容 |
| :--- | :--- |
| `irisctl status` | 版本、路由器 ID、运行时间 |
| `irisctl show protocols` | 所有协议及其状态，加上名称则只显示一个 |
| `irisctl show details <名称>` | 协议掌握的信息，例如它的邻居 |
| `irisctl show interfaces` | 接口和地址 |
| `irisctl show bfd` | BFD 会话 |
| `irisctl show damping` | 频繁抖动的 BGP 路由 |
| `irisctl show roa`、`show aspa` | RPKI 数据。`show roa --check 203.0.113.0/24 --asn 65001` 用来验证一条路由。 |
| `irisctl show bgp vpn4` | 普通单播以外的 BGP 路由：`vpn4`、`vpn6`、`evpn`、`route-targets`、`sr-policy4`、`sr-policy6` |
| `irisctl show mpls`、`show srv6`、`show sr-policy` | 标签、段、策略 |
| `irisctl show flowspec` | 流规则 |
| `irisctl show link-state` | 网络拓扑 |
| `irisctl show yang` | JSON 格式的状态，见 [YANG](./yang) |
| `irisctl show memory` | 内存中的对象数量 |

### 控制协议

| 命令 | 作用 |
| :--- | :--- |
| `irisctl reload <名称>` | 对所有路由重新执行过滤器，并请 BGP 邻居重新发送路由 |
| `irisctl restart <名称>` | 断开该协议的所有会话并重新启动 |
| `irisctl disable <名称>` | 停用。执行 `configure` 后仍保持停用，直到 `enable` 或重启 Iris。 |
| `irisctl enable <名称>` | 重新启用 |

### 修改配置

| 命令 | 作用 |
| :--- | :--- |
| `irisctl configure --check` | 显示会有哪些改动 |
| `irisctl configure` | 读取文件并应用改动 |
| `irisctl configure -c <文件>` | 使用另一个文件 |
| `irisctl configure --confirm-within 5m` | 5 分钟内没有执行 `irisctl confirm` 就恢复原配置 |
| `irisctl rollback` | 恢复上一份配置 |
| `irisctl show config` | 显示正在使用的配置，**包含密码** |
| `irisctl graceful-restart` | 换用已安装的新版本 |
| `irisctl shutdown` | 停止守护进程 |

详见[修改配置与重启](../guide/operation)。

`irisctl netconf` 和 `irisctl restconf` 提供 [NETCONF 和 RESTCONF](./yang) 服务。

### 控制台

在控制台里，选项前面不需要加短横线：

```text
show route master4 all
show route 198.51.100.0/24 all
show route for 198.51.100.7
show route in 10.0.0.0/8
show roa check 203.0.113.0/24 65001
configure check
configure confirm-within 5m
```

`help` 列出所有命令，`quit` 退出控制台。

## irisd

`irisd` 由系统服务运行，一般只在检查配置时才需要手动执行：

```bash
sudo irisd -p -c /etc/iris/iris.conf
```

| 选项 | 含义 |
| :--- | :--- |
| `-c`、`--config <文件>` | 配置文件，默认 `/etc/iris/iris.conf` |
| `-p`、`--parse-only` | 检查配置后退出 |
| `-s`、`--socket <路径>` | 控制套接字，代替配置里写的路径 |
| `-V`、`--version` | 显示版本 |

环境变量 `RUST_LOG` 决定[记录哪些日志](../guide/troubleshooting#查看更多日志)。`systemctl reload iris` 与 `irisctl configure` 的作用相同。
