# 故障排查

先看这三条命令：

```bash
sudo irisctl show protocols      # 哪些协议正常，不正常的原因是什么
sudo irisctl show route --all    # 路由表里有什么
sudo journalctl -u iris -e       # 发生过什么
```

## Iris 启动不了

`sudo irisd -p -c /etc/iris/iris.conf` 会检查配置并指出出错的行。配置没有问题的话，原因在 `journalctl -u iris -e` 里。

## BGP 会话建立不起来

没有会话时，`show protocols` 显示 `Connect`。按下面的顺序检查：

1. **能连通邻居吗？** `ping 192.0.2.2`。链路本地地址要带上接口：`ping fe80::2%wg0`。
2. **TCP 179 端口通吗？** 检查两边的防火墙。
3. **地址和 AS 号对得上吗？** 邻居配置的地址必须正好是你发起连接所用的地址。本机有多个地址时要写明：`local 192.0.2.1 as 65001;`。
4. **密码一致吗？** 不一致时连接只会超时，对方不会给出任何提示。
5. **邻居不是直连的吗？** 那么两边都要写 `multihop`。
6. **用的是链路本地地址吗？** 必须带上接口：`neighbor fe80::2%wg0 as 65002;`。

会话断开的原因会写进日志，包括邻居发来的错误信息。

## 会话正常，但没有路由

对比 `show protocols` 里的 `rx` 和 `show route` 的结果：

- **`rx:0`**：邻居什么也没发，可能是对方的策略没有放行。
- **`rx` 很大，表里却是空的**：路由被 `receive from` 后面的策略拒绝了，或者没有写这一行。在会话的 `ipv4` 或 `ipv6` 块里加上 `keep-filtered;`，就能看到标着 `[filtered]` 的路由。
- **过滤器里用了 `roa_check() != ROA_VALID` 或 `= ROA_VALID`**：没有 ROA 时，所有路由都是 `ROA_UNKNOWN`。检查 `rpki` 协议是否已连接，并查看 `irisctl show roa`。
- **过滤器比较了路由没有的属性**，例如路由没有 MED，却写了 `bgp_med < 100`：路由会被拒绝，日志里有 `filter runtime error`。先用 `defined(bgp_med)` 判断。

如果 `show route` 里的 BGP 路由写着 `unreachable`，说明下一跳不可达，在 iBGP 中很常见，见[下一跳](../config/bgp#下一跳)。

## 邻居收不到我的路由

- `tx:0` 表示没有路由通过 `send to` 后面的策略，或者没有写这一行。`static` 需要有生效的 `static` 路由：下一跳可达，或者是 `blackhole`。
- 从一个 iBGP 邻居学到的路由不会传给另一个 iBGP 邻居，除非本机是[路由反射器](./examples#内部网络)。
- 带有 `no-export` 团体属性的路由不会发给其他 AS。

## Iris 里有路由，内核里没有

- 对应的地址族要有 `kernel` 块，并且路由表要用 `send to` 把路由传给它。
- 设置了 `preferred-source` 时，该地址必须在某个已启用的接口上。内核拒绝路由时，`show protocols` 会有提示。
- 在 `ip route` 的输出里，Iris 的路由带有 `proto 199`。如果其他程序写入了相同的前缀，而且度量小于 32，内核会用那一条。

## 内核里有路由，但不通

- 要转发别人的报文，必须[开启转发](./installation#开启内核转发)。
- `ip route get 198.51.100.7` 会显示内核选择的路径和源地址。源地址不对时，在 `kernel` 块里设置 `preferred-source`。
- 对方也要有回到你这边的路由。
- 使用 WireGuard 时，`AllowedIPs` 要包含报文的地址。

## 没有 BFD 会话

`bgp` 或 `ospf` 块里的 `bfd;` 只是请求建立会话，真正运行会话的是 `bfd` 块，哪怕是空的：`bfd sessions { }`。邻居也要开启 BFD。

## 查看更多日志

日志内容由 `RUST_LOG` 决定。下面的设置会记录 BGP 的全部细节：

```bash
sudo systemctl edit iris
```

```ini
[Service]
Environment=RUST_LOG=info,iris_bgp=debug
```

然后重启 Iris，用 `journalctl -u iris -f` 查看。

## 报告问题

请提交 [issue](https://github.com/BitrateLLC/Iris/issues)，附上 `irisctl --version` 和 `irisctl show protocols` 的输出、相关的配置片段和日志。**先删掉密码和密钥**，`irisctl show config` 的输出里也有它们。
