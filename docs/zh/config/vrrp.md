# VRRP

一组路由器共用虚拟地址，主机把它当作网关（RFC 9568）。仅支持 Linux。

```iris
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
- IP 转发需要自己打开。IPv6 可以用带 `vrrp` 的 `radv` 块把虚拟路由器通告给主机，见[路由器通告](./radv)。
- 同组路由器的 `version`、`address` 必须一致，`version 2` 还要求 `interval` 一致；不一致时会写日志。
  不支持认证。
- 对于 IPv4 上的版本 3，FRR 和 Keepalived 的校验和包含伪首部，而 RFC 9568 规定不包含。Iris 两种都接受，
  发送时采用收到的第一台路由器的格式。
- 修改运行中的 `vrrp` 块的选项会重启它，期间其他路由器会短暂接管。
- 如果 Iris 被 `SIGKILL` 杀死，该接口会一直保留到 Iris 再次运行。
