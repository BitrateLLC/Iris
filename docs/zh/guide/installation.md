# 安装

Iris 运行在 Linux 上，支持 x86-64 和 ARM64。

## 安装与升级

```bash
curl -fsSL https://raw.githubusercontent.com/BitrateLLC/Iris/main/install.sh | sudo sh
```

脚本会下载最新的发布版，核对 SHA-256 校验和，然后把 `irisd` 和 `irisctl` 装到 `/usr/local/bin`，并添加名为 `iris` 的 systemd 服务。它不会写配置，也不会启动或重启任何东西，只提示接下来该做什么。

升级时重新运行脚本即可，它会先确认新版本能接受现有的配置。之后执行 `sudo irisctl graceful-restart` 换用新版本，[转发不会中断](./operation#重启-iris)。

安装指定版本：

```bash
curl -fsSL https://raw.githubusercontent.com/BitrateLLC/Iris/main/install.sh | sudo sh -s -- v0.1.4
```

卸载（保留 `/etc/iris`）：

```bash
curl -fsSL https://raw.githubusercontent.com/BitrateLLC/Iris/main/install.sh | sudo sh -s -- uninstall
```

## 开启内核转发

这项设置需要自己来做。没有开启时，只有本机发出的报文会使用这些路由。

```bash
printf 'net.ipv4.ip_forward = 1\nnet.ipv6.conf.all.forwarding = 1\n' | sudo tee /etc/sysctl.d/90-iris.conf
sudo sysctl --system
```

开启 IPv6 转发后，Linux 会忽略路由器通告。如果本机靠它获得地址或默认路由，还要设置 `net.ipv6.conf.<接口>.accept_ra = 2`。

如果流量从一个邻居进、从另一个邻居出，`net.ipv4.conf.all.rp_filter = 1` 会把它丢弃。这类路由器上应设为 0 或 2。

## 防火墙

| 协议 | 需要放行 |
| :--- | :--- |
| BGP | TCP 179 |
| OSPF | IP 协议号 89 |
| BFD | UDP 3784；邻居不直连时用 4784 |
| Babel | UDP 6696 |
| RIP | UDP 520；IPv6 用 521 |
| LDP | TCP 和 UDP 646 |
| VRRP | IP 协议号 112 |

## 从源码编译

需要较新的稳定版 Rust：

```bash
git clone https://github.com/BitrateLLC/Iris.git
cd Iris
cargo build --release --bin irisd --bin irisctl
```

编译好的程序在 `target/release` 里。

编译时会把 `irisd` 作为一个整体优化，最多需要约 2 GB 内存。内存小的服务器可以用下面的命令，占用的内存更少，时间也省一半，只是编译出的程序稍慢：

```bash
CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 cargo build --release --bin irisd --bin irisctl
```

### 只编译需要的协议

每个协议都可以去掉。下面的命令只保留 BGP、BFD 和 RPKI，`irisd` 的体积大约减半：

```bash
cargo build --release -p irisd -p irisctl --no-default-features --features bgp,bfd,rpki
```

feature 的名称与配置中的块名相同：`aggregate`、`babel`、`bfd`、`bgp`、`bmp`、`evpn`、`flowspec`、`isis`、`l3vpn`、`ldp`、`mrt`、`nhrp`、`ospf`、`pcep`、`pim`、`radv`、`rift`、`rip`、`rpki`、`rsvp`、`sr-policy` 和 `vrrp`，默认全部开启。`bmp`、`mrt`、`evpn` 和 `l3vpn` 会自动带上 `bgp`。`static`、`direct`、`kernel` 和 `pipe` 始终保留。如果配置用到了没有编译的协议，Iris 会拒绝这份配置。
