# Installation

Iris runs on Linux, on x86-64 or ARM64.

## Install or upgrade

```bash
curl -fsSL https://raw.githubusercontent.com/BitrateLLC/Iris/main/install.sh | sudo sh
```

The script downloads the latest release, checks its SHA-256 sum, and installs `irisd` and `irisctl` in `/usr/local/bin` and a systemd service called `iris`. It does not write a configuration or start or restart anything; it prints what to do next.

To upgrade, run it again. It checks first whether the new version accepts your configuration. Then switch over with `sudo irisctl graceful-restart`, which [keeps packets flowing](./operation#restarting-iris).

For a certain version:

```bash
curl -fsSL https://raw.githubusercontent.com/BitrateLLC/Iris/main/install.sh | sudo sh -s -- v0.1.4
```

To remove Iris, but keep `/etc/iris`:

```bash
curl -fsSL https://raw.githubusercontent.com/BitrateLLC/Iris/main/install.sh | sudo sh -s -- uninstall
```

## Let Linux forward packets

Iris leaves this setting to you. Without it, the host uses the routes only for its own packets.

```bash
printf 'net.ipv4.ip_forward = 1\nnet.ipv6.conf.all.forwarding = 1\n' | sudo tee /etc/sysctl.d/90-iris.conf
sudo sysctl --system
```

With IPv6 forwarding on, Linux ignores router advertisements. If this host gets its own address or default route that way, also set `net.ipv6.conf.<interface>.accept_ra = 2`.

If traffic arrives through one neighbor and leaves through another, `net.ipv4.conf.all.rp_filter = 1` drops it. Use 0 or 2 on such routers.

## Firewall

| Protocol | Let in |
| :--- | :--- |
| BGP | TCP 179 |
| OSPF | IP protocol 89 |
| BFD | UDP 3784, and 4784 for neighbors further away |
| Babel | UDP 6696 |
| RIP | UDP 520, and 521 for IPv6 |
| LDP | TCP and UDP 646 |
| VRRP | IP protocol 112 |

## Build from source

With a current stable Rust:

```bash
git clone https://github.com/BitrateLLC/Iris.git
cd Iris
cargo build --release --bin irisd --bin irisctl
```

The programs are then in `target/release`.

The compiler needs up to 2 GB of memory, as it optimizes `irisd` as a whole. On a small server, this needs less memory and half the time, for a program that is somewhat slower:

```bash
CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 cargo build --release --bin irisd --bin irisctl
```

### Fewer protocols

Each protocol can be left out. This builds Iris with BGP, BFD and RPKI only, which halves the size of `irisd`:

```bash
cargo build --release -p irisd -p irisctl --no-default-features --features bgp,bfd,rpki
```

A feature has the name of its block in the configuration: `aggregate`, `babel`, `bfd`, `bgp`, `bmp`, `evpn`, `flowspec`, `isis`, `l3vpn`, `ldp`, `mrt`, `nhrp`, `ospf`, `pcep`, `pim`, `radv`, `rift`, `rip`, `rpki`, `rsvp`, `sr-policy` and `vrrp`. All are on by default. `bmp`, `mrt`, `evpn` and `l3vpn` turn on `bgp`, too. `static`, `direct`, `kernel` and `pipe` are always there. A configuration that needs something that was left out is refused.
