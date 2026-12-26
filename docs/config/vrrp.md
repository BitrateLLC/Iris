# VRRP

A group of routers shares virtual addresses, which hosts use as their gateway (RFC 9568).
Linux only.

```iris
vrrp gw4 {
    interface eth0;
    vrid 5;                                 # 1 to 255, the same on all routers of the group
    address 10.0.2.1;                       # may be repeated; only one family per block
    priority 150;                           # default 100; 255 always takes over
    interval 1s;                            # default 1s; 10ms to 40.95s
    preempt off;                            # do not take over from a lower priority
    version 2;                              # RFC 3768, IPv4 only; the default is 3
}
vrrp gw6 { interface eth0; vrid 5; address 2001:db8:2::1; }
```

- While a router is Active, Iris puts the addresses on an interface of its own, `iris4-…` or
  `iris6-…`, with the virtual MAC address. It is removed again when another router takes over. Do not
  add the addresses to `eth0` yourself. `direct` ignores these interfaces unless one of its
  `interfaces` patterns matches them.
- `eth0` needs an address of its own. For IPv6, that is a link-local one, and a virtual link-local
  address (`fe80::200:5eff:fe00:2XX` with the VRID in hexadecimal) is added if none is given.
- Iris sets `arp_ignore` to 1 and `arp_announce` to 2 on `eth0` and leaves them like that.
- Turn on IP forwarding yourself. For IPv6, let a `radv` block with `vrrp` tell hosts about the
  virtual router, see [Router advertisements](./radv).
- Routers of a group must agree on `version`, `address` and, with `version 2`, on `interval`.
  Differences are logged. There is no authentication.
- FRR and Keepalived include a pseudo-header in the checksum of version 3 over IPv4, but RFC 9568
  does not. Iris accepts both and sends what the first router it hears uses.
- Changing the options of a running `vrrp` block restarts it, so another router takes over briefly.
- If Iris is killed with `SIGKILL`, the interface stays until Iris runs again.
