# Router advertisements

IPv6 hosts find their router and get addresses by router advertisements (RFC 4861).

```iris
radv lan {
    interface eth1 {                        # or a pattern such as "lan*"; may be repeated
        max-interval 10m;                   # 4s to 30m; the time between two of them is random
        lifetime 30m;                       # for how long hosts use the router; 0 for never
        preference high;                    # low, medium, high (RFC 4191)
        managed;                            # hosts get addresses from DHCPv6
        other-config;                       # hosts get only other settings from DHCPv6
        mtu 1480;
        valid-lifetime 30d;                 # for the networks of the interface itself
        preferred-lifetime 7d;
        prefix 2001:db8:7::/64 { autonomous off; }   # options for a prefix, or a further one
        route 2001:db8:f::/48 { preference low; lifetime 30m; }   # RFC 4191
        dns-server 2001:db8:1::53;          # RFC 8106
        dns-search example.org;
        nat64-prefix 64:ff9b::/96;          # RFC 8781
    }
    interface eth2 { vrrp 5; }              # speak for the virtual router with this VRID
}
```

- The `/64` networks of the interface are advertised by themselves; `own-prefixes off;` stops that.
  Hosts are told to give up a network that the interface no longer has.
- `lifetime`, `dns-lifetime` and the `lifetime` of a `route` are three times `max-interval` by
  default. Further options are `min-interval`, `hop-limit` (64), `reachable-time`,
  `retransmit-time`, `dns-lifetime` and, in a `prefix` block, `on-link off`.
- With `vrrp`, only the router that is Active sends, from the virtual link-local address. There has to
  be a `vrrp` block for IPv6 on the same interface.
- Turn on IPv6 forwarding yourself. When Iris stops, it tells hosts not to use this router any more.
