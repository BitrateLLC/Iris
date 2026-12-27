# NHRP

In a tunnel with many ends, routers register with a server and ask it where the others are, so that they can send packets to each other directly (RFC 2332). Together with `redirect`, this is what others call DMVPN phase 3. Create the tunnel yourself:

```bash
ip link add gre1 type gre local 192.0.2.2 key 42 ttl 64
ip addr add 10.255.0.2/32 dev gre1
ip link set gre1 up mtu 1400
```

```iris
nhrp spokes {                            # on the server: no `server` line, but `redirect;`
    interface gre1;
    server 10.255.0.1 at 192.0.2.1;      # its address in the tunnel, and where that is
    password "secret";                   # up to 8 bytes, sent in the clear
    holding-time 7200;                   # default
}
kernel out { kernel-table 254; }   # also for the direct ways: RTS_NHRP

table main4 ipv4 {
    receive from spokes all;             # one family per block
    send to out all;
}
```

- Routes to the networks behind the others come from elsewhere: BGP through the tunnel, or a static route to the server.
- With `redirect`, the server tells a router when packets take a detour through it. That router then asks for the direct way and gets a route for it. `shortcut off;` ignores such hints. This needs the modules `nf_tables` and `nft_log`.
- `peer 10.255.0.9 at 192.0.2.9;` is for a router without NHRP, `unique;` keeps others from taking over the address of this one, and `source` sets the address on the outside.
- The outside is IPv4 only. **NHRP does not encrypt anything**; use IPsec for that.
