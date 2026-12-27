# RIP

Version 2 for IPv4 (RFC 2453) and RIPng for IPv6 (RFC 2080), for small networks: no route can be longer than 15 hops.

```iris
rip lan {
    update-interval 30;                  # these three are the defaults
    timeout 180;                         # forget a route that nobody has mentioned for so long
    garbage-time 120;                    # and tell others for so long that it is gone
    interface eth* {
        metric 1;                        # what this link adds
        split-horizon poison;            # or `on`: say nothing to those a route comes from; or `off`
        authentication hmac-sha256 key 1 "secret";   # RFC 4822; not for IPv6
    }
    interface lo { passive; }            # only announce its networks
}

table main4 ipv4 {
    receive from lan all;
    send to lan static;                  # or an IPv6 table
}
```

`authentication` can also be `simple "…"` (up to 16 bytes, sent in the clear), `md5 key N "…"` or one of the other HMAC types of OSPF. With several lines, Iris signs with the first one and accepts all of them. Filters can read and set `rip_metric` and `rip_tag`.
