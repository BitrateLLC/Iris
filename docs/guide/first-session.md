# A first BGP session

This announces one prefix to a neighbor and uses the routes that the neighbor sends. The addresses and AS numbers are examples; put in your own.

| | You | Neighbor |
| :--- | :--- | :--- |
| Address | 192.0.2.1 | 192.0.2.2 |
| AS | 65001 | 65002 |
| Prefix | 203.0.113.0/24 | 198.51.100.0/24 |

## Write the configuration

Put this into `/etc/iris/iris.conf`:

```iris
router-id 192.0.2.1;
table main4 ipv4;

kernel k4 { table main4 { receive nothing; send all; } }

static mine {
    table main4;
    route 203.0.113.0/24 blackhole;
}

filter from-peer {
    if net.len < 8 || net.len > 24 then reject;
    if net ~ [ 10.0.0.0/8+, 172.16.0.0/12+, 192.168.0.0/16+, 203.0.113.0/24+ ] then reject;
    accept;
}

bgp peer {
    local 192.0.2.1 as 65001;
    neighbor 192.0.2.2 as 65002;
    table main4 {
        receive filter from-peer;
        send only static;
        accept-limit 1000 action block;
    }
}
```

- `router-id` is a number that identifies this router, written like an IPv4 address. Use one of its own addresses.
- `table` creates the routing table that the other blocks use. Its name is up to you.
- `kernel` writes the routes of Iris into the routing table of Linux. `receive nothing` leaves out the ones that others put there.
- `static` makes the route for your own prefix. `blackhole` discards packets for addresses that nothing more specific is known for, so that they do not go around in circles.
- `from-peer` decides what comes in: no very large or very small prefixes, no private ones, and not your own.
- `bgp` is the session itself. `send only static` announces only the static routes. **For neighbors in other ASes, both `receive` and `send` must be written**, so that nothing is announced by accident.
- `accept-limit` stops at 1000 routes, in case the neighbor sends far more than expected.

## Check and start

```bash
sudo irisd -p -c /etc/iris/iris.conf
sudo systemctl enable --now iris
```

If something is wrong, the first command names the line:

```text
/etc/iris/iris.conf:23: unknown option `accept-limt` in `bgp peer table main4`; did you mean `accept-limit`?
```

## Look at the session

```text
$ sudo irisctl show protocols
Name  Proto   Table    State  Since     Info
k4    kernel  main4  up     00:00:10  table 254 (2 routes installed)
mine  static  main4  up     00:00:10  1/1 static routes active
peer  bgp     main4  up     00:00:09  Established AS65002 (rx:2, tx:1)
```

`Established` means that the session is up. `rx` counts the routes that the neighbor sent, `tx` the ones sent to it. If it stays at `Connect`, see [Troubleshooting](./troubleshooting#a-bgp-session-does-not-come-up).

```text
$ sudo irisctl show route
Table main4:
  198.51.100.0/24 * [peer pref=100] via 192.0.2.2
  203.0.113.0/24  * [mine pref=200] blackhole
```

The neighbor sent two routes, but only one is in the table: the filter rejected the other one. `*` marks the best route of a prefix. `irisctl show route --all` also shows the AS path and the other attributes.

The kernel has the same routes:

```text
$ ip route
192.0.2.0/30 dev eth1 proto kernel scope link src 192.0.2.1
198.51.100.0/24 via 192.0.2.2 dev eth1 proto 199 metric 32
blackhole 203.0.113.0/24 proto 199 metric 32
```

## Change something

Rejected routes are not kept. To see them, add `keep-filtered;` below the `receive` line, then ask what that would do:

```text
$ sudo irisctl configure --check
would restart: peer

  bgp peer {
      table main4 {
+         keep-filtered;
      }
  }
```

Apply it:

```bash
sudo irisctl configure
```

Now the rejected route is listed, too:

```text
$ sudo irisctl show route
Table main4:
  10.9.0.0/16       [peer pref=100 [filtered]] via 192.0.2.2
  198.51.100.0/24 * [peer pref=100]            via 192.0.2.2
  203.0.113.0/24  * [mine pref=200]            blackhole
```

## Next

- [Example configurations](./examples) for an uplink to two providers, dn42 and an internal network
- [Filter language](../config/filters) for policies of your own
- [BGP](../config/bgp) for all options of a session
