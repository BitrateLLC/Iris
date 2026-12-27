# Troubleshooting

Start with these three:

```bash
sudo irisctl show protocols      # which protocols are up, and why not
sudo irisctl show route --all    # what is in the tables
sudo journalctl -u iris -e       # what happened
```

## Iris does not start

`sudo irisd -p -c /etc/iris/iris.conf` checks the file and names the line with the mistake. If the file is fine, the reason is in `journalctl -u iris -e`.

## A BGP session does not come up

`show protocols` says `Connect` as long as there is no session. In this order:

1. **Can you reach the neighbor?** `ping 192.0.2.2`. For a link-local address, name the interface: `ping fe80::2%wg0`.
2. **Does TCP port 179 get through?** Check the firewall on both sides.
3. **Do addresses and AS numbers match?** The neighbor must have configured exactly the address that you connect from. With several addresses on the host, set it: `local 192.0.2.1 as 65001;`.
4. **Is the password the same?** With different ones, the connection just times out, without any message from the other side.
5. **Is the neighbor further away than one hop?** Then both sides need `multihop`.
6. **Is it a link-local address?** It needs the interface: `neighbor fe80::2%wg0 as 65002;`.

The log says why a session ended, for example with the message of the neighbor.

## The session is up, but there are no routes

Compare `rx` in `show protocols` with `show route`:

- **`rx:0`**: the neighbor sends nothing. Its policy may not let anything through.
- **`rx` is high, but the table is empty**: the policy after `receive from` rejects the routes, or this line is missing. Add `keep-filtered;` to the `ipv4` or `ipv6` block of the session to see them marked `[filtered]`.
- **The filter uses `roa_check() != ROA_VALID` or `= ROA_VALID`**: without ROAs, all routes are `ROA_UNKNOWN`. See if the `rpki` protocol is connected, and look at `irisctl show roa`.
- **The filter compares something that the route does not have**, such as `bgp_med < 100` without a MED: the route is rejected, and the log has a `filter runtime error`. Ask with `defined(bgp_med)` first.

If `show route` says `unreachable` next to routes of BGP, their next hop cannot be reached. This is common for iBGP; see [Next hops](../config/bgp#next-hops).

## The neighbor does not get my routes

- `tx:0` means that no route passes the policy after `send to`, or this line is missing. `static` needs a `static` route that is active: its next hop must be reachable, or it is a `blackhole`.
- Routes from one iBGP neighbor are not passed on to another, unless this router is a [route reflector](./examples#an-internal-network).
- Routes with the community `no-export` do not go to other ASes.

## Routes are in Iris, but not in the kernel

- There has to be a `kernel` block for the address family, and the table has to pass the routes on to it with `send to`.
- With `preferred-source`, that address must be on an interface that is up. `show protocols` says if the kernel refuses routes.
- `ip route` shows the routes of Iris with `proto 199`. If another program has the same prefix with a metric below 32, the kernel uses that one.

## Routes are in the kernel, but nothing gets through

- For packets of others, [forwarding](./installation#let-linux-forward-packets) must be on.
- `ip route get 198.51.100.7` says which way the kernel takes and with which source address. If the source address is wrong, set `preferred-source` in the `kernel` block.
- The other side needs a route back to you.
- With WireGuard, `AllowedIPs` must contain the addresses of the packets.

## BFD sessions are missing

`bfd;` in a `bgp` or `ospf` block only asks for a session. A `bfd` block runs it, even an empty one: `bfd sessions { }`. The neighbor must use BFD, too.

## More messages

`RUST_LOG` sets what is logged. For everything about BGP:

```bash
sudo systemctl edit iris
```

```ini
[Service]
Environment=RUST_LOG=info,iris_bgp=debug
```

Then restart Iris. The messages are in `journalctl -u iris -f`.

## Report a problem

Open an [issue](https://github.com/BitrateLLC/Iris/issues) with the output of `irisctl --version` and `irisctl show protocols`, the part of the configuration it is about, and the log. **Remove passwords and keys first**; `irisctl show config` prints them as well.
