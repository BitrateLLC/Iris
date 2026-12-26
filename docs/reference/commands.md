# Commands

`irisctl` needs access to the socket of the daemon, so run it as root or with `sudo`.

## irisctl

Without a command, `irisctl` opens a console; see [below](#console). `irisctl <command> --help` describes each command.

### Looking at routes

| Command | Shows |
| :--- | :--- |
| `irisctl show route` | All tables. `*` marks the best route of a prefix. |
| `… show route -t master6` | One table |
| `… show route -p 198.51.100.0/24` | Exactly this prefix |
| `… show route --in 10.0.0.0/8` | Everything inside this prefix |
| `… show route --for 198.51.100.7` | The route that is used for this address |
| `… show route --all` | Also AS path, communities, metrics. Works with the options above. |
| `irisctl show tables` | The tables and how many routes they have |
| `irisctl resolve 10.0.0.2` | How Iris reaches a next hop |

### Looking at protocols

| Command | Shows |
| :--- | :--- |
| `irisctl status` | Version, router ID, uptime |
| `irisctl show protocols` | All protocols and their state; add a name for only one |
| `irisctl show details <name>` | What a protocol knows, such as its neighbors |
| `irisctl show interfaces` | Interfaces and addresses |
| `irisctl show bfd` | BFD sessions |
| `irisctl show damping` | BGP routes that flap |
| `irisctl show roa`, `show aspa` | RPKI data. `show roa --check 203.0.113.0/24 --asn 65001` checks one route. |
| `irisctl show bgp vpn4` | Routes that are not plain ones: `vpn4`, `vpn6`, `evpn`, `route-targets`, `sr-policy4`, `sr-policy6` |
| `irisctl show mpls`, `show srv6`, `show sr-policy` | Labels, segments, policies |
| `irisctl show flowspec` | Flow specifications |
| `irisctl show link-state` | Topology of the network |
| `irisctl show yang` | State as JSON, see [YANG](./yang) |
| `irisctl show memory` | Number of objects in memory |

### Controlling protocols

| Command | What it does |
| :--- | :--- |
| `irisctl reload <name>` | Runs the filters on all routes again; asks BGP neighbors for their routes |
| `irisctl restart <name>` | Ends all sessions of the protocol and starts it again |
| `irisctl disable <name>` | Stops it. It stays off after `configure`, until `enable` or a restart of Iris. |
| `irisctl enable <name>` | Starts it again |

### Changing the configuration

| Command | What it does |
| :--- | :--- |
| `irisctl configure --check` | Shows what would change |
| `irisctl configure` | Reads the file and applies the changes |
| `irisctl configure -c <file>` | Uses another file |
| `irisctl configure --confirm-within 5m` | Goes back after 5 minutes, unless `irisctl confirm` follows |
| `irisctl rollback` | Goes back to the previous configuration |
| `irisctl show config` | Prints the configuration in use, **with passwords** |
| `irisctl graceful-restart` | Replaces the running daemon with the installed version |
| `irisctl shutdown` | Stops the daemon |

[Changes and restarts](../guide/operation) explains them.

`irisctl netconf` and `irisctl restconf` serve [NETCONF and RESTCONF](./yang).

### Console

In the console, options need no dashes:

```text
show route master4 all
show route 198.51.100.0/24 all
show route for 198.51.100.7
show route in 10.0.0.0/8
show roa check 203.0.113.0/24 65001
configure check
configure confirm-within 5m
```

`help` lists the commands, `quit` leaves the console.

## irisd

The service runs `irisd`. You only need to call it yourself to check a file:

```bash
sudo irisd -p -c /etc/iris/iris.conf
```

| Option | Meaning |
| :--- | :--- |
| `-c`, `--config <file>` | Configuration, by default `/etc/iris/iris.conf` |
| `-p`, `--parse-only` | Check the configuration and exit |
| `-s`, `--socket <path>` | Control socket, instead of the one in the configuration |
| `-V`, `--version` | Print the version |

The environment variable `RUST_LOG` sets [what is logged](../guide/troubleshooting#more-messages). `systemctl reload iris` does the same as `irisctl configure`.
