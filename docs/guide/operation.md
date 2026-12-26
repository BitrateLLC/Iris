# Changes and restarts

## Changing the configuration

`irisctl configure` reads the file again and only restarts what has changed. New filters and `damping` options take effect without a restart.

- `irisctl configure --check` changes nothing. It shows which protocols would start, stop or restart, and the lines that differ from the running configuration.
- `irisctl configure --confirm-within 5m` goes back to the last configuration unless `irisctl confirm` follows within that time, for changes that may cut you off.
- `irisctl rollback` goes back to the configuration before the last `configure`; a second one undoes the first. Iris only remembers that one, and forgets it when it restarts.

Going back does not touch the file: correct it before Iris reads it the next time. `router-id`, `control-socket` and the address family of a table only change with a restart of Iris.

## Restarting Iris

`irisctl graceful-restart` replaces the running process with the installed version of `irisd`, for example after an upgrade, while packets keep flowing. It first checks the configuration file and does nothing if that has errors.

The kernel routes stay in place. BGP neighbors with graceful restart (RFC 4724), OSPF neighbors (RFC 3623, RFC 5187) and IS-IS neighbors (RFC 5306) are asked to keep their routes as well. The new process waits until the neighbors have sent their routes again, for at most 4 minutes, and only then changes the kernel's routes and announces its own.

- BGP needs `graceful-restart on;`, which is the default, and a neighbor that supports it. Other neighbors drop their routes until the session is back.
- With BFD, a neighbor may notice the interruption and drop the routes anyway.
- MPLS labels stay the same. Only RSVP-TE tunnels are interrupted, as they are set up anew.
- `systemctl restart iris` is an ordinary restart: it removes the routes.
