# YANG, NETCONF and RESTCONF

## State as YANG data

`irisctl show yang` prints interfaces, protocols and routes as JSON (RFC 7951) for standard modules: `ietf-interfaces`, `ietf-ip`, `ietf-routing` (RFC 8349), `ietf-ospf` (RFC 9129), `ietf-bfd` (RFC 9314) and `ietf-babel` (RFC 9647). `-t master4` limits the routes to one table. What these modules have no place for, such as the preference of a route, follows [iris-routing.yang](https://github.com/BitrateLLC/Iris/blob/main/docs/yang/iris-routing.yang).

IS-IS, RIP and RIFT are only listed by name and state. LSAs of OSPF come with their headers and as raw data, not decoded. Missing are virtual links, BFD sessions in VRFs, routes of Babel that depend on the source address, and its neighbors without an `interface`.

## NETCONF

`irisctl` serves both and talks to `irisd` through the control socket. The state is that of `irisctl show yang`. The configuration follows [iris-config.yang](https://github.com/BitrateLLC/Iris/blob/main/docs/yang/iris-config.yang): it is one text in the [format of Iris](../config/), in the leaf `/iris-config:config/text`.

The SSH server starts NETCONF (RFC 6241). Add this to `/etc/ssh/sshd_config`:

```text
Subsystem netconf /usr/local/bin/irisctl netconf
```

The user who logs in needs access to the control socket, which usually means root. NETCONF 1.0 and 1.1, subtree filters, edits of `running`, a candidate configuration, commits that must be confirmed, validation and locks are supported. Each session has a candidate configuration of its own. A commit only changes what is in use: copy `running` to `startup` to write the configuration file. While `running` is locked, `irisctl configure` and `irisctl rollback` fail. There are no XPath filters and no notifications.

## RESTCONF

RESTCONF (RFC 8040) is a process of its own that listens on a Unix socket. It has no encryption and no passwords, so it belongs behind a web server:

```bash
irisctl restconf --listen /run/iris/restconf.sock --group www-data
```

```nginx
location ~ ^/(restconf|\.well-known/host-meta) {      # nginx, in a server with TLS
    auth_basic "Iris"; auth_basic_user_file /etc/nginx/iris.htpasswd;
    proxy_pass http://unix:/run/iris/restconf.sock;
}
```

Whoever can reach the socket can change the configuration. Changes through RESTCONF take effect at once and are written to the configuration file; `If-Match` keeps you from overwriting those of others. JSON and XML are supported, and the query parameters `depth`, `fields` and `content`. `/restconf/data/ietf-routing:routing/ribs/rib=master4` reads just one table.

`irisctl show config` prints the configuration in use. If the file has an `include`, this is the whole of it, without comments.
