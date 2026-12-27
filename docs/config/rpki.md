# RPKI, ASPA and BGPsec

```iris
rpki validator {
    server rpki.example.net port 323;    # a name or an address; 323 is the default
    refresh 10m;                         # these three are the defaults; the server may change them,
    retry 30;                            # unless `keep` follows, as in `refresh 10m keep;`
    expire 2h;                           # drop the ROAs after so long without news
    # min-version 1;                     # of the protocol, 0 to 2
    # max-version 1;                     # 2 by default
    # ignore-max-length;                 # also accept more specific routes than the ROAs allow
    # roa-table dn42;                    # for filters that only want these ROAs, see below; repeatable
    roa 203.0.113.0/24 max 24 as 65001;  # static entry
    aspa 65001 providers 65010 65020;    # the providers of an AS, or `0` if it has none; see below
    # ssh {                              # connect through SSH; the default port is 22 then
    #     user rpki;
    #     private-key "/etc/iris/rpki";
    #     known-hosts "/etc/iris/known_hosts";
    # }
}
```

## Origin validation

In filters, `roa_check()` checks a route against the ROAs of all `rpki` blocks and returns `ROA_VALID`, `ROA_INVALID` or `ROA_UNKNOWN`. `roa_check(dn42)` only looks at the blocks with `roa-table dn42;`, and `roa_check(dn42, net, 65001)` checks another prefix or AS. When ROAs change, Iris runs the filters that use them again; for BGP, that takes `rpki-reload`. The neighbors are not asked for their routes (RFC 9324).

For `ssh`, Iris runs the program `ssh`, which has to be installed. The private key must not have a passphrase. The key of the server has to be in the `known-hosts` file, or without that option in `~/.ssh/known_hosts` of the user that runs Iris; otherwise, Iris does not connect.

## ASPA

**ASPA** (from drafts that may still change) finds route leaks: an AS says who its providers are, and a path that does not fit cannot be right. Servers with version 2 of the protocol send this, and `irisctl show aspa` lists it. In filters, `aspa_check()` returns `ASPA_VALID`, `ASPA_INVALID` or `ASPA_UNKNOWN`:

```iris
filter from-neighbor { if aspa_check() = ASPA_INVALID then reject; accept; }
```

What is possible in a path depends on the `role` of the session. Without one, the neighbor is taken for a provider, the least strict case. `aspa_check_upstream()` checks a path as from a customer or peer, `aspa_check_downstream()` as from a provider. As with ROAs, `rpki-reload` checks the routes again after changes.

## BGPsec

**BGPsec** (RFC 8205) signs the path of every route, so that no AS on the way can be left out or made up. It only helps as far as all neighbors on the path do it.

```iris
rpki keys {
    server rpki.example.net;             # validators know the public keys of others
    router-key 65002 "/etc/iris/as65002.pem";   # or read one from a file
}
bgp upstream {
    local as 65001;
    neighbor 192.0.2.2 as 65002;
    bgpsec {
        key "/etc/iris/router.pem";      # sign with this; without it, only check
        # send-only;                     # do not ask the neighbor for signed paths
        # transparent-neighbor;          # a route server that is not in the path
    }
    extended-messages;                   # signatures are long
    ipv4;
}

table main4 ipv4 {
    receive from upstream filter { if bgpsec_check() = ROA_INVALID then reject; accept; }
    send to upstream static;
}
```

`openssl ecparam -name prime256v1 -genkey -noout -out router.pem` makes a key. `bgpsec_check()` returns `ROA_VALID`, `ROA_INVALID` or, for paths without signatures, `ROA_UNKNOWN`. Iris rejects nothing by itself. It needs an eBGP session without `labeled` and without confederations. To use a changed key file, run `irisctl restart <name>`.
