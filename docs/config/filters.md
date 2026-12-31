# Filter language

A filter looks at one route at a time, may change it, and ends with `accept` or `reject`.

```iris
filter from-peer {
    if net.len > 24 then reject;         # nothing smaller than a /24
    if (65002, 666) ~ bgp_community then {
        bgp_local_pref = 50;
        bgp_community.delete((65002, *));
    }
    accept;
}
```

**A route that reaches the end without a verdict is rejected.**

## Where filters are used

In the block of a table, after `receive from <name>` or `send to <name>`, and in a `pipe`:

```iris
bgp peer {
    local as 65001;
    neighbor 192.0.2.2 as 65002;
    ipv4;
    ipv6;
}

table main4 ipv4 {
    receive from peer filter from-peer;  # a filter with a name
    send to peer where net ~ [ 203.0.113.0/24 ];   # accept only what matches
}
table main6 ipv6 {
    receive from peer filter { if net.len > 48 then reject; accept; }   # written in place
    send to peer static, direct;         # by kind or name, without a filter
}
```

A `receive` filter sees routes as the neighbor sent them, a `send` filter as they are in the table. Changes in a `send` filter only affect what this neighbor gets.

After `irisctl configure`, changed filters apply to all routes that are there, without a restart of the session. BGP asks the neighbor to send its routes again if necessary.

## Statements

| Statement | Meaning |
| :--- | :--- |
| `accept;`, `reject;` | Ends the filter, also from inside a function. `reject "too long";` writes the text to the log. |
| `if … then …; else …;` | `{ … }` holds several statements. |
| `case … { … }` | Compares one value with several, or with [sets](#sets), see below. The first match counts. |
| `int n = 5;`, `n = n + 1;` | Makes a variable, and changes it. Types are `int`, `bool`, `string`, `ip`, `prefix`, `pair`, `clist`, `eclist`, `lclist` and `bgppath`; they are not checked. |
| `print "med: ", bgp_med;` | Writes to the log |
| `bgp_med = 10;` | Changes the route, see [Attributes](#attributes) |

```iris
filter by-origin {
    case bgp_path.last {
        65010, 65011: bgp_local_pref = 200;
        [ 65100..65199 ]: bgp_local_pref = 150;
        else: bgp_local_pref = 100;
    }
    accept;
}
```

## Functions

```iris
function is_private() -> bool {
    return net ~ [ 10.0.0.0/8+, 172.16.0.0/12+, 192.168.0.0/16+ ];
}
function shorter_than(int limit) -> bool {
    return net.len < limit;
}
filter sane {
    if is_private() || shorter_than(8) then reject;
    accept;
}
```

Functions are written at the top level of the file. They see the route, but not the variables of the filter that calls them.

## Operators

| Operator | Meaning |
| :--- | :--- |
| `=`, `!=` | Equal, not equal |
| `<`, `<=`, `>`, `>=` | For numbers only |
| `~`, `!~` | Matches, does not match, see [Sets](#sets) |
| `+`, `-`, `*`, `/` | Integers |
| `!` | Not. It applies to the whole comparison after it: `!net.len = 24` |
| `&&`, `\|\|` | And, or |

**`&&` and `||` have the same rank and are read from left to right.** `a || b && c` means `(a || b) && c`, so write parentheses.

### How deep filters can be

Blocks, parentheses, calls and calculations can be up to 100 levels deep in each other, everything counted together. Each `+`, `-`, `*` or `/` in a row is one level too. Chains of `else if` and of `&&` and `||` can be as long as you like, which matters for filters that a script writes. For long lists, a [set](#sets) is shorter and faster.

## Sets

| Expression | Matches |
| :--- | :--- |
| `net ~ [ 10.0.0.0/8 ]` | Exactly this prefix |
| `net ~ [ 10.0.0.0/8+ ]` | This prefix and everything inside it |
| `net ~ [ 10.0.0.0/8- ]` | This prefix and everything around it |
| `net ~ [ 10.0.0.0/8{16,24} ]` | What is inside it and has a length from 16 to 24 |
| `net ~ 10.0.0.0/8` | The same as `[ 10.0.0.0/8+ ]` |
| `bgp_path ~ [ 65010, 65100..65199 ]` | One of these ASes is anywhere in the path |
| `65010 ~ bgp_path` | This AS is in the path |
| `bgp_path.last ~ [ 65010, 65011 ]` | The route comes from one of these ASes |
| `(65001, 100) ~ bgp_community` | It has this community; `*` stands for any number |
| `bgp_community ~ [ (65001, 100), (65002, *) ]` | It has one of these |
| `source ~ [ RTS_STATIC, RTS_BGP ]` | Where the route is from |
| `gw ~ [ 192.0.2.1, 192.0.2.2 ]`, `gw ~ 192.0.2.0/24` | An address |
| `proto ~ "peer*"` | The name of the protocol; `*` and `?` work |

A set has elements of one kind only. To use one several times, give it a name:

```iris
let MY_NETS = [ 203.0.113.0/24, 198.51.100.0/24{24,25} ];
filter to-peer { if net ~ $MY_NETS then accept; reject; }
```

## Attributes

| Name | What it is | Can be changed |
| :--- | :--- | :--- |
| `net`, `net.len` | Prefix, and its length | No |
| `source` | `RTS_STATIC`, `RTS_DIRECT`, `RTS_KERNEL`, `RTS_BGP`, `RTS_OSPF`, `RTS_BABEL`, `RTS_RIP`, `RTS_ISIS`, `RTS_RIFT`, `RTS_RSVP`, `RTS_NHRP`, `RTS_PIPE` or `RTS_AGGREGATED` | No |
| `proto` | Name of the block that the route is from | No |
| `from` | Address of the neighbor that sent it | No |
| `ifname` | Outgoing interface | No |
| `gw` | Next hop | Yes, to an address |
| `dest` | `RTD_UNICAST`, `RTD_BLACKHOLE`, `RTD_UNREACHABLE` or `RTD_PROHIBIT` | Yes |
| `preference` | Which protocol wins: 0 to 65535, higher is better | Yes |
| `igp_metric` | Cost of the way to the next hop | Yes |
| `bgp_path` | AS path, with `.len`, `.first` (the neighbor), `.last` (the origin) and `.empty` | See below |
| `bgp_local_pref` | Higher is better | Yes |
| `bgp_med` | Lower is better | Yes |
| `bgp_origin` | `ORIGIN_IGP`, `ORIGIN_EGP` or `ORIGIN_INCOMPLETE` | Yes |
| `bgp_next_hop` | Next hop as in the BGP message | Yes, to an address |
| `bgp_community`, `bgp_large_community`, `bgp_ext_community` | Communities, with `.len` and `.empty` | See below |
| `bgp_aigp` | Accumulated metric | Yes |
| `bgp_otc` | AS of the "only to customer" attribute (RFC 9234) | No |
| `ospf_metric1`, `ospf_metric2`, `ospf_tag` | | Yes |
| `isis_metric`, `isis_level`, `isis_tag` | | Yes |
| `rip_metric`, `rip_tag`, `rift_metric`, `rift_tag` | | Yes |

Paths and communities are changed like this:

```iris
filter to-backup {
    bgp_path.prepend(65001);             # one more time in front
    bgp_path.delete(64512);              # or a set: [ 64512..65534 ]
    bgp_community.add((65001, 100));
    bgp_community.delete((65001, *));
    bgp_large_community.add((65001, 1, 100));
    bgp_ext_community.empty;             # remove all
    accept;
}
```

### Attributes that are not there

Not every route has every attribute. `=` with a missing attribute is false and `!=` true, but **`<` and `>` reject the route** and write a `filter runtime error` to the log. Ask first:

```iris
filter low-med { if defined(bgp_med) && bgp_med < 100 then accept; reject; }
```

`bgp_path` and the communities are just empty when they are missing.

### Extended communities

Extended communities are written as `(rt, 65001, 100)`, `(ro, 65001, 100)` or, with an IPv6 address, `(rt, 2001:db8::1, 100)`. `(link_bandwidth, 65001, 125000000)` tells the bandwidth in bytes per second (RFC 10005) and stays within the AS; `link_bandwidth_transitive` does not. When all routes of an ECMP group have one, traffic is divided accordingly. In comparisons and `delete`, `*` stands for any value: `(rt, *, *)`. `(color, 0, 100)` chooses an SR policy, see [Traffic engineering](./traffic-engineering).
