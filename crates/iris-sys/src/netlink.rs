//! Linux Netlink `KernelBackend` implementation (analogous to BIRD's `sysdep/linux/netlink.c`).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::RwLock;

use async_trait::async_trait;
use futures::{StreamExt, TryStreamExt};
use ipnet::{Ipv4Net, Ipv6Net};
use iris_types::{AddrFamily, InterfaceInfo, NetAddr, Nexthop, RouteDest};
use netlink_packet_route::address::AddressAttribute;
use netlink_packet_route::link::{LinkAttribute, LinkFlag};
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteFlag, RouteMessage, RouteNextHop, RouteNextHopFlag,
    RouteProtocol, RouteScope, RouteType,
};
use netlink_packet_core::NetlinkPayload;
use netlink_packet_route::RouteNetlinkMessage;
use netlink_sys::{AsyncSocket, SocketAddr as NetlinkSocketAddr};
use rtnetlink::constants::{
    RTMGRP_IPV4_IFADDR, RTMGRP_IPV4_ROUTE, RTMGRP_IPV6_IFADDR, RTMGRP_IPV6_ROUTE, RTMGRP_LINK,
};
use rtnetlink::{Handle, IpVersion, new_connection};
use tracing::{debug, warn};

use crate::{KernelBackend, KernelRoute, RTPROT_IRIS, SysError};

pub struct LinuxNetlinkBackend {
    handle: Handle,
    ifindex_cache: RwLock<HashMap<String, u32>>,
}

impl LinuxNetlinkBackend {
    /// Opens an RTNETLINK socket and spawns the background netlink connection driver on Tokio.
    pub fn connect() -> Result<Self, SysError> {
        let (connection, handle, _) =
            new_connection().map_err(|e| SysError::Netlink(e.to_string()))?;
        tokio::spawn(connection);
        Ok(Self {
            handle,
            ifindex_cache: RwLock::new(HashMap::new()),
        })
    }

    async fn resolve_ifindex(&self, name: &str) -> Result<u32, SysError> {
        if let Some(&idx) = self
            .ifindex_cache
            .read()
            .expect("ifindex cache poisoned")
            .get(name)
        {
            return Ok(idx);
        }
        let mut links = self
            .handle
            .link()
            .get()
            .match_name(name.to_string())
            .execute();
        if let Some(link) = links
            .try_next()
            .await
            .map_err(|e| SysError::Netlink(e.to_string()))?
        {
            let idx = link.header.index;
            self.ifindex_cache
                .write()
                .expect("ifindex cache poisoned")
                .insert(name.to_string(), idx);
            Ok(idx)
        } else {
            Err(SysError::InterfaceNotFound(name.to_string()))
        }
    }

    async fn ifindex_name_map(&self) -> Result<HashMap<u32, String>, SysError> {
        let mut map = HashMap::new();
        let mut rev = HashMap::new();
        let mut links = self.handle.link().get().execute();
        while let Some(link) = links
            .try_next()
            .await
            .map_err(|e| SysError::Netlink(e.to_string()))?
        {
            for attr in link.attributes {
                if let LinkAttribute::IfName(name) = attr {
                    rev.insert(name.clone(), link.header.index);
                    map.insert(link.header.index, name);
                    break;
                }
            }
        }
        *self.ifindex_cache.write().expect("ifindex cache poisoned") = rev;
        Ok(map)
    }

    fn subscribe_groups(
        &self,
        groups: u32,
        ignore_iris_route_echo: bool,
    ) -> Option<tokio::sync::mpsc::Receiver<()>> {
        let Ok((mut conn, _, mut messages)) = new_connection() else {
            return None;
        };
        let addr = NetlinkSocketAddr::new(0, groups);
        if let Err(err) = conn.socket_mut().socket_mut().bind(&addr) {
            warn!(error = %err, groups, "failed binding Netlink multicast socket");
            return None;
        }
        let conn_handle = tokio::spawn(conn);

        let (tx, rx) = tokio::sync::mpsc::channel(64);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = tx.closed() => {
                        break;
                    }
                    item = messages.next() => {
                        let Some((msg, _)) = item else {
                            break;
                        };
                        // BIRD `sysdep/linux/netlink.c` behavior: ignore kernel echoes of our own RTPROT_IRIS
                        // route additions/deletions so `learn = true` never enters a self-triggering scan loop.
                        if ignore_iris_route_echo
                            && let NetlinkPayload::InnerMessage(
                                RouteNetlinkMessage::NewRoute(r) | RouteNetlinkMessage::DelRoute(r),
                            ) = msg.payload
                                && u8::from(r.header.protocol) == RTPROT_IRIS {
                                    continue;
                                }
                        if tx.try_send(()).is_err() && tx.is_closed() {
                            break;
                        }
                    }
                }
            }
            conn_handle.abort();
        });
        Some(rx)
    }
}

#[async_trait]
impl KernelBackend for LinuxNetlinkBackend {
    async fn list_interfaces(&self) -> Result<Vec<InterfaceInfo>, SysError> {
        let mut by_idx: HashMap<u32, InterfaceInfo> = HashMap::new();
        let mut links = self.handle.link().get().execute();
        while let Some(link) = links
            .try_next()
            .await
            .map_err(|e| SysError::Netlink(e.to_string()))?
        {
            let index = link.header.index;
            let up = link.header.flags.contains(&LinkFlag::Up);
            let mut name = format!("if{index}");
            let mut mtu = 1500;
            for attr in link.attributes {
                match attr {
                    LinkAttribute::IfName(n) => name = n,
                    LinkAttribute::Mtu(m) => mtu = m,
                    _ => {}
                }
            }
            by_idx.insert(
                index,
                InterfaceInfo {
                    index,
                    name,
                    up,
                    mtu,
                    addrs: Vec::new(),
                },
            );
        }

        let mut addrs = self.handle.address().get().execute();
        while let Some(addr_msg) = addrs
            .try_next()
            .await
            .map_err(|e| SysError::Netlink(e.to_string()))?
        {
            let prefix_len = addr_msg.header.prefix_len;
            let ifidx = addr_msg.header.index;
            // On Linux P2P interfaces (WireGuard, PPP, GRE), IFA_LOCAL is the local IP while
            // IFA_ADDRESS is the remote peer IP. Prefer IFA_LOCAL when present.
            let mut local_ip: Option<IpAddr> = None;
            let mut addr_ip: Option<IpAddr> = None;
            for attr in addr_msg.attributes {
                match attr {
                    AddressAttribute::Local(ip) => local_ip = Some(ip),
                    AddressAttribute::Address(ip) => addr_ip = Some(ip),
                    _ => {}
                }
            }
            if let Some(ip) = local_ip.or(addr_ip) {
                let net = match ip {
                    IpAddr::V4(v4) => Ipv4Net::new(v4, prefix_len).ok().map(NetAddr::V4),
                    IpAddr::V6(v6) => Ipv6Net::new(v6, prefix_len).ok().map(NetAddr::V6),
                };
                if let (Some(iface), Some(net)) = (by_idx.get_mut(&ifidx), net) {
                    iface.addrs.push(net);
                }
            }
        }

        Ok(by_idx.into_values().collect())
    }

    async fn list_routes(
        &self,
        family: AddrFamily,
        table_id: u32,
    ) -> Result<Vec<KernelRoute>, SysError> {
        let ifnames = self.ifindex_name_map().await?;
        let ip_ver = match family {
            AddrFamily::Ipv4 => IpVersion::V4,
            AddrFamily::Ipv6 => IpVersion::V6,
        };

        let mut routes = Vec::new();
        let mut stream = self.handle.route().get(ip_ver).execute();
        while let Some(msg) = stream
            .try_next()
            .await
            .map_err(|e| SysError::Netlink(e.to_string()))?
        {
            if let Some(parsed) = parse_route_message(&msg, family, table_id, &ifnames) {
                routes.push(parsed);
            }
        }
        Ok(routes)
    }

    async fn replace_route(&self, route: &KernelRoute) -> Result<(), SysError> {
        debug!(
            table_id = route.table_id,
            prefix = %route.prefix,
            dest = %route.dest,
            metric = ?route.metric,
            "installing route via netlink"
        );

        let proto = RouteProtocol::from(route.protocol);
        match route.prefix {
            NetAddr::V4(net) => {
                let mut req = self
                    .handle
                    .route()
                    .add()
                    .v4()
                    .destination_prefix(net.network(), net.prefix_len())
                    .table_id(route.table_id)
                    .protocol(proto)
                    .replace();

                match &route.dest {
                    RouteDest::Unicast(nhs) => {
                        if nhs.is_empty() {
                            return Err(SysError::UnsupportedDest("empty nexthop list".into()));
                        }
                        if nhs.len() == 1 {
                            let nh = &nhs[0];
                            match nh.gateway {
                                Some(IpAddr::V4(gw)) => {
                                    req = req.gateway(gw);
                                    if nh.onlink {
                                        req.message_mut().header.flags.push(RouteFlag::Onlink);
                                    }
                                }
                                Some(IpAddr::V6(gw)) => {
                                    return Err(SysError::UnsupportedDest(format!(
                                        "IPv6 gateway {gw} on IPv4 route requires RTA_VIA"
                                    )));
                                }
                                None if nh.interface.is_some() => {
                                    // Device-only route requires RT_SCOPE_LINK on Linux
                                    req.message_mut().header.scope = RouteScope::Link;
                                }
                                None => {
                                    return Err(SysError::UnsupportedDest(
                                        "nexthop missing both gateway and interface".into(),
                                    ));
                                }
                            }
                            if let Some(ref ifname) = nh.interface {
                                let idx = self.resolve_ifindex(ifname).await?;
                                req = req.output_interface(idx);
                            }
                        } else {
                            let mut hops = Vec::with_capacity(nhs.len());
                            for nh in nhs {
                                let mut rnh = RouteNextHop::default();
                                rnh.hops = nh.weight.saturating_sub(1);
                                if nh.onlink {
                                    rnh.flags.push(RouteNextHopFlag::Onlink);
                                }
                                if let Some(ref ifname) = nh.interface {
                                    rnh.interface_index = self.resolve_ifindex(ifname).await?;
                                }
                                match nh.gateway {
                                    Some(IpAddr::V4(gw)) => {
                                        rnh.attributes
                                            .push(RouteAttribute::Gateway(RouteAddress::Inet(gw)));
                                    }
                                    Some(IpAddr::V6(gw)) => {
                                        return Err(SysError::UnsupportedDest(format!(
                                            "IPv6 gateway {gw} on IPv4 ECMP route requires RTA_VIA"
                                        )));
                                    }
                                    None => {}
                                }
                                hops.push(rnh);
                            }
                            req.message_mut()
                                .attributes
                                .push(RouteAttribute::MultiPath(hops));
                        }
                    }
                    RouteDest::Blackhole => {
                        req.message_mut().header.kind = RouteType::BlackHole;
                    }
                    RouteDest::Unreachable => {
                        req.message_mut().header.kind = RouteType::Unreachable;
                    }
                    RouteDest::Prohibit => {
                        req.message_mut().header.kind = RouteType::Prohibit;
                    }
                }
                if let Some(metric) = route.metric {
                    req = req.priority(metric);
                }

                req.execute()
                    .await
                    .map_err(|e| SysError::Netlink(e.to_string()))
            }
            NetAddr::V6(net) => {
                let mut req = self
                    .handle
                    .route()
                    .add()
                    .v6()
                    .destination_prefix(net.network(), net.prefix_len())
                    .table_id(route.table_id)
                    .protocol(proto)
                    .replace();

                match &route.dest {
                    RouteDest::Unicast(nhs) => {
                        if nhs.is_empty() {
                            return Err(SysError::UnsupportedDest("empty nexthop list".into()));
                        }
                        if nhs.len() == 1 {
                            let nh = &nhs[0];
                            match nh.gateway {
                                Some(IpAddr::V6(gw)) => {
                                    req = req.gateway(gw);
                                    if nh.onlink {
                                        req.message_mut().header.flags.push(RouteFlag::Onlink);
                                    }
                                }
                                Some(IpAddr::V4(gw)) => {
                                    return Err(SysError::UnsupportedDest(format!(
                                        "IPv4 gateway {gw} invalid on IPv6 route"
                                    )));
                                }
                                None if nh.interface.is_some() => {
                                    req.message_mut().header.scope = RouteScope::Link;
                                }
                                None => {
                                    return Err(SysError::UnsupportedDest(
                                        "nexthop missing both gateway and interface".into(),
                                    ));
                                }
                            }
                            if let Some(ref ifname) = nh.interface {
                                let idx = self.resolve_ifindex(ifname).await?;
                                req = req.output_interface(idx);
                            }
                        } else {
                            let mut hops = Vec::with_capacity(nhs.len());
                            for nh in nhs {
                                let mut rnh = RouteNextHop::default();
                                rnh.hops = nh.weight.saturating_sub(1);
                                if nh.onlink {
                                    rnh.flags.push(RouteNextHopFlag::Onlink);
                                }
                                if let Some(ref ifname) = nh.interface {
                                    rnh.interface_index = self.resolve_ifindex(ifname).await?;
                                }
                                match nh.gateway {
                                    Some(IpAddr::V6(gw)) => {
                                        rnh.attributes
                                            .push(RouteAttribute::Gateway(RouteAddress::Inet6(gw)));
                                    }
                                    Some(IpAddr::V4(gw)) => {
                                        return Err(SysError::UnsupportedDest(format!(
                                            "IPv4 gateway {gw} invalid on IPv6 ECMP route"
                                        )));
                                    }
                                    None => {}
                                }
                                hops.push(rnh);
                            }
                            req.message_mut()
                                .attributes
                                .push(RouteAttribute::MultiPath(hops));
                        }
                    }
                    RouteDest::Blackhole => {
                        req.message_mut().header.kind = RouteType::BlackHole;
                    }
                    RouteDest::Unreachable => {
                        req.message_mut().header.kind = RouteType::Unreachable;
                    }
                    RouteDest::Prohibit => {
                        req.message_mut().header.kind = RouteType::Prohibit;
                    }
                }
                if let Some(metric) = route.metric {
                    req = req.priority(metric);
                }

                req.execute()
                    .await
                    .map_err(|e| SysError::Netlink(e.to_string()))
            }
        }
    }

    async fn delete_route(
        &self,
        table_id: u32,
        prefix: NetAddr,
        metric: Option<u32>,
    ) -> Result<(), SysError> {
        debug!(table_id, %prefix, ?metric, "deleting route via netlink");
        let mut msg = RouteMessage::default();
        msg.header.protocol = RouteProtocol::from(RTPROT_IRIS);
        // BIRD `sysdep/linux/netlink.c`: use RT_SCOPE_NOWHERE wildcard so both RT_SCOPE_UNIVERSE
        // and RT_SCOPE_LINK (device-only) routes are matched and deleted cleanly on Linux IPv4.
        msg.header.scope = RouteScope::NoWhere;
        msg.attributes.push(RouteAttribute::Table(table_id));
        if let Some(m) = metric {
            msg.attributes.push(RouteAttribute::Priority(m));
        }

        match prefix {
            NetAddr::V4(net) => {
                msg.header.address_family = netlink_packet_route::AddressFamily::Inet;
                msg.header.destination_prefix_length = net.prefix_len();
                if net.prefix_len() > 0 {
                    msg.attributes
                        .push(RouteAttribute::Destination(RouteAddress::Inet(net.network())));
                }
            }
            NetAddr::V6(net) => {
                msg.header.address_family = netlink_packet_route::AddressFamily::Inet6;
                msg.header.destination_prefix_length = net.prefix_len();
                if net.prefix_len() > 0 {
                    msg.attributes
                        .push(RouteAttribute::Destination(RouteAddress::Inet6(net.network())));
                }
            }
        }

        self.handle
            .route()
            .del(msg)
            .execute()
            .await
            .map_err(|e| SysError::Netlink(e.to_string()))
    }

    fn subscribe_interface_events(&self) -> Option<tokio::sync::mpsc::Receiver<()>> {
        self.subscribe_groups(RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR, false)
    }

    fn subscribe_route_events(&self) -> Option<tokio::sync::mpsc::Receiver<()>> {
        self.subscribe_groups(RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE, true)
    }
}

fn parse_route_message(
    msg: &RouteMessage,
    family: AddrFamily,
    expected_table: u32,
    ifnames: &HashMap<u32, String>,
) -> Option<KernelRoute> {
    let mut table_id = u32::from(msg.header.table);
    let mut dst_ip: Option<IpAddr> = None;
    let mut gateway: Option<IpAddr> = None;
    let mut oif: Option<u32> = None;
    let mut metric: Option<u32> = None;
    let mut multipath_nhs: Vec<Nexthop> = Vec::new();

    for attr in &msg.attributes {
        match attr {
            RouteAttribute::Table(t) => table_id = *t,
            RouteAttribute::Destination(RouteAddress::Inet(v4)) => dst_ip = Some(IpAddr::V4(*v4)),
            RouteAttribute::Destination(RouteAddress::Inet6(v6)) => dst_ip = Some(IpAddr::V6(*v6)),
            RouteAttribute::Gateway(RouteAddress::Inet(v4)) => gateway = Some(IpAddr::V4(*v4)),
            RouteAttribute::Gateway(RouteAddress::Inet6(v6)) => gateway = Some(IpAddr::V6(*v6)),
            RouteAttribute::Oif(idx) => oif = Some(*idx),
            RouteAttribute::Priority(p) => metric = Some(*p),
            RouteAttribute::MultiPath(hops) => {
                for hop in hops {
                    let mut hop_gw = None;
                    for hattr in &hop.attributes {
                        match hattr {
                            RouteAttribute::Gateway(RouteAddress::Inet(v4)) => {
                                hop_gw = Some(IpAddr::V4(*v4));
                            }
                            RouteAttribute::Gateway(RouteAddress::Inet6(v6)) => {
                                hop_gw = Some(IpAddr::V6(*v6));
                            }
                            _ => {}
                        }
                    }
                    let hop_iface = if hop.interface_index != 0 {
                        ifnames.get(&hop.interface_index).cloned()
                    } else {
                        None
                    };
                    let onlink = hop.flags.contains(&RouteNextHopFlag::Onlink);
                    multipath_nhs.push(Nexthop {
                        gateway: hop_gw,
                        interface: hop_iface,
                        weight: hop.hops.saturating_add(1),
                        onlink,
                    });
                }
            }
            _ => {}
        }
    }

    if table_id != expected_table {
        return None;
    }

    let plen = msg.header.destination_prefix_length;
    let prefix = match family {
        AddrFamily::Ipv4 => {
            let ip = match dst_ip {
                Some(IpAddr::V4(v4)) => v4,
                None => Ipv4Addr::UNSPECIFIED,
                _ => return None,
            };
            NetAddr::V4(Ipv4Net::new(ip, plen).ok()?.trunc())
        }
        AddrFamily::Ipv6 => {
            let ip = match dst_ip {
                Some(IpAddr::V6(v6)) => v6,
                None => Ipv6Addr::UNSPECIFIED,
                _ => return None,
            };
            NetAddr::V6(Ipv6Net::new(ip, plen).ok()?.trunc())
        }
    };

    let dest = match msg.header.kind {
        RouteType::BlackHole => RouteDest::Blackhole,
        RouteType::Unreachable => RouteDest::Unreachable,
        RouteType::Prohibit => RouteDest::Prohibit,
        RouteType::Unicast => {
            if !multipath_nhs.is_empty() {
                RouteDest::Unicast(multipath_nhs)
            } else {
                let iface = oif.and_then(|idx| ifnames.get(&idx).cloned());
                let onlink = msg.header.flags.contains(&RouteFlag::Onlink);
                RouteDest::Unicast(vec![Nexthop {
                    gateway,
                    interface: iface,
                    weight: 1,
                    onlink,
                }])
            }
        }
        _ => return None,
    };

    Some(KernelRoute {
        table_id,
        prefix,
        dest,
        protocol: u8::from(msg.header.protocol),
        metric,
    })
}
