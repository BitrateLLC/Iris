//! Linux Netlink `KernelBackend` implementation (analogous to BIRD's `sysdep/linux/netlink.c`).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::RwLock;
use std::time::Duration;

use async_trait::async_trait;
use futures::{StreamExt, TryStreamExt};
use ipnet::{Ipv4Net, Ipv6Net};
use iris_types::{AddrFamily, InterfaceInfo, NetAddr, Nexthop, RouteDest};
use netlink_packet_route::address::{AddressAttribute, AddressHeaderFlag};
use netlink_packet_route::link::{LinkAttribute, LinkFlag};
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteFlag, RouteMessage, RouteNextHop, RouteNextHopFlag,
    RouteProtocol, RouteScope, RouteType, RouteVia,
};
use netlink_packet_core::NetlinkPayload;
use netlink_packet_route::RouteNetlinkMessage;
use netlink_sys::{AsyncSocket, SocketAddr as NetlinkSocketAddr};
use rtnetlink::constants::{
    RTMGRP_IPV4_IFADDR, RTMGRP_IPV4_ROUTE, RTMGRP_IPV6_IFADDR, RTMGRP_IPV6_ROUTE, RTMGRP_LINK,
};
use rtnetlink::{Handle, IpVersion, new_connection};
use tracing::{debug, info, warn};

use crate::{KernelBackend, KernelRoute, RTPROT_IRIS, SysError, VirtualLink};

pub struct LinuxNetlinkBackend {
    handle: Handle,
    /// REV-27: Linux RTNETLINK allows only one in-flight `NLM_F_DUMP` per socket; serialize
    /// all dump queries across concurrent protocol tasks so callers never hit `-EBUSY`.
    dump_lock: tokio::sync::Mutex<()>,
    /// A connection of its own for interfaces and addresses, so that nobody who asks for them has
    /// to wait until a large routing table has been read.
    links: Handle,
    links_lock: tokio::sync::Mutex<()>,
    ifindex_cache: RwLock<HashMap<String, u32>>,
}

fn is_transient_netlink_err(err: &str) -> bool {
    err.contains("Device or resource busy")
        || err.contains("EBUSY")
        || err.contains("Interrupted")
        || err.contains("os error 16")
        || err.contains("os error 4")
}

impl LinuxNetlinkBackend {
    /// Opens an RTNETLINK socket and spawns the background netlink connection driver on Tokio.
    pub fn connect() -> Result<Self, SysError> {
        let connect = || {
            let (connection, handle, _) =
                new_connection().map_err(|e| SysError::Netlink(e.to_string()))?;
            tokio::spawn(connection);
            Ok::<_, SysError>(handle)
        };
        Ok(Self {
            handle: connect()?,
            dump_lock: tokio::sync::Mutex::new(()),
            links: connect()?,
            links_lock: tokio::sync::Mutex::new(()),
            ifindex_cache: RwLock::new(HashMap::new()),
        })
    }

    /// Resolves an interface name to its live kernel `ifindex` without stale caching (KRT-9).
    async fn resolve_ifindex(&self, name: &str) -> Result<u32, SysError> {
        let _guard = self.links_lock.lock().await;
        let mut links = self
            .links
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
            self.ifindex_cache
                .write()
                .expect("ifindex cache poisoned")
                .remove(name);
            Err(SysError::InterfaceNotFound(name.to_string()))
        }
    }

    /// Caller must hold `self.dump_lock`.
    async fn ifindex_name_map_locked(&self) -> Result<HashMap<u32, String>, SysError> {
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

    async fn list_interfaces_once(&self) -> Result<Vec<InterfaceInfo>, SysError> {
        let mut by_idx: HashMap<u32, InterfaceInfo> = HashMap::new();
        let mut links = self.links.link().get().execute();
        while let Some(link) = links
            .try_next()
            .await
            .map_err(|e| SysError::Netlink(e.to_string()))?
        {
            let index = link.header.index;
            let up = link.header.flags.contains(&LinkFlag::Up);
            let carrier = link.header.flags.contains(&LinkFlag::LowerUp);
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
                    carrier,
                    addrs: Vec::new(),
                    peer_addrs: Vec::new(),
                },
            );
        }

        let mut addrs = self.links.address().get().execute();
        while let Some(addr_msg) = addrs
            .try_next()
            .await
            .map_err(|e| SysError::Netlink(e.to_string()))?
        {
            let prefix_len = addr_msg.header.prefix_len;
            let ifidx = addr_msg.header.index;
            // DEV-4 / BIRD2 `sysdep/linux/netlink.c:1264`:
            // On point-to-point interfaces (`10.1.1.1 peer 10.1.1.2/32`), IFA_LOCAL is the local IP
            // and IFA_ADDRESS is the remote peer IP. For host-length prefixes (/32 or /128), BIRD
            // imports the peer address (`IFA_ADDRESS`), falling back to `IFA_LOCAL` when absent.
            let mut local_ip: Option<IpAddr> = None;
            let mut addr_ip: Option<IpAddr> = None;
            for attr in addr_msg.attributes {
                match attr {
                    AddressAttribute::Local(ip) => local_ip = Some(ip),
                    AddressAttribute::Address(ip) => addr_ip = Some(ip),
                    _ => {}
                }
            }
            let (effective_ip, is_p2p_peer) = match (local_ip, addr_ip) {
                (Some(loc), Some(peer))
                    if loc != peer
                        && ((loc.is_ipv4() && prefix_len == 32)
                            || (loc.is_ipv6() && prefix_len == 128)) =>
                {
                    (Some(peer), true)
                }
                _ => (local_ip.or(addr_ip), false),
            };
            if let Some(ip) = effective_ip {
                let net = match ip {
                    IpAddr::V4(v4) => Ipv4Net::new(v4, prefix_len).ok().map(NetAddr::V4),
                    IpAddr::V6(v6) => Ipv6Net::new(v6, prefix_len).ok().map(NetAddr::V6),
                };
                if let (Some(iface), Some(net)) = (by_idx.get_mut(&ifidx), net) {
                    iface.addrs.push(net);
                    if is_p2p_peer {
                        iface.peer_addrs.push(net);
                    }
                }
            }
        }

        Ok(by_idx.into_values().collect())
    }

    async fn list_routes_once(
        &self,
        family: AddrFamily,
        table_id: u32,
    ) -> Result<Vec<KernelRoute>, SysError> {
        let ifnames = self.ifindex_name_map_locked().await?;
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

    async fn build_virtual_link(&self, link: &VirtualLink) -> Result<(), SysError> {
        let failed = |e: rtnetlink::Error| {
            SysError::Netlink(format!("cannot create {} on {}: {e}", link.name, link.parent))
        };

        // Otherwise the parent also answers for the virtual addresses, with its own MAC address,
        // and announces them with it when it looks for a neighbor.
        raise_sysctl(&link.parent, "arp_ignore", 1);
        raise_sysctl(&link.parent, "arp_announce", 2);

        // In bridge mode, the parent still gets packets that come from the same virtual MAC.
        let mut req = self.links.link().add().macvlan(
            link.name.clone(),
            link.parent_index,
            MACVLAN_MODE_BRIDGE,
        );
        let msg = req.message_mut();
        msg.header.flags.clear(); // Not up yet
        msg.attributes.push(LinkAttribute::Address(link.mac.to_vec()));
        req.execute().await.map_err(failed)?;

        for (family, key, value) in [
            ("ipv4", "arp_ignore", 1),
            // Packets come in here, but the way back is through the parent.
            ("ipv4", "rp_filter", 2),
            ("ipv6", "accept_ra", 0),
            ("ipv6", "accept_dad", 0),
            // No address derived from the MAC address, which other routers have, too
            ("ipv6", "addr_gen_mode", 1),
        ] {
            set_sysctl(family, &link.name, key, value);
        }

        let index = self.resolve_ifindex(&link.name).await?;
        self.links
            .link()
            .set(index)
            .up()
            .execute()
            .await
            .map_err(failed)?;
        for addr in &link.addrs {
            let (ip, prefix_len) = match addr {
                NetAddr::V4(n) => (IpAddr::V4(n.addr()), n.prefix_len()),
                NetAddr::V6(n) => (IpAddr::V6(n.addr()), n.prefix_len()),
            };
            let mut req = self.links.address().add(index, ip, prefix_len);
            if ip.is_ipv6() {
                // The address may be in use by the router that is being replaced.
                req.message_mut().header.flags.push(AddressHeaderFlag::Nodad);
            }
            req.execute().await.map_err(failed)?;
        }
        Ok(())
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
        for attempt in 0..4u32 {
            let res = {
                let _guard = self.links_lock.lock().await;
                self.list_interfaces_once().await
            };
            match res {
                Ok(v) => return Ok(v),
                Err(SysError::Netlink(ref msg))
                    if attempt < 3 && is_transient_netlink_err(msg) =>
                {
                    tokio::time::sleep(Duration::from_millis(15 * u64::from(attempt + 1))).await;
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!()
    }

    async fn list_routes(
        &self,
        family: AddrFamily,
        table_id: u32,
    ) -> Result<Vec<KernelRoute>, SysError> {
        for attempt in 0..4u32 {
            let res = {
                let _guard = self.dump_lock.lock().await;
                self.list_routes_once(family, table_id).await
            };
            match res {
                Ok(v) => return Ok(v),
                Err(SysError::Netlink(ref msg))
                    if attempt < 3 && is_transient_netlink_err(msg) =>
                {
                    tokio::time::sleep(Duration::from_millis(15 * u64::from(attempt + 1))).await;
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!()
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
                                    // KRT-5: RFC 8950 IPv4 route over IPv6 nexthop via Linux RTA_VIA
                                    req.message_mut()
                                        .attributes
                                        .push(RouteAttribute::Via(RouteVia::Inet6(gw)));
                                    if nh.onlink {
                                        req.message_mut().header.flags.push(RouteFlag::Onlink);
                                    }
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
                                        rnh.attributes
                                            .push(RouteAttribute::Via(RouteVia::Inet6(gw)));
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

    async fn create_virtual_link(&self, link: &VirtualLink) -> Result<(), SysError> {
        self.delete_virtual_link(&link.name).await?;
        let result = self.build_virtual_link(link).await;
        if result.is_err() {
            let _ = self.delete_virtual_link(&link.name).await;
        }
        result
    }

    async fn delete_virtual_link(&self, name: &str) -> Result<(), SysError> {
        let failed =
            |e: rtnetlink::Error| SysError::Netlink(format!("cannot delete {name}: {e}"));
        let found = {
            let _guard = self.links_lock.lock().await;
            let mut links = self.links.link().get().match_name(name.into()).execute();
            links.try_next().await
        };
        let index = match found {
            Ok(Some(link)) => link.header.index,
            Ok(None) => return Ok(()),
            Err(e) if errno(&e) == Some(ENODEV) => return Ok(()),
            Err(e) => return Err(failed(e)),
        };
        match self.links.link().del(index).execute().await {
            Err(e) if errno(&e) != Some(ENODEV) => Err(failed(e)),
            _ => Ok(()),
        }
    }

    fn subscribe_interface_events(&self) -> Option<tokio::sync::mpsc::Receiver<()>> {
        self.subscribe_groups(RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR, false)
    }

    fn subscribe_route_events(&self) -> Option<tokio::sync::mpsc::Receiver<()>> {
        self.subscribe_groups(RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE, true)
    }
}

const MACVLAN_MODE_BRIDGE: u32 = 4;
const ENODEV: i32 = 19;

fn errno(err: &rtnetlink::Error) -> Option<i32> {
    match err {
        rtnetlink::Error::NetlinkError(msg) => msg.code.map(|code| -code.get()),
        _ => None,
    }
}

fn sysctl_path(family: &str, link: &str, key: &str) -> String {
    format!("/proc/sys/net/{family}/conf/{link}/{key}")
}

/// Best effort: `/proc/sys` can be read-only in containers, and IPv6 may be turned off.
fn set_sysctl(family: &str, link: &str, key: &str, value: u8) {
    let path = sysctl_path(family, link, key);
    match std::fs::write(&path, value.to_string()) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            warn!(path, value, error = %e, "cannot change a kernel setting");
        }
        _ => {}
    }
}

fn raise_sysctl(link: &str, key: &str, value: u8) {
    let current = std::fs::read_to_string(sysctl_path("ipv4", link, key));
    if current.is_ok_and(|c| c.trim().parse::<u8>().is_ok_and(|c| c < value)) {
        info!(link, key, value, "changing a kernel setting for virtual addresses");
        set_sysctl("ipv4", link, key, value);
    }
}

fn parse_route_message(
    msg: &RouteMessage,
    family: AddrFamily,
    expected_table: u32,
    ifnames: &HashMap<u32, String>,
) -> Option<KernelRoute> {
    // KRT-10: Skip policy/TOS or source-specific routes so they are never misimported as normal routes
    if msg.header.tos != 0 || msg.header.source_prefix_length != 0 {
        return None;
    }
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
            RouteAttribute::Via(RouteVia::Inet(v4)) => gateway = Some(IpAddr::V4(*v4)),
            RouteAttribute::Via(RouteVia::Inet6(v6)) => gateway = Some(IpAddr::V6(*v6)),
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
                            RouteAttribute::Via(RouteVia::Inet(v4)) => {
                                hop_gw = Some(IpAddr::V4(*v4));
                            }
                            RouteAttribute::Via(RouteVia::Inet6(v6)) => {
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
