//! Linux Netlink `KernelBackend` implementation.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use futures::{StreamExt, TryStreamExt};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use iris_types::{
    AddrFamily, FlowRule, InterfaceInfo, NetAddr, Nexthop, RouteDest, Sid, SidAction,
};
use netlink_packet_core::{DefaultNla, NetlinkPayload};
use netlink_packet_route::address::{AddressAttribute, AddressHeaderFlags};
use netlink_packet_route::link::{
    InfoData, InfoKind, InfoVrf, LinkAttribute, LinkFlags, LinkInfo, MacVlanMode,
};
use netlink_packet_route::route::{
    MplsLabel, RouteAddress, RouteAttribute, RouteFlags, RouteHeader, RouteLwEnCapType,
    RouteLwTunnelEncap, RouteMessage, RouteMplsIpTunnel, RouteNextHop, RouteNextHopFlags,
    RouteProtocol, RouteScope, RouteSeg6IpTunnel, RouteType, RouteVia, Seg6Header, Seg6Mode,
};
use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleMessage};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use netlink_sys::{AsyncSocket, SocketAddr as NetlinkSocketAddr};
use rtnetlink::constants::{
    RTMGRP_IPV4_IFADDR, RTMGRP_IPV4_ROUTE, RTMGRP_IPV6_IFADDR, RTMGRP_IPV6_ROUTE, RTMGRP_LINK,
    RTMGRP_NEIGH,
};
use rtnetlink::{Handle, IpVersion, LinkMacVlan, LinkUnspec, new_connection};
use tracing::{debug, info, warn};

use crate::bridge::{self, BridgeFilter, Ethernet, FdbEntry, LabelPorts, MdbEntry, NeighborEntry};
use crate::rtnl;
use crate::stand_ins::StandIns;
use crate::{
    FlowFilter, KernelBackend, KernelRoute, MARKS, MplsRoute, RTPROT_IRIS, Steering, SysError,
    VirtualLink,
};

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
    stand_ins: StandIns,
    label_filters: Arc<Mutex<rtnl::LabelFilters>>,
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
            stand_ins: StandIns::new(connect()?),
            label_filters: Arc::default(),
        })
    }

    /// Resolves an interface name to its live kernel `ifindex` without stale caching (KRT-9).
    async fn resolve_ifindex(&self, name: &str) -> Result<u32, SysError> {
        let _guard = self.links_lock.lock().await;
        let mut links = self.links.link().get().match_name(name).execute();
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
        // Which interface belongs to which other one; the VRFs belong to themselves.
        let (mut controllers, mut vrfs) = (HashMap::new(), HashSet::new());
        let mut links = self.links.link().get().execute();
        while let Some(link) = links
            .try_next()
            .await
            .map_err(|e| SysError::Netlink(e.to_string()))?
        {
            let index = link.header.index;
            let up = link.header.flags.contains(LinkFlags::Up);
            let carrier = link.header.flags.contains(LinkFlags::LowerUp);
            let mut name = format!("if{index}");
            let mut mtu = 1500;
            let mut mac = None;
            let mut controller = None;
            let mut vrf_table = None;
            for attr in link.attributes {
                match attr {
                    LinkAttribute::IfName(n) => name = n,
                    LinkAttribute::Mtu(m) => mtu = m,
                    LinkAttribute::Address(a) => mac = a.try_into().ok(),
                    LinkAttribute::Controller(index) => controller = Some(index),
                    LinkAttribute::LinkInfo(info)
                        if info.contains(&LinkInfo::Kind(InfoKind::Vrf)) =>
                    {
                        controller = Some(index);
                        vrfs.insert(index);
                        vrf_table = info.iter().find_map(|i| match i {
                            LinkInfo::Data(InfoData::Vrf(data)) => {
                                let InfoVrf::TableId(id) = data.first()? else {
                                    return None;
                                };
                                Some(*id)
                            }
                            _ => None,
                        });
                    }
                    _ => {}
                }
            }
            controllers.extend(controller.map(|c| (index, c)));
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
                    own_addrs: Vec::new(),
                    point_to_point: link.header.flags.contains(LinkFlags::Pointopoint),
                    loopback: link.header.flags.contains(LinkFlags::Loopback),
                    mac,
                    vrf: None,
                    vrf_table,
                },
            );
        }
        for (index, controller) in controllers {
            let vrf = by_idx
                .get(&controller)
                .filter(|_| vrfs.contains(&controller));
            let name = vrf.map(|v| v.name.clone());
            if let Some(interface) = by_idx.get_mut(&index) {
                interface.vrf = name;
            }
        }

        let mut addrs = self.links.address().get().execute();
        while let Some(addr_msg) = addrs
            .try_next()
            .await
            .map_err(|e| SysError::Netlink(e.to_string()))?
        {
            let prefix_len = addr_msg.header.prefix_len;
            let ifidx = addr_msg.header.index;
            // DEV-4: On point-to-point interfaces (`10.1.1.1 peer 10.1.1.2/32`), IFA_LOCAL is the local IP
            // and IFA_ADDRESS is the remote peer IP. For host-length prefixes (/32 or /128),
            // import the peer address (`IFA_ADDRESS`), falling back to `IFA_LOCAL` when absent.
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
                        iface.own_addrs.extend(local_ip);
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
        let wanted = match family {
            AddrFamily::Ipv4 => AddressFamily::Inet,
            AddrFamily::Ipv6 => AddressFamily::Inet6,
        };

        let mut routes = Vec::new();
        let mut stream = self.handle.route().get(every_route(wanted)).execute();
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

    async fn push_dest(&self, msg: &mut RouteMessage, dest: &RouteDest) -> Result<(), SysError> {
        msg.header.kind = match dest {
            RouteDest::Unicast(hops) => return self.push_hops(msg, hops).await,
            RouteDest::Blackhole => RouteType::BlackHole,
            RouteDest::Unreachable => RouteType::Unreachable,
            RouteDest::Prohibit => RouteType::Prohibit,
        };
        Ok(())
    }

    async fn push_hops(&self, msg: &mut RouteMessage, hops: &[Nexthop]) -> Result<(), SysError> {
        let family = msg.header.address_family;
        let mut hops = hops.to_vec();
        for hop in &mut hops {
            if family == AddressFamily::Inet6
                && let (Some(IpAddr::V4(gateway)), Some(interface)) = (hop.gateway, &hop.interface)
            {
                let index = self.resolve_ifindex(interface).await?;
                hop.gateway = Some(self.stand_ins.get(index, gateway).await?.into());
                hop.onlink = false;
            }
        }
        match &hops[..] {
            [] => Err(SysError::UnsupportedDest("empty nexthop list".into())),
            [hop] => {
                if hop.gateway.is_none() {
                    if hop.interface.is_none() {
                        return Err(SysError::UnsupportedDest(
                            "nexthop missing both gateway and interface".into(),
                        ));
                    }
                    if family != AddressFamily::Mpls {
                        // Device-only route requires RT_SCOPE_LINK on Linux
                        msg.header.scope = RouteScope::Link;
                    }
                }
                if hop.onlink {
                    msg.header.flags |= RouteFlags::Onlink;
                }
                push_hop(&mut msg.attributes, hop, family)?;
                if let Some(interface) = &hop.interface {
                    let index = self.resolve_ifindex(interface).await?;
                    msg.attributes.push(RouteAttribute::Oif(index));
                }
                Ok(())
            }
            _ => {
                let mut out = Vec::with_capacity(hops.len());
                for hop in &hops {
                    let mut to = RouteNextHop::default();
                    to.hops = hop.weight.saturating_sub(1);
                    if hop.onlink {
                        to.flags |= RouteNextHopFlags::Onlink;
                    }
                    if let Some(interface) = &hop.interface {
                        to.interface_index = self.resolve_ifindex(interface).await?;
                    }
                    push_hop(&mut to.attributes, hop, family)?;
                    out.push(to);
                }
                msg.attributes.push(RouteAttribute::MultiPath(out));
                Ok(())
            }
        }
    }

    async fn build_virtual_link(&self, link: &VirtualLink) -> Result<(), SysError> {
        let failed = |e: rtnetlink::Error| {
            SysError::Netlink(format!(
                "cannot create {} on {}: {e}",
                link.name, link.parent
            ))
        };

        // Otherwise the parent also answers for the virtual addresses, with its own MAC address,
        // and announces them with it when it looks for a neighbor.
        raise_sysctl(&link.parent, "arp_ignore", 1);
        raise_sysctl(&link.parent, "arp_announce", 2);

        // In bridge mode, the parent still gets packets that come from the same virtual MAC.
        let new = LinkMacVlan::new(&link.name, link.parent_index, MacVlanMode::Bridge)
            .address(link.mac.to_vec())
            .build(); // Not up yet
        self.links.link().add(new).execute().await.map_err(failed)?;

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
            .change(LinkUnspec::new_with_index(index).up().build())
            .execute()
            .await
            .map_err(failed)?;
        for addr in &link.addrs {
            let (ip, prefix_len) = match addr {
                NetAddr::V4(n) => (IpAddr::V4(n.addr()), n.prefix_len()),
                NetAddr::V6(n) | NetAddr::V6From(n, _) => (IpAddr::V6(n.addr()), n.prefix_len()),
            };
            let mut req = self.links.address().add(index, ip, prefix_len);
            if ip.is_ipv6() {
                // The address may be in use by the router that is being replaced.
                req.message_mut().header.flags |= AddressHeaderFlags::Nodad;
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
                        // Ignore kernel echoes of our own RTPROT_IRIS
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

fn is_missing_route(error: &rtnetlink::Error) -> bool {
    const ESRCH: i32 = 3;
    matches!(error, rtnetlink::Error::NetlinkError(e) if e.raw_code() == -ESRCH)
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
                Err(SysError::Netlink(ref msg)) if attempt < 3 && is_transient_netlink_err(msg) => {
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
                Err(SysError::Netlink(ref msg)) if attempt < 3 && is_transient_netlink_err(msg) => {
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

        let mut req = self.handle.route().add(new_route()).replace();
        let msg = req.message_mut();
        msg.header.protocol = RouteProtocol::from(route.protocol);
        msg.attributes.push(RouteAttribute::Table(route.table_id));
        push_prefix(msg, route.prefix);
        self.push_dest(msg, &route.dest).await?;
        if let Some(metric) = route.metric {
            msg.attributes.push(RouteAttribute::Priority(metric));
        }
        if let Some(src) = route.pref_src {
            let src = RouteAttribute::PrefSource(route_address(src));
            msg.attributes.push(src);
        }
        req.execute()
            .await
            .map_err(|e| SysError::Netlink(e.to_string()))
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
        // Use RT_SCOPE_NOWHERE wildcard so both RT_SCOPE_UNIVERSE
        // and RT_SCOPE_LINK (device-only) routes are matched and deleted cleanly on Linux IPv4.
        msg.header.scope = RouteScope::NoWhere;
        msg.attributes.push(RouteAttribute::Table(table_id));
        if let Some(m) = metric {
            msg.attributes.push(RouteAttribute::Priority(m));
        }

        push_prefix(&mut msg, prefix);

        match self.handle.route().del(msg).execute().await {
            // It went away together with its interface.
            Err(e) if is_missing_route(&e) => Ok(()),
            result => result.map_err(|e| SysError::Netlink(e.to_string())),
        }
    }

    async fn enable_mpls(&self, labels: u32, interfaces: &[String]) -> Result<(), SysError> {
        const LABELS: &str = "/proc/sys/net/mpls/platform_labels";
        let current = std::fs::read_to_string(LABELS).map_err(|_| {
            SysError::Netlink(
                "the kernel has no MPLS; load its modules mpls_router and mpls_iptunnel".into(),
            )
        })?;
        let cannot = |path: &str, e| SysError::Netlink(format!("cannot change {path}: {e}"));
        if current.trim().parse::<u32>().is_ok_and(|c| c < labels) {
            info!(labels, "raising the kernel's limit for MPLS labels");
            std::fs::write(LABELS, labels.to_string()).map_err(|e| cannot(LABELS, e))?;
        }
        for name in interfaces {
            let path = sysctl_path("mpls", name, "input");
            if std::fs::read_to_string(&path).is_ok_and(|v| v.trim() == "0") {
                std::fs::write(&path, "1").map_err(|e| cannot(&path, e))?;
            }
        }
        Ok(())
    }

    async fn list_mpls_routes(&self) -> Result<Vec<MplsRoute>, SysError> {
        let _guard = self.dump_lock.lock().await;
        let ifnames = self.ifindex_name_map_locked().await?;
        let every = every_route(AddressFamily::Mpls);
        let mut stream = self.handle.route().get(every).execute();
        let mut routes = Vec::new();
        let failed = |e: rtnetlink::Error| SysError::Netlink(e.to_string());
        while let Some(msg) = stream.try_next().await.map_err(failed)? {
            routes.extend(parse_mpls_route(&msg, &ifnames));
        }
        Ok(routes)
    }

    async fn replace_mpls_route(&self, route: &MplsRoute) -> Result<(), SysError> {
        debug!(label = route.label, hops = ?route.hops, "installing label route via netlink");
        let mut req = self.handle.route().add(new_route()).replace();
        let msg = req.message_mut();
        msg.header.protocol = RouteProtocol::from(RTPROT_IRIS);
        push_label(msg, route.label);
        if route.hops.is_empty() {
            // The loopback interface stands for this host itself.
            let lo = self.resolve_ifindex("lo").await?;
            msg.attributes.push(RouteAttribute::Oif(lo));
        } else {
            self.push_hops(msg, &route.hops).await?;
        }
        req.execute()
            .await
            .map_err(|e| SysError::Netlink(e.to_string()))
    }

    async fn delete_mpls_route(&self, label: u32) -> Result<(), SysError> {
        let mut msg = RouteMessage::default();
        msg.header.protocol = RouteProtocol::from(RTPROT_IRIS);
        msg.header.table = RouteHeader::RT_TABLE_MAIN;
        msg.header.kind = RouteType::Unicast;
        push_label(&mut msg, label);
        let deleted = self.handle.route().del(msg).execute().await;
        deleted.map_err(|e| SysError::Netlink(e.to_string()))
    }

    async fn enable_srv6(&self, interfaces: &[String], vrf: bool) -> Result<(), SysError> {
        let raise = |path: String| match std::fs::read_to_string(&path) {
            Ok(value) if value.trim() == "0" => {
                info!(path, "turning on a kernel setting for SRv6");
                std::fs::write(&path, "1")
                    .map_err(|e| SysError::Netlink(format!("cannot change {path}: {e}")))
            }
            Ok(_) => Ok(()),
            Err(e) => Err(SysError::Netlink(format!("cannot read {path}: {e}"))),
        };
        if !interfaces.is_empty() {
            for link in interfaces.iter().map(String::as_str).chain(["all"]) {
                raise(sysctl_path("ipv6", link, "seg6_enabled"))?;
            }
        }
        if vrf {
            raise("/proc/sys/net/vrf/strict_mode".into())?;
        }
        Ok(())
    }

    async fn neighbor_mac(&self, index: u32, ip: IpAddr) -> Result<Option<[u8; 6]>, SysError> {
        use netlink_packet_route::neighbour::{
            NeighbourAddress, NeighbourAttribute, NeighbourState,
        };
        let _guard = self.dump_lock.lock().await;
        let family = if ip.is_ipv4() {
            AddressFamily::Inet
        } else {
            AddressFamily::Inet6
        };
        let mut stream = self
            .handle
            .neighbours()
            .get()
            .set_address_family(family)
            .execute();
        let failed = |e: rtnetlink::Error| SysError::Netlink(e.to_string());
        let mut found = None;
        while let Some(msg) = stream.try_next().await.map_err(failed)? {
            let is_it = |a: &NeighbourAttribute| match a {
                NeighbourAttribute::Destination(NeighbourAddress::Inet(a)) => IpAddr::V4(*a) == ip,
                NeighbourAttribute::Destination(NeighbourAddress::Inet6(a)) => IpAddr::V6(*a) == ip,
                _ => false,
            };
            let is_lost = [NeighbourState::Incomplete, NeighbourState::Failed];
            if msg.header.ifindex == index
                && !is_lost.contains(&msg.header.state)
                && msg.attributes.iter().any(is_it)
            {
                found = msg.attributes.iter().find_map(|a| match a {
                    NeighbourAttribute::LinkLayerAddress(mac) => mac.as_slice().try_into().ok(),
                    _ => None,
                });
            }
        }
        Ok(found)
    }

    async fn ethernet(&self) -> Result<Ethernet, SysError> {
        let _guard = self.links_lock.lock().await;
        bridge::netlink::read(&self.links).await
    }

    async fn set_fdb(&self, entry: &FdbEntry, is_there: bool) -> Result<(), SysError> {
        bridge::netlink::set_fdb(&self.handle, entry, is_there).await
    }

    async fn set_neighbor(&self, entry: &NeighborEntry, is_there: bool) -> Result<(), SysError> {
        bridge::netlink::set_neighbor(&self.handle, entry, is_there).await
    }

    async fn forget_router_groups(&self) -> Result<(), SysError> {
        let _guard = self.dump_lock.lock().await;
        bridge::netlink::forget_router_groups(&self.handle).await
    }

    async fn set_multicast(&self, entry: &MdbEntry, is_there: bool) -> Result<(), SysError> {
        let entry = entry.clone();
        blocking("multicast", move || rtnl::set_mdb(&entry, is_there)).await
    }

    async fn set_router_port(&self, port: u32, gets_all: Option<bool>) -> Result<(), SysError> {
        blocking("bridge port", move || rtnl::set_router_port(port, gets_all)).await
    }

    async fn filter_bridges(&self, owner: &str, new: &BridgeFilter) -> Result<(), SysError> {
        let (owner, new) = (owner.to_string(), new.clone());
        let filter = move || crate::nft::filter_bridges(&owner, &new);
        let done = tokio::task::spawn_blocking(filter).await;
        done.map_err(|e| SysError::Netlink(e.to_string()))?
    }

    async fn set_label_ports(&self, new: &LabelPorts) -> Result<(), SysError> {
        let (new, filters) = (new.clone(), self.label_filters.clone());
        let set = move || {
            let filters = filters.lock();
            filters.unwrap_or_else(PoisonError::into_inner).set(&new)
        };
        blocking("tc", set).await
    }

    async fn list_sids(&self) -> Result<Vec<Ipv6Net>, SysError> {
        let _guard = self.dump_lock.lock().await;
        let mut stream = self
            .handle
            .route()
            .get(every_route(AddressFamily::Inet6))
            .execute();
        let mut sids = Vec::new();
        let failed = |e: rtnetlink::Error| SysError::Netlink(e.to_string());
        while let Some(msg) = stream.try_next().await.map_err(failed)? {
            if u8::from(msg.header.protocol) == RTPROT_IRIS && is_sid(&msg) {
                sids.extend(msg.attributes.iter().find_map(|a| match a {
                    RouteAttribute::Destination(RouteAddress::Inet6(address)) => {
                        Ipv6Net::new(*address, msg.header.destination_prefix_length).ok()
                    }
                    _ => None,
                }));
            }
        }
        Ok(sids)
    }

    async fn replace_sid(&self, sid: &Sid, device: &str) -> Result<(), SysError> {
        debug!(%sid, device, "installing SRv6 segment via netlink");
        let mut req = self.handle.route().add(new_route()).replace();
        let msg = req.message_mut();
        msg.header.protocol = RouteProtocol::from(RTPROT_IRIS);
        push_prefix(msg, NetAddr::from(IpNet::from(sid.prefix())));
        let kind = RouteAttribute::EncapType(RouteLwEnCapType::Seg6Local);
        msg.attributes.push(kind);
        msg.attributes.push(RouteAttribute::Encap(seg6_local(sid)?));
        let index = self.resolve_ifindex(device).await?;
        msg.attributes.push(RouteAttribute::Oif(index));
        let added = req.execute().await;
        added.map_err(|e| SysError::Netlink(e.to_string()))
    }

    async fn delete_sid(&self, prefix: Ipv6Net) -> Result<(), SysError> {
        let prefix = NetAddr::from(IpNet::from(prefix));
        self.delete_route(RouteHeader::RT_TABLE_MAIN.into(), prefix, None)
            .await
    }

    async fn replace_flow_rules(
        &self,
        rules: Option<Vec<FlowFilter>>,
    ) -> Result<Vec<FlowRule>, SysError> {
        let replace = move || crate::nft::replace(rules.as_deref());
        let done = tokio::task::spawn_blocking(replace).await;
        done.map_err(|e| SysError::Netlink(e.to_string()))?
    }

    async fn set_steering(&self, all: &[Steering]) -> Result<(), SysError> {
        let failed = |e: rtnetlink::Error| SysError::Netlink(format!("ip rule: {e}"));
        let _dump = self.dump_lock.lock().await;
        for v6 in [false, true] {
            let version = if v6 { IpVersion::V6 } else { IpVersion::V4 };
            let mut missing: Vec<&Steering> = all.iter().filter(|s| s.v6 == v6).collect();
            let mut rules = self.handle.rule().get(version).execute();
            let mut old = Vec::new();
            while let Some(rule) = rules.try_next().await.map_err(failed)? {
                let Some(found) = parse_steering(&rule, v6) else {
                    continue;
                };
                let len = missing.len();
                missing.retain(|s| **s != found);
                if missing.len() == len {
                    old.push(rule);
                }
            }
            for steering in missing {
                let mut request = self.handle.rule().add();
                *request.message_mut() = steering_rule(steering);
                request.execute().await.map_err(failed)?;
            }
            for rule in old {
                self.handle
                    .rule()
                    .del(rule)
                    .execute()
                    .await
                    .map_err(failed)?;
            }
        }
        Ok(())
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
        let failed = |e: rtnetlink::Error| SysError::Netlink(format!("cannot delete {name}: {e}"));
        let found = {
            let _guard = self.links_lock.lock().await;
            let mut links = self.links.link().get().match_name(name).execute();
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

    async fn send_frame(&self, port: u32, frame: &[u8]) -> Result<(), SysError> {
        use crate::link::PacketSocket;
        let sent = PacketSocket::open(port, PacketSocket::FRAMES, 0, &[]);
        let sent = sent.and_then(|socket| socket.send(frame));
        sent.map_err(|e| SysError::Netlink(format!("cannot send a frame: {e}")))
    }

    fn subscribe_neighbor_events(&self) -> Option<tokio::sync::mpsc::Receiver<()>> {
        let events = self.subscribe_groups(RTMGRP_NEIGH | RTMGRP_LINK, false)?;
        // The library does not know messages about multicast.
        let streams = rtnl::multicast_changes().inspect_err(|e| warn!("multicast changes: {e}"));
        Some(match streams {
            Ok(streams) => either(events, streams),
            Err(_) => events,
        })
    }

    fn subscribe_route_events(&self) -> Option<tokio::sync::mpsc::Receiver<()>> {
        self.subscribe_groups(RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE, true)
    }
}

/// The events of both
fn either(
    mut a: tokio::sync::mpsc::Receiver<()>,
    mut b: tokio::sync::mpsc::Receiver<()>,
) -> tokio::sync::mpsc::Receiver<()> {
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = tx.closed() => break,
                Some(()) = a.recv() => {}
                Some(()) = b.recv() => {}
                else => break,
            }
            let _ = tx.try_send(());
        }
    });
    rx
}

/// Does something with a socket of its own.
async fn blocking(
    what: &str,
    work: impl FnOnce() -> std::io::Result<()> + Send + 'static,
) -> Result<(), SysError> {
    let done = tokio::task::spawn_blocking(work).await;
    done.map_err(|e| SysError::Netlink(e.to_string()))?
        .map_err(|e| SysError::Netlink(format!("{what}: {e}")))
}

/// What to ask the kernel for to get all routes of a family, from all tables
fn every_route(family: AddressFamily) -> RouteMessage {
    let mut msg = RouteMessage::default();
    msg.header.address_family = family;
    msg
}

fn new_route() -> RouteMessage {
    let mut msg = RouteMessage::default();
    msg.header.table = RouteHeader::RT_TABLE_MAIN;
    msg.header.kind = RouteType::Unicast;
    msg
}

fn push_prefix(msg: &mut RouteMessage, prefix: NetAddr) {
    let (family, network) = match prefix {
        NetAddr::V4(net) => (AddressFamily::Inet, net.network().into()),
        NetAddr::V6(net) | NetAddr::V6From(net, _) => (AddressFamily::Inet6, net.network().into()),
    };
    msg.header.address_family = family;
    msg.header.destination_prefix_length = prefix.prefix_len();
    if prefix.prefix_len() > 0 {
        let to = RouteAttribute::Destination(route_address(network));
        msg.attributes.push(to);
    }
    if let Some(source) = prefix.source() {
        msg.header.source_prefix_length = source.prefix_len();
        let from = RouteAttribute::Source(RouteAddress::Inet6(source.network()));
        msg.attributes.push(from);
    }
}

fn push_label(msg: &mut RouteMessage, label: u32) {
    msg.header.address_family = AddressFamily::Mpls;
    msg.header.destination_prefix_length = 20;
    let label = RouteAddress::Mpls(mpls_labels(&[label])[0]);
    msg.attributes.push(RouteAttribute::Destination(label));
}

fn mpls_labels(labels: &[u32]) -> Vec<MplsLabel> {
    let last = labels.len().wrapping_sub(1);
    let labels = labels.iter().enumerate().map(|(i, &label)| MplsLabel {
        label,
        traffic_class: 0,
        bottom_of_stack: i == last,
        ttl: 0,
    });
    labels.collect()
}

/// Writes where one next hop leads, except for its interface.
fn push_hop(
    attributes: &mut Vec<RouteAttribute>,
    hop: &Nexthop,
    family: AddressFamily,
) -> Result<(), SysError> {
    match (family, hop.gateway) {
        (_, None) => {}
        (AddressFamily::Inet, Some(IpAddr::V4(gw))) => {
            attributes.push(RouteAttribute::Gateway(RouteAddress::Inet(gw)));
        }
        (AddressFamily::Inet6, Some(IpAddr::V6(gw))) => {
            attributes.push(RouteAttribute::Gateway(RouteAddress::Inet6(gw)));
        }
        (AddressFamily::Inet6, Some(IpAddr::V4(gw))) => {
            return Err(SysError::UnsupportedDest(format!(
                "IPv4 gateway {gw} invalid on IPv6 route"
            )));
        }
        // KRT-5: RFC 8950 IPv4 route over IPv6 nexthop via Linux RTA_VIA
        (_, Some(IpAddr::V6(gw))) => attributes.push(RouteAttribute::Via(RouteVia::Inet6(gw))),
        (_, Some(IpAddr::V4(gw))) => attributes.push(RouteAttribute::Via(RouteVia::Inet(gw))),
    }
    if family == AddressFamily::Mpls {
        if !hop.labels.is_empty() {
            let labels = mpls_labels(&hop.labels);
            attributes.push(RouteAttribute::NewDestination(labels));
        }
        return Ok(());
    }
    let (kind, encap) = match (hop.labels.as_slice(), hop.segments.as_slice()) {
        ([], []) => return Ok(()),
        (labels, []) => {
            let labels = RouteMplsIpTunnel::Destination(mpls_labels(labels));
            (RouteLwEnCapType::Mpls, RouteLwTunnelEncap::Mpls(labels))
        }
        ([], segments) => {
            let mut header = Seg6Header::default();
            header.mode = match hop.inserted {
                true => Seg6Mode::Inline,
                false => Seg6Mode::Encap,
            };
            header.segments = segments.to_vec();
            if hop.inserted {
                // The kernel writes the destination of the packet here.
                header.segments.push(Ipv6Addr::UNSPECIFIED);
            }
            let header = RouteSeg6IpTunnel::Seg6(header);
            (RouteLwEnCapType::Seg6, RouteLwTunnelEncap::Seg6(header))
        }
        _ => {
            return Err(SysError::UnsupportedDest(
                "both MPLS labels and SRv6 segments".into(),
            ));
        }
    };
    attributes.push(RouteAttribute::EncapType(kind));
    attributes.push(RouteAttribute::Encap(vec![encap]));
    Ok(())
}

/// The attributes of `seg6local`, which are the instruction for a segment.
fn seg6_local(sid: &Sid) -> Result<Vec<RouteLwTunnelEncap>, SysError> {
    const ACTION: u16 = 1;
    const SRH: u16 = 2;
    const TABLE: u16 = 3;
    const NH4: u16 = 4;
    const NH6: u16 = 5;
    const VRFTABLE: u16 = 9;
    const FLAVORS: u16 = 11;
    let neighbor = |hop: &Nexthop| match hop.gateway {
        Some(IpAddr::V4(ip)) => Ok((NH4, ip.octets().to_vec())),
        Some(IpAddr::V6(ip)) => Ok((NH6, ip.octets().to_vec())),
        None => Err(SysError::UnsupportedDest(
            "this segment needs a gateway".into(),
        )),
    };
    let table = |table: &u32| table.to_ne_bytes().to_vec();
    let (number, argument) = match &sid.action {
        SidAction::End => (1_u32, None),
        SidAction::EndX(hop) => (2, Some(neighbor(hop)?)),
        SidAction::EndDx6(hop) => (5, Some(neighbor(hop)?)),
        SidAction::EndDx4(hop) => (6, Some(neighbor(hop)?)),
        SidAction::EndDt6(t) => (7, Some((TABLE, table(t)))),
        SidAction::EndDt4(t) => (8, Some((VRFTABLE, table(t)))),
        SidAction::EndDt46(t) => (16, Some((VRFTABLE, table(t)))),
        SidAction::EndB6(segments) => (10, Some((SRH, routing_header(segments)))),
    };
    let nested = |parts: &[(u16, &[u8])]| {
        let mut out = Vec::new();
        for (kind, value) in parts {
            out.extend((value.len() as u16 + 4).to_ne_bytes());
            out.extend(kind.to_ne_bytes());
            out.extend(*value);
            out.resize(out.len().next_multiple_of(4), 0);
        }
        (FLAVORS | NLA_F_NESTED, out)
    };
    // The operation as a bit, and the lengths of the block and of what follows
    let flavors = match sid.next {
        Some(structure) => Some(nested(&[
            (1, &(1_u32 << 4).to_ne_bytes()),
            (2, &[structure.block]),
            (3, &[structure.own()]),
        ])),
        None if sid.psp => Some(nested(&[(1, &(1_u32 << 1).to_ne_bytes())])),
        None => None,
    };
    let all = [
        Some((ACTION, number.to_ne_bytes().to_vec())),
        argument,
        flavors,
    ];
    let all = all.into_iter().flatten();
    Ok(all
        .map(|(k, v)| RouteLwTunnelEncap::Other(DefaultNla::new(k, v)))
        .collect())
}

/// A segment routing header with these segments, all still to be visited (RFC 8754 2)
fn routing_header(segments: &[Ipv6Addr]) -> Vec<u8> {
    let last = segments.len().saturating_sub(1) as u8;
    let mut out = vec![0, segments.len() as u8 * 2, 4, last, last, 0, 0, 0];
    out.extend(segments.iter().rev().flat_map(Ipv6Addr::octets));
    out
}

/// Whether a route is an SRv6 segment of this host, and leads nowhere.
fn is_sid(msg: &RouteMessage) -> bool {
    let kind = RouteAttribute::EncapType(RouteLwEnCapType::Seg6Local);
    msg.attributes.contains(&kind)
}

/// Reads one next hop, without its interface.
fn parse_hop(attributes: &[RouteAttribute]) -> Nexthop {
    let mut hop = Nexthop::default();
    for attribute in attributes {
        match attribute {
            RouteAttribute::Gateway(RouteAddress::Inet(gw))
            | RouteAttribute::Via(RouteVia::Inet(gw)) => hop.gateway = Some((*gw).into()),
            RouteAttribute::Gateway(RouteAddress::Inet6(gw))
            | RouteAttribute::Via(RouteVia::Inet6(gw)) => hop.gateway = Some((*gw).into()),
            RouteAttribute::NewDestination(labels) => {
                hop.labels = labels.iter().map(|l| l.label).collect();
            }
            RouteAttribute::Encap(encap) => {
                for part in encap {
                    match part {
                        RouteLwTunnelEncap::Mpls(RouteMplsIpTunnel::Destination(labels)) => {
                            hop.labels = labels.iter().map(|l| l.label).collect();
                        }
                        RouteLwTunnelEncap::Seg6(RouteSeg6IpTunnel::Seg6(header)) => {
                            hop.segments = header.segments.clone();
                            hop.inserted = header.mode == Seg6Mode::Inline;
                            if hop.inserted {
                                hop.segments.pop_if(|last| last.is_unspecified());
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    hop
}

/// The next hops of a route of any family.
fn parse_hops(msg: &RouteMessage, ifnames: &HashMap<u32, String>) -> Vec<Nexthop> {
    let mut index = None;
    for attribute in &msg.attributes {
        match attribute {
            RouteAttribute::Oif(i) => index = Some(*i),
            RouteAttribute::MultiPath(hops) if !hops.is_empty() => {
                let hops = hops.iter().map(|h| Nexthop {
                    interface: ifnames.get(&h.interface_index).cloned(),
                    weight: h.hops.saturating_add(1),
                    onlink: h.flags.contains(RouteNextHopFlags::Onlink),
                    ..parse_hop(&h.attributes)
                });
                return hops.collect();
            }
            _ => {}
        }
    }
    vec![Nexthop {
        interface: index.and_then(|i| ifnames.get(&i).cloned()),
        onlink: msg.header.flags.contains(RouteFlags::Onlink),
        ..parse_hop(&msg.attributes)
    }]
}

fn parse_mpls_route(msg: &RouteMessage, ifnames: &HashMap<u32, String>) -> Option<MplsRoute> {
    if u8::from(msg.header.protocol) != RTPROT_IRIS {
        return None;
    }
    let label = msg.attributes.iter().find_map(|a| match a {
        RouteAttribute::Destination(RouteAddress::Mpls(label)) => Some(label.label),
        _ => None,
    })?;
    let mut hops = parse_hops(msg, ifnames);
    if matches!(&hops[..], [hop] if hop.interface.as_deref() == Some("lo")) {
        hops.clear();
    }
    Some(MplsRoute { label, hops })
}

const NLA_F_NESTED: u16 = 0x8000;
const ENODEV: i32 = 19;

/// Before those of VRFs (1000)
const STEERING_PRIORITY: u32 = 990;

fn steering_rule(steering: &Steering) -> RuleMessage {
    let mut rule = RuleMessage::default();
    rule.header.family = if steering.v6 {
        AddressFamily::Inet6
    } else {
        AddressFamily::Inet
    };
    rule.header.action = RuleAction::ToTable;
    rule.attributes = vec![
        RuleAttribute::Priority(STEERING_PRIORITY),
        RuleAttribute::FwMark(steering.mark),
        RuleAttribute::Table(steering.table_id),
        RuleAttribute::Protocol(RouteProtocol::from(RTPROT_IRIS)),
    ];
    rule
}

/// `None` for rules that are not from Iris.
fn parse_steering(rule: &RuleMessage, v6: bool) -> Option<Steering> {
    let (mut mark, mut table_id, mut ours) = (None, None, false);
    for attribute in &rule.attributes {
        match attribute {
            RuleAttribute::FwMark(m) => mark = Some(*m),
            RuleAttribute::Table(id) => table_id = Some(*id),
            RuleAttribute::Protocol(p) => ours = u8::from(*p) == RTPROT_IRIS,
            _ => {}
        }
    }
    let mark = mark.filter(|m| ours && MARKS.contains(m))?;
    Some(Steering {
        mark,
        v6,
        table_id: table_id?,
    })
}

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
        info!(
            link,
            key, value, "changing a kernel setting for virtual addresses"
        );
        set_sysctl("ipv4", link, key, value);
    }
}

fn route_address(ip: IpAddr) -> RouteAddress {
    match ip {
        IpAddr::V4(v4) => RouteAddress::Inet(v4),
        IpAddr::V6(v6) => RouteAddress::Inet6(v6),
    }
}

fn parse_route_message(
    msg: &RouteMessage,
    family: AddrFamily,
    expected_table: u32,
    ifnames: &HashMap<u32, String>,
) -> Option<KernelRoute> {
    // KRT-10: Skip TOS routes so they are never misimported as normal routes
    if msg.header.tos != 0 || is_sid(msg) {
        return None;
    }
    let mut source = Ipv6Addr::UNSPECIFIED;
    let mut table_id = u32::from(msg.header.table);
    let mut dst_ip: Option<IpAddr> = None;
    let mut metric: Option<u32> = None;
    let mut pref_src: Option<IpAddr> = None;

    for attr in &msg.attributes {
        match attr {
            RouteAttribute::Table(t) => table_id = *t,
            RouteAttribute::Destination(RouteAddress::Inet(v4)) => dst_ip = Some(IpAddr::V4(*v4)),
            RouteAttribute::Destination(RouteAddress::Inet6(v6)) => dst_ip = Some(IpAddr::V6(*v6)),
            RouteAttribute::Source(RouteAddress::Inet6(v6)) => source = *v6,
            RouteAttribute::Priority(p) => metric = Some(*p),
            RouteAttribute::PrefSource(RouteAddress::Inet(v4)) => pref_src = Some(IpAddr::V4(*v4)),
            RouteAttribute::PrefSource(RouteAddress::Inet6(v6)) => pref_src = Some(IpAddr::V6(*v6)),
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
            let net = NetAddr::V6(Ipv6Net::new(ip, plen).ok()?.trunc());
            match msg.header.source_prefix_length {
                0 => net,
                len => net.from_source(Ipv6Net::new(source, len).ok()?)?,
            }
        }
    };

    let dest = match msg.header.kind {
        RouteType::BlackHole => RouteDest::Blackhole,
        RouteType::Unreachable => RouteDest::Unreachable,
        RouteType::Prohibit => RouteDest::Prohibit,
        RouteType::Unicast => RouteDest::Unicast(parse_hops(msg, ifnames).into()),
        _ => return None,
    };

    Some(KernelRoute {
        table_id,
        prefix,
        dest,
        protocol: u8::from(msg.header.protocol),
        metric,
        pref_src,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segments_of_routes() {
        for inserted in [true, false] {
            let hop = Nexthop {
                segments: vec!["fc00:3::1".parse().unwrap(), "fc00:4::1".parse().unwrap()],
                inserted,
                ..Nexthop::default()
            };
            let mut attributes = Vec::new();
            push_hop(&mut attributes, &hop, AddressFamily::Inet6).unwrap();
            let sent = attributes.iter().find_map(|a| match a {
                RouteAttribute::Encap(encap) => encap.first(),
                _ => None,
            });
            let Some(RouteLwTunnelEncap::Seg6(RouteSeg6IpTunnel::Seg6(header))) = sent else {
                panic!("no segments: {attributes:?}");
            };
            // With `inline`, the kernel needs a place for the destination of the packet.
            assert_eq!(header.segments.len(), if inserted { 3 } else { 2 });
            assert_eq!(parse_hop(&attributes), hop);
        }
    }
}
