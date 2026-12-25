//! Tunnels with many other ends, such as GRE devices without `remote`: the neighbor table says
//! which router on the outside is the one with an address on the inside.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};

use futures::{StreamExt, TryStreamExt};
use netlink_packet_core::{NLM_F_CREATE, NLM_F_REPLACE, NetlinkPayload};
use netlink_packet_route::link::{LinkAttribute, LinkFlags, LinkMessage};
use netlink_packet_route::neighbour::{
    NeighbourAddress, NeighbourAttribute, NeighbourMessage, NeighbourState,
};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use netlink_sys::{AsyncSocket, Socket, SocketAddr as NetlinkAddr};
use rtnetlink::{Handle, LinkUnspec, new_connection};
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;
use tracing::debug;

use crate::link::PacketSocket;
use crate::{bridge, nft};

const RTMGRP_NEIGH: u32 = 4;
const NETLINK_NETFILTER: isize = 12;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelInfo {
    pub index: u32,
    pub up: bool,
    pub mtu: u32,
    /// Our address on the outside, if it is fixed
    pub local: Option<Ipv4Addr>,
    /// The only other end, if there is one
    pub remote: Option<Ipv4Addr>,
}

/// For packets of one protocol in a tunnel, and its neighbors
pub struct TunnelPort {
    handle: Handle,
    socket: PacketSocket,
    index: u32,
}

fn other(error: impl ToString) -> io::Error {
    io::Error::other(error.to_string())
}

fn ip_of(address: &NeighbourAddress) -> Option<IpAddr> {
    match address {
        NeighbourAddress::Inet(ip) => Some((*ip).into()),
        NeighbourAddress::Inet6(ip) => Some((*ip).into()),
        _ => None,
    }
}

fn outside(bytes: &[u8]) -> Option<Ipv4Addr> {
    let ip = Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?);
    (!ip.is_unspecified()).then_some(ip)
}

/// Looks at a device. There is an error if it does not exist.
pub async fn look_at(name: &str) -> io::Result<TunnelInfo> {
    let (connection, handle, _) = new_connection()?;
    let task = tokio::spawn(connection);
    let request = handle.link().get().match_name(name);
    let link = request.execute().try_next().await;
    task.abort();
    let link: LinkMessage = link.map_err(other)?.ok_or(io::ErrorKind::NotFound)?;
    let mut info = TunnelInfo {
        index: link.header.index,
        up: link.header.flags.contains(LinkFlags::Up),
        mtu: 0,
        local: None,
        remote: None,
    };
    for attribute in &link.attributes {
        match attribute {
            LinkAttribute::Mtu(mtu) => info.mtu = *mtu,
            LinkAttribute::Address(bytes) => info.local = outside(bytes),
            LinkAttribute::Broadcast(bytes) => info.remote = outside(bytes),
            _ => {}
        }
    }
    Ok(info)
}

/// The address that packets to somewhere come from
pub fn source_toward(to: Ipv4Addr) -> io::Result<Ipv4Addr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    // This sends nothing.
    socket.connect((to, 9))?;
    match socket.local_addr()? {
        SocketAddr::V4(address) => Ok(*address.ip()),
        SocketAddr::V6(_) => Err(io::ErrorKind::AddrNotAvailable.into()),
    }
}

impl TunnelPort {
    /// Makes the kernel ask us for the neighbors on a device from now on. It also returns the
    /// addresses that the kernel wants to know about.
    pub async fn open(
        name: &str,
        index: u32,
        protocol: u16,
    ) -> io::Result<(Self, mpsc::Receiver<IpAddr>)> {
        let socket = PacketSocket::open(index, PacketSocket::PACKETS, protocol, &[])?;
        let (mut connection, handle, mut messages) = new_connection()?;
        let groups = NetlinkAddr::new(0, RTMGRP_NEIGH);
        connection.socket_mut().socket_mut().bind(&groups)?;
        tokio::spawn(connection);

        // Nobody answers ARP there.
        for (family, key, value) in [
            ("ipv4", "ucast_solicit", 0),
            ("ipv4", "mcast_solicit", 0),
            ("ipv4", "app_solicit", 1),
            ("ipv6", "ucast_solicit", 0),
            ("ipv6", "mcast_solicit", 0),
            ("ipv6", "app_solicit", 1),
        ] {
            let path = format!("/proc/sys/net/{family}/neigh/{name}/{key}");
            if let Err(error) = std::fs::write(&path, u8::to_string(&value)) {
                debug!(path, %error, "cannot set");
            }
        }
        let change = LinkUnspec::new_with_index(index).arp(true).build();
        let request = handle.link().change(change);
        request.execute().await.map_err(other)?;

        let (sender, questions) = mpsc::channel(256);
        tokio::spawn(async move {
            loop {
                let message = tokio::select! {
                    () = sender.closed() => return,
                    message = messages.next() => message,
                };
                let Some((message, _)) = message else {
                    return;
                };
                if let NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetNeighbour(m)) =
                    message.payload
                    && m.header.ifindex == index
                {
                    let ip = m.attributes.iter().find_map(|a| match a {
                        NeighbourAttribute::Destination(ip) => ip_of(ip),
                        _ => None,
                    });
                    if let Some(ip) = ip {
                        // The kernel asks again if we are too slow.
                        let _ = sender.try_send(ip);
                    }
                }
            }
        });
        let port = Self {
            handle,
            socket,
            index,
        };
        Ok((port, questions))
    }

    pub fn send(&self, to: Ipv4Addr, packet: &[u8]) -> io::Result<()> {
        self.socket.send_through(packet, to)
    }

    pub async fn recv(&self) -> io::Result<(Option<Ipv4Addr>, Vec<u8>)> {
        self.socket.recv_through().await
    }

    /// Says who has an address, or that nobody does. The kernel asks again if it still sends
    /// packets there after a while.
    pub async fn answer(&self, ip: IpAddr, router: Option<Ipv4Addr>) -> io::Result<()> {
        let mut message = NeighbourMessage::default();
        message.header.ifindex = self.index;
        message.header.state = NeighbourState::Reachable;
        let ip = match ip {
            IpAddr::V4(ip) => {
                message.header.family = AddressFamily::Inet;
                NeighbourAddress::Inet(ip)
            }
            IpAddr::V6(ip) => {
                message.header.family = AddressFamily::Inet6;
                NeighbourAddress::Inet6(ip)
            }
        };
        message.attributes.push(NeighbourAttribute::Destination(ip));
        if let Some(router) = router {
            let address = router.octets().to_vec();
            let address = NeighbourAttribute::LinkLayerAddress(address);
            message.attributes.push(address);
        }
        let flags = NLM_F_CREATE | NLM_F_REPLACE;
        let is_there = router.is_some();
        let sent = bridge::netlink::send(&self.handle, message, is_there, flags).await;
        sent.map_err(other)
    }
}

/// Packets that come out of a tunnel and go back into it, or rather some of them
pub struct Hairpins {
    socket: AsyncFd<Socket>,
    index: u32,
    is_v6: bool,
}

impl Hairpins {
    /// With rules in nftables, which are gone when this is dropped
    pub fn watch(index: u32, is_v6: bool) -> io::Result<Self> {
        let group = 0x4000 | u16::from(is_v6) << 13 | (index & 0x1fff) as u16;
        let mut socket = Socket::new(NETLINK_NETFILTER)?;
        socket.bind_auto()?;
        socket.connect(&NetlinkAddr::new(0, 0))?;
        socket.set_non_blocking(true)?;
        socket.send(&nft::log_config(group), 0)?;
        #[allow(deprecated)] // Its replacement needs a recent version of tokio.
        let socket = AsyncFd::new(socket)?;
        nft::log_hairpins(index, is_v6, Some(group)).map_err(other)?;
        Ok(Self {
            socket,
            index,
            is_v6,
        })
    }

    /// The beginning of the next one
    pub async fn next(&self) -> io::Result<Vec<u8>> {
        loop {
            let mut guard = self.socket.readable().await?;
            let read = guard.try_io(|socket| socket.get_ref().recv_from_full());
            match read {
                Ok(Ok((data, _))) => {
                    if let Some(packet) = nft::logged(&data) {
                        return Ok(packet);
                    }
                }
                Ok(Err(error)) => return Err(error),
                Err(_would_block) => {}
            }
        }
    }
}

impl Drop for Hairpins {
    fn drop(&mut self) {
        if let Err(error) = nft::log_hairpins(self.index, self.is_v6, None) {
            debug!(%error, "cannot remove rules");
        }
    }
}
