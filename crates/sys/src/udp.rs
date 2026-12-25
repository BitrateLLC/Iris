//! A UDP socket that sees all interfaces, for protocols that talk to the neighbors on each

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

use crate::raw::{IPPROTO_IP, Parts, join, leave, prepare, receive, transmit};
use crate::tcp_auth::set_option;

const IP_RECVTTL: i32 = 12;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram {
    /// The interface where it came in or goes out; 0 for wherever the way leads
    pub interface: u32,
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub ttl: u8,
    pub data: Vec<u8>,
}

pub struct UdpPort {
    fd: AsyncFd<Socket>,
    port: u16,
}

impl UdpPort {
    /// `vrf` is the VRF to live in, if any.
    pub fn open(port: u16, is_v6: bool, vrf: Option<&str>) -> io::Result<Self> {
        let (domain, any): (_, IpAddr) = match is_v6 {
            true => (Domain::IPV6, Ipv6Addr::UNSPECIFIED.into()),
            false => (Domain::IPV4, Ipv4Addr::UNSPECIFIED.into()),
        };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        if is_v6 {
            socket.set_only_v6(true)?;
        }
        // Another process may still be about to end.
        socket.set_reuse_address(true)?;
        prepare(&socket, is_v6, vrf)?;
        if !is_v6 {
            set_option(&socket, IPPROTO_IP, IP_RECVTTL, &1_i32)?;
        }
        socket.bind(&SocketAddr::new(any, port).into())?;
        let port = socket.local_addr()?.as_socket().map_or(port, |a| a.port());
        #[allow(deprecated)] // Its replacement needs a recent version of tokio.
        let fd = AsyncFd::new(socket)?;
        Ok(Self { fd, port })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn socket(&self) -> SockRef<'_> {
        SockRef::from(self.fd.get_ref())
    }

    pub fn join(&self, group: IpAddr, interface: u32) -> io::Result<()> {
        join(self.fd.get_ref(), group, interface)
    }

    pub fn leave(&self, group: IpAddr, interface: u32) -> io::Result<()> {
        leave(self.fd.get_ref(), group, interface)
    }

    pub async fn recv(&self) -> io::Result<Datagram> {
        let read = |socket: &Socket| {
            let Parts {
                interface,
                source,
                destination,
                ttl,
                data,
            } = receive(socket)?;
            Ok(Datagram {
                interface,
                source,
                destination: SocketAddr::new(destination, self.port),
                ttl,
                data,
            })
        };
        self.fd.async_io(Interest::READABLE, read).await
    }

    /// The port of the source is always the own one.
    pub async fn send(&self, datagram: &Datagram) -> io::Result<()> {
        let send = |socket: &Socket| {
            let Datagram {
                interface,
                source,
                destination,
                ttl,
                data,
            } = datagram;
            transmit(
                socket,
                *interface,
                source.ip(),
                *destination,
                *ttl,
                false,
                data,
            )
        };
        self.fd.async_io(Interest::WRITABLE, send).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn knows_where_datagrams_come_from() {
        for (is_v6, own) in [
            (false, IpAddr::from([127, 0, 0, 1])),
            (true, Ipv6Addr::LOCALHOST.into()),
        ] {
            let (a, b) = match (UdpPort::open(0, is_v6, None), UdpPort::open(0, is_v6, None)) {
                (Ok(a), Ok(b)) => (a, b),
                // There may be no IPv6.
                _ if is_v6 => return,
                _ => panic!("no sockets"),
            };
            let sent = Datagram {
                interface: 1,
                source: SocketAddr::new(own, a.port()),
                destination: SocketAddr::new(own, b.port()),
                ttl: 7,
                data: vec![1, 2, 3],
            };
            if let Err(error) = a.send(&sent).await {
                assert!(is_v6, "{error}");
                return;
            }
            assert_eq!(b.recv().await.unwrap(), sent);
        }
    }
}
