//! Sockets of one virtual router: raw IP for receiving, Ethernet for sending.

use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr};

use iris_sys::link::PacketSocket;
use socket2::{Domain, InterfaceIndexOrAddress, Protocol, Socket, Type};
use tokio::io::unix::AsyncFd;

use crate::packet::{GROUP_V4, GROUP_V6, IP_PROTO_VRRP};

const MAX_PACKET: usize = 2048;

pub struct Sockets {
    rx: AsyncFd<Socket>,
    tx: PacketSocket,
    ipv6: bool,
}

impl Sockets {
    /// Opens the sockets on an interface; `CAP_NET_RAW` is required.
    pub fn open(ifname: &str, ifindex: u32, ipv6: bool) -> io::Result<Self> {
        let domain = if ipv6 { Domain::IPV6 } else { Domain::IPV4 };
        let rx = Socket::new(
            domain,
            Type::RAW,
            Some(Protocol::from(i32::from(IP_PROTO_VRRP))),
        )?;
        rx.set_nonblocking(true)?;
        rx.bind_device(Some(ifname.as_bytes()))?;
        if ipv6 {
            rx.set_recv_hoplimit_v6(true)?;
            rx.join_multicast_v6(&GROUP_V6, ifindex)?;
        } else {
            rx.join_multicast_v4_n(&GROUP_V4, &InterfaceIndexOrAddress::Index(ifindex))?;
        }

        let tx = PacketSocket::open(ifindex, PacketSocket::FRAMES, 0, &[])?;
        #[allow(deprecated)] // Its replacement needs a recent version of tokio.
        let rx = AsyncFd::new(rx)?;
        Ok(Self { rx, tx, ipv6 })
    }

    /// Sends a complete Ethernet frame.
    pub fn send(&self, frame: &[u8]) -> io::Result<()> {
        self.tx.send(frame)
    }

    /// The next VRRP packet that did not pass a router, with its source.
    pub async fn recv(&self) -> io::Result<(IpAddr, Vec<u8>)> {
        loop {
            let mut guard = self.rx.readable().await?;
            let result = guard.try_io(|fd| {
                if self.ipv6 {
                    recv_v6(fd.get_ref())
                } else {
                    recv_v4(fd.get_ref())
                }
            });
            match result {
                Ok(Ok(Some(packet))) => return Ok(packet),
                Ok(Err(e)) => return Err(e),
                Ok(Ok(None)) | Err(_) => {}
            }
        }
    }
}

/// `None` if the packet is not for the VRRP group or was forwarded.
fn recv_v4(mut sock: &Socket) -> io::Result<Option<(IpAddr, Vec<u8>)>> {
    let mut buf = [0; MAX_PACKET];
    let len = sock.read(&mut buf)?;
    // Linux passes the IPv4 header, too.
    let Some((header, _)) = buf[..len].split_first_chunk::<20>() else {
        return Ok(None);
    };
    let header_len = usize::from(header[0] & 0x0f) * 4;
    let [.., s0, s1, s2, s3, d0, d1, d2, d3] = *header;
    if header[8] != 255
        || Ipv4Addr::new(d0, d1, d2, d3) != GROUP_V4
        || !(20..=len).contains(&header_len)
    {
        return Ok(None);
    }
    let source = Ipv4Addr::new(s0, s1, s2, s3).into();
    Ok(Some((source, buf[header_len..len].to_vec())))
}

/// The checksum covers the destination address, so only the hop limit is checked here.
fn recv_v6(sock: &Socket) -> io::Result<Option<(IpAddr, Vec<u8>)>> {
    let packet = iris_sys::receive_v6(sock)?;
    let is_near = packet.hop_limit == Some(255);
    Ok(is_near.then_some((packet.source.ip(), packet.data)))
}
