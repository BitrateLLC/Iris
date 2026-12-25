//! Raw IP sockets that see all interfaces, for protocols right above IP

use std::io::{self, IoSlice};
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use socket2::{
    Domain, InterfaceIndexOrAddress, MaybeUninitSlice, MsgHdr, MsgHdrMut, Protocol, SockAddr,
    SockFilter, Socket, Type,
};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

use crate::receive::control_message;
use crate::tcp_auth::set_option;

const MAX_PACKET: usize = 65_535;

pub(crate) const IPPROTO_IP: i32 = 0;
const IP_HDRINCL: i32 = 3;
const IP_ROUTER_ALERT: i32 = 5;
const IP_PKTINFO: i32 = 8;
const IP_TTL: i32 = 2;
pub(crate) const IPPROTO_IPV6: i32 = 41;
const IPV6_CHECKSUM: i32 = 7;
const IPV6_RECVPKTINFO: i32 = 49;
const IPV6_PKTINFO: i32 = 50;
const IPV6_RECVHOPLIMIT: i32 = 51;
const IPV6_HOPLIMIT: i32 = 52;
const IPV6_HOPOPTS: i32 = 54;

/// Asks routers on the way to look at a packet (RFC 2113).
const ALERT_V4: [u8; 4] = [148, 4, 0, 0];

/// IP precedence 6, for routing protocols
pub const TOS_CONTROL: u8 = 0xc0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    /// The interface where it came in or goes out
    pub interface: u32,
    pub source: IpAddr,
    pub destination: IpAddr,
    pub ttl: u8,
    /// Whether it has the option of `ALERT_V4`, or its counterpart of RFC 2711
    pub alert: bool,
    /// What follows the IP header
    pub data: Vec<u8>,
}

impl Packet {
    /// The packet with an IPv4 header. The kernel fills in its checksum and ID.
    pub fn with_header(&self, protocol: u8) -> Vec<u8> {
        let (IpAddr::V4(from), IpAddr::V4(to)) = (self.source, self.destination) else {
            return Vec::new();
        };
        let options: &[u8] = if self.alert { &ALERT_V4 } else { &[] };
        let len = 20 + options.len() + self.data.len();
        let version = 0x45 + options.len() as u8 / 4;
        let mut out = vec![version, TOS_CONTROL];
        // It is in the order of the host only where nobody does this any more.
        out.extend((len as u16).to_be_bytes());
        out.extend([0, 0, 0, 0, self.ttl, protocol, 0, 0]);
        out.extend(from.octets());
        out.extend(to.octets());
        out.extend(options);
        out.extend(&self.data);
        out
    }

    /// Reads an IPv4 packet.
    pub fn from_ipv4(interface: u32, packet: &[u8]) -> Option<Self> {
        let header = usize::from(packet.first()? & 0x0f) * 4;
        let address = |at: usize| Some(Ipv4Addr::from(*packet.get(at..)?.first_chunk::<4>()?));
        let len = usize::from(u16::from_be_bytes([*packet.get(2)?, *packet.get(3)?]));
        // There can be padding behind it.
        let packet = packet.get(..len)?;
        let is_fragment = packet.get(6)? & 0x3f != 0 || *packet.get(7)? != 0;
        if header < 20 || is_fragment {
            return None;
        }
        Some(Self {
            interface,
            source: address(12)?.into(),
            destination: address(16)?.into(),
            ttl: *packet.get(8)?,
            alert: packet.get(20..header)?.starts_with(&ALERT_V4[..2]),
            data: packet.get(header..)?.to_vec(),
        })
    }
}

/// One socket for a protocol of one IP version. `CAP_NET_RAW` is required.
pub struct RawSocket {
    fd: AsyncFd<Socket>,
    protocol: u8,
    is_v6: bool,
}

impl RawSocket {
    /// `vrf` is the VRF to live in, if any.
    pub fn open(protocol: u8, is_v6: bool, vrf: Option<&str>) -> io::Result<Self> {
        let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };
        let socket = Socket::new(domain, Type::RAW, Some(Protocol::from(i32::from(protocol))))?;
        prepare(&socket, is_v6, vrf)?;
        #[allow(deprecated)] // Its replacement needs a recent version of tokio.
        let fd = AsyncFd::new(socket)?;
        Ok(Self {
            fd,
            protocol,
            is_v6,
        })
    }

    /// Makes the kernel fill in and check the checksum at this place. Only for IPv6, where it
    /// has the addresses in it.
    pub fn with_checksum_at(self, offset: i32) -> io::Result<Self> {
        set_option(self.fd.get_ref(), IPPROTO_IPV6, IPV6_CHECKSUM, &offset)?;
        Ok(self)
    }

    /// Keeps the kernel from passing on IPv4 packets of this protocol if they have the router
    /// alert option. This socket will not receive anything: the kernel does not look at packets
    /// for unknown destinations, so that only a [`crate::link::PacketSocket`] sees them all.
    pub fn intercept(&self) -> io::Result<()> {
        // Returns 0, which drops everything.
        let filter = [SockFilter::new(0x06, 0, 0, 0)];
        self.fd.get_ref().attach_filter(&filter)?;
        set_option(self.fd.get_ref(), IPPROTO_IP, IP_ROUTER_ALERT, &1_i32)
    }

    pub fn join(&self, group: IpAddr, interface: u32) -> io::Result<()> {
        join(self.fd.get_ref(), group, interface)
    }

    pub fn leave(&self, group: IpAddr, interface: u32) -> io::Result<()> {
        leave(self.fd.get_ref(), group, interface)
    }

    /// The next packet
    pub async fn recv(&self) -> io::Result<Packet> {
        let read = |socket: &Socket| {
            let parts = receive(socket)?;
            if !self.is_v6 {
                let packet = Packet::from_ipv4(parts.interface, &parts.data);
                return packet.ok_or_else(|| io::ErrorKind::InvalidData.into());
            }
            Ok(Packet {
                interface: parts.interface,
                source: parts.source.ip(),
                destination: parts.destination,
                ttl: parts.ttl,
                alert: false,
                data: parts.data,
            })
        };
        self.fd.async_io(Interest::READABLE, read).await
    }

    /// Sends a packet to its destination, which has to be on the link if it is no other packet
    /// than one with a TTL of 1.
    pub async fn send(&self, packet: &Packet) -> io::Result<()> {
        let send = |socket: &Socket| {
            transmit(
                socket,
                packet.interface,
                packet.source,
                SocketAddr::new(packet.destination, 0),
                packet.ttl,
                packet.alert,
                &packet.data,
            )
        };
        self.fd.async_io(Interest::WRITABLE, send).await
    }

    /// Sends an IPv4 packet to a neighbor, whatever its destination is.
    pub fn pass(&self, packet: &Packet, device: &str, neighbor: Ipv4Addr) -> io::Result<()> {
        let protocol = Protocol::from(i32::from(self.protocol));
        let socket = Socket::new(Domain::IPV4, Type::RAW, Some(protocol))?;
        // Nothing should arrive here.
        socket.shutdown(std::net::Shutdown::Read).ok();
        socket.bind_device(Some(device.as_bytes()))?;
        set_option(&socket, IPPROTO_IP, IP_HDRINCL, &1_i32)?;
        let to = SocketAddrV4::new(neighbor, 0).into();
        // MSG_DONTROUTE | MSG_DONTWAIT
        let flags = 0x4 | 0x40;
        let packet = packet.with_header(self.protocol);
        socket.send_to_with_flags(&packet, &to, flags).map(|_| ())
    }
}

/// What all sockets for protocols need: they only get what they have asked for, and learn where
/// it came from.
pub(crate) fn prepare(socket: &Socket, is_v6: bool, vrf: Option<&str>) -> io::Result<()> {
    socket.set_nonblocking(true)?;
    if let Some(vrf) = vrf {
        socket.bind_device(Some(vrf.as_bytes()))?;
    }
    if is_v6 {
        socket.set_multicast_all_v6(false)?;
        socket.set_multicast_loop_v6(false)?;
        socket.set_tclass_v6(TOS_CONTROL.into())?;
        set_option(socket, IPPROTO_IPV6, IPV6_RECVPKTINFO, &1_i32)?;
        set_option(socket, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &1_i32)
    } else {
        socket.set_multicast_all_v4(false)?;
        socket.set_multicast_loop_v4(false)?;
        socket.set_tos_v4(TOS_CONTROL.into())?;
        set_option(socket, IPPROTO_IP, IP_PKTINFO, &1_i32)
    }
}

pub(crate) fn join(socket: &Socket, group: IpAddr, interface: u32) -> io::Result<()> {
    let result = match group {
        IpAddr::V4(group) => {
            socket.join_multicast_v4_n(&group, &InterfaceIndexOrAddress::Index(interface))
        }
        IpAddr::V6(group) => socket.join_multicast_v6(&group, interface),
    };
    match result {
        Err(e) if e.kind() == io::ErrorKind::AddrInUse => Ok(()),
        result => result,
    }
}

pub(crate) fn leave(socket: &Socket, group: IpAddr, interface: u32) -> io::Result<()> {
    match group {
        IpAddr::V4(group) => {
            socket.leave_multicast_v4_n(&group, &InterfaceIndexOrAddress::Index(interface))
        }
        IpAddr::V6(group) => socket.leave_multicast_v6(&group, interface),
    }
}

/// Sends from an interface and address. With interface 0, the kernel looks for the way.
pub(crate) fn transmit(
    socket: &Socket,
    interface: u32,
    source: IpAddr,
    to: SocketAddr,
    ttl: u8,
    alert: bool,
    data: &[u8],
) -> io::Result<()> {
    let mut control = Vec::new();
    let ttl = i32::from(ttl).to_ne_bytes();
    let to: SocketAddr = match (source, to) {
        (IpAddr::V4(from), SocketAddr::V4(to)) => {
            let mut info = interface.to_ne_bytes().to_vec();
            info.extend(from.octets());
            info.extend([0; 4]);
            message(&mut control, IPPROTO_IP, IP_PKTINFO, &info);
            message(&mut control, IPPROTO_IP, IP_TTL, &ttl);
            if alert {
                // IP_RETOPTS
                message(&mut control, IPPROTO_IP, 7, &ALERT_V4);
            }
            to.into()
        }
        (IpAddr::V6(from), SocketAddr::V6(to)) => {
            let mut info = from.octets().to_vec();
            info.extend(interface.to_ne_bytes());
            message(&mut control, IPPROTO_IPV6, IPV6_PKTINFO, &info);
            message(&mut control, IPPROTO_IPV6, IPV6_HOPLIMIT, &ttl);
            if alert {
                let options = [0, 0, 5, 2, 0, 0, 1, 0];
                message(&mut control, IPPROTO_IPV6, IPV6_HOPOPTS, &options);
            }
            let is_local = to.ip().is_unicast_link_local() || to.ip().is_multicast();
            let scope = if is_local { interface } else { 0 };
            SocketAddrV6::new(*to.ip(), to.port(), 0, scope).into()
        }
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let to = SockAddr::from(to);
    let data = [IoSlice::new(data)];
    let message = MsgHdr::new().with_addr(&to).with_buffers(&data);
    socket
        .sendmsg(&message.with_control(&control), 0)
        .map(|_| ())
}

/// A packet, with its header if the socket is a raw one for IPv4
pub(crate) struct Parts {
    pub interface: u32,
    /// Without a scope, as there is `interface`
    pub source: SocketAddr,
    pub destination: IpAddr,
    pub ttl: u8,
    pub data: Vec<u8>,
}

pub(crate) fn receive(socket: &Socket) -> io::Result<Parts> {
    let mut buf = Vec::with_capacity(MAX_PACKET);
    let mut control = [MaybeUninit::new(0u8); 256];
    let mut source = SockAddr::from(SocketAddr::from(([0u16; 8], 0)));
    let mut bufs = [MaybeUninitSlice::new(buf.spare_capacity_mut())];
    let mut msg = MsgHdrMut::new()
        .with_addr(&mut source)
        .with_buffers(&mut bufs)
        .with_control(&mut control);
    let len = socket.recvmsg(&mut msg, 0)?;
    let control_len = msg.control_len();
    // SAFETY: the kernel has written that many bytes to the buffer, and the other one was filled
    // with zeros.
    let control = unsafe {
        buf.set_len(len);
        control[..control_len].assume_init_ref()
    };
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    let number = |bytes: &[u8]| Some(u32::from_ne_bytes(*bytes.first_chunk()?));
    let source = source.as_socket().ok_or_else(invalid)?;
    let (interface, destination, ttl): (_, IpAddr, _) = if source.is_ipv4() {
        let info = control_message(control, IPPROTO_IP, IP_PKTINFO).ok_or_else(invalid)?;
        // After our address on that interface
        let to = info.get(8..).and_then(|to| to.first_chunk::<4>());
        let ttl = control_message(control, IPPROTO_IP, IP_TTL);
        (
            number(info),
            Ipv4Addr::from(*to.ok_or_else(invalid)?).into(),
            ttl,
        )
    } else {
        let info = control_message(control, IPPROTO_IPV6, IPV6_PKTINFO).ok_or_else(invalid)?;
        let (to, index) = info.split_first_chunk::<16>().ok_or_else(invalid)?;
        let ttl = control_message(control, IPPROTO_IPV6, IPV6_HOPLIMIT);
        (number(index), Ipv6Addr::from(*to).into(), ttl)
    };
    Ok(Parts {
        interface: interface.ok_or_else(invalid)?,
        source: SocketAddr::new(source.ip(), source.port()),
        destination,
        ttl: ttl.and_then(number).unwrap_or(0) as u8,
        data: buf,
    })
}

/// Adds a message to a list of them, each with a `cmsghdr`.
fn message(out: &mut Vec<u8>, level: i32, kind: i32, data: &[u8]) {
    const WORD: usize = size_of::<usize>();
    out.extend((WORD + 8 + data.len()).to_ne_bytes());
    out.extend(level.to_ne_bytes());
    out.extend(kind.to_ne_bytes());
    out.extend(data);
    out.resize(out.len().next_multiple_of(WORD), 0);
}
