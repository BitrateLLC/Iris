//! Sockets of one virtual router: raw IP for receiving, Ethernet for sending.

use std::io::{self, Read};
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use socket2::{
    Domain, InterfaceIndexOrAddress, MaybeUninitSlice, MsgHdrMut, Protocol, SockAddr,
    SockAddrStorage, Socket, Type,
};
use tokio::io::unix::AsyncFd;

use crate::packet::{GROUP_V4, GROUP_V6, IP_PROTO_VRRP};

const IPPROTO_IPV6: i32 = 41;
const IPV6_HOPLIMIT: i32 = 52;
const MAX_PACKET: usize = 2048;

/// Linux `struct sockaddr_ll`
#[repr(C)]
struct SockaddrLl {
    family: u16,
    protocol: u16,
    ifindex: i32,
    hatype: u16,
    pkttype: u8,
    halen: u8,
    addr: [u8; 8],
}

pub struct Sockets {
    rx: AsyncFd<Socket>,
    tx: Socket,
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

        // Protocol 0: this socket never receives anything.
        let tx = Socket::new(Domain::PACKET, Type::RAW, None)?;
        tx.set_nonblocking(true)?;
        let mut storage = SockAddrStorage::zeroed();
        // SAFETY: `sockaddr_ll` consists of integers only and fits into `sockaddr_storage`.
        unsafe {
            *storage.view_as::<SockaddrLl>() = SockaddrLl {
                family: i32::from(Domain::PACKET) as u16,
                protocol: 0,
                ifindex: ifindex as i32,
                hatype: 0,
                pkttype: 0,
                halen: 0,
                addr: [0; 8],
            };
        }
        // SAFETY: the storage holds an address of the family and length given.
        let addr = unsafe { SockAddr::new(storage, size_of::<SockaddrLl>() as u32) };
        tx.bind(&addr)?;
        #[allow(deprecated)] // Its replacement needs a recent version of tokio.
        let rx = AsyncFd::new(rx)?;
        Ok(Self { rx, tx, ipv6 })
    }

    /// Sends a complete Ethernet frame.
    pub fn send(&self, frame: &[u8]) -> io::Result<()> {
        self.tx.send(frame).map(drop)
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
    let mut buf = [MaybeUninit::new(0u8); MAX_PACKET];
    let mut control = [MaybeUninit::new(0u8); 64];
    let mut source = SockAddr::from(SocketAddr::from(([0u16; 8], 0)));
    let mut bufs = [MaybeUninitSlice::new(&mut buf)];
    let mut msg = MsgHdrMut::new()
        .with_addr(&mut source)
        .with_buffers(&mut bufs)
        .with_control(&mut control);
    let len = sock.recvmsg(&mut msg, 0)?;
    let control_len = msg.control_len();
    // SAFETY: both arrays were filled with zeros above.
    let init = |bytes: &[MaybeUninit<u8>]| -> Vec<u8> {
        bytes.iter().map(|b| unsafe { b.assume_init() }).collect()
    };
    let source = source.as_socket().map(|s| s.ip());
    Ok(match (source, hop_limit(&init(&control[..control_len]))) {
        (Some(source), Some(255)) => Some((source, init(&buf[..len]))),
        _ => None,
    })
}

/// Reads the only control message that was asked for: a `cmsghdr`, then an integer.
fn hop_limit(control: &[u8]) -> Option<i32> {
    let mut words = control
        .get(size_of::<usize>()..)?
        .as_chunks::<4>()
        .0
        .iter()
        .map(|w| i32::from_ne_bytes(*w));
    let (level, kind, value) = (words.next()?, words.next()?, words.next()?);
    (level == IPPROTO_IPV6 && kind == IPV6_HOPLIMIT).then_some(value)
}
