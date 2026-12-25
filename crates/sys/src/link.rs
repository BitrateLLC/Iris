//! Packets of an interface, below IP

use std::io;
use std::mem::MaybeUninit;
use std::net::Ipv4Addr;

use socket2::{Domain, Protocol, SockAddr, SockAddrStorage, SockFilter, Socket, Type};
use tokio::io::unix::AsyncFd;

use crate::tcp_auth::set_option;

const MAX_PACKET: usize = 9216;
const PACKET_OTHERHOST: u8 = 3;
const SOL_PACKET: i32 = 263;
const PACKET_ADD_MEMBERSHIP: i32 = 1;
const PACKET_DROP_MEMBERSHIP: i32 = 2;

/// Linux `struct sockaddr_ll`
#[repr(C)]
#[derive(Clone, Copy)]
struct SockaddrLl {
    family: u16,
    protocol: u16,
    ifindex: i32,
    hatype: u16,
    pkttype: u8,
    halen: u8,
    addr: [u8; 8],
}

/// `to` is an address of the kind that the link has, and empty for nobody.
fn address(protocol: u16, index: u32, to: &[u8]) -> SockAddr {
    let mut addr = [0; 8];
    addr[..to.len()].copy_from_slice(to);
    let mut storage = SockAddrStorage::zeroed();
    // SAFETY: `sockaddr_ll` consists of integers only and fits into `sockaddr_storage`, which then
    // holds an address of the family and length given.
    unsafe {
        *storage.view_as::<SockaddrLl>() = SockaddrLl {
            family: i32::from(Domain::PACKET) as u16,
            protocol: protocol.to_be(),
            ifindex: index as i32,
            hatype: 0,
            pkttype: 0,
            halen: to.len() as u8,
            addr,
        };
        SockAddr::new(storage, size_of::<SockaddrLl>() as u32)
    }
}

/// Sends and receives on one interface; `CAP_NET_RAW` is required.
pub struct PacketSocket {
    fd: AsyncFd<Socket>,
    index: u32,
    protocol: u16,
}

impl PacketSocket {
    /// Frames begin with the Ethernet header.
    pub const FRAMES: Type = Type::RAW;
    /// Packets come without the header of the link, and it is added when sending.
    pub const PACKETS: Type = Type::DGRAM;

    /// `protocol` is an EtherType, with 0 for a socket that receives nothing. Only what passes
    /// `filter` is received.
    pub fn open(index: u32, kind: Type, protocol: u16, filter: &[SockFilter]) -> io::Result<Self> {
        // It receives something only once it is bound.
        let socket = Socket::new(Domain::PACKET, kind, None::<Protocol>)?;
        socket.set_nonblocking(true)?;
        if !filter.is_empty() {
            socket.attach_filter(filter)?;
        }
        socket.bind(&address(protocol, index, &[]))?;
        #[allow(deprecated)] // Its replacement needs a recent version of tokio.
        let fd = AsyncFd::new(socket)?;
        Ok(Self {
            fd,
            index,
            protocol,
        })
    }

    /// Sends a complete frame.
    pub fn send(&self, frame: &[u8]) -> io::Result<()> {
        self.fd.get_ref().send(frame).map(drop)
    }

    /// Sends a packet to somebody on the link. Links with only one other end have no addresses.
    pub fn send_to(&self, packet: &[u8], mac: Option<[u8; 6]>) -> io::Result<()> {
        self.send_on(self.index, packet, mac)
    }

    /// The same on a certain interface, for sockets that are for all of them
    pub fn send_on(&self, index: u32, packet: &[u8], mac: Option<[u8; 6]>) -> io::Result<()> {
        let to = mac.as_ref().map_or(&[][..], |mac| mac);
        let to = address(self.protocol, index, to);
        self.fd.get_ref().send_to(packet, &to).map(drop)
    }

    /// Sends a packet through a tunnel to the router with this address.
    pub fn send_through(&self, packet: &[u8], router: Ipv4Addr) -> io::Result<()> {
        let to = address(self.protocol, self.index, &router.octets());
        self.fd.get_ref().send_to(packet, &to).map(drop)
    }

    /// Gets what is sent to a group on an interface.
    pub fn join(&self, index: u32, group: [u8; 6]) -> io::Result<()> {
        self.membership(PACKET_ADD_MEMBERSHIP, index, group)
    }

    pub fn leave(&self, index: u32, group: [u8; 6]) -> io::Result<()> {
        self.membership(PACKET_DROP_MEMBERSHIP, index, group)
    }

    fn membership(&self, option: i32, index: u32, group: [u8; 6]) -> io::Result<()> {
        // Linux `struct packet_mreq`
        let mut request = [0u8; 16];
        request[..4].copy_from_slice(&index.to_ne_bytes());
        // The kind is a group (`PACKET_MR_MULTICAST`), which is 0.
        request[6..8].copy_from_slice(&6u16.to_ne_bytes());
        request[8..14].copy_from_slice(&group);
        set_option(self.fd.get_ref(), SOL_PACKET, option, &request)
    }

    /// The next packet
    pub async fn recv(&self) -> io::Result<Vec<u8>> {
        self.recv_from().await.map(|(_, packet)| packet)
    }

    /// The next packet, and the interface where it came in if the socket is for all (index 0)
    pub async fn recv_from(&self) -> io::Result<(u32, Vec<u8>)> {
        let (index, _, packet) = self.recv_with_sender().await?;
        Ok((index, packet))
    }

    /// The same with the address of the sender
    pub async fn recv_with_sender(&self) -> io::Result<(u32, [u8; 6], Vec<u8>)> {
        let (from, packet) = self.recv_all().await?;
        let [a, b, c, d, e, f, ..] = from.addr;
        Ok((from.ifindex as u32, [a, b, c, d, e, f], packet))
    }

    /// The next packet from a tunnel, and the router at the other end if the kernel tells
    pub async fn recv_through(&self) -> io::Result<(Option<Ipv4Addr>, Vec<u8>)> {
        let (from, packet) = self.recv_all().await?;
        let [a, b, c, d, ..] = from.addr;
        let router = (from.halen == 4).then(|| Ipv4Addr::new(a, b, c, d));
        Ok((router, packet))
    }

    async fn recv_all(&self) -> io::Result<(SockaddrLl, Vec<u8>)> {
        loop {
            let mut guard = self.fd.readable().await?;
            let result = guard.try_io(|fd| {
                let mut buffer = [MaybeUninit::uninit(); MAX_PACKET];
                let (len, from) = fd.get_ref().recv_from(&mut buffer)?;
                // SAFETY: the address is one of a packet socket, whose family always has this
                // layout, and there is space for it even if the kernel has written less.
                let from = unsafe { from.as_ptr().cast::<SockaddrLl>().read_unaligned() };
                // SAFETY: the kernel has written that many bytes.
                let packet = buffer[..len].iter().map(|b| unsafe { b.assume_init() });
                Ok((from, packet.collect()))
            });
            match result {
                // It is for somebody else.
                Ok(Ok((from, _))) if from.pkttype == PACKET_OTHERHOST => {}
                Ok(result) => return result,
                Err(_would_block) => {}
            }
        }
    }
}
