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

/// Finds the address in `/proc/net/arp`: IP address, type, flags, address, mask and device.
fn parse_arp(table: &str, device: &str, neighbor: Ipv4Addr) -> Option<[u8; 6]> {
    let mut lines = table.lines().map(|line| line.split_whitespace());
    let mac = lines.find_map(|mut line| {
        let is_it = line.next()?.parse() == Ok(neighbor);
        let mac = line.nth(2)?;
        (is_it && line.nth(1) == Some(device)).then_some(mac)
    })?;
    let mut out = [0; 6];
    let mut parts = mac.split(':');
    for byte in &mut out {
        *byte = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    (out != [0; 6]).then_some(out)
}

/// Sends an IPv4 packet with MPLS labels, the outermost first, to a neighbor.
pub fn send_labeled(
    (index, device): (u32, &str),
    packet: &[u8],
    labels: &[u32],
    neighbor: Ipv4Addr,
) -> io::Result<()> {
    const ETHERTYPE_MPLS: u16 = 0x8847;
    let mut data = Vec::new();
    for (at, label) in labels.iter().enumerate() {
        // Traffic class 6 is for routing protocols.
        let is_last = u32::from(at + 1 == labels.len());
        data.extend((label << 12 | 6 << 9 | is_last << 8 | 255).to_be_bytes());
    }
    let start = data.len();
    data.extend(packet);
    let header = usize::from(packet.first().map_or(0, |b| b & 0x0f)) * 4;
    if let Some(header) = data
        .get_mut(start..start + header)
        .filter(|h| h.len() >= 20)
    {
        let sum = crate::internet_checksum(&[&*header]);
        header[10..12].copy_from_slice(&sum.to_be_bytes());
    }
    let table = std::fs::read_to_string("/proc/net/arp")?;
    let mac = parse_arp(&table, device, neighbor);
    let to = address(
        ETHERTYPE_MPLS,
        index,
        mac.as_ref().map_or(&[][..], |mac| mac),
    );
    // It is for no protocol, so that it does not receive anything.
    let socket = Socket::new(Domain::PACKET, Type::DGRAM, None::<Protocol>)?;
    socket.send_to(&data, &to).map(drop)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn neighbors_are_found() {
        let table = "IP address       HW type     Flags       HW address            Mask     Device
10.0.0.2         0x1         0x2         02:00:00:00:00:07     *        e2
10.0.0.2         0x1         0x2         02:00:00:00:0a:08     *        e3
10.0.0.3         0x1         0x0         00:00:00:00:00:00     *        e3
";
        let find = |device, ip: &str| parse_arp(table, device, ip.parse().unwrap());
        assert_eq!(find("e3", "10.0.0.2"), Some([2, 0, 0, 0, 10, 8]));
        assert_eq!(find("e2", "10.0.0.2"), Some([2, 0, 0, 0, 0, 7]));
        assert_eq!(find("e3", "10.0.0.3"), None);
        assert_eq!(find("e2", "10.0.0.3"), None);
    }
}
