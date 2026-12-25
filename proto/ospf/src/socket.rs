//! The raw sockets that OSPF packets go through, one for each interface.

use std::borrow::Cow;
use std::io::{self, IoSlice};
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, Ordering};

use socket2::{Domain, InterfaceIndexOrAddress, MsgHdr, Protocol, Type};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::debug;

use crate::engine::Destination;
use crate::packet::{IP_PROTOCOL, V3_CHECKSUM_OFFSET, Version, fill_checksum, is_checksum_right};
use crate::{GROUPS_V4, GROUPS_V6, Received};

const MAX_PACKET: usize = 65535;

/// IP precedence 6, for routing protocols
const TOS: u32 = 0xc0;
/// For packets to the other end of a virtual link
const HOPS: u32 = 64;

pub struct Socket {
    fd: Arc<AsyncFd<socket2::Socket>>,
    index: u32,
    pub address: IpAddr,
    /// For a virtual link, whose packets take several hops
    routed: bool,
    checksum: Checksum,
    /// The last error when sending, so that each is only reported once
    last_error: AtomicI32,
    reader: JoinHandle<()>,
}

impl Drop for Socket {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

/// Who takes care of the checksum of version 3
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Checksum {
    /// Nobody: there is authentication, or this is version 2.
    None,
    Kernel,
    /// We do. The kernel would get it wrong where something follows the packet.
    Own,
}

/// Where packets of a socket come from and go to
pub enum Device<'a> {
    /// The neighbors on this link
    Link(&'a str),
    /// Any other router, for a virtual link, in a VRF if there is a name
    Routed(Option<&'a str>),
}

impl Socket {
    /// Opens a socket and passes what arrives there to `received`. `checksum` says whether packets
    /// of version 3 have one.
    pub fn open(
        version: Version,
        index: u32,
        device: Device<'_>,
        address: IpAddr,
        checksum: bool,
        received: mpsc::Sender<Received>,
    ) -> io::Result<Self> {
        let domain = match version {
            Version::V2 => Domain::IPV4,
            _ => Domain::IPV6,
        };
        let socket = socket2::Socket::new(domain, Type::RAW, Some(Protocol::from(IP_PROTOCOL)))?;
        socket.set_nonblocking(true)?;
        let (name, routed) = match device {
            Device::Link(name) => (Some(name), false),
            Device::Routed(vrf) => (vrf, true),
        };
        let checksum = match (version, checksum) {
            (Version::V2, _) => Checksum::None,
            (_, true) if routed => Checksum::Kernel,
            (_, true) => Checksum::Own,
            _ => Checksum::None,
        };
        if let Some(name) = name {
            socket.bind_device(Some(name.as_bytes()))?;
        }
        match address {
            IpAddr::V4(_) if routed => {
                socket.set_multicast_all_v4(false)?;
                socket.set_tos_v4(TOS)?;
                socket.set_ttl_v4(HOPS)?;
                set_option(&socket, 0, 10, 0)?;
            }
            IpAddr::V6(address) if routed => {
                socket.set_multicast_all_v6(false)?;
                // It has to accept what is sent to other addresses of this router as well.
                let probe = socket2::Socket::new(domain, Type::DGRAM, None)?;
                if let Some(name) = name {
                    probe.bind_device(Some(name.as_bytes()))?;
                }
                probe.bind(&SocketAddrV6::new(address, 0, 0, 0).into())?;
                socket.set_unicast_hops_v6(HOPS)?;
                socket.set_tclass_v6(TOS)?;
                if checksum == Checksum::Kernel {
                    // IPPROTO_IPV6, IPV6_CHECKSUM: the kernel fills it in and checks it.
                    set_option(&socket, 41, 7, V3_CHECKSUM_OFFSET)?;
                }
            }
            IpAddr::V4(_) => {
                // The kernel makes the header, as it only splits packets that are too long for the
                // link if it does. A large router LSA cannot be split in any other way.
                socket.set_tos_v4(TOS)?;
                socket.set_ttl_v4(1)?;
                socket.set_multicast_ttl_v4(1)?;
                // IP_MTU_DISCOVER, IP_PMTUDISC_DONT: only the MTU of the link counts.
                set_option(&socket, 0, 10, 0)?;
                socket.set_multicast_loop_v4(false)?;
                let interface = InterfaceIndexOrAddress::Index(index);
                socket.join_multicast_v4_n(&GROUPS_V4[0], &interface)?;
            }
            IpAddr::V6(address) => {
                socket.bind(&SocketAddrV6::new(address, 0, 0, index).into())?;
                socket.set_multicast_if_v6(index)?;
                socket.set_multicast_loop_v6(false)?;
                socket.set_multicast_hops_v6(1)?;
                socket.set_unicast_hops_v6(1)?;
                socket.join_multicast_v6(&GROUPS_V6[0], index)?;
            }
        }
        // SAFETY: the `AsyncFd` owns the socket, so its descriptor stays open and the same.
        let fd = Arc::new(unsafe { AsyncFd::register(socket)? });
        let expected = match address {
            IpAddr::V6(own) if checksum == Checksum::Own => Some([own, GROUPS_V6[0], GROUPS_V6[1]]),
            _ => None,
        };
        let reader = tokio::spawn(read(fd.clone(), index, expected, received));
        Ok(Self {
            fd,
            index,
            address,
            routed,
            checksum,
            last_error: AtomicI32::new(0),
            reader,
        })
    }

    pub fn set_dr_group(&self, join: bool) {
        let socket = self.fd.get_ref();
        let interface = InterfaceIndexOrAddress::Index(self.index);
        let result = match (self.address, join) {
            (IpAddr::V4(_), true) => socket.join_multicast_v4_n(&GROUPS_V4[1], &interface),
            (IpAddr::V4(_), false) => socket.leave_multicast_v4_n(&GROUPS_V4[1], &interface),
            (IpAddr::V6(_), true) => socket.join_multicast_v6(&GROUPS_V6[1], self.index),
            (IpAddr::V6(_), false) => socket.leave_multicast_v6(&GROUPS_V6[1], self.index),
        };
        if let Err(error) = result {
            debug!(index = self.index, join, %error, "cannot change the OSPF multicast group");
        }
    }

    pub async fn send(&self, packet: &[u8], to: Destination) -> io::Result<()> {
        let to = match (self.address, to) {
            (IpAddr::V4(_), Destination::AllRouters) => GROUPS_V4[0].into(),
            (IpAddr::V4(_), Destination::DrRouters) => GROUPS_V4[1].into(),
            (IpAddr::V6(_), Destination::AllRouters) => GROUPS_V6[0].into(),
            (IpAddr::V6(_), Destination::DrRouters) => GROUPS_V6[1].into(),
            (_, Destination::Address(address)) => address,
        };
        let (to, control): (SocketAddr, _) = match (self.address, to) {
            (IpAddr::V4(from), IpAddr::V4(to)) => {
                let index = if self.routed { 0 } else { self.index };
                let control = packet_info(index, from);
                (SocketAddrV4::new(to, 0).into(), control)
            }
            (IpAddr::V6(from), IpAddr::V6(to)) if self.routed => {
                let control = packet_info_v6(from);
                (SocketAddrV6::new(to, 0, 0, 0).into(), control)
            }
            (_, to) => {
                let to = match to {
                    IpAddr::V6(to) => to,
                    IpAddr::V4(_) => Ipv6Addr::UNSPECIFIED,
                };
                (SocketAddrV6::new(to, 0, 0, self.index).into(), Vec::new())
            }
        };
        let mut packet = Cow::Borrowed(packet);
        if self.checksum == Checksum::Own
            && let (IpAddr::V6(from), IpAddr::V6(to)) = (self.address, to.ip())
        {
            fill_checksum(packet.to_mut(), from, to);
        }
        let to = to.into();
        let send = |socket: &socket2::Socket| {
            let data = [IoSlice::new(&packet)];
            let mut message = MsgHdr::new().with_addr(&to).with_buffers(&data);
            if !control.is_empty() {
                message = message.with_control(&control);
            }
            socket.sendmsg(&message, 0)
        };
        self.fd.async_io(Interest::WRITABLE, send).await.map(|_| ())
    }

    /// Whether this error is another one than the last time.
    pub fn is_new(&self, error: &io::Error) -> bool {
        let code = error.raw_os_error().unwrap_or(-1);
        self.last_error.swap(code, Ordering::Relaxed) != code
    }
}

/// A control message for the source address of a packet and the interface that it leaves through:
/// `IP_PKTINFO` with a `struct in_pktinfo`. A socket that is bound to an address would be simpler,
/// but gets no multicast.
fn packet_info(index: u32, from: Ipv4Addr) -> Vec<u8> {
    const IPPROTO_IP: i32 = 0;
    const IP_PKTINFO: i32 = 8;
    let len = size_of::<usize>() + 2 * size_of::<i32>() + 12;
    let mut message = Vec::new();
    message.extend(len.to_ne_bytes());
    message.extend(IPPROTO_IP.to_ne_bytes());
    message.extend(IP_PKTINFO.to_ne_bytes());
    message.extend(index.to_ne_bytes());
    message.extend(from.octets());
    message.extend([0; 4]);
    message.resize(len.next_multiple_of(size_of::<usize>()), 0);
    message
}

/// The same for version 6, for any interface: `IPV6_PKTINFO` with a `struct in6_pktinfo`
fn packet_info_v6(from: Ipv6Addr) -> Vec<u8> {
    const IPPROTO_IPV6: i32 = 41;
    const IPV6_PKTINFO: i32 = 50;
    let len = size_of::<usize>() + 2 * size_of::<i32>() + 20;
    let mut message = Vec::new();
    message.extend(len.to_ne_bytes());
    message.extend(IPPROTO_IPV6.to_ne_bytes());
    message.extend(IPV6_PKTINFO.to_ne_bytes());
    message.extend(from.octets());
    message.extend([0; 4]);
    message.resize(len.next_multiple_of(size_of::<usize>()), 0);
    message
}

/// Passes packets on. If `to` is given, they must have a checksum for one of these addresses.
async fn read(
    fd: Arc<AsyncFd<socket2::Socket>>,
    index: u32,
    to: Option<[Ipv6Addr; 3]>,
    received: mpsc::Sender<Received>,
) {
    let mut buf = vec![MaybeUninit::uninit(); MAX_PACKET];
    loop {
        let recv = |socket: &socket2::Socket| socket.recv_from(&mut buf);
        let (len, from) = match fd.async_io(Interest::READABLE, recv).await {
            Ok(result) => result,
            Err(error) => {
                // Such as when the interface is gone; the next interface event closes the socket.
                debug!(index, %error, "cannot receive OSPF packets");
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                continue;
            }
        };
        // SAFETY: the kernel has written this many bytes.
        let data = unsafe { buf[..len].assume_init_ref() };
        let packet = match from.as_socket() {
            Some(SocketAddr::V6(from))
                if to.is_some_and(|to| !is_checksum_right(data, *from.ip(), &to)) =>
            {
                debug!(index, %from, "ignoring OSPF packet with a wrong checksum");
                None
            }
            Some(SocketAddr::V6(from)) => Some((index, IpAddr::V6(*from.ip()), data.to_vec())),
            // Version 4 comes with the IP header.
            _ => (|| {
                let header = usize::from(data.first()? & 0x0f) * 4;
                let from: [u8; 4] = data.get(12..16)?.try_into().ok()?;
                let packet = data.get(header..)?.to_vec();
                Some((index, IpAddr::from(from), packet))
            })(),
        };
        if let Some(packet) = packet
            && received.send(packet).await.is_err()
        {
            return;
        }
    }
}

/// Sets a socket option that takes an `int` and that `socket2` does not have.
fn set_option(socket: &socket2::Socket, level: i32, name: i32, value: i32) -> io::Result<()> {
    unsafe extern "C" {
        fn setsockopt(
            socket: i32,
            level: i32,
            name: i32,
            value: *const std::ffi::c_void,
            option_len: u32,
        ) -> i32;
    }
    // SAFETY: the value outlives the call, and its size is right.
    let result = unsafe {
        setsockopt(
            socket.as_raw_fd(),
            level,
            name,
            (&raw const value).cast(),
            size_of::<i32>() as u32,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
