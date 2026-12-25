//! The multicast routing of the kernel: it forwards packets by source and group, and asks a
//! program about those that it does not know. There can only be one such program at a time.
//!
//! The socket for this is also the one that gets what hosts say about their groups.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

use crate::raw::{self, IPPROTO_IP, IPPROTO_IPV6, Packet};
use crate::tcp_auth::set_option;

const IPPROTO_IGMP: i32 = 2;
const IPPROTO_ICMPV6: i32 = 58;

/// The options have the same numbers for both IP versions.
const MRT_INIT: i32 = 200;
const MRT_ADD_VIF: i32 = 202;
const MRT_DEL_VIF: i32 = 203;
const MRT_ADD_MFC: i32 = 204;
const MRT_DEL_MFC: i32 = 205;
const MRT_ASSERT: i32 = 207;
const MRT_PIM: i32 = 208;

/// `SIOCPROTOPRIVATE` + 1
const SIOCGETSGCNT: u64 = 0x89e1;

/// Interfaces have numbers below this one.
pub const MAX_INTERFACES: u16 = 32;

const WHOLE_HEADER_V4: usize = 20;
const WHOLE_HEADER_V6: usize = 40;

/// `struct vifctl`
#[repr(C)]
struct Vif {
    number: u16,
    flags: u8,
    threshold: u8,
    rate: u32,
    interface: u32,
    remote: [u8; 4],
}

/// `struct mif6ctl`
#[repr(C)]
struct Mif {
    number: u16,
    flags: u8,
    threshold: u8,
    interface: u16,
    rate: u32,
}

/// `struct mfcctl`
#[repr(C)]
struct Mfc {
    source: [u8; 4],
    group: [u8; 4],
    from: u16,
    /// A packet has to have a higher TTL to be forwarded; 0 is never.
    to: [u8; MAX_INTERFACES as usize],
    counts: [u32; 3],
    expire: i32,
}

/// `struct sockaddr_in6`
#[repr(C)]
struct AddressV6 {
    family: u16,
    port: u16,
    flow: u32,
    address: [u8; 16],
    scope: u32,
}

impl From<Ipv6Addr> for AddressV6 {
    fn from(address: Ipv6Addr) -> Self {
        Self {
            family: 10,
            port: 0,
            flow: 0,
            address: address.octets(),
            scope: 0,
        }
    }
}

/// `struct mf6cctl`
#[repr(C)]
struct Mf6c {
    source: AddressV6,
    group: AddressV6,
    from: u16,
    to: [u32; 8],
}

/// `struct sioc_sg_req` and `struct sioc_sg_req6`
#[repr(C)]
struct Counts<A> {
    source: A,
    group: A,
    packets: usize,
    bytes: usize,
    wrong: usize,
}

/// Something that the kernel tells
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Arrival {
    /// A message of a host or another router
    Packet(Packet),
    /// There is no route for this.
    Unknown {
        number: u16,
        source: IpAddr,
        group: IpAddr,
    },
    /// This has come from another interface than it should.
    Astray {
        number: u16,
        source: IpAddr,
        group: IpAddr,
    },
    /// A packet that is to go out of the interface for tunnels
    Whole {
        source: IpAddr,
        group: IpAddr,
        packet: Vec<u8>,
    },
}

/// Needs `CAP_NET_ADMIN`. All interfaces and routes are gone once this is dropped.
pub struct MulticastRouter {
    fd: AsyncFd<Socket>,
    is_v6: bool,
}

impl MulticastRouter {
    pub fn open(is_v6: bool) -> io::Result<Self> {
        let (domain, protocol) = if is_v6 {
            (Domain::IPV6, IPPROTO_ICMPV6)
        } else {
            (Domain::IPV4, IPPROTO_IGMP)
        };
        let socket = Socket::new(domain, Type::RAW, Some(Protocol::from(protocol)))?;
        raw::prepare(&socket, is_v6, None)?;
        if is_v6 {
            // Bits that are not set pass: questions of the kernel, and what is for routers. The
            // filter is ICMP6_FILTER.
            let mut filter = [u32::MAX; 8];
            for kind in [0, 130, 131, 132, 143_usize] {
                filter[kind / 32] &= !(1 << (kind % 32));
            }
            set_option(&socket, IPPROTO_ICMPV6, 1, &filter)?;
        }
        #[allow(deprecated)] // Its replacement needs a recent version of tokio.
        let router = Self {
            fd: AsyncFd::new(socket)?,
            is_v6,
        };
        router.set(MRT_INIT, &1_i32)?;
        router.set(MRT_ASSERT, &1_i32)?;
        router.set(MRT_PIM, &1_i32)?;
        Ok(router)
    }

    fn set<T>(&self, option: i32, value: &T) -> io::Result<()> {
        let level = if self.is_v6 { IPPROTO_IPV6 } else { IPPROTO_IP };
        set_option(self.fd.get_ref(), level, option, value)
    }

    /// Forwards from and to an interface, or packets in register messages if there is none.
    pub fn add_interface(&self, number: u16, interface: Option<u32>) -> io::Result<()> {
        let threshold = 1;
        if self.is_v6 {
            let interface = interface.map(u16::try_from).transpose();
            let interface = interface.map_err(|_| io::ErrorKind::InvalidInput)?;
            return self.set(
                MRT_ADD_VIF,
                &Mif {
                    number,
                    flags: u8::from(interface.is_none()),
                    threshold,
                    interface: interface.unwrap_or(0),
                    rate: 0,
                },
            );
        }
        self.set(
            MRT_ADD_VIF,
            &Vif {
                number,
                // VIFF_USE_IFINDEX or VIFF_REGISTER
                flags: if interface.is_some() { 8 } else { 4 },
                threshold,
                rate: 0,
                interface: interface.unwrap_or(0),
                remote: [0; 4],
            },
        )
    }

    pub fn remove_interface(&self, number: u16) -> io::Result<()> {
        if self.is_v6 {
            // An `int` here
            return self.set(MRT_DEL_VIF, &i32::from(number));
        }
        self.set(
            MRT_DEL_VIF,
            &Vif {
                number,
                flags: 0,
                threshold: 0,
                rate: 0,
                interface: 0,
                remote: [0; 4],
            },
        )
    }

    fn change(&self, option: i32, from: u16, to: u32, pair: (IpAddr, IpAddr)) -> io::Result<()> {
        match pair {
            (IpAddr::V4(source), IpAddr::V4(group)) => self.set(
                option,
                &Mfc {
                    source: source.octets(),
                    group: group.octets(),
                    from,
                    to: std::array::from_fn(|n| (to >> n & 1) as u8),
                    counts: [0; 3],
                    expire: 0,
                },
            ),
            (IpAddr::V6(source), IpAddr::V6(group)) => self.set(
                option,
                &Mf6c {
                    source: source.into(),
                    group: group.into(),
                    from,
                    to: [to, 0, 0, 0, 0, 0, 0, 0],
                },
            ),
            _ => Err(io::ErrorKind::InvalidInput.into()),
        }
    }

    /// Forwards the packets of a source to a group, from an interface to others. `to` has a bit
    /// for each of these. This replaces what was there.
    pub fn set_route(&self, source: IpAddr, group: IpAddr, from: u16, to: u32) -> io::Result<()> {
        self.change(MRT_ADD_MFC, from, to, (source, group))
    }

    pub fn remove_route(&self, source: IpAddr, group: IpAddr) -> io::Result<()> {
        self.change(MRT_DEL_MFC, 0, 0, (source, group))
    }

    /// How many packets have arrived for a route, on the right interface or another one
    pub fn packets(&self, source: IpAddr, group: IpAddr) -> io::Result<(u64, u64)> {
        fn ask<A>(socket: &Socket, source: A, group: A) -> io::Result<(u64, u64)> {
            use std::os::fd::AsRawFd;
            unsafe extern "C" {
                fn ioctl(fd: i32, request: std::ffi::c_ulong, ...) -> i32;
            }
            let mut counts = Counts {
                source,
                group,
                packets: 0,
                bytes: 0,
                wrong: 0,
            };
            // SAFETY: the kernel reads the addresses in that structure and writes the numbers.
            // It has the layout that belongs to the IP version of the socket.
            let result = unsafe { ioctl(socket.as_raw_fd(), SIOCGETSGCNT as _, &raw mut counts) };
            if result < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok((counts.packets as u64, counts.wrong as u64))
        }
        match (source, group) {
            (IpAddr::V4(s), IpAddr::V4(g)) if !self.is_v6 => {
                ask(self.fd.get_ref(), s.octets(), g.octets())
            }
            (IpAddr::V6(s), IpAddr::V6(g)) if self.is_v6 => {
                ask(self.fd.get_ref(), AddressV6::from(s), AddressV6::from(g))
            }
            _ => Err(io::ErrorKind::InvalidInput.into()),
        }
    }

    pub fn join(&self, group: IpAddr, interface: u32) -> io::Result<()> {
        raw::join(self.fd.get_ref(), group, interface)
    }

    /// Sends a question to hosts.
    pub async fn send(&self, packet: &Packet) -> io::Result<()> {
        let send = |socket: &Socket| {
            raw::transmit(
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

    pub async fn recv(&self) -> io::Result<Arrival> {
        let read = |socket: &Socket| {
            let parts = raw::receive(socket)?;
            let invalid = || io::Error::from(io::ErrorKind::InvalidData);
            if let Some(question) = question(&parts.data, self.is_v6) {
                return question.ok_or_else(invalid);
            }
            let packet = if self.is_v6 {
                Some(Packet {
                    interface: parts.interface,
                    source: parts.source.ip(),
                    destination: parts.destination,
                    ttl: parts.ttl,
                    alert: false,
                    data: parts.data,
                })
            } else {
                Packet::from_ipv4(parts.interface, &parts.data)
            };
            packet.map(Arrival::Packet).ok_or_else(invalid)
        };
        self.fd.async_io(Interest::READABLE, read).await
    }
}

/// What the kernel asks, if that is no packet. It looks like one with a protocol or type of 0.
fn question(data: &[u8], is_v6: bool) -> Option<Option<Arrival>> {
    let (mark, header) = if is_v6 {
        (0, WHOLE_HEADER_V6)
    } else {
        (9, WHOLE_HEADER_V4)
    };
    if data.get(mark) != Some(&0) {
        return None;
    }
    let read = || {
        let (head, packet) = data.split_at_checked(header)?;
        let (kind, number, source, group): (_, _, IpAddr, IpAddr) = if is_v6 {
            let address = |at: usize| Some(Ipv6Addr::from(*head.get(at..)?.first_chunk::<16>()?));
            let number = u16::from_ne_bytes([head[2], head[3]]);
            (head[1], number, address(8)?.into(), address(24)?.into())
        } else {
            let address = |at: usize| Some(Ipv4Addr::from(*head.get(at..)?.first_chunk::<4>()?));
            let number = u16::from_le_bytes([head[10], head[11]]);
            (head[8], number, address(12)?.into(), address(16)?.into())
        };
        Some(match kind {
            1 => Arrival::Unknown {
                number,
                source,
                group,
            },
            2 => Arrival::Astray {
                number,
                source,
                group,
            },
            3 => Arrival::Whole {
                source,
                group,
                packet: packet.to_vec(),
            },
            _ => return None,
        })
    };
    Some(read())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn questions_of_the_kernel() {
        let mut data = vec![0; 20];
        (data[8], data[10]) = (3, 5);
        data[12..20].copy_from_slice(&[10, 0, 0, 1, 239, 1, 1, 1]);
        data.extend([1, 2, 3]);
        let (source, group) = ("10.0.0.1".parse().unwrap(), "239.1.1.1".parse().unwrap());
        let whole = Arrival::Whole {
            source,
            group,
            packet: vec![1, 2, 3],
        };
        assert_eq!(question(&data, false), Some(Some(whole)));
        data[8] = 1;
        let unknown = Arrival::Unknown {
            number: 5,
            source,
            group,
        };
        assert_eq!(question(&data, false), Some(Some(unknown)));
        data[9] = 2;
        assert_eq!(question(&data, false), None);
        assert_eq!(question(&[0; 10], true), Some(None));
        // As in the headers of the kernel
        assert_eq!((size_of::<Vif>(), size_of::<Mif>()), (16, 12));
        assert_eq!((size_of::<Mfc>(), size_of::<Mf6c>()), (60, 92));
    }
}
