//! Raw IPv6 sockets, whose packets come without their header

use std::io;
use std::mem::MaybeUninit;
use std::net::{Ipv6Addr, SocketAddr};

use socket2::{MaybeUninitSlice, MsgHdrMut, SockAddr, Socket};

const IPPROTO_IPV6: i32 = 41;
const IPV6_HOPLIMIT: i32 = 52;
const MAX_PACKET: usize = 2048;

/// Receives a packet with its source and its hop limit, which the socket must have been told to
/// report.
pub fn receive_v6(sock: &Socket) -> io::Result<(Ipv6Addr, Option<i32>, Vec<u8>)> {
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
    let source = source
        .as_socket_ipv6()
        .map_or(Ipv6Addr::UNSPECIFIED, |s| *s.ip());
    let hop_limit = hop_limit(&init(&control[..control_len]));
    Ok((source, hop_limit, init(&buf[..len])))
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
