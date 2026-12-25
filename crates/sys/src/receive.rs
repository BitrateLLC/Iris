//! Receiving packets together with what the kernel knows about their way here

use std::io;
use std::mem::MaybeUninit;
use std::net::SocketAddr;

use socket2::{MaybeUninitSlice, MsgHdrMut, SockAddr, SockRef, Socket};

use crate::tcp_auth::set_option;

const IPPROTO_IPV6: i32 = 41;
const IPV6_RECVPKTINFO: i32 = 49;
const IPV6_PKTINFO: i32 = 50;
const IPV6_HOPLIMIT: i32 = 52;
const MAX_PACKET: usize = 9216;

pub struct ReceivedV6 {
    pub source: SocketAddr,
    /// Only if the socket was told to report it
    pub hop_limit: Option<i32>,
    pub data: Vec<u8>,
}

/// Makes [`receive_v6`] name the real interface in the scope of link-local sources. Otherwise,
/// it is the VRF for some packets.
pub fn report_interface_v6(sock: SockRef<'_>) -> io::Result<()> {
    set_option(&*sock, IPPROTO_IPV6, IPV6_RECVPKTINFO, &1_i32)
}

/// Receives a packet from an IPv6 socket.
pub fn receive_v6(sock: &Socket) -> io::Result<ReceivedV6> {
    let mut buf = [MaybeUninit::new(0u8); MAX_PACKET];
    let mut control = [MaybeUninit::new(0u8); 128];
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
    let control = init(&control[..control_len]);
    let mut source = source.as_socket().ok_or(io::ErrorKind::InvalidData)?;
    if let SocketAddr::V6(source) = &mut source
        && source.scope_id() != 0
        && let Some(info) = control_message(&control, IPPROTO_IPV6, IPV6_PKTINFO)
        && let Some(index) = info.get(16..20)
    {
        // After the address that the packet was sent to
        source.set_scope_id(u32::from_ne_bytes(index.try_into().expect("4 bytes")));
    }
    let hop_limit = control_message(&control, IPPROTO_IPV6, IPV6_HOPLIMIT);
    let hop_limit = hop_limit.and_then(|b| Some(i32::from_ne_bytes(*b.first_chunk()?)));
    Ok(ReceivedV6 {
        source,
        hop_limit,
        data: init(&buf[..len]),
    })
}

/// Finds a message in a list of them, each with a `cmsghdr`: its length, level and kind.
pub(crate) fn control_message(mut control: &[u8], level: i32, kind: i32) -> Option<&[u8]> {
    const WORD: usize = size_of::<usize>();
    const HEADER: usize = WORD + 8;
    while let Some(header) = control.get(..HEADER) {
        let len = usize::from_ne_bytes(*header.first_chunk()?);
        let number = |at: usize| i32::from_ne_bytes(std::array::from_fn(|i| header[at + i]));
        let data = control.get(HEADER..len)?;
        if (number(WORD), number(WORD + 4)) == (level, kind) {
            return Some(data);
        }
        control = control.get(len.next_multiple_of(WORD)..)?;
    }
    None
}
