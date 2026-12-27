//! TCP MD5 signatures (RFC 2385) and TCP-AO (RFC 5925), which the kernel makes and checks, and
//! TTLs that prove that a neighbor is on the same link (RFC 5082).

use std::io;
use std::os::fd::AsRawFd;

use iris_auth::{TcpAoKey, TcpAuth};
use iris_types::NetAddr;

const TCP_MD5SIG_EXT: i32 = 32;
const TCP_AO_ADD_KEY: i32 = 38;
const TCP_AO_DEL_KEY: i32 = 39;
/// `TCP_MD5SIG_MAXKEYLEN` and `TCP_AO_MAXKEYLEN`.
const MAX_KEY_LEN: usize = 80;

/// `struct tcp_md5sig` from `linux/tcp.h`.
#[repr(C, align(8))]
struct TcpMd5Sig {
    addr: [u8; 128],
    flags: u8,
    prefix_len: u8,
    key_len: u16,
    ifindex: i32,
    key: [u8; MAX_KEY_LEN],
}

/// `struct tcp_ao_add`
#[repr(C, align(8))]
struct TcpAoAdd {
    addr: [u8; 128],
    algorithm: [u8; 64],
    ifindex: i32,
    /// `set_current` and `set_rnext`
    set: [u8; 4],
    reserved: u16,
    prefix_len: u8,
    send_id: u8,
    receive_id: u8,
    mac_len: u8,
    key_flags: u8,
    key_len: u8,
    key: [u8; MAX_KEY_LEN],
}

/// `struct tcp_ao_del`
#[repr(C, align(8))]
struct TcpAoDel {
    addr: [u8; 128],
    ifindex: i32,
    set: [u8; 4],
    reserved: u16,
    prefix_len: u8,
    send_id: u8,
    receive_id: u8,
    current_key: u8,
    rnext: u8,
    key_flags: u8,
}

const IPPROTO_IP: i32 = 0;
const IPPROTO_TCP: i32 = 6;
const IPPROTO_IPV6: i32 = 41;

/// Drops packets that come in with a lower TTL or hop limit.
pub fn set_min_ttl(sock: &impl AsRawFd, v6: bool, ttl: u8) -> io::Result<()> {
    const IP_MINTTL: i32 = 21;
    const IPV6_MINHOPCOUNT: i32 = 73;
    let (level, name) = if v6 {
        (IPPROTO_IPV6, IPV6_MINHOPCOUNT)
    } else {
        (IPPROTO_IP, IP_MINTTL)
    };
    set_option(sock, level, name, &i32::from(ttl))
}

pub(crate) fn set_option<T>(
    sock: &impl AsRawFd,
    level: i32,
    name: i32,
    value: &T,
) -> io::Result<()> {
    unsafe extern "C" {
        fn setsockopt(
            socket: i32,
            level: i32,
            name: i32,
            value: *const std::ffi::c_void,
            option_len: u32,
        ) -> i32;
    }
    // SAFETY: `T` is an `int` or one of the structures here, which have the layout that the
    // kernel expects.
    let res = unsafe {
        setsockopt(
            sock.as_raw_fd(),
            level,
            name,
            std::ptr::from_ref(value).cast(),
            size_of::<T>() as u32,
        )
    };
    if res == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// A `sockaddr_in` or `sockaddr_in6` with the address of `net`.
fn sockaddr(net: NetAddr) -> [u8; 128] {
    const AF_INET: u16 = 2;
    const AF_INET6: u16 = 10;
    let mut addr = [0; 128];
    match net {
        NetAddr::V4(net) => {
            addr[..2].copy_from_slice(&AF_INET.to_ne_bytes());
            addr[4..8].copy_from_slice(&net.network().octets());
        }
        NetAddr::V6(net) | NetAddr::V6From(net, _) => {
            addr[..2].copy_from_slice(&AF_INET6.to_ne_bytes());
            addr[8..24].copy_from_slice(&net.network().octets());
        }
    }
    addr
}

fn key_bytes(key: &str) -> io::Result<[u8; MAX_KEY_LEN]> {
    let mut bytes = [0; MAX_KEY_LEN];
    bytes
        .get_mut(..key.len())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "password is too long"))?
        .copy_from_slice(key.as_bytes());
    Ok(bytes)
}

fn set_md5(sock: &impl AsRawFd, peers: NetAddr, key: &str) -> io::Result<()> {
    const TCP_MD5SIG_FLAG_PREFIX: u8 = 1;
    let sig = TcpMd5Sig {
        addr: sockaddr(peers),
        flags: TCP_MD5SIG_FLAG_PREFIX,
        prefix_len: peers.prefix_len(),
        key_len: key.len() as u16,
        ifindex: 0,
        key: key_bytes(key)?,
    };
    set_option(sock, IPPROTO_TCP, TCP_MD5SIG_EXT, &sig)
}

fn add_ao(sock: &impl AsRawFd, peers: NetAddr, key: &TcpAoKey, first: bool) -> io::Result<()> {
    let mut algorithm = [0; 64];
    let name = key.algorithm.linux_name().as_bytes();
    algorithm[..name.len()].copy_from_slice(name);
    let add = TcpAoAdd {
        addr: sockaddr(peers),
        algorithm,
        ifindex: 0,
        set: if first {
            (if cfg!(target_endian = "big") {
                3_u32 << 30
            } else {
                3
            })
            .to_ne_bytes()
        } else {
            [0; 4]
        },
        reserved: 0,
        prefix_len: peers.prefix_len(),
        send_id: key.send_id,
        receive_id: key.receive_id,
        mac_len: 0, // 96 bits, as RFC 5926 wants it
        key_flags: 0,
        key_len: key.key.len() as u8,
        key: key_bytes(&key.key)?,
    };
    set_option(sock, IPPROTO_TCP, TCP_AO_ADD_KEY, &add)
}

/// Requires segments from and to `peers` to be authenticated. A connection that is yet to be made
/// signs with the first of several keys; an accepted one uses the key that the peer chose.
pub fn protect(
    sock: &impl AsRawFd,
    peers: NetAddr,
    auth: &TcpAuth,
    connecting: bool,
) -> io::Result<()> {
    let explain = |what: &str, err: io::Error| {
        io::Error::new(err.kind(), format!("cannot set {what}: {err}"))
    };
    match auth {
        TcpAuth::None => Ok(()),
        TcpAuth::Md5(key) => {
            set_md5(sock, peers, key).map_err(|e| explain("the TCP MD5 password", e))
        }
        TcpAuth::Ao(keys) => {
            const ENOPROTOOPT: i32 = 92;
            for (i, key) in keys.iter().enumerate() {
                add_ao(sock, peers, key, connecting && i == 0).map_err(|e| {
                    if e.raw_os_error() == Some(ENOPROTOOPT) {
                        return io::Error::new(
                            io::ErrorKind::Unsupported,
                            "this kernel has no TCP-AO (CONFIG_TCP_AO, Linux 6.7 or later)",
                        );
                    }
                    explain(&format!("TCP-AO key {}", key.send_id), e)
                })?;
            }
            Ok(())
        }
    }
}

/// Undoes [`protect`] on a listening socket.
pub fn unprotect(sock: &impl AsRawFd, peers: NetAddr, auth: &TcpAuth) {
    match auth {
        TcpAuth::None => {}
        TcpAuth::Md5(_) => {
            let _ = set_md5(sock, peers, "");
        }
        TcpAuth::Ao(keys) => {
            for key in keys {
                let del = TcpAoDel {
                    addr: sockaddr(peers),
                    ifindex: 0,
                    set: [0; 4],
                    reserved: 0,
                    prefix_len: peers.prefix_len(),
                    send_id: key.send_id,
                    receive_id: key.receive_id,
                    current_key: 0,
                    rnext: 0,
                    key_flags: 0,
                };
                let _ = set_option(sock, IPPROTO_TCP, TCP_AO_DEL_KEY, &del);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn structures_have_the_sizes_of_the_kernel() {
        assert_eq!(size_of::<TcpMd5Sig>(), 216);
        assert_eq!(size_of::<TcpAoAdd>(), 288);
        assert_eq!(size_of::<TcpAoDel>(), 144);
    }
}
