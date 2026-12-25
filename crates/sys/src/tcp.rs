//! TCP connections for protocols that have a port and passwords for their neighbors

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use iris_auth::TcpAuth;
use iris_types::NetAddr;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

use crate::tcp_auth;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// `ttl` is that of all packets, if not the usual one.
pub fn listen(address: SocketAddr, ttl: Option<u32>) -> io::Result<TcpListener> {
    let domain = Domain::for_address(address);
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_nonblocking(true)?;
    socket.set_reuse_address(true)?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    match ttl {
        Some(ttl) if address.is_ipv6() => socket.set_unicast_hops_v6(ttl)?,
        Some(ttl) => socket.set_ttl_v4(ttl)?,
        None => {}
    }
    socket.bind(&address.into())?;
    socket.listen(64)?;
    TcpListener::from_std(socket.into())
}

/// Only accepts connections of a neighbor if they have the password.
pub fn protect(listener: &TcpListener, peers: NetAddr, auth: &TcpAuth) -> io::Result<()> {
    tcp_auth::protect(listener, peers, auth, false)
}

pub async fn connect(from: IpAddr, to: SocketAddr, auth: &TcpAuth) -> io::Result<TcpStream> {
    let socket = if to.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.bind(SocketAddr::new(from, 0))?;
    tcp_auth::protect(
        &socket,
        NetAddr::from(ipnet::IpNet::from(to.ip())),
        auth,
        true,
    )?;
    tokio::time::timeout(CONNECT_TIMEOUT, socket.connect(to))
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
}
