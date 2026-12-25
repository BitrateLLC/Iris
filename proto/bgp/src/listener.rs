//! Listening sockets, which all sessions with the same address and port share.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use iris_auth::TcpAuth;
use iris_sys::tcp_auth;
use iris_types::NetAddr;
use socket2::SockRef;
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

/// Who may connect to a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Peer {
    Address {
        ip: IpAddr,
        /// For a link-local address: many links can share one.
        interface: Option<String>,
        /// Our side, which tells several sessions with the same neighbor apart. With just one
        /// session, it may be another one: it is also the next hop that is announced.
        local: Option<IpAddr>,
    },
    Range(NetAddr),
}

impl Peer {
    fn network(&self) -> NetAddr {
        match self {
            Self::Address { ip, .. } => NetAddr::from(*ip),
            Self::Range(net) => *net,
        }
    }

    /// How well a connection fits, if at all: more specific ones win.
    ///
    /// In a VRF, the kernel only names that instead of the interface.
    fn fit(
        &self,
        remote: SocketAddr,
        own: Option<IpAddr>,
        vrf: Option<u32>,
    ) -> Option<(bool, u8, bool, u8)> {
        match self {
            Self::Address {
                ip,
                interface,
                local,
            } => {
                let scope = match remote {
                    SocketAddr::V6(a) => a.scope_id(),
                    SocketAddr::V4(_) => 0,
                };
                let on_link = |name: &str| {
                    vrf == Some(scope) || interface_index(name).is_ok_and(|i| i == scope)
                };
                let fits = *ip == remote.ip() && interface.as_deref().is_none_or(on_link);
                let local = match local {
                    None => 1,
                    Some(_) if *local == own => 2,
                    Some(_) => 0,
                };
                fits.then_some((true, 0, interface.is_some(), local))
            }
            Self::Range(net) => {
                net.contains_ip(remote.ip())
                    .then_some((false, net.prefix_len(), false, 0))
            }
        }
    }
}

struct Subscriber {
    id: u64,
    peer: Peer,
    /// How its connections have to be protected
    auth: TcpAuth,
    streams: mpsc::Sender<TcpStream>,
}

#[derive(Default)]
struct Subscribers(Vec<Subscriber>);

impl Subscribers {
    fn find(
        &self,
        remote: SocketAddr,
        own: Option<IpAddr>,
        vrf: Option<u32>,
    ) -> Option<&Subscriber> {
        let fitting = self.0.iter().filter_map(|s| {
            let fit = s.peer.fit(remote, own, vrf)?;
            Some((fit, s))
        });
        fitting.max_by_key(|(fit, _)| *fit).map(|(_, s)| s)
    }
}

/// Looks an interface up each time, as its index changes when it is created again.
fn interface_index(name: &str) -> io::Result<u32> {
    unsafe extern "C" {
        fn if_nametoindex(name: *const std::ffi::c_char) -> u32;
    }
    let c_name = std::ffi::CString::new(name)?;
    // SAFETY: `c_name` is a NUL-terminated string that outlives the call.
    match unsafe { if_nametoindex(c_name.as_ptr()) } {
        0 => Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no interface `{name}`"),
        )),
        index => Ok(index),
    }
}

/// `ip` with the scope that a link-local address needs.
pub(crate) fn scoped_addr(
    ip: IpAddr,
    port: u16,
    interface: Option<&str>,
) -> io::Result<SocketAddr> {
    Ok(match (ip, interface) {
        (IpAddr::V6(ip), Some(name)) if ip.is_unicast_link_local() => {
            SocketAddrV6::new(ip, port, 0, interface_index(name)?).into()
        }
        _ => SocketAddr::new(ip, port),
    })
}

struct Listener {
    socket: Arc<TcpListener>,
    subscribers: Arc<Mutex<Subscribers>>,
    task: JoinHandle<()>,
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// VRFs have ports of their own.
type Bound = (Option<String>, SocketAddr);
type Listeners = HashMap<Bound, Listener>;

fn listeners() -> &'static Mutex<Listeners> {
    static LISTENERS: OnceLock<Mutex<Listeners>> = OnceLock::new();
    LISTENERS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// A session's share of a listening socket.
pub(crate) struct Subscription {
    id: u64,
    bound: Bound,
    streams: mpsc::Receiver<TcpStream>,
}

impl Subscription {
    pub async fn register(
        vrf: Option<&str>,
        addr: SocketAddr,
        peer: Peer,
        auth: &TcpAuth,
    ) -> io::Result<Self> {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let mut listeners = listeners().lock().await;
        // A socket for all addresses gets the connections to each of them too, and the kernel
        // would refuse another one.
        let any = match addr {
            SocketAddr::V4(_) => SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), addr.port()),
            SocketAddr::V6(_) => SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), addr.port()),
        };
        let vrf = vrf.map(str::to_string);
        let any = (vrf.clone(), any);
        let bound = if listeners.contains_key(&any) {
            any
        } else {
            (vrf, addr)
        };
        if !listeners.contains_key(&bound) {
            let listener = listen(&bound, &listeners)?;
            listeners.insert(bound.clone(), listener);
        }
        let listener = &listeners[&bound];

        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let mut subscribers = listener.subscribers.lock().await;
        // Those that ended without saying so
        let gone = subscribers.0.extract_if(.., |s| s.streams.is_closed());
        for old in gone.collect::<Vec<_>>() {
            unprotect(listener, &subscribers, &old);
        }
        let result = subscribe(listener, &subscribers, &peer, auth);
        if let Err(error) = result {
            let unused = subscribers.0.is_empty();
            drop(subscribers);
            if unused {
                listeners.remove(&bound);
            }
            return Err(error);
        }
        let (tx, streams) = mpsc::channel(8);
        subscribers.0.push(Subscriber {
            id,
            peer,
            auth: auth.clone(),
            streams: tx,
        });
        Ok(Self { id, bound, streams })
    }

    pub async fn accept(&mut self) -> Option<TcpStream> {
        self.streams.recv().await
    }

    pub async fn unregister(self) {
        let mut listeners = listeners().lock().await;
        let Some(listener) = listeners.get(&self.bound) else {
            return;
        };
        let mut subscribers = listener.subscribers.lock().await;
        if let Some(at) = subscribers.0.iter().position(|s| s.id == self.id) {
            let old = subscribers.0.swap_remove(at);
            unprotect(listener, &subscribers, &old);
        }
        let unused = subscribers.0.is_empty();
        drop(subscribers);
        if unused && let Some(mut listener) = listeners.remove(&self.bound) {
            // The address is only free again when the task has let go of the socket.
            listener.task.abort();
            let _ = (&mut listener.task).await;
        }
    }
}

/// Checks that connections for `peer` can be told apart from those for others, and sets its keys.
fn subscribe(
    listener: &Listener,
    subscribers: &Subscribers,
    peer: &Peer,
    auth: &TcpAuth,
) -> io::Result<()> {
    let refuse = |why: &str| Err(io::Error::new(io::ErrorKind::AddrInUse, why));
    if subscribers.0.iter().any(|s| s.peer == *peer) {
        return refuse(
            "another session has the same neighbor; give both a different local address",
        );
    }
    let net = peer.network();
    match subscribers.0.iter().find(|s| s.peer.network() == net) {
        // The kernel knows keys by the address of the neighbor only.
        Some(other) if other.auth != *auth => {
            refuse("another session with the same neighbor address has a different password or key")
        }
        Some(_) => Ok(()),
        None => tcp_auth::protect(&*listener.socket, net, auth, false).inspect_err(|_| {
            tcp_auth::unprotect(&*listener.socket, net, auth);
        }),
    }
}

/// Takes the keys of `old` away, unless one of the others still needs them.
fn unprotect(listener: &Listener, others: &Subscribers, old: &Subscriber) {
    let net = old.peer.network();
    if !others.0.iter().any(|s| s.peer.network() == net) {
        tcp_auth::unprotect(&*listener.socket, net, &old.auth);
    }
}

fn listen(bound: &Bound, others: &Listeners) -> io::Result<Listener> {
    let (vrf, addr) = bound.clone();
    let socket = Arc::new(bind(bound, others)?);
    let subscribers = Arc::new(Mutex::new(Subscribers::default()));
    let (accepting, known) = (Arc::clone(&socket), Arc::clone(&subscribers));
    let task = tokio::spawn(async move {
        loop {
            match accepting.accept().await {
                Ok((stream, remote)) => {
                    let own = stream.local_addr().ok().map(|a| a.ip());
                    let vrf = vrf.as_deref().and_then(|name| interface_index(name).ok());
                    let known = known.lock().await;
                    if let Some(subscriber) = known.find(remote, own, vrf) {
                        let _ = subscriber.streams.try_send(stream);
                    } else {
                        debug!(%remote, "ignoring BGP connection from an unknown neighbor");
                    }
                }
                Err(error) => {
                    warn!(%addr, %error, "cannot accept BGP connections");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    });
    Ok(Listener {
        socket,
        subscribers,
        task,
    })
}

/// IPv6 sockets are for IPv6 only, so that `0.0.0.0:179` and `[::]:179` can coexist.
fn bind((vrf, addr): &Bound, others: &Listeners) -> io::Result<TcpListener> {
    let addr = *addr;
    let socket = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => {
            let socket = TcpSocket::new_v6()?;
            SockRef::from(&socket).set_only_v6(true)?;
            socket
        }
    };
    if let Some(vrf) = vrf {
        socket.bind_device(Some(vrf.as_bytes()))?;
    }
    socket.set_reuseaddr(true)?;
    // Some of our own sockets may be bound to one of the addresses that this one is for. The
    // kernel accepts that if both sides agree, and prefers the more specific one. This is only
    // for the moment, so that no other server gets our connections by accident. Other users
    // never can, but some kernels remember the agreement for processes of the same user.
    let shared: Vec<_> = if addr.ip().is_unspecified() {
        let same = |(v, a): &Bound| {
            v == vrf && a.port() == addr.port() && a.is_ipv4() == addr.is_ipv4()
        };
        others.iter().filter(|(bound, _)| same(bound)).collect()
    } else {
        Vec::new()
    };
    let share = |on: bool| -> io::Result<()> {
        for (_, other) in &shared {
            SockRef::from(&*other.socket).set_reuse_port(on)?;
        }
        Ok(())
    };
    if shared.is_empty() {
        socket.bind(addr)?;
        return socket.listen(1024);
    }
    share(true)?;
    SockRef::from(&socket).set_reuse_port(true)?;
    let listener = socket.bind(addr).and_then(|()| socket.listen(1024));
    share(false)?;
    let listener = listener?;
    SockRef::from(&listener).set_reuse_port(false)?;
    Ok(listener)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(ip: &str, interface: Option<&str>, local: Option<&str>) -> Peer {
        Peer::Address {
            ip: ip.parse().unwrap(),
            interface: interface.map(Into::into),
            local: local.map(|ip| ip.parse().unwrap()),
        }
    }

    #[test]
    fn the_most_specific_session_gets_a_connection() {
        let peers = [
            Peer::Range("10.0.0.0/8".parse().unwrap()),
            Peer::Range("10.1.0.0/16".parse().unwrap()),
            address("10.1.0.1", None, None),
            address("10.1.0.1", None, Some("192.0.2.1")),
            address("fe80::1", None, None),
            address("fe80::1", Some("lo"), None),
        ];
        let subscribers = peers.into_iter().enumerate().map(|(id, peer)| Subscriber {
            id: id as u64,
            peer,
            auth: TcpAuth::None,
            streams: mpsc::channel(1).0,
        });
        let subscribers = Subscribers(subscribers.collect());
        let find = |remote: SocketAddr, own: &str| {
            let own = Some(own.parse().unwrap());
            subscribers.find(remote, own, None).map(|s| s.id)
        };
        let v4 = |ip: &str| SocketAddr::new(ip.parse().unwrap(), 1);
        assert_eq!(find(v4("10.2.0.1"), "192.0.2.1"), Some(0));
        assert_eq!(find(v4("10.1.0.2"), "192.0.2.1"), Some(1));
        assert_eq!(find(v4("10.1.0.1"), "192.0.2.2"), Some(2));
        assert_eq!(find(v4("10.1.0.1"), "192.0.2.1"), Some(3));
        assert_eq!(find(v4("192.0.2.9"), "192.0.2.1"), None);

        let scoped = |scope| {
            let ip = "fe80::1".parse().unwrap();
            SocketAddr::V6(SocketAddrV6::new(ip, 1, 0, scope))
        };
        let lo = interface_index("lo").unwrap();
        assert_eq!(find(scoped(lo), "fe80::2"), Some(5));
        assert_eq!(find(scoped(lo + 1), "fe80::2"), Some(4));
    }

    #[tokio::test]
    async fn one_address_and_all_addresses_on_the_same_port() {
        let probe = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let addr = |ip: &str| SocketAddr::new(ip.parse().unwrap(), port);
        let register = |on, peer| Subscription::register(None, addr(on), peer, &TcpAuth::None);
        let (one, two) = (
            address("127.0.0.1", None, None),
            address("127.0.0.2", None, None),
        );
        let mut first = register("127.0.0.1", one.clone()).await.unwrap();
        let mut second = register("0.0.0.0", two.clone()).await.unwrap();
        assert!(register("0.0.0.0", two).await.is_err());

        for (from, sub) in [("127.0.0.1", &mut first), ("127.0.0.2", &mut second)] {
            let socket = TcpSocket::new_v4().unwrap();
            socket
                .bind(SocketAddr::new(from.parse().unwrap(), 0))
                .unwrap();
            // The first session listens on 127.0.0.1 only, the second one on the others too.
            let stream = socket.connect(addr(from)).await.unwrap();
            let accepted = tokio::time::timeout(Duration::from_secs(4), sub.accept());
            let accepted = accepted.await.unwrap().unwrap();
            assert_eq!(accepted.peer_addr().unwrap(), stream.local_addr().unwrap());
        }
        // Another server cannot take the port.
        let other = TcpSocket::new_v4().unwrap();
        other.set_reuseaddr(true).unwrap();
        assert!(
            other
                .bind(addr("0.0.0.0"))
                .and_then(|()| other.listen(1))
                .is_err()
        );
        first.unregister().await;
        second.unregister().await;
        assert!(std::net::TcpListener::bind(addr("0.0.0.0")).is_ok());
    }
}
