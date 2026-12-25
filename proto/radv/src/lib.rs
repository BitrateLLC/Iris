//! IPv6 router advertisements (RFC 4861), by which hosts find their router and get addresses,
//! also with routes (RFC 4191), DNS servers (RFC 8106) and NAT64 prefixes (RFC 8781).

mod packet;

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use ipnet::Ipv6Net;
use iris_core::{ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext};
use iris_rib::ChannelConfig;
use iris_types::{
    AdvertisedPrefix, AdvertisementConfig, InterfaceInfo, NetAddr, ProtoClass, VIRTUAL_LINK_V4,
    VIRTUAL_LINK_V6, interface_matches, virtual_link_name,
};
use socket2::{Domain, Protocol as IpProtocol, Socket, Type};
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior, sleep_until};
use tracing::{debug, info, warn};

const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
const ALL_ROUTERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
/// Interface changes are reported as they happen; this is only in case that fails.
const INTERFACE_POLL: Duration = Duration::from_secs(10);
/// An address cannot be used while the kernel checks that no other host has it.
const RETRY: Duration = Duration::from_secs(1);

/// Constants of RFC 4861, 10
const INITIAL_INTERVAL: Duration = Duration::from_secs(16);
const INITIAL_COUNT: u8 = 3;
const MIN_DELAY: Duration = Duration::from_secs(3);
const MAX_ANSWER_DELAY_MS: u32 = 500;
/// How long hosts keep the addresses of a prefix at least when it is gone (RFC 4862, 5.5.3).
const GONE_VALID: u32 = 2 * 3600;

#[derive(Debug, Clone)]
pub struct RadvConfig {
    pub name: String,
    pub table: String,
    /// The first one that matches an interface counts.
    pub interfaces: Vec<AdvertisementConfig>,
}

pub struct RadvProtocol {
    cfg: RadvConfig,
}

impl RadvProtocol {
    pub fn new(cfg: RadvConfig) -> Self {
        Self { cfg }
    }
}

/// An interface that has what is needed
#[derive(Debug, Clone, PartialEq)]
struct Usable {
    index: u32,
    source: Ipv6Addr,
    mac: Option<[u8; 6]>,
    /// Networks of the interface
    prefixes: Vec<Ipv6Net>,
    /// Position of its options in the configuration
    options: usize,
}

struct Link {
    usable: Usable,
    socket: Arc<AsyncFd<Socket>>,
    reader: JoinHandle<()>,
    next: Instant,
    last: Option<Instant>,
    /// How many more follow quickly, so that hosts do not miss the news
    quick: u8,
    /// Networks that the interface had before, and until when to tell hosts to give them up
    gone: HashMap<Ipv6Net, Instant>,
}

impl Drop for Link {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

fn networks(iface: &InterfaceInfo) -> Vec<Ipv6Net> {
    let mut out: Vec<Ipv6Net> = Vec::new();
    for addr in &iface.addrs {
        // Hosts only make up addresses in a /64.
        if let NetAddr::V6(net) = addr
            && net.prefix_len() == 64
            && !net.addr().is_unicast_link_local()
            && !out.contains(&net.trunc())
        {
            out.push(net.trunc());
        }
    }
    out.sort();
    out
}

fn link_local(iface: &InterfaceInfo) -> Option<Ipv6Addr> {
    iface.addrs.iter().find_map(|addr| match addr {
        NetAddr::V6(net) if net.addr().is_unicast_link_local() => Some(net.addr()),
        _ => None,
    })
}

/// The interfaces to send on, by name
fn usable(cfg: &RadvConfig, interfaces: &[InterfaceInfo]) -> HashMap<String, Usable> {
    let mut out = HashMap::new();
    let is_ready = |i: &InterfaceInfo| i.up && i.carrier && !i.loopback;
    for iface in interfaces.iter().filter(|i| is_ready(i)) {
        if [VIRTUAL_LINK_V4, VIRTUAL_LINK_V6]
            .iter()
            .any(|p| iface.name.starts_with(p))
        {
            continue;
        }
        let matching = |o: &AdvertisementConfig| interface_matches(&o.interface, &iface.name);
        let Some(options) = cfg.interfaces.iter().position(matching) else {
            continue;
        };
        // The virtual router has a link-layer and a link-local address of its own (RFC 9568, 8.2),
        // on an interface that only exists while this router is Active.
        let sender = match cfg.interfaces[options].vrrp {
            Some(vrid) => {
                let name = virtual_link_name(iface.index, vrid, true);
                interfaces.iter().find(|i| i.name == name && is_ready(i))
            }
            None => Some(iface),
        };
        let Some(sender) = sender else {
            continue;
        };
        if let Some(source) = link_local(sender) {
            let usable = Usable {
                index: sender.index,
                source,
                mac: sender.mac,
                prefixes: networks(iface),
                options,
            };
            out.insert(sender.name.clone(), usable);
        }
    }
    out
}

/// A number from `min` to `max`
fn random(min: u32, max: u32) -> u32 {
    let mut bytes = [0; 4];
    // Without random numbers, the interval is just always the same.
    let _ = getrandom::fill(&mut bytes);
    min + u32::from_ne_bytes(bytes) % (max.saturating_sub(min) + 1)
}

fn open(usable: &Usable, name: &str) -> io::Result<AsyncFd<Socket>> {
    let socket = Socket::new(Domain::IPV6, Type::RAW, Some(IpProtocol::ICMPV6))?;
    socket.set_nonblocking(true)?;
    socket.bind_device(Some(name.as_bytes()))?;
    socket.bind(&SocketAddrV6::new(usable.source, 0, 0, usable.index).into())?;
    socket.set_recv_hoplimit_v6(true)?;
    socket.join_multicast_v6(&ALL_ROUTERS, usable.index)?;
    socket.set_multicast_if_v6(usable.index)?;
    socket.set_multicast_loop_v6(false)?;
    socket.set_multicast_hops_v6(255)?;
    #[allow(deprecated)] // Its replacement needs a recent version of tokio.
    AsyncFd::new(socket)
}

/// Reports the solicitations of hosts by the name of the interface.
async fn read(socket: Arc<AsyncFd<Socket>>, name: String, out: mpsc::Sender<String>) {
    loop {
        let Ok(mut guard) = socket.readable().await else {
            return;
        };
        match guard.try_io(|fd| iris_sys::receive_v6(fd.get_ref())) {
            Ok(Ok(p)) => {
                if packet::is_solicitation(p.source.ip(), p.hop_limit, &p.data) {
                    // If the queue is full, an answer is on its way already.
                    let _ = out.try_send(name.clone());
                }
            }
            Ok(Err(error)) => {
                debug!(interface = %name, %error, "failed to receive");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(_) => {}
        }
    }
}

impl RadvProtocol {
    fn send(&self, name: &str, link: &mut Link, is_last: bool) {
        let cfg = &self.cfg.interfaces[link.usable.options];
        let now = Instant::now();
        link.gone.retain(|_, until| *until > now);
        let mut prefixes = cfg.prefixes.clone();
        if cfg.own_prefixes {
            for own in &link.usable.prefixes {
                if !prefixes.iter().any(|p| p.prefix == *own) {
                    prefixes.push(AdvertisedPrefix {
                        valid: cfg.valid,
                        preferred: cfg.preferred,
                        ..AdvertisedPrefix::new(*own)
                    });
                }
            }
            for gone in link.gone.keys() {
                if !prefixes.iter().any(|p| p.prefix == *gone) {
                    prefixes.push(AdvertisedPrefix {
                        valid: GONE_VALID,
                        preferred: 0,
                        ..AdvertisedPrefix::new(*gone)
                    });
                }
            }
        }
        let to = SocketAddrV6::new(ALL_NODES, 0, 0, link.usable.index).into();
        for message in packet::advertisement(cfg, &prefixes, link.usable.mac, is_last) {
            if let Err(error) = link.socket.get_ref().send_to(&message, &to) {
                warn!(protocol = %self.cfg.name, interface = %name, %error, "failed to send a router advertisement");
            }
        }
        let max = u32::from(cfg.max_interval);
        let mut wait = Duration::from_secs(random(cfg.min_interval.into(), max).into());
        if link.quick > 0 {
            link.quick -= 1;
            wait = wait.min(INITIAL_INTERVAL);
        }
        link.last = Some(now);
        link.next = now + wait;
    }

    /// Starts and stops sending as interfaces come and go. Returns whether to try again soon.
    fn check(
        &self,
        links: &mut HashMap<String, Link>,
        interfaces: &[InterfaceInfo],
        solicited: &mpsc::Sender<String>,
        failed: &mut HashSet<String>,
    ) -> bool {
        let mut usable = usable(&self.cfg, interfaces);
        links.retain(|name, link| {
            let stays = usable.get(name).is_some_and(|new| {
                (new.index, new.source, new.options)
                    == (link.usable.index, link.usable.source, link.usable.options)
            });
            if !stays {
                info!(protocol = %self.cfg.name, interface = %name, "no more router advertisements");
            }
            stays
        });
        failed.retain(|name| usable.contains_key(name));
        for (name, new) in usable.drain() {
            if let Some(link) = links.get_mut(&name) {
                if link.usable == new {
                    continue;
                }
                let cfg = &self.cfg.interfaces[new.options];
                let until = Instant::now() + Duration::from_secs(cfg.max_interval.into()) * 3;
                for old in &link.usable.prefixes {
                    if !new.prefixes.contains(old) {
                        link.gone.insert(*old, until);
                    }
                }
                link.gone.retain(|gone, _| !new.prefixes.contains(gone));
                link.usable = new;
                link.quick = INITIAL_COUNT;
                link.next = earliest(link);
                continue;
            }
            let socket = match open(&new, &name) {
                Ok(socket) => Arc::new(socket),
                Err(error) => {
                    // The first time it is most likely the kernel's check of the address.
                    if !failed.insert(name.clone()) {
                        debug!(protocol = %self.cfg.name, interface = %name, %error, "cannot send router advertisements yet");
                    }
                    continue;
                }
            };
            info!(protocol = %self.cfg.name, interface = %name, source = %new.source, "sending router advertisements");
            failed.remove(&name);
            let reader = read(Arc::clone(&socket), name.clone(), solicited.clone());
            let link = Link {
                usable: new,
                socket,
                reader: tokio::spawn(reader),
                next: Instant::now(),
                last: None,
                quick: INITIAL_COUNT,
                gone: HashMap::new(),
            };
            links.insert(name, link);
        }
        !failed.is_empty()
    }

    fn status(&self, links: &HashMap<String, Link>, since: SystemTime) -> ProtoStatus {
        let mut names: Vec<_> = links.keys().map(String::as_str).collect();
        names.sort_unstable();
        let (state, info) = if names.is_empty() {
            (ProtoState::Start, "no usable interface".to_string())
        } else {
            (
                ProtoState::Up,
                format!("advertising on {}", names.join(", ")),
            )
        };
        ProtoStatus {
            name: self.cfg.name.clone(),
            class: ProtoClass::Radv,
            table: self.cfg.table.clone(),
            state,
            info,
            since,
        }
    }
}

/// When the next advertisement to all hosts may follow
fn earliest(link: &Link) -> Instant {
    let now = Instant::now();
    link.last.map_or(now, |last| now.max(last + MIN_DELAY))
}

#[async_trait]
impl Protocol for RadvProtocol {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Radv
    }

    fn table_name(&self) -> &str {
        &self.cfg.table
    }

    fn channel_config(&self) -> ChannelConfig {
        ChannelConfig {
            export_enabled: false,
            ..ChannelConfig::new(self.cfg.name.clone())
        }
    }

    async fn run(
        self: Box<Self>,
        ctx: ProtocolContext,
        mut cmd_rx: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        let started = SystemTime::now();
        let mut events = ctx.kernel.subscribe_interface_events();
        let mut poll = tokio::time::interval(INTERFACE_POLL);
        poll.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut retry = None;
        let (solicited_tx, mut solicited) = mpsc::channel(64);
        let mut links: HashMap<String, Link> = HashMap::new();
        let mut failed = HashSet::new();

        loop {
            let next = links.values().map(|l| l.next).min();
            let mut check = false;
            tokio::select! {
                () = ctx.cancel.cancelled() => break,
                event = async {
                    match &mut events {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    match (event, &mut events) {
                        // One look at the interfaces covers everything that happened so far.
                        (Some(()), Some(rx)) => while rx.try_recv().is_ok() {},
                        _ => events = None,
                    }
                    check = true;
                }
                _ = poll.tick() => check = true,
                () = sleep_until(retry.unwrap_or_else(Instant::now)), if retry.is_some() => {
                    check = true;
                }
                Some(name) = solicited.recv() => {
                    if let Some(link) = links.get_mut(&name) {
                        // All hosts get the answer, as RFC 4861, 6.2.6 allows.
                        let delay = Duration::from_millis(random(0, MAX_ANSWER_DELAY_MS).into());
                        link.next = link.next.min(earliest(link) + delay);
                    }
                }
                () = sleep_until(next.unwrap_or_else(Instant::now)), if next.is_some() => {
                    let now = Instant::now();
                    for (name, link) in links.iter_mut().filter(|(_, l)| l.next <= now) {
                        self.send(name, link, false);
                    }
                }
                cmd = cmd_rx.recv() => match cmd {
                    Some(ProtoCmd::GetStatus(reply)) => {
                        let _ = reply.send(self.status(&links, started));
                    }
                    Some(ProtoCmd::Reload(reply)) => {
                        let _ = reply.send(Ok(()));
                    }
                    Some(ProtoCmd::Shutdown) | None => break,
                },
            }
            if check {
                retry = None;
                match ctx.kernel.list_interfaces().await {
                    Ok(interfaces) => {
                        if self.check(&mut links, &interfaces, &solicited_tx, &mut failed) {
                            retry = Some(Instant::now() + RETRY);
                        }
                    }
                    Err(error) => {
                        warn!(protocol = %self.cfg.name, %error, "cannot list the interfaces");
                    }
                }
            }
        }

        for (name, link) in &mut links {
            // Another router takes over the virtual one, with the same address.
            if self.cfg.interfaces[link.usable.options].vrrp.is_none() {
                self.send(name, link, true);
            }
        }
        let _ = ctx.channel.detach().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn interface(index: u32, name: &str, addrs: &[&str]) -> InterfaceInfo {
        InterfaceInfo {
            index,
            name: name.into(),
            up: true,
            carrier: true,
            addrs: addrs.iter().map(|a| a.parse().unwrap()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn finds_the_interfaces_to_send_on() {
        let mut lan = AdvertisementConfig::new("lan*".into());
        let mut virt = AdvertisementConfig::new("dmz".into());
        lan.max_interval = 30;
        virt.vrrp = Some(51);
        let cfg = RadvConfig {
            name: "r".into(),
            table: "master6".into(),
            interfaces: vec![lan, virt],
        };
        let mut interfaces = vec![
            interface(
                1,
                "lan1",
                &["fe80::1/64", "2001:db8:1::1/64", "2001:db8:1::2/64"],
            ),
            interface(2, "lan2", &["2001:db8:2::1/64"]),
            interface(3, "wan", &["fe80::3/64"]),
            interface(
                4,
                "dmz",
                &["fe80::4/64", "2001:db8:4::1/64", "2001:db8:5::1/128"],
            ),
        ];
        let found = usable(&cfg, &interfaces);
        assert_eq!(found.keys().collect::<Vec<_>>(), ["lan1"]);
        assert_eq!(found["lan1"].prefixes, ["2001:db8:1::/64".parse().unwrap()]);

        // Once this router is Active, it speaks for the virtual one.
        interfaces.push(interface(5, "iris6-4-51", &["fe80::200:5eff:fe00:233/64"]));
        let found = usable(&cfg, &interfaces);
        assert_eq!(found.len(), 2);
        let virt = &found["iris6-4-51"];
        assert_eq!((virt.index, virt.options), (5, 1));
        assert_eq!(virt.prefixes, ["2001:db8:4::/64".parse().unwrap()]);
    }
}
