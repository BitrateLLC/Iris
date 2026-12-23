//! Virtual Router Redundancy Protocol (VRRP) version 3 for IPv4 and IPv6 (RFC 9568), and version 2
//! for IPv4 (RFC 3768) without authentication.
//!
//! While this router is Active, the virtual addresses are on a macvlan interface with the virtual
//! MAC address, which is removed again in any other state.

pub mod fsm;
mod net;
pub mod packet;

use std::future::pending;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use ipnet::{Ipv4Net, Ipv6Net};
use iris_core::{ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext};
use iris_rib::ChannelConfig;
use iris_sys::VirtualLink;
use iris_types::{InterfaceInfo, NetAddr, ProtoClass, VIRTUAL_LINK_V4, VIRTUAL_LINK_V6};
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep_until};
use tracing::{debug, error, info, warn};

use crate::fsm::{Fsm, OWNER, State, Step};
use crate::net::Sockets;
use crate::packet::Advertisement;

/// Interface changes are reported as they happen; this is only in case that fails.
const INTERFACE_POLL: Duration = Duration::from_secs(10);
const RETRY_DELAY: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct VrrpConfig {
    pub name: String,
    pub table: String,
    pub interface: String,
    pub vrid: u8,
    /// At least one, all of one family.
    pub addresses: Vec<IpAddr>,
    /// 1 to 254, or 255 to always take over.
    pub priority: u8,
    /// Advertisement interval in centiseconds.
    pub interval: u16,
    pub preempt: bool,
    pub version: u8,
}

pub struct VrrpProtocol {
    cfg: VrrpConfig,
}

impl VrrpProtocol {
    pub fn new(mut cfg: VrrpConfig) -> Self {
        // RFC 9568 §5.2.9: the first IPv6 address is a link-local one.
        if cfg.addresses[0].is_ipv6() {
            if !cfg.addresses.iter().any(is_link_local) {
                let addr = packet::virtual_link_local(cfg.vrid);
                cfg.addresses.push(addr.into());
            }
            cfg.addresses.sort_by_key(|a| !is_link_local(a));
        }
        Self { cfg }
    }
}

fn is_link_local(addr: &IpAddr) -> bool {
    matches!(addr, IpAddr::V6(ip) if ip.is_unicast_link_local())
}

/// The Initialize state.
struct Waiting {
    reason: String,
    /// Not to repeat over and over what has just failed.
    until: Instant,
}

impl Waiting {
    /// The interface has to change first.
    fn for_interface(reason: String) -> Self {
        Self {
            reason,
            until: Instant::now(),
        }
    }

    fn after_failure(error: impl std::fmt::Display) -> Self {
        Self {
            reason: error.to_string(),
            until: Instant::now() + RETRY_DELAY,
        }
    }
}

/// The virtual router while its interface is usable, that is, in any state but Initialize.
struct Router {
    ifindex: u32,
    /// Primary address of the interface, which advertisements are sent from.
    source: IpAddr,
    sockets: Sockets,
    fsm: Fsm,
    since: SystemTime,
    deadline: Instant,
    /// Interface with the virtual addresses while Active.
    link: VirtualLink,
    /// The Active Router and its priority while this is a Backup Router.
    active: Option<(IpAddr, u8)>,
    /// Whether the checksums of the other routers include the IPv4 pseudo-header, once known.
    pseudo_header: Option<bool>,
    /// The last sender with a different configuration and what differs, so as to log it once.
    mismatch: Option<(IpAddr, &'static str)>,
    sent: u64,
    received: u64,
}

impl VrrpProtocol {
    /// What the interface offers right now, or why it cannot be used.
    fn usable(&self, interfaces: &[InterfaceInfo]) -> Result<(u32, IpAddr), String> {
        let ifname = &self.cfg.interface;
        let iface = interfaces
            .iter()
            .find(|i| i.name == *ifname)
            .ok_or_else(|| format!("no interface {ifname}"))?;
        if !iface.up || !iface.carrier {
            return Err(format!("{ifname} is down"));
        }
        let addrs = || {
            iface.addrs.iter().map(|net| match net {
                NetAddr::V4(n) => IpAddr::V4(n.addr()),
                NetAddr::V6(n) => IpAddr::V6(n.addr()),
            })
        };
        if let Some(addr) = addrs().find(|a| self.cfg.addresses.contains(a)) {
            return Err(format!("{addr} must not be set on {ifname} itself"));
        }
        let ipv6 = self.is_ipv6();
        let source = addrs()
            .find(|a| if ipv6 { is_link_local(a) } else { a.is_ipv4() })
            .ok_or_else(|| {
                let kind = if ipv6 { "IPv6 link-local" } else { "IPv4" };
                format!("{ifname} has no {kind} address")
            })?;
        Ok((iface.index, source))
    }

    fn is_ipv6(&self) -> bool {
        self.cfg.addresses[0].is_ipv6()
    }

    fn virtual_link(&self, ifindex: u32) -> VirtualLink {
        let prefix = if self.is_ipv6() {
            VIRTUAL_LINK_V6
        } else {
            VIRTUAL_LINK_V4
        };
        VirtualLink {
            name: format!("{prefix}{ifindex:x}-{}", self.cfg.vrid),
            parent: self.cfg.interface.clone(),
            parent_index: ifindex,
            mac: packet::virtual_mac(self.cfg.vrid, self.is_ipv6()),
            addrs: self
                .cfg
                .addresses
                .iter()
                .map(|addr| match addr {
                    // Host prefixes, so that the kernel keeps using the real interface to reach
                    // the LAN. Link-local addresses need the prefix to be reachable at all.
                    IpAddr::V4(ip) => NetAddr::V4(Ipv4Net::from(*ip)),
                    IpAddr::V6(ip) if is_link_local(addr) => {
                        NetAddr::V6(Ipv6Net::new_assert(*ip, 64))
                    }
                    IpAddr::V6(ip) => NetAddr::V6(Ipv6Net::from(*ip)),
                })
                .collect(),
        }
    }

    /// The Startup event (RFC 9568 §6.4.1).
    async fn start(
        &self,
        ctx: &ProtocolContext,
        ifindex: u32,
        source: IpAddr,
    ) -> anyhow::Result<Router> {
        let cfg = &self.cfg;
        let link = self.virtual_link(ifindex);
        // May be left over if the daemon was killed.
        ctx.kernel.delete_virtual_link(&link.name).await?;
        let sockets = Sockets::open(&cfg.interface, ifindex, self.is_ipv6())?;
        let (fsm, step) = Fsm::start(cfg.version, cfg.priority, cfg.preempt, cfg.interval);
        let mut router = Router {
            ifindex,
            source,
            sockets,
            fsm,
            since: SystemTime::now(),
            deadline: Instant::now(),
            link,
            active: None,
            pseudo_header: None,
            mismatch: None,
            sent: 0,
            received: 0,
        };
        self.apply(ctx, &mut router, step).await?;
        Ok(router)
    }

    async fn apply(
        &self,
        ctx: &ProtocolContext,
        router: &mut Router,
        step: Step,
    ) -> anyhow::Result<()> {
        if let Some(state) = step.enter {
            info!(protocol = %self.cfg.name, vrid = self.cfg.vrid, interface = %self.cfg.interface, ?state, "VRRP state changed");
            router.since = SystemTime::now();
        }
        match step.enter {
            Some(State::Active) => {
                router.active = None;
                ctx.kernel.create_virtual_link(&router.link).await?;
            }
            Some(State::Backup) => ctx.kernel.delete_virtual_link(&router.link.name).await?,
            None => {}
        }
        if step.advertise {
            self.advertise(router, self.cfg.priority);
        }
        if step.enter == Some(State::Active) {
            self.announce(router);
        }
        if let Some(timer) = step.timer {
            router.deadline = Instant::now() + timer;
        }
        Ok(())
    }

    fn advertise(&self, router: &mut Router, priority: u8) {
        let advertisement = Advertisement {
            version: self.cfg.version,
            vrid: self.cfg.vrid,
            priority,
            interval: self.cfg.interval,
            addresses: self.cfg.addresses.clone(),
        }
        .encode(router.source, router.pseudo_header.unwrap_or(false));
        let frame = packet::advertisement_frame(router.source, router.link.mac, &advertisement);
        match router.sockets.send(&frame) {
            Ok(()) => router.sent += 1,
            Err(e) => {
                warn!(protocol = %self.cfg.name, error = %e, "failed to send a VRRP advertisement");
            }
        }
    }

    /// Redirects the hosts and switches on the LAN to this router.
    fn announce(&self, router: &Router) {
        for addr in &self.cfg.addresses {
            let frame = packet::announcement_frame(*addr, router.link.mac);
            if let Err(e) = router.sockets.send(&frame) {
                warn!(protocol = %self.cfg.name, %addr, error = %e, "failed to announce a virtual address");
            }
        }
    }

    fn receive(&self, router: &mut Router, source: IpAddr, data: &[u8]) -> Step {
        let cfg = &self.cfg;
        let (adv, pseudo_header) = match Advertisement::decode(source, data) {
            Ok(decoded) => decoded,
            Err(error) => {
                debug!(protocol = %cfg.name, %source, %error, "ignoring an invalid VRRP packet");
                return Step::default();
            }
        };
        // The own source only comes back if the network reflects packets.
        if adv.vrid != cfg.vrid || source == router.source {
            return Step::default();
        }
        router.received += 1;
        let mismatch = if adv.version != cfg.version {
            Some("version")
        } else if cfg.priority == OWNER && adv.priority == OWNER {
            Some("both have priority 255")
        } else if adv.interval != cfg.interval {
            Some("interval")
        } else if adv.addresses.len() != cfg.addresses.len()
            || adv.addresses.iter().any(|a| !cfg.addresses.contains(a))
        {
            Some("addresses")
        } else {
            None
        };
        match mismatch.map(|what| (source, what)) {
            new @ Some((_, what)) if new != router.mismatch => {
                warn!(protocol = %cfg.name, %source, what, "another VRRP router is configured differently");
                router.mismatch = new;
            }
            _ => {}
        }
        // RFC 3768 §7.1 also demands the same interval.
        if adv.version != cfg.version || (cfg.version == 2 && adv.interval != cfg.interval) {
            return Step::default();
        }
        // Only one side has to adapt, and not every router can.
        if source.is_ipv4()
            && cfg.version == 3
            && router.pseudo_header.replace(pseudo_header).is_none()
            && pseudo_header
        {
            info!(protocol = %cfg.name, %source, "using checksums with an IPv4 pseudo-header like another VRRP router");
        }
        let step = router.fsm.receive(&adv, source > router.source);
        if router.fsm.state() == State::Backup && step.timer.is_some() && adv.priority > 0 {
            router.active = Some((source, adv.priority));
        }
        step
    }

    /// Starts or stops the virtual router as its interface comes and goes.
    async fn check_interface(
        &self,
        ctx: &ProtocolContext,
        current: Option<Router>,
        interfaces: &[InterfaceInfo],
    ) -> Result<Router, Waiting> {
        let (ifindex, source) = match self.usable(interfaces) {
            Ok(usable) => usable,
            Err(problem) => {
                self.stop(ctx, current).await;
                return Err(Waiting::for_interface(problem));
            }
        };
        match current {
            Some(mut router) if router.ifindex == ifindex => {
                router.source = source;
                let link = &router.link;
                let intact = interfaces.iter().any(|i| {
                    i.name == link.name && i.up && link.addrs.iter().all(|a| i.addrs.contains(a))
                });
                if router.fsm.state() == State::Active && !intact {
                    warn!(protocol = %self.cfg.name, link = %link.name, "the virtual interface was changed; creating it again");
                    if let Err(e) = ctx.kernel.create_virtual_link(link).await {
                        self.stop(ctx, Some(router)).await;
                        return Err(Waiting::after_failure(e));
                    }
                    self.announce(&router);
                }
                Ok(router)
            }
            other => {
                self.stop(ctx, other).await;
                self.start(ctx, ifindex, source)
                    .await
                    .map_err(Waiting::after_failure)
            }
        }
    }

    /// The Shutdown event: hands over to a Backup Router.
    async fn stop(&self, ctx: &ProtocolContext, router: Option<Router>) {
        let Some(mut router) = router else {
            return;
        };
        if router.fsm.state() == State::Active {
            // First remove the addresses: from the last advertisement on, others can have them.
            if let Err(error) = ctx.kernel.delete_virtual_link(&router.link.name).await {
                error!(protocol = %self.cfg.name, %error, link = %router.link.name, "failed to remove the virtual interface");
            }
            self.advertise(&mut router, 0);
        }
    }

    fn status(&self, router: &Result<Router, Waiting>, started: SystemTime) -> ProtoStatus {
        let cfg = &self.cfg;
        let (state, since, details) = match router {
            Err(w) => (
                ProtoState::Start,
                started,
                format!("Initialize: {}", w.reason),
            ),
            Ok(r) => {
                let role = match (r.fsm.state(), r.active) {
                    (State::Active, _) => "Active".to_string(),
                    (_, Some((addr, priority))) => {
                        format!("Backup of {addr} (priority {priority})")
                    }
                    (_, None) => "Backup".to_string(),
                };
                let counts = format!("{role} (rx:{}, tx:{})", r.received, r.sent);
                (ProtoState::Up, r.since, counts)
            }
        };
        ProtoStatus {
            name: cfg.name.clone(),
            class: ProtoClass::Vrrp,
            table: cfg.table.clone(),
            state,
            info: format!(
                "{} vrid {} priority {}, {details}",
                cfg.interface, cfg.vrid, cfg.priority
            ),
            since,
        }
    }
}

#[async_trait]
impl Protocol for VrrpProtocol {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Vrrp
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
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut router: Result<Router, _> = Err(Waiting::for_interface("starting".to_string()));
        // A task of its own, because a busy system can take longer to answer than other routers wait
        // for an advertisement. It also has to go on while this one waits for the kernel: it may
        // hold a lock that is needed for that.
        let mut query = None;
        let mut check = false;
        // Whether this router has changed its own interface since the query began.
        let mut outdated = false;

        loop {
            if check && query.is_none() {
                check = false;
                outdated = false;
                if !matches!(&router, Err(w) if Instant::now() < w.until) {
                    let kernel = Arc::clone(&ctx.kernel);
                    query = Some(tokio::spawn(async move { kernel.list_interfaces().await }));
                }
            }
            let mut interfaces = None;
            let mut step = None;
            tokio::select! {
                () = ctx.cancel.cancelled() => break,
                event = async {
                    match &mut events {
                        Some(rx) => rx.recv().await,
                        None => pending().await,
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
                result = async {
                    match &mut query {
                        Some(query) => query.await,
                        None => pending().await,
                    }
                } => {
                    query = None;
                    if outdated {
                        check = true;
                    } else {
                        interfaces = Some(result?);
                    }
                }
                packet = async {
                    match &router {
                        Ok(r) => r.sockets.recv().await,
                        Err(_) => pending().await,
                    }
                } => match (packet, &mut router) {
                    (Ok((source, data)), Ok(r)) => step = Some(self.receive(r, source, &data)),
                    (Err(error), _) => {
                        // Such as when the interface goes down, which is dealt with separately.
                        debug!(protocol = %self.cfg.name, %error, "failed to receive");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    _ => {}
                },
                () = async {
                    match &router {
                        Ok(r) => sleep_until(r.deadline).await,
                        Err(_) => pending().await,
                    }
                } => step = router.as_mut().ok().map(|r| r.fsm.timeout()),
                cmd = cmd_rx.recv() => match cmd {
                    Some(ProtoCmd::GetStatus(reply)) => {
                        let _ = reply.send(self.status(&router, started));
                    }
                    Some(ProtoCmd::Reload(reply)) => {
                        let _ = reply.send(Ok(()));
                    }
                    Some(ProtoCmd::Shutdown) | None => break,
                },
            }

            if let (Some(step), Ok(r)) = (step, &mut router) {
                outdated |= step.enter.is_some();
                if let Err(error) = self.apply(&ctx, r, step).await {
                    error!(protocol = %self.cfg.name, %error, "VRRP failed; trying again");
                    let failed = std::mem::replace(&mut router, Err(Waiting::after_failure(error)));
                    self.stop(&ctx, failed.ok()).await;
                }
            }
            if let Some(result) = interfaces {
                let (current, before) = match router {
                    Ok(r) => (Some(r), String::new()),
                    Err(w) => (None, w.reason),
                };
                router = match (result, current) {
                    (Ok(interfaces), current) => {
                        self.check_interface(&ctx, current, &interfaces).await
                    }
                    // Not a reason to give up a running router.
                    (Err(_), Some(router)) => Ok(router),
                    (Err(e), None) => Err(Waiting::after_failure(e)),
                };
                if let Err(Waiting { reason, .. }) = &router
                    && *reason != before
                {
                    warn!(protocol = %self.cfg.name, %reason, "VRRP is not running");
                }
            }
        }

        self.stop(&ctx, router.ok()).await;
        let _ = ctx.channel.detach().await;
        Ok(())
    }
}
