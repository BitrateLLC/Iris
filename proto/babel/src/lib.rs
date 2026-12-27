//! RFC 8966 Babel loop-free distance-vector routing protocol.
//!
//! Implements Hello/IHU neighbor liveness, Babel feasibility distance tracking (seqno + metric
//! loop avoidance), Updates with split-horizon, Route/Seqno requests, and RIB synchronization.

mod delay;
pub mod packet;
mod router;
mod transport;
mod yang;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use iris_auth::BabelAuth;
use iris_core::{ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext};
use iris_filter::RouteFilter;
use iris_rib::{ChannelConfig, ChannelHandle, RouteEvent};
use iris_types::{AddrFamily, DelayCost, NetAddr, ProtoClass};
use tokio::sync::mpsc;
use tokio::time::MissedTickBehavior;
use tracing::info;

use crate::delay::Delay;
use crate::packet::BABEL_INFINITY;
use crate::router::Router;
use crate::transport::Transport;

/// How fast the smoothed metric of a route follows the metric
const METRIC_HALF_LIFE: Duration = Duration::from_secs(4);

#[derive(Debug, Clone)]
pub struct BabelPeerConfig {
    pub endpoint: SocketAddr,
    pub gateway: IpAddr,
    pub interface: Option<String>,
    pub rxcost: u16,
    pub delay_cost: Option<DelayCost>,
}

/// Where to look for neighbors
#[derive(Debug, Clone)]
pub struct BabelInterfaceConfig {
    /// A name, in which `*` stands for anything
    pub pattern: String,
    pub rxcost: u16,
    pub delay_cost: Option<DelayCost>,
}

/// The routes of one address family
#[derive(Clone)]
pub struct BabelChannel {
    pub table: String,
    pub family: AddrFamily,
    pub preference: u16,
    pub in_filter: Arc<dyn RouteFilter>,
    pub out_filter: Arc<dyn RouteFilter>,
}

#[derive(Clone)]
pub struct BabelConfig {
    pub name: String,
    pub bind_addr: SocketAddr,
    pub hello_interval_secs: u16,
    pub update_interval_secs: u16,
    pub channel: BabelChannel,
    /// For the other address family
    pub second: Option<BabelChannel>,
    pub peers: Vec<BabelPeerConfig>,
    pub interfaces: Vec<BabelInterfaceConfig>,
    pub auth: BabelAuth,
}

impl BabelConfig {
    fn hello_interval(&self) -> Duration {
        Duration::from_secs(self.hello_interval_secs.max(1).into())
    }

    fn update_interval(&self) -> Duration {
        Duration::from_secs(self.update_interval_secs.max(2).into())
    }

    fn channel(&self, family: AddrFamily) -> Option<&BabelChannel> {
        let mut channels = std::iter::once(&self.channel).chain(&self.second);
        channels.find(|c| c.family == family)
    }
}

fn channel_config(cfg: &BabelConfig, channel: &BabelChannel, suffix: &str) -> ChannelConfig {
    ChannelConfig {
        in_filter: Arc::clone(&channel.in_filter),
        out_filter: Arc::clone(&channel.out_filter),
        export_enabled: true,
        source_specific: true,
        tunnels: false,
        ..ChannelConfig::new(format!("{}{suffix}", cfg.name))
    }
}

#[derive(Debug, Clone)]
struct LearnedBabelRoute {
    prefix: NetAddr,
    router_id: u64,
    seqno: u16,
    /// Metric advertised by the peer (before adding local link cost).
    adv_metric: u16,
    /// Total path metric (`adv_metric + link_cost`).
    metric: u16,
    /// When `metric` last changed, and what `smoothed` was then
    before: Option<(Instant, f32)>,
    nexthop: IpAddr,
    interface: Option<String>,
    peer_endpoint: SocketAddr,
    expires_at: Instant,
}

impl LearnedBabelRoute {
    fn set_metric(&mut self, metric: u16) {
        if metric != self.metric {
            self.before = Some((Instant::now(), self.smoothed()));
            self.metric = metric;
        }
    }

    /// Follows `metric`, slowly.
    fn smoothed(&self) -> f32 {
        let metric = f32::from(self.metric);
        self.before.map_or(metric, |(at, old)| {
            let passed = at.elapsed().as_secs_f32() / METRIC_HALF_LIFE.as_secs_f32();
            metric + (old - metric) * 0.5_f32.powf(passed)
        })
    }
}

#[derive(Debug, Clone)]
struct NeighborLinkState {
    base_rxcost: u16,
    /// Sliding 16-bit bitmask of recently received Hello packets (bit 0 = latest).
    hello_history: u16,
    last_hello_seqno: Option<u16>,
    last_hello_at: Option<Instant>,
    /// BABEL-5: Peer's own advertised Hello interval (used for silence decay instead of local interval).
    peer_hello_interval: Option<Duration>,
    /// Peer-reported `rxcost` for our packets (our `txcost`), from incoming IHU TLVs.
    txcost: u16,
    /// BABEL-4: Timestamp & hold expiry for incoming IHU so unidirectional links expire to INFINITY.
    ihu_expires_at: Option<Instant>,
    delay: Delay,
}

impl NeighborLinkState {
    fn new(base_rxcost: u16, delay_cost: Option<DelayCost>) -> Self {
        Self {
            base_rxcost: base_rxcost.max(1),
            // BABEL-4: Link starts unreachable until Hello + IHU prove bidirectional reachability
            hello_history: 0,
            last_hello_seqno: None,
            last_hello_at: None,
            peer_hello_interval: None,
            txcost: BABEL_INFINITY,
            ihu_expires_at: None,
            delay: Delay::new(delay_cost),
        }
    }

    fn on_hello(&mut self, seqno: u16, interval_cs: u16) {
        self.last_hello_at = Some(Instant::now());
        if interval_cs > 0 {
            self.peer_hello_interval = Some(Duration::from_millis(u64::from(interval_cs) * 10));
        }
        match self.last_hello_seqno.map(|last| seqno.wrapping_sub(last)) {
            Some(0) => return,
            Some(ahead @ 1..=15) => self.hello_history = (self.hello_history << ahead) | 1,
            // Late, or it sent fewer than expected (RFC 8966, A.1)
            Some(ahead) if ahead.wrapping_neg() <= 15 => {
                self.hello_history = (self.hello_history >> ahead.wrapping_neg()) | 1;
            }
            // New, or started again: as good as it can be, until something is missing
            _ => self.hello_history = 0xFFFF,
        }
        self.last_hello_seqno = Some(seqno);
    }

    /// RFC 8966 §3.4.1 & §3.4.2: shifts 0 bits into `hello_history` when a neighbor goes silent
    /// beyond its advertised hello interval and expires stale IHU `txcost` to `BABEL_INFINITY`.
    fn decay_on_silence(&mut self, now: Instant, fallback_hello_dur: Duration) -> bool {
        let mut changed = self.delay.forget_old();
        if let Some(exp) = self.ihu_expires_at
            && now >= exp
            && self.txcost != BABEL_INFINITY
        {
            self.txcost = BABEL_INFINITY;
            self.ihu_expires_at = None;
            changed = true;
        }
        if let Some(last) = self.last_hello_at {
            let interval = self.peer_hello_interval.unwrap_or(fallback_hello_dur);
            let grace = interval + interval / 2;
            if now.duration_since(last) >= grace && self.hello_history != 0 {
                self.hello_history <<= 1;
                changed = true;
            }
        }
        changed
    }

    fn on_ihu(&mut self, peer_rxcost: u16, interval_cs: u16) {
        self.txcost = peer_rxcost;
        // RFC 8966 §3.4.2: IHU hold time = 3.5 * interval
        let hold_ms = u64::from(interval_cs.max(100)).saturating_mul(35);
        self.ihu_expires_at = Some(Instant::now() + Duration::from_millis(hold_ms));
    }

    /// Dynamic receive cost derived from Hello reception history.
    fn rxcost(&self) -> u16 {
        let received = self.hello_history.count_ones();
        if received == 0 {
            return BABEL_INFINITY;
        }
        if received >= 16 {
            return self.base_rxcost;
        }
        let scaled = (u32::from(self.base_rxcost) * 16) / received;
        scaled.min(u32::from(BABEL_INFINITY)) as u16
    }

    /// Dynamic bidirectional link cost combining `rxcost` and IHU `txcost` (RFC 8966 §3.4.3).
    fn link_cost(&self) -> u16 {
        let rx = self.rxcost();
        if rx == BABEL_INFINITY || self.txcost == BABEL_INFINITY {
            return BABEL_INFINITY;
        }
        let combined = (u32::from(self.txcost) * u32::from(rx)) / 256;
        let cost = combined.max(u32::from(rx)) + u32::from(self.delay.penalty());
        cost.min(u32::from(BABEL_INFINITY)) as u16
    }
}

#[derive(Debug, Clone, Copy)]
struct FeasibilityDist {
    seqno: u16,
    metric: u16,
}

/// RFC 8966 §3.5.1 Feasibility condition check (guarantees loop-freedom).
///
/// Updates from the currently selected neighbor that do not regress `(seqno, metric)` are
/// always accepted to refresh the hold timer (RFC 8966 §3.5.3).
fn is_feasible(
    fd: Option<FeasibilityDist>,
    adv_seqno: u16,
    adv_metric: u16,
    same_selected_peer: bool,
) -> bool {
    let Some(fd) = fd else {
        return true;
    };
    let seq_diff = adv_seqno.wrapping_sub(fd.seqno) as i16;
    if seq_diff > 0 {
        return true;
    }
    if seq_diff == 0 {
        return if same_selected_peer {
            adv_metric <= fd.metric
        } else {
            adv_metric < fd.metric
        };
    }
    false
}

pub struct BabelProtocol {
    cfg: BabelConfig,
}

impl BabelProtocol {
    pub fn new(cfg: BabelConfig) -> Self {
        Self { cfg }
    }
}

#[async_trait]
impl Protocol for BabelProtocol {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Babel
    }

    fn table_name(&self) -> &str {
        &self.cfg.channel.table
    }

    fn referenced_tables(&self) -> Vec<String> {
        let channels = std::iter::once(&self.cfg.channel).chain(&self.cfg.second);
        channels.map(|c| c.table.clone()).collect()
    }

    fn channel_config(&self) -> ChannelConfig {
        channel_config(&self.cfg, &self.cfg.channel, "")
    }

    fn learns_routes_again(&self) -> bool {
        true
    }

    async fn run(
        self: Box<Self>,
        mut ctx: ProtocolContext,
        mut cmd_rx: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        let cfg = self.cfg;
        let second = match &cfg.second {
            Some(channel) => {
                let table = ctx.tables.get(&channel.table).await;
                let table =
                    table.ok_or_else(|| anyhow::anyhow!("unknown table '{}'", channel.table))?;
                let config = channel_config(&cfg, channel, ":sec");
                Some((channel.family, table.attach_channel(config).await?))
            }
            None => None,
        };
        let socket = Transport::bind(cfg.bind_addr, ctx.vrf.device(), cfg.auth.clone()).await?;
        info!(
            protocol = %cfg.name,
            bind = %cfg.bind_addr,
            peers = cfg.peers.len(),
            "Babel protocol started"
        );

        let mut queries = ctx.state_queries.answer(&cfg.name);
        // By then, the neighbors of before a restart have sent their routes again.
        let mut restart_hold = ctx.restart_hold.take();
        // Some only say every third time whom they hear.
        let rejoined = tokio::time::sleep(cfg.hello_interval() * 4);
        tokio::pin!(rejoined);
        let mut interface_events = ctx.kernel.subscribe_interface_events();
        let mut hello_tick = tokio::time::interval(cfg.hello_interval());
        let mut update_tick = tokio::time::interval(cfg.update_interval());
        update_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut rx_buf = [0u8; 4096];
        let since = SystemTime::now();
        let mut router = Router::new(cfg, ctx, second, socket);

        loop {
            let interface_event = async {
                match &mut interface_events {
                    Some(events) => events.recv().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = router.ctx.cancel.cancelled() => break,
                () = &mut rejoined, if restart_hold.is_some() => restart_hold = None,
                event = interface_event => match event {
                    Some(()) => router.look_at_interfaces().await,
                    None => interface_events = None,
                },
                _ = hello_tick.tick() => {
                    router.look_at_interfaces().await;
                    router.check_neighbors().await;
                    router.say_hello().await;
                }
                _ = update_tick.tick() => {
                    router.expire().await;
                    router.send_all().await;
                }
                event = router.ctx.channel.recv_event() => match event {
                    Some(event) => router.on_route(event).await,
                    None => break,
                },
                event = second_event(&mut router.second) => match event {
                    Some(event) => router.on_route(event).await,
                    None => break,
                },
                received = router.socket.recv_from(&mut rx_buf) => {
                    if let Ok((n, src)) = received {
                        router.receive(&rx_buf[..n], src).await;
                    }
                }
                Some(reply) = queries.recv() => {
                    let _ = reply.send(yang::state(&router, since));
                }
                cmd = cmd_rx.recv() => match cmd {
                    Some(ProtoCmd::GetStatus(reply)) => {
                        let _ = reply.send(ProtoStatus {
                            name: router.cfg.name.clone(),
                            class: ProtoClass::Babel,
                            table: router.cfg.channel.table.clone(),
                            state: ProtoState::Up,
                            info: format!(
                                "{} peers ({} learned, {} exported)",
                                router.neighbors.len(),
                                router.learned.len(),
                                router.exports.len()
                            ),
                            since,
                        });
                    }
                    Some(ProtoCmd::Reload(reply)) => {
                        router.publish_again().await;
                        let _ = reply.send(Ok(()));
                    }
                    Some(ProtoCmd::Shutdown) | None => break,
                },
            }
        }

        // The next process announces the same again.
        if !router.ctx.restart.is_leaving() {
            router.retract_all().await;
        }
        if let Some((_, channel)) = router.second {
            let _ = channel.detach().await;
        }
        let _ = router.ctx.channel.detach().await;
        Ok(())
    }
}

async fn second_event(second: &mut Option<(AddrFamily, ChannelHandle)>) -> Option<RouteEvent> {
    match second {
        Some((_, channel)) => channel.recv_event().await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{AE_IPV4, BabelTlv, encode_packet};
    use iris_core::IrisDaemon;
    use iris_filter::AcceptAllFilter;
    use iris_sys::memory::MemoryKernelBackend;
    use iris_types::{RouteAttrs, RouteDest, RouteEntry, RouteSource, RouteSourceId};
    use std::net::{Ipv4Addr, UdpSocket as StdUdp};
    use std::str::FromStr;

    fn channel(family: AddrFamily) -> BabelChannel {
        BabelChannel {
            table: match family {
                AddrFamily::Ipv4 => "main4".into(),
                AddrFamily::Ipv6 => "main6".into(),
            },
            family,
            preference: 130,
            in_filter: Arc::new(AcceptAllFilter),
            out_filter: Arc::new(AcceptAllFilter),
        }
    }

    #[test]
    fn feasibility_allows_refresh_from_selected_peer_but_blocks_loop_from_other() {
        let fd = Some(FeasibilityDist {
            seqno: 5,
            metric: 96,
        });
        // Same selected peer refresh with identical (seqno, metric) -> allowed
        assert!(is_feasible(fd, 5, 96, true));
        // Different peer with equal metric -> rejected (prevents loop)
        assert!(!is_feasible(fd, 5, 96, false));
        // Higher seqno from any peer -> allowed
        assert!(is_feasible(fd, 6, 500, false));
        // Lower metric at same seqno from any peer -> allowed
        assert!(is_feasible(fd, 5, 64, false));
    }

    #[test]
    fn the_smoothed_metric_follows_slowly() {
        let mut route = LearnedBabelRoute {
            prefix: "192.0.2.0/24".parse().unwrap(),
            router_id: 1,
            seqno: 1,
            adv_metric: 0,
            metric: 100,
            before: None,
            nexthop: "192.0.2.1".parse().unwrap(),
            interface: None,
            peer_endpoint: "192.0.2.1:6696".parse().unwrap(),
            expires_at: Instant::now(),
        };
        assert_eq!(route.smoothed(), 100.0);
        route.set_metric(300);
        assert!(route.smoothed() < 110.0);
        // Another change in between does not start from anew.
        let (at, old) = route.before.unwrap();
        route.before = Some((at - METRIC_HALF_LIFE, old));
        route.set_metric(100);
        let (_, old) = route.before.unwrap();
        assert!((old - 200.0).abs() < 1.0, "{old}");
    }

    #[test]
    fn missing_hellos_make_a_link_worse_and_a_restart_does_not() {
        let mut link = NeighborLinkState::new(96, None);
        link.on_ihu(96, 400);
        let mut cost = |seqno| {
            link.on_hello(seqno, 400);
            link.link_cost()
        };
        assert_eq!(cost(100), 96);
        assert_eq!(cost(101), 96);
        // Two are missing, but one of them was only late.
        assert_eq!(cost(104), 96 * 16 / 14);
        assert_eq!(cost(104), 96 * 16 / 14);
        assert_eq!(cost(1), 96);
    }

    #[tokio::test]
    async fn two_babel_routers_exchange_routes_with_feasibility() {
        let ep1 = StdUdp::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let ep2 = StdUdp::bind("127.0.0.1:0").unwrap().local_addr().unwrap();

        let d1 = IrisDaemon::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Arc::new(MemoryKernelBackend::new()),
        );
        let d2 = IrisDaemon::new(
            Ipv4Addr::new(10, 0, 0, 2),
            Arc::new(MemoryKernelBackend::new()),
        );
        let t1 = d1.create_table("main4", AddrFamily::Ipv4).await.unwrap();
        let t2 = d2.create_table("main4", AddrFamily::Ipv4).await.unwrap();

        let six = d1.create_table("main6", AddrFamily::Ipv6).await.unwrap();
        let t2_six = d2.create_table("main6", AddrFamily::Ipv6).await.unwrap();

        let ch6 = six
            .attach_channel(ChannelConfig::new("static6"))
            .await
            .unwrap();
        let pfx6 = NetAddr::from_str("2001:db8::/32").unwrap();
        ch6.update(RouteEntry::new(
            pfx6,
            RouteSourceId::new("static6", 0),
            Arc::new(RouteAttrs::new(
                200,
                RouteSource::Static,
                RouteDest::Blackhole,
            )),
        ))
        .await
        .unwrap();
        let ch1 = t1
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("static1")
            })
            .await
            .unwrap();
        let pfx = NetAddr::from_str("172.20.1.0/24").unwrap();
        ch1.update(RouteEntry::new(
            pfx,
            RouteSourceId::new("static1", 0),
            Arc::new(RouteAttrs::new(
                200,
                RouteSource::Static,
                RouteDest::Blackhole,
            )),
        ))
        .await
        .unwrap();

        let auth = BabelAuth {
            keys: vec![(iris_auth::MacAlgorithm::Blake2s128, "secret".into())],
            permissive: false,
        };
        let b1 = BabelProtocol::new(BabelConfig {
            name: "babel1".into(),
            bind_addr: ep1,
            hello_interval_secs: 1,
            update_interval_secs: 1,
            channel: channel(AddrFamily::Ipv4),
            second: Some(channel(AddrFamily::Ipv6)),
            interfaces: Vec::new(),
            peers: vec![BabelPeerConfig {
                endpoint: ep2,
                gateway: "10.0.12.2".parse().unwrap(),
                interface: Some("wg0".into()),
                rxcost: 96,
                delay_cost: None,
            }],
            auth: auth.clone(),
        });
        let b2 = BabelProtocol::new(BabelConfig {
            name: "babel2".into(),
            bind_addr: ep2,
            hello_interval_secs: 1,
            update_interval_secs: 1,
            channel: channel(AddrFamily::Ipv4),
            second: Some(channel(AddrFamily::Ipv6)),
            interfaces: Vec::new(),
            peers: vec![BabelPeerConfig {
                endpoint: ep1,
                gateway: "10.0.12.1".parse().unwrap(),
                interface: Some("wg0".into()),
                rxcost: 96,
                delay_cost: None,
            }],
            auth: auth.clone(),
        });

        d1.spawn_protocol(Box::new(b1)).await.unwrap();
        d2.spawn_protocol(Box::new(b2)).await.unwrap();

        // REV-34: Poll up to 5s instead of fixed 1.3s sleep so test never flakes under high CPU load
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let r2 = loop {
            let res = t2.query_routes(Some(pfx)).await.unwrap();
            let other = t2_six.query_routes(Some(pfx6)).await.unwrap();
            if !res.is_empty() && !other.is_empty() || tokio::time::Instant::now() >= deadline {
                break res;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert_eq!(r2.len(), 1);
        assert_eq!(r2[0].routes[0].attrs.source, RouteSource::Babel);
        assert_eq!(r2[0].routes[0].attrs.igp_metric, Some(96));

        assert_eq!(t2_six.query_routes(Some(pfx6)).await.unwrap().len(), 1);

        d1.shutdown().await;
        d2.shutdown().await;
    }

    #[tokio::test]
    async fn wildcard_retraction_withdraws_all_routes_from_peer() {
        let fake_peer = StdUdp::bind("127.0.0.1:0").unwrap();
        let peer_ep = fake_peer.local_addr().unwrap();
        let babel_ep = StdUdp::bind("127.0.0.1:0").unwrap().local_addr().unwrap();

        let d = IrisDaemon::new(
            Ipv4Addr::new(10, 0, 0, 2),
            Arc::new(MemoryKernelBackend::new()),
        );
        let t = d.create_table("main4", AddrFamily::Ipv4).await.unwrap();

        let auth = BabelAuth::default();
        let b = BabelProtocol::new(BabelConfig {
            name: "babel_wc".into(),
            bind_addr: babel_ep,
            hello_interval_secs: 5,
            update_interval_secs: 5,
            channel: channel(AddrFamily::Ipv4),
            second: None,
            interfaces: Vec::new(),
            peers: vec![BabelPeerConfig {
                endpoint: peer_ep,
                gateway: "10.0.12.1".parse().unwrap(),
                interface: Some("eth0".into()),
                rxcost: 96,
                delay_cost: None,
            }],
            auth: auth.clone(),
        });
        d.spawn_protocol(Box::new(b)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;

        let pfx1 = NetAddr::from_str("10.99.1.0/24").unwrap();
        let pfx2 = NetAddr::from_str("10.99.2.0/24").unwrap();
        // P0-11: Unconfigured rogue source MUST be dropped
        let rogue = StdUdp::bind("127.0.0.1:0").unwrap();
        let rogue_adv = encode_packet(&[
            BabelTlv::Hello {
                flags: 0,
                seqno: 1,
                interval_cs: 400,
                timestamp: None,
            },
            BabelTlv::Ihu {
                rxcost: 96,
                interval_cs: 400,
                address: Some(babel_ep.ip()),
                timestamps: None,
            },
            BabelTlv::RouterId(0x9999_8888_7777_6666),
            BabelTlv::Update {
                ae: AE_IPV4,
                flags: 0,
                plen: 24,
                omitted: 0,
                interval_cs: 500,
                seqno: 1,
                metric: 0,
                prefix: pfx1,
            },
        ]);
        rogue.send_to(&rogue_adv, babel_ep).unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            t.query_routes(None).await.unwrap().is_empty(),
            "P0-11: rogue Babel peer must be ignored"
        );

        // BABEL-4: Configured peer establishes bidirectional reachability via Hello + IHU first
        let adv = encode_packet(&[
            BabelTlv::Hello {
                flags: 0,
                seqno: 1,
                interval_cs: 500,
                timestamp: None,
            },
            BabelTlv::Ihu {
                rxcost: 96,
                interval_cs: 500,
                address: Some(babel_ep.ip()),
                timestamps: None,
            },
            BabelTlv::RouterId(0x1111_2222_3333_4444),
            BabelTlv::Update {
                ae: AE_IPV4,
                flags: 0,
                plen: 24,
                omitted: 0,
                interval_cs: 500,
                seqno: 1,
                metric: 0,
                prefix: pfx1,
            },
            BabelTlv::Update {
                ae: AE_IPV4,
                flags: 0,
                plen: 24,
                omitted: 0,
                interval_cs: 500,
                seqno: 1,
                metric: 0,
                prefix: pfx2,
            },
        ]);
        fake_peer.send_to(&adv, babel_ep).unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(t.query_routes(None).await.unwrap().len(), 2);

        // Single RFC 8966 wildcard retraction clears both routes
        let retract = encode_packet(&[BabelTlv::WildcardRetraction {
            interval_cs: 500,
            seqno: 2,
        }]);
        fake_peer.send_to(&retract, babel_ep).unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(t.query_routes(None).await.unwrap().is_empty());

        d.shutdown().await;
    }
}
