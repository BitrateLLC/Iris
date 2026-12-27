//! Flow specifications (RFC 8955) from the configuration, and the application of all of them,
//! also those from BGP neighbors, in the kernel.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use iris_core::{
    MainTables, ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext, TableRegistry,
    flow_actions,
};
use iris_rib::{ChannelConfig, RoutingTableHandle, TableChangeEvent};
use iris_sys::{FlowFilter, KernelRoute, MARKS, RTPROT_IRIS, Steering};
use iris_types::{
    AsPathSegment, ExtAttrKey, ExtAttrValue, ExtCommunity, FlowActions, FlowRule, NetAddr,
    ProtoClass, RouteAttrs, RouteDest, RouteEntry, RouteSource, RouteSourceId, as_path_origin_as,
};
use tokio::sync::{broadcast, mpsc, watch};
use tokio::time::{Instant, sleep_until};
use tracing::{debug, info, warn};

/// So that what the configuration says counts more than what a neighbor says
const PREFERENCE: u16 = 200;
/// How long to wait for more changes before telling the kernel
const SETTLE: Duration = Duration::from_millis(200);
const RETRY: Duration = Duration::from_secs(10);

#[derive(Debug, Clone)]
pub struct FlowConfig {
    pub name: String,
    pub table: String,
    pub rules: Vec<(FlowRule, FlowActions)>,
    /// Apply the rules of the whole router to its packets.
    pub nftables: bool,
}

pub struct FlowProtocol {
    cfg: FlowConfig,
}

impl FlowProtocol {
    pub fn new(cfg: FlowConfig) -> Self {
        Self { cfg }
    }

    fn publish(&self, ctx: &ProtocolContext) {
        for (rule, actions) in &self.cfg.rules {
            let mut attrs = RouteAttrs::new(PREFERENCE, RouteSource::Static, RouteDest::Blackhole);
            let communities = actions.communities();
            let (mut plain, mut wide) = (Vec::new(), Vec::new());
            for community in communities {
                match community {
                    ExtCommunity::Plain(c) => plain.push(c),
                    ExtCommunity::Ipv6(c) => wide.push(c),
                }
            }
            if !plain.is_empty() {
                let value = ExtAttrValue::ExtCommunities(plain);
                attrs.ext_attrs.insert(ExtAttrKey::BgpExtCommunity, value);
            }
            if !wide.is_empty() {
                let value = ExtAttrValue::Ipv6ExtCommunities(wide);
                attrs
                    .ext_attrs
                    .insert(ExtAttrKey::BgpIpv6ExtCommunity, value);
            }
            // The prefix means nothing.
            let net = NetAddr::from(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            let source = RouteSourceId::new(self.cfg.name.clone(), 0);
            let route = RouteEntry::new(net, source, Arc::new(attrs));
            ctx.flows.update(rule.clone(), route, true);
        }
    }

    fn status(&self, applied: &Applied, since: SystemTime) -> ProtoStatus {
        let count = self.cfg.rules.len();
        let info = match (&applied.problem, &applied.rules) {
            (Some(problem), _) => problem.clone(),
            (None, Some((rules, ..))) => {
                let mut info = format!("own rules: {count}, in the kernel: {}", rules.len());
                if applied.left_out > 0 {
                    info += &format!(", impossible there: {}", applied.left_out);
                }
                info
            }
            (None, None) => format!("own rules: {count}"),
        };
        ProtoStatus {
            name: self.cfg.name.clone(),
            class: ProtoClass::Flowspec,
            table: self.cfg.table.clone(),
            state: match applied.problem {
                Some(_) => ProtoState::Start,
                None => ProtoState::Up,
            },
            info,
            since,
        }
    }
}

/// What the kernel does
struct Applied {
    rules: Option<(Vec<FlowFilter>, Vec<KernelRoute>, Vec<Steering>)>,
    left_out: usize,
    problem: Option<String>,
    /// For IPv4 and IPv6: where to look for ways to other routers
    tables: [Option<Unicast>; 2],
    /// Which ones these are
    main: watch::Receiver<MainTables>,
    registry: TableRegistry,
    /// Some rule sends packets to another router.
    has_targets: bool,
    /// In tables of our own
    routes: Vec<KernelRoute>,
    steering: Option<Vec<Steering>>,
}

struct Unicast {
    table: RoutingTableHandle,
    changes: broadcast::Receiver<TableChangeEvent>,
}

async fn next_change(unicast: &mut Option<Unicast>) {
    let Some(unicast) = unicast else {
        return std::future::pending().await;
    };
    if let Err(broadcast::error::RecvError::Closed) = unicast.changes.recv().await {
        std::future::pending().await
    }
}

/// The AS that a route comes from, or `None` if that is this one
fn origin_as(route: &RouteEntry) -> Option<u32> {
    match route.attrs.ext_attrs.get(&ExtAttrKey::BgpAsPath) {
        Some(ExtAttrValue::AsPath(path)) => {
            let is_local = path.iter().all(AsPathSegment::is_confed);
            (!is_local).then(|| as_path_origin_as(path).unwrap_or(0))
        }
        _ => None,
    }
}

impl Applied {
    async fn new(ctx: &ProtocolContext) -> Self {
        let mut applied = Self {
            rules: None,
            left_out: 0,
            problem: None,
            tables: [None, None],
            main: ctx.tables.watch_main(),
            registry: ctx.tables.clone(),
            has_targets: false,
            routes: Vec::new(),
            steering: None,
        };
        applied.open_tables().await;
        applied
    }

    async fn open_tables(&mut self) {
        let main = self.main.borrow_and_update().clone();
        for (i, name) in [main.ipv4, main.ipv6].into_iter().enumerate() {
            let table = match name {
                Some(name) => self.registry.get(&name).await,
                None => None,
            };
            self.tables[i] = table.map(|table| Unicast {
                changes: table.subscribe_changes(),
                table,
            });
        }
    }

    async fn routes_changed(&mut self) {
        let [v4, v6] = &mut self.tables;
        tokio::select! {
            () = next_change(v4) => {}
            () = next_change(v6) => {}
            Ok(()) = self.main.changed() => self.open_tables().await,
        }
    }

    /// Where packets for another router have to go. Neighbors may only name routers of the AS
    /// that the rule comes from (RFC 10085 2.1.1).
    async fn way_to(
        &self,
        target: IpAddr,
        rule: &RouteEntry,
        is_trusted: bool,
    ) -> Option<RouteDest> {
        let table = &self.tables[usize::from(target.is_ipv6())].as_ref()?.table;
        let best = table.lookup_lpm(target).await.ok()??;
        if !is_trusted {
            let is_known = best.attrs.source == RouteSource::Bgp || origin_as(rule).is_none();
            if !is_known || origin_as(&best) != origin_as(rule) {
                return None;
            }
        }
        // The next hops of routes from BGP are not looked up in other routes from BGP.
        let next = match &best.attrs.dest {
            RouteDest::Unicast(hops) if best.attrs.source == RouteSource::Bgp => {
                hops.iter().filter_map(|hop| hop.gateway).collect()
            }
            _ => vec![target],
        };
        let mut all = Vec::new();
        for target in next {
            let RouteDest::Unicast(hops) = table.resolve_nexthop(target).await.ok()?.dest else {
                continue;
            };
            all.extend(hops.iter().cloned().map(|mut hop| {
                hop.gateway.get_or_insert(target);
                hop
            }));
        }
        (!all.is_empty()).then_some(RouteDest::Unicast(all.into()))
    }

    /// Makes marked packets take these routes and tables.
    async fn steer(
        &mut self,
        ctx: &ProtocolContext,
        routes: Vec<KernelRoute>,
        steering: Vec<Steering>,
    ) -> Result<(), iris_sys::SysError> {
        let is_empty = routes.is_empty() && steering.is_empty();
        if is_empty && self.steering.as_ref().is_some_and(Vec::is_empty) {
            return Ok(());
        }
        for route in &routes {
            ctx.kernel.replace_route(route).await?;
        }
        // At first, there may be some of an earlier process. Not all kernels can do this.
        match ctx.kernel.set_steering(&steering).await {
            Err(e) if is_empty => debug!("cannot look at the routing rules: {e}"),
            result => result?,
        }
        self.steering = Some(steering);
        for old in std::mem::take(&mut self.routes) {
            let key = |r: &KernelRoute| (r.table_id, r.prefix);
            if routes.iter().all(|r| key(r) != key(&old)) {
                let done = ctx
                    .kernel
                    .delete_route(old.table_id, old.prefix, old.metric);
                if let Err(e) = done.await {
                    warn!("cannot remove a route for flow specifications: {e}");
                }
            }
        }
        self.routes = routes;
        Ok(())
    }

    /// Tells the kernel what is new. Returns whether that worked.
    async fn update(&mut self, ctx: &ProtocolContext) -> bool {
        let best = ctx.flows.best();
        let total = best.len();
        self.has_targets = false;
        let (mut rules, mut routes) = (Vec::new(), Vec::new());
        // The same place has the same mark.
        let mut marks: BTreeMap<(bool, Option<u32>, Option<IpAddr>), Steering> = BTreeMap::new();
        for (rule, route) in best {
            let mut actions = flow_actions(&route);
            let v6 = rule.is_v6();
            let mut place = None;
            if let Some(vrf) = actions.route_target() {
                // The packets take their usual way there, whatever other router is named.
                let Some(table_id) = ctx.vrf_targets.table_of(vrf) else {
                    continue;
                };
                actions.target = None;
                place = Some((v6, Some(table_id), None));
            }
            let next = marks.len() as u32 + MARKS.start();
            if let Some(target) = actions.target {
                self.has_targets = true;
                let source = &route.source.proto_name;
                let is_trusted =
                    route.attrs.source != RouteSource::Bgp || ctx.flows.is_trusted(source);
                match self.way_to(target, &route, is_trusted).await {
                    Some(dest) if !marks.contains_key(&(v6, None, Some(target))) => {
                        let any: IpAddr = match v6 {
                            false => Ipv4Addr::UNSPECIFIED.into(),
                            true => Ipv6Addr::UNSPECIFIED.into(),
                        };
                        routes.push(KernelRoute {
                            table_id: next,
                            prefix: ipnet::IpNet::new(any, 0).expect("0 is a length").into(),
                            dest,
                            protocol: RTPROT_IRIS,
                            metric: Some(iris_sys::KRT_DEFAULT_METRIC),
                            pref_src: None,
                        });
                        place = Some((v6, None, Some(target)));
                    }
                    Some(_) => place = Some((v6, None, Some(target))),
                    // As if it had not been asked for
                    None => actions.target = None,
                }
            }
            if actions.target.is_some() {
                // What happens there is up to the way there (RFC 10085 2.2.2).
                (actions.rate, actions.packet_rate) = (None, None);
            }
            if next > *MARKS.end() {
                continue;
            }
            let mark = place.map(|key| {
                let steering = Steering {
                    mark: next,
                    v6,
                    table_id: key.1.unwrap_or(next),
                };
                marks.entry(key).or_insert(steering).mark
            });
            rules.push((rule, actions, mark));
        }
        let steering: Vec<Steering> = marks.into_values().collect();
        let skipped = total - rules.len();
        let wanted = (rules, routes, steering);
        if self.problem.is_none() && self.rules.as_ref() == Some(&wanted) {
            self.left_out = skipped;
            return true;
        }
        let (mut rules, routes, steering) = wanted.clone();
        let steered = self.steer(ctx, routes, steering).await;
        let done = match steered {
            Ok(()) => ctx.kernel.replace_flow_rules(Some(rules.clone())).await,
            Err(e) => Err(e),
        };
        match done {
            Ok(complicated) => {
                for rule in &complicated {
                    warn!(%rule, "this flow specification is too complicated for nftables");
                }
                rules.retain(|(rule, ..)| !complicated.contains(rule));
                self.left_out = total - rules.len();
                info!(rules = rules.len(), "applying flow specifications");
                self.rules = Some(wanted);
                self.problem = None;
                true
            }
            Err(e) => {
                let problem = format!("cannot apply flow specifications: {e}");
                if self.problem.as_ref() != Some(&problem) {
                    warn!("{problem}");
                }
                self.problem = Some(problem);
                false
            }
        }
    }
}

#[async_trait]
impl Protocol for FlowProtocol {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Flowspec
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
        let since = SystemTime::now();
        let mut changes = ctx.flows.subscribe();
        self.publish(&ctx);
        let mut applied = Applied::new(&ctx).await;
        let mut vrfs = ctx.vrf_targets.subscribe();
        let mut update_at = self.cfg.nftables.then(Instant::now);
        loop {
            // After a restart, the kernel still has the old rules until neighbors are back.
            let is_ready = !ctx.restart.is_recovering();
            tokio::select! {
                () = ctx.cancel.cancelled() => break,
                Ok(()) = changes.changed(), if self.cfg.nftables && update_at.is_none() => {
                    update_at = Some(Instant::now() + SETTLE);
                }
                Ok(()) = vrfs.changed(), if self.cfg.nftables && update_at.is_none() => {
                    update_at = Some(Instant::now() + SETTLE);
                }
                () = applied.routes_changed(), if applied.has_targets && update_at.is_none() => {
                    update_at = Some(Instant::now() + SETTLE);
                }
                () = ctx.restart.recovered(), if !is_ready => {}
                () = sleep_until(update_at.unwrap_or_else(Instant::now)),
                    if update_at.is_some() && is_ready =>
                {
                    let done = applied.update(&ctx).await;
                    update_at = (!done).then(|| Instant::now() + RETRY);
                }
                cmd = cmd_rx.recv() => match cmd {
                    Some(ProtoCmd::GetStatus(reply)) => {
                        let _ = reply.send(self.status(&applied, since));
                    }
                    Some(ProtoCmd::Reload(reply)) => {
                        // Somebody may have removed the table.
                        applied.rules = None;
                        update_at = self.cfg.nftables.then(Instant::now);
                        let _ = reply.send(Ok(()));
                    }
                    Some(ProtoCmd::Shutdown) | None => break,
                },
            }
        }
        if self.cfg.nftables && !ctx.restart.is_leaving() {
            if let Err(e) = ctx.kernel.replace_flow_rules(None).await {
                warn!("cannot remove the flow specifications: {e}");
            }
            if let Err(e) = applied.steer(&ctx, Vec::new(), Vec::new()).await {
                warn!("cannot remove the routes of flow specifications: {e}");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_core::IrisDaemon;
    use iris_sys::memory::MemoryKernelBackend;
    use iris_types::{AddrFamily, FlowPart, Nexthop};

    #[tokio::test(start_paused = true)]
    async fn the_kernel_gets_the_best_rules() {
        let kernel = Arc::new(MemoryKernelBackend::new());
        let daemon = IrisDaemon::new(Ipv4Addr::LOCALHOST, kernel.clone());
        let table = daemon.create_table("main4", AddrFamily::Ipv4).await;
        let table = table.unwrap();
        let rule = |to: &str| {
            let part = FlowPart::Destination(to.parse().unwrap());
            FlowRule::new(false, vec![part]).unwrap()
        };
        let rate = |rate| FlowActions {
            rate: Some(rate),
            ..Default::default()
        };
        let to_vrf = FlowActions {
            redirect: FlowActions::read_redirect("65000:1"),
            ..Default::default()
        };
        let target = |ip: &str| FlowActions {
            target: Some(ip.parse().unwrap()),
            ..Default::default()
        };
        let config = |name: &str, nftables, rules| {
            let (name, table) = (name.to_string(), "main4".to_string());
            let cfg = FlowConfig {
                name,
                table,
                rules,
                nftables,
            };
            Box::new(FlowProtocol::new(cfg))
        };
        let (a, b, c) = (rule("10.1.0.0/16"), rule("10.0.0.0/8"), rule("10.2.0.0/16"));
        let d = rule("10.3.0.0/16");
        let own = vec![
            (b.clone(), rate(0)),
            (c.clone(), to_vrf),
            (d.clone(), target("192.0.2.9")),
        ];
        daemon
            .spawn_protocol(config("own", true, own))
            .await
            .unwrap();
        let more = config("more", false, vec![(a.clone(), rate(5))]);
        daemon.spawn_protocol(more).await.unwrap();
        let settled = || tokio::time::sleep(SETTLE * 3);

        settled().await;
        // A target that cannot be reached counts as if there were none.
        let none = FlowActions::default();
        let mut expected = vec![
            (a, rate(5), None),
            (d.clone(), none, None),
            (b.clone(), rate(0), None),
        ];
        assert_eq!(kernel.flow_rules(), Some(expected.clone()));

        // Now both ways to redirect lead somewhere.
        daemon
            .vrf_targets()
            .set("vpn", vec![0x0002_fde8_0000_0001], 77);
        let channel = table.attach_channel(ChannelConfig::new("s")).await.unwrap();
        let hop = Nexthop::via("10.9.9.9".parse().unwrap());
        let attrs = RouteAttrs::new(1, RouteSource::Static, RouteDest::Unicast(vec![hop].into()));
        let source = RouteSourceId::new("s", 0);
        let net = "192.0.2.0/24".parse().unwrap();
        let route = RouteEntry::new(net, source, Arc::new(attrs));
        channel.update(route).await.unwrap();
        settled().await;
        let first = *MARKS.start();
        expected.insert(1, (c, to_vrf, Some(first)));
        expected[2] = (d.clone(), target("192.0.2.9"), Some(first + 1));
        assert_eq!(kernel.flow_rules(), Some(expected.clone()));
        let steering = |mark, table_id| Steering {
            mark,
            v6: false,
            table_id,
        };
        let mut all = kernel.steering();
        all.sort();
        assert_eq!(all, [steering(first, 77), steering(first + 1, first + 1)]);
        let routes = kernel.snapshot_routes();
        assert_eq!((routes.len(), routes[0].table_id), (1, first + 1));

        // A neighbor in another AS may only name routers there (RFC 10085 2.1.1).
        let from = |asn| {
            let mut attrs = RouteAttrs::new(300, RouteSource::Bgp, RouteDest::Blackhole);
            let path = ExtAttrValue::AsPath(vec![AsPathSegment::AsSequence(vec![65001, asn])]);
            attrs.ext_attrs.insert(ExtAttrKey::BgpAsPath, path);
            attrs
        };
        let say = |attrs: RouteAttrs, name: &str, net: &str| {
            let source = RouteSourceId::new(name, 0);
            RouteEntry::new(net.parse().unwrap(), source, Arc::new(attrs))
        };
        let mut attrs = from(65002);
        let ExtCommunity::Plain(community) = target("192.0.2.9").communities()[0] else {
            unreachable!()
        };
        let value = ExtAttrValue::ExtCommunities(vec![community]);
        attrs.ext_attrs.insert(ExtAttrKey::BgpExtCommunity, value);
        let rule = say(attrs, "peer", "0.0.0.0/0");
        let actions = async |is_trusted| {
            daemon.flows().set_trusted("peer", is_trusted);
            daemon.flows().update(d.clone(), rule.clone(), true);
            settled().await;
            kernel.flow_rules().unwrap()[2].1
        };
        assert_eq!(actions(false).await, none);
        assert_eq!(actions(true).await, target("192.0.2.9"));
        let hop = Nexthop::via("10.9.9.9".parse().unwrap());
        let hop = RouteDest::Unicast(vec![hop].into());
        let link = Nexthop {
            interface: Some("eth0".into()),
            ..Default::default()
        };
        let attrs = RouteAttrs::new(
            1,
            RouteSource::Static,
            RouteDest::Unicast(vec![link].into()),
        );
        let channel = table
            .attach_channel(ChannelConfig::new("link"))
            .await
            .unwrap();
        channel
            .update(say(attrs, "link", "10.9.9.0/24"))
            .await
            .unwrap();
        for (asn, expected) in [(65003, none), (65002, target("192.0.2.9"))] {
            let attrs = RouteAttrs {
                dest: hop.clone(),
                ..from(asn)
            };
            let channel = table.attach_channel(ChannelConfig::new("s")).await.unwrap();
            channel
                .update(say(attrs, "s", "192.0.2.8/31"))
                .await
                .unwrap();
            assert_eq!(actions(false).await, expected);
        }
        daemon.flows().withdraw(&d, "peer");

        daemon.stop_protocol("more").await.unwrap();
        settled().await;
        expected.remove(0);
        assert_eq!(kernel.flow_rules(), Some(expected));
        daemon.stop_protocol("own").await.unwrap();
        assert_eq!(kernel.flow_rules(), None);
        assert!(kernel.steering().is_empty() && kernel.snapshot_routes().is_empty());
    }
}
