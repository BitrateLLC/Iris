//! Who wants which packets for many receivers (RFC 9251). The bridge listens to the hosts, BGP
//! says it to other routers, and packets go only where somebody wants them.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant};

use iris_core::OverlayRoute;
use iris_sys::bridge::{Ethernet, MdbEntry, Membership};
use iris_sys::{KernelBackend, SysError, internet_checksum};
use iris_types::{Esi, OverlayInfo, OverlayKey, Stream};
use tracing::warn;

use crate::network::{Network, Remote};

/// What a router says for others that it has on its links
pub const IGMP: u8 = 1;
pub const MLD: u8 = 2;

const PROXY: u64 = 0x0609;

/// What somebody wants all but some sources of
const EXCLUDES: u8 = 8;

/// How long others on a shared link have to find somebody who still wants a stream, in seconds
const RESPONSE: u8 = 2;
/// How often routers for many receivers are told what others want
const REPORT: Duration = Duration::from_secs(60);

pub const EVERYTHING: Stream = Stream {
    source: None,
    group: None,
};

pub fn proxy_community(versions: u8) -> u64 {
    PROXY << 48 | u64::from(versions) << 32
}

/// For which versions of IP a router says what it wants. It gets everything for the others.
pub fn proxies_of(route: &OverlayRoute) -> u8 {
    let mut all = route.communities();
    let flags = all.find(|c| c >> 48 == PROXY).unwrap_or(0);
    (flags >> 32) as u8 & (IGMP | MLD)
}

/// Which network a route for a shared link is about, by a route target of that. It is none
/// itself, as other routers with the network do not need the route (RFC 9251 9.5).
fn about_network(target: u64) -> u64 {
    let kind = match target >> 56 {
        0 => 0x060a,
        1 => 0x060b,
        _ => 0x060c,
    };
    kind << 48 | target & 0xffff_ffff_ffff
}

pub fn network_of(community: u64) -> Option<u64> {
    let kind = match community >> 48 {
        0x060a => 0x0002,
        0x060b => 0x0102,
        0x060c => 0x0202,
        _ => return None,
    };
    Some(kind << 48 | community & 0xffff_ffff_ffff)
}

fn is_v6(stream: Stream) -> bool {
    stream.group.is_some_and(|g| g.is_ipv6())
}

/// The versions of IGMP or MLD with which a stream can be asked for
fn versions(stream: Stream) -> u8 {
    match (is_v6(stream), stream.source.is_some()) {
        (false, false) => 2 | 4 | EXCLUDES,
        (false, true) => 4,
        (true, false) => 1 | 2 | EXCLUDES,
        (true, true) => 2,
    }
}

/// The network by its number, a shared link, and what is wanted there
type OnLink = (u32, Esi, Stream);

#[derive(Debug, Default)]
pub struct Proxy {
    /// What hosts have asked this router for on shared links
    known: BTreeSet<OnLink>,
    /// What they no longer want, and since when
    left: BTreeMap<OnLink, Instant>,
    /// What others think that nobody wants: when to look, and how long it was valid before
    checks: BTreeMap<OnLink, (Instant, Duration)>,
    entries: BTreeSet<MdbEntry>,
    /// Whether other routers get everything through the port
    router_ports: BTreeMap<u32, bool>,
    reports: BTreeMap<u32, (BTreeSet<Stream>, Instant)>,
    /// The kernel cannot do something.
    has_failed: bool,
}

/// What this router wants to have set
#[derive(Default)]
pub struct Plan {
    entries: BTreeSet<MdbEntry>,
    router_ports: BTreeMap<u32, bool>,
    /// What to tell routers behind ports, from which address
    reports: BTreeMap<u32, (BTreeSet<Stream>, [u8; 6])>,
    /// What nobody has asked for again
    over: Vec<MdbEntry>,
}

/// Hosts and routers behind the ports of a network that want something
fn listeners(network: &Network, eth: &Ethernet) -> BTreeSet<(u32, Stream)> {
    let is_here = |m: &&Membership| {
        m.bridge == network.bridge && m.vlan == network.vlan && m.port != network.port
    };
    // The sources that somebody wants have entries of their own.
    let hosts = eth.memberships.iter().filter(is_here);
    let hosts = hosts.filter(|m| !m.has_sources || m.stream.source.is_some());
    let hosts = hosts.map(|m| (m.port, m.stream));
    let routers = routers(network, eth).map(|port| (port, EVERYTHING));
    hosts.chain(routers).collect()
}

fn routers(network: &Network, eth: &Ethernet) -> impl Iterator<Item = u32> {
    let all = eth.router_ports.iter();
    let here = all.filter(|(bridge, port)| *bridge == network.bridge && *port != network.port);
    here.map(|(_, port)| *port)
}

impl Proxy {
    /// Finds out what to tell others about a network, and adds what the kernel needs for it.
    /// `leads`: whether this router is the one for a port that others share
    pub fn update(
        &mut self,
        protocol: &str,
        network: &Network,
        (remote, eth): (&Remote, &Ethernet),
        leads: impl Fn(u32) -> bool,
        plan: &mut Plan,
    ) -> Vec<(OverlayKey, OverlayRoute)> {
        let number = network.number;
        let here = listeners(network, eth);
        let mut wanted = BTreeSet::new();
        let mut on_links = BTreeSet::new();
        for (port, stream) in &here {
            let esi = network.segments.get(port);
            if let Some(esi) = esi.filter(|_| *stream != EVERYTHING) {
                on_links.insert((number, *esi, *stream));
            }
            if esi.is_none() || leads(*port) {
                wanted.insert(*stream);
            }
        }
        for (port, esi) in &network.segments {
            let from_others = remote.on_links.iter().filter(|(e, _)| e == esi);
            for (_, stream) in from_others {
                if leads(*port) {
                    wanted.insert(*stream);
                }
                if !here.contains(&(*port, *stream)) && stream.group.is_some() {
                    plan.entries.insert(MdbEntry {
                        link: network.bridge,
                        port: *port,
                        vlan: network.vlan,
                        stream: *stream,
                        remote: None,
                    });
                }
            }
        }
        self.look_for_leavers(network, (remote, eth), &on_links, plan);
        self.deliver(network, (remote, eth), leads, plan);

        let (rd, router, tag) = (network.rd, network.local, 0);
        let info = |stream| OverlayInfo {
            flags: versions(stream),
            ..OverlayInfo::default()
        };
        let mut out = Vec::new();
        let targets: Vec<u64> = network.export_targets.iter().copied().collect();
        for stream in wanted {
            let key = OverlayKey::Listener {
                rd,
                tag,
                stream,
                router,
            };
            out.push((
                key,
                OverlayRoute::own(protocol, router, &targets, info(stream)),
            ));
        }
        let of_network = |(n, ..): &&OnLink| *n == number;
        let known = self.known.iter().filter(of_network).map(|l| (l, false));
        let left = self.left.keys().filter(of_network).map(|l| (l, true));
        let Some(target) = targets.first() else {
            return out;
        };
        for ((_, esi, stream), is_leaving) in known.chain(left) {
            let (esi, stream) = (*esi, *stream);
            let key = OverlayKey::SegmentListener {
                rd,
                esi,
                tag,
                stream,
                router,
                is_leaving,
            };
            let info = OverlayInfo {
                response_time: RESPONSE,
                ..info(stream)
            };
            let communities = [esi.target(), about_network(*target)];
            out.push((key, OverlayRoute::own(protocol, router, &communities, info)));
        }
        out
    }

    /// RFC 9251 6.2: hosts may say to one router that they want something, and to another one
    /// that they no longer do.
    fn look_for_leavers(
        &mut self,
        network: &Network,
        (remote, eth): (&Remote, &Ethernet),
        on_links: &BTreeSet<OnLink>,
        plan: &mut Plan,
    ) {
        let number = network.number;
        let now = Instant::now();
        let gone = self.known.iter().filter(|l| l.0 == number);
        let gone = gone.filter(|l| !on_links.contains(l) && network.has_segment(l.1));
        let gone: Vec<_> = gone.copied().collect();
        self.left.extend(gone.into_iter().map(|l| (l, now)));
        self.left.retain(|l, since| {
            let time = Duration::from_secs(u64::from(RESPONSE) + 1);
            !on_links.contains(l) && since.elapsed() < time
        });
        self.known.retain(|l| l.0 != number);
        self.known.extend(on_links);

        self.checks.retain(|(n, esi, stream), _| {
            *n != number || remote.leaving.contains_key(&(*esi, *stream))
        });
        for ((esi, stream), seconds) in &remote.leaving {
            let port = network.segments.iter().find(|(_, e)| *e == esi);
            let Some((port, _)) = port else {
                continue;
            };
            let mut here = eth.memberships.iter();
            let found = here.find(|m| {
                (m.bridge, m.port, m.vlan) == (network.bridge, *port, network.vlan)
                    && m.stream == *stream
                    && !m.ends_in.is_zero()
            });
            let Some(found) = found else {
                continue;
            };
            let end = now + Duration::from_secs((*seconds).into());
            let check = self.checks.entry((number, *esi, *stream));
            let (end, before) = *check.or_insert((end, found.ends_in));
            // It would be valid for longer if somebody had asked for it again.
            if end <= now && found.ends_in <= before {
                plan.over.push(MdbEntry {
                    link: network.bridge,
                    port: *port,
                    vlan: network.vlan,
                    stream: *stream,
                    remote: None,
                });
            }
        }
    }

    /// Finds out where packets have to go.
    fn deliver(
        &self,
        network: &Network,
        (remote, eth): (&Remote, &Ethernet),
        leads: impl Fn(u32) -> bool,
        plan: &mut Plan,
    ) {
        let wants_all = |version: u8| {
            let all = remote.routers.iter().filter(move |(router, flood)| {
                let streams = remote.streams.get(router);
                flood.proxies & version == 0 || streams.is_some_and(|s| s.contains(&EVERYTHING))
            });
            all.map(|(router, _)| *router).collect::<BTreeSet<_>>()
        };
        let all = [wants_all(IGMP), wants_all(MLD)];
        let mut streams: BTreeMap<Stream, BTreeSet<IpAddr>> = BTreeMap::new();
        for (router, wanted) in &remote.streams {
            if !remote.routers.contains_key(router) {
                continue;
            }
            for stream in wanted.iter().filter(|s| s.group.is_some()) {
                streams.entry(*stream).or_default().insert(*router);
            }
        }
        let port = network.port;
        let to = |stream, remote| MdbEntry {
            link: port,
            port,
            vlan: None,
            stream,
            remote,
        };
        for (stream, routers) in &streams {
            let from_all = Stream {
                source: None,
                ..*stream
            };
            let more = streams.get(&from_all).into_iter().flatten();
            let more = more.chain(&all[usize::from(is_v6(*stream))]);
            let routers: BTreeSet<_> = routers.iter().chain(more).collect();
            (plan.entries).extend(routers.iter().map(|r| to(*stream, Some(**r))));
            plan.entries.insert(MdbEntry {
                link: network.bridge,
                vlan: network.vlan,
                ..to(*stream, None)
            });
        }
        for (all, any) in all.iter().zip(["0.0.0.0", "::"]) {
            let stream = Stream {
                source: None,
                group: any.parse().ok(),
            };
            (plan.entries).extend(all.iter().map(|r| to(stream, Some(*r))));
        }
        let gets_all = all.iter().any(|all| !all.is_empty());
        plan.router_ports.insert(port, gets_all);

        let Some(mac) = eth.link(network.bridge).and_then(|b| b.mac) else {
            return;
        };
        for router in routers(network, eth) {
            let may_send = !network.segments.contains_key(&router) || leads(router);
            if may_send && !streams.is_empty() && network.vlan.is_none() {
                let wanted = streams.keys().copied().collect();
                plan.reports.insert(router, (wanted, mac));
            }
        }
    }

    /// Makes it so. What the kernel cannot do is no problem: packets then go to everybody.
    pub async fn apply(
        &mut self,
        kernel: &dyn KernelBackend,
        protocol: &str,
        eth: &Ethernet,
        plan: Plan,
    ) {
        let mut result = Ok(());
        let old = self.entries.union(&eth.multicast);
        for entry in old.filter(|e| !plan.entries.contains(e) && eth.multicast.contains(e)) {
            result = result.and(kernel.set_multicast(entry, false).await);
        }
        for entry in plan.entries.difference(&eth.multicast) {
            // Next time it is still missing if it failed.
            result = result.and(kernel.set_multicast(entry, true).await);
        }
        for entry in &plan.over {
            result = result.and(kernel.set_multicast(entry, false).await);
        }
        for (port, gets_all) in &plan.router_ports {
            if self.router_ports.get(port) != Some(gets_all) {
                result = result.and(kernel.set_router_port(*port, Some(*gets_all)).await);
            }
        }
        for port in self.router_ports.keys() {
            if !plan.router_ports.contains_key(port) {
                let _ = kernel.set_router_port(*port, None).await;
            }
        }
        (self.entries, self.router_ports) = (plan.entries, plan.router_ports);
        self.reports
            .retain(|port, _| plan.reports.contains_key(port));
        for (port, (streams, mac)) in plan.reports {
            let last = self.reports.get(&port);
            if last.is_some_and(|(old, sent)| *old == streams && sent.elapsed() < REPORT) {
                continue;
            }
            result = result.and(report(kernel, port, mac, &streams).await);
            self.reports.insert(port, (streams, Instant::now()));
        }
        if let Err(e) = result
            && !std::mem::replace(&mut self.has_failed, true)
        {
            warn!(
                protocol,
                "some packets for many receivers go to everybody: {e}"
            );
        }
    }

    pub async fn clear(&mut self, kernel: &dyn KernelBackend, protocol: &str) {
        if self.entries.is_empty() && self.router_ports.is_empty() {
            return;
        }
        if let Ok(eth) = kernel.ethernet().await {
            self.apply(kernel, protocol, &eth, Plan::default()).await;
        }
    }

    /// When to look again, even if nothing seems to happen
    pub fn next(&self) -> Option<Duration> {
        let time = Duration::from_secs(u64::from(RESPONSE) + 1);
        let left = self.left.values().map(|since| *since + time);
        let now = Instant::now();
        let checks = self.checks.values().map(|(end, _)| *end);
        let all = left.chain(checks.filter(|end| *end > now));
        all.min().map(|end| end.saturating_duration_since(now))
    }
}

/// Asks a router behind a port for streams, as if a host had done it.
async fn report(
    kernel: &dyn KernelBackend,
    port: u32,
    mac: [u8; 6],
    streams: &BTreeSet<Stream>,
) -> Result<(), SysError> {
    for v6 in [false, true] {
        let mut groups: BTreeMap<IpAddr, (bool, Vec<IpAddr>)> = BTreeMap::new();
        for stream in streams.iter().filter(|s| is_v6(**s) == v6) {
            let Some(group) = stream.group else {
                continue;
            };
            let (gets_all, sources) = groups.entry(group).or_default();
            *gets_all |= stream.source.is_none();
            sources.extend(stream.source);
        }
        let groups: Vec<_> = groups.into_iter().collect();
        for groups in groups.chunks(20) {
            kernel
                .send_frame(port, &report_frame(mac, v6, groups))
                .await?;
        }
    }
    Ok(())
}

fn octets(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(ip) => ip.octets().into(),
        IpAddr::V6(ip) => ip.octets().into(),
    }
}

/// A membership report of IGMPv3 (RFC 3376 4.2) or MLDv2 (RFC 3810 5.2)
fn report_frame(mac: [u8; 6], v6: bool, groups: &[(IpAddr, (bool, Vec<IpAddr>))]) -> Vec<u8> {
    let mut body = vec![if v6 { 143 } else { 0x22 }, 0, 0, 0, 0, 0];
    body.extend((groups.len() as u16).to_be_bytes());
    for (group, (gets_all, sources)) in groups {
        let sources = if *gets_all { &[][..] } else { &sources[..] };
        // The mode includes the sources, or excludes none.
        body.extend([if *gets_all { 2 } else { 1 }, 0]);
        body.extend((sources.len() as u16).to_be_bytes());
        body.extend(octets(*group));
        body.extend(sources.iter().flat_map(|s| octets(*s)));
    }
    let [a, b, c, d, e, f] = mac;
    let mut frame = Vec::new();
    if v6 {
        let to: Ipv6Addr = "ff02::16".parse().expect("valid");
        let mut from = [0; 16];
        from[..2].copy_from_slice(&[0xfe, 0x80]);
        from[8..].copy_from_slice(&[a ^ 2, b, c, 0xff, 0xfe, d, e, f]);
        let len = (body.len() as u32).to_be_bytes();
        let pseudo = [&from[..], &to.octets(), &len, &[0, 0, 0, 58]].concat();
        let sum = internet_checksum(&[&pseudo, &body]).to_be_bytes();
        body[2..4].copy_from_slice(&sum);
        frame.extend([0x33, 0x33, 0, 0, 0, 0x16]);
        frame.extend(mac);
        frame.extend([0x86, 0xdd, 0x60, 0, 0, 0]);
        frame.extend((body.len() as u16 + 8).to_be_bytes());
        frame.extend([0, 1]);
        frame.extend(from);
        frame.extend(to.octets());
        // The option for routers to look at it
        frame.extend([58, 0, 5, 2, 0, 0, 1, 0]);
    } else {
        let sum = internet_checksum(&[&body]).to_be_bytes();
        body[2..4].copy_from_slice(&sum);
        let mut header = vec![0x46, 0xc0];
        header.extend((body.len() as u16 + 24).to_be_bytes());
        header.extend([0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 0, 0, 224, 0, 0, 22]);
        header.extend([0x94, 4, 0, 0]);
        let sum = internet_checksum(&[&header]).to_be_bytes();
        header[10..12].copy_from_slice(&sum);
        frame.extend([1, 0, 0x5e, 0, 0, 22]);
        frame.extend(mac);
        frame.extend([8, 0]);
        frame.extend(header);
    }
    frame.extend(body);
    frame
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_are_valid() {
        let mac = [2, 0, 0, 0, 0, 1];
        let source: IpAddr = "10.0.0.1".parse().unwrap();
        let groups = [
            ("239.1.1.1".parse().unwrap(), (true, vec![source])),
            ("232.1.1.1".parse().unwrap(), (false, vec![source])),
        ];
        let v4 = report_frame(mac, false, &groups);
        assert_eq!(internet_checksum(&[&v4[14..38]]), 0);
        assert_eq!(internet_checksum(&[&v4[38..]]), 0);
        assert_eq!(v4.len(), 14 + 24 + 8 + 8 + 12);
        let v6 = report_frame(mac, true, &[("ff05::1".parse().unwrap(), (true, vec![]))]);
        let body = &v6[14 + 48..];
        let len = [0, 0, 0, body.len() as u8, 0, 0, 0, 58];
        assert_eq!(internet_checksum(&[&v6[22..54], &len, body]), 0);
        assert_eq!(usize::from(v6[19]), 8 + body.len());
    }

    #[test]
    fn networks_are_named_without_being_wanted() {
        for target in [0x0002_fde9_0000_0001, 0x0102_0a00_0001_0001, 0x0202 << 48] {
            assert_eq!(network_of(about_network(target)), Some(target));
            assert!(!iris_core::is_route_target(about_network(target)));
        }
    }
}
