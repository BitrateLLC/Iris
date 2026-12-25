//! Segment routing, flexible algorithms and backup paths

use iris_types::te::{AlgorithmDefinition, LastHop, LinkTe, Metric, PrefixSid, SegmentRouting};
use iris_types::{Nexthop, Sid, SidAction};

use super::*;

fn host(node: usize) -> NetAddr {
    format!("10.8.0.{}/32", node + 1).parse().unwrap()
}

fn locator(algorithm: u8, node: usize) -> String {
    format!("fc00:{algorithm}:{node}::")
}

/// Every router announces its loopback interface.
fn with_loopback(node: usize, area: u8, levels: Levels) -> Settings {
    let mut out = settings(node, area, levels);
    let mut lo = out.interfaces[0].clone();
    (lo.pattern, lo.metric, lo.passive) = ("lo".into(), Some(0), true);
    out.interfaces.push(lo);
    out
}

fn labels(node: usize, first: u32, last_hop: LastHop, algorithms: &[u8]) -> SegmentRouting {
    let sids = algorithms
        .iter()
        .enumerate()
        .map(|(n, algorithm)| PrefixSid {
            prefix: format!("10.8.0.{}/32", node + 1).parse().unwrap(),
            index: (n * 100 + node + 1) as u32,
            algorithm: *algorithm,
            last_hop,
        });
    SegmentRouting {
        global_block: first..=first + 999,
        prefix_sids: sids.collect(),
    }
}

/// Makes a segment for each locator of a router.
fn set_ends(engine: &mut Engine, node: usize, algorithms: &[u8]) {
    let sids = algorithms.iter().map(|algorithm| Sid {
        address: format!("{}1", locator(*algorithm, node)).parse().unwrap(),
        action: SidAction::End,
        next: None,
        psp: true,
    });
    engine.set_sids(sids.collect());
}

impl Sim {
    fn hops_of(&self, node: usize, label: u32) -> Option<Vec<Nexthop>> {
        let entries = self.engines[node].labels.list();
        entries.into_iter().find(|e| e.label == label)?.hops
    }

    /// What a label of a node leads to
    fn label(&self, node: usize, label: u32) -> Option<String> {
        let hops = self.hops_of(node, label)?;
        let hops = hops
            .iter()
            .map(|h| format!("{} {:?}", h.gateway.unwrap(), h.labels));
        Some(hops.collect::<Vec<_>>().join(", "))
    }

    /// Where a packet ends up, if a router no longer has one of its links
    fn follow(&self, from: usize, to: NetAddr, down: usize) -> Result<usize, String> {
        let mut labels: Vec<u32> = Vec::new();
        let (mut at, mut way) = (from, vec![from]);
        for _ in 0..30 {
            let hop = if labels.is_empty() {
                match self.engines[at].routes().get(&to.into()) {
                    Some(route) => route.hops[0].clone(),
                    None => return Ok(at),
                }
            } else {
                let label = labels.remove(0);
                let hops = self.hops_of(at, label);
                match hops.ok_or(format!("{way:?}: no label {label}"))?.first() {
                    Some(hop) => hop.clone(),
                    None => continue,
                }
            };
            labels = [hop.labels, labels].concat();
            let Some(IpAddr::V4(gateway)) = hop.gateway else {
                return Err(format!("{way:?}: no gateway"));
            };
            let [_, _, link, next] = gateway.octets().map(usize::from);
            if link == down && (at == from || next - 1 == from) {
                return Err(format!("{way:?}: link {link} is gone"));
            }
            at = next - 1;
            way.push(at);
        }
        Err(format!("{way:?}: a loop"))
    }
}

#[test]
fn rfc8667_labels_lead_to_prefixes() {
    // 0 is in level 1 only, and 3 in level 2 only.
    let levels = [(1, ONE), (1, Levels::BOTH), (2, Levels::BOTH), (3, TWO)];
    let last_hops = [
        LastHop::Pop,
        LastHop::Pop,
        LastHop::ExplicitNull,
        LastHop::Keep,
    ];
    let all = levels.into_iter().zip(last_hops).enumerate();
    let all = all.map(|(node, ((area, levels), last_hop))| {
        let mut s = with_loopback(node, area, levels);
        let first = 16_000 + node as u32 * 1000;
        s.segment_routing = Some(labels(node, first, last_hop, &[0]));
        s.leak = vec!["10.8.0.4/32".parse().unwrap()];
        s
    });
    let mut sim = Sim::new(all.collect(), &[&[0, 1], &[1, 2, 3], &[2, 3]]);
    sim.set_link(2, false);
    sim.run(12);
    let gone = |sim: &Sim, node, label| sim.label(node, label);
    let some = |s: &str| Some(s.to_string());
    assert_eq!(gone(&sim, 0, 16_001), some(""));
    assert_eq!(gone(&sim, 0, 16_002), some("10.0.0.2 []"));
    // 1 has to look at the label, as it is not the one with the prefix.
    assert_eq!(gone(&sim, 0, 16_004), some("10.0.0.2 [17004]"));
    // Nothing says that 0 may know about it.
    assert_eq!(gone(&sim, 0, 16_003), None);
    assert_eq!(gone(&sim, 1, 17_003), some("10.0.1.3 [0]"));
    assert_eq!(gone(&sim, 1, 17_004), some("10.0.1.4 [19004]"));
    assert_eq!(gone(&sim, 3, 19_001), some("10.0.1.2 [17001]"));
    // Ordinary packets get the labels too.
    let route = |sim: &Sim, node: usize, to| sim.engines[node].routes()[&host(to).into()].clone();
    assert_eq!(route(&sim, 0, 3).hops[0].labels, [17_004]);
    // Links have labels for both address families.
    let entries = sim.engines[1].labels.list().into_iter();
    let links = entries.filter(|e| e.label >= 24_000);
    let links = links.map(|e| e.hops.unwrap()[0].gateway.unwrap().to_string());
    let mut links: Vec<_> = links.collect();
    links.sort();
    assert_eq!(
        links,
        [
            "10.0.0.1",
            "10.0.1.3",
            "10.0.1.4",
            "fe80::1",
            "fe80::1:3",
            "fe80::1:4"
        ]
    );
    // Without the way to it, there is no label for a prefix either.
    sim.set_link(1, false);
    sim.run(12);
    assert_eq!(gone(&sim, 0, 16_004), None);
    assert_eq!(gone(&sim, 3, 19_001), None);
}

#[test]
fn backup_paths_reach_their_destination() {
    // A generator that always gives the same numbers
    let mut state = 1u32;
    let mut random = |n: usize| {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12345);
        (state >> 16) as usize % n
    };
    let (mut protected, mut plain, mut all) = (0, 0, 0);
    for round in 0..8 {
        let nodes = 7;
        let mut links: Vec<Vec<usize>> = (1..nodes).map(|n| vec![random(n), n]).collect();
        for _ in 0..4 {
            let (a, b) = (random(nodes), random(nodes));
            let new = vec![a.min(b), a.max(b)];
            if a != b && !links.contains(&new) {
                links.push(new);
            }
        }
        links.push(vec![0, 3, 5]);
        let metrics: Vec<_> = links.iter().map(|_| 1 + random(12) as u32).collect();
        let engines = (0..nodes).map(|node| {
            let mut s = with_loopback(node, 1, TWO);
            s.fast_reroute = true;
            if round % 2 == 0 {
                s.segment_routing = Some(labels(node, 16_000, LastHop::Pop, &[0]));
            }
            for (link, metric) in metrics.iter().enumerate() {
                let is_link = links[link].len() == 2;
                let mut cfg = s.interfaces[usize::from(!is_link)].clone();
                cfg.pattern = format!("{}{link}", if is_link { 'e' } else { 'n' });
                cfg.metric = Some(*metric);
                s.interfaces.push(cfg);
            }
            // The first one that matches counts.
            s.interfaces.drain(..2);
            s
        });
        let ends: Vec<_> = links.iter().map(|l| &l[..]).collect();
        let mut sim = Sim::new(engines.collect(), &ends);
        sim.run(12);
        for (link, ends) in links.iter().enumerate() {
            let at = ends[0];
            let before = sim.engines[at].routes().clone();
            sim.connect_node(at, Some(link));
            for node in (0..nodes).filter(|n| *n != at) {
                let old = &before[&host(node).into()];
                let is_over = |h: &Nexthop| {
                    let gateway = h.gateway.unwrap().to_string();
                    gateway.starts_with(&format!("10.0.{link}."))
                };
                if old.hops.len() > 1 || !is_over(&old.hops[0]) {
                    continue;
                }
                all += 1;
                let new = sim.engines[at].routes().get(&host(node).into());
                let Some(new) = new.filter(|r| r.ways != old.ways) else {
                    continue;
                };
                protected += 1;
                plain += usize::from(new.ways.keys().any(|w| w.segments.is_empty()));
                let end = sim.follow(at, host(node), link);
                let what = format!("round {round}, {links:?} {metrics:?}, link {link}");
                assert_eq!(end, Ok(node), "{what} from {at}");
            }
            sim.connect_node(at, None);
            sim.run(12);
        }
    }
    println!("{all} routes, {protected} with a backup, {plain} without segments");
    assert!(plain < protected && plain > 0 && protected * 4 > all * 3);
}

#[test]
fn rfc9352_locators_and_backups_in_a_ring() {
    let all = (0..5).map(|node| {
        let mut s = with_loopback(node, 1, TWO);
        s.fast_reroute = true;
        s.algorithms = vec![(128, Some(AlgorithmDefinition::default()))];
        let locators = [0, 128].map(|algorithm| {
            let prefix = format!("{}/48", locator(algorithm, node));
            (prefix.parse().unwrap(), algorithm)
        });
        s.locators = locators.to_vec();
        s
    });
    let mut sim = Sim::new(
        all.collect(),
        &[&[0, 1], &[1, 2], &[2, 3], &[3, 4], &[0, 4]],
    );
    for (node, engine) in sim.engines.iter_mut().enumerate() {
        set_ends(engine, node, &[0, 128]);
    }
    sim.run(20);
    let hop = |sim: &Sim, algorithm| {
        let prefix: NetAddr = format!("{}/48", locator(algorithm, 1)).parse().unwrap();
        sim.engines[0].routes()[&prefix.into()].hops[0].clone()
    };
    assert_eq!(hop(&sim, 128).gateway, Some("fe80::2".parse().unwrap()));
    sim.connect_node(0, Some(0));
    for algorithm in [0, 128] {
        // The last router that the neighbor does not reach through us
        let relay = format!("{}1", locator(algorithm, 2)).parse().unwrap();
        let hop = hop(&sim, algorithm);
        assert_eq!((hop.segments, hop.inserted), (vec![relay], true));
        assert_eq!(hop.gateway, Some("fe80::4:5".parse().unwrap()));
    }
}

#[test]
fn rfc9350_paths_by_other_rules() {
    // 0 - 1 - 3 is fast and 0 - 2 - 3 has the better metric; 4 is in another area.
    let definition = |metric, exclude: &[u16]| AlgorithmDefinition {
        metric,
        exclude: exclude.iter().copied().collect(),
        prefix_metric: true,
        ..AlgorithmDefinition::default()
    };
    let te = |delay, metric, group: u16| LinkTe {
        delay: Some((delay, delay)),
        metric: Some(metric),
        groups: [group].into(),
        ..LinkTe::default()
    };
    let links = [
        te(1, 7, 1),
        te(1, 7, 40),
        te(100, 1, 2),
        te(100, 1, 2),
        te(5, 3, 2),
    ];
    let all = (0..5).map(|node| {
        let (area, levels) = match node {
            3 => (1, Levels::BOTH),
            4 => (1, ONE),
            _ => (2, TWO),
        };
        let mut s = with_loopback(node, area, levels);
        s.leak = vec!["10.8.0.0/16".parse().unwrap(), "fc00::/16".parse().unwrap()];
        s.segment_routing = Some(labels(node, 16_000, LastHop::Pop, &[0, 128, 129]));
        // Only 3 says what they are, and 2 does not know the other one.
        let is_known = |number: &u8| node != 2 || *number == 128;
        let algorithms = [128, 129].into_iter().filter(is_known);
        let algorithms = algorithms.map(|number| {
            let definition = (node == 3).then(|| match number {
                128 => definition(Metric::Delay, &[1]),
                _ => definition(Metric::Te, &[]),
            });
            (number, definition)
        });
        s.algorithms = algorithms.collect();
        let prefix = format!("{}/48", locator(1, node)).parse().unwrap();
        s.locators = vec![(prefix, 128)];
        for (link, te) in links.iter().enumerate() {
            let mut cfg = s.interfaces[0].clone();
            (cfg.pattern, cfg.te) = (format!("e{link}"), te.clone());
            s.interfaces.insert(0, cfg);
        }
        s
    });
    let ends: [&[usize]; 5] = [&[0, 1], &[1, 3], &[0, 2], &[2, 3], &[3, 4]];
    let mut sim = Sim::new(all.collect(), &ends);
    sim.run(30);
    let to = |link: usize, node: usize, label: u32| {
        let label = if label == 0 {
            String::new()
        } else {
            label.to_string()
        };
        Some(format!("10.0.{link}.{} [{label}]", node + 1))
    };
    // The short way does not have the right links for one, and the other cannot use 2.
    let both = [to(0, 1, 16_004), to(2, 2, 16_004)].map(Option::unwrap);
    assert_eq!(sim.label(0, 16_004), Some(both.join(", ")));
    assert_eq!(sim.label(0, 16_104), to(2, 2, 16_104));
    assert_eq!(sim.label(0, 16_204), to(0, 1, 16_204));
    assert_eq!(sim.label(2, 16_204), None);
    // Another level, with its own metrics
    assert_eq!(sim.label(0, 16_105), to(2, 2, 16_105));
    assert_eq!(sim.label(4, 16_101), to(4, 3, 16_101));
    let metric = |sim: &Sim, node: usize, algorithm, to| {
        sim.engines[node].flex[&algorithm][&host(to).into()].metric
    };
    assert_eq!(metric(&sim, 0, 128, 4), 205);
    assert_eq!(metric(&sim, 0, 129, 4), 17);
    assert_eq!(metric(&sim, 4, 128, 0), 205);
    let route = |sim: &Sim, node: usize, to| {
        let prefix: NetAddr = format!("{}/48", locator(1, to)).parse().unwrap();
        Some(sim.engines[node].routes().get(&prefix.into())?.metric)
    };
    assert_eq!(route(&sim, 0, 3), Some(200));
    assert_eq!(route(&sim, 0, 4), Some(205));
    assert_eq!(route(&sim, 4, 0), Some(205));
    // Without a definition, nobody can take part any more.
    sim.engines[3].cfg.algorithms[0].1 = None;
    sim.engines[3].write_later();
    sim.run(20);
    assert_eq!(sim.label(0, 16_104), None);
    assert_eq!(sim.label(0, 16_204), to(0, 1, 16_204));
    assert_eq!(route(&sim, 1, 4), None);
}
