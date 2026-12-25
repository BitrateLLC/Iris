//! What hosts want to hear: IGMP version 3 (RFC 9776) and MLD version 2 (RFC 9777), which are
//! the same but for the format of the messages, and their older versions

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use iris_sys::internet_checksum;

/// More of them than anybody needs on one interface
const MAX_GROUPS: usize = 4096;
const MAX_SOURCES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuerierSettings {
    /// 2 or 3 for IGMP and 1 or 2 for MLD
    pub version: u8,
    pub query_interval: Duration,
    /// How much time hosts have to answer
    pub response_interval: Duration,
    /// How often others are asked whether they still want something that somebody has left
    pub robustness: u8,
    /// The time between that
    pub last_member_interval: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    IsIn,
    IsEx,
    ToIn,
    ToEx,
    Allow,
    Block,
}

/// What a host says about a group
#[derive(Debug, Clone, PartialEq, Eq)]
struct Record {
    kind: Kind,
    group: IpAddr,
    sources: BTreeSet<IpAddr>,
    /// How many versions ago that was a message of its own
    age: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Query {
    /// `None` if it is about all groups
    group: Option<IpAddr>,
    sources: Vec<IpAddr>,
    response: Duration,
    /// Nobody has to change timers because of it.
    is_calm: bool,
    robustness: u8,
    interval: Duration,
    age: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Message {
    Query(Query),
    Report(Vec<Record>),
}

/// A number with 1 bit for "large", 3 bits for the exponent and the rest
fn pack(value: u32, bits: u32) -> u32 {
    let limit = 1 << (bits - 1);
    if value < limit {
        return value;
    }
    let mantissa = bits - 4;
    let exponent = (31 - value.leading_zeros()).saturating_sub(mantissa + 3);
    if exponent > 7 {
        return (1 << bits) - 1;
    }
    let rest = value >> (exponent + 3) & ((1 << mantissa) - 1);
    limit | exponent << mantissa | rest
}

fn unpack(code: u32, bits: u32) -> u32 {
    if code < 1 << (bits - 1) {
        return code;
    }
    let mantissa = bits - 4;
    let exponent = code >> mantissa & 7;
    (code & ((1 << mantissa) - 1) | 1 << mantissa) << (exponent + 3)
}

fn address(data: &[u8], is_v6: bool) -> Option<IpAddr> {
    Some(if is_v6 {
        Ipv6Addr::from(*data.first_chunk::<16>()?).into()
    } else {
        Ipv4Addr::from(*data.first_chunk::<4>()?).into()
    })
}

fn put(out: &mut Vec<u8>, address: IpAddr) {
    match address {
        IpAddr::V4(a) => out.extend(a.octets()),
        IpAddr::V6(a) => out.extend(a.octets()),
    }
}

impl Message {
    fn read(data: &[u8], is_v6: bool) -> Option<Self> {
        // The kernel has looked at the checksum of ICMPv6.
        if !is_v6 && internet_checksum(&[data]) != 0 {
            return None;
        }
        let size = if is_v6 { 16 } else { 4 };
        let number = |at: usize| Some(u16::from_be_bytes(*data.get(at..)?.first_chunk()?));
        let addresses = |at: usize, count: u16| -> Option<Vec<IpAddr>> {
            let all = data.get(at..)?.get(..usize::from(count) * size)?;
            all.chunks_exact(size).map(|a| address(a, is_v6)).collect()
        };
        let old = |kind, age| {
            let group = address(data.get(if is_v6 { 8 } else { 4 }..)?, is_v6)?;
            let sources = BTreeSet::new();
            Some(Self::Report(vec![Record {
                kind,
                group,
                sources,
                age,
            }]))
        };
        match (is_v6, *data.first()?) {
            (false, 0x11) | (true, 130) => {
                let at = if is_v6 { 8 } else { 4 };
                let group = address(data.get(at..)?, is_v6)?;
                let rest = at + size;
                let mut query = Query {
                    group: Some(group).filter(|g| !g.is_unspecified()),
                    sources: Vec::new(),
                    response: if is_v6 {
                        Duration::from_millis(unpack(number(4)?.into(), 16).into())
                    } else {
                        Duration::from_millis(u64::from(unpack(data[1].into(), 8)) * 100)
                    },
                    is_calm: false,
                    robustness: 0,
                    interval: Duration::ZERO,
                    age: 0,
                };
                if data.len() < rest + 4 {
                    query.age = if !is_v6 && data[1] == 0 { 2 } else { 1 };
                    return Some(Self::Query(query));
                }
                query.is_calm = data[rest] & 8 != 0;
                query.robustness = data[rest] & 7;
                query.interval = Duration::from_secs(unpack(data[rest + 1].into(), 8).into());
                query.sources = addresses(rest + 4, number(rest + 2)?)?;
                Some(Self::Query(query))
            }
            (false, 0x12) => old(Kind::IsEx, 2),
            (false, 0x16) | (true, 131) => old(Kind::IsEx, 1),
            (false, 0x17) | (true, 132) => old(Kind::ToIn, 1),
            (false, 0x22) | (true, 143) => {
                let mut records = Vec::new();
                let mut at = 8;
                for _ in 0..number(6)? {
                    let (kind, extra) = (*data.get(at)?, *data.get(at + 1)?);
                    let count = number(at + 2)?;
                    let group = address(data.get(at + 4..)?, is_v6)?;
                    let sources = addresses(at + 4 + size, count)?;
                    at += 4 + size * (1 + usize::from(count)) + usize::from(extra) * 4;
                    let kind = match kind {
                        1 => Kind::IsIn,
                        2 => Kind::IsEx,
                        3 => Kind::ToIn,
                        4 => Kind::ToEx,
                        5 => Kind::Allow,
                        6 => Kind::Block,
                        _ => continue,
                    };
                    records.push(Record {
                        kind,
                        group,
                        sources: sources.into_iter().collect(),
                        age: 0,
                    });
                }
                Some(Self::Report(records))
            }
            _ => None,
        }
    }
}

impl Query {
    fn write(&self, is_v6: bool) -> Vec<u8> {
        let millis = self.response.as_millis() as u32;
        let mut out = if is_v6 {
            let code = if self.age > 0 {
                millis.min(0xffff)
            } else {
                pack(millis, 16)
            };
            let [a, b] = (code as u16).to_be_bytes();
            vec![130, 0, 0, 0, a, b, 0, 0]
        } else {
            let tenths = millis / 100;
            let code = if self.age > 0 {
                tenths.min(255)
            } else {
                pack(tenths, 8)
            };
            vec![0x11, code as u8, 0, 0]
        };
        let nothing: IpAddr = if is_v6 {
            Ipv6Addr::UNSPECIFIED.into()
        } else {
            Ipv4Addr::UNSPECIFIED.into()
        };
        put(&mut out, self.group.unwrap_or(nothing));
        if self.age == 0 {
            let robustness = if self.robustness > 7 {
                0
            } else {
                self.robustness
            };
            out.push(u8::from(self.is_calm) << 3 | robustness);
            out.push(pack(self.interval.as_secs() as u32, 8) as u8);
            out.extend((self.sources.len() as u16).to_be_bytes());
            for source in &self.sources {
                put(&mut out, *source);
            }
        }
        if !is_v6 {
            let sum = internet_checksum(&[&out]);
            out[2..4].copy_from_slice(&sum.to_be_bytes());
        }
        out
    }
}

/// Questions that will be asked again
#[derive(Debug, Clone)]
struct Again {
    at: Instant,
    /// For the group itself
    left: u8,
    /// For its sources
    sources: BTreeMap<IpAddr, u8>,
}

#[derive(Debug, Clone)]
struct Group {
    /// Hosts want everything except for some sources until then. Otherwise, they only want some.
    all_until: Option<Instant>,
    /// Those that are wanted for some time, and those that nobody wants
    sources: BTreeMap<IpAddr, Option<Instant>>,
    /// Until when there are hosts with the last version and the one before
    old: [Option<Instant>; 2],
    again: Option<Again>,
}

impl Group {
    fn is_empty(&self) -> bool {
        self.all_until.is_none() && self.sources.is_empty()
    }

    fn age(&self, now: Instant) -> u8 {
        match self.old {
            [_, Some(until)] if until > now => 2,
            [Some(until), _] if until > now => 1,
            _ => 0,
        }
    }
}

/// What the hosts on an interface want of a group
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Wanted {
    /// They want every source that is not in `except`.
    pub all: bool,
    pub except: BTreeSet<IpAddr>,
    pub sources: BTreeSet<IpAddr>,
}

/// A message to an address on the interface
pub struct Question {
    pub to: IpAddr,
    pub data: Vec<u8>,
}

/// The groups of the hosts on an interface
pub struct Querier {
    cfg: QuerierSettings,
    own: IpAddr,
    /// Another one that asks, and until when it is believed to be there
    other: Option<(IpAddr, Instant)>,
    next_query: Instant,
    /// How many queries are left that come faster than the others
    startup: u8,
    groups: BTreeMap<IpAddr, Group>,
    out: Vec<Question>,
    /// The groups for which something has changed
    changed: BTreeSet<IpAddr>,
    /// What the querier says about these
    robustness: u8,
    query_interval: Duration,
}

impl Querier {
    pub fn new(cfg: QuerierSettings, own: IpAddr, now: Instant) -> Self {
        Self {
            own,
            other: None,
            next_query: now,
            startup: cfg.robustness,
            groups: BTreeMap::new(),
            out: Vec::new(),
            changed: BTreeSet::new(),
            robustness: cfg.robustness,
            query_interval: cfg.query_interval,
            cfg,
        }
    }

    pub fn address(&self) -> IpAddr {
        self.own
    }

    /// Another address, if somebody else asks
    pub fn other_querier(&self) -> Option<IpAddr> {
        self.other.map(|(address, _)| address)
    }

    fn is_v6(&self) -> bool {
        self.own.is_ipv6()
    }

    /// 1 if the older version is configured
    fn age(&self) -> u8 {
        let newest = if self.is_v6() { 2 } else { 3 };
        u8::from(self.cfg.version < newest)
    }

    fn membership_time(&self) -> Duration {
        self.query_interval * self.robustness.into() + self.cfg.response_interval
    }

    fn last_member_time(&self) -> Duration {
        self.cfg.last_member_interval * self.robustness.into()
    }

    /// Where hosts that know the newest version send their reports to
    pub fn reports_group(is_v6: bool) -> IpAddr {
        if is_v6 {
            "ff02::16".parse().expect("valid")
        } else {
            Ipv4Addr::new(224, 0, 0, 22).into()
        }
    }

    fn all_hosts(&self) -> IpAddr {
        if self.is_v6() {
            "ff02::1".parse().expect("valid")
        } else {
            Ipv4Addr::new(224, 0, 0, 1).into()
        }
    }

    pub fn take_questions(&mut self) -> Vec<Question> {
        std::mem::take(&mut self.out)
    }

    pub fn take_changed(&mut self) -> BTreeSet<IpAddr> {
        std::mem::take(&mut self.changed)
    }

    pub fn groups(&self) -> impl Iterator<Item = (IpAddr, Wanted)> {
        self.groups
            .keys()
            .map(|group| (*group, self.wanted(*group)))
    }

    pub fn wanted(&self, group: IpAddr) -> Wanted {
        let Some(group) = self.groups.get(&group) else {
            return Wanted::default();
        };
        let with = |is_wanted: bool| {
            let sources = group.sources.iter();
            let sources = sources.filter(move |(_, until)| until.is_some() == is_wanted);
            sources.map(|(source, _)| *source).collect()
        };
        Wanted {
            all: group.all_until.is_some(),
            except: with(false),
            sources: with(true),
        }
    }

    pub fn receive(&mut self, from: IpAddr, data: &[u8], now: Instant) {
        match Message::read(data, self.is_v6()) {
            Some(Message::Query(query)) => self.hear_query(from, &query, now),
            Some(Message::Report(records)) => {
                for record in records {
                    self.hear_record(record, now);
                }
            }
            None => {}
        }
    }

    fn hear_query(&mut self, from: IpAddr, query: &Query, now: Instant) {
        if from.is_unspecified() || from == self.own {
            return;
        }
        if from < self.own {
            // The one with the lowest address asks.
            if query.robustness != 0 {
                self.robustness = query.robustness;
            }
            if !query.interval.is_zero() {
                self.query_interval = query.interval;
            }
            let interval = self.query_interval * self.robustness.into();
            self.other = Some((from, now + interval + self.cfg.response_interval / 2));
        }
        // Somebody has asked who still wants this, and we shall see it as well.
        if let (Some(address), false) = (query.group, query.is_calm)
            && let Some(group) = self.groups.get_mut(&address)
        {
            let end = now + query.response * self.robustness.into();
            if query.sources.is_empty() {
                group.all_until = group.all_until.map(|t| t.min(end));
            }
            for source in &query.sources {
                if let Some(Some(until)) = group.sources.get_mut(source) {
                    *until = end.min(*until);
                }
            }
        }
    }

    /// The tables in section 6.4 of RFC 9776
    fn hear_record(&mut self, mut record: Record, now: Instant) {
        let address = record.group;
        let is_local = match address {
            IpAddr::V4(g) => g.octets()[..3] == [224, 0, 0],
            // Nothing with a scope of the link or less gets anywhere.
            IpAddr::V6(g) => g.octets()[1] & 0xf <= 2,
        };
        if !address.is_multicast() || is_local || record.sources.len() > MAX_SOURCES {
            return;
        }
        let is_known = self.groups.contains_key(&address);
        let is_leaving = matches!(record.kind, Kind::ToIn | Kind::IsIn | Kind::Allow)
            && record.sources.is_empty()
            || record.kind == Kind::Block;
        if !is_known && (is_leaving || self.groups.len() >= MAX_GROUPS) {
            return;
        }
        let (time, last) = (now + self.membership_time(), self.last_member_time());
        let old_age = self.age();
        let group = self.groups.entry(address).or_insert_with(|| Group {
            all_until: None,
            sources: BTreeMap::new(),
            old: [None; 2],
            again: None,
        });
        if record.kind == Kind::IsEx && record.age > 0 {
            group.old[usize::from(record.age) - 1] = Some(time);
        }
        match group.age(now).max(old_age) {
            // Hosts of the first version would not hear that others leave.
            2 if record.kind == Kind::ToIn && record.sources.is_empty() => return,
            1 | 2 => match record.kind {
                // Others may stop to report, so that this does not say anything.
                Kind::Block => return,
                Kind::ToEx => record.sources.clear(),
                _ => {}
            },
            _ => {}
        }
        let named = record.sources;
        let mut ask_sources = BTreeSet::new();
        let mut ask_group = false;
        let wanted: BTreeSet<IpAddr> = {
            let wanted = group.sources.iter().filter(|(_, until)| until.is_some());
            wanted.map(|(source, _)| *source).collect()
        };
        match record.kind {
            Kind::IsIn | Kind::Allow | Kind::ToIn => {
                for source in &named {
                    group.sources.insert(*source, Some(time));
                }
                if record.kind == Kind::ToIn {
                    ask_sources = &wanted - &named;
                    ask_group = group.all_until.is_some();
                }
            }
            Kind::Block => {
                let ended = group.all_until;
                for source in &named {
                    match group.sources.get(source) {
                        // Nobody wants it.
                        Some(None) => {}
                        Some(Some(_)) => _ = ask_sources.insert(*source),
                        None if ended.is_some() => {
                            group.sources.insert(*source, ended);
                            ask_sources.insert(*source);
                        }
                        None => {}
                    }
                }
            }
            Kind::IsEx | Kind::ToEx => {
                let was_all = group.all_until;
                group.sources.retain(|source, _| named.contains(source));
                for source in &named {
                    let until = match (was_all, record.kind) {
                        (None, _) => None,
                        (Some(_), Kind::IsEx) => Some(time),
                        (Some(until), _) => Some(until),
                    };
                    group.sources.entry(*source).or_insert(until);
                }
                if record.kind == Kind::ToEx {
                    let still = group.sources.iter().filter(|(_, until)| until.is_some());
                    ask_sources = still.map(|(source, _)| *source).collect();
                }
                group.all_until = Some(time);
            }
        }
        self.changed.insert(address);
        if self.other.is_some() || !ask_group && ask_sources.is_empty() {
            return;
        }
        let robustness = self.robustness;
        let group = self.groups.get_mut(&address).expect("it was there");
        let end = now + last;
        let again = group.again.get_or_insert_with(|| Again {
            at: now,
            left: 0,
            sources: BTreeMap::new(),
        });
        again.at = now;
        if ask_group {
            again.left = robustness;
            group.all_until = group.all_until.map(|t| t.min(end));
        }
        for source in ask_sources {
            if let Some(Some(until)) = group.sources.get_mut(&source) {
                *until = end.min(*until);
                again.sources.insert(source, robustness);
            }
        }
    }

    fn ask(&mut self, group: Option<IpAddr>, sources: Vec<IpAddr>, is_calm: bool, age: u8) {
        let query = Query {
            group,
            sources,
            response: if group.is_some() {
                self.cfg.last_member_interval
            } else {
                self.cfg.response_interval
            },
            is_calm,
            robustness: self.cfg.robustness,
            interval: self.cfg.query_interval,
            age: age.min(1),
        };
        self.out.push(Question {
            to: group.unwrap_or(self.all_hosts()),
            data: query.write(self.is_v6()),
        });
    }

    pub fn tick(&mut self, now: Instant) {
        if self.other.is_some_and(|(_, until)| until <= now) {
            self.other = None;
            self.robustness = self.cfg.robustness;
            self.query_interval = self.cfg.query_interval;
            self.next_query = now;
        }
        if self.other.is_none() && self.next_query <= now {
            self.ask(None, Vec::new(), false, self.age());
            let mut interval = self.cfg.query_interval;
            if self.startup > 1 {
                self.startup -= 1;
                interval /= 4;
            }
            self.next_query = now + interval;
        }
        self.ask_again(now);
        let changed = &mut self.changed;
        self.groups.retain(|address, group| {
            let before = (group.all_until.is_some(), group.sources.len());
            let ended = |until: &Option<Instant>| until.is_some_and(|t| t <= now);
            let mut is_changed = false;
            if ended(&group.all_until) {
                group.all_until = None;
                group.sources.retain(|_, until| until.is_some());
            }
            if group.all_until.is_some() {
                for until in group.sources.values_mut().filter(|until| ended(until)) {
                    *until = None;
                    is_changed = true;
                }
            } else {
                group.sources.retain(|_, until| !ended(until));
            }
            if is_changed || before != (group.all_until.is_some(), group.sources.len()) {
                changed.insert(*address);
            }
            !group.is_empty()
        });
    }

    fn ask_again(&mut self, now: Instant) {
        let end = now + self.last_member_time();
        let mut questions = Vec::new();
        for (address, group) in &mut self.groups {
            let age = group.age(now);
            let Some(again) = &mut group.again else {
                continue;
            };
            if self.other.is_some() {
                group.again = None;
                continue;
            }
            if again.at > now {
                continue;
            }
            again.at = now + self.cfg.last_member_interval;
            if again.left > 0 {
                again.left -= 1;
                // Somebody has already said that they want it.
                let is_calm = group.all_until.is_some_and(|t| t > end);
                questions.push((*address, Vec::new(), is_calm, age));
            }
            let mut sources = [Vec::new(), Vec::new()];
            again.sources.retain(|source, left| {
                *left -= 1;
                if let Some(Some(until)) = group.sources.get(source) {
                    sources[usize::from(*until > end)].push(*source);
                }
                *left > 0
            });
            for (is_calm, sources) in [false, true].into_iter().zip(sources) {
                // So many fit into a packet.
                for some in sources.chunks(60) {
                    questions.push((*address, some.to_vec(), is_calm, age));
                }
            }
            if again.left == 0 && again.sources.is_empty() {
                group.again = None;
            }
        }
        let own = self.age();
        for (group, sources, is_calm, age) in questions {
            self.ask(Some(group), sources, is_calm, age.max(own));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn report(kind: u8, group: &str, sources: &[&str]) -> Vec<u8> {
        let group = ip(group);
        let mut out = vec![
            if group.is_ipv6() { 143 } else { 0x22 },
            0,
            0,
            0,
            0,
            0,
            0,
            1,
        ];
        out.extend([kind, 0, 0, sources.len() as u8]);
        put(&mut out, group);
        sources.iter().for_each(|s| put(&mut out, ip(s)));
        if group.is_ipv4() {
            let sum = internet_checksum(&[&out]);
            out[2..4].copy_from_slice(&sum.to_be_bytes());
        }
        out
    }

    fn settings() -> QuerierSettings {
        QuerierSettings {
            version: 3,
            query_interval: Duration::from_secs(125),
            response_interval: Duration::from_secs(10),
            robustness: 2,
            last_member_interval: Duration::from_secs(1),
        }
    }

    fn read(question: &Question) -> Query {
        match Message::read(&question.data, question.to.is_ipv6()) {
            Some(Message::Query(query)) => query,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn numbers() {
        for value in [0, 100, 127, 128, 1000, 31744] {
            assert!(unpack(pack(value, 8), 8) <= value);
            assert!(unpack(pack(value, 8), 8) * 17 >= value * 16);
        }
        assert_eq!(unpack(pack(40_000, 16), 16), 40_000);
        assert_eq!(unpack(0xff, 8), 31744);
    }

    #[test]
    fn rfc9776_reports() {
        for (g, a, b, own, host) in [
            ("239.1.1.1", "10.0.0.1", "10.0.0.2", "10.9.0.5", "10.9.0.9"),
            (
                "ff0e::1",
                "2001:db8::1",
                "2001:db8::2",
                "fe80::5",
                "fe80::9",
            ),
        ] {
            let mut now = Instant::now();
            let mut q = Querier::new(settings(), ip(own), now);
            let set = |all: &[&str]| all.iter().map(|s| ip(s)).collect::<BTreeSet<_>>();
            let wanted = |all, except: &[&str], sources: &[&str]| Wanted {
                all,
                except: set(except),
                sources: set(sources),
            };
            q.tick(now);
            let first = q.take_questions();
            assert_eq!((first.len(), read(&first[0]).group), (1, None));
            // IS_IN and ALLOW
            q.receive(ip(host), &report(1, g, &[a]), now);
            q.receive(ip(host), &report(5, g, &[b]), now);
            assert_eq!(q.wanted(ip(g)), wanted(false, &[], &[a, b]));
            // BLOCK asks before it goes.
            q.receive(ip(host), &report(6, g, &[a]), now);
            for _ in 0..2 {
                q.tick(now);
                let asked = read(&q.take_questions()[0]);
                assert_eq!((asked.group, asked.sources), (Some(ip(g)), vec![ip(a)]));
                now += Duration::from_secs(1);
            }
            q.tick(now);
            assert_eq!(q.wanted(ip(g)), wanted(false, &[], &[b]));
            // Everything but a, but somebody wants that: both have to be there.
            q.receive(ip(host), &report(4, g, &[a]), now);
            assert_eq!(q.wanted(ip(g)), wanted(true, &[a], &[]));
            q.receive(ip(host), &report(5, g, &[a]), now);
            assert_eq!(q.wanted(ip(g)), wanted(true, &[], &[a]));
            // TO_IN({}) is a leave; nobody answers.
            q.receive(ip(host), &report(3, g, &[]), now);
            q.tick(now);
            assert!(read(&q.take_questions()[0]).sources.is_empty());
            q.tick(now + Duration::from_secs(2));
            assert_eq!(q.wanted(ip(g)), Wanted::default());
            assert!(q.groups.is_empty());
        }
    }

    #[test]
    fn older_versions_and_other_queriers() {
        let now = Instant::now();
        let mut q = Querier::new(settings(), ip("10.9.0.5"), now);
        let old = |kind: u8| {
            let mut out = vec![kind, 0, 0, 0, 239, 1, 1, 1];
            let sum = internet_checksum(&[&out]);
            out[2..4].copy_from_slice(&sum.to_be_bytes());
            out
        };
        let (group, host) = (ip("239.1.1.1"), ip("10.9.0.9"));
        q.receive(host, &old(0x16), now);
        assert!(q.wanted(group).all);
        // Others with version 2 say nothing if they have heard that report.
        q.receive(host, &report(6, "239.1.1.1", &["10.0.0.1"]), now);
        assert!(q.wanted(group).sources.is_empty());
        q.receive(host, &old(0x17), now);
        q.tick(now);
        let asked = q.take_questions();
        assert_eq!((read(&asked[1]).age, asked[1].to), (1, group));
        q.receive(host, &old(0x16), now);
        q.tick(now + Duration::from_secs(5));
        assert!(q.wanted(group).all);
        // Somebody with a lower address asks for us.
        let theirs = Query {
            group: None,
            sources: Vec::new(),
            response: Duration::from_secs(10),
            is_calm: false,
            robustness: 2,
            interval: Duration::from_secs(20),
            age: 0,
        };
        q.take_questions();
        q.receive(ip("10.9.0.1"), &theirs.write(false), now);
        q.tick(now + Duration::from_secs(40));
        assert!(q.take_questions().is_empty());
        q.tick(now + Duration::from_secs(46));
        assert_eq!(q.take_questions().len(), 1);
        // Broken ones
        for end in 0..12 {
            q.receive(host, &report(4, "239.1.1.1", &["10.0.0.1"])[..end], now);
        }
    }
}
