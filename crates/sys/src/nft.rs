//! Flow specifications as a table of nftables, written as one transaction so that no packet ever
//! sees half of it.

use std::net::IpAddr;

use iris_types::{FlowActions, FlowField, FlowPart, FlowPrefix, FlowRule, FlowTest};
use netlink_sys::{Socket, SocketAddr};

use crate::bridge::BridgeFilter;
use crate::{FlowFilter, SysError};
use crate::tcp_auth::set_option;

const TABLE: &str = "iris-flow";
/// The chain that all packets start in
const START: &str = "start";
/// After what others do in `raw`, before the decision where a packet goes
const PRIORITY: i32 = -150;

/// Rules of nftables for one flow specification, and expressions in one of those
const MAX_ALTERNATIVES: usize = 64;
const MAX_EXPRESSIONS: usize = 128;

/// The kernel cannot limit traffic to higher rates, and rejects them.
const MAX_BYTES: u64 = 18_000_000_000;
const MAX_PACKETS: u64 = 100_000_000;

const SOL_SOCKET: i32 = 1;
/// Not limited by what the system allows for others
const SO_SNDBUFFORCE: i32 = 32;
const MIN_BUFFER: i32 = 1 << 18;

const NETLINK_NETFILTER: isize = 12;
const BATCH_BEGIN: u16 = 16;
const BATCH_END: u16 = 17;
const NEW_TABLE: u16 = 0xa00;
const DELETE_TABLE: u16 = 0xa02;
const NEW_CHAIN: u16 = 0xa03;
const NEW_RULE: u16 = 0xa06;
const NLMSG_ERROR: u16 = 2;
const REQUEST: u16 = 1;
const ACK: u16 = 4;
const CREATE: u16 = 0x400;
const APPEND: u16 = 0x800;
const NESTED: u16 = 0x8000;

const INET: u8 = 1;
const IPV4: u8 = 2;
const IPV6: u8 = 10;

/// Where to load bytes from
const NETWORK: u32 = 1;
const TRANSPORT: u32 = 2;

const META_MARK: u32 = 3;
const META_LINK_TYPE: u32 = 8;
const META_FAMILY: u32 = 15;
const META_PROTOCOL: u32 = 16;

const TCP: u64 = 6;
const UDP: u64 = 17;

const DROP: i32 = 0;
const ACCEPT: i32 = 1;
const JUMP: i32 = -3;

/// Netlink attributes
#[derive(Clone, Default)]
struct Attrs(Vec<u8>);

impl Attrs {
    fn bytes(mut self, kind: u16, value: &[u8]) -> Self {
        self.0.extend((value.len() as u16 + 4).to_ne_bytes());
        self.0.extend(kind.to_ne_bytes());
        self.0.extend(value);
        self.0.resize(self.0.len().next_multiple_of(4), 0);
        self
    }

    fn number(self, kind: u16, value: u32) -> Self {
        self.bytes(kind, &value.to_be_bytes())
    }

    fn long(self, kind: u16, value: u64) -> Self {
        self.bytes(kind, &value.to_be_bytes())
    }

    fn text(self, kind: u16, value: &str) -> Self {
        self.bytes(kind, &[value.as_bytes(), &[0]].concat())
    }

    fn nested(self, kind: u16, inner: &Self) -> Self {
        self.bytes(kind | NESTED, &inner.0)
    }

    /// A constant to compare with
    fn data(self, kind: u16, value: &[u8]) -> Self {
        self.nested(kind, &Self::default().bytes(1, value))
    }
}

/// Expressions of a rule
#[derive(Clone, Default)]
struct Expressions {
    attrs: Attrs,
    count: usize,
}

impl Expressions {
    fn add(&mut self, name: &str, data: &Attrs) {
        let expression = Attrs::default().text(1, name).nested(2, data);
        self.attrs = std::mem::take(&mut self.attrs).nested(1, &expression);
        self.count += 1;
    }

    fn load_meta(&mut self, key: u32) {
        self.add("meta", &Attrs::default().number(1, 1).number(2, key));
    }

    fn set_mark(&mut self, mark: u32) {
        let value = Attrs::default().number(1, 1);
        self.add("immediate", &value.data(2, &mark.to_ne_bytes()));
        self.add("meta", &Attrs::default().number(2, META_MARK).number(3, 1));
    }

    /// Loads bytes of a header. The rule does not match if there are none.
    fn load(&mut self, header: u32, offset: u32, len: u32) {
        let data = Attrs::default().number(1, 1).number(2, header);
        self.add("payload", &data.number(3, offset).number(4, len));
    }

    /// Loads a field of the fragment header of IPv6, or whether there is one.
    fn load_fragment(&mut self, is_there: bool) {
        let data = Attrs::default().number(1, 1).bytes(2, &[44]);
        let (offset, len) = if is_there { (0, 1) } else { (2, 2) };
        let data = data.number(3, offset).number(4, len);
        self.add("exthdr", &data.number(5, is_there.into()));
    }

    /// Clears the bits that are not in `mask`, then flips those in `flip`.
    fn change_bits(&mut self, mask: &[u8], flip: &[u8]) {
        let data = Attrs::default().number(1, 1).number(2, 1);
        let data = data.number(3, mask.len() as u32);
        self.add("bitwise", &data.data(4, mask).data(5, flip));
    }

    fn mask(&mut self, mask: &[u8]) {
        self.change_bits(mask, &vec![0; mask.len()]);
    }

    fn compare(&mut self, equal: bool, value: &[u8]) {
        let data = Attrs::default().number(1, 1).number(2, (!equal).into());
        self.add("cmp", &data.data(3, value));
    }

    fn within(&mut self, inside: bool, from: &[u8], to: &[u8]) {
        if from == to {
            return self.compare(inside, from);
        }
        let data = Attrs::default().number(1, 1).number(2, (!inside).into());
        self.add("range", &data.data(3, from).data(4, to));
    }

    /// What was loaded has to be in one of the ranges, which are in order. `bytes` makes a value
    /// look like the one in the packet.
    fn in_ranges(&mut self, ranges: &Ranges, max: u64, bytes: impl Fn(u64) -> Vec<u8>) {
        if let [(from, to)] = ranges[..] {
            if (from, to) != (0, max) {
                self.within(true, &bytes(from), &bytes(to));
            }
            return;
        }
        // It must not be in any of the gaps.
        let mut next = 0;
        for &(from, to) in ranges {
            if from > next {
                self.within(false, &bytes(next), &bytes(from - 1));
            }
            next = to + 1;
        }
        if next <= max {
            self.within(false, &bytes(next), &bytes(max));
        }
    }

    fn verdict(&mut self, code: i32, chain: Option<&str>) {
        let mut verdict = Attrs::default().bytes(1, &code.to_be_bytes());
        if let Some(chain) = chain {
            verdict = verdict.text(2, chain);
        }
        let data = Attrs::default().nested(2, &verdict);
        self.add("immediate", &Attrs::default().number(1, 0).nested(2, &data));
    }

    /// The rest of the rule is only for packets beyond the rate.
    fn beyond(&mut self, rate: u64, bytes: bool) {
        // One second's worth of packets, but at least a few: the limit applies to whole ones.
        let burst = if bytes { 4500 } else { rate.clamp(1, 10_000) };
        let data = Attrs::default().long(1, rate).long(2, 1);
        let data = data.number(3, burst as u32).number(4, bytes.into());
        self.add("limit", &data.number(5, 1));
    }

    fn set_dscp(&mut self, v6: bool, dscp: u8) {
        self.load(NETWORK, 0, 2);
        // The field is not at the same place in both headers.
        let shift = if v6 { 6 } else { 2 };
        let mask = !(0x3f_u16 << shift);
        let flip = u16::from(dscp) << shift;
        self.change_bits(&mask.to_be_bytes(), &flip.to_be_bytes());
        let data = Attrs::default().number(5, 1).number(2, NETWORK);
        let data = data.number(3, 0).number(4, 2);
        // The kernel corrects the checksum in the header of IPv4.
        let checksum = if v6 { (0, 0) } else { (1, 10) };
        self.add("payload", &data.number(6, checksum.0).number(7, checksum.1));
    }
}

type Ranges = Vec<(u64, u64)>;

/// The values up to `max` that pass the tests
fn ranges_of(tests: &[FlowTest], max: u64) -> Ranges {
    let mut all: Ranges = Vec::new();
    let mut tests = tests.iter().peekable();
    while let Some(first) = tests.next() {
        let mut group = ranges_of_one(*first, max);
        while let Some(test) = tests.next_if(|t| t.and) {
            let other = ranges_of_one(*test, max);
            let pairs = group.iter().flat_map(|a| other.iter().map(move |b| (a, b)));
            let common = pairs.map(|(a, b)| (a.0.max(b.0), a.1.min(b.1)));
            group = common.filter(|(from, to)| from <= to).collect();
        }
        all.extend(group);
    }
    all.sort_unstable();
    let mut merged: Ranges = Vec::new();
    for (from, to) in all {
        match merged.last_mut() {
            Some(last) if from <= last.1.saturating_add(1) => last.1 = last.1.max(to),
            _ => merged.push((from, to)),
        }
    }
    merged
}

fn ranges_of_one(test: FlowTest, max: u64) -> Ranges {
    let (less, equal, greater) = test.accepts();
    let value = test.value;
    let mut ranges = Vec::new();
    if less && value > 0 {
        ranges.push((0, (value - 1).min(max)));
    }
    if equal && value <= max {
        ranges.push((value, value));
    }
    if greater && value < max {
        ranges.push((value + 1, max));
    }
    ranges
}

/// Whether bits pass tests, of which one with all that belong to it is enough
fn accepts(tests: &[FlowTest], bits: u64) -> bool {
    let mut any = false;
    let mut group = false;
    for test in tests {
        let (all, not) = test.bit_mode();
        let found = bits & test.value;
        let passed = (if all { found == test.value } else { found != 0 }) != not;
        if test.and {
            group &= passed;
        } else {
            any |= group;
            group = passed;
        }
    }
    any | group
}

/// The rules of nftables that together match the packets of a flow specification. Several if a
/// packet can match in different ways; none if it cannot at all.
struct Matcher {
    v6: bool,
    alternatives: Vec<Expressions>,
}

impl Matcher {
    fn all(&mut self, add: impl Fn(&mut Expressions)) {
        self.alternatives.iter_mut().for_each(add);
    }

    /// One of these has to match, too.
    fn one_of(&mut self, ways: &[&dyn Fn(&mut Expressions)]) {
        let old = std::mem::take(&mut self.alternatives);
        self.alternatives = old
            .iter()
            .flat_map(|before| {
                ways.iter().map(|add| {
                    let mut expressions = before.clone();
                    add(&mut expressions);
                    expressions
                })
            })
            .collect();
    }

    fn protocol(&mut self, ranges: &Ranges) {
        if ranges.is_empty() {
            self.alternatives.clear();
        }
        self.all(|e| {
            e.load_meta(META_PROTOCOL);
            e.in_ranges(ranges, 0xff, |v| vec![v as u8]);
        });
    }

    fn prefix(&mut self, prefix: FlowPrefix, source: bool) {
        if prefix.len == 0 {
            return;
        }
        let bytes = |address: IpAddr| match address {
            IpAddr::V4(a) => a.octets().to_vec(),
            IpAddr::V6(a) => a.octets().to_vec(),
        };
        let (offset, len) = match (self.v6, source) {
            (false, true) => (12, 4),
            (false, false) => (16, 4),
            (true, true) => (8, 16),
            (true, false) => (24, 16),
        };
        self.all(|e| {
            e.load(NETWORK, offset, len);
            e.mask(&bytes(prefix.mask()));
            e.compare(true, &bytes(prefix.address));
        });
    }

    fn tests(&mut self, field: FlowField, tests: &[FlowTest]) {
        let icmp = if self.v6 { 58 } else { 1 };
        match field {
            FlowField::Port | FlowField::DestinationPort | FlowField::SourcePort => {
                self.protocol(&vec![(TCP, TCP), (UDP, UDP)]);
            }
            FlowField::IcmpType | FlowField::IcmpCode => self.protocol(&vec![(icmp, icmp)]),
            FlowField::TcpFlags => return self.tcp_flags(tests),
            FlowField::Fragment => return self.fragment(tests),
            FlowField::Protocol => return self.protocol(&ranges_of(tests, 0xff)),
            FlowField::Length | FlowField::Dscp | FlowField::FlowLabel => {}
        }
        let mut max = field.max();
        let mut ranges = ranges_of(tests, max);
        if self.v6 && field == FlowField::Length {
            // The header does not count itself.
            const HEADER: u64 = 40;
            max -= HEADER;
            ranges.retain(|(_, to)| *to >= HEADER);
            for (from, to) in &mut ranges {
                *from = from.saturating_sub(HEADER);
                *to -= HEADER;
            }
        }
        if ranges.is_empty() {
            self.alternatives.clear();
        }
        let v6 = self.v6;
        let check = |header, offset, len: u32, mask: Option<u32>, shift: u32| {
            let ranges = &ranges;
            move |e: &mut Expressions| {
                let bytes = |value: u32| value.to_be_bytes()[4 - len as usize..].to_vec();
                e.load(header, offset, len);
                if let Some(mask) = mask {
                    e.mask(&bytes(mask));
                }
                e.in_ranges(ranges, max, |v| bytes((v as u32) << shift));
            }
        };
        let port = |offset| check(TRANSPORT, offset, 2, None, 0);
        match field {
            FlowField::Port => self.one_of(&[&port(0), &port(2)]),
            FlowField::SourcePort => self.all(port(0)),
            FlowField::DestinationPort => self.all(port(2)),
            FlowField::IcmpType => self.all(check(TRANSPORT, 0, 1, None, 0)),
            FlowField::IcmpCode => self.all(check(TRANSPORT, 1, 1, None, 0)),
            FlowField::Length => self.all(check(NETWORK, if v6 { 4 } else { 2 }, 2, None, 0)),
            FlowField::Dscp if v6 => self.all(check(NETWORK, 0, 2, Some(0xfc0), 6)),
            FlowField::Dscp => self.all(check(NETWORK, 1, 1, Some(0xfc), 2)),
            FlowField::FlowLabel => self.all(check(NETWORK, 0, 4, Some(0xf_ffff), 0)),
            FlowField::Protocol | FlowField::TcpFlags | FlowField::Fragment => {}
        }
    }

    fn tcp_flags(&mut self, tests: &[FlowTest]) {
        self.protocol(&vec![(TCP, TCP)]);
        let mut groups: Vec<&[FlowTest]> = Vec::new();
        for (i, test) in tests.iter().enumerate() {
            if !test.and {
                let len = tests[i + 1..].iter().take_while(|t| t.and).count();
                groups.push(&tests[i..=i + len]);
            }
        }
        let ways = groups.iter().map(|group| {
            move |e: &mut Expressions| {
                for test in *group {
                    let (all, not) = test.bit_mode();
                    let value = (test.value as u16).to_be_bytes();
                    e.load(TRANSPORT, 12, 2);
                    // The offset of the data is next to the flags.
                    e.mask(&[value[0] & 0xf, value[1]]);
                    if all {
                        e.compare(!not, &value);
                    } else {
                        e.compare(not, &[0, 0]);
                    }
                }
            }
        });
        let ways: Vec<_> = ways.collect();
        let ways: Vec<_> = ways
            .iter()
            .map(|w| w as &dyn Fn(&mut Expressions))
            .collect();
        self.one_of(&ways);
    }

    fn fragment(&mut self, tests: &[FlowTest]) {
        const DONT: u64 = 1;
        const LATER: u64 = 2;
        const FIRST: u64 = 4;
        const LAST: u64 = 8;
        // The bits for all that a packet can be, with what its header has to say for that: the
        // flags, and whether the offset is 0
        let kinds = [
            (0, 0x0000, true),
            (DONT, 0x4000, true),
            (FIRST, 0x2000, true),
            (FIRST | DONT, 0x6000, true),
            (LATER | LAST, 0x0000, false),
            (LATER | LAST | DONT, 0x4000, false),
            (LATER, 0x2000, false),
            (LATER | DONT, 0x6000, false),
        ];
        let v6 = self.v6;
        let possible = kinds.iter().filter(|(bits, ..)| !v6 || bits & DONT == 0);
        let (fine, bad): (Vec<_>, Vec<_>) = possible.partition(|(bits, ..)| accepts(tests, *bits));
        if bad.is_empty() {
            return;
        }
        let way = |flags: u16, is_start: bool| {
            move |e: &mut Expressions| {
                let load = |e: &mut Expressions| match v6 {
                    true => e.load_fragment(false),
                    false => e.load(NETWORK, 6, 2),
                };
                if v6 && (flags, is_start) == (0, true) {
                    e.load_fragment(true);
                    return e.compare(true, &[0]);
                }
                let (flag_mask, offset_mask, flags) = match v6 {
                    true => (1_u16, 0xfff8_u16, u16::from(flags != 0)),
                    false => (0x6000, 0x1fff, flags),
                };
                load(e);
                e.mask(&flag_mask.to_be_bytes());
                e.compare(true, &flags.to_be_bytes());
                load(e);
                e.mask(&offset_mask.to_be_bytes());
                e.compare(is_start, &[0, 0]);
            }
        };
        let ways = fine
            .iter()
            .map(|(_, flags, is_start)| way(*flags, *is_start));
        let ways: Vec<_> = ways.collect();
        let ways: Vec<_> = ways
            .iter()
            .map(|w| w as &dyn Fn(&mut Expressions))
            .collect();
        self.one_of(&ways);
    }
}

/// `None` if this is too much for nftables
fn matchers(rule: &FlowRule) -> Option<Vec<Expressions>> {
    let v6 = rule.is_v6();
    let mut start = Expressions::default();
    start.load_meta(META_FAMILY);
    start.compare(true, &[if v6 { IPV6 } else { IPV4 }]);
    let mut matcher = Matcher {
        v6,
        alternatives: vec![start],
    };
    for part in rule.parts() {
        match part {
            FlowPart::Destination(prefix) => matcher.prefix(prefix, false),
            FlowPart::Source(prefix) => matcher.prefix(prefix, true),
            FlowPart::Tests(field, tests) => matcher.tests(field, &tests),
        }
        if matcher.alternatives.len() > MAX_ALTERNATIVES {
            return None;
        }
    }
    let alternatives = matcher.alternatives;
    // One more for the verdict
    let fits = alternatives.iter().all(|e| e.count < MAX_EXPRESSIONS);
    fits.then_some(alternatives)
}

/// What happens to the packets of a flow specification
fn reactions(v6: bool, actions: &FlowActions, mark: Option<u32>) -> Vec<Expressions> {
    let mut rules = Vec::new();
    let mut add = |fill: &dyn Fn(&mut Expressions)| {
        let mut rule = Expressions::default();
        fill(&mut rule);
        rules.push(rule);
    };
    add(&|e| {
        e.add("counter", &Attrs::default());
        if actions.sample {
            e.add("log", &Attrs::default().text(2, "iris-flow: "));
        }
        if actions.discards() {
            e.verdict(DROP, None);
        }
    });
    if actions.discards() {
        return rules;
    }
    for (rate, bytes, max) in [
        (actions.rate, true, MAX_BYTES),
        (actions.packet_rate, false, MAX_PACKETS),
    ] {
        if let Some(rate) = rate.filter(|rate| *rate <= max) {
            add(&|e| {
                e.beyond(rate, bytes);
                e.verdict(DROP, None);
            });
        }
    }
    if let Some(dscp) = actions.dscp {
        add(&|e| e.set_dscp(v6, dscp));
    }
    if let Some(mark) = mark {
        add(&|e| e.set_mark(mark));
    }
    if !actions.go_on {
        add(&|e| e.verdict(ACCEPT, None));
    }
    rules
}

/// Netlink messages with ascending numbers
#[derive(Default)]
struct Batch {
    bytes: Vec<u8>,
    count: u32,
}

impl Batch {
    fn message(&mut self, kind: u16, flags: u16, family: u8, id: u16, attrs: &Attrs) {
        let len = 20 + attrs.0.len() as u32;
        self.bytes.extend(len.to_ne_bytes());
        self.bytes.extend(kind.to_ne_bytes());
        self.bytes.extend((REQUEST | flags).to_ne_bytes());
        self.bytes.extend(self.count.to_ne_bytes());
        self.bytes.extend([0; 4]);
        self.bytes.extend([family, 0]);
        self.bytes.extend(id.to_be_bytes());
        self.bytes.extend(&attrs.0);
        self.count += 1;
    }

    fn rule(&mut self, chain: &str, expressions: &Expressions) {
        self.rule_in(TABLE, chain, expressions);
    }

    fn rule_in(&mut self, table: &str, chain: &str, expressions: &Expressions) {
        self.rule_for(INET, table, chain, expressions);
    }

    fn rule_for(&mut self, family: u8, table: &str, chain: &str, expressions: &Expressions) {
        let attrs = Attrs::default().text(1, table).text(2, chain);
        let attrs = attrs.nested(4, &expressions.attrs);
        self.message(NEW_RULE, CREATE | APPEND, family, 0, &attrs);
    }
}

/// The transaction that replaces the table, or removes it without rules; and the rules that
/// nftables cannot express.
fn transaction(rules: Option<&[FlowFilter]>) -> (Batch, Vec<FlowRule>) {
    let mut batch = Batch::default();
    let mut left_out = Vec::new();
    let table = Attrs::default().text(1, TABLE);
    batch.message(BATCH_BEGIN, 0, 0, 10, &Attrs::default());
    // One that does not exist cannot be deleted.
    batch.message(NEW_TABLE, CREATE, INET, 0, &table);
    let last = if rules.is_none() { ACK } else { 0 };
    batch.message(DELETE_TABLE, last, INET, 0, &table);
    if let Some(rules) = rules {
        batch.message(NEW_TABLE, CREATE, INET, 0, &table);
        let hook = Attrs::default().number(1, 0);
        let hook = hook.bytes(2, &PRIORITY.to_be_bytes());
        let chain = |name: &str| Attrs::default().text(1, TABLE).text(3, name);
        let start = chain(START).nested(4, &hook).text(7, "filter");
        batch.message(NEW_CHAIN, CREATE, INET, 0, &start);
        let mut local = Expressions::default();
        local.load_meta(META_LINK_TYPE);
        // ARPHRD_LOOPBACK
        local.compare(true, &772_u16.to_ne_bytes());
        local.verdict(ACCEPT, None);
        batch.rule(START, &local);
        for (i, (rule, actions, mark)) in rules.iter().enumerate() {
            let Some(matchers) = matchers(rule) else {
                left_out.push(rule.clone());
                continue;
            };
            let name = format!("rule-{}", i + 1);
            batch.message(NEW_CHAIN, CREATE, INET, 0, &chain(&name));
            for reaction in reactions(rule.is_v6(), actions, *mark) {
                batch.rule(&name, &reaction);
            }
            for mut matcher in matchers {
                matcher.verdict(JUMP, Some(&name));
                batch.rule(START, &matcher);
            }
        }
        // Its answer comes after all errors.
        batch.message(NEW_TABLE, CREATE | ACK, INET, 0, &table);
    }
    batch.message(BATCH_END, 0, 0, 10, &Attrs::default());
    (batch, left_out)
}

/// Replaces the rules, or removes the table. Returns those that nftables cannot express.
pub fn replace(rules: Option<&[FlowFilter]>) -> Result<Vec<FlowRule>, SysError> {
    let (batch, left_out) = transaction(rules);
    commit(&batch).map(|()| left_out)
}

fn commit(batch: &Batch) -> Result<(), SysError> {
    let failed = |e: std::io::Error| SysError::Netlink(format!("nftables: {e}"));
    let mut socket = Socket::new(NETLINK_NETFILTER).map_err(failed)?;
    socket.bind_auto().map_err(failed)?;
    socket.connect(&SocketAddr::new(0, 0)).map_err(failed)?;
    let sock = socket2::SockRef::from(&socket);
    let timeout = std::time::Duration::from_secs(5);
    sock.set_read_timeout(Some(timeout)).map_err(failed)?;
    // The transaction has to fit into one message.
    let size = i32::try_from(batch.bytes.len() * 2).unwrap_or(i32::MAX);
    let size = size.max(MIN_BUFFER);
    set_option(&socket, SOL_SOCKET, SO_SNDBUFFORCE, &size).map_err(failed)?;
    socket.send(&batch.bytes, 0).map_err(failed)?;

    let answered = batch.count - 2;
    let mut problem = None;
    loop {
        let (data, _) = socket.recv_from_full().map_err(failed)?;
        let mut rest = &data[..];
        while let Some(header) = rest.first_chunk::<20>() {
            let word = |at: usize| u32::from_ne_bytes(std::array::from_fn(|i| header[at + i]));
            let (kind, number) = (word(4) as u16, word(8));
            if kind == NLMSG_ERROR {
                let code = word(16) as i32;
                if code != 0 && problem.is_none() {
                    problem = Some(std::io::Error::from_raw_os_error(-code));
                }
                if number == answered || number == 0 {
                    return problem.map_or(Ok(()), |e| Err(failed(e)));
                }
            }
            let len = (word(0) as usize).next_multiple_of(4).max(20);
            rest = rest.get(len..).unwrap_or_default();
        }
    }
}

const META_IN: u32 = 4;
const META_OUT: u32 = 5;
const FORWARD: u32 = 2;

const BRIDGE: u8 = 7;
const LINK: u32 = 0;
const INPUT: u32 = 1;
/// Before what the administrator may have
const BEFORE_OTHERS: i32 = -250;

/// The rules for bridges, as those of one table for packets from other routers and one for frames
fn bridge_rules(filter: &BridgeFilter) -> [Vec<Expressions>; 2] {
    let packets = filter.marks.iter().map(|((router, port), mark)| {
        let mut rule = Expressions::default();
        let (family, offset, source) = match router {
            IpAddr::V4(ip) => (IPV4, 12, ip.octets().to_vec()),
            IpAddr::V6(ip) => (IPV6, 8, ip.octets().to_vec()),
        };
        rule.load_meta(META_FAMILY);
        rule.compare(true, &[family]);
        rule.load_meta(META_PROTOCOL);
        rule.compare(true, &[UDP as u8]);
        rule.load(NETWORK, offset, source.len() as u32);
        rule.compare(true, &source);
        rule.load(TRANSPORT, 2, 2);
        rule.compare(true, &port.to_be_bytes());
        rule.set_mark(*mark);
        rule
    });
    let to_many = |rule: &mut Expressions| {
        rule.load(LINK, 0, 1);
        rule.mask(&[1]);
        rule.compare(true, &[1]);
    };
    let blocked = filter.blocked.iter().map(|(from, to, is_all)| {
        let mut rule = Expressions::default();
        for (key, port) in [(META_IN, from), (META_OUT, to)] {
            rule.load_meta(key);
            rule.compare(true, &port.to_ne_bytes());
        }
        if !is_all {
            to_many(&mut rule);
        }
        rule.verdict(DROP, None);
        rule
    });
    let marked = filter.marked.iter().map(|(mark, port)| {
        let mut rule = Expressions::default();
        for (key, value) in [(META_MARK, mark), (META_OUT, port)] {
            rule.load_meta(key);
            rule.compare(true, &value.to_ne_bytes());
        }
        to_many(&mut rule);
        rule.verdict(DROP, None);
        rule
    });
    [packets.collect(), blocked.chain(marked).collect()]
}

/// Replaces what a protocol wants to be filtered in bridges. Nothing is left if it is empty.
pub fn filter_bridges(owner: &str, filter: &BridgeFilter) -> Result<(), SysError> {
    let name = format!("iris-{owner}");
    let mut batch = Batch::default();
    let table = Attrs::default().text(1, &name);
    batch.message(BATCH_BEGIN, 0, 0, 10, &Attrs::default());
    let tables = [(INET, INPUT), (BRIDGE, FORWARD)].into_iter();
    for ((family, at), rules) in tables.zip(bridge_rules(filter)) {
        batch.message(NEW_TABLE, CREATE, family, 0, &table);
        batch.message(DELETE_TABLE, 0, family, 0, &table);
        if rules.is_empty() {
            continue;
        }
        batch.message(NEW_TABLE, CREATE, family, 0, &table);
        let hook = Attrs::default().number(1, at);
        let hook = hook.bytes(2, &BEFORE_OTHERS.to_be_bytes());
        let chain = Attrs::default().text(1, &name).text(3, START);
        let chain = chain.nested(4, &hook).text(7, "filter");
        batch.message(NEW_CHAIN, CREATE, family, 0, &chain);
        for rule in &rules {
            batch.rule_for(family, &name, START, rule);
        }
    }
    // The answer to the last one comes after all errors.
    let last = Attrs::default().text(1, &format!("{name}-end"));
    batch.message(NEW_TABLE, CREATE, INET, 0, &last);
    batch.message(DELETE_TABLE, ACK, INET, 0, &last);
    batch.message(BATCH_END, 0, 0, 10, &Attrs::default());
    commit(&batch)
}

/// Logs of packets, `NFNL_SUBSYS_ULOG`
const LOG_PACKET: u16 = 0x400;
const LOG_CONFIG: u16 = 0x401;

/// So many bytes of a packet, which is enough for its header
const LOGGED: u32 = 128;

/// Sends some of the packets that leave where they came in to a group, or none any longer.
pub fn log_hairpins(index: u32, is_v6: bool, group: Option<u16>) -> Result<(), SysError> {
    let (family, version) = if is_v6 { (IPV6, 6) } else { (IPV4, 4) };
    let name = format!("iris-nhrp-{index}-ipv{version}");
    let mut batch = Batch::default();
    let table = Attrs::default().text(1, &name);
    batch.message(BATCH_BEGIN, 0, 0, 10, &Attrs::default());
    batch.message(NEW_TABLE, CREATE, INET, 0, &table);
    let last = if group.is_none() { ACK } else { 0 };
    batch.message(DELETE_TABLE, last, INET, 0, &table);
    if let Some(group) = group {
        batch.message(NEW_TABLE, CREATE, INET, 0, &table);
        let hook = Attrs::default().number(1, FORWARD);
        let hook = hook.bytes(2, &0_i32.to_be_bytes());
        let chain = Attrs::default().text(1, &name).text(3, START);
        let chain = chain.nested(4, &hook).text(7, "filter");
        batch.message(NEW_CHAIN, CREATE, INET, 0, &chain);
        let mut log = Expressions::default();
        for key in [META_IN, META_OUT] {
            log.load_meta(key);
            log.compare(true, &index.to_ne_bytes());
        }
        log.load_meta(META_FAMILY);
        log.compare(true, &[family]);
        // Not more than 20 in a second
        let limit = Attrs::default().long(1, 20).long(2, 1);
        log.add("limit", &limit.number(3, 20).number(4, 0));
        let to = Attrs::default().bytes(1, &group.to_be_bytes());
        log.add("log", &to.number(3, LOGGED).bytes(4, &1_u16.to_be_bytes()));
        batch.rule_in(&name, START, &log);
        batch.message(NEW_TABLE, CREATE | ACK, INET, 0, &table);
    }
    batch.message(BATCH_END, 0, 0, 10, &Attrs::default());
    commit(&batch)
}

/// The message that asks for the packets of a group
pub fn log_config(group: u16) -> Vec<u8> {
    let mut batch = Batch::default();
    let mode = [&LOGGED.to_be_bytes()[..], &[2, 0]].concat();
    // Bind to the group, copy packets, and send each one at once.
    let attrs = Attrs::default().bytes(1, &[1]).bytes(2, &mode).number(5, 1);
    batch.message(LOG_CONFIG, 0, 0, group, &attrs);
    batch.bytes
}

/// The packet in a message for a group
pub fn logged(data: &[u8]) -> Option<Vec<u8>> {
    let half = |at: usize| Some(u16::from_ne_bytes(*data.get(at..)?.first_chunk()?));
    if half(4)? != LOG_PACKET {
        return None;
    }
    let mut at = 20;
    loop {
        let (len, kind) = (usize::from(half(at)?), half(at + 2)?);
        if kind == 9 {
            return data.get(at + 4..at + len).map(Into::into);
        }
        at += len.max(4).next_multiple_of(4);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tests(field: FlowField, text: &str) -> Vec<FlowTest> {
        let words = text.split(' ').map(|w| field.read_tests(w).unwrap());
        words.flatten().collect()
    }

    #[test]
    fn tests_become_ranges() {
        let ranges = |text| ranges_of(&tests(FlowField::Port, text), 0xffff);
        assert_eq!(ranges("80 443 81"), [(80, 81), (443, 443)]);
        assert_eq!(
            ranges(">=1000&!=1500&<2000 5"),
            [(5, 5), (1000, 1499), (1501, 1999)]
        );
        assert_eq!(ranges(">5 <=5"), [(0, 0xffff)]);
        assert_eq!(ranges("<5&>5"), []);
        assert_eq!(ranges("<0 >65535"), []);

        let bits = |text| {
            let tests = tests(FlowField::TcpFlags, text);
            let set = (0..8).filter(|bits| accepts(&tests, *bits));
            set.collect::<Vec<u64>>()
        };
        assert_eq!(bits("syn&!fin"), [2, 6]);
        assert_eq!(bits("fin+rst syn&!rst"), [2, 3, 5, 7]);
        assert_eq!(bits("!fin/syn"), [0, 4]);
    }

    #[test]
    fn rules_have_as_many_forms_as_needed() {
        let forms = |v6: bool, conditions: &[(FlowField, &str)]| {
            let parts = conditions.iter();
            let parts = parts.map(|(field, text)| FlowPart::Tests(*field, tests(*field, text)));
            matchers(&FlowRule::new(v6, parts.collect()).unwrap()).map(|m| m.len())
        };
        let (port, flags) = (FlowField::Port, FlowField::TcpFlags);
        assert_eq!(
            forms(false, &[(FlowField::Protocol, "tcp udp gre")]),
            Some(1)
        );
        assert_eq!(
            forms(false, &[(port, "80 443"), (flags, "syn rst")]),
            Some(4)
        );
        assert_eq!(forms(false, &[(FlowField::Dscp, "<0")]), Some(0));
        // Everything but a whole packet
        assert_eq!(
            forms(false, &[(FlowField::Fragment, "later first")]),
            Some(6)
        );
        assert_eq!(
            forms(true, &[(FlowField::Fragment, "later first")]),
            Some(3)
        );
        let many = (0..200).map(|n| (n * 2).to_string()).collect::<Vec<_>>();
        assert_eq!(forms(false, &[(port, &many.join(" "))]), None);
    }
}
