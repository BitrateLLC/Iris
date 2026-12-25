//! Questions for a path and their answers, on both sides

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use iris_core::{
    Constraints, NOT_RESERVABLE, PathAnswer, PathQuestion, PathStep, TeEnd, TeNetwork,
};

use crate::lsp::{Route, Setup, tlvs};
use crate::packet::{
    ATTRIBUTES, BANDWIDTH, CLASSES, ENDS_IPV4, ENDS_IPV6, ERROR, INCLUDE, Kind, LOAD_BALANCING,
    METRIC, Message, NO_PATH, OLD_BANDWIDTH, Object, RECORDED_ROUTE, REQUEST, ROUTE, TOGETHER,
    groups, mask, read_route, write_route,
};

/// Flags of a request
const REPLACES: u32 = 8;
const BOTH_WAYS: u32 = 0x10;

const METRIC_TE: u8 = 2;
const METRIC_HOPS: u8 = 3;
const IS_BOUND: u8 = 1;
const IS_WANTED: u8 = 2;

/// An error code with its value
pub type Problem = (u8, u8);
const UNKNOWN_CLASS: Problem = (3, 1);
const UNKNOWN_TYPE: Problem = (3, 2);
const UNSUPPORTED_CLASS: Problem = (4, 1);
const UNSUPPORTED_TYPE: Problem = (4, 2);
const NO_REQUEST: Problem = (6, 1);
const NO_RECORDED_ROUTE: Problem = (6, 2);
const NO_ENDS: Problem = (6, 3);
const REQUESTS_MISSING: Problem = (7, 0);
const UNKNOWN_REQUEST: Problem = (8, 0);

/// Why there is no path
const NO_PATH_VECTOR: [u8; 4] = [0, 1, 0, 4];
const UNAVAILABLE: u32 = 1;
const UNKNOWN_DESTINATION: u32 = 2;
const UNKNOWN_SOURCE: u32 = 4;

fn request(number: u32, flags: u32) -> Object {
    let body = [flags.to_be_bytes(), number.to_be_bytes()].concat();
    Object::new(REQUEST, body)
}

/// The request number that an object is about
fn number_of(object: &Object) -> Option<u32> {
    object.word(4)
}

/// `None` if the ends do not fit together.
pub fn ask(number: u32, question: &PathQuestion) -> Option<Message> {
    let wanted = &question.wanted;
    let flags = question.existing.as_ref().map_or(0, |_| REPLACES);
    let ends = match (question.from, question.to) {
        (IpAddr::V4(from), IpAddr::V4(to)) => {
            Object::new(ENDS_IPV4, [from.octets(), to.octets()].concat())
        }
        (IpAddr::V6(from), IpAddr::V6(to)) => {
            Object::new(ENDS_IPV6, [from.octets(), to.octets()].concat())
        }
        _ => return None,
    };
    let mut attributes = Vec::new();
    for groups in [&wanted.exclude, &wanted.include_any, &wanted.include_all] {
        attributes.extend(mask(groups).to_be_bytes());
    }
    attributes.extend([wanted.priority, question.hold, 0, 0]);
    let mut objects = vec![
        request(number, flags),
        ends,
        Object::new(ATTRIBUTES, attributes),
    ];
    if wanted.bandwidth > 0.0 {
        objects.push(Object::new(BANDWIDTH, wanted.bandwidth.to_be_bytes()));
    }
    objects.push(Object::new(METRIC, [0, 0, 0, METRIC_TE, 0, 0, 0, 0]));
    if let Some((path, bandwidth)) = &question.existing {
        let steps = path.iter().map(|address| PathStep {
            address: *address,
            loose: false,
        });
        let route = write_route(&steps.collect::<Vec<_>>());
        objects.push(Object::new(RECORDED_ROUTE, route));
        if *bandwidth > 0.0 {
            objects.push(Object::new(OLD_BANDWIDTH, bandwidth.to_be_bytes()));
        }
    }
    Some(Message::new(Kind::Request, objects))
}

fn why(object: &Object) -> String {
    let reasons = object.body.get(4..).and_then(|tlv| {
        let value = tlv.strip_prefix(&NO_PATH_VECTOR)?;
        Some(u32::from_be_bytes(*value.first_chunk()?))
    });
    match reasons.unwrap_or(0) {
        r if r & UNKNOWN_DESTINATION != 0 => "the PCE does not know the destination",
        r if r & UNKNOWN_SOURCE != 0 => "the PCE does not know this router",
        r if r & UNAVAILABLE != 0 => "the PCE cannot compute paths now",
        _ => "the PCE knows no path that fits",
    }
    .into()
}

/// The answers in a message to requests of ours
pub fn answers(message: &Message) -> Vec<(u32, PathAnswer)> {
    let mut out = Vec::new();
    if message.kind == Ok(Kind::Error) {
        let error = message.find(ERROR);
        let error = error.and_then(|e| Some((*e.body.get(2)?, *e.body.get(3)?)));
        let (kind, value) = error.unwrap_or_default();
        let numbers = message.objects.iter().filter(|o| o.class == REQUEST);
        for number in numbers.filter_map(number_of) {
            let problem = format!("the PCE refuses to answer: error {kind}/{value}");
            out.push((number, Err(problem)));
        }
        return out;
    }
    for object in &message.objects {
        match object.class {
            REQUEST => {
                if let Some(number) = number_of(object) {
                    out.push((number, Err("the PCE has sent an empty answer".into())));
                }
            }
            NO_PATH => {
                if let Some((_, answer)) = out.last_mut() {
                    *answer = Err(why(object));
                }
            }
            // If there are several, all of them fit.
            ROUTE => {
                if let Some((_, answer)) = out.last_mut().filter(|(_, a)| a.is_err()) {
                    let route = read_route(&object.body, false).filter(|r| !r.is_empty());
                    *answer = route.ok_or("cannot use the path of the PCE".into());
                }
            }
            _ => {}
        }
    }
    out
}

/// Requests that must not have the same links or routers
#[derive(Default)]
struct Group {
    numbers: Vec<u32>,
    links: bool,
    routers: bool,
    used: Vec<IpAddr>,
}

#[derive(Debug)]
pub struct Request {
    number: u32,
    flags: u32,
    pub setup: Setup,
    /// How many labels there may be
    pub depth: Option<u8>,
    pub from: IpAddr,
    pub to: IpAddr,
    pub wanted: Constraints,
    pub replaces: Option<(Vec<IpAddr>, f32)>,
    pub include: Vec<IpAddr>,
    /// Kinds of metrics with what they may be at most, and whether the client wants to know them
    metrics: Vec<(u8, Option<f32>, bool)>,
    ignored: Vec<Object>,
}

/// A path that fits
pub struct Found {
    pub path: Vec<IpAddr>,
    pub metric: u32,
    pub route: Route,
}

impl Request {
    pub fn new(from: IpAddr, to: IpAddr, setup: Setup) -> Self {
        Self {
            number: 0,
            flags: 0,
            setup,
            depth: None,
            from,
            to,
            wanted: Constraints::default(),
            replaces: None,
            include: Vec::new(),
            metrics: Vec::new(),
            ignored: Vec::new(),
        }
    }

    fn read(
        (number, flags, setup): (u32, u32, Setup),
        objects: &[Object],
        depth: Option<u8>,
    ) -> Result<Self, Problem> {
        let nowhere = IpAddr::from([0; 4]);
        let mut out = Self {
            number,
            flags,
            depth,
            ..Self::new(nowhere, nowhere, setup)
        };
        let mut has_ends = false;
        let mut recorded = None;
        let mut old_bandwidth = None;
        for object in objects {
            let is_used = out.object(object, &mut recorded, &mut old_bandwidth);
            has_ends |= matches!(object.class, ENDS_IPV4 | ENDS_IPV6) && is_used.is_some();
            if is_used.is_none() {
                if object.must {
                    return Err(match object.class {
                        (class, _) if !CLASSES.contains(&class) => UNKNOWN_CLASS,
                        LOAD_BALANCING => UNSUPPORTED_CLASS,
                        ENDS_IPV4 | ENDS_IPV6 | METRIC | INCLUDE => UNSUPPORTED_TYPE,
                        _ => UNKNOWN_TYPE,
                    });
                }
                out.ignored.push(Object {
                    ignored: true,
                    ..object.clone()
                });
            }
        }
        if !has_ends {
            return Err(NO_ENDS);
        }
        if flags & REPLACES != 0 {
            // An LSP that wants nothing else has the same bandwidth as before.
            let bandwidth = old_bandwidth.unwrap_or(out.wanted.bandwidth);
            if recorded.is_none() && bandwidth > 0.0 {
                return Err(NO_RECORDED_ROUTE);
            }
            out.replaces = Some((recorded.unwrap_or_default(), bandwidth));
        }
        Ok(out)
    }

    /// `None` if it is not something that we can take into account.
    fn object(
        &mut self,
        object: &Object,
        recorded: &mut Option<Vec<IpAddr>>,
        old_bandwidth: &mut Option<f32>,
    ) -> Option<()> {
        let addresses = |steps: Vec<PathStep>| steps.iter().map(|s| s.address).collect();
        match object.class {
            ENDS_IPV4 => {
                self.from = object.body.first_chunk::<4>().copied()?.into();
                self.to = object.body.get(4..)?.first_chunk::<4>().copied()?.into();
            }
            ENDS_IPV6 => {
                self.from = object.body.first_chunk::<16>().copied()?.into();
                self.to = object.body.get(16..)?.first_chunk::<16>().copied()?.into();
            }
            ATTRIBUTES => {
                self.wanted.exclude = groups(object.word(0)?);
                self.wanted.include_any = groups(object.word(4)?);
                self.wanted.include_all = groups(object.word(8)?);
                self.wanted.priority = *object.body.get(12)?;
            }
            BANDWIDTH => self.wanted.bandwidth = object.number(0)?,
            OLD_BANDWIDTH => *old_bandwidth = Some(object.number(0)?),
            RECORDED_ROUTE => *recorded = Some(addresses(read_route(&object.body, true)?)),
            INCLUDE => self.include = addresses(read_route(&object.body, false)?),
            METRIC => {
                let &[_, _, flags, kind, ..] = &object.body[..] else {
                    return None;
                };
                let is_bound = flags & IS_BOUND != 0;
                let bound = is_bound.then(|| object.number(4));
                // Links that we know have one metric, and it is this one.
                if !matches!(kind, METRIC_TE | METRIC_HOPS) || bound == Some(None) {
                    return None;
                }
                // Paths are always the best ones by the metric for traffic engineering.
                if kind == METRIC_HOPS && !is_bound {
                    return None;
                }
                let is_wanted = flags & IS_WANTED != 0;
                self.metrics.push((kind, bound.flatten(), is_wanted));
            }
            _ => return None,
        }
        Some(())
    }

    /// The path and its metric, or the flags of the reason why there is none
    pub fn solve(&self, networks: &[Arc<TeNetwork>], group: &[IpAddr]) -> Result<Found, u32> {
        let mut reason = UNAVAILABLE;
        for network in networks {
            let Some(mut network) = network.seen_from(self.from) else {
                reason = reason.max(UNKNOWN_SOURCE);
                continue;
            };
            if network.owner(self.to).is_none() {
                reason = UNKNOWN_DESTINATION;
                continue;
            }
            if let Some((path, bandwidth)) = &self.replaces {
                network = network.without(path, *bandwidth);
            }
            let Some((path, metric)) = self.path(network.clone(), group) else {
                return Err(0);
            };
            let route = if self.setup == Setup::Rsvp {
                let steps = path.iter().map(|address| PathStep {
                    address: *address,
                    loose: false,
                });
                Route::Steps(steps.collect())
            } else {
                let segments = network.segments(&path, self.setup == Setup::Srv6);
                Route::from(&segments.ok_or(0_u32)?)
            };
            if let (Route::Labels(all), Some(depth)) = (&route, self.depth)
                && all.len() > depth.into()
            {
                return Err(0);
            }
            return Ok(Found {
                path,
                metric,
                route,
            });
        }
        Err(reason)
    }

    fn path(&self, mut network: TeNetwork, group: &[IpAddr]) -> Option<(Vec<IpAddr>, u32)> {
        let mut wanted = self.wanted.clone();
        if self.setup != Setup::Rsvp && wanted.bandwidth == 0.0 {
            wanted.bandwidth = NOT_RESERVABLE[0];
        }
        let mut whole = Vec::new();
        let mut sum = 0_u32;
        // The path has to begin and end at these, whatever others do.
        let ends = [self.from, self.to].map(|ip| network.owner(ip));
        let ends = ends.map(|router| network.routers.get(&router?).copied());
        let avoid = group.iter().filter(|ip| !ends.contains(&Some(**ip)));
        wanted.avoid = avoid.copied().collect();
        for part in self.include.iter().chain([&self.to]) {
            let (path, cost) = network.path(*part, &wanted)?;
            sum = sum.saturating_add(cost);
            // No router should be there twice.
            wanted
                .avoid
                .extend(network.own.and_then(|own| network.routers.get(&own)));
            let passed = path.iter().rev().skip(1);
            let passed = passed.filter_map(|ip| network.routers.get(&network.owner(*ip)?));
            wanted.avoid.extend(passed);
            network.own = network.owner(*part);
            whole.extend(path);
        }
        let fits = self.metrics.iter().all(|(kind, bound, _)| {
            let value = value_of(*kind, sum, &whole);
            bound.is_none_or(|bound| value <= bound)
        });
        fits.then_some((whole, sum))
    }
}

fn value_of(kind: u8, metric: u32, path: &[IpAddr]) -> f32 {
    match kind {
        METRIC_HOPS => path.len() as f32,
        _ => metric as f32,
    }
}

/// The addresses that a path uses: those of its links, and those of the routers between its ends
fn used_by(
    networks: &[Arc<TeNetwork>],
    from: IpAddr,
    path: &[IpAddr],
    group: &Group,
) -> Vec<IpAddr> {
    let mut out = Vec::new();
    let seen = networks.iter().filter_map(|n| n.seen_from(from));
    let found = seen.filter_map(|n| Some((n.links_on(path)?, n)));
    for (links, network) in found.take(1) {
        for link in links.iter().map(|link| &network.links[*link]) {
            if group.links {
                out.extend([link.local, link.remote].into_iter().flatten());
                // The same link in the other direction
                let back = network.links.iter().filter(|other| {
                    other.to == TeEnd::Router(link.from) && other.remote == link.local
                });
                out.extend(back.filter_map(|other| other.local));
            }
        }
        if group.routers {
            let between = path.split_last().map_or(&[][..], |(_, between)| between);
            let routers = between.iter().filter_map(|ip| network.owner(*ip));
            out.extend(routers.filter_map(|router| network.routers.get(&router)));
        }
    }
    out
}

fn error(numbers: &[(u32, u32)], (kind, value): Problem) -> Message {
    let requests = numbers
        .iter()
        .map(|(number, flags)| request(*number, *flags));
    let mut objects: Vec<Object> = requests.collect();
    objects.push(Object::new(ERROR, [0, 0, kind, value]));
    Message::new(Kind::Error, objects)
}

/// To a reply that nobody has asked for
pub fn unknown_request(number: u32) -> Message {
    error(&[(number, 0)], UNKNOWN_REQUEST)
}

/// Computes the paths for a message of a client.
pub fn serve(networks: &[Arc<TeNetwork>], message: &Message, depth: Option<u8>) -> Vec<Message> {
    let first = message.objects.iter().position(|o| o.class == REQUEST);
    let (before, rest) = message
        .objects
        .split_at(first.unwrap_or(message.objects.len()));
    if rest.is_empty() || before.iter().any(|object| object.class != TOGETHER) {
        return vec![error(&[], NO_REQUEST)];
    }
    let mut out = Vec::new();
    let mut requests = Vec::new();
    for part in rest.chunk_by(|_, next| next.class != REQUEST) {
        let (Some(flags), Some(number)) = (part[0].word(0), number_of(&part[0])) else {
            return vec![error(&[], NO_REQUEST)];
        };
        if number == 0 {
            out.push(error(&[(0, 0)], UNKNOWN_REQUEST));
            continue;
        }
        let tlvs = part[0].body.get(8..).and_then(tlvs);
        let request = Setup::read(&tlvs.unwrap_or_default())
            .and_then(|setup| Request::read((number, flags, setup), &part[1..], depth));
        match request {
            Ok(request) => requests.push(request),
            Err(problem) => out.push(error(&[(number, flags)], problem)),
        }
    }
    let mut groups = Vec::new();
    for object in before {
        const LINKS: u32 = 1;
        const ROUTERS: u32 = 2;
        const RISKS: u32 = 4;
        let flags = object.word(0).unwrap_or(0);
        let numbers = object.body.get(4..).unwrap_or_default();
        let (numbers, _) = numbers.as_chunks::<4>();
        let numbers: Vec<u32> = numbers.iter().map(|n| u32::from_be_bytes(*n)).collect();
        let is_there = |n: &u32| requests.iter().any(|r| r.number == *n);
        let problem = if !numbers.iter().all(is_there) {
            REQUESTS_MISSING
        } else if flags & RISKS != 0 && object.must {
            UNSUPPORTED_CLASS
        } else {
            groups.push(Group {
                links: flags & LINKS != 0,
                routers: flags & ROUTERS != 0,
                numbers,
                used: Vec::new(),
            });
            continue;
        };
        let all: Vec<_> = numbers.iter().map(|n| (*n, 0)).collect();
        out.push(error(&all, problem));
        requests.retain(|request| !numbers.contains(&request.number));
    }
    let mut objects = Vec::new();
    for r in &requests {
        let mine = |group: &&mut Group| group.numbers.contains(&r.number);
        let used = groups.iter_mut().filter(mine).flat_map(|g| g.used.clone());
        let used: Vec<IpAddr> = used.collect();
        let answer = r.solve(networks, &used);
        // Nothing but strict steps, and the priority was not taken into account.
        let mut first = request(r.number, r.flags & (REPLACES | BOTH_WAYS));
        r.setup.write(&mut first.body);
        objects.push(first);
        match answer {
            Ok(Found {
                path,
                metric,
                route,
            }) => {
                for group in groups.iter_mut().filter(mine) {
                    let more = used_by(networks, r.from, &path, group);
                    group.used.extend(more);
                }
                objects.push(route.write());
                let mut told = BTreeMap::new();
                for (kind, _, is_wanted) in &r.metrics {
                    if *is_wanted {
                        told.insert(*kind, value_of(*kind, metric, &path));
                    }
                }
                for (kind, value) in told {
                    let value = value.to_be_bytes();
                    objects.push(Object::new(METRIC, [&[0, 0, 0, kind][..], &value].concat()));
                }
            }
            Err(reason) => {
                let mut body = vec![0; 4];
                if reason != 0 {
                    body.extend(NO_PATH_VECTOR);
                    body.extend(reason.to_be_bytes());
                }
                objects.push(Object::new(NO_PATH, body));
            }
        }
        objects.extend(r.ignored.iter().cloned());
    }
    if !objects.is_empty() {
        out.push(Message::new(Kind::Reply, objects));
    }
    out
}
