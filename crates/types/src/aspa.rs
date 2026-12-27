//! Which ASes may pass on the routes of another one, and whether a path keeps to that
//! (draft-ietf-sidrops-aspa-verification-34)

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::{AsPathSegment, RoaStatus};

/// The providers of an AS, as it has signed them itself. AS 0 alone: it has none.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AspaRecord {
    pub customer: u32,
    pub providers: BTreeSet<u32>,
}

/// The records of a source, by customer
pub(crate) type Aspas = BTreeMap<u32, BTreeSet<u32>>;

/// Where a route comes from
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// A customer, a peer, or a route server or one of its clients: the path may only go up.
    Upstream,
    /// A provider: the path may go up and then down again.
    Downstream,
}

/// What the first of two neighbors says about the other one
#[derive(PartialEq)]
enum Step {
    Provider,
    NotProvider,
    /// The first one has not signed anything.
    Unattested,
}

fn step(sources: &BTreeMap<String, Aspas>, customer: u32, provider: u32) -> Step {
    let mut signed = sources.values().filter_map(|all| all.get(&customer));
    let Some(first) = signed.next() else {
        return Step::Unattested;
    };
    match first.contains(&provider) || signed.any(|p| p.contains(&provider)) {
        true => Step::Provider,
        false => Step::NotProvider,
    }
}

/// How many ASes a way up can and must have at least, from the first one on
fn ramp(path: &[u32], sources: &BTreeMap<String, Aspas>) -> (usize, usize) {
    let steps = || path.windows(2).map(|pair| step(sources, pair[0], pair[1]));
    let most = steps().position(|s| s == Step::NotProvider);
    let least = steps().position(|s| s != Step::Provider);
    let len = |at: Option<usize>| at.map_or(path.len(), |i| i + 1);
    (len(most), len(least))
}

/// `neighbor` is the AS that the path has to begin with, if there is one.
pub(crate) fn check_path(
    sources: &BTreeMap<String, Aspas>,
    segments: &[AsPathSegment],
    neighbor: Option<u32>,
    direction: Direction,
) -> RoaStatus {
    // From the origin on
    let mut path = Vec::new();
    for segment in segments.iter().rev() {
        match segment {
            AsPathSegment::AsSequence(all) => path.extend(all.iter().rev()),
            AsPathSegment::ConfedSequence(_) => {}
            _ => return RoaStatus::Invalid,
        }
    }
    path.dedup();
    let Some(last) = path.last() else {
        return RoaStatus::Invalid;
    };
    if neighbor.is_some_and(|asn| asn != *last) {
        return RoaStatus::Invalid;
    }
    let (mut most, mut least) = ramp(&path, sources);
    if direction == Direction::Downstream {
        path.reverse();
        let down = ramp(&path, sources);
        most += down.0;
        least += down.1;
    }
    match path.len() {
        len if most < len => RoaStatus::Invalid,
        len if least < len => RoaStatus::Unknown,
        _ => RoaStatus::Valid,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_go_up_and_then_down() {
        // 1 and 2 are customers of 10, 3 is one of 20, 10 and 20 are peers. 30 has no provider,
        // and 40 has not said anything.
        let all = [
            (1, vec![10]),
            (2, vec![10, 30]),
            (3, vec![20]),
            (10, vec![0]),
            (20, vec![0]),
            (30, vec![0]),
        ];
        let all: Aspas = all
            .into_iter()
            .map(|(c, p)| (c, p.into_iter().collect()))
            .collect();
        // Another cache knows one more provider.
        let more = Aspas::from([(3, [30].into())]);
        let sources = BTreeMap::from([("a".to_string(), all), ("b".to_string(), more)]);
        let check = |path: &[u32], direction| {
            let segments = [AsPathSegment::AsSequence(path.to_vec())];
            check_path(&sources, &segments, path.first().copied(), direction)
        };
        use Direction::{Downstream, Upstream};
        use RoaStatus::{Invalid, Unknown, Valid};
        // Paths have the origin at the end.
        for (path, upstream, downstream) in [
            (&[1][..], Valid, Valid),
            (&[10, 1], Valid, Valid),
            (&[10, 10, 1, 1], Valid, Valid),
            (&[30, 3], Valid, Valid),
            (&[20, 10, 1], Invalid, Valid),
            (&[3, 20, 10, 1], Invalid, Valid),
            // 2 passes routes of one provider on to the other one.
            (&[30, 2, 10, 1], Invalid, Invalid),
            (&[40, 1], Invalid, Valid),
            (&[10, 40], Unknown, Valid),
            (&[20, 40, 10], Invalid, Invalid),
            (&[3, 40, 40, 2], Invalid, Invalid),
            (&[40, 41, 42], Unknown, Unknown),
            (&[], Invalid, Invalid),
        ] {
            assert_eq!(check(path, Upstream), upstream, "{path:?} up");
            assert_eq!(check(path, Downstream), downstream, "{path:?} down");
        }
        let set = [AsPathSegment::AsSet(vec![1])];
        assert_eq!(check_path(&sources, &set, None, Upstream), Invalid);
        let one = [AsPathSegment::AsSequence(vec![10, 1])];
        assert_eq!(check_path(&sources, &one, Some(20), Downstream), Invalid);
        assert_eq!(check_path(&sources, &one, None, Upstream), Valid);
    }
}
