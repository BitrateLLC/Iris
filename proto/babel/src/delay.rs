//! RFC 9616: measures the round-trip time to a neighbor and turns it into a cost.

use std::time::{Duration, Instant};

use iris_types::DelayCost;

/// Older timestamps, and results, say nothing any more.
const MAX_AGE: Duration = Duration::from_secs(180);
/// How much of the old value a new measurement leaves
const SMOOTHING: f64 = 0.836;

/// A clock in microseconds that wraps around, as in the packets
#[derive(Debug, Clone, Copy)]
pub(crate) struct Clock(Instant);

impl Clock {
    pub fn start() -> Self {
        Self(Instant::now())
    }

    pub fn now(self) -> u32 {
        self.0.elapsed().as_micros() as u32
    }
}

/// The timestamps of a packet
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Stamps {
    /// When the neighbor sent it
    pub sent: Option<u32>,
    /// When the neighbor got the last one from here: by the clock of this router, and by its own
    pub echo: Option<(u32, u32)>,
}

#[derive(Debug, Clone)]
pub(crate) struct Delay {
    cost: Option<DelayCost>,
    /// When the last Hello was sent, by the neighbor's clock, and when it came
    last: Option<(u32, u32)>,
    last_at: Instant,
    /// Microseconds
    smoothed: Option<f64>,
    measured_at: Instant,
    penalty: u16,
}

impl Delay {
    pub fn new(cost: Option<DelayCost>) -> Self {
        Self {
            cost,
            last: None,
            last_at: Instant::now(),
            smoothed: None,
            measured_at: Instant::now(),
            penalty: 0,
        }
    }

    /// The timestamps for an IHU
    pub fn echo(&self) -> Option<(u32, u32)> {
        self.last.filter(|_| self.last_at.elapsed() < MAX_AGE)
    }

    /// What to add to the cost of the link
    pub fn penalty(&self) -> u16 {
        self.penalty
    }

    pub fn round_trip(&self) -> Option<Duration> {
        self.smoothed
            .map(|us| Duration::from_micros(us.round() as u64))
    }

    /// Looks at a packet that came at `now`. Tells whether the penalty has changed.
    pub fn receive(&mut self, stamps: Stamps, now: u32) -> bool {
        let Some(sent) = stamps.sent else {
            return self.forget_old();
        };
        let max_age = MAX_AGE.as_micros() as u32;
        if let (Some((origin, received)), Some((last_sent, _))) = (stamps.echo, self.last)
            && now.wrapping_sub(origin) <= max_age
            && sent.wrapping_sub(last_sent) <= max_age
            && self.last_at.elapsed() < MAX_AGE
        {
            let total = now.wrapping_sub(origin);
            // The clocks may differ in speed.
            let sample = f64::from(total.saturating_sub(sent.wrapping_sub(received)));
            self.smoothed = Some(match self.smoothed {
                Some(old) => SMOOTHING * old + (1.0 - SMOOTHING) * sample,
                None => sample,
            });
            self.measured_at = Instant::now();
        }
        self.last = Some((sent, now));
        self.last_at = Instant::now();
        self.forget_old() || self.update_penalty()
    }

    /// Whether the penalty has changed because nothing was measured for long.
    pub fn forget_old(&mut self) -> bool {
        if self.smoothed.is_some() && self.measured_at.elapsed() >= MAX_AGE {
            self.smoothed = None;
            return self.update_penalty();
        }
        false
    }

    fn update_penalty(&mut self) -> bool {
        let Some(cost) = &self.cost else {
            return false;
        };
        let (min, max) = (f64::from(cost.min_ms) * 1e3, f64::from(cost.max_ms) * 1e3);
        let part = (self.smoothed.unwrap_or(0.0) - min) / (max - min);
        let new = (part.clamp(0.0, 1.0) * f64::from(cost.penalty)).round() as u16;
        // Little changes are not worth telling everybody, except at the ends of the range.
        let is_little = new.abs_diff(self.penalty) <= cost.penalty / 16;
        if new == self.penalty || is_little && new != 0 && new != cost.penalty {
            return false;
        }
        self.penalty = new;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u32 = 1000;

    fn delay() -> Delay {
        Delay::new(Some(DelayCost {
            penalty: 150,
            min_ms: 10,
            max_ms: 120,
        }))
    }

    /// Two packets, the second of which has an RTT of `rtt`.
    fn measure(delay: &mut Delay, start: u32, rtt: u32) -> bool {
        let theirs = 7_000 * MS;
        let first = Stamps {
            sent: Some(theirs),
            echo: None,
        };
        delay.receive(first, start);
        // The neighbor got something that was sent at `start`, and answers a second later.
        let second = Stamps {
            sent: Some(theirs + 1_000 * MS + rtt / 2),
            echo: Some((start, theirs + rtt / 2)),
        };
        delay.receive(second, start.wrapping_add(1_000 * MS + rtt))
    }

    #[test]
    fn rfc9616_cost_grows_with_the_round_trip_time() {
        // The clocks may also wrap around meanwhile.
        for start in [0, u32::MAX - 100 * MS] {
            for (rtt, penalty) in [(5, 0), (10, 0), (65, 75), (120, 150), (900, 150)] {
                let mut delay = delay();
                assert_eq!(measure(&mut delay, start, rtt * MS), penalty != 0);
                assert_eq!(delay.penalty(), penalty);
                assert_eq!(delay.round_trip(), Some(Duration::from_millis(rtt.into())));
            }
        }
        let mut delay = Delay::new(None);
        assert!(!measure(&mut delay, 0, 65 * MS));
        assert!(delay.round_trip().is_some());
    }

    #[test]
    fn rfc9616_outliers_and_nonsense() {
        let mut delay = delay();
        measure(&mut delay, 0, 20 * MS);
        let (at, penalty) = (2_000 * MS, delay.penalty());
        // One peak changes the average only a little.
        measure(&mut delay, at, 60 * MS);
        let average = delay.round_trip().unwrap();
        assert!(average < Duration::from_millis(27), "{average:?}");
        // From the future, and from long ago
        for origin in [at + 60_000 * MS, at.wrapping_sub(200_000 * MS)] {
            let (sent, _) = delay.last.unwrap();
            let stamps = Stamps {
                sent: Some(sent + MS),
                echo: Some((origin, sent)),
            };
            delay.receive(stamps, at + 3_000 * MS);
            assert_eq!(delay.round_trip(), Some(average));
        }
        assert!(delay.penalty().abs_diff(penalty) < 15);
        assert!(delay.echo().is_some());
    }
}
