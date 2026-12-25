//! When to calculate the shortest paths after the network has changed (RFC 8405).

use std::time::{Duration, Instant};

use iris_types::SpfDelay;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Quiet,
    /// Since then, what may be a single failure
    Short(Instant),
    Long,
}

/// Quick for a single change, but slow in a network that does not come to rest.
#[derive(Debug, Clone)]
pub struct Backoff {
    pub delay: SpfDelay,
    state: State,
    last_event: Instant,
    run_at: Option<Instant>,
}

impl Backoff {
    pub fn new(delay: SpfDelay, now: Instant) -> Self {
        Self {
            delay,
            state: State::Quiet,
            last_event: now,
            run_at: None,
        }
    }

    /// Something has changed that routes depend on.
    pub fn event(&mut self, now: Instant) {
        let ms = |n: u32| Duration::from_millis(n.into());
        if now.duration_since(self.last_event) >= ms(self.delay.hold_down_ms) {
            self.state = State::Quiet;
        }
        self.last_event = now;
        let delay = match self.state {
            State::Quiet => {
                self.state = State::Short(now);
                self.delay.initial_ms
            }
            State::Short(since) if now.duration_since(since) < ms(self.delay.learn_ms) => {
                self.delay.short_ms
            }
            _ => {
                self.state = State::Long;
                self.delay.long_ms
            }
        };
        self.run_at.get_or_insert(now + ms(delay));
    }

    /// When to calculate, if there is a need to
    pub fn run_at(&self) -> Option<Instant> {
        self.run_at
    }

    /// Whether it is time now, which is only the case once.
    pub fn is_due(&mut self, now: Instant) -> bool {
        self.run_at.take_if(|at| *at <= now).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8405_delays() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut b = Backoff::new(SpfDelay::default(), start);
        // The time of an event, and when the calculation takes place
        for (event, run) in [
            (0, 50),
            (20, 50),
            (100, 300),
            (299, 300),
            (499, 699),
            // It takes too long for one failure.
            (700, 5700),
            (5699, 5700),
            (15_698, 20_698),
            // Quiet for long enough
            (30_000, 30_050),
        ] {
            b.event(at(event));
            assert_eq!(b.run_at(), Some(at(run)), "{event}");
            assert!(!b.is_due(at(run - 1)));
            if ![0, 100, 700].contains(&event) {
                assert!(b.is_due(at(run)) && !b.is_due(at(run)));
            }
        }
    }
}
