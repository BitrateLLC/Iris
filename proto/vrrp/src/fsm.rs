//! The VRRP state machine (RFC 9568 §6.4), without any I/O.
//!
//! The Initialize state is not part of it: there, the machine does not exist yet.

use std::time::Duration;

use crate::packet::Advertisement;

/// The priority of the router that owns the addresses. It always takes over.
pub const OWNER: u8 = 255;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Backup,
    /// Called Master before RFC 9568.
    Active,
}

/// What to do after an event.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Step {
    /// The new state, if it changed.
    pub enter: Option<State>,
    pub advertise: bool,
    /// When to call [`Fsm::timeout`], replacing the previous time.
    pub timer: Option<Duration>,
}

pub struct Fsm {
    version: u8,
    priority: u8,
    preempt: bool,
    /// Centiseconds, like all intervals here.
    interval: u16,
    /// Interval of the Active Router.
    active_interval: u16,
    state: State,
}

impl Fsm {
    pub fn start(version: u8, priority: u8, preempt: bool, interval: u16) -> (Self, Step) {
        let mut fsm = Self {
            version,
            priority,
            preempt,
            interval,
            active_interval: interval,
            state: State::Backup,
        };
        let step = if priority == OWNER {
            fsm.timeout()
        } else {
            fsm.become_backup(interval)
        };
        (fsm, step)
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// Nothing was heard from the Active Router for too long, or it is time to advertise again.
    pub fn timeout(&mut self) -> Step {
        let enter = (self.state == State::Backup).then_some(State::Active);
        self.state = State::Active;
        Step {
            enter,
            ..self.advertise()
        }
    }

    /// `source_is_higher`: the address of the sender is greater than that of this router.
    pub fn receive(&mut self, adv: &Advertisement, source_is_higher: bool) -> Step {
        if self.priority == OWNER {
            return Step::default();
        }
        match self.state {
            State::Backup if adv.priority == 0 => Step {
                timer: Some(centis(self.skew_time())),
                ..Step::default()
            },
            State::Backup if !self.preempt || adv.priority >= self.priority => Step {
                enter: None,
                ..self.become_backup(adv.interval)
            },
            State::Backup => Step::default(),
            State::Active if adv.priority == 0 => self.advertise(),
            State::Active
                if adv.priority > self.priority
                    || (adv.priority == self.priority && source_is_higher) =>
            {
                self.become_backup(adv.interval)
            }
            // Since RFC 9568, answer at once so that the other router and the switches know.
            State::Active => Step {
                advertise: self.version == 3,
                ..Step::default()
            },
        }
    }

    fn advertise(&self) -> Step {
        Step {
            enter: None,
            advertise: true,
            timer: Some(centis(self.interval.into())),
        }
    }

    fn become_backup(&mut self, active_interval: u16) -> Step {
        self.active_interval = active_interval;
        self.state = State::Backup;
        Step {
            enter: Some(State::Backup),
            advertise: false,
            timer: Some(centis(
                3 * u32::from(self.active_interval) + self.skew_time(),
            )),
        }
    }

    fn skew_time(&self) -> u32 {
        // RFC 3768 has a fixed interval of one second here.
        let interval = if self.version == 2 {
            100
        } else {
            self.active_interval
        };
        (256 - u32::from(self.priority)) * u32::from(interval) / 256
    }
}

fn centis(n: u32) -> Duration {
    Duration::from_millis(u64::from(n) * 10)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adv(priority: u8, interval: u16) -> Advertisement {
        Advertisement {
            version: 3,
            vrid: 1,
            priority,
            interval,
            addresses: vec![],
        }
    }

    fn step(enter: Option<State>, advertise: bool, timer_ms: u64) -> Step {
        Step {
            enter,
            advertise,
            timer: (timer_ms > 0).then(|| Duration::from_millis(timer_ms)),
        }
    }

    #[test]
    fn elections_follow_rfc_9568() {
        use State::{Active, Backup};
        // Skew time: (256 - 128) / 256 of the interval
        let (mut fsm, first) = Fsm::start(3, 128, true, 100);
        assert_eq!(first, step(Some(Backup), false, 3500));
        // The Active Router's interval counts, not the own one.
        assert_eq!(fsm.receive(&adv(200, 200), false), step(None, false, 7000));
        assert_eq!(fsm.receive(&adv(128, 100), false), step(None, false, 3500));
        assert_eq!(fsm.receive(&adv(100, 100), true), Step::default());
        assert_eq!(fsm.receive(&adv(0, 100), true), step(None, false, 500));
        assert_eq!(fsm.timeout(), step(Some(Active), true, 1000));
        assert_eq!(fsm.timeout(), step(None, true, 1000));

        assert_eq!(fsm.receive(&adv(100, 100), true), step(None, true, 0));
        assert_eq!(fsm.receive(&adv(128, 100), false), step(None, true, 0));
        assert_eq!(fsm.receive(&adv(0, 100), true), step(None, true, 1000));
        assert_eq!(fsm.state(), Active);
        let lost = step(Some(Backup), false, 3500);
        assert_eq!(fsm.receive(&adv(128, 100), true), lost);

        // Without preemption, a lower priority is enough to stay Active, but not to win.
        let (mut fsm, _) = Fsm::start(3, 200, false, 100);
        assert_eq!(fsm.receive(&adv(1, 100), false).timer, Some(centis(321)));
        fsm.timeout();
        assert_eq!(fsm.receive(&adv(1, 100), true).enter, None);

        let (mut owner, first) = Fsm::start(3, OWNER, false, 100);
        assert_eq!(first, step(Some(Active), true, 1000));
        assert_eq!(owner.receive(&adv(OWNER, 100), true), Step::default());
    }
}
