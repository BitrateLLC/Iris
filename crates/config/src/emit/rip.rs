use iris_auth::{MacAlgorithm, RipAuth};

use super::{Writer, quote, word};
use crate::more::{RipSettings, RipSplitHorizon};

pub(super) fn rip(w: &mut Writer, c: &RipSettings) {
    w.opt("update-interval", c.update, 30);
    w.opt("timeout", c.timeout, c.update * 6);
    w.opt("garbage-time", c.garbage, c.update * 4);
    for i in &c.interfaces {
        w.block(&format!("interface {}", word(&i.pattern)), |w| {
            w.opt("metric", i.metric, 1);
            w.flag("passive", i.passive);
            match i.split_horizon {
                RipSplitHorizon::Poison => {}
                RipSplitHorizon::Quiet => w.line("split-horizon on"),
                RipSplitHorizon::Off => w.line("split-horizon off"),
            }
            match &i.auth {
                RipAuth::None => {}
                RipAuth::Password(p) => w.line(format!("authentication simple {}", quote(p))),
                RipAuth::Keys(keys) => {
                    for key in keys {
                        let kind = key.algorithm.map_or("md5", MacAlgorithm::name);
                        let (id, key) = (key.id, quote(&key.key));
                        w.line(format!("authentication {kind} key {id} {key}"));
                    }
                }
            }
        });
    }
}
