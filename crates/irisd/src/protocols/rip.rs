//! Starts RIP.

use std::time::Duration;

use iris_config::more::{MoreProtoConfig, RipSettings, RipSplitHorizon};
use iris_core::{ChannelSettings, Protocol};
use iris_rip::{InterfaceSettings, RipConfig, RipProtocol, SplitHorizon};

pub fn build(
    cfg: &MoreProtoConfig,
    c: &RipSettings,
    mut channels: Vec<ChannelSettings>,
) -> Box<dyn Protocol> {
    let name = cfg.name.clone();
    let seconds = |s: u32| Duration::from_secs(s.into());
    let interfaces = c.interfaces.iter().map(|i| InterfaceSettings {
        pattern: i.pattern.clone(),
        metric: i.metric,
        passive: i.passive,
        split_horizon: match i.split_horizon {
            RipSplitHorizon::Poison => SplitHorizon::Poison,
            RipSplitHorizon::Quiet => SplitHorizon::Quiet,
            RipSplitHorizon::Off => SplitHorizon::Off,
        },
        auth: i.auth.clone(),
    });
    Box::new(RipProtocol::new(RipConfig {
        name,
        interfaces: interfaces.collect(),
        update: seconds(c.update),
        timeout: seconds(c.timeout),
        garbage: seconds(c.garbage),
        channel: channels.remove(0),
    }))
}
