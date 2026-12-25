use super::{Writer, bfd_request, quote, word};
use crate::more::{RiftInterface, RiftKey, RiftLevel, RiftSettings};

fn keys(w: &mut Writer, name: &str, keys: &[RiftKey]) {
    for k in keys {
        let (kind, id, key) = (k.algorithm.name(), k.id, quote(&k.key));
        w.line(format!("{name} {kind} key {id} {key}"));
    }
}

pub(super) fn rift(w: &mut Writer, c: &RiftSettings) {
    match c.level {
        RiftLevel::Auto => {}
        RiftLevel::Leaf => w.line("level leaf"),
        RiftLevel::LeafToLeaf => w.line("level leaf-to-leaf"),
        RiftLevel::Top => w.line("level top-of-fabric"),
        RiftLevel::Number(level) => w.line(format!("level {level}")),
    }
    if let Some(id) = c.system {
        let part = |n: u32| (id >> (48 - 16 * n)) & 0xffff;
        let parts = (0..4).map(|n| format!("{:04x}", part(n)));
        w.line(format!("system-id {}", parts.collect::<Vec<_>>().join(".")));
    }
    w.some("hostname", c.hostname.as_deref().map(quote));
    w.opt("pod", c.pod, 0);
    w.flag("overload", c.overload);
    if !c.flood_reduction {
        w.line("flood-reduction off");
    }
    if !c.discard {
        w.line("discard-default off");
    }
    w.opt("holding-time", c.holding_time, RiftSettings::HOLDING_TIME);
    w.opt("lifetime", c.lifetime, RiftSettings::LIFETIME);
    keys(w, "authentication", &c.auth);
    keys(w, "origin-authentication", &c.origin_auth);
    for i in &c.interfaces {
        w.block(&format!("interface {}", word(&i.pattern)), |w| {
            w.opt("metric", i.metric, 1);
            w.opt("bandwidth", i.bandwidth, RiftInterface::BANDWIDTH);
            w.flag("passive", i.passive);
            bfd_request(w, i.bfd);
        });
    }
}
