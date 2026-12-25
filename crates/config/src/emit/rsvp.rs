use super::{Writer, te, word};
use crate::more::RsvpSettings;

pub(super) fn rsvp(w: &mut Writer, c: &RsvpSettings) {
    w.some("address", c.address);
    w.opt("refresh", c.refresh, 30);
    w.some("hello", c.hello);
    if !c.refresh_reduction {
        w.line("refresh-reduction off");
    }
    w.opt("node-hello", c.node_hello, 9);
    for (pattern, bandwidth) in &c.interfaces {
        let head = format!("interface {}", word(pattern));
        match bandwidth {
            Some(bandwidth) => w.block(&head, |w| w.line(format!("bandwidth {bandwidth}"))),
            None => w.line(head),
        }
    }
    for t in &c.tunnels {
        w.block(&format!("tunnel {}", word(&t.name)), |w| {
            w.line(format!("to {}", t.to));
            w.opt("bandwidth", t.bandwidth, 0);
            if (t.setup, t.hold) != (7, 7) {
                w.line(format!("priority {} {}", t.setup, t.hold));
            }
            let hops = t.path.iter().map(|hop| {
                let loose = if hop.loose { "loose " } else { "" };
                format!("{loose}{}", hop.address)
            });
            te::list(w, "path", hops);
            w.flag("pce", t.ask);
            te::list(w, "exclude", &t.exclude);
            te::list(w, "include-any", &t.include_any);
            te::list(w, "include-all", &t.include_all);
            if let Some(p) = t.protection {
                let node = if p.node { " node" } else { "" };
                let bandwidth = if p.bandwidth { " bandwidth" } else { "" };
                w.line(format!("fast-reroute{node}{bandwidth}"));
            }
            te::list(w, "route", &t.routes);
        });
    }
}
