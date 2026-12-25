use iris_auth::IsisAuth;

use super::{Writer, bfd_request, quote, spf_delay, te, word};
use crate::more::{IsisMetricStyle, IsisSettings};

/// In groups of 4 digits
fn hex(bytes: &[u8]) -> String {
    let groups = bytes.chunks(2);
    let groups = groups.map(|g| g.iter().map(|b| format!("{b:02x}")).collect::<String>());
    groups.collect::<Vec<_>>().join(".")
}

fn authentication(w: &mut Writer, key: &str, auth: &IsisAuth) {
    match auth {
        IsisAuth::None => {}
        IsisAuth::Password(p) => w.line(format!("{key} simple {}", quote(p))),
        IsisAuth::Md5(p) => w.line(format!("{key} hmac-md5 {}", quote(p))),
        IsisAuth::Keys(keys) => {
            for k in keys {
                let (kind, id, password) = (k.algorithm.name(), k.id, quote(&k.key));
                w.line(format!("{key} {kind} key {id} {password}"));
            }
        }
    }
}

fn levels((one, two): (bool, bool)) -> String {
    let words = [(one, " 1"), (two, " 2")].map(|(on, word)| if on { word } else { "" });
    format!("level{}", words.concat())
}

pub(super) fn isis(w: &mut Writer, c: &IsisSettings) {
    for area in &c.areas {
        // The first byte says what kind of address it is.
        let (first, rest) = area.split_at(1);
        let rest = if rest.is_empty() {
            String::new()
        } else {
            format!(".{}", hex(rest))
        };
        w.line(format!("area {}{rest}", hex(first)));
    }
    w.some("system-id", c.system.as_ref().map(|id| hex(id)));
    if c.levels != (false, true) {
        w.line(levels(c.levels));
    }
    w.some("hostname", c.hostname.as_deref().map(quote));
    w.flag("multi-topology", c.multi_topology);
    match c.metric_style {
        IsisMetricStyle::Wide => {}
        IsisMetricStyle::Narrow => w.line("metric-style narrow"),
        IsisMetricStyle::Both => w.line("metric-style both"),
    }
    authentication(w, "authentication", &c.auth);
    if let Some(auth) = &c.area_auth {
        authentication(w, "area-authentication", auth);
    }
    w.flag("overload", c.overload);
    w.opt("overload-at-start", c.overload_at_start, 0);
    w.opt("lifetime", c.lifetime, 1200);
    w.opt("refresh", c.refresh, c.lifetime / 4 * 3);
    w.opt("lsp-size", c.lsp_size, 1492);
    te::list(w, "leak", &c.leak);
    w.some("traffic-engineering", c.traffic_engineering);
    w.flag("fast-reroute", c.fast_reroute);
    te::algorithms(w, &c.algorithms);
    te::segment_routing(w, c.segment_routing.as_ref());
    te::locators(w, &c.locators);
    spf_delay(w, c.spf_delay);
    for i in &c.interfaces {
        w.block(&format!("interface {}", word(&i.pattern)), |w| {
            if let Some(l) = i.levels {
                w.line(levels(l));
            }
            if i.is_link {
                w.line("network-type ptp");
            }
            w.some("metric", i.metric);
            w.opt("priority", i.priority, 64);
            w.opt("hello-interval", i.hello_interval, 3);
            w.opt("hello-multiplier", i.multiplier, 10);
            w.flag("passive", i.passive);
            if !i.padding {
                w.line("padding off");
            }
            bfd_request(w, i.bfd);
            authentication(w, "authentication", &i.auth);
            te::link(w, &i.te);
        });
    }
}
