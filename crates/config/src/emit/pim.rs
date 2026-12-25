use iris_auth::TcpAuth;

use super::{Writer, quote, te, word};
use crate::more::{PimSettings, Querier};

fn querier(w: &mut Writer, q: &Querier, is_v6: bool) {
    let usual = Querier::new(is_v6);
    w.block(if is_v6 { "mld" } else { "igmp" }, |w| {
        w.opt("version", q.version, usual.version);
        w.opt("query-interval", q.query_interval, usual.query_interval);
        let usual_response = usual.response_interval;
        w.opt("response-interval", q.response_interval, usual_response);
        w.opt("robustness", q.robustness, usual.robustness);
        let usual_last = usual.last_member_interval;
        w.opt("last-member-interval", q.last_member_interval, usual_last);
    });
}

pub(super) fn pim(w: &mut Writer, c: &PimSettings, is_v6: bool) {
    for (address, ranges) in &c.points {
        w.block(&format!("rendezvous-point {address}"), |w| {
            te::list(w, "group", ranges);
        });
    }
    te::list(w, "source-specific", &c.source_specific);
    if !c.shortest_path {
        w.line("shortest-path off");
    }
    w.opt("join-interval", c.join_interval, 60);
    w.opt("keepalive", c.keepalive, 210);
    w.some("register-source", c.register_source);
    for i in &c.interfaces {
        w.block(&format!("interface {}", word(&i.pattern)), |w| {
            w.opt("dr-priority", i.priority, 1);
            w.opt("hello-interval", i.hello_interval, 30);
            w.flag("passive", i.passive);
            if let Some(q) = &i.querier {
                querier(w, q, is_v6);
            }
        });
    }
    if let Some(m) = &c.msdp {
        w.block("msdp", |w| {
            w.line(format!("address {}", m.address));
            w.some("originator", m.originator);
            for p in &m.peers {
                w.block(&format!("peer {}", p.address), |w| {
                    w.some("mesh-group", p.mesh_group.as_deref().map(word));
                    w.flag("default", p.is_default);
                    if let TcpAuth::Md5(password) = &p.auth {
                        w.line(format!("password {}", quote(password)));
                    }
                });
            }
        });
    }
}
