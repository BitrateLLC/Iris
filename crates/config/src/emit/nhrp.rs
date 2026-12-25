use super::{Writer, quote, word};
use crate::more::NhrpSettings;

pub(super) fn nhrp(w: &mut Writer, c: &NhrpSettings) {
    w.line(format!("interface {}", word(&c.interface)));
    for (key, all) in [("server", &c.servers), ("peer", &c.peers)] {
        for (inside, outside) in all {
            w.line(format!("{key} {inside} at {outside}"));
        }
    }
    w.some("source", c.source);
    w.opt("holding-time", c.holding_time, NhrpSettings::HOLDING_TIME);
    w.some("password", c.password.as_deref().map(quote));
    w.flag("unique", c.unique);
    if !c.shortcut {
        w.line("shortcut off");
    }
    w.flag("redirect", c.redirect);
}
