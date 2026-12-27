//! BGP-LS (RFC 9552): the topology of the network for a neighbor, such as a controller, and what
//! neighbors say about theirs. The latter is only shown, not passed on to other neighbors.

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;

use iris_core::LinkStateTable;
use iris_core::link_state::{is_attribute_valid, is_nlri_valid};
use tokio::sync::watch;
use tracing::debug;

use crate::packet::{
    AFI_LINK_STATE, BgpMessage, PathAttribute, RR_SUBTYPE_BORR, RR_SUBTYPE_EORR, SAFI_LINK_STATE,
    UpdateMessage,
};

/// How many bytes of withdrawn NLRIs go into one message.
const WITHDRAWN_BYTES: usize = 2048;

/// The link state part of a session. What the neighbor said is gone together with it.
pub(crate) struct LinkStateSession {
    table: LinkStateTable,
    protocol: String,
    local_as: u32,
    next_hop: IpAddr,
    /// ORIGIN, AS_PATH and so on, the same for all
    attributes: Vec<PathAttribute>,
    changes: watch::Receiver<()>,
    /// What the neighbor has, by NLRI. `None`: it needs the attributes again.
    sent: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    /// NLRIs to announce with their attributes, or to withdraw
    queue: VecDeque<(Vec<u8>, Option<Vec<u8>>)>,
    /// For when the queue is empty
    finally: Option<BgpMessage>,
}

fn end_of_rib() -> BgpMessage {
    BgpMessage::Update(UpdateMessage {
        attributes: vec![PathAttribute::LinkStateUnreach(Vec::new())],
        ..Default::default()
    })
}

fn refresh_marker(subtype: u8) -> BgpMessage {
    BgpMessage::RouteRefresh {
        afi: AFI_LINK_STATE,
        subtype,
        safi: SAFI_LINK_STATE,
    }
}

impl LinkStateSession {
    pub fn new(
        table: LinkStateTable,
        protocol: &str,
        local_as: u32,
        next_hop: IpAddr,
        attributes: Vec<PathAttribute>,
    ) -> Self {
        let mut session = Self {
            changes: table.subscribe(),
            table,
            protocol: protocol.into(),
            local_as,
            next_hop,
            attributes,
            sent: BTreeMap::new(),
            queue: VecDeque::new(),
            finally: Some(end_of_rib()),
        };
        session.compare();
        session
    }

    /// Queues what the neighbor does not know yet.
    fn compare(&mut self) {
        let own = self.table.own(self.local_as);
        let gone = self.sent.keys().filter(|nlri| !own.contains_key(*nlri));
        self.queue = gone.map(|nlri| (nlri.clone(), None)).collect();
        for (nlri, attribute) in own {
            if self.sent.get(&nlri).and_then(Option::as_ref) != Some(&attribute) {
                self.queue.push_back((nlri, Some(attribute)));
            }
        }
    }

    /// Waits until there may be something new to send.
    pub async fn changed(&mut self) {
        if self.changes.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
        self.compare();
    }

    /// Starts to send everything again. Returns the message that has to come first.
    pub fn resend(&mut self, enhanced: bool) -> Option<BgpMessage> {
        self.sent
            .values_mut()
            .for_each(|attribute| *attribute = None);
        self.compare();
        if !enhanced {
            return None;
        }
        self.finally = Some(refresh_marker(RR_SUBTYPE_EORR));
        Some(refresh_marker(RR_SUBTYPE_BORR))
    }

    pub fn next_message(&mut self) -> Option<BgpMessage> {
        let Some((nlri, attribute)) = self.queue.pop_front() else {
            return self.finally.take();
        };
        let mut update = UpdateMessage::default();
        if let Some(attribute) = attribute {
            update.attributes.push(PathAttribute::LinkStateReach {
                next_hop: self.next_hop,
                nlri: vec![nlri.clone()],
            });
            update.attributes.extend(self.attributes.iter().cloned());
            update
                .attributes
                .push(PathAttribute::LinkState(attribute.clone()));
            self.sent.insert(nlri, Some(attribute));
        } else {
            let mut size = nlri.len();
            let mut withdrawn = vec![nlri];
            while size < WITHDRAWN_BYTES
                && let Some((nlri, _)) = self.queue.pop_front_if(|(_, a)| a.is_none())
            {
                size += nlri.len();
                withdrawn.push(nlri);
            }
            for nlri in &withdrawn {
                self.sent.remove(nlri);
            }
            update
                .attributes
                .push(PathAttribute::LinkStateUnreach(withdrawn));
        }
        Some(BgpMessage::Update(update))
    }

    /// Takes the link state out of an UPDATE. Returns whether there was any, and nothing else. An
    /// UPDATE without any content is the End-of-RIB of IPv4.
    pub fn receive(&self, update: &mut UpdateMessage) -> bool {
        let (mut reach, mut unreach) = (Vec::new(), Vec::new());
        let mut attribute = Vec::new();
        let mut usable = true;
        let mut found = false;
        update.attributes.retain_mut(|a| {
            match a {
                PathAttribute::LinkStateReach { nlri, .. } => reach.append(nlri),
                PathAttribute::LinkStateUnreach(nlri) => unreach.append(nlri),
                PathAttribute::LinkState(value) => attribute = std::mem::take(value),
                PathAttribute::AsPath(path) => {
                    usable &= path.iter().all(|s| !s.asns().contains(&self.local_as));
                    return true;
                }
                PathAttribute::MalformedKnown { .. } => {
                    usable = false;
                    return true;
                }
                _ => return true,
            }
            found = true;
            false
        });
        for nlri in unreach {
            self.table.learn(&self.protocol, nlri, None);
        }
        if !is_attribute_valid(&attribute) {
            // The objects stay, so that it shows that something is missing.
            debug!(protocol = %self.protocol, "discarding a malformed BGP-LS attribute");
            attribute.clear();
        }
        for nlri in reach {
            if is_nlri_valid(&nlri) {
                let attribute = usable.then(|| attribute.clone());
                self.table.learn(&self.protocol, nlri, attribute);
            } else {
                debug!(protocol = %self.protocol, "discarding a malformed BGP-LS NLRI");
            }
        }
        let others = update.attributes.iter().any(|a| {
            matches!(
                a,
                PathAttribute::MpReachNlri { .. } | PathAttribute::MpUnreachNlri { .. }
            )
        });
        found && !others && update.nlri.is_empty() && update.withdrawn_routes.is_empty()
    }
}

impl Drop for LinkStateSession {
    fn drop(&mut self) {
        self.table.release_all(&self.protocol);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_core::link_state::{Node, Object, ObjectKind};

    #[test]
    fn a_refresh_loses_no_withdrawals() {
        let object = |id: u8| {
            let node = Node {
                area: None,
                id: vec![10, 0, 0, id],
            };
            let object = Object {
                protocol: 3,
                instance: 0,
                node,
                kind: ObjectKind::Node,
            };
            (object, Vec::new())
        };
        let table = LinkStateTable::default();
        let next_hop = IpAddr::from([10, 0, 0, 1]);
        table.publish("ospf", [object(1), object(2)].into());
        let mut session = LinkStateSession::new(table.clone(), "b", 1, next_hop, Vec::new());
        let drain = |session: &mut LinkStateSession| {
            let mut count = (0, 0);
            while let Some(message) = session.next_message() {
                let BgpMessage::Update(update) = message else {
                    continue;
                };
                for a in update.attributes {
                    match a {
                        PathAttribute::LinkStateReach { nlri, .. } => count.0 += nlri.len(),
                        PathAttribute::LinkStateUnreach(nlri) => count.1 += nlri.len(),
                        _ => {}
                    }
                }
            }
            count
        };
        assert_eq!(drain(&mut session), (2, 0));
        table.publish("ospf", [object(1)].into());
        session.compare();
        session.resend(false);
        // Another change comes before anything is sent.
        session.compare();
        assert_eq!(drain(&mut session), (1, 1));
        session.compare();
        assert_eq!(drain(&mut session), (0, 0));
    }
}
