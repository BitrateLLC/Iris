//! This router's SRv6 segments (RFC 8986): addresses that are instructions for the packets sent
//! to them. They come from the configuration file and from protocols, and a task keeps the kernel in line.

use std::collections::BTreeMap;
use std::net::Ipv6Addr;
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};
use std::time::Duration;

use ipnet::Ipv6Net;
use iris_sys::{KernelBackend, SysError};
use iris_types::{InterfaceInfo, Sid, SidAction, interface_matches};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

const CHECK_EVERY: Duration = Duration::from_secs(10);

#[derive(Default)]
struct Config {
    /// Patterns for the interfaces that accept packets with a segment routing header
    interfaces: Vec<String>,
    sids: Vec<Sid>,
    /// Those of protocols, by their names
    others: BTreeMap<String, Vec<Sid>>,
}

impl Config {
    /// The configuration file comes first.
    fn all(&self) -> Vec<Sid> {
        let mut out = self.sids.clone();
        for sid in self.others.values().flatten() {
            if out.iter().all(|s| s.prefix() != sid.prefix()) {
                out.push(sid.clone());
            }
        }
        out
    }
}

#[derive(Clone, Default)]
pub struct SidTable {
    config: Arc<StdMutex<Config>>,
    changes: watch::Sender<()>,
}

impl SidTable {
    fn lock(&self) -> MutexGuard<'_, Config> {
        self.config.lock().expect("SID table lock poisoned")
    }

    pub fn configure(&self, interfaces: Vec<String>, sids: Vec<Sid>) {
        let mut config = self.lock();
        (config.interfaces, config.sids) = (interfaces, sids);
        drop(config);
        self.changes.send_replace(());
    }

    /// Sets all segments of a protocol.
    pub fn set(&self, protocol: &str, sids: Vec<Sid>) {
        let mut config = self.lock();
        let old = match sids.is_empty() {
            true => config.others.remove(protocol).unwrap_or_default(),
            false => {
                let old = config.others.insert(protocol.into(), sids.clone());
                old.unwrap_or_default()
            }
        };
        drop(config);
        if old != sids {
            self.changes.send_replace(());
        }
    }

    /// Whether nobody but this protocol has the address.
    pub fn is_free_for(&self, protocol: &str, address: Ipv6Addr) -> bool {
        let config = self.lock();
        let others = config.others.iter().filter(|(name, _)| *name != protocol);
        let mut all = config.sids.iter().chain(others.flat_map(|(_, s)| s));
        all.all(|sid| sid.address != address)
    }

    /// Tells of changes.
    pub fn subscribe(&self) -> watch::Receiver<()> {
        self.changes.subscribe()
    }

    pub fn list(&self) -> Vec<Sid> {
        self.lock().all()
    }

    /// Keeps the kernel's routes for segments like this table until `cancel`, then removes them.
    pub(crate) async fn sync(self, kernel: Arc<dyn KernelBackend>, cancel: CancellationToken) {
        let mut changes = self.changes.subscribe();
        let mut check = tokio::time::interval(CHECK_EVERY);
        let mut installed = BTreeMap::new();
        let mut problem = String::new();
        // Nothing is touched for as long as there are no segments.
        let mut used = false;
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                _ = check.tick() => {}
                _ = changes.changed() => changes.mark_unchanged(),
            }
            used |= !self.lock().all().is_empty();
            if !used {
                continue;
            }
            let now = match self.sync_once(kernel.as_ref(), &mut installed).await {
                Ok(()) => String::new(),
                Err(e) => e.to_string(),
            };
            if now != problem && !now.is_empty() {
                warn!(error = %now, "cannot install SRv6 segments (will retry)");
            } else if now != problem {
                info!("SRv6 segments are installed");
            }
            problem = now;
        }
        for prefix in installed.into_keys() {
            if let Err(e) = kernel.delete_sid(prefix).await {
                debug!(%prefix, error = %e, "cannot remove a segment");
            }
        }
    }

    /// `installed` has what the kernel was told: it does not list all of it.
    async fn sync_once(
        &self,
        kernel: &dyn KernelBackend,
        installed: &mut BTreeMap<Ipv6Net, (Sid, String)>,
    ) -> Result<(), SysError> {
        let interfaces = kernel.list_interfaces().await?;
        let (accept, sids) = {
            let config = self.lock();
            let accepts = |i: &&InterfaceInfo| {
                config
                    .interfaces
                    .iter()
                    .any(|p| interface_matches(p, &i.name))
            };
            let accept = interfaces.iter().filter(accepts).map(|i| i.name.clone());
            (accept.collect::<Vec<_>>(), config.all())
        };
        // The kernel wants an interface even where it means nothing, and only not `lo`.
        let usable = |i: &&InterfaceInfo| i.up && !i.loopback;
        let any = interfaces.iter().filter(usable).min_by_key(|i| {
            let preferred = accept.contains(&i.name);
            (!preferred, i.index)
        });
        let present = kernel.list_sids().await?;
        let mut old: Vec<Ipv6Net> = present.clone();
        old.extend(installed.keys());
        for prefix in old {
            if sids.iter().all(|s| s.prefix() != prefix) {
                if let Err(e) = kernel.delete_sid(prefix).await {
                    debug!(%prefix, error = %e, "cannot remove a segment");
                }
                installed.remove(&prefix);
            }
        }
        if sids.is_empty() {
            return Ok(());
        }
        let vrf = sids
            .iter()
            .any(|s| matches!(s.action, SidAction::EndDt4(_) | SidAction::EndDt46(_)));
        kernel.enable_srv6(&accept, vrf).await?;
        let mut result = Ok(());
        for sid in sids {
            let device = match &sid.action {
                SidAction::EndX(hop) | SidAction::EndDx4(hop) | SidAction::EndDx6(hop) => {
                    hop.interface.clone()
                }
                _ => None,
            };
            let Some(device) = device.or_else(|| any.map(|i| i.name.clone())) else {
                return Err(SysError::Netlink("there is no interface to use".into()));
            };
            let wanted = (sid.clone(), device);
            let prefix = sid.prefix();
            if present.contains(&prefix) && installed.get(&prefix) == Some(&wanted) {
                continue;
            }
            match kernel.replace_sid(&sid, &wanted.1).await {
                Ok(()) => {
                    installed.insert(prefix, wanted);
                }
                Err(e) => result = Err(SysError::Netlink(format!("segment {sid}: {e}"))),
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_sys::memory::MemoryKernelBackend;
    use iris_types::csid::SidStructure;

    #[tokio::test]
    async fn segments_come_and_go_with_the_configuration() {
        let kernel = Arc::new(MemoryKernelBackend::with_interfaces(vec![InterfaceInfo {
            index: 2,
            name: "eth0".into(),
            up: true,
            ..Default::default()
        }]));
        let table = SidTable::default();
        let cancel = CancellationToken::new();
        let task = tokio::spawn(table.clone().sync(kernel.clone(), cancel.clone()));
        let installed = async || {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let sids = kernel.list_sids().await.unwrap();
            sids.iter().map(Ipv6Net::to_string).collect::<Vec<_>>()
        };
        let sid = |address: &str, action| Sid {
            address: address.parse().unwrap(),
            action,
            next: None,
            psp: false,
        };
        let (end, dt6) = (SidAction::End, SidAction::EndDt6(254));
        table.configure(
            vec![],
            vec![
                sid("fc00::1", end.clone()),
                sid("fc00::6", dt6.clone()),
                Sid {
                    next: SidStructure::new(32, 16, 0),
                    ..sid("fc00:0:5::", end)
                },
            ],
        );
        assert_eq!(
            installed().await,
            ["fc00::1/128", "fc00::6/128", "fc00:0:5::/48"]
        );
        // A protocol cannot have what the configuration has.
        let into = SidAction::EndB6(vec!["fc00:0:9::".parse().unwrap()]);
        let own = vec![sid("fc00::6", into.clone()), sid("fc00::b", into)];
        table.set("policies", own);
        assert!(!table.is_free_for("policies", "fc00::6".parse().unwrap()));
        assert_eq!(table.list().len(), 4);
        table.configure(vec![], vec![sid("fc00::6", dt6)]);
        assert_eq!(installed().await, ["fc00::6/128", "fc00::b/128"]);
        table.set("policies", vec![]);
        assert_eq!(installed().await, ["fc00::6/128"]);
        cancel.cancel();
        task.await.unwrap();
        assert_eq!(installed().await, [""; 0]);
    }
}
