//! Linux cannot send IPv6 packets to an IPv4 next hop, not even in MPLS (RFC 4798, RFC 4659).
//! So that next hop gets an IPv6 address: an entry in the neighbor table with its MAC address.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::TryStreamExt;
use netlink_packet_route::AddressFamily;
use netlink_packet_route::neighbour::{NeighbourAddress, NeighbourAttribute, NeighbourState};
use rtnetlink::Handle;
use tracing::{debug, warn};

use crate::SysError;

/// How often to look whether a MAC address has changed
const REFRESH: Duration = Duration::from_secs(10);

type Known = Arc<Mutex<HashMap<(u32, Ipv4Addr), [u8; 6]>>>;

pub struct StandIns {
    handle: Handle,
    known: Known,
    /// Only one request at a time can read the whole table.
    lock: Arc<tokio::sync::Mutex<()>>,
    refresher: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

/// The address for a next hop, in the range that RFC 5214 has for this
fn stand_in(ip: Ipv4Addr) -> Ipv6Addr {
    let [a, b, c, d] = ip.octets().map(u16::from);
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0x5efe, a << 8 | b, c << 8 | d)
}

async fn mac_of(handle: &Handle, index: u32, ip: Ipv4Addr) -> Result<Option<[u8; 6]>, SysError> {
    let mut stream = handle
        .neighbours()
        .get()
        .set_address_family(AddressFamily::Inet)
        .execute();
    let failed = |e: rtnetlink::Error| SysError::Netlink(e.to_string());
    let wanted = NeighbourAttribute::Destination(NeighbourAddress::Inet(ip));
    let mut found = None;
    while let Some(msg) = stream.try_next().await.map_err(failed)? {
        let is_lost = [NeighbourState::Incomplete, NeighbourState::Failed];
        if msg.header.ifindex == index
            && !is_lost.contains(&msg.header.state)
            && msg.attributes.contains(&wanted)
        {
            found = msg.attributes.iter().find_map(|a| match a {
                NeighbourAttribute::LinkLayerAddress(mac) => mac.as_slice().try_into().ok(),
                _ => None,
            });
        }
    }
    Ok(found)
}

/// Makes the kernel look for the MAC address.
fn ask(ip: Ipv4Addr) {
    // The discard service: whoever gets this ignores it.
    let sent = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .and_then(|s| s.send_to(&[], (IpAddr::V4(ip), 9)));
    if let Err(e) = sent {
        debug!(%ip, "cannot send to the next hop: {e}");
    }
}

async fn install(handle: &Handle, index: u32, ip: Ipv4Addr, mac: [u8; 6]) -> Result<(), SysError> {
    let add = handle.neighbours().add(index, stand_in(ip).into());
    let add = add
        .link_layer_address(&mac)
        .state(NeighbourState::Permanent);
    let done = add.replace().execute().await;
    done.map_err(|e| SysError::Netlink(format!("cannot add a neighbor for {ip}: {e}")))
}

impl StandIns {
    pub fn new(handle: Handle) -> Self {
        Self {
            handle,
            known: Known::default(),
            lock: Arc::default(),
            refresher: Mutex::new(None),
        }
    }

    /// The IPv6 address to use for `ip` on this interface
    pub async fn get(&self, index: u32, ip: Ipv4Addr) -> Result<Ipv6Addr, SysError> {
        let known = |k: &Known| k.lock().expect("lock poisoned").contains_key(&(index, ip));
        if known(&self.known) {
            return Ok(stand_in(ip));
        }
        let _guard = self.lock.lock().await;
        for attempt in 0..10 {
            if let Some(mac) = mac_of(&self.handle, index, ip).await? {
                install(&self.handle, index, ip, mac).await?;
                self.remember(index, ip, mac);
                return Ok(stand_in(ip));
            }
            if attempt == 0 {
                ask(ip);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Err(SysError::Netlink(format!(
            "the next hop {ip} does not answer"
        )))
    }

    fn remember(&self, index: u32, ip: Ipv4Addr, mac: [u8; 6]) {
        self.known
            .lock()
            .expect("lock poisoned")
            .insert((index, ip), mac);
        let mut refresher = self.refresher.lock().expect("lock poisoned");
        if refresher.is_none() {
            let (handle, known, lock) =
                (self.handle.clone(), self.known.clone(), self.lock.clone());
            *refresher = Some(tokio::spawn(async move {
                loop {
                    tokio::time::sleep(REFRESH).await;
                    let _guard = lock.lock().await;
                    refresh(&handle, &known).await;
                }
            }));
        }
    }
}

async fn refresh(handle: &Handle, known: &Known) {
    let all = known.lock().expect("lock poisoned").clone();
    for ((index, ip), old) in all {
        match mac_of(handle, index, ip).await {
            Ok(Some(mac)) if mac != old => match install(handle, index, ip, mac).await {
                Ok(()) => {
                    known
                        .lock()
                        .expect("lock poisoned")
                        .insert((index, ip), mac);
                }
                Err(e) => warn!("{e}"),
            },
            Ok(Some(_)) => {}
            Ok(None) => ask(ip),
            Err(e) => debug!("cannot read the neighbor table: {e}"),
        }
    }
}

impl Drop for StandIns {
    fn drop(&mut self) {
        if let Some(refresher) = self.refresher.lock().expect("lock poisoned").take() {
            refresher.abort();
        }
    }
}
