//! What the neighbor has sent, before the import filter.

use std::net::IpAddr;
use std::sync::Arc;

use ipnet::{Ipv4Net, Ipv6Net};
use iris_types::{
    AddrFamily, ExtAttrKey, ExtAttrValue, Mixed, Mixer, Moment, NetAddr, PrefixMap, RouteAttrs,
    TightMap,
};

/// A prefix and the path ID of the neighbor (RFC 7911), which is 0 without such IDs
type Path = (NetAddr, u32);

/// The routes by prefix and path ID. Usually all have the path ID 0, which is then not kept for each.
#[derive(Default)]
pub(crate) struct AdjRibIn {
    /// The keys come from `mixer`.
    ipv4: TightMap<u64, ReceivedRoute, Mixed>,
    mixer: Mixer,
    ipv6: TightMap<Ipv6Net, ReceivedRoute>,
    others: PrefixMap<ReceivedRoute, u32>,
}

#[derive(Debug, Clone)]
pub(crate) struct ReceivedRoute {
    /// Among them the next hop as it was received, to look it up again
    pub attrs: Arc<RouteAttrs>,
    /// When it came, in nanoseconds since 1970. There are many routes, so the last bit is for
    /// something else: the peer has not announced it again since the begin of an enhanced route
    /// refresh (RFC 7313).
    time: u64,
}

// There are many of them.
const _: () = assert!(size_of::<ReceivedRoute>() == 16);

impl ReceivedRoute {
    pub fn new(attrs: Arc<RouteAttrs>, time: Moment) -> Self {
        let time = time.as_nanos() & !1;
        Self { attrs, time }
    }

    pub fn last_modified(&self) -> Moment {
        Moment::from_nanos(self.time & !1)
    }

    pub fn set_last_modified(&mut self, time: Moment) {
        self.time = time.as_nanos() & !1 | self.time & 1;
    }

    pub fn is_refresh_pending(&self) -> bool {
        self.time & 1 == 1
    }

    pub fn set_refresh_pending(&mut self, is_pending: bool) {
        self.time = self.time & !1 | u64::from(is_pending);
    }

    pub fn next_hop(&self) -> Option<IpAddr> {
        match self.attrs.ext_attrs.get(&ExtAttrKey::BgpNextHop) {
            Some(ExtAttrValue::Ip(ip)) => Some(*ip),
            _ => None,
        }
    }
}

impl AdjRibIn {
    pub fn len(&self) -> usize {
        self.ipv4.len() + self.ipv6.len() + self.others.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn count(&self, family: AddrFamily) -> usize {
        let plain = match family {
            AddrFamily::Ipv4 => self.ipv4.len(),
            AddrFamily::Ipv6 => self.ipv6.len(),
        };
        plain + self.others.count(family)
    }

    pub fn get(&self, path: &Path) -> Option<&ReceivedRoute> {
        match path {
            (NetAddr::V4(net), 0) => self.ipv4.get(&key_of(&self.mixer, *net)),
            (NetAddr::V6(net), 0) => self.ipv6.get(net),
            _ => self.others.get(path),
        }
    }

    pub fn insert(&mut self, path: Path, route: ReceivedRoute) {
        match path {
            (NetAddr::V4(net), 0) => self.ipv4.insert(key_of(&self.mixer, net), route),
            (NetAddr::V6(net), 0) => self.ipv6.insert(net, route),
            _ => self.others.insert(path, route),
        };
    }

    pub fn remove(&mut self, path: &Path) -> Option<ReceivedRoute> {
        match path {
            (NetAddr::V4(net), 0) => self.ipv4.remove(&key_of(&self.mixer, *net)),
            (NetAddr::V6(net), 0) => self.ipv6.remove(net),
            _ => self.others.remove(path),
        }
    }

    /// Removes the routes for which `gone` holds, and tells which they were.
    pub fn extract(&mut self, mut gone: impl FnMut(Path, &ReceivedRoute) -> bool) -> Vec<Path> {
        let ipv4 = self
            .ipv4
            .extract(|key, route| gone(plain_v4(&self.mixer, *key), route));
        let ipv6 = self.ipv6.extract(|net, route| gone(plain_v6(net), route));
        let mut paths = self.others.extract(gone);
        paths.extend(ipv4.iter().map(|key| plain_v4(&self.mixer, *key)));
        paths.extend(ipv6.iter().map(plain_v6));
        paths
    }

    pub fn keys(&self) -> impl Iterator<Item = Path> {
        self.iter().map(|(path, _)| path)
    }

    pub fn iter(&self) -> impl Iterator<Item = (Path, &ReceivedRoute)> {
        let ipv4 = self
            .ipv4
            .iter()
            .map(|(key, route)| (plain_v4(&self.mixer, *key), route));
        let ipv6 = self.ipv6.iter().map(|(net, route)| (plain_v6(net), route));
        ipv4.chain(ipv6).chain(self.others.iter())
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = (Path, &mut ReceivedRoute)> {
        let ipv4 = self.ipv4.iter_mut();
        let ipv4 = ipv4.map(|(key, route)| (plain_v4(&self.mixer, *key), route));
        let ipv6 = self.ipv6.iter_mut();
        let ipv6 = ipv6.map(|(net, route)| (plain_v6(net), route));
        ipv4.chain(ipv6).chain(self.others.iter_mut())
    }
}

fn key_of(mixer: &Mixer, net: Ipv4Net) -> u64 {
    mixer.mix(u64::from(u32::from(net.addr())) << 8 | u64::from(net.prefix_len()))
}

fn plain_v4(mixer: &Mixer, key: u64) -> Path {
    let number = mixer.unmix(key);
    let address = (number >> 8) as u32;
    let net = Ipv4Net::new(address.into(), number as u8).expect("a valid length");
    (NetAddr::V4(net), 0)
}

fn plain_v6(net: &Ipv6Net) -> Path {
    (NetAddr::V6(*net), 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_types::{RouteDest, RouteSource};
    use std::time::SystemTime;

    #[test]
    fn path_id_0_is_like_any_other() {
        let prefix: NetAddr = "192.0.2.0/24".parse().unwrap();
        let v6: NetAddr = "2001:db8::/32".parse().unwrap();
        let attrs = RouteAttrs::new(1, RouteSource::Bgp, RouteDest::Blackhole);
        let now = Moment::from(SystemTime::now());
        let route = ReceivedRoute::new(Arc::new(attrs), now);
        let mut rib = AdjRibIn::default();
        let all = [(prefix, 0), (prefix, 7), (v6, 0), (v6, 7)];
        for path in all {
            rib.insert(path, route.clone());
            rib.insert(path, route.clone());
        }
        assert_eq!((rib.len(), rib.count(AddrFamily::Ipv4)), (4, 2));
        let mut keys: Vec<_> = rib.keys().collect();
        keys.sort_unstable();
        assert_eq!(keys, all);
        for (path, route) in rib.iter_mut() {
            route.set_refresh_pending(path.1 == 0);
        }
        assert!(now.as_nanos() - rib.get(&all[0]).unwrap().last_modified().as_nanos() < 2);
        let gone = rib.extract(|_, route| route.is_refresh_pending());
        assert_eq!(gone, [all[0], all[2]]);
        assert!(rib.get(&all[0]).is_none() && rib.remove(&all[0]).is_none());
        assert!(rib.remove(&all[1]).is_some() && rib.remove(&all[3]).is_some());
        assert!(rib.is_empty());
    }
}
