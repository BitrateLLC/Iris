//! Routes as BGP messages for those who only watch: BMP and MRT.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use iris_types::{AddrFamily, ExtAttrKey, ExtAttrValue, NetAddr, RouteDest, RouteEntry};

use crate::packet::{AFI_IPV4, AFI_IPV6, BgpOrigin, PathAttribute, SAFI_UNICAST, UpdateMessage};

/// The attributes of a route as the neighbor sent them, except for the next hop.
pub fn attributes_of(route: &RouteEntry) -> Vec<PathAttribute> {
    let known = &route.attrs.ext_attrs;
    let origin = match known.get(&ExtAttrKey::BgpOrigin) {
        Some(ExtAttrValue::U32(1)) => BgpOrigin::Egp,
        Some(ExtAttrValue::U32(2)) => BgpOrigin::Incomplete,
        _ => BgpOrigin::Igp,
    };
    let path = match known.get(&ExtAttrKey::BgpAsPath) {
        Some(ExtAttrValue::AsPath(path)) => path.clone(),
        _ => Vec::new(),
    };
    let mut attributes = vec![PathAttribute::Origin(origin), PathAttribute::AsPath(path)];
    for (key, value) in known.iter() {
        attributes.push(match (key, value) {
            (ExtAttrKey::BgpLocalPref, ExtAttrValue::U32(v)) => PathAttribute::LocalPref(*v),
            (ExtAttrKey::BgpMed, ExtAttrValue::U32(v)) => PathAttribute::Med(*v),
            (ExtAttrKey::BgpAtomicAggregate, ExtAttrValue::Bool(true)) => {
                PathAttribute::AtomicAggregate
            }
            (ExtAttrKey::BgpAggregator, ExtAttrValue::Aggregator(asn, ip)) => {
                PathAttribute::Aggregator { asn: *asn, ip: *ip }
            }
            (ExtAttrKey::BgpCommunity, ExtAttrValue::Communities(l)) if !l.is_empty() => {
                PathAttribute::Communities(l.clone())
            }
            (ExtAttrKey::BgpExtCommunity, ExtAttrValue::ExtCommunities(l)) if !l.is_empty() => {
                PathAttribute::ExtCommunities(l.clone())
            }
            (ExtAttrKey::BgpIpv6ExtCommunity, ExtAttrValue::Ipv6ExtCommunities(l))
                if !l.is_empty() =>
            {
                PathAttribute::Ipv6ExtCommunities(l.clone())
            }
            (ExtAttrKey::BgpLargeCommunity, ExtAttrValue::LargeCommunities(l)) if !l.is_empty() => {
                PathAttribute::LargeCommunities(l.clone())
            }
            (ExtAttrKey::BgpOriginatorId, ExtAttrValue::Ipv4(id)) => {
                PathAttribute::OriginatorId(*id)
            }
            (ExtAttrKey::BgpClusterList, ExtAttrValue::Ipv4List(l)) if !l.is_empty() => {
                PathAttribute::ClusterList(l.clone())
            }
            (ExtAttrKey::BgpAigp, ExtAttrValue::U64(metric)) => PathAttribute::Aigp(*metric),
            (ExtAttrKey::BgpOtc, ExtAttrValue::U32(asn)) => PathAttribute::Otc(*asn),
            (
                ExtAttrKey::BgpPrefixSid | ExtAttrKey::BgpUnknownTransitive,
                ExtAttrValue::RawAttrs(raw),
            ) => {
                attributes.extend(raw.iter().map(|(flags, type_code, data)| {
                    PathAttribute::Unknown {
                        flags: *flags,
                        type_code: *type_code,
                        data: data.clone(),
                    }
                }));
                continue;
            }
            _ => continue,
        });
    }
    attributes
}

/// The next hop that BGP has for a route, else where its packets go.
pub fn next_hop_of(route: &RouteEntry) -> Option<IpAddr> {
    match route.attrs.ext_attrs.get(&ExtAttrKey::BgpNextHop) {
        Some(ExtAttrValue::Ip(ip)) => Some(*ip),
        Some(ExtAttrValue::Ipv4(ip)) => Some(IpAddr::V4(*ip)),
        _ => match &route.attrs.dest {
            RouteDest::Unicast(hops) => hops.first().and_then(|hop| hop.gateway),
            _ => None,
        },
    }
}

/// Tells that all routes of an address family have been sent (RFC 4724).
pub fn end_of_rib(family: AddrFamily) -> UpdateMessage {
    let mut update = UpdateMessage::default();
    if family == AddrFamily::Ipv6 {
        update.attributes.push(PathAttribute::MpUnreachNlri {
            afi: AFI_IPV6,
            safi: SAFI_UNICAST,
            withdrawn: Vec::new(),
            path_ids: Vec::new(),
        });
    }
    update
}

/// The UPDATE that announces `route`, or withdraws `prefix` if there is none. `path_id` only gets
/// into the message if its encoding has room for that (RFC 7911).
pub fn update_for(
    router_id: Ipv4Addr,
    prefix: NetAddr,
    path_id: Option<u32>,
    route: Option<&RouteEntry>,
) -> UpdateMessage {
    let path_ids: Vec<u32> = path_id.into_iter().collect();
    let mut update = UpdateMessage::default();
    let Some(route) = route else {
        match prefix {
            NetAddr::V4(prefix) => {
                update.withdrawn_routes.push(prefix);
                update.withdrawn_path_ids = path_ids;
            }
            NetAddr::V6(_) | NetAddr::V6From(..) => {
                update.attributes.push(PathAttribute::MpUnreachNlri {
                    afi: AFI_IPV6,
                    safi: SAFI_UNICAST,
                    withdrawn: vec![prefix],
                    path_ids,
                });
            }
        }
        return update;
    };
    update.attributes = attributes_of(route);
    let next_hop = next_hop_of(route);
    match (prefix, next_hop) {
        (NetAddr::V4(prefix), None | Some(IpAddr::V4(_))) => {
            let next_hop = match next_hop {
                Some(IpAddr::V4(ip)) => ip,
                _ => router_id,
            };
            update.attributes.push(PathAttribute::NextHop(next_hop));
            update.nlri.push(prefix);
            update.nlri_path_ids = path_ids;
        }
        _ => {
            let afi = match prefix.family() {
                AddrFamily::Ipv4 => AFI_IPV4,
                AddrFamily::Ipv6 => AFI_IPV6,
            };
            let next_hop = next_hop.filter(IpAddr::is_ipv6);
            update.attributes.push(PathAttribute::MpReachNlri {
                afi,
                safi: SAFI_UNICAST,
                nexthop: next_hop.unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
                nexthop_ll: None,
                nlri: vec![prefix],
                path_ids,
                labels: Vec::new(),
            });
        }
    }
    update
}
