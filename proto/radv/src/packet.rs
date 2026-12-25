//! Router Advertisements and their options (RFC 4861, 4191, 8106 and 8781)

use std::net::{IpAddr, Ipv6Addr};

use iris_types::{AdvertisedPrefix, AdvertisementConfig};

const ROUTER_SOLICITATION: u8 = 133;
const ROUTER_ADVERTISEMENT: u8 = 134;
const HEADER_LEN: usize = 16;
/// Hosts drop fragments (RFC 6980), and any link takes packets of 1280 bytes.
const MAX_LEN: usize = 1280 - 40;

/// Whether this is a valid message by which a host asks for advertisements.
pub fn is_solicitation(source: IpAddr, hop_limit: Option<i32>, data: &[u8]) -> bool {
    let Some((head, mut options)) = data.split_first_chunk::<8>() else {
        return false;
    };
    if head[..2] != [ROUTER_SOLICITATION, 0] || hop_limit != Some(255) {
        return false;
    }
    while let [kind, len, ..] = *options {
        // A host without an address cannot be asking to be answered at its link-layer address.
        if len == 0 || (kind == 1 && source.is_unspecified()) {
            return false;
        }
        match options.get(usize::from(len) * 8..) {
            Some(rest) => options = rest,
            None => return false,
        }
    }
    options.is_empty()
}

/// An option, whose length is padded to a multiple of eight bytes
fn option(kind: u8, body: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![kind, 0];
    body.iter().for_each(|part| out.extend(*part));
    out.resize(out.len().next_multiple_of(8), 0);
    out[1] = (out.len() / 8) as u8;
    out
}

fn prefix_option(p: &AdvertisedPrefix) -> Vec<u8> {
    let flags = u8::from(p.on_link) << 7 | u8::from(p.autonomous) << 6;
    let network = p.prefix.network().octets();
    option(
        3,
        &[
            &[p.prefix.prefix_len(), flags],
            &p.valid.to_be_bytes(),
            &p.preferred.to_be_bytes(),
            &[0; 4],
            &network,
        ],
    )
}

fn preference_bits(preference: iris_types::RouterPreference) -> u8 {
    use iris_types::RouterPreference::{High, Low, Medium};
    match preference {
        Low => 0b11 << 3,
        Medium => 0,
        High => 0b01 << 3,
    }
}

/// How RFC 8781 writes the length of a prefix
pub fn nat64_length_code(len: u8) -> Option<u16> {
    [96, 64, 56, 48, 40, 32]
        .iter()
        .position(|l| *l == len)
        .map(|code| code as u16)
}

/// The advertisement, in several messages if one cannot hold everything. The last one before the
/// router stops says that it is not a default router any more.
pub fn advertisement(
    cfg: &AdvertisementConfig,
    prefixes: &[AdvertisedPrefix],
    mac: Option<[u8; 6]>,
    is_last: bool,
) -> Vec<Vec<u8>> {
    let mut options: Vec<Vec<u8>> = Vec::new();
    options.extend(mac.map(|mac| option(1, &[&mac])));
    options.extend(cfg.mtu.map(|mtu| option(5, &[&[0; 2], &mtu.to_be_bytes()])));
    options.extend(prefixes.iter().map(prefix_option));
    for route in &cfg.routes {
        let len = route.prefix.prefix_len();
        let lifetime = if is_last { 0 } else { route.lifetime };
        let network = route.prefix.network().octets();
        let network = match len {
            0 => &[],
            1..=64 => &network[..8],
            _ => &network[..],
        };
        let head = [len, preference_bits(route.preference)];
        options.push(option(24, &[&head, &lifetime.to_be_bytes(), network]));
    }
    let dns_lifetime = cfg.dns_lifetime.to_be_bytes();
    for servers in cfg.dns_servers.chunks(32) {
        let servers: Vec<u8> = servers.iter().flat_map(Ipv6Addr::octets).collect();
        options.push(option(25, &[&[0; 2], &dns_lifetime, &servers]));
    }
    // One option for each, since the length of an option is limited.
    for name in &cfg.dns_search {
        let mut encoded = Vec::new();
        for label in name.split('.') {
            encoded.push(label.len() as u8);
            encoded.extend(label.as_bytes());
        }
        encoded.push(0);
        options.push(option(31, &[&[0; 2], &dns_lifetime, &encoded]));
    }
    if let Some(prefix) = cfg.nat64
        && let Some(code) = nat64_length_code(prefix.prefix_len())
    {
        let eighths = if is_last { 0 } else { cfg.lifetime.div_ceil(8) };
        let head = (eighths << 3 | code).to_be_bytes();
        options.push(option(38, &[&head, &prefix.network().octets()[..12]]));
    }

    let lifetime = if is_last { 0 } else { cfg.lifetime };
    let mut flags = u8::from(cfg.managed) << 7 | u8::from(cfg.other_config) << 6;
    // RFC 4191, 2.2: no preference for what is not a default router
    if lifetime > 0 {
        flags |= preference_bits(cfg.preference);
    }
    let mut header = vec![ROUTER_ADVERTISEMENT, 0, 0, 0, cfg.hop_limit, flags];
    header.extend(lifetime.to_be_bytes());
    header.extend(cfg.reachable_ms.to_be_bytes());
    header.extend(cfg.retransmit_ms.to_be_bytes());
    debug_assert_eq!(header.len(), HEADER_LEN);

    let mut messages = vec![header.clone()];
    for option in options {
        let current = messages.last_mut().expect("there is always one");
        if current.len() + option.len() <= MAX_LEN {
            current.extend(option);
        } else {
            messages.push([&header[..], &option].concat());
        }
    }
    messages
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_types::{AdvertisedRoute, RouterPreference};

    #[test]
    fn writes_all_options() {
        let mut cfg = AdvertisementConfig::new("eth0".into());
        cfg.managed = true;
        cfg.preference = RouterPreference::High;
        cfg.mtu = Some(1400);
        cfg.routes = vec![AdvertisedRoute {
            prefix: "2001:db8:f::/48".parse().unwrap(),
            preference: RouterPreference::Low,
            lifetime: 60,
        }];
        cfg.dns_servers = vec!["2001:db8::53".parse().unwrap()];
        cfg.dns_search = vec!["example.org".into()];
        cfg.nat64 = Some("64:ff9b::/96".parse().unwrap());
        let prefix = AdvertisedPrefix::new("2001:db8:1::/64".parse().unwrap());
        let messages = advertisement(
            &cfg,
            std::slice::from_ref(&prefix),
            Some([2, 0, 0, 0, 0, 1]),
            false,
        );
        let [message] = &messages[..] else { panic!() };
        assert_eq!(
            message[..8],
            [134, 0, 0, 0, 64, 0x88, 1800u16.to_be_bytes()[0], 8]
        );
        let mut rest = &message[16..];
        let mut kinds = Vec::new();
        while !rest.is_empty() {
            let len = usize::from(rest[1]) * 8;
            kinds.push((rest[0], len));
            if rest[0] == 38 {
                // 1800 s in units of 8 s, and code 0 for a /96
                assert_eq!(rest[2..4], (225u16 << 3).to_be_bytes());
            }
            rest = &rest[len..];
        }
        let expected = [
            (1, 8),
            (5, 8),
            (3, 32),
            (24, 16),
            (25, 24),
            (31, 24),
            (38, 16),
        ];
        assert_eq!(kinds, expected);

        let last = advertisement(&cfg, std::slice::from_ref(&prefix), None, true);
        assert_eq!(last[0][5..8], [0x80, 0, 0]);
        let many = advertisement(&cfg, &vec![prefix; 100], None, false);
        assert!(many.len() > 1 && many.iter().all(|m| m.len() <= MAX_LEN));
    }

    #[test]
    fn checks_solicitations() {
        let host: Ipv6Addr = "fe80::1".parse().unwrap();
        let plain = [133, 0, 0, 0, 0, 0, 0, 0];
        assert!(is_solicitation(host.into(), Some(255), &plain));
        assert!(!is_solicitation(host.into(), Some(64), &plain));
        assert!(!is_solicitation(host.into(), Some(255), &plain[..7]));
        let mac = [&plain[..], &[1, 1, 2, 0, 0, 0, 0, 1]].concat();
        assert!(is_solicitation(host.into(), Some(255), &mac));
        assert!(!is_solicitation(
            Ipv6Addr::UNSPECIFIED.into(),
            Some(255),
            &mac
        ));
        assert!(!is_solicitation(host.into(), Some(255), &mac[..12]));
        let endless = [&plain[..], &[5, 0, 0, 0, 0, 0, 0, 0]].concat();
        assert!(!is_solicitation(host.into(), Some(255), &endless));
    }
}
