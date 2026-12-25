//! What IPv6 router advertisements say (RFC 4861)

use std::net::Ipv6Addr;

use ipnet::Ipv6Net;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RouterPreference {
    Low,
    #[default]
    Medium,
    High,
}

impl RouterPreference {
    pub const ALL: [(&str, Self); 3] = [
        ("low", Self::Low),
        ("medium", Self::Medium),
        ("high", Self::High),
    ];

    pub fn name(self) -> &'static str {
        Self::ALL[self as usize].0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvertisedPrefix {
    pub prefix: Ipv6Net,
    /// Seconds, `u32::MAX` for forever
    pub valid: u32,
    pub preferred: u32,
    pub on_link: bool,
    pub autonomous: bool,
}

impl AdvertisedPrefix {
    /// With the default options of RFC 4861
    pub fn new(prefix: Ipv6Net) -> Self {
        Self {
            prefix,
            valid: 30 * 86400,
            preferred: 7 * 86400,
            on_link: true,
            autonomous: true,
        }
    }
}

/// A route for hosts that understand RFC 4191
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvertisedRoute {
    pub prefix: Ipv6Net,
    pub preference: RouterPreference,
    pub lifetime: u32,
}

/// The advertisements on an interface. All times are in seconds unless the name says otherwise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvertisementConfig {
    /// Its name, in which `*` stands for anything
    pub interface: String,
    /// Advertise the virtual router with this VRID instead, while this router is Active.
    pub vrrp: Option<u8>,
    pub max_interval: u16,
    pub min_interval: u16,
    /// For how long hosts use this router by default; 0 for never
    pub lifetime: u16,
    pub preference: RouterPreference,
    /// Get addresses from DHCPv6.
    pub managed: bool,
    /// Get other settings from DHCPv6.
    pub other_config: bool,
    /// 0 to leave it to the hosts, like the two times below
    pub hop_limit: u8,
    pub reachable_ms: u32,
    pub retransmit_ms: u32,
    pub mtu: Option<u32>,
    /// Advertise the /64 networks of the interface even if `prefixes` does not mention them.
    pub own_prefixes: bool,
    /// Lifetimes of these networks
    pub valid: u32,
    pub preferred: u32,
    pub prefixes: Vec<AdvertisedPrefix>,
    pub routes: Vec<AdvertisedRoute>,
    pub dns_servers: Vec<Ipv6Addr>,
    pub dns_search: Vec<String>,
    pub dns_lifetime: u32,
    /// For address translation from IPv6 to IPv4 (RFC 8781)
    pub nat64: Option<Ipv6Net>,
}

impl AdvertisementConfig {
    pub fn new(interface: String) -> Self {
        Self {
            interface,
            vrrp: None,
            max_interval: 600,
            min_interval: Self::default_min_interval(600),
            lifetime: 1800,
            preference: RouterPreference::Medium,
            managed: false,
            other_config: false,
            hop_limit: 64,
            reachable_ms: 0,
            retransmit_ms: 0,
            mtu: None,
            own_prefixes: true,
            valid: 30 * 86400,
            preferred: 7 * 86400,
            prefixes: Vec::new(),
            routes: Vec::new(),
            dns_servers: Vec::new(),
            dns_search: Vec::new(),
            dns_lifetime: 1800,
            nat64: None,
        }
    }

    /// RFC 4861, 6.2.1
    pub fn default_min_interval(max: u16) -> u16 {
        if max >= 9 {
            max / 3
        } else {
            (max * 3 / 4).max(3)
        }
    }
}

/// Whether hosts can be told to append this name to others.
pub fn is_domain_name(name: &str) -> bool {
    let is_label = |l: &str| {
        (1..=63).contains(&l.len())
            && l.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
    };
    name.len() <= 253 && name.split('.').all(is_label)
}
