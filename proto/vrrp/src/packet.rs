//! VRRP advertisements (RFC 9568 §5, RFC 3768 §5) and the Ethernet frames that carry them.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use thiserror::Error;

pub const IP_PROTO_VRRP: u8 = 112;
pub const GROUP_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 18);
pub const GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x12);

const TYPE_ADVERTISEMENT: u8 = 1;
const HEADER_LEN: usize = 8;
/// VRRPv2 ends with authentication data, which is all zero without authentication.
const V2_AUTH_LEN: usize = 8;

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_ARP: u16 = 0x0806;
const ETHERTYPE_IPV6: u16 = 0x86dd;
const IP_PROTO_ICMPV6: u8 = 58;

pub type Mac = [u8; 6];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PacketError {
    #[error("truncated packet")]
    Truncated,
    #[error("unsupported version {0}")]
    Version(u8),
    #[error("unknown packet type {0}")]
    Type(u8),
    #[error("wrong checksum")]
    Checksum,
    #[error("unsupported authentication type {0}")]
    Authentication(u8),
    #[error("no address or no interval")]
    Empty,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advertisement {
    /// 3, or 2 for the version from RFC 3768.
    pub version: u8,
    pub vrid: u8,
    /// 0 means that the sender stops being the Active Router.
    pub priority: u8,
    /// Centiseconds, also for VRRPv2, which has whole seconds on the wire.
    pub interval: u16,
    pub addresses: Vec<IpAddr>,
}

impl Advertisement {
    /// `source` is the address that the packet is sent from.
    ///
    /// `v4_pseudo_header`: whether the checksum of VRRPv3 over IPv4 includes a pseudo-header. RFC
    /// 9568 says it does not, but RFC 5798 was read the other way by FRR and Keepalived.
    pub fn encode(&self, source: IpAddr, v4_pseudo_header: bool) -> Vec<u8> {
        let mut out = vec![
            self.version << 4 | TYPE_ADVERTISEMENT,
            self.vrid,
            self.priority,
            self.addresses.len() as u8,
        ];
        if self.version == 2 {
            out.extend([0, (self.interval / 100) as u8]);
        } else {
            out.extend((self.interval & 0x0fff).to_be_bytes());
        }
        out.extend([0, 0]);
        for addr in &self.addresses {
            extend_ip(&mut out, *addr);
        }
        if self.version == 2 {
            out.extend([0; V2_AUTH_LEN]);
        }
        let pseudo = source.is_ipv6() || (self.version == 3 && v4_pseudo_header);
        let checksum = packet_checksum(source, pseudo, &out);
        out[6..8].copy_from_slice(&checksum.to_be_bytes());
        out
    }

    /// Returns the advertisement and whether its checksum included a pseudo-header.
    pub fn decode(source: IpAddr, data: &[u8]) -> Result<(Self, bool), PacketError> {
        let (&[kind, vrid, priority, count, b4, b5, _, _], body) = data
            .split_first_chunk::<HEADER_LEN>()
            .ok_or(PacketError::Truncated)?;
        let version = kind >> 4;
        if version != 3 && (version != 2 || source.is_ipv6()) {
            return Err(PacketError::Version(version));
        }
        // With the checksum field included, the sum of an intact packet is zero.
        let pseudo = [source.is_ipv6(), true]
            .into_iter()
            .take(if version == 2 { 1 } else { 2 })
            .find(|&pseudo| packet_checksum(source, pseudo, data) == 0)
            .ok_or(PacketError::Checksum)?;
        if kind & 0x0f != TYPE_ADVERTISEMENT {
            return Err(PacketError::Type(kind & 0x0f));
        }
        let interval = if version == 2 {
            if b4 != 0 {
                return Err(PacketError::Authentication(b4));
            }
            u16::from(b5) * 100
        } else {
            u16::from_be_bytes([b4, b5]) & 0x0fff
        };
        if count == 0 || interval == 0 {
            return Err(PacketError::Empty);
        }
        let addr_len = if source.is_ipv6() { 16 } else { 4 };
        let auth_len = if version == 2 { V2_AUTH_LEN } else { 0 };
        let addrs_len = usize::from(count) * addr_len;
        if body.len() < addrs_len + auth_len {
            return Err(PacketError::Truncated);
        }
        let addresses = body[..addrs_len]
            .chunks_exact(addr_len)
            .map(|octets| match <[u8; 4]>::try_from(octets) {
                Ok(v4) => IpAddr::from(v4),
                Err(_) => IpAddr::from(<[u8; 16]>::try_from(octets).expect("chunks of 16")),
            })
            .collect();
        let advertisement = Self {
            version,
            vrid,
            priority,
            interval,
            addresses,
        };
        Ok((advertisement, pseudo))
    }
}

/// RFC 9568 §7.3
pub fn virtual_mac(vrid: u8, ipv6: bool) -> Mac {
    [0x00, 0x00, 0x5e, 0x00, if ipv6 { 2 } else { 1 }, vrid]
}

/// The link-local address that a host would derive from the virtual MAC address.
pub fn virtual_link_local(vrid: u8) -> Ipv6Addr {
    let id = 0x0200 | u16::from(vrid);
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0x0200, 0x5eff, 0xfe00, id)
}

/// A frame that sends an encoded advertisement to all VRRP routers.
pub fn advertisement_frame(source: IpAddr, mac: Mac, advertisement: &[u8]) -> Vec<u8> {
    match source {
        IpAddr::V4(src) => {
            let mut frame = ethernet([0x01, 0x00, 0x5e, 0x00, 0x00, 0x12], mac, ETHERTYPE_IPV4);
            let mut header = [0; 20];
            header[0] = 0x45;
            header[1] = 0xc0; // Internetwork Control
            header[2..4].copy_from_slice(&(20 + advertisement.len() as u16).to_be_bytes());
            header[8] = 255;
            header[9] = IP_PROTO_VRRP;
            header[12..16].copy_from_slice(&src.octets());
            header[16..20].copy_from_slice(&GROUP_V4.octets());
            let checksum = internet_checksum(&[&header]);
            header[10..12].copy_from_slice(&checksum.to_be_bytes());
            frame.extend(header);
            frame.extend(advertisement);
            frame
        }
        IpAddr::V6(src) => {
            let mut frame = ethernet([0x33, 0x33, 0, 0, 0, 0x12], mac, ETHERTYPE_IPV6);
            frame.extend(ipv6_header(
                src,
                GROUP_V6,
                IP_PROTO_VRRP,
                advertisement.len(),
            ));
            frame.extend(advertisement);
            frame
        }
    }
}

/// A frame that tells every host on the LAN that `addr` is at `mac` now: a gratuitous ARP request
/// or an unsolicited Neighbor Advertisement.
pub fn announcement_frame(addr: IpAddr, mac: Mac) -> Vec<u8> {
    match addr {
        IpAddr::V4(ip) => {
            let mut frame = ethernet([0xff; 6], mac, ETHERTYPE_ARP);
            // Ethernet, IPv4, address lengths, request
            frame.extend([0, 1, 0x08, 0, 6, 4, 0, 1]);
            for _ in ["sender", "target"] {
                frame.extend(mac);
                frame.extend(ip.octets());
            }
            frame
        }
        IpAddr::V6(ip) => {
            let all_nodes = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
            // Neighbor Advertisement with the flags Router and Override
            let mut message = vec![136, 0, 0, 0, 0xa0, 0, 0, 0];
            message.extend(ip.octets());
            message.extend([2, 1]); // Target Link-Layer Address
            message.extend(mac);
            let pseudo = ipv6_pseudo_header(ip, all_nodes, IP_PROTO_ICMPV6, message.len());
            let checksum = internet_checksum(&[&pseudo, &message]);
            message[2..4].copy_from_slice(&checksum.to_be_bytes());
            let mut frame = ethernet([0x33, 0x33, 0, 0, 0, 1], mac, ETHERTYPE_IPV6);
            frame.extend(ipv6_header(ip, all_nodes, IP_PROTO_ICMPV6, message.len()));
            frame.extend(message);
            frame
        }
    }
}

fn ethernet(dst: Mac, src: Mac, ethertype: u16) -> Vec<u8> {
    let mut frame = Vec::with_capacity(128);
    frame.extend(dst);
    frame.extend(src);
    frame.extend(ethertype.to_be_bytes());
    frame
}

fn ipv6_header(src: Ipv6Addr, dst: Ipv6Addr, next_header: u8, len: usize) -> [u8; 40] {
    let mut header = [0; 40];
    // Version 6, traffic class Internetwork Control
    header[..2].copy_from_slice(&[0x6c, 0x00]);
    header[4..6].copy_from_slice(&(len as u16).to_be_bytes());
    header[6] = next_header;
    header[7] = 255;
    header[8..24].copy_from_slice(&src.octets());
    header[24..].copy_from_slice(&dst.octets());
    header
}

fn ipv6_pseudo_header(src: Ipv6Addr, dst: Ipv6Addr, next_header: u8, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(40);
    out.extend(src.octets());
    out.extend(dst.octets());
    out.extend((len as u32).to_be_bytes());
    out.extend([0, 0, 0, next_header]);
    out
}

fn packet_checksum(source: IpAddr, pseudo_header: bool, packet: &[u8]) -> u16 {
    let pseudo = match source {
        _ if !pseudo_header => Vec::new(),
        IpAddr::V4(src) => {
            let mut out = Vec::with_capacity(12);
            out.extend(src.octets());
            out.extend(GROUP_V4.octets());
            out.extend([0, IP_PROTO_VRRP]);
            out.extend((packet.len() as u16).to_be_bytes());
            out
        }
        IpAddr::V6(src) => ipv6_pseudo_header(src, GROUP_V6, IP_PROTO_VRRP, packet.len()),
    };
    internet_checksum(&[&pseudo, packet])
}

/// RFC 1071. All parts but the last must have an even length.
fn internet_checksum(parts: &[&[u8]]) -> u16 {
    let sum: u32 = parts
        .iter()
        .flat_map(|part| part.chunks(2))
        .map(|pair| u32::from(pair[0]) << 8 | u32::from(pair.get(1).copied().unwrap_or(0)))
        .sum();
    let folded = (sum & 0xffff) + (sum >> 16);
    !((folded & 0xffff) + (folded >> 16)) as u16
}

fn extend_ip(out: &mut Vec<u8>, addr: IpAddr) {
    match addr {
        IpAddr::V4(ip) => out.extend(ip.octets()),
        IpAddr::V6(ip) => out.extend(ip.octets()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn advertisement(version: u8, addresses: &[&str]) -> Advertisement {
        Advertisement {
            version,
            vrid: 5,
            priority: 200,
            interval: 100,
            addresses: addresses.iter().map(|a| a.parse().unwrap()).collect(),
        }
    }

    #[test]
    fn advertisements_survive_the_wire_and_damage_is_noticed() {
        let v4: IpAddr = "10.0.2.15".parse().unwrap();
        let v6: IpAddr = "fe80::1".parse().unwrap();
        for (source, pseudo, adv) in [
            (v4, false, advertisement(3, &["10.0.2.16", "10.0.2.17"])),
            (v4, true, advertisement(3, &["10.0.2.16"])),
            (v4, false, advertisement(2, &["10.0.2.16"])),
            (v6, true, advertisement(3, &["fe80::5", "2001:db8::5"])),
        ] {
            let raw = adv.encode(source, pseudo);
            assert_eq!(Advertisement::decode(source, &raw), Ok((adv, pseudo)));
            for i in 0..raw.len() {
                assert!(Advertisement::decode(source, &raw[..i]).is_err());
                let mut damaged = raw.clone();
                damaged[i] ^= 0x10;
                assert!(Advertisement::decode(source, &damaged).is_err());
            }
        }
        // Checked by hand: 3105 + c801 + 0064 + 0a00 + 0210 = 1057a, folded 057b, inverted fa84.
        let raw = advertisement(3, &["10.0.2.16"]).encode(v4, false);
        assert_eq!(raw, [0x31, 5, 200, 1, 0, 100, 0xfa, 0x84, 10, 0, 2, 16]);
    }

    #[test]
    fn frames_carry_the_virtual_mac_and_valid_checksums() {
        let mac = virtual_mac(5, false);
        assert_eq!(mac, [0, 0, 0x5e, 0, 1, 5]);
        let frame = advertisement_frame("10.0.2.15".parse().unwrap(), mac, &[1, 2, 3, 4]);
        assert_eq!((&frame[6..12], frame[22], frame[23]), (&mac[..], 255, 112));
        assert_eq!(internet_checksum(&[&frame[14..34]]), 0);

        let arp = announcement_frame("10.0.2.16".parse().unwrap(), mac);
        assert_eq!((arp.len(), &arp[28..32]), (42, &[10, 0, 2, 16][..]));

        let mac = virtual_mac(5, true);
        let vip = virtual_link_local(5);
        assert_eq!(vip.to_string(), "fe80::200:5eff:fe00:205");
        let na = announcement_frame(vip.into(), mac);
        let all_nodes = "ff02::1".parse().unwrap();
        let pseudo = ipv6_pseudo_header(vip, all_nodes, IP_PROTO_ICMPV6, na.len() - 54);
        assert_eq!(internet_checksum(&[&pseudo, &na[54..]]), 0);
        assert_eq!(na[na.len() - 6..], mac);
    }
}
