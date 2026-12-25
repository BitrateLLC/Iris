//! RFC 5880 BFD Control Packet binary codec (24-byte fixed header).

use iris_auth::{BfdAuth, BfdAuthType};
use thiserror::Error;

pub const BFD_CONTROL_LEN: usize = 24;
pub const BFD_VERSION: u8 = 1;
pub const BFD_DEFAULT_PORT: u16 = 3784;

#[derive(Debug, Error)]
pub enum BfdCodecError {
    #[error("packet too short: {0} bytes")]
    TooShort(usize),
    #[error("unsupported BFD version: {0}")]
    UnsupportedVersion(u8),
    #[error("invalid length field: {0}")]
    InvalidLength(u8),
    #[error("invalid detect multiplier: {0}")]
    InvalidDetectMult(u8),
    #[error("multipoint (M) flag must be zero")]
    UnsupportedMultipoint,
    #[error("my_discriminator must be non-zero")]
    ZeroMyDiscriminator,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BfdState {
    AdminDown = 0,
    Down = 1,
    Init = 2,
    Up = 3,
}

impl BfdState {
    pub fn from_u8(v: u8) -> Self {
        match v & 0x03 {
            0 => Self::AdminDown,
            1 => Self::Down,
            2 => Self::Init,
            _ => Self::Up,
        }
    }
}

impl std::fmt::Display for BfdState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::AdminDown => "AdminDown",
            Self::Down => "Down",
            Self::Init => "Init",
            Self::Up => "Up",
        };
        write!(f, "{s}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BfdControlPacket {
    pub version: u8,
    pub diag: u8,
    pub state: BfdState,
    pub poll: bool,
    pub final_flag: bool,
    pub control_plane_independent: bool,
    /// The sender wants no periodic packets (RFC 5880, 6.6).
    pub demand: bool,
    pub detect_mult: u8,
    pub my_discriminator: u32,
    pub your_discriminator: u32,
    pub desired_min_tx_us: u32,
    pub required_min_rx_us: u32,
    pub required_min_echo_rx_us: u32,
}

const FLAG_AUTH: u8 = 0x04;

/// The authentication section for a packet, whose length field is changed to include it.
fn auth_section(packet: &mut [u8], auth: &BfdAuth, seq: u32) -> Vec<u8> {
    let key = &auth.key.as_bytes()[..auth.key.len().min(auth.kind.max_key_len())];
    let mut section = vec![auth.kind as u8, 0, auth.key_id];
    if auth.kind == BfdAuthType::Simple {
        section.extend(key);
    } else {
        section.push(0);
        section.extend(seq.to_be_bytes());
        section.extend(key);
        section.resize(8 + auth.kind.max_key_len(), 0);
    }
    section[1] = section.len() as u8;
    packet[3] = (BFD_CONTROL_LEN + section.len()) as u8;
    let with_key = [&*packet, &section].concat();
    match auth.kind {
        BfdAuthType::Simple => {}
        BfdAuthType::Md5 | BfdAuthType::MeticulousMd5 => {
            section[8..].copy_from_slice(&iris_auth::md5(&with_key));
        }
        BfdAuthType::Sha1 | BfdAuthType::MeticulousSha1 => {
            section[8..].copy_from_slice(&iris_auth::sha1(&with_key));
        }
    }
    section
}

impl BfdControlPacket {
    pub fn encode(&self) -> [u8; BFD_CONTROL_LEN] {
        let mut buf = [0u8; BFD_CONTROL_LEN];
        buf[0] = ((self.version & 0x07) << 5) | (self.diag & 0x1F);
        let mut flags = (self.state as u8) << 6;
        if self.poll {
            flags |= 0x20;
        }
        if self.final_flag {
            flags |= 0x10;
        }
        if self.control_plane_independent {
            flags |= 0x08;
        }
        if self.demand {
            flags |= 0x02;
        }
        buf[1] = flags;
        buf[2] = self.detect_mult;
        buf[3] = BFD_CONTROL_LEN as u8;
        buf[4..8].copy_from_slice(&self.my_discriminator.to_be_bytes());
        buf[8..12].copy_from_slice(&self.your_discriminator.to_be_bytes());
        buf[12..16].copy_from_slice(&self.desired_min_tx_us.to_be_bytes());
        buf[16..20].copy_from_slice(&self.required_min_rx_us.to_be_bytes());
        buf[20..24].copy_from_slice(&self.required_min_echo_rx_us.to_be_bytes());
        buf
    }

    /// The packet with its authentication section (RFC 5880, 4.2 to 4.4).
    pub fn encode_with_auth(&self, auth: Option<&BfdAuth>, seq: u32) -> Vec<u8> {
        let mut buf = self.encode().to_vec();
        if let Some(auth) = auth {
            buf[1] |= FLAG_AUTH;
            let section = auth_section(&mut buf, auth, seq);
            buf.extend(section);
        }
        buf
    }

    /// Whether a received packet is authentic, and its sequence number if it has one.
    /// The caller has already decoded it.
    pub fn authenticate(buf: &[u8], auth: Option<&BfdAuth>) -> Option<Option<u32>> {
        let buf = &buf[..buf[3].into()];
        let Some(auth) = auth else {
            return (buf[1] & FLAG_AUTH == 0).then_some(None);
        };
        let received = buf.get(BFD_CONTROL_LEN..)?;
        let seq = match auth.kind {
            BfdAuthType::Simple => None,
            _ => Some(u32::from_be_bytes(received.get(4..8)?.try_into().ok()?)),
        };
        let mut packet = buf[..BFD_CONTROL_LEN].to_vec();
        let expected = auth_section(&mut packet, auth, seq.unwrap_or(0));
        (buf[1] & FLAG_AUTH != 0 && iris_auth::equal(&expected, received)).then_some(seq)
    }

    /// The caller has to check the authentication, if there is any.
    pub fn decode(buf: &[u8]) -> Result<Self, BfdCodecError> {
        if buf.len() < BFD_CONTROL_LEN {
            return Err(BfdCodecError::TooShort(buf.len()));
        }
        let version = (buf[0] >> 5) & 0x07;
        if version != BFD_VERSION {
            return Err(BfdCodecError::UnsupportedVersion(version));
        }
        let diag = buf[0] & 0x1F;
        let state = BfdState::from_u8((buf[1] >> 6) & 0x03);
        let poll = (buf[1] & 0x20) != 0;
        let final_flag = (buf[1] & 0x10) != 0;
        let control_plane_independent = (buf[1] & 0x08) != 0;
        let auth_present = (buf[1] & 0x04) != 0;
        let multipoint = (buf[1] & 0x01) != 0;
        if multipoint {
            return Err(BfdCodecError::UnsupportedMultipoint);
        }
        let detect_mult = buf[2];
        if detect_mult == 0 {
            return Err(BfdCodecError::InvalidDetectMult(0));
        }
        let length = buf[3];
        let min_len = if auth_present { 26 } else { BFD_CONTROL_LEN };
        if usize::from(length) < min_len
            || (!auth_present && usize::from(length) != BFD_CONTROL_LEN)
            || usize::from(length) > buf.len()
        {
            return Err(BfdCodecError::InvalidLength(length));
        }
        let my_discriminator = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        if my_discriminator == 0 {
            return Err(BfdCodecError::ZeroMyDiscriminator);
        }
        Ok(Self {
            version,
            diag,
            state,
            poll,
            final_flag,
            control_plane_independent,
            demand: buf[1] & 0x02 != 0,
            detect_mult,
            my_discriminator,
            your_discriminator: u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]),
            desired_min_tx_us: u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]),
            required_min_rx_us: u32::from_be_bytes([buf[16], buf[17], buf[18], buf[19]]),
            required_min_echo_rx_us: u32::from_be_bytes([buf[20], buf[21], buf[22], buf[23]]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bfd_control_packet_roundtrip() {
        let pkt = BfdControlPacket {
            version: BFD_VERSION,
            diag: 0,
            state: BfdState::Up,
            poll: false,
            final_flag: true,
            control_plane_independent: true,
            demand: true,
            detect_mult: 3,
            my_discriminator: 0x11223344,
            your_discriminator: 0x55667788,
            desired_min_tx_us: 100_000,
            required_min_rx_us: 100_000,
            required_min_echo_rx_us: 0,
        };
        let bytes = pkt.encode();
        let decoded = BfdControlPacket::decode(&bytes).unwrap();
        assert_eq!(pkt, decoded);
    }

    #[test]
    fn rejects_rfc5880_malformed_packets() {
        let valid = BfdControlPacket {
            version: BFD_VERSION,
            diag: 0,
            state: BfdState::Down,
            poll: false,
            final_flag: false,
            control_plane_independent: false,
            demand: false,
            detect_mult: 3,
            my_discriminator: 1,
            your_discriminator: 0,
            desired_min_tx_us: 100_000,
            required_min_rx_us: 100_000,
            required_min_echo_rx_us: 0,
        }
        .encode();

        // detect_mult == 0
        let mut bad_mult = valid;
        bad_mult[2] = 0;
        assert!(matches!(
            BfdControlPacket::decode(&bad_mult),
            Err(BfdCodecError::InvalidDetectMult(0))
        ));

        // Multipoint M bit set
        let mut bad_m = valid;
        bad_m[1] |= 0x01;
        assert!(matches!(
            BfdControlPacket::decode(&bad_m),
            Err(BfdCodecError::UnsupportedMultipoint)
        ));

        // A == 0 but length != 24
        let mut bad_len = vec![0u8; 28];
        bad_len[..24].copy_from_slice(&valid);
        bad_len[3] = 28;
        assert!(matches!(
            BfdControlPacket::decode(&bad_len),
            Err(BfdCodecError::InvalidLength(28))
        ));

        // A == 1 but length < 26
        let mut bad_auth_len = valid;
        bad_auth_len[1] |= 0x04;
        assert!(matches!(
            BfdControlPacket::decode(&bad_auth_len),
            Err(BfdCodecError::InvalidLength(24))
        ));

        // My Discriminator == 0
        let mut bad_disc = valid;
        bad_disc[4..8].fill(0);
        assert!(matches!(
            BfdControlPacket::decode(&bad_disc),
            Err(BfdCodecError::ZeroMyDiscriminator)
        ));
    }

    #[test]
    fn authentication_covers_the_packet_and_the_key() {
        let pkt = BfdControlPacket {
            version: BFD_VERSION,
            diag: 0,
            state: BfdState::Up,
            poll: false,
            final_flag: false,
            control_plane_independent: false,
            demand: false,
            detect_mult: 3,
            my_discriminator: 1,
            your_discriminator: 2,
            desired_min_tx_us: 100_000,
            required_min_rx_us: 100_000,
            required_min_echo_rx_us: 0,
        };
        let plain = pkt.encode();
        assert_eq!(BfdControlPacket::authenticate(&plain, None), Some(None));
        for (kind, len) in BfdAuthType::ALL.into_iter().zip([33, 48, 48, 52, 52]) {
            let auth = |key: &str, key_id| {
                Some(BfdAuth {
                    kind,
                    key_id,
                    key: key.into(),
                })
            };
            let check = |buf: &[u8], auth: Option<BfdAuth>| {
                BfdControlPacket::authenticate(buf, auth.as_ref())
            };
            let mut buf = pkt.encode_with_auth(auth("secret", 7).as_ref(), 99);
            assert_eq!((buf.len(), usize::from(buf[3])), (len, len));
            assert_eq!(BfdControlPacket::decode(&buf).unwrap(), pkt);
            let seq = (kind != BfdAuthType::Simple).then_some(99);
            assert_eq!(check(&buf, auth("secret", 7)), Some(seq));
            assert_eq!(check(&buf, auth("secreT", 7)), None);
            assert_eq!(check(&buf, auth("secret", 8)), None);
            assert_eq!(check(&buf, None), None);
            assert_eq!(check(&plain, auth("secret", 7)), None);
            buf[8] ^= 1;
            assert_eq!(check(&buf, auth("secret", 7)).is_some(), seq.is_none());
        }
    }
}
