//! RFC 5880 BFD Control Packet binary codec (24-byte fixed header).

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
    pub detect_mult: u8,
    pub my_discriminator: u32,
    pub your_discriminator: u32,
    pub desired_min_tx_us: u32,
    pub required_min_rx_us: u32,
    pub required_min_echo_rx_us: u32,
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
        let detect_mult = buf[2];
        let length = buf[3];
        if usize::from(length) < BFD_CONTROL_LEN || usize::from(length) > buf.len() {
            return Err(BfdCodecError::InvalidLength(length));
        }
        Ok(Self {
            version,
            diag,
            state,
            poll,
            final_flag,
            control_plane_independent,
            detect_mult,
            my_discriminator: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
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
}
