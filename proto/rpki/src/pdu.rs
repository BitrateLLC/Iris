//! RPKI-to-Router (RTR) binary PDU encoder & decoder (RFC 6810 v0, RFC 8210 v1,
//! draft-ietf-sidrops-8210bis-32 v2).
//!
//! Analogous to BIRD's `proto/rpki/packets.c`.

use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::{Ipv4Net, Ipv6Net};
use iris_types::{AspaRecord, NetAddr, RoaRecord};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const PDU_SERIAL_NOTIFY: u8 = 0;
pub const PDU_SERIAL_QUERY: u8 = 1;
pub const PDU_RESET_QUERY: u8 = 2;
pub const PDU_CACHE_RESPONSE: u8 = 3;
pub const PDU_IPV4_PREFIX: u8 = 4;
pub const PDU_IPV6_PREFIX: u8 = 6;
pub const PDU_END_OF_DATA: u8 = 7;
pub const PDU_CACHE_RESET: u8 = 8;
pub const PDU_ROUTER_KEY: u8 = 9;
pub const PDU_ERROR_REPORT: u8 = 10;
pub const PDU_ASPA: u8 = 11;

#[derive(Debug, Error)]
pub enum RtrError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid RTR PDU length {0}")]
    InvalidLength(u32),
    #[error("malformed RTR PDU: {0}")]
    Malformed(String),
    #[error("unknown RTR PDU type {0}")]
    UnknownType(u8),
    #[error("wrong list of providers for AS {0}")]
    Providers(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RtrPdu {
    SerialNotify {
        version: u8,
        session_id: u16,
        serial: u32,
    },
    SerialQuery {
        version: u8,
        session_id: u16,
        serial: u32,
    },
    ResetQuery {
        version: u8,
    },
    CacheResponse {
        version: u8,
        session_id: u16,
    },
    Ipv4Prefix {
        version: u8,
        announce: bool,
        record: RoaRecord,
    },
    Ipv6Prefix {
        version: u8,
        announce: bool,
        record: RoaRecord,
    },
    EndOfData {
        version: u8,
        session_id: u16,
        serial: u32,
        /// Present in RTR v1 (RFC 8210); `None` in RTR v0 (RFC 6810).
        refresh_interval: Option<u32>,
        retry_interval: Option<u32>,
        expire_interval: Option<u32>,
    },
    CacheReset {
        version: u8,
    },
    /// RFC 8210 §5.10 BGPsec Router Key PDU (Type 9).
    RouterKey {
        version: u8,
        announce: bool,
        ski: [u8; 20],
        asn: u32,
        spki: Vec<u8>,
    },
    /// The providers of an AS. Without any, there is no longer a record.
    Aspa {
        version: u8,
        record: AspaRecord,
    },
    ErrorReport {
        version: u8,
        error_code: u16,
        text: String,
    },
}

impl RtrPdu {
    pub fn version(&self) -> u8 {
        match self {
            Self::SerialNotify { version, .. }
            | Self::SerialQuery { version, .. }
            | Self::ResetQuery { version }
            | Self::CacheResponse { version, .. }
            | Self::Ipv4Prefix { version, .. }
            | Self::Ipv6Prefix { version, .. }
            | Self::EndOfData { version, .. }
            | Self::CacheReset { version }
            | Self::RouterKey { version, .. }
            | Self::Aspa { version, .. }
            | Self::ErrorReport { version, .. } => *version,
        }
    }
}

pub fn encode_pdu(pdu: &RtrPdu) -> Vec<u8> {
    let mut out = Vec::new();
    match pdu {
        RtrPdu::SerialNotify {
            version,
            session_id,
            serial,
        } => {
            out.push(*version);
            out.push(PDU_SERIAL_NOTIFY);
            out.extend_from_slice(&session_id.to_be_bytes());
            out.extend_from_slice(&12u32.to_be_bytes());
            out.extend_from_slice(&serial.to_be_bytes());
        }
        RtrPdu::SerialQuery {
            version,
            session_id,
            serial,
        } => {
            out.push(*version);
            out.push(PDU_SERIAL_QUERY);
            out.extend_from_slice(&session_id.to_be_bytes());
            out.extend_from_slice(&12u32.to_be_bytes());
            out.extend_from_slice(&serial.to_be_bytes());
        }
        RtrPdu::ResetQuery { version } => {
            out.push(*version);
            out.push(PDU_RESET_QUERY);
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&8u32.to_be_bytes());
        }
        RtrPdu::CacheResponse {
            version,
            session_id,
        } => {
            out.push(*version);
            out.push(PDU_CACHE_RESPONSE);
            out.extend_from_slice(&session_id.to_be_bytes());
            out.extend_from_slice(&8u32.to_be_bytes());
        }
        RtrPdu::Ipv4Prefix {
            version,
            announce,
            record,
        } => {
            if let NetAddr::V4(net) = record.prefix {
                out.push(*version);
                out.push(PDU_IPV4_PREFIX);
                out.extend_from_slice(&0u16.to_be_bytes());
                out.extend_from_slice(&20u32.to_be_bytes());
                out.push(u8::from(*announce));
                out.push(net.prefix_len());
                out.push(record.max_len);
                out.push(0);
                out.extend_from_slice(&net.network().octets());
                out.extend_from_slice(&record.asn.to_be_bytes());
            }
        }
        RtrPdu::Ipv6Prefix {
            version,
            announce,
            record,
        } => {
            if let NetAddr::V6(net) = record.prefix {
                out.push(*version);
                out.push(PDU_IPV6_PREFIX);
                out.extend_from_slice(&0u16.to_be_bytes());
                out.extend_from_slice(&32u32.to_be_bytes());
                out.push(u8::from(*announce));
                out.push(net.prefix_len());
                out.push(record.max_len);
                out.push(0);
                out.extend_from_slice(&net.network().octets());
                out.extend_from_slice(&record.asn.to_be_bytes());
            }
        }
        RtrPdu::EndOfData {
            version,
            session_id,
            serial,
            refresh_interval,
            retry_interval,
            expire_interval,
        } => {
            out.push(*version);
            out.push(PDU_END_OF_DATA);
            out.extend_from_slice(&session_id.to_be_bytes());
            if *version >= 1 {
                out.extend_from_slice(&24u32.to_be_bytes());
                out.extend_from_slice(&serial.to_be_bytes());
                out.extend_from_slice(&refresh_interval.unwrap_or(3600).to_be_bytes());
                out.extend_from_slice(&retry_interval.unwrap_or(600).to_be_bytes());
                out.extend_from_slice(&expire_interval.unwrap_or(7200).to_be_bytes());
            } else {
                out.extend_from_slice(&12u32.to_be_bytes());
                out.extend_from_slice(&serial.to_be_bytes());
            }
        }
        RtrPdu::CacheReset { version } => {
            out.push(*version);
            out.push(PDU_CACHE_RESET);
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&8u32.to_be_bytes());
        }
        RtrPdu::RouterKey {
            version,
            announce,
            ski,
            asn,
            spki,
        } => {
            let total_len = (8 + 20 + 4 + spki.len()) as u32;
            out.push(*version);
            out.push(PDU_ROUTER_KEY);
            out.push(u8::from(*announce));
            out.push(0);
            out.extend_from_slice(&total_len.to_be_bytes());
            out.extend_from_slice(ski);
            out.extend_from_slice(&asn.to_be_bytes());
            out.extend_from_slice(spki);
        }
        RtrPdu::Aspa { version, record } => {
            let total_len = (12 + 4 * record.providers.len()) as u32;
            out.push(*version);
            out.push(PDU_ASPA);
            out.push(u8::from(!record.providers.is_empty()));
            out.push(0);
            out.extend_from_slice(&total_len.to_be_bytes());
            out.extend_from_slice(&record.customer.to_be_bytes());
            for provider in &record.providers {
                out.extend_from_slice(&provider.to_be_bytes());
            }
        }
        RtrPdu::ErrorReport {
            version,
            error_code,
            text,
        } => {
            let text_bytes = text.as_bytes();
            let total_len = (16 + text_bytes.len()) as u32;
            out.push(*version);
            out.push(PDU_ERROR_REPORT);
            out.extend_from_slice(&error_code.to_be_bytes());
            out.extend_from_slice(&total_len.to_be_bytes());
            out.extend_from_slice(&0u32.to_be_bytes()); // encapsulated PDU len = 0
            out.extend_from_slice(&(text_bytes.len() as u32).to_be_bytes());
            out.extend_from_slice(text_bytes);
        }
    }
    out
}

pub async fn write_pdu<W: AsyncWrite + Unpin>(
    writer: &mut W,
    pdu: &RtrPdu,
) -> Result<(), RtrError> {
    let bytes = encode_pdu(pdu);
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_pdu<R: AsyncRead + Unpin>(reader: &mut R) -> Result<RtrPdu, RtrError> {
    let mut header = [0u8; 8];
    reader.read_exact(&mut header).await?;
    let version = header[0];
    let pdu_type = header[1];
    let session_or_code = u16::from_be_bytes([header[2], header[3]]);
    let total_len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);

    if !(8..=65535).contains(&total_len) {
        return Err(RtrError::InvalidLength(total_len));
    }

    let body_len = (total_len - 8) as usize;
    let mut body = vec![0u8; body_len];
    if body_len > 0 {
        reader.read_exact(&mut body).await?;
    }

    match pdu_type {
        PDU_SERIAL_NOTIFY if body.len() == 4 => Ok(RtrPdu::SerialNotify {
            version,
            session_id: session_or_code,
            serial: u32::from_be_bytes([body[0], body[1], body[2], body[3]]),
        }),
        PDU_SERIAL_QUERY if body.len() == 4 => Ok(RtrPdu::SerialQuery {
            version,
            session_id: session_or_code,
            serial: u32::from_be_bytes([body[0], body[1], body[2], body[3]]),
        }),
        PDU_RESET_QUERY => Ok(RtrPdu::ResetQuery { version }),
        PDU_CACHE_RESPONSE => Ok(RtrPdu::CacheResponse {
            version,
            session_id: session_or_code,
        }),
        PDU_IPV4_PREFIX if body.len() == 12 => {
            let announce = (body[0] & 1) != 0;
            let plen = body[1];
            let max_len = body[2];
            let ip = Ipv4Addr::new(body[4], body[5], body[6], body[7]);
            let asn = u32::from_be_bytes([body[8], body[9], body[10], body[11]]);
            let net = Ipv4Net::new(ip, plen)
                .map_err(|e| RtrError::Malformed(e.to_string()))?
                .trunc();
            let record = RoaRecord {
                prefix: NetAddr::V4(net),
                max_len,
                asn,
            };
            if !record.has_valid_bounds() {
                return Err(RtrError::Malformed(format!(
                    "invalid IPv4 VRP max_len {max_len} for /{plen}"
                )));
            }
            Ok(RtrPdu::Ipv4Prefix {
                version,
                announce,
                record,
            })
        }
        PDU_IPV6_PREFIX if body.len() == 24 => {
            let announce = (body[0] & 1) != 0;
            let plen = body[1];
            let max_len = body[2];
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&body[4..20]);
            let ip = Ipv6Addr::from(octets);
            let asn = u32::from_be_bytes([body[20], body[21], body[22], body[23]]);
            let net = Ipv6Net::new(ip, plen)
                .map_err(|e| RtrError::Malformed(e.to_string()))?
                .trunc();
            let record = RoaRecord {
                prefix: NetAddr::V6(net),
                max_len,
                asn,
            };
            if !record.has_valid_bounds() {
                return Err(RtrError::Malformed(format!(
                    "invalid IPv6 VRP max_len {max_len} for /{plen}"
                )));
            }
            Ok(RtrPdu::Ipv6Prefix {
                version,
                announce,
                record,
            })
        }
        PDU_END_OF_DATA if body.len() >= 4 => {
            let serial = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
            let (refresh, retry, expire) = if version >= 1 && body.len() >= 16 {
                (
                    Some(u32::from_be_bytes([body[4], body[5], body[6], body[7]])),
                    Some(u32::from_be_bytes([body[8], body[9], body[10], body[11]])),
                    Some(u32::from_be_bytes([body[12], body[13], body[14], body[15]])),
                )
            } else {
                (None, None, None)
            };
            Ok(RtrPdu::EndOfData {
                version,
                session_id: session_or_code,
                serial,
                refresh_interval: refresh,
                retry_interval: retry,
                expire_interval: expire,
            })
        }
        PDU_CACHE_RESET => Ok(RtrPdu::CacheReset { version }),
        PDU_ROUTER_KEY if body.len() >= 24 => {
            let announce = (header[2] & 1) != 0;
            let mut ski = [0u8; 20];
            ski.copy_from_slice(&body[0..20]);
            let asn = u32::from_be_bytes([body[20], body[21], body[22], body[23]]);
            let spki = body[24..].to_vec();
            Ok(RtrPdu::RouterKey {
                version,
                announce,
                ski,
                asn,
                spki,
            })
        }
        PDU_ERROR_REPORT => {
            // RFC 8210 §5.10 layout after 8-byte header:
            //   [0..4]                       encap_len (u32)
            //   [4..4+encap_len]             encapsulated erroneous PDU
            //   [4+encap_len..8+encap_len]   text_len (u32)
            //   [8+encap_len..8+encap_len+text_len] UTF-8 diagnostic text
            if body.len() < 8 {
                return Err(RtrError::Malformed("ErrorReport body too short".into()));
            }
            let encap_len = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
            let text_len_off = 4usize
                .checked_add(encap_len)
                .ok_or_else(|| RtrError::Malformed("ErrorReport encap_len overflow".into()))?;
            if text_len_off + 4 > body.len() {
                return Err(RtrError::Malformed(
                    "ErrorReport encapsulated PDU truncated".into(),
                ));
            }
            let text_len = u32::from_be_bytes([
                body[text_len_off],
                body[text_len_off + 1],
                body[text_len_off + 2],
                body[text_len_off + 3],
            ]) as usize;
            let text_start = text_len_off + 4;
            let text_end = text_start
                .checked_add(text_len)
                .ok_or_else(|| RtrError::Malformed("ErrorReport text_len overflow".into()))?;
            if text_end > body.len() {
                return Err(RtrError::Malformed("ErrorReport text truncated".into()));
            }
            Ok(RtrPdu::ErrorReport {
                version,
                error_code: session_or_code,
                text: String::from_utf8_lossy(&body[text_start..text_end]).to_string(),
            })
        }
        PDU_ASPA if version >= 2 && body.len() >= 4 && body.len() % 4 == 0 => {
            let (numbers, _) = body.as_chunks::<4>();
            let mut numbers = numbers.iter().map(|n| u32::from_be_bytes(*n));
            let customer = numbers.next().unwrap_or_default();
            let list: Vec<u32> = numbers.collect();
            let is_right = match header[2] & 1 {
                0 => list.is_empty(),
                _ => {
                    !list.is_empty()
                        && list.is_sorted_by(|a, b| a < b)
                        && (list[0] != 0 || list.len() == 1)
                        && !list.contains(&customer)
                }
            };
            if !is_right {
                return Err(RtrError::Providers(customer));
            }
            let providers = list.into_iter().collect();
            Ok(RtrPdu::Aspa {
                version,
                record: AspaRecord {
                    customer,
                    providers,
                },
            })
        }
        PDU_ASPA if version < 2 => Err(RtrError::UnknownType(pdu_type)),
        5 | 12.. => Err(RtrError::UnknownType(pdu_type)),
        other => Err(RtrError::Malformed(format!(
            "unexpected RTR PDU type {other} len={total_len}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[tokio::test]
    async fn rtr_v1_pdu_roundtrip() {
        let pdu = RtrPdu::Ipv4Prefix {
            version: 1,
            announce: true,
            record: RoaRecord {
                prefix: NetAddr::from_str("203.0.113.0/24").unwrap(),
                max_len: 24,
                asn: 65001,
            },
        };
        let bytes = encode_pdu(&pdu);
        let mut cursor = std::io::Cursor::new(bytes);
        let decoded = read_pdu(&mut cursor).await.unwrap();
        assert_eq!(pdu, decoded);

        // RFC 8210 Router Key (Type 9) roundtrip
        let rk = RtrPdu::RouterKey {
            version: 1,
            announce: true,
            ski: [0xAB; 20],
            asn: 65001,
            spki: vec![0x30, 0x59, 0x30, 0x13],
        };
        let rk_bytes = encode_pdu(&rk);
        let mut rk_cur = std::io::Cursor::new(rk_bytes);
        assert_eq!(read_pdu(&mut rk_cur).await.unwrap(), rk);

        let aspa = |customer, providers: &[u32]| RtrPdu::Aspa {
            version: 2,
            record: AspaRecord {
                customer,
                providers: providers.iter().copied().collect(),
            },
        };
        for (pdu, is_right) in [
            (aspa(1, &[2, 3]), true),
            (aspa(1, &[0]), true),
            (aspa(1, &[]), true),
            (aspa(1, &[0, 2]), false),
            (aspa(1, &[1, 2]), false),
        ] {
            let bytes = encode_pdu(&pdu);
            match read_pdu(&mut &bytes[..]).await {
                Ok(read) => assert!(is_right && read == pdu, "{pdu:?}"),
                Err(RtrError::Providers(1)) => assert!(!is_right, "{pdu:?}"),
                Err(error) => panic!("{error}"),
            }
        }
        // The providers have to be in order.
        let mut bytes = encode_pdu(&aspa(1, &[2, 3]));
        bytes[15] = 9;
        assert!(read_pdu(&mut &bytes[..]).await.is_err());

        // Reject invalid max_len < prefix_len
        let mut bad = encode_pdu(&pdu);
        bad[10] = 16; // max_len=16 < plen=24
        let mut bad_cur = std::io::Cursor::new(bad);
        assert!(read_pdu(&mut bad_cur).await.is_err());
    }
}
