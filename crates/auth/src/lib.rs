//! The checksums and MACs that protocols authenticate their packets with.

use blake2::digest::{Digest, KeyInit, Mac, consts::U16};
use hmac::Hmac;

pub mod router_key;

/// How the kernel protects a TCP connection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum TcpAuth {
    #[default]
    None,
    /// RFC 2385
    Md5(String),
    /// RFC 5925; the first key is the one to sign with.
    Ao(Vec<TcpAoKey>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpAoKey {
    pub send_id: u8,
    pub receive_id: u8,
    pub algorithm: TcpAoAlgorithm,
    pub key: String,
}

/// RFC 5926 defines the first two; Linux also takes the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpAoAlgorithm {
    AesCmac128,
    HmacSha1,
    HmacSha256,
    HmacSha384,
    HmacSha512,
}

impl TcpAoAlgorithm {
    pub const ALL: [Self; 5] = [
        Self::AesCmac128,
        Self::HmacSha1,
        Self::HmacSha256,
        Self::HmacSha384,
        Self::HmacSha512,
    ];

    /// Its name in the configuration.
    pub fn name(self) -> &'static str {
        match self {
            Self::AesCmac128 => "aes-128-cmac",
            Self::HmacSha1 => "hmac-sha1",
            Self::HmacSha256 => "hmac-sha256",
            Self::HmacSha384 => "hmac-sha384",
            Self::HmacSha512 => "hmac-sha512",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.name() == name)
    }

    /// Its name in Linux.
    pub fn linux_name(self) -> &'static str {
        match self {
            Self::AesCmac128 => "cmac(aes128)",
            Self::HmacSha1 => "hmac(sha1)",
            Self::HmacSha256 => "hmac(sha256)",
            Self::HmacSha384 => "hmac(sha384)",
            Self::HmacSha512 => "hmac(sha512)",
        }
    }
}

/// How a MAC is computed. MD5 is left to the protocols, which each use it in their own way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MacAlgorithm {
    HmacSha1,
    HmacSha256,
    HmacSha384,
    HmacSha512,
    /// Keyed BLAKE2s with a digest of 16 bytes, as RFC 8967 wants it.
    Blake2s128,
}

impl MacAlgorithm {
    pub const ALL: [Self; 5] = [
        Self::HmacSha1,
        Self::HmacSha256,
        Self::HmacSha384,
        Self::HmacSha512,
        Self::Blake2s128,
    ];

    /// Its name in the configuration.
    pub fn name(self) -> &'static str {
        match self {
            Self::HmacSha1 => "hmac-sha1",
            Self::HmacSha256 => "hmac-sha256",
            Self::HmacSha384 => "hmac-sha384",
            Self::HmacSha512 => "hmac-sha512",
            Self::Blake2s128 => "blake2s128",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.name() == name)
    }

    /// Length of the MAC in bytes.
    pub fn size(self) -> usize {
        match self {
            Self::HmacSha1 => 20,
            Self::HmacSha256 => 32,
            Self::HmacSha384 => 48,
            Self::HmacSha512 => 64,
            Self::Blake2s128 => 16,
        }
    }

    /// As the routing protocols do it: HMAC itself would only hash keys that are longer than a
    /// block (RFC 4822 2.5, RFC 5310 3.3, RFC 5709 3.3, RFC 7166 4.5).
    pub fn mac_of_digest_key(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        if key.len() > self.size() {
            self.mac(&self.hash(key), parts)
        } else {
            self.mac(key, parts)
        }
    }

    /// What is signed in the place of the signature
    pub fn padding(self) -> Vec<u8> {
        [0x87, 0x8f, 0xe1, 0xf3].repeat(self.size() / 4)
    }

    /// The MAC of all `parts` together. BLAKE2s ignores a key after its 32nd byte.
    pub fn mac(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        fn run<M: Mac>(mut mac: M, parts: &[&[u8]]) -> Vec<u8> {
            parts.iter().for_each(|p| mac.update(p));
            mac.finalize().into_bytes().to_vec()
        }
        const ANY: &str = "HMAC takes keys of any length";
        match self {
            Self::HmacSha1 => run(Hmac::<sha1::Sha1>::new_from_slice(key).expect(ANY), parts),
            Self::HmacSha256 => run(Hmac::<sha2::Sha256>::new_from_slice(key).expect(ANY), parts),
            Self::HmacSha384 => run(Hmac::<sha2::Sha384>::new_from_slice(key).expect(ANY), parts),
            Self::HmacSha512 => run(Hmac::<sha2::Sha512>::new_from_slice(key).expect(ANY), parts),
            Self::Blake2s128 => run(
                blake2::Blake2sMac::<U16>::new_from_slice(&key[..key.len().min(32)])
                    .expect("cut to the longest key"),
                parts,
            ),
        }
    }

    /// The plain hash below the MAC.
    pub fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::HmacSha1 => sha1::Sha1::digest(data).to_vec(),
            Self::HmacSha256 => sha2::Sha256::digest(data).to_vec(),
            Self::HmacSha384 => sha2::Sha384::digest(data).to_vec(),
            Self::HmacSha512 => sha2::Sha512::digest(data).to_vec(),
            Self::Blake2s128 => blake2::Blake2s::<U16>::digest(data).to_vec(),
        }
    }
}

/// Authentication of OSPFv2 packets.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum OspfAuth {
    #[default]
    None,
    /// A cleartext password of up to 8 bytes (RFC 2328 D.1, AuType 1).
    Simple(String),
    /// A digest over the packet and the key.
    Cryptographic {
        key_id: u8,
        key: String,
        /// `None` is the keyed MD5 of RFC 2328 D.4, the others are from RFC 5709.
        algorithm: Option<MacAlgorithm>,
        /// Sequence numbers of 64 bits and a protected source address (RFC 7474, AuType 3).
        extended: bool,
    },
}

/// Authentication of RIP version 2.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum RipAuth {
    #[default]
    None,
    /// A cleartext password of up to 16 bytes (RFC 2453 4.1)
    Password(String),
    /// Digests (RFC 4822). The first key is the one to sign with.
    Keys(Vec<RipKey>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RipKey {
    pub id: u8,
    /// `None` is keyed MD5.
    pub algorithm: Option<MacAlgorithm>,
    pub key: String,
}

/// Authentication of IS-IS.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum IsisAuth {
    #[default]
    None,
    /// In cleartext (ISO 10589)
    Password(String),
    /// RFC 5304
    Md5(String),
    /// RFC 5310. The first key is the one to sign with.
    Keys(Vec<IsisKey>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsisKey {
    pub id: u16,
    pub algorithm: MacAlgorithm,
    pub key: String,
}

impl IsisKey {
    pub fn padding(&self) -> Vec<u8> {
        self.algorithm.padding()
    }

    /// `data` has the padding in the place of the signature.
    pub fn sign(&self, data: &[u8]) -> Vec<u8> {
        self.algorithm
            .mac_of_digest_key(self.key.as_bytes(), &[data])
    }
}

/// The authentication types of RFC 5880, with their numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BfdAuthType {
    Simple = 1,
    Md5 = 2,
    MeticulousMd5 = 3,
    Sha1 = 4,
    MeticulousSha1 = 5,
}

impl BfdAuthType {
    pub const ALL: [Self; 5] = [
        Self::Simple,
        Self::Md5,
        Self::MeticulousMd5,
        Self::Sha1,
        Self::MeticulousSha1,
    ];

    /// Its name in the configuration.
    pub fn name(self) -> &'static str {
        match self {
            Self::Simple => "simple",
            Self::Md5 => "md5",
            Self::MeticulousMd5 => "meticulous-md5",
            Self::Sha1 => "sha1",
            Self::MeticulousSha1 => "meticulous-sha1",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.name() == name)
    }

    /// The longest key in bytes.
    pub fn max_key_len(self) -> usize {
        match self {
            Self::Sha1 | Self::MeticulousSha1 => 20,
            _ => 16,
        }
    }

    /// Whether each packet needs a sequence number of its own.
    pub fn is_meticulous(self) -> bool {
        matches!(self, Self::MeticulousMd5 | Self::MeticulousSha1)
    }
}

/// Authentication of BFD control packets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BfdAuth {
    pub kind: BfdAuthType,
    pub key_id: u8,
    pub key: String,
}

/// Authentication of Babel packets (RFC 8967).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BabelAuth {
    /// Packets carry a MAC for each key and need one that matches any. None: no authentication.
    pub keys: Vec<(MacAlgorithm, String)>,
    /// Accepts packets without a valid MAC, while not all neighbors have the key yet.
    pub permissive: bool,
}

pub fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac = Hmac::<md5::Md5>::new_from_slice(key).expect("HMAC takes keys of any length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

pub fn md5(data: &[u8]) -> [u8; 16] {
    md5::Md5::digest(data).into()
}

pub fn sha1(data: &[u8]) -> [u8; 20] {
    sha1::Sha1::digest(data).into()
}

/// Compares in a time that says nothing about where the first difference is.
pub fn equal(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Random bytes nobody can predict, for nonces and first sequence numbers.
pub fn random<const N: usize>() -> [u8; N] {
    let mut out = [0; N];
    getrandom::fill(&mut out).expect("the system has random numbers");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn known_answers() {
        // RFC 2202 and RFC 4231, test case 2; the start is enough.
        let (key, data): (_, [&[u8]; 2]) = (b"Jefe", [b"what do ya want ", b"for nothing?"]);
        for (alg, want) in MacAlgorithm::ALL.into_iter().zip([
            "effcdf6ae5eb2fa2",
            "5bdcc146bf60754e",
            "af45d2e376484031",
            "164b7a7bfcf819e2",
        ]) {
            let mac = alg.mac(key, &data);
            assert_eq!(mac.len(), alg.size());
            assert!(hex(&mac).starts_with(want), "{}", alg.name());
        }
        assert_eq!(hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert!(hex(&sha1(b"abc")).starts_with("a9993e364706816a"));
        let blake = MacAlgorithm::Blake2s128;
        assert!(hex(&blake.mac(key, &data)).starts_with("7d7bc80ded711f6b"));
        assert_eq!(MacAlgorithm::from_name("blake2s128"), Some(blake));
        assert!(equal(b"ab", b"ab") && !equal(b"ab", b"ac") && !equal(b"a", b"ab"));
        assert_ne!(random::<16>(), random::<16>());
    }
}
