//! The keys of BGPsec routers (RFC 8208, RFC 8209): ECDSA on the curve P-256 with SHA-256.

use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePublicKey};
use p256::{PublicKey, SecretKey};
use sha1::{Digest, Sha1};

/// What tells the keys of an AS apart: the SHA-1 hash of the public key (RFC 6487 4.8.2)
pub type KeyId = [u8; 20];

/// The private key of AS 64496 in the examples of RFC 8208, for tests
pub const EXAMPLE_KEY: &str = "-----BEGIN EC PRIVATE KEY-----
MHcCAQEEINiqTfviR4+G6Ip0Ub8HVWVwnFdawcE20IHFQCVMpEC5oAoGCCqGSM49
AwEHoUQDQgAEc5G6u5KgyzvhDlmxnr/7IU4EqR4MuhsTmn042Q935VqgW45pVnjg
+haQS1XZ1PXA38WIle5QvE910gWiW9Nv9Q==
-----END EC PRIVATE KEY-----
";

/// Signs for the AS that this router belongs to.
#[derive(Clone)]
pub struct RouterKey {
    key: SigningKey,
    id: KeyId,
}

impl std::fmt::Debug for RouterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RouterKey({})", format_id(&self.id))
    }
}

impl PartialEq for RouterKey {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl RouterKey {
    /// Reads a private key as `openssl` writes it: PKCS #8, or SEC 1 with or without parameters.
    pub fn from_pem(text: &str) -> Result<Self, String> {
        const SEC1: &str = "-----BEGIN EC PRIVATE KEY-----";
        let secret = match text.find(SEC1) {
            Some(at) => SecretKey::from_sec1_pem(text[at..].trim_end()).ok(),
            None => SecretKey::from_pkcs8_pem(text.trim()).ok(),
        };
        let secret = secret.ok_or("this is not a private key of the curve P-256 in PEM format")?;
        Ok(Self::new(&secret))
    }

    fn new(secret: &SecretKey) -> Self {
        Self {
            id: id_of(&secret.public_key()),
            key: secret.into(),
        }
    }

    pub fn id(&self) -> KeyId {
        self.id
    }

    /// The signature in the format of RFC 3279 2.2.3
    pub fn sign(&self, data: &[u8]) -> Vec<u8> {
        let signature: Signature = self.key.sign(data);
        signature.to_der().as_bytes().to_vec()
    }

    /// The public key as it is in certificates
    pub fn public_der(&self) -> Vec<u8> {
        let key = PublicKey::from(self.key.verifying_key());
        key.to_public_key_der()
            .expect("the key is on the curve")
            .into_vec()
    }
}

fn id_of(key: &PublicKey) -> KeyId {
    Sha1::digest(key.to_sec1_point(false).as_bytes()).into()
}

/// Reads a public key, `subjectPublicKeyInfo` in DER format or in PEM format, and returns it in
/// the former with its ID.
pub fn read_public(text: &str) -> Result<(KeyId, Vec<u8>), String> {
    let key = PublicKey::from_public_key_pem(text.trim())
        .map_err(|_| "this is not a public key of the curve P-256 in PEM format")?;
    let der = key.to_public_key_der().map_err(|e| e.to_string())?;
    Ok((id_of(&key), der.into_vec()))
}

/// Whether the owner of a public key, `subjectPublicKeyInfo` in DER format, has signed the data.
pub fn verify(public_der: &[u8], data: &[u8], signature: &[u8]) -> bool {
    let Ok(key) = VerifyingKey::from_public_key_der(public_der) else {
        return false;
    };
    Signature::from_der(signature).is_ok_and(|signature| key.verify(data, &signature).is_ok())
}

pub fn format_id(id: &KeyId) -> String {
    id.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUBLIC: &str = "-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEc5G6u5KgyzvhDlmxnr/7IU4EqR4M
uhsTmn042Q935VqgW45pVnjg+haQS1XZ1PXA38WIle5QvE910gWiW9Nv9Q==
-----END PUBLIC KEY-----
";

    #[test]
    fn rfc8208_keys() {
        let key = RouterKey::from_pem(EXAMPLE_KEY).unwrap();
        assert_eq!(
            format_id(&key.id()),
            "ab4d910f55cae71a215ef3cafe3acc45b5eec154"
        );
        assert_eq!(read_public(PUBLIC).unwrap(), (key.id(), key.public_der()));
        let with_parameters = format!(
            "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n{EXAMPLE_KEY}"
        );
        assert_eq!(RouterKey::from_pem(&with_parameters).unwrap(), key);
        assert!(RouterKey::from_pem(PUBLIC).is_err());

        let signature = key.sign(b"sample");
        assert!(verify(&key.public_der(), b"sample", &signature));
        assert!(!verify(&key.public_der(), b"Sample", &signature));
        assert!(!verify(&key.public_der(), b"sample", &signature[1..]));
        assert!(!verify(b"what?", b"sample", &signature));
    }
}
