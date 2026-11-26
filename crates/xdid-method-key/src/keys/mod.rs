use jose_jwk::Jwk;
use thiserror::Error;
use xdid_core::did::{
    Did,
    MethodId,
    MethodName,
};
use zeroize::Zeroizing;

#[cfg(feature = "p256")] pub mod p256;
#[cfg(feature = "p384")] pub mod p384;

const METHOD: MethodName = MethodName::from_static(crate::NAME).unwrap();

#[derive(Debug, Error)]
#[error("failed to sign: {0}")]
pub struct SignError(String);

impl SignError {
    #[must_use]
    pub fn new(detail: impl std::fmt::Display) -> Self {
        Self(detail.to_string())
    }
}

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PemError {
    #[error("failed to encode the key: {0}")]
    Encode(String),
    #[error("failed to decode the key: {0}")]
    Decode(String),
}

pub trait Signer {
    type Error: std::error::Error + Send + Sync + 'static;

    /// Sign a message with the private key.
    ///
    /// # Errors
    ///
    /// Returns an error if signing fails.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Self::Error>;
}

pub trait DidKeyPair: Signer + Sized {
    /// Generate a new key pair.
    fn generate() -> Self;

    fn public(&self) -> impl PublicKey;

    /// Export the key pair as a PKCS#8 PEM string.
    ///
    /// # Errors
    ///
    /// Returns an error if encoding fails.
    fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>, PemError>;

    /// Import a key pair from a PKCS#8 PEM string.
    ///
    /// # Errors
    ///
    /// Returns an error if the PEM is invalid or cannot be decoded.
    fn from_pkcs8_pem(pem: &str) -> Result<Self, PemError>;
}

pub trait PublicKey: Multicodec {
    fn to_encoded_point_bytes(&self) -> Box<[u8]>;
    fn to_jwk(&self) -> Jwk;

    fn to_did(&self) -> Did {
        let bytes = self.to_encoded_point_bytes();
        let code = self.code();

        let mut inner = Vec::with_capacity(code.len() + bytes.len());
        inner.extend_from_slice(code);
        inner.extend_from_slice(&bytes);

        Did {
            method_name: METHOD,
            method_id:   MethodId::from_base58btc(&inner),
        }
    }
}

pub trait Multicodec {
    /// Multicodec prefix as an unsigned varint.
    fn code(&self) -> &'static [u8];
}

pub trait KeyParser: Multicodec + Sync {
    /// Parse a public key from raw bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the bytes do not represent a valid public key.
    fn parse(&self, public_key: &[u8]) -> Result<Box<dyn PublicKey>, crate::parser::ParseError>;
}

#[cfg(all(test, any(feature = "p256", feature = "p384")))]
mod test_helpers {
    use super::*;

    pub fn assert_did_prefix<K: DidKeyPair>(prefix: &str) {
        let did = K::generate().public().to_did();
        assert!(did.to_string().starts_with(&format!("did:key:{prefix}")));
    }

    pub fn assert_jwk_is_public<K: DidKeyPair>() {
        let jwk = K::generate().public().to_jwk();
        let json = serde_json::to_string(&jwk).expect("serialization should succeed");
        assert!(!json.contains("\"d\""), "private scalar leaked into JWK");
    }

    pub fn assert_pkcs8_pem_roundtrip<K: DidKeyPair>() {
        let original = K::generate();
        let pem = original
            .to_pkcs8_pem()
            .expect("PEM encoding should succeed");
        let restored = K::from_pkcs8_pem(&pem).expect("PEM decoding should succeed");
        assert_eq!(original.public().to_did(), restored.public().to_did());
    }
}
