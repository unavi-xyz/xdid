use jose_jwk::{
    Jwk,
    Key,
    Parameters,
};
use p256::{
    EncodedPoint,
    SecretKey,
    ecdsa::{
        Signature,
        SigningKey,
        signature::Signer as _,
    },
    elliptic_curve::{
        rand_core::OsRng,
        sec1::{
            FromEncodedPoint,
            ToEncodedPoint,
        },
        zeroize::Zeroizing,
    },
    pkcs8::{
        DecodePrivateKey,
        EncodePrivateKey,
        LineEnding,
    },
};

use crate::{
    keys::{
        DidKeyPair,
        KeyParser,
        Multicodec,
        PemError,
        PublicKey,
        SignError,
        Signer,
    },
    parser::ParseError,
};

const CODE: &[u8] = &[0x80, 0x24];

#[derive(Clone)]
pub struct P256KeyPair(SecretKey);

impl DidKeyPair for P256KeyPair {
    fn generate() -> Self {
        let mut rng = OsRng;
        Self(SecretKey::random(&mut rng))
    }

    fn public(&self) -> impl PublicKey {
        Public(self.0.public_key())
    }

    fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>, PemError> {
        self.0
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| PemError::Encode(e.to_string()))
    }

    fn from_pkcs8_pem(pem: &str) -> Result<Self, PemError> {
        SecretKey::from_pkcs8_pem(pem)
            .map(Self)
            .map_err(|e| PemError::Decode(e.to_string()))
    }
}

impl Signer for P256KeyPair {
    type Error = SignError;

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        let signing_key = SigningKey::from(&self.0);
        let sig: Signature = signing_key.try_sign(message).map_err(SignError::new)?;
        Ok(sig.to_der().as_bytes().to_vec())
    }
}

#[derive(Clone, PartialEq, Eq)]
struct Public(p256::PublicKey);

impl PublicKey for Public {
    fn to_encoded_point_bytes(&self) -> Box<[u8]> {
        self.0.to_encoded_point(true).as_bytes().into()
    }

    fn to_jwk(&self) -> Jwk {
        Jwk {
            key: Key::Ec((&self.0).into()),
            prm: Parameters::default(),
        }
    }
}

impl Multicodec for Public {
    fn code(&self) -> &'static [u8] {
        CODE
    }
}

pub(crate) struct Parser;

impl KeyParser for Parser {
    fn parse(&self, public_key: &[u8]) -> Result<Box<dyn PublicKey>, ParseError> {
        let point =
            EncodedPoint::from_bytes(public_key).map_err(|_| ParseError::InvalidPublicKey)?;

        let key = p256::PublicKey::from_encoded_point(&point)
            .into_option()
            .ok_or(ParseError::InvalidPublicKey)?;

        Ok(Box::new(Public(key)))
    }
}

impl Multicodec for Parser {
    fn code(&self) -> &'static [u8] {
        CODE
    }
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::{
        Signature,
        VerifyingKey,
        signature::Verifier,
    };

    use super::*;
    use crate::keys::test_helpers;

    #[test]
    fn test_display() {
        test_helpers::assert_did_prefix::<P256KeyPair>("zDn");
    }

    #[test]
    fn test_jwk_has_no_private_component() {
        test_helpers::assert_jwk_is_public::<P256KeyPair>();
    }

    #[test]
    fn test_pkcs8_pem_roundtrip() {
        test_helpers::assert_pkcs8_pem_roundtrip::<P256KeyPair>();
    }

    #[test]
    fn test_sign_verify() {
        let pair = P256KeyPair::generate();
        let msg = [0, 1, 2, 3, 4, 5, 6, 7, 8];
        let signature = pair.sign(&msg).expect("signing should succeed");

        let verifying_key = VerifyingKey::from(pair.0.public_key());
        let sig = Signature::from_der(&signature).expect("valid signature");
        verifying_key
            .verify(&msg, &sig)
            .expect("verification should succeed");
    }
}
