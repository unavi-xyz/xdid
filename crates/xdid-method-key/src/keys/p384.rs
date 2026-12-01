use jose_jwk::{
    Jwk,
    Key,
    Parameters,
};
use p384::{
    Sec1Point,
    SecretKey,
    ecdsa::{
        Signature,
        SigningKey,
        signature::Signer as _,
    },
    elliptic_curve::{
        Generate,
        sec1::{
            FromSec1Point,
            ToSec1Point,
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

const CODE: &[u8] = &[0x81, 0x24];

#[derive(Clone)]
pub struct P384KeyPair(SecretKey);

impl DidKeyPair for P384KeyPair {
    fn generate() -> Self {
        Self(SecretKey::generate())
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

impl Signer for P384KeyPair {
    type Error = SignError;

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        let signing_key = SigningKey::from(&self.0);
        let sig: Signature = signing_key.try_sign(message).map_err(SignError::new)?;
        Ok(sig.to_der().as_bytes().to_vec())
    }
}

#[derive(Clone, PartialEq, Eq)]
struct Public(p384::PublicKey);

impl PublicKey for Public {
    fn to_encoded_point_bytes(&self) -> Box<[u8]> {
        self.0.to_sec1_point(true).as_bytes().into()
    }

    fn to_jwk(&self) -> Jwk {
        let point = self.0.to_sec1_point(false);
        let x = point.x().expect("uncompressed point has an x coordinate");
        let y = point.y().expect("uncompressed point has a y coordinate");

        Jwk {
            key: Key::Ec(jose_jwk::Ec {
                crv: jose_jwk::EcCurves::P384,
                x:   x.to_vec().into(),
                y:   y.to_vec().into(),
                d:   None,
            }),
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
        let point = Sec1Point::from_bytes(public_key).map_err(|_| ParseError::InvalidPublicKey)?;

        let key = p384::PublicKey::from_sec1_point(&point)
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
    use p384::ecdsa::{
        Signature,
        VerifyingKey,
        signature::Verifier,
    };

    use super::*;
    use crate::keys::test_helpers;

    #[test]
    fn test_display() {
        test_helpers::assert_did_prefix::<P384KeyPair>("z82");
    }

    #[test]
    fn test_jwk_has_no_private_component() {
        test_helpers::assert_jwk_is_public::<P384KeyPair>();
    }

    #[test]
    fn test_pkcs8_pem_roundtrip() {
        test_helpers::assert_pkcs8_pem_roundtrip::<P384KeyPair>();
    }

    #[test]
    fn test_sign_verify() {
        let pair = P384KeyPair::generate();
        let msg = [0, 1, 2, 3, 4, 5, 6, 7, 8];
        let signature = pair.sign(&msg).expect("signing should succeed");

        let verifying_key = VerifyingKey::from(pair.0.public_key());
        let sig = Signature::from_der(&signature).expect("valid signature");
        verifying_key
            .verify(&msg, &sig)
            .expect("verification should succeed");
    }
}
