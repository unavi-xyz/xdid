use multibase::Base;
use thiserror::Error;
use xdid_core::did::Did;

use crate::keys::{
    KeyParser,
    PublicKey,
};

const PARSERS: &[&dyn KeyParser] = &[
    #[cfg(feature = "p256")]
    &crate::keys::p256::Parser,
    #[cfg(feature = "p384")]
    &crate::keys::p384::Parser,
];

pub fn parse(did: &Did) -> Result<Box<dyn PublicKey>, ParseError> {
    let (base, inner) = multibase::decode(did.method_id.as_str())?;

    if base != Base::Base58Btc {
        return Err(ParseError::NotBase58Btc);
    }

    for parser in PARSERS {
        if let Some(bytes) = inner.strip_prefix(parser.code()) {
            let key = parser.parse(bytes)?;

            if key.to_did() != *did {
                return Err(ParseError::NotCanonical);
            }

            return Ok(key);
        }
    }

    Err(ParseError::CodecNotSupported)
}

#[derive(Error, Debug)]
pub enum ParseError {
    #[error("failed to decode multibase: {0}")]
    Decode(#[from] multibase::Error),
    #[error("did:key must be encoded as base58btc")]
    NotBase58Btc,
    #[error("key is not in its canonical encoding")]
    NotCanonical,
    #[error("codec not supported")]
    CodecNotSupported,
    #[error("invalid public key")]
    InvalidPublicKey,
}

#[cfg(all(test, feature = "p256"))]
mod tests {
    use std::str::FromStr;

    use super::*;
    use crate::keys::{
        DidKeyPair,
        p256::P256KeyPair,
    };

    fn generated() -> (Did, Vec<u8>) {
        let did = P256KeyPair::generate().public().to_did();
        let (_, bytes) = multibase::decode(did.method_id.as_str()).expect("valid multibase");
        (did, bytes)
    }

    #[test]
    fn accepts_canonical() {
        let (did, _) = generated();
        parse(&did).expect("canonical did:key should parse");
    }

    #[test]
    fn rejects_other_multibase_encodings() {
        let (_, bytes) = generated();

        for base in [Base::Base64Url, Base::Base16Lower, Base::Base32Lower] {
            let did = Did::from_str(&format!("did:key:{}", multibase::encode(base, &bytes)))
                .expect("valid DID syntax");

            assert!(
                matches!(parse(&did), Err(ParseError::NotBase58Btc)),
                "{base:?} must not resolve to the same key as base58btc"
            );
        }
    }

    #[test]
    fn rejects_uncompressed_point() {
        use p256::elliptic_curve::sec1::{
            FromEncodedPoint,
            ToEncodedPoint,
        };

        let (canonical, inner) = generated();

        let point = p256::EncodedPoint::from_bytes(&inner[2..]).expect("compressed point");
        let key = p256::PublicKey::from_encoded_point(&point)
            .into_option()
            .expect("valid key");

        let mut uncompressed = inner[..2].to_vec();
        uncompressed.extend_from_slice(key.to_encoded_point(false).as_bytes());

        let did = Did::from_str(&format!(
            "did:key:{}",
            multibase::encode(Base::Base58Btc, &uncompressed)
        ))
        .expect("valid DID syntax");

        assert_ne!(did, canonical);
        assert!(matches!(parse(&did), Err(ParseError::NotCanonical)));
    }
}
