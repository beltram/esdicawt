//! Off-the-shelf [`Issuer`] implementations backed by the RustCrypto crates, each one behind the feature of its algorithm.
//!
//! The crate is crypto agnostic: implementing [`Issuer`] yourself remains the way to plug any other signer.

#[cfg(feature = "ed25519")]
mod ed25519;
#[cfg(feature = "p256")]
mod p256;
#[cfg(feature = "p384")]
mod p384;
#[cfg(feature = "p521")]
mod p521;

#[cfg(feature = "ed25519")]
pub use ed25519::Ed25519Issuer;
#[cfg(feature = "p256")]
pub use p256::P256Issuer;
#[cfg(feature = "p384")]
pub use p384::P384Issuer;
#[cfg(feature = "p521")]
pub use p521::P521Issuer;

use crate::spec::SdHashAlg;

/// A hash function for the digests of the Salted Disclosed Claims, bound to its 'sd_alg' identifier.
///
/// Binding them means an issuer can never advertise an algorithm different from the one it actually uses.
pub trait SdHasher: digest::Digest + Clone {
    const SD_ALG: SdHashAlg;
}

impl SdHasher for sha2::Sha256 {
    const SD_ALG: SdHashAlg = SdHashAlg::Sha256;
}

impl SdHasher for sha2::Sha384 {
    const SD_ALG: SdHashAlg = SdHashAlg::Sha384;
}

impl SdHasher for sha2::Sha512 {
    const SD_ALG: SdHashAlg = SdHashAlg::Sha512;
}

/// Error of the vendored issuers
#[derive(Debug, thiserror::Error)]
pub enum VendorError {
    /// The signing key could not be decoded from its PKCS#8 encoding
    #[cfg(feature = "pem")]
    #[error(transparent)]
    Pkcs8(#[from] pkcs8::Error),
}

/// Declares an [`Issuer`] (and a `StatusListIssuer` with the "status" feature) for a RustCrypto signing key.
/// The issuer is generic over:
/// * `P`: the claims of the payload
/// * `H`: the hash function of the Salted Disclosed Claims
/// * `PC`, `UC`: the custom claims of the protected and unprotected headers
macro_rules! vendor_issuer {
    ($(#[$meta:meta])* $name:ident, signer: $signer:ty, signature: $signature:ty, alg: $alg:ident, default_hasher: $hasher:ty) => {
        $(#[$meta])*
        pub struct $name<P, H = $hasher, PC = $crate::spec::NoClaims, UC = $crate::spec::NoClaims>
        where
            P: $crate::spec::Select,
            H: $crate::vendor::SdHasher,
            PC: $crate::spec::CustomClaims,
            UC: $crate::spec::CustomClaims,
        {
            signing_key: $signer,
            _marker: core::marker::PhantomData<fn() -> (P, H, PC, UC)>,
        }

        impl<P, H, PC, UC> $crate::Issuer for $name<P, H, PC, UC>
        where
            P: $crate::spec::Select,
            H: $crate::vendor::SdHasher,
            PC: $crate::spec::CustomClaims,
            UC: $crate::spec::CustomClaims,
        {
            type Error = $crate::vendor::VendorError;
            type Hasher = H;
            type Signature = $signature;
            type Signer = $signer;

            type ProtectedClaims = PC;
            type UnprotectedClaims = UC;
            type PayloadClaims = P;

            fn new(signing_key: Self::Signer) -> Self {
                Self {
                    signing_key,
                    _marker: core::marker::PhantomData,
                }
            }

            fn signer(&self) -> &Self::Signer {
                &self.signing_key
            }

            fn cwt_algorithm(&self) -> $crate::coset::iana::Algorithm {
                $crate::coset::iana::Algorithm::$alg
            }

            fn hash_algorithm(&self) -> $crate::spec::SdHashAlg {
                <H as $crate::vendor::SdHasher>::SD_ALG
            }
        }

        #[cfg(feature = "status")]
        impl<P, H, PC, UC> status_list::issuer::StatusListIssuer for $name<P, H, PC, UC>
        where
            P: $crate::spec::Select,
            H: $crate::vendor::SdHasher,
            PC: $crate::spec::CustomClaims,
            UC: $crate::spec::CustomClaims,
        {
            type StatusListIssuerError = $crate::vendor::VendorError;
            type StatusListIssuerHasher = H;
            type StatusListIssuerSignature = $signature;
            type StatusListIssuerSigner = $signer;

            fn status_list_token_signer(&self) -> &Self::StatusListIssuerSigner {
                &self.signing_key
            }

            fn status_list_token_cwt_algorithm(&self) -> $crate::coset::iana::Algorithm {
                $crate::coset::iana::Algorithm::$alg
            }
        }
    };
}
use vendor_issuer;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Issuer, IssuerParams, StatusParams,
        coset::{CoseSign1, TaggedCborSerializable as _, iana},
        spec::COSE_HEADER_SD_ALG,
    };
    use ciborium::Value;

    /// Issues a token, then checks the advertised algorithms and the signature against `verifying_key`
    fn issue_and_verify<I, V, S>(issuer: &I, verifying_key: &V, alg: iana::Algorithm, sd_alg: SdHashAlg)
    where
        I: Issuer<PayloadClaims = Value, ProtectedClaims = crate::spec::NoClaims, UnprotectedClaims = crate::spec::NoClaims>,
        V: signature::Verifier<S>,
        S: for<'a> TryFrom<&'a [u8], Error = signature::Error>,
    {
        let mut rng = rand::rng();
        let holder = ed25519_dalek::SigningKey::generate(&mut rng);
        let params = IssuerParams {
            protected_claims: None,
            unprotected_claims: None,
            payload: Some(Value::Map(vec![("name".into(), "Alice".into())])),
            issuer: "https://example.com/i",
            subject: "https://example.com/alice".into(),
            audience: None,
            cti: None,
            cnonce: None,
            expiry: None,
            with_not_before: false,
            with_issued_at: false,
            leeway: Default::default(),
            key_location: "",
            holder_confirmation_key: (&holder.verifying_key()).try_into().unwrap(),
            artificial_time: None,
            status: StatusParams {
                status_list_bit_index: 0,
                uri: "https://example.com/statuslists/1".parse().unwrap(),
            },
        };
        let sd_cwt = issuer.issue_raw_cwt(&mut rng, params).unwrap();

        let sign1 = CoseSign1::from_tagged_slice(&sd_cwt).unwrap();
        let header = &sign1.protected.header;
        assert_eq!(header.alg, Some(crate::coset::Algorithm::Assigned(alg)));
        let advertised_sd_alg = header.rest.iter().find(|(label, _)| *label == crate::coset::Label::Int(COSE_HEADER_SD_ALG));
        assert_eq!(advertised_sd_alg.map(|(_, v)| v), Some(&Value::Integer((sd_alg as i64).into())));

        sign1.verify_signature(&[], |signature, tbs| verifying_key.verify(tbs, &S::try_from(signature)?)).unwrap();
    }

    #[test]
    fn ed25519() {
        let key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let issuer = Ed25519Issuer::<Value>::new(key.clone());
        issue_and_verify::<_, _, ed25519_dalek::Signature>(&issuer, &key.verifying_key(), iana::Algorithm::EdDSA, SdHashAlg::Sha256);
    }

    #[test]
    fn p256() {
        use ::p256::elliptic_curve::Generate as _;
        let key = ::p256::ecdsa::SigningKey::generate_from_rng(&mut rand::rng());
        let issuer = P256Issuer::<Value>::new(key.clone());
        issue_and_verify::<_, _, ::p256::ecdsa::Signature>(&issuer, key.verifying_key(), iana::Algorithm::ES256, SdHashAlg::Sha256);
    }

    #[test]
    fn p384() {
        use ::p384::elliptic_curve::Generate as _;
        let key = ::p384::ecdsa::SigningKey::generate_from_rng(&mut rand::rng());
        let issuer = P384Issuer::<Value>::new(key.clone());
        issue_and_verify::<_, _, ::p384::ecdsa::Signature>(&issuer, key.verifying_key(), iana::Algorithm::ES384, SdHashAlg::Sha384);
    }

    #[test]
    fn p521() {
        use ::p521::elliptic_curve::Generate as _;
        let key = ::p521::ecdsa::SigningKey::generate_from_rng(&mut rand::rng());
        let issuer = P521Issuer::<Value>::new(key.clone());
        issue_and_verify::<_, _, ::p521::ecdsa::Signature>(&issuer, key.verifying_key(), iana::Algorithm::ES512, SdHashAlg::Sha512);
    }
}
