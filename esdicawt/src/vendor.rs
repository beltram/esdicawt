//! Off-the-shelf [`Issuer`](crate::Issuer) and [`Holder`](crate::Holder) implementations backed by the RustCrypto crates, each one behind the feature of its algorithm.
//!
//! The crate is crypto agnostic: implementing those traits yourself remains the way to plug any other signer.

#[cfg(feature = "ed25519")]
mod ed25519;
#[cfg(feature = "p256")]
mod p256;
#[cfg(feature = "p384")]
mod p384;
#[cfg(feature = "p521")]
mod p521;

#[cfg(feature = "ed25519")]
pub use ed25519::{Ed25519Holder, Ed25519Issuer};
#[cfg(feature = "p256")]
pub use p256::{P256Holder, P256Issuer};
#[cfg(feature = "p384")]
pub use p384::{P384Holder, P384Issuer};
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

/// Error of the vendored issuers and holders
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

/// Declares a [`Holder`](crate::Holder) for a RustCrypto signing key.
/// The holder is generic over:
/// * `P`: the claims of the SD-CWT payload
/// * `H`: the hash function of the Salted Disclosed Claims
/// * `KP`: the claims of the SD-KBT payload
/// * `IPC`, `IUC`: the custom claims of the SD-CWT protected and unprotected headers
/// * `KPC`, `KUC`: the custom claims of the SD-KBT protected and unprotected headers
#[cfg(any(feature = "ed25519", feature = "p256", feature = "p384"))]
macro_rules! vendor_holder {
    ($(#[$meta:meta])* $name:ident, signer: $signer:ty, signature: $signature:ty, verifier: $verifier:ty, alg: $alg:ident, default_hasher: $hasher:ty) => {
        $(#[$meta])*
        pub struct $name<
            P,
            H = $hasher,
            KP = $crate::spec::NoClaims,
            IPC = $crate::spec::NoClaims,
            IUC = $crate::spec::NoClaims,
            KPC = $crate::spec::NoClaims,
            KUC = $crate::spec::NoClaims,
        > where
            P: $crate::spec::Select,
            H: $crate::vendor::SdHasher,
            KP: $crate::spec::CustomClaims,
            IPC: $crate::spec::CustomClaims,
            IUC: $crate::spec::CustomClaims,
            KPC: $crate::spec::CustomClaims,
            KUC: $crate::spec::CustomClaims,
        {
            signing_key: $signer,
            verifying_key: $verifier,
            _marker: core::marker::PhantomData<fn() -> (P, H, KP, IPC, IUC, KPC, KUC)>,
        }

        impl<P, H, KP, IPC, IUC, KPC, KUC> $crate::Holder for $name<P, H, KP, IPC, IUC, KPC, KUC>
        where
            P: $crate::spec::Select,
            H: $crate::vendor::SdHasher,
            KP: $crate::spec::CustomClaims,
            IPC: $crate::spec::CustomClaims,
            IUC: $crate::spec::CustomClaims,
            KPC: $crate::spec::CustomClaims,
            KUC: $crate::spec::CustomClaims,
        {
            type Error = $crate::vendor::VendorError;
            type Hasher = H;
            type Signature = $signature;
            type Signer = $signer;
            type Verifier = $verifier;

            type IssuerPayloadClaims = P;
            type IssuerProtectedClaims = IPC;
            type IssuerUnprotectedClaims = IUC;
            type KbtPayloadClaims = KP;
            type KbtProtectedClaims = KPC;
            type KbtUnprotectedClaims = KUC;

            fn cwt_algorithm(&self) -> $crate::coset::iana::Algorithm {
                $crate::coset::iana::Algorithm::$alg
            }

            fn new(signing_key: Self::Signer) -> Self {
                Self {
                    verifying_key: signature::Keypair::verifying_key(&signing_key),
                    signing_key,
                    _marker: core::marker::PhantomData,
                }
            }

            fn signer(&self) -> &Self::Signer {
                &self.signing_key
            }

            fn verifier(&self) -> &Self::Verifier {
                &self.verifying_key
            }
        }
    };
}
#[cfg(any(feature = "ed25519", feature = "p256", feature = "p384"))]
use vendor_holder;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Holder, HolderParams, Issuer, IssuerParams, KbtIatOrCti, StatusParams,
        coset::{CoseSign1, TaggedCborSerializable as _, iana},
        spec::{COSE_HEADER_SD_ALG, NoClaims},
    };
    use ciborium::Value;
    use cose_key::{confirmation::KeyConfirmation, keyset::CoseKeySet};

    /// Checks the advertised algorithm of a COSE_Sign1 and its signature against `verifying_key`
    fn verify_sign1<V, S>(token: &[u8], verifying_key: &V, alg: iana::Algorithm) -> CoseSign1
    where
        V: signature::Verifier<S>,
        S: for<'a> TryFrom<&'a [u8], Error = signature::Error>,
    {
        let sign1 = CoseSign1::from_tagged_slice(token).unwrap();
        assert_eq!(sign1.protected.header.alg, Some(crate::coset::Algorithm::Assigned(alg)));
        sign1.verify_signature(&[], |signature, tbs| verifying_key.verify(tbs, &S::try_from(signature)?)).unwrap();
        sign1
    }

    /// Issues an SD-CWT bound to `holder_cnf`, then checks its advertised algorithms and its signature against `verifying_key`
    fn issue_and_verify<I, V, S>(issuer: &I, verifying_key: &V, holder_cnf: KeyConfirmation, alg: iana::Algorithm, sd_alg: SdHashAlg) -> Vec<u8>
    where
        I: Issuer<PayloadClaims = Value, ProtectedClaims = NoClaims, UnprotectedClaims = NoClaims>,
        V: signature::Verifier<S>,
        S: for<'a> TryFrom<&'a [u8], Error = signature::Error>,
    {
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
            holder_confirmation_key: holder_cnf,
            artificial_time: None,
            status: StatusParams {
                status_list_bit_index: 0,
                uri: "https://example.com/statuslists/1".parse().unwrap(),
            },
        };
        let sd_cwt = issuer.issue_raw_cwt(&mut rand::rng(), params).unwrap();

        let sign1 = verify_sign1::<V, S>(&sd_cwt, verifying_key, alg);
        let advertised_sd_alg = sign1.protected.header.rest.iter().find(|(label, _)| *label == crate::coset::Label::Int(COSE_HEADER_SD_ALG));
        assert_eq!(advertised_sd_alg.map(|(_, v)| v), Some(&Value::Integer((sd_alg as i64).into())));
        sd_cwt
    }

    /// Verifies the SD-CWT as `holder`, presents it, then checks the SD-KBT's algorithm and signature against the holder's key
    fn present_and_verify<H, S>(holder: &H, sd_cwt: &[u8], cks: &CoseKeySet, alg: iana::Algorithm)
    where
        H: Holder<IssuerPayloadClaims = Value, KbtPayloadClaims = NoClaims, KbtProtectedClaims = NoClaims, KbtUnprotectedClaims = NoClaims>,
        H::Verifier: signature::Verifier<S>,
        S: for<'a> TryFrom<&'a [u8], Error = signature::Error>,
    {
        let sd_cwt = holder.verify_sd_cwt(sd_cwt, Default::default(), cks).unwrap();
        let params = HolderParams {
            presentation: Default::default(),
            audience: "https://example.com/verifier",
            cnonce: None,
            iat_or_cti: KbtIatOrCti::Iat {
                expiry: None,
                with_not_before: false,
                cti: None,
            },
            artificial_time: None,
            time_verification: Default::default(),
            leeway: Default::default(),
            extra_kbt_protected: None,
            extra_kbt_unprotected: None,
            extra_kbt_payload: None,
        };
        let sd_kbt = holder.new_presentation_raw(sd_cwt, params).unwrap();
        verify_sign1::<H::Verifier, S>(&sd_kbt, holder.verifier(), alg);
    }

    #[test]
    fn ed25519() {
        let issuer = Ed25519Issuer::<Value>::new(ed25519_dalek::SigningKey::generate(&mut rand::rng()));
        let holder = Ed25519Holder::<Value>::new(ed25519_dalek::SigningKey::generate(&mut rand::rng()));
        let cnf = holder.verifier().try_into().unwrap();
        let sd_cwt = issue_and_verify::<_, _, ed25519_dalek::Signature>(&issuer, &issuer.signer().verifying_key(), cnf, iana::Algorithm::EdDSA, SdHashAlg::Sha256);
        let cks = CoseKeySet::builder().with_signing_key(issuer.signer()).unwrap().build();
        present_and_verify::<_, ed25519_dalek::Signature>(&holder, &sd_cwt, &cks, iana::Algorithm::EdDSA);
    }

    #[test]
    fn p256() {
        use ::p256::elliptic_curve::Generate as _;
        let issuer = P256Issuer::<Value>::new(::p256::ecdsa::SigningKey::generate_from_rng(&mut rand::rng()));
        let holder = P256Holder::<Value>::new(::p256::ecdsa::SigningKey::generate_from_rng(&mut rand::rng()));
        let cnf = holder.verifier().try_into().unwrap();
        let sd_cwt = issue_and_verify::<_, _, ::p256::ecdsa::Signature>(&issuer, issuer.signer().verifying_key(), cnf, iana::Algorithm::ES256, SdHashAlg::Sha256);
        let cks = CoseKeySet::builder().with_signing_key(issuer.signer()).unwrap().build();
        present_and_verify::<_, ::p256::ecdsa::Signature>(&holder, &sd_cwt, &cks, iana::Algorithm::ES256);
    }

    #[test]
    fn p384() {
        use ::p384::elliptic_curve::Generate as _;
        let issuer = P384Issuer::<Value>::new(::p384::ecdsa::SigningKey::generate_from_rng(&mut rand::rng()));
        let holder = P384Holder::<Value>::new(::p384::ecdsa::SigningKey::generate_from_rng(&mut rand::rng()));
        let cnf = holder.verifier().try_into().unwrap();
        let sd_cwt = issue_and_verify::<_, _, ::p384::ecdsa::Signature>(&issuer, issuer.signer().verifying_key(), cnf, iana::Algorithm::ES384, SdHashAlg::Sha384);
        let cks = CoseKeySet::builder().with_signing_key(issuer.signer()).unwrap().build();
        present_and_verify::<_, ::p384::ecdsa::Signature>(&holder, &sd_cwt, &cks, iana::Algorithm::ES384);
    }

    /// Issuance only: no P-521 holder exists, so the SD-CWT is bound to an Ed25519 holder key
    #[test]
    fn p521() {
        use ::p521::elliptic_curve::Generate as _;
        let issuer = P521Issuer::<Value>::new(::p521::ecdsa::SigningKey::generate_from_rng(&mut rand::rng()));
        let cnf = (&ed25519_dalek::SigningKey::generate(&mut rand::rng()).verifying_key()).try_into().unwrap();
        issue_and_verify::<_, _, ::p521::ecdsa::Signature>(&issuer, issuer.signer().verifying_key(), cnf, iana::Algorithm::ES512, SdHashAlg::Sha512);
    }
}
