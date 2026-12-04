//! Off-the-shelf implementations backed by the RustCrypto crates, each one behind the feature of its algorithm.
//!
//! It provides [`Issuer`](crate::Issuer)s, [`Holder`](crate::Holder)s, and the [`CoseSigner`](crate::CoseSigner) /
//! [`CoseVerifier`](crate::CoseVerifier) implementations of their keys.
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
pub use p521::{P521Holder, P521Issuer, P521VerifyingKey};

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

/// Implements [`CoseSigner`](crate::CoseSigner) and [`CoseVerifier`](crate::CoseVerifier) for a RustCrypto key pair
macro_rules! cose_keys {
    (signer: $signer:ty, verifier: $verifier:ty, signature: $signature:ty, alg: $alg:ident) => {
        impl $crate::CoseSigner for $signer {
            type Signature = $signature;

            fn algorithm(&self) -> $crate::coset::iana::Algorithm {
                $crate::coset::iana::Algorithm::$alg
            }
        }

        impl $crate::CoseVerifier for $verifier {
            type Signature = $signature;
        }
    };
}
use cose_keys;

/// Declares an [`Issuer`](crate::Issuer) (and a `StatusListIssuer` with the "status" feature) for a [`CoseSigner`](crate::CoseSigner).
/// The issuer is generic over:
/// * `P`: the claims of the payload
/// * `H`: the hash function of the Salted Disclosed Claims
/// * `PC`, `UC`: the custom claims of the protected and unprotected headers
macro_rules! vendor_issuer {
    ($(#[$meta:meta])* $name:ident, signer: $signer:ty, default_hasher: $hasher:ty) => {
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
            type StatusListIssuerSignature = <$signer as $crate::CoseSigner>::Signature;
            type StatusListIssuerSigner = $signer;

            fn status_list_token_signer(&self) -> &Self::StatusListIssuerSigner {
                &self.signing_key
            }

            fn status_list_token_cwt_algorithm(&self) -> $crate::coset::iana::Algorithm {
                $crate::CoseSigner::algorithm(&self.signing_key)
            }
        }
    };
}
use vendor_issuer;

/// Declares a [`Holder`](crate::Holder) for a [`CoseSigner`](crate::CoseSigner) whose verifying key converts into `$verifier`.
/// The holder is generic over:
/// * `P`: the claims of the SD-CWT payload
/// * `H`: the hash function of the Salted Disclosed Claims
/// * `KP`: the claims of the SD-KBT payload
/// * `IPC`, `IUC`: the custom claims of the SD-CWT protected and unprotected headers
/// * `KPC`, `KUC`: the custom claims of the SD-KBT protected and unprotected headers
macro_rules! vendor_holder {
    ($(#[$meta:meta])* $name:ident, signer: $signer:ty, verifier: $verifier:ty, default_hasher: $hasher:ty) => {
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
            type Signer = $signer;
            type Verifier = $verifier;

            type IssuerPayloadClaims = P;
            type IssuerProtectedClaims = IPC;
            type IssuerUnprotectedClaims = IUC;
            type KbtPayloadClaims = KP;
            type KbtProtectedClaims = KPC;
            type KbtUnprotectedClaims = KUC;

            fn new(signing_key: Self::Signer) -> Self {
                Self {
                    verifying_key: <$verifier>::from(signature::Keypair::verifying_key(&signing_key)),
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
use vendor_holder;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CoseSigner, CoseVerifier, Holder, HolderParams, Issuer, IssuerParams, KbtIatOrCti, StatusParams,
        coset::{CoseSign1, TaggedCborSerializable as _, iana},
        spec::{COSE_HEADER_SD_ALG, NoClaims},
    };
    use ciborium::Value;
    use cose_key::{confirmation::KeyConfirmation, keyset::CoseKeySet};

    /// Checks the advertised algorithm of a COSE_Sign1 and its signature against `verifying_key`
    fn verify_sign1<V: CoseVerifier>(token: &[u8], verifying_key: &V, alg: iana::Algorithm) -> CoseSign1 {
        let sign1 = CoseSign1::from_tagged_slice(token).unwrap();
        assert_eq!(sign1.protected.header.alg, Some(crate::coset::Algorithm::Assigned(alg)));
        sign1
            .verify_signature(&[], |signature, tbs| {
                verifying_key.verify(tbs, &V::Signature::try_from(signature).map_err(|_| signature::Error::new())?)
            })
            .unwrap();
        sign1
    }

    /// Issues an SD-CWT bound to `holder_cnf`, then checks its advertised algorithms and its signature against `verifying_key`
    fn issue_and_verify<I, V>(issuer: &I, verifying_key: &V, holder_cnf: KeyConfirmation, sd_alg: SdHashAlg) -> Vec<u8>
    where
        I: Issuer<PayloadClaims = Value, ProtectedClaims = NoClaims, UnprotectedClaims = NoClaims>,
        V: CoseVerifier,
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

        let sign1 = verify_sign1(&sd_cwt, verifying_key, issuer.signer().algorithm());
        let advertised_sd_alg = sign1.protected.header.rest.iter().find(|(label, _)| *label == crate::coset::Label::Int(COSE_HEADER_SD_ALG));
        assert_eq!(advertised_sd_alg.map(|(_, v)| v), Some(&Value::Integer((sd_alg as i64).into())));
        sd_cwt
    }

    /// Verifies the SD-CWT as `holder`, presents it, then checks the SD-KBT's algorithm and signature against the holder's key
    fn present_and_verify<H>(holder: &H, sd_cwt: &[u8], cks: &CoseKeySet) -> Vec<u8>
    where
        H: Holder<IssuerPayloadClaims = Value, KbtPayloadClaims = NoClaims, KbtProtectedClaims = NoClaims, KbtUnprotectedClaims = NoClaims>,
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
        verify_sign1(&sd_kbt, holder.verifier(), holder.signer().algorithm());
        sd_kbt
    }

    fn ed25519_issuer() -> (Ed25519Issuer<Value>, CoseKeySet) {
        let issuer = Ed25519Issuer::<Value>::new(ed25519_dalek::SigningKey::generate(&mut rand::rng()));
        let cks = CoseKeySet::builder().with_signing_key(issuer.signer()).unwrap().build();
        (issuer, cks)
    }

    #[test]
    fn ed25519() {
        let (issuer, cks) = ed25519_issuer();
        let holder = Ed25519Holder::<Value>::new(ed25519_dalek::SigningKey::generate(&mut rand::rng()));
        let cnf = holder.verifier().try_into().unwrap();
        assert_eq!(issuer.signer().algorithm(), iana::Algorithm::EdDSA);
        let sd_cwt = issue_and_verify(&issuer, &issuer.signer().verifying_key(), cnf, SdHashAlg::Sha256);
        assert_eq!(holder.signer().algorithm(), iana::Algorithm::EdDSA);
        present_and_verify(&holder, &sd_cwt, &cks);
    }

    #[test]
    fn p256() {
        use ::p256::elliptic_curve::Generate as _;
        let issuer = P256Issuer::<Value>::new(::p256::ecdsa::SigningKey::generate_from_rng(&mut rand::rng()));
        let holder = P256Holder::<Value>::new(::p256::ecdsa::SigningKey::generate_from_rng(&mut rand::rng()));
        let cnf = holder.verifier().try_into().unwrap();
        assert_eq!(issuer.signer().algorithm(), iana::Algorithm::ES256);
        let sd_cwt = issue_and_verify(&issuer, issuer.signer().verifying_key(), cnf, SdHashAlg::Sha256);
        let cks = CoseKeySet::builder().with_signing_key(issuer.signer()).unwrap().build();
        present_and_verify(&holder, &sd_cwt, &cks);
    }

    #[test]
    fn p384() {
        use ::p384::elliptic_curve::Generate as _;
        let issuer = P384Issuer::<Value>::new(::p384::ecdsa::SigningKey::generate_from_rng(&mut rand::rng()));
        let holder = P384Holder::<Value>::new(::p384::ecdsa::SigningKey::generate_from_rng(&mut rand::rng()));
        let cnf = holder.verifier().try_into().unwrap();
        assert_eq!(issuer.signer().algorithm(), iana::Algorithm::ES384);
        let sd_cwt = issue_and_verify(&issuer, issuer.signer().verifying_key(), cnf, SdHashAlg::Sha384);
        let cks = CoseKeySet::builder().with_signing_key(issuer.signer()).unwrap().build();
        present_and_verify(&holder, &sd_cwt, &cks);
    }

    /// A P-521 issuer cannot go in a `CoseKeySet` yet, so the holder flow uses an Ed25519 issuer
    #[test]
    fn p521() {
        use ::p521::elliptic_curve::Generate as _;
        let holder = P521Holder::<Value, sha2::Sha256>::new(::p521::ecdsa::SigningKey::generate_from_rng(&mut rand::rng()));
        let cnf = KeyConfirmation::try_from(holder.verifier()).unwrap();
        assert_eq!(holder.signer().algorithm(), iana::Algorithm::ES512);

        let issuer = P521Issuer::<Value>::new(::p521::ecdsa::SigningKey::generate_from_rng(&mut rand::rng()));
        assert_eq!(issuer.signer().algorithm(), iana::Algorithm::ES512);
        let issuer_vk = P521VerifyingKey::from(*issuer.signer().verifying_key());
        issue_and_verify(&issuer, &issuer_vk, cnf.clone(), SdHashAlg::Sha512);

        let (issuer, cks) = ed25519_issuer();
        let sd_cwt = issue_and_verify(&issuer, &issuer.signer().verifying_key(), cnf, SdHashAlg::Sha256);
        let sd_kbt = present_and_verify(&holder, &sd_cwt, &cks);

        // a relying party verifies the SD-KBT of a P-521 holder
        struct P521Verifier;
        impl crate::Verifier for P521Verifier {
            type Error = VendorError;
            type HolderVerifier = P521VerifyingKey;
            type IssuerProtectedClaims = NoClaims;
            type IssuerUnprotectedClaims = NoClaims;
            type IssuerPayloadClaims = Value;
            type KbtPayloadClaims = NoClaims;
            type KbtProtectedClaims = NoClaims;
            type KbtUnprotectedClaims = NoClaims;
        }
        let params = crate::VerifierParams {
            expected_subject: "https://example.com/alice",
            expected_kbt_audience: &["https://example.com/verifier"],
            ..Default::default()
        };
        let verifier = P521Verifier;
        crate::Verifier::verify_sd_kbt(&verifier, &sd_kbt, &params, Some(holder.verifier()), &cks).unwrap();

        // and rejects it when expecting another holder
        let other = P521VerifyingKey::from(*::p521::ecdsa::SigningKey::generate_from_rng(&mut rand::rng()).verifying_key());
        assert!(crate::Verifier::verify_sd_kbt(&verifier, &sd_kbt, &params, Some(&other), &cks).is_err());
    }

    #[test]
    fn p521_key_confirmation() {
        use ::p521::elliptic_curve::Generate as _;
        let vk = P521VerifyingKey::from(*::p521::ecdsa::SigningKey::generate_from_rng(&mut rand::rng()).verifying_key());
        let cnf = KeyConfirmation::try_from(&vk).unwrap();
        assert_eq!(P521VerifyingKey::try_from(&cnf).unwrap(), vk);

        let other = KeyConfirmation::try_from(&ed25519_dalek::SigningKey::generate(&mut rand::rng()).verifying_key()).unwrap();
        assert!(P521VerifyingKey::try_from(&other).is_err());
        let p256 = KeyConfirmation::try_from(&::p256::ecdsa::SigningKey::generate_from_rng(&mut rand::rng())).unwrap();
        assert!(P521VerifyingKey::try_from(&p256).is_err());
    }
}
