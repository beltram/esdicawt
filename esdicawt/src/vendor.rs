//! Off-the-shelf implementations backed by the RustCrypto crates, each one behind the feature of its algorithm.
//!
//! It provides [`Issuer`](crate::Issuer)s, [`Holder`](crate::Holder)s, a [`Verifier`](crate::Verifier), `StatusListIssuer`s
//! (feature "status"), and the [`CoseSigner`](crate::CoseSigner) / [`CoseVerifier`](crate::CoseVerifier) implementations of their keys.
//!
//! The crate is crypto agnostic: implementing those traits yourself remains the way to plug any other signer.

#[cfg(feature = "ed25519")]
mod ed25519;
#[cfg(feature = "ed448")]
mod ed448;
#[cfg(any(feature = "ml-dsa-44", feature = "ml-dsa-65", feature = "ml-dsa-87"))]
mod ml_dsa;
#[cfg(feature = "p256")]
mod p256;
#[cfg(feature = "p384")]
mod p384;
#[cfg(feature = "p521")]
mod p521;

#[cfg(all(feature = "ed448", feature = "status"))]
pub use ed448::Ed448StatusListIssuer;
#[cfg(feature = "ed448")]
pub use ed448::{Ed448Holder, Ed448Issuer};
#[cfg(all(feature = "ed25519", feature = "status"))]
pub use ed25519::Ed25519StatusListIssuer;
#[cfg(feature = "ed25519")]
pub use ed25519::{Ed25519Holder, Ed25519Issuer};
#[cfg(all(feature = "ml-dsa-44", feature = "status"))]
pub use ml_dsa::MlDsa44StatusListIssuer;
#[cfg(all(feature = "ml-dsa-65", feature = "status"))]
pub use ml_dsa::MlDsa65StatusListIssuer;
#[cfg(all(feature = "ml-dsa-87", feature = "status"))]
pub use ml_dsa::MlDsa87StatusListIssuer;
#[cfg(any(feature = "ml-dsa-44", feature = "ml-dsa-65", feature = "ml-dsa-87"))]
pub use ml_dsa::MlDsaVerifyingKey;
#[cfg(feature = "ml-dsa-44")]
pub use ml_dsa::{MlDsa44Holder, MlDsa44Issuer};
#[cfg(feature = "ml-dsa-65")]
pub use ml_dsa::{MlDsa65Holder, MlDsa65Issuer};
#[cfg(feature = "ml-dsa-87")]
pub use ml_dsa::{MlDsa87Holder, MlDsa87Issuer};
#[cfg(all(feature = "p256", feature = "status"))]
pub use p256::P256StatusListIssuer;
#[cfg(feature = "p256")]
pub use p256::{P256Holder, P256Issuer};
#[cfg(all(feature = "p384", feature = "status"))]
pub use p384::P384StatusListIssuer;
#[cfg(feature = "p384")]
pub use p384::{P384Holder, P384Issuer};
#[cfg(all(feature = "p521", feature = "status"))]
pub use p521::P521StatusListIssuer;
#[cfg(feature = "p521")]
pub use p521::{P521Holder, P521Issuer};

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

/// Declares a `StatusListIssuer` (feature "status") for a [`CoseSigner`](crate::CoseSigner), whose
/// Status List Tokens are signed with the 'alg' of the signer
macro_rules! vendor_status_list_issuer {
    ($(#[$meta:meta])* $name:ident, signer: $signer:ty, default_hasher: $hasher:ty) => {
        #[cfg(feature = "status")]
        $(#[$meta])*
        pub struct $name {
            signing_key: $signer,
        }

        #[cfg(feature = "status")]
        impl $name {
            pub fn new(signing_key: $signer) -> Self {
                Self { signing_key }
            }

            pub fn signer(&self) -> &$signer {
                &self.signing_key
            }

            /// Decodes the signing key from a PKCS#8 PEM
            #[cfg(feature = "pem")]
            pub fn try_from_pem(pem: &str) -> Result<Self, $crate::vendor::VendorError> {
                use pkcs8::DecodePrivateKey as _;
                Ok(Self::new(<$signer>::from_pkcs8_pem(pem)?))
            }
        }

        #[cfg(feature = "status")]
        impl From<$signer> for $name {
            fn from(signing_key: $signer) -> Self {
                Self::new(signing_key)
            }
        }

        #[cfg(feature = "status")]
        impl status_list::issuer::StatusListIssuer for $name {
            type StatusListIssuerError = $crate::vendor::VendorError;
            type StatusListIssuerHasher = $hasher;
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
use vendor_status_list_issuer;

/// The claim types of a [`SdKbtVerifier`], which holds no value of them
type VerifierClaims<P, KP, IPC, IUC, KPC, KUC> = core::marker::PhantomData<fn() -> (P, KP, IPC, IUC, KPC, KUC)>;

/// A [`Verifier`](crate::Verifier) of SD-KBTs, whatever the algorithms of the issuer and of the holder.
///
/// The SD-CWT is verified with the issuer keys of a `CoseKeySet` and the SD-KBT with the `cnf` key of the SD-CWT.
/// It is generic over:
/// * `P`: the claims of the SD-CWT payload
/// * `KP`: the claims of the SD-KBT payload
/// * `IPC`, `IUC`: the custom claims of the SD-CWT protected and unprotected headers
/// * `KPC`, `KUC`: the custom claims of the SD-KBT protected and unprotected headers
pub struct SdKbtVerifier<P, KP = crate::spec::NoClaims, IPC = crate::spec::NoClaims, IUC = crate::spec::NoClaims, KPC = crate::spec::NoClaims, KUC = crate::spec::NoClaims>(
    VerifierClaims<P, KP, IPC, IUC, KPC, KUC>,
)
where
    P: crate::spec::Select,
    KP: crate::spec::CustomClaims,
    IPC: crate::spec::CustomClaims,
    IUC: crate::spec::CustomClaims,
    KPC: crate::spec::CustomClaims,
    KUC: crate::spec::CustomClaims;

impl<P, KP, IPC, IUC, KPC, KUC> SdKbtVerifier<P, KP, IPC, IUC, KPC, KUC>
where
    P: crate::spec::Select,
    KP: crate::spec::CustomClaims,
    IPC: crate::spec::CustomClaims,
    IUC: crate::spec::CustomClaims,
    KPC: crate::spec::CustomClaims,
    KUC: crate::spec::CustomClaims,
{
    pub const fn new() -> Self {
        Self(core::marker::PhantomData)
    }
}

impl<P, KP, IPC, IUC, KPC, KUC> Default for SdKbtVerifier<P, KP, IPC, IUC, KPC, KUC>
where
    P: crate::spec::Select,
    KP: crate::spec::CustomClaims,
    IPC: crate::spec::CustomClaims,
    IUC: crate::spec::CustomClaims,
    KPC: crate::spec::CustomClaims,
    KUC: crate::spec::CustomClaims,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<P, KP, IPC, IUC, KPC, KUC> Clone for SdKbtVerifier<P, KP, IPC, IUC, KPC, KUC>
where
    P: crate::spec::Select,
    KP: crate::spec::CustomClaims,
    IPC: crate::spec::CustomClaims,
    IUC: crate::spec::CustomClaims,
    KPC: crate::spec::CustomClaims,
    KUC: crate::spec::CustomClaims,
{
    fn clone(&self) -> Self {
        *self
    }
}

impl<P, KP, IPC, IUC, KPC, KUC> Copy for SdKbtVerifier<P, KP, IPC, IUC, KPC, KUC>
where
    P: crate::spec::Select,
    KP: crate::spec::CustomClaims,
    IPC: crate::spec::CustomClaims,
    IUC: crate::spec::CustomClaims,
    KPC: crate::spec::CustomClaims,
    KUC: crate::spec::CustomClaims,
{
}

impl<P, KP, IPC, IUC, KPC, KUC> core::fmt::Debug for SdKbtVerifier<P, KP, IPC, IUC, KPC, KUC>
where
    P: crate::spec::Select,
    KP: crate::spec::CustomClaims,
    IPC: crate::spec::CustomClaims,
    IUC: crate::spec::CustomClaims,
    KPC: crate::spec::CustomClaims,
    KUC: crate::spec::CustomClaims,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SdKbtVerifier")
    }
}

impl<P, KP, IPC, IUC, KPC, KUC> crate::Verifier for SdKbtVerifier<P, KP, IPC, IUC, KPC, KUC>
where
    P: crate::spec::Select,
    KP: crate::spec::CustomClaims,
    IPC: crate::spec::CustomClaims,
    IUC: crate::spec::CustomClaims,
    KPC: crate::spec::CustomClaims,
    KUC: crate::spec::CustomClaims,
{
    type Error = VendorError;
    type IssuerProtectedClaims = IPC;
    type IssuerUnprotectedClaims = IUC;
    type IssuerPayloadClaims = P;
    type KbtPayloadClaims = KP;
    type KbtProtectedClaims = KPC;
    type KbtUnprotectedClaims = KUC;
}

/// Declares a [`Holder`](crate::Holder) for a [`CoseSigner`](crate::CoseSigner) whose verifying key converts into `$verifier`,
/// or is derived by `verifying_key` for signers which do not implement [`signature::Keypair`].
/// The holder is generic over:
/// * `P`: the claims of the SD-CWT payload
/// * `H`: the hash function of the Salted Disclosed Claims
/// * `KP`: the claims of the SD-KBT payload
/// * `IPC`, `IUC`: the custom claims of the SD-CWT protected and unprotected headers
/// * `KPC`, `KUC`: the custom claims of the SD-KBT protected and unprotected headers
macro_rules! vendor_holder {
    ($(#[$meta:meta])* $name:ident, signer: $signer:ty, verifier: $verifier:ty) => {
        $crate::vendor::vendor_holder!(
            $(#[$meta])* $name,
            signer: $signer,
            verifier: $verifier,
            verifying_key: |signing_key: &$signer| <$verifier>::from(signature::Keypair::verifying_key(signing_key))
        );
    };
    ($(#[$meta:meta])* $name:ident, signer: $signer:ty, verifier: $verifier:ty, verifying_key: $verifying_key:expr) => {
        $(#[$meta])*
        pub struct $name<
            P,
            KP = $crate::spec::NoClaims,
            IPC = $crate::spec::NoClaims,
            IUC = $crate::spec::NoClaims,
            KPC = $crate::spec::NoClaims,
            KUC = $crate::spec::NoClaims,
        > where
            P: $crate::spec::Select,
            KP: $crate::spec::CustomClaims,
            IPC: $crate::spec::CustomClaims,
            IUC: $crate::spec::CustomClaims,
            KPC: $crate::spec::CustomClaims,
            KUC: $crate::spec::CustomClaims,
        {
            signing_key: $signer,
            verifying_key: $verifier,
            _marker: core::marker::PhantomData<fn() -> (P, KP, IPC, IUC, KPC, KUC)>,
        }

        impl<P, KP, IPC, IUC, KPC, KUC> $crate::Holder for $name<P, KP, IPC, IUC, KPC, KUC>
        where
            P: $crate::spec::Select,
            KP: $crate::spec::CustomClaims,
            IPC: $crate::spec::CustomClaims,
            IUC: $crate::spec::CustomClaims,
            KPC: $crate::spec::CustomClaims,
            KUC: $crate::spec::CustomClaims,
        {
            type Error = $crate::vendor::VendorError;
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
                    verifying_key: ($verifying_key)(&signing_key),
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

    /// The whole flow, both roles using the same algorithm: issuance, presentation, then verification by a relying party
    /// which also rejects the SD-KBT when it expects another holder
    fn roundtrip<I, H>(issuer: &I, issuer_vk: &impl CoseVerifier, cks: &CoseKeySet, holder: &H, other_holder: &H, alg: iana::Algorithm, sd_alg: SdHashAlg)
    where
        I: Issuer<PayloadClaims = Value, ProtectedClaims = NoClaims, UnprotectedClaims = NoClaims>,
        H: Holder<IssuerPayloadClaims = Value, KbtPayloadClaims = NoClaims, KbtProtectedClaims = NoClaims, KbtUnprotectedClaims = NoClaims>,
        for<'a> &'a H::Verifier: TryInto<KeyConfirmation, Error: core::fmt::Debug>,
    {
        assert_eq!(issuer.signer().algorithm(), alg);
        assert_eq!(holder.signer().algorithm(), alg);

        let cnf: KeyConfirmation = holder.verifier().try_into().unwrap();
        assert!(H::Verifier::try_from(&cnf).unwrap() == *holder.verifier());
        let other_cnf: KeyConfirmation = other_holder.verifier().try_into().unwrap();
        let sd_cwt = issue_and_verify(issuer, issuer_vk, cnf.clone(), sd_alg);
        let sd_kbt = present_and_verify(holder, &sd_cwt, cks);

        let verifier = SdKbtVerifier::<Value>::new();
        let params = crate::VerifierParams {
            expected_subject: "https://example.com/alice",
            expected_kbt_audience: &["https://example.com/verifier"],
            ..Default::default()
        };
        crate::Verifier::verify_sd_kbt(&verifier, &sd_kbt, &params, Some(&cnf), cks).unwrap();
        assert!(crate::Verifier::verify_sd_kbt(&verifier, &sd_kbt, &params, Some(&other_cnf), cks).is_err());

        // the issuer's signature is checked against the CoseKeySet: another issuer's key fails it
        let (_, other_cks) = ed25519_issuer();
        assert!(crate::Verifier::verify_sd_kbt(&verifier, &sd_kbt, &params, None, &other_cks).is_err());
    }

    /// Issues a Status List Token, then checks its algorithm and its signature against the issuer's key and `CoseKeySet`
    #[cfg(feature = "status")]
    fn status_list_roundtrip<S: status_list::issuer::StatusListIssuer>(issuer: &S, issuer_vk: &impl CoseVerifier, cks: &CoseKeySet, alg: iana::Algorithm) {
        use status_list::{OauthStatus, StatusList, issuer::StatusListIssuerParams};

        assert_eq!(issuer.status_list_token_cwt_algorithm(), alg);
        let mut status_list = StatusList::<OauthStatus>::with_capacity(16, None);
        status_list.set(3, OauthStatus::Invalid);
        let params = StatusListIssuerParams {
            uri: "https://example.com/statuslists/1".parse().unwrap(),
            artificial_time: None,
            expiry: None,
            ttl: None,
            key_id: None,
        };
        let token = issuer.issue_raw_status_list_token(&status_list, params.clone()).unwrap();
        let sign1 = verify_sign1(&token, issuer_vk, alg);
        crate::signature_verifier::validate_cose_sign1_signature(&sign1, cks).unwrap();

        let token = issuer.issue_status_list_token(&status_list, params).unwrap();
        assert_eq!(token.status_list.get(3), Some(OauthStatus::Invalid));
        assert_eq!(token.status_list.get(2), Some(OauthStatus::Valid));
    }

    fn ed25519_issuer() -> (Ed25519Issuer<Value>, CoseKeySet) {
        let issuer = Ed25519Issuer::<Value>::new(ed25519_dalek::SigningKey::generate(&mut rand::rng()));
        let cks = CoseKeySet::builder().with_signing_key(issuer.signer()).unwrap().build();
        (issuer, cks)
    }

    #[test]
    fn ed25519() {
        let (issuer, cks) = ed25519_issuer();
        let holder = || Ed25519Holder::<Value>::new(ed25519_dalek::SigningKey::generate(&mut rand::rng()));
        let issuer_vk = issuer.signer().verifying_key();
        roundtrip(&issuer, &issuer_vk, &cks, &holder(), &holder(), iana::Algorithm::EdDSA, SdHashAlg::Sha256);
        #[cfg(feature = "status")]
        status_list_roundtrip(&Ed25519StatusListIssuer::new(issuer.signer().clone()), &issuer_vk, &cks, iana::Algorithm::EdDSA);
    }

    #[test]
    fn ed448() {
        use ed448_goldilocks::elliptic_curve::Generate as _;
        let issuer = Ed448Issuer::<Value>::new(ed448_goldilocks::SigningKey::generate_from_rng(&mut rand::rng()));
        let issuer_vk = issuer.signer().verifying_key();
        // the key of an Ed448 issuer is not a `Keypair`, it goes in the CoseKeySet as a verifying key
        let cks = CoseKeySet::builder().with(&issuer_vk).unwrap().build();
        let holder = || Ed448Holder::<Value>::new(ed448_goldilocks::SigningKey::generate_from_rng(&mut rand::rng()));
        roundtrip(&issuer, &issuer_vk, &cks, &holder(), &holder(), iana::Algorithm::EdDSA, SdHashAlg::Sha512);
        #[cfg(feature = "status")]
        status_list_roundtrip(&Ed448StatusListIssuer::new(issuer.signer().clone()), &issuer_vk, &cks, iana::Algorithm::EdDSA);
    }

    #[test]
    fn p256() {
        use ::p256::elliptic_curve::Generate as _;
        let issuer = P256Issuer::<Value>::new(::p256::ecdsa::SigningKey::generate_from_rng(&mut rand::rng()));
        let cks = CoseKeySet::builder().with_signing_key(issuer.signer()).unwrap().build();
        let holder = || P256Holder::<Value>::new(::p256::ecdsa::SigningKey::generate_from_rng(&mut rand::rng()));
        roundtrip(
            &issuer,
            issuer.signer().verifying_key(),
            &cks,
            &holder(),
            &holder(),
            iana::Algorithm::ES256,
            SdHashAlg::Sha256,
        );
        #[cfg(feature = "status")]
        status_list_roundtrip(
            &P256StatusListIssuer::new(issuer.signer().clone()),
            issuer.signer().verifying_key(),
            &cks,
            iana::Algorithm::ES256,
        );
    }

    #[test]
    fn p384() {
        use ::p384::elliptic_curve::Generate as _;
        let issuer = P384Issuer::<Value>::new(::p384::ecdsa::SigningKey::generate_from_rng(&mut rand::rng()));
        let cks = CoseKeySet::builder().with_signing_key(issuer.signer()).unwrap().build();
        let holder = || P384Holder::<Value>::new(::p384::ecdsa::SigningKey::generate_from_rng(&mut rand::rng()));
        roundtrip(
            &issuer,
            issuer.signer().verifying_key(),
            &cks,
            &holder(),
            &holder(),
            iana::Algorithm::ES384,
            SdHashAlg::Sha384,
        );
        #[cfg(feature = "status")]
        status_list_roundtrip(
            &P384StatusListIssuer::new(issuer.signer().clone()),
            issuer.signer().verifying_key(),
            &cks,
            iana::Algorithm::ES384,
        );
    }

    #[test]
    fn p521() {
        use ::p521::elliptic_curve::Generate as _;
        let issuer = P521Issuer::<Value>::new(::p521::ecdsa::SigningKey::generate_from_rng(&mut rand::rng()));
        let cks = CoseKeySet::builder().with_signing_key(issuer.signer()).unwrap().build();
        let holder = || P521Holder::<Value>::new(::p521::ecdsa::SigningKey::generate_from_rng(&mut rand::rng()));
        roundtrip(
            &issuer,
            issuer.signer().verifying_key(),
            &cks,
            &holder(),
            &holder(),
            iana::Algorithm::ES512,
            SdHashAlg::Sha512,
        );
        #[cfg(feature = "status")]
        status_list_roundtrip(
            &P521StatusListIssuer::new(issuer.signer().clone()),
            issuer.signer().verifying_key(),
            &cks,
            iana::Algorithm::ES512,
        );
    }

    macro_rules! ml_dsa_test {
        ($name:ident, $params:ident, $issuer:ident, $status_list_issuer:ident, $holder:ident, $alg:ident, $sd_alg:ident) => {
            #[test]
            fn $name() {
                use ::ml_dsa::{Generate as _, Keypair as _};
                let issuer = $issuer::<Value>::new(::ml_dsa::SigningKey::generate_from_rng(&mut rand::rng()));
                let cks = CoseKeySet::builder().with_signing_key(issuer.signer()).unwrap().build();
                let issuer_vk = MlDsaVerifyingKey::from(issuer.signer().verifying_key());
                let holder = || $holder::<Value>::new(::ml_dsa::SigningKey::generate_from_rng(&mut rand::rng()));
                roundtrip(&issuer, &issuer_vk, &cks, &holder(), &holder(), iana::Algorithm::$alg, SdHashAlg::$sd_alg);
                #[cfg(feature = "status")]
                status_list_roundtrip(&$status_list_issuer::new(issuer.signer().clone()), &issuer_vk, &cks, iana::Algorithm::$alg);

                // a holder key of another parameter set is rejected
                let ed25519 = KeyConfirmation::try_from(&ed25519_dalek::SigningKey::generate(&mut rand::rng()).verifying_key()).unwrap();
                assert!(MlDsaVerifyingKey::<::ml_dsa::$params>::try_from(&ed25519).is_err());
            }
        };
    }

    ml_dsa_test!(ml_dsa_44, MlDsa44, MlDsa44Issuer, MlDsa44StatusListIssuer, MlDsa44Holder, ML_DSA_44, Sha256);
    ml_dsa_test!(ml_dsa_65, MlDsa65, MlDsa65Issuer, MlDsa65StatusListIssuer, MlDsa65Holder, ML_DSA_65, Sha384);
    ml_dsa_test!(ml_dsa_87, MlDsa87, MlDsa87Issuer, MlDsa87StatusListIssuer, MlDsa87Holder, ML_DSA_87, Sha512);

    #[test]
    fn ml_dsa_key_confirmation_should_not_mix_parameter_sets() {
        use ::ml_dsa::{Generate as _, Keypair as _};
        let vk = MlDsaVerifyingKey::from(::ml_dsa::SigningKey::<::ml_dsa::MlDsa44>::generate_from_rng(&mut rand::rng()).verifying_key());
        let cnf = KeyConfirmation::try_from(&vk).unwrap();
        assert!(MlDsaVerifyingKey::<::ml_dsa::MlDsa65>::try_from(&cnf).is_err());
        assert!(MlDsaVerifyingKey::<::ml_dsa::MlDsa87>::try_from(&cnf).is_err());
    }
}
