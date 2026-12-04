//! Off-the-shelf [`Issuer`] implementations backed by the RustCrypto crates, each one behind the feature of its algorithm.
//!
//! The crate is crypto agnostic: implementing [`Issuer`] yourself remains the way to plug any other signer.

#[cfg(feature = "ed25519")]
mod ed25519;
#[cfg(feature = "p256")]
mod p256;
#[cfg(feature = "p384")]
mod p384;
mod p521;

#[cfg(feature = "ed25519")]
pub use ed25519::Ed25519Issuer;
#[cfg(feature = "p256")]
pub use p256::P256Issuer;
#[cfg(feature = "p384")]
pub use p384::P384Issuer;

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
