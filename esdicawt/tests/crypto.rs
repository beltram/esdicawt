use esdicawt::{
    Verifier,
    spec::{CustomClaims, NoClaims, Select},
};

pub mod ed25519 {
    use super::*;
    pub use esdicawt::vendor::{Ed25519Holder, Ed25519Issuer};

    pub struct Ed25519Verifier<T: Select, U: CustomClaims = NoClaims> {
        pub _marker: core::marker::PhantomData<(T, U)>,
    }

    #[allow(clippy::new_without_default)]
    impl<T: Select, U: CustomClaims> Ed25519Verifier<T, U> {
        pub fn new() -> Self {
            Self { _marker: Default::default() }
        }
    }

    impl<T: Select, U: CustomClaims> Verifier for Ed25519Verifier<T, U> {
        type Error = std::convert::Infallible;
        type HolderSignature = ed25519_dalek::Signature;
        type HolderVerifier = ed25519_dalek::VerifyingKey;
        type IssuerProtectedClaims = NoClaims;
        type IssuerUnprotectedClaims = NoClaims;
        type IssuerPayloadClaims = T;
        type KbtPayloadClaims = U;
        type KbtProtectedClaims = NoClaims;
        type KbtUnprotectedClaims = NoClaims;
    }
}
