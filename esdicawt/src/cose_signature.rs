//! Binds a key type to the COSE signature it produces or checks.
//!
//! [`signature::Signer`] and [`signature::Verifier`] are generic over the signature type, so a single key can implement
//! them for several encodings (e.g. an ECDSA key signs both fixed-size `r‖s` and DER signatures). COSE requires one
//! precise encoding (see [RFC 9053 section 2.1](https://www.rfc-editor.org/rfc/rfc9053.html#section-2.1) for ECDSA):
//! these traits pick it once per key type, along with the algorithm advertised in the tokens.
//!
//! Implementations for the RustCrypto keys of the supported algorithms are in [`crate::vendor`].

use crate::spec::reexports::coset;

/// A signing key producing signatures in their COSE encoding
pub trait CoseSigner: signature::Signer<<Self as CoseSigner>::Signature> {
    /// The signature, in the encoding COSE mandates for [`CoseSigner::algorithm`]
    type Signature: signature::SignatureEncoding;

    /// The algorithm advertised in the 'alg' header of the tokens signed with this key
    fn algorithm(&self) -> coset::iana::Algorithm;
}

/// A verifying key checking signatures in their COSE encoding
pub trait CoseVerifier: signature::Verifier<<Self as CoseVerifier>::Signature> {
    /// The signature, in the encoding COSE mandates for the algorithm of this key
    type Signature: signature::SignatureEncoding;
}
