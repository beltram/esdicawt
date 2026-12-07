//! Pure Ed448 with an empty context, as COSE mandates (see [RFC 9053 section 2.2](https://www.rfc-editor.org/rfc/rfc9053.html#section-2.2)).
//!
//! Tokens advertise the polymorphic `EdDSA` algorithm, like the Ed25519 ones and like `cose-key` does for Ed448 keys.
//!
//! [`ed448_goldilocks::SigningKey`] does not implement [`signature::Keypair`]: put the issuer's key in a `CoseKeySet`
//! with `CoseKeySet::builder().with(&issuer.signer().verifying_key())`.

super::cose_keys!(
    signer: ed448_goldilocks::SigningKey,
    verifier: ed448_goldilocks::VerifyingKey,
    signature: ed448_goldilocks::Signature,
    alg: EdDSA
);

// Ed448 targets a ~224-bit security level (RFC 7748), above the 192 bits of SHA-384's collision resistance
super::vendor_issuer!(
    /// Issues SD-CWTs signed with EdDSA over Ed448 (`ed448-goldilocks`)
    Ed448Issuer,
    signer: ed448_goldilocks::SigningKey,
    default_hasher: sha2::Sha512
);

super::vendor_status_list_issuer!(
    /// Issues Status List Tokens signed with EdDSA over Ed448 (`ed448-goldilocks`)
    Ed448StatusListIssuer,
    signer: ed448_goldilocks::SigningKey,
    default_hasher: sha2::Sha512
);

super::vendor_holder!(
    /// Presents SD-CWTs with SD-KBTs signed with EdDSA over Ed448 (`ed448-goldilocks`)
    Ed448Holder,
    signer: ed448_goldilocks::SigningKey,
    verifier: ed448_goldilocks::VerifyingKey,
    verifying_key: ed448_goldilocks::SigningKey::verifying_key
);
