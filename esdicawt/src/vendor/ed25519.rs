super::vendor_issuer!(
    /// Issues SD-CWTs signed with EdDSA over Ed25519 (`ed25519-dalek`)
    Ed25519Issuer,
    signer: ed25519_dalek::SigningKey,
    signature: ed25519_dalek::Signature,
    alg: EdDSA,
    default_hasher: sha2::Sha256
);

super::vendor_holder!(
    /// Presents SD-CWTs with SD-KBTs signed with EdDSA over Ed25519 (`ed25519-dalek`)
    Ed25519Holder,
    signer: ed25519_dalek::SigningKey,
    signature: ed25519_dalek::Signature,
    verifier: ed25519_dalek::VerifyingKey,
    alg: EdDSA,
    default_hasher: sha2::Sha256
);
