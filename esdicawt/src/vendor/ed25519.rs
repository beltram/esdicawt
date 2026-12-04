super::vendor_issuer!(
    /// Issues SD-CWTs signed with EdDSA over Ed25519 (`ed25519-dalek`)
    Ed25519Issuer,
    signer: ed25519_dalek::SigningKey,
    signature: ed25519_dalek::Signature,
    alg: EdDSA,
    default_hasher: sha2::Sha256
);
