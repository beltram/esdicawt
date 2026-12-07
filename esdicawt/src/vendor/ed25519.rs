super::cose_keys!(
    signer: ed25519_dalek::SigningKey,
    verifier: ed25519_dalek::VerifyingKey,
    signature: ed25519_dalek::Signature,
    alg: EdDSA
);

super::vendor_issuer!(
    /// Issues SD-CWTs signed with EdDSA over Ed25519 (`ed25519-dalek`)
    Ed25519Issuer,
    signer: ed25519_dalek::SigningKey,
    default_hasher: sha2::Sha256
);

super::vendor_status_list_issuer!(
    /// Issues Status List Tokens signed with EdDSA over Ed25519 (`ed25519-dalek`)
    Ed25519StatusListIssuer,
    signer: ed25519_dalek::SigningKey,
    default_hasher: sha2::Sha256
);

super::vendor_holder!(
    /// Presents SD-CWTs with SD-KBTs signed with EdDSA over Ed25519 (`ed25519-dalek`)
    Ed25519Holder,
    signer: ed25519_dalek::SigningKey,
    verifier: ed25519_dalek::VerifyingKey
);
