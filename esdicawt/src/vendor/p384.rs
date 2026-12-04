super::vendor_issuer!(
    /// Issues SD-CWTs signed with ECDSA over P-384 (`p384`)
    P384Issuer,
    signer: p384::ecdsa::SigningKey,
    signature: p384::ecdsa::Signature,
    alg: ES384,
    default_hasher: sha2::Sha384
);

super::vendor_holder!(
    /// Presents SD-CWTs with SD-KBTs signed with ECDSA over P-384 (`p384`)
    P384Holder,
    signer: p384::ecdsa::SigningKey,
    signature: p384::ecdsa::Signature,
    verifier: p384::ecdsa::VerifyingKey,
    alg: ES384,
    default_hasher: sha2::Sha384
);
