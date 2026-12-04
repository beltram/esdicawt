super::cose_keys!(
    signer: p521::ecdsa::SigningKey,
    verifier: p521::ecdsa::VerifyingKey,
    signature: p521::ecdsa::Signature,
    alg: ES512
);

super::vendor_issuer!(
    /// Issues SD-CWTs signed with ECDSA over P-521 (`p521`)
    P521Issuer,
    signer: p521::ecdsa::SigningKey,
    default_hasher: sha2::Sha512
);

super::vendor_holder!(
    /// Presents SD-CWTs with SD-KBTs signed with ECDSA over P-521 (`p521`)
    P521Holder,
    signer: p521::ecdsa::SigningKey,
    verifier: p521::ecdsa::VerifyingKey,
    default_hasher: sha2::Sha512
);
