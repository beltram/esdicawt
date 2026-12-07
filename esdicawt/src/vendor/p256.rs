super::cose_keys!(
    signer: p256::ecdsa::SigningKey,
    verifier: p256::ecdsa::VerifyingKey,
    signature: p256::ecdsa::Signature,
    alg: ES256
);

super::vendor_issuer!(
    /// Issues SD-CWTs signed with ECDSA over P-256 (`p256`)
    P256Issuer,
    signer: p256::ecdsa::SigningKey,
    default_hasher: sha2::Sha256
);

super::vendor_status_list_issuer!(
    /// Issues Status List Tokens signed with ECDSA over P-256 (`p256`)
    P256StatusListIssuer,
    signer: p256::ecdsa::SigningKey,
    default_hasher: sha2::Sha256
);

super::vendor_holder!(
    /// Presents SD-CWTs with SD-KBTs signed with ECDSA over P-256 (`p256`)
    P256Holder,
    signer: p256::ecdsa::SigningKey,
    verifier: p256::ecdsa::VerifyingKey
);
