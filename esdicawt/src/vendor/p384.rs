super::cose_keys!(
    signer: p384::ecdsa::SigningKey,
    verifier: p384::ecdsa::VerifyingKey,
    signature: p384::ecdsa::Signature,
    alg: ES384
);

super::vendor_issuer!(
    /// Issues SD-CWTs signed with ECDSA over P-384 (`p384`)
    P384Issuer,
    signer: p384::ecdsa::SigningKey,
    default_hasher: sha2::Sha384
);

super::vendor_status_list_issuer!(
    /// Issues Status List Tokens signed with ECDSA over P-384 (`p384`)
    P384StatusListIssuer,
    signer: p384::ecdsa::SigningKey,
    default_hasher: sha2::Sha384
);

super::vendor_holder!(
    /// Presents SD-CWTs with SD-KBTs signed with ECDSA over P-384 (`p384`)
    P384Holder,
    signer: p384::ecdsa::SigningKey,
    verifier: p384::ecdsa::VerifyingKey
);
