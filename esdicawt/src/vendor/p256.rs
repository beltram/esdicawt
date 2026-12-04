super::vendor_issuer!(
    /// Issues SD-CWTs signed with ECDSA over P-256 (`p256`)
    P256Issuer,
    signer: p256::ecdsa::SigningKey,
    signature: p256::ecdsa::Signature,
    alg: ES256,
    default_hasher: sha2::Sha256
);
