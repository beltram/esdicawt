super::vendor_issuer!(
    /// Issues SD-CWTs signed with ECDSA over P-521 (`p521`)
    ///
    /// Only issuance is supported: `cose-key` cannot represent P-521 keys yet, so neither a `CoseKeySet` of this issuer
    /// nor the verification of its signatures are available
    P521Issuer,
    signer: p521::ecdsa::SigningKey,
    signature: p521::ecdsa::Signature,
    alg: ES512,
    default_hasher: sha2::Sha512
);
