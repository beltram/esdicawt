use crate::spec::reexports::coset;
use coset::{CoseSign1, iana, iana::EnumI64};

/// The `Sig_structure` signed in a COSE_Sign1 (see RFC 9052 section 4.4) built from the raw bytes of its protected header
/// and payload, to avoid having to parse the whole COSE_Sign1
pub fn cose_sign1_tbs(protected: &[u8], payload: &[u8]) -> Result<Vec<u8>, SignatureVerifierError> {
    use serde_bytes::Bytes;

    const CONTEXT: &str = "Signature1";
    let external_aad = Bytes::new(&[]);
    Ok(seabored::serde::to_vec(&(CONTEXT, Bytes::new(protected), external_aad, Bytes::new(payload)))?)
}

pub fn validate_cose_sign1_signature(sign1: &CoseSign1, cks: &cose_key::keyset::CoseKeySet) -> Result<(), SignatureVerifierError> {
    validate_signature(&iana_alg(sign1.protected.header.alg.as_ref())?, &sign1.tbs_data(&[]), &sign1.signature, cks)
}

pub fn iana_alg(alg: Option<&coset::Algorithm>) -> Result<iana::Algorithm, SignatureVerifierError> {
    Ok(match alg.ok_or(SignatureVerifierError::InvalidCwt)? {
        coset::Algorithm::Assigned(i) => iana::Algorithm::from_i64(i.to_i64()).ok_or(SignatureVerifierError::UnsupportedAlgorithm)?,
        _ => return Err(SignatureVerifierError::UnsupportedAlgorithm),
    })
}

/// Verifies the signature with the keys of `cks` which could have produced it, among the ones of the token's 'alg'
#[cfg(any(
    feature = "ed25519",
    feature = "ed448",
    feature = "p256",
    feature = "p384",
    feature = "p521",
    feature = "ml-dsa-44",
    feature = "ml-dsa-65",
    feature = "ml-dsa-87"
))]
#[allow(clippy::ptr_arg)] // `CoseKeySet` verifies `Vec<u8>` signatures
pub fn validate_signature(alg: &iana::Algorithm, tbs: &[u8], signature: &Vec<u8>, cks: &cose_key::keyset::CoseKeySet) -> Result<(), SignatureVerifierError> {
    // some algorithms share a signature length (e.g. Ed25519 & P-256): only the keys of the advertised algorithm may
    // verify the signature, otherwise the 'alg' of the token would not be bound to the key which signed it
    let mut candidates = cks.find_keys(alg).filter(|k| k.signature_len() == Some(signature.len())).peekable();
    // without a key of the advertised algorithm, the issuer is unknown
    if candidates.peek().is_none() {
        return Err(SignatureVerifierError::NoSigner);
    }
    if candidates.any(|k| signature::Verifier::verify(k, tbs, signature).is_ok()) {
        Ok(())
    } else {
        Err(signature::Error::new().into())
    }
}

/// Without an algorithm feature, no signature can be verified
#[cfg(not(any(
    feature = "ed25519",
    feature = "ed448",
    feature = "p256",
    feature = "p384",
    feature = "p521",
    feature = "ml-dsa-44",
    feature = "ml-dsa-65",
    feature = "ml-dsa-87"
)))]
#[allow(clippy::ptr_arg)]
pub fn validate_signature(_alg: &iana::Algorithm, _tbs: &[u8], _signature: &Vec<u8>, _cks: &cose_key::keyset::CoseKeySet) -> Result<(), SignatureVerifierError> {
    Err(SignatureVerifierError::NoSigner)
}

/// Verifies a signature with the key of a [cose_key::confirmation::KeyConfirmation], e.g. the one of a holder in an SD-CWT
#[cfg(any(
    feature = "ed25519",
    feature = "ed448",
    feature = "p256",
    feature = "p384",
    feature = "p521",
    feature = "ml-dsa-44",
    feature = "ml-dsa-65",
    feature = "ml-dsa-87"
))]
#[allow(clippy::ptr_arg)] // `KeyConfirmation` verifies `Vec<u8>` signatures
pub fn validate_key_confirmation_signature(tbs: &[u8], signature: &Vec<u8>, cnf: &cose_key::confirmation::KeyConfirmation) -> Result<(), signature::Error> {
    signature::Verifier::verify(cnf, tbs, signature)
}

/// Without an algorithm feature, no signature can be verified
#[cfg(not(any(
    feature = "ed25519",
    feature = "ed448",
    feature = "p256",
    feature = "p384",
    feature = "p521",
    feature = "ml-dsa-44",
    feature = "ml-dsa-65",
    feature = "ml-dsa-87"
)))]
#[allow(clippy::ptr_arg)]
pub fn validate_key_confirmation_signature(_tbs: &[u8], _signature: &Vec<u8>, _cnf: &cose_key::confirmation::KeyConfirmation) -> Result<(), signature::Error> {
    Err(signature::Error::new())
}

#[derive(Debug, thiserror::Error)]
pub enum SignatureVerifierError {
    #[error("This algorithm is not supported")]
    UnsupportedAlgorithm,
    #[error("Invalid CWT")]
    InvalidCwt,
    #[error("No signer found for this CWT in this CoseKeySet")]
    NoSigner,
    #[error(transparent)]
    CoseKeyError(#[from] cose_key::CoseKeyError),
    #[error("Signature verification error: {0}")]
    SignatureError(#[from] signature::Error),
    #[error(transparent)]
    TryFromSliceError(#[from] std::array::TryFromSliceError),
    #[error(transparent)]
    SerializationError(#[from] seabored::error::SeaboredSerError),
}

#[cfg(test)]
mod tests {
    use super::*;
    use coset::{CborSerializable as _, CoseSign1Builder, HeaderBuilder};

    #[test]
    fn tbs_should_match_coset() {
        for payload_len in [0usize, 23, 24, 256, 0x1_0000] {
            let protected = HeaderBuilder::new().algorithm(iana::Algorithm::EdDSA).key_id(vec![1; 64]).build();
            let sign1 = CoseSign1Builder::new().protected(protected).payload(vec![0xAB; payload_len]).signature(vec![0; 64]).build();
            // parsing keeps the raw bytes of the protected header, like when verifying
            let sign1 = CoseSign1::from_slice(&sign1.to_vec().unwrap()).unwrap();

            let protected = sign1.protected.original_data.as_deref().unwrap();
            let payload = sign1.payload.as_deref().unwrap();
            assert_eq!(cose_sign1_tbs(protected, payload).unwrap(), sign1.tbs_data(&[]), "payload length {payload_len}");
        }
    }

    /// Ed25519 & P-256 signatures are both 64 bytes: a signature is only verified with the keys of the token's 'alg'
    #[test]
    fn alg_should_bind_the_key() {
        use p256::elliptic_curve::Generate as _;
        use signature::Signer as _;

        let tbs = b"to be signed";
        let ed25519 = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let p256 = p256::ecdsa::SigningKey::generate_from_rng(&mut rand::rng());
        let cks = cose_key::keyset::CoseKeySet::builder()
            .with_signing_key(&ed25519)
            .unwrap()
            .with_signing_key(&p256)
            .unwrap()
            .build();
        let ed25519_signature = ed25519.sign(tbs).to_vec();
        let p256_signature = p256::ecdsa::Signature::to_vec(&p256.sign(tbs));

        validate_signature(&iana::Algorithm::EdDSA, tbs, &ed25519_signature, &cks).unwrap();
        validate_signature(&iana::Algorithm::ES256, tbs, &p256_signature, &cks).unwrap();
        assert!(matches!(
            validate_signature(&iana::Algorithm::ES256, tbs, &ed25519_signature, &cks),
            Err(SignatureVerifierError::SignatureError(_))
        ));
        assert!(validate_signature(&iana::Algorithm::EdDSA, tbs, &p256_signature, &cks).is_err());
        // no key of this algorithm
        assert!(matches!(
            validate_signature(&iana::Algorithm::ES384, tbs, &ed25519_signature, &cks),
            Err(SignatureVerifierError::NoSigner)
        ));
    }
}
