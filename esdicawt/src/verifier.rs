pub mod error;
pub mod params;
pub mod walk;

use crate::{
    CwtStdLabel, ShallowVerifierParams, VerifierParams, elapsed_since_epoch,
    signature_verifier::cose_sign1_tbs,
    spec::{
        CWT_CLAIM_KEY_CONFIRMATION, CustomClaims, CwtAny, SdHashAlg, Select, blinded_claims::SaltedArray, issuance::SdInnerPayload, key_binding::KbtCwt, reexports::coset,
        verified::KbtCwtVerified,
    },
    time::{TimeClaims, verify_time_claims, verify_time_consistency},
    verifier::error::SdCwtVerifierError,
};
use ciborium::{Value, value::Integer};
use cose_key::confirmation::KeyConfirmation;
use std::rc::Rc;

pub trait Verifier {
    type Error: core::error::Error + Send + Sync;

    type IssuerProtectedClaims: CustomClaims;
    type IssuerUnprotectedClaims: CustomClaims;
    type IssuerPayloadClaims: Select;
    type KbtPayloadClaims: CustomClaims;
    type KbtProtectedClaims: CustomClaims;
    type KbtUnprotectedClaims: CustomClaims;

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
    fn digest(&self, sd_hash_alg: SdHashAlg) -> Result<Rc<dyn digest::DynDigest>, SdCwtVerifierError<Self::Error>> {
        crate::default_digest(sd_hash_alg).ok_or(SdCwtVerifierError::HasherNotFound(sd_hash_alg))
    }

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
    fn digest(&self, sd_hash_alg: SdHashAlg) -> Result<Rc<dyn digest::DynDigest>, SdCwtVerifierError<Self::Error>>;

    /// Only verify the signatures and the time claims without trying to rebuild the whole ClaimSet which
    /// is expensive by requiring a lot of hashes
    #[allow(clippy::type_complexity)]
    fn shallow_verify_sd_kbt(
        &self,
        raw_sd_kbt: &[u8],
        params: &ShallowVerifierParams,
        // not mandatory in case the verifier does not have access to it
        holder_key_confirmation: Option<&KeyConfirmation>,
        cks: &cose_key::keyset::CoseKeySet,
    ) -> Result<
        KbtCwt<Self::IssuerPayloadClaims, Self::KbtPayloadClaims, Self::IssuerProtectedClaims, Self::IssuerUnprotectedClaims, Self::KbtProtectedClaims, Self::KbtUnprotectedClaims>,
        SdCwtVerifierError<Self::Error>,
    > {
        __shallow_batch_verify_sd_kbt(&[(raw_sd_kbt, params, holder_key_confirmation)], cks)
            .pop()
            .unwrap_or(Err(SdCwtVerifierError::ImplementationError(
                "'__shallow_batch_verify_sd_kbt' should always return as much elements as given",
            )))
            .map(|(kbt, _)| kbt)
    }

    #[allow(clippy::type_complexity)]
    fn verify_sd_kbt(
        &self,
        raw_sd_kbt: &[u8],
        params: &VerifierParams,
        // not mandatory in case the verifier does not have access to it
        holder_key_confirmation: Option<&KeyConfirmation>,
        cks: &cose_key::keyset::CoseKeySet,
    ) -> Result<
        KbtCwtVerified<
            Self::IssuerPayloadClaims,
            Self::KbtPayloadClaims,
            Self::IssuerProtectedClaims,
            Self::IssuerUnprotectedClaims,
            Self::KbtProtectedClaims,
            Self::KbtUnprotectedClaims,
        >,
        SdCwtVerifierError<Self::Error>,
    > {
        __verify_sd_kbt_batch(&[(raw_sd_kbt, params, holder_key_confirmation)], cks, |sd_hash_alg: SdHashAlg| self.digest(sd_hash_alg))
            .pop()
            .unwrap_or(Err(SdCwtVerifierError::ImplementationError(
                "'__verify_sd_kbt_batch' should always return as much elements as given",
            )))
    }

    /// Like [self.verify_sd_kbt] but batches operations
    #[allow(clippy::type_complexity)]
    fn verify_sd_kbt_batch(
        &self,
        raw_sd_kbts: &[(&[u8], &VerifierParams, Option<&KeyConfirmation>)],
        cks: &cose_key::keyset::CoseKeySet,
    ) -> Vec<
        Result<
            KbtCwtVerified<
                Self::IssuerPayloadClaims,
                Self::KbtPayloadClaims,
                Self::IssuerProtectedClaims,
                Self::IssuerUnprotectedClaims,
                Self::KbtProtectedClaims,
                Self::KbtUnprotectedClaims,
            >,
            SdCwtVerifierError<Self::Error>,
        >,
    > {
        __verify_sd_kbt_batch(raw_sd_kbts, cks, |sd_hash_alg: SdHashAlg| self.digest(sd_hash_alg))
    }
}

/// Signatures of all the SD-KBTs are verified at once, then the claims of each one of them
#[allow(clippy::type_complexity)]
fn __verify_sd_kbt_batch<
    Error: core::error::Error + Send + Sync,
    IssuerProtectedClaims: CustomClaims,
    IssuerUnprotectedClaims: CustomClaims,
    IssuerPayloadClaims: Select,
    KbtPayloadClaims: CustomClaims,
    KbtProtectedClaims: CustomClaims,
    KbtUnprotectedClaims: CustomClaims,
>(
    raw_sd_kbts: &[(&[u8], &VerifierParams, Option<&KeyConfirmation>)],
    cks: &cose_key::keyset::CoseKeySet,
    digest: impl Fn(SdHashAlg) -> Result<Rc<dyn digest::DynDigest>, SdCwtVerifierError<Error>>,
) -> Vec<
    Result<
        KbtCwtVerified<IssuerPayloadClaims, KbtPayloadClaims, IssuerProtectedClaims, IssuerUnprotectedClaims, KbtProtectedClaims, KbtUnprotectedClaims>,
        SdCwtVerifierError<Error>,
    >,
> {
    let shallow_params = raw_sd_kbts.iter().map(|(_, params, _)| params.shallow()).collect::<Vec<_>>();
    let shallow_batch = raw_sd_kbts
        .iter()
        .zip(&shallow_params)
        .map(|(&(raw_sd_kbt, _, holder_key_confirmation), shallow_params)| (raw_sd_kbt, shallow_params, holder_key_confirmation))
        .collect::<Vec<_>>();

    __shallow_batch_verify_sd_kbt(&shallow_batch, cks)
        .into_iter()
        .zip(raw_sd_kbts)
        .map(|(shallow, (_, params, _))| {
            let (kbt, generic_sd_cwt_payload) = shallow?;
            __verify_sd_kbt_claims(kbt, generic_sd_cwt_payload, params, &digest)
        })
        .collect()
}

#[allow(clippy::type_complexity)]
fn __verify_sd_kbt_claims<
    Error: core::error::Error + Send + Sync,
    IssuerProtectedClaims: CustomClaims,
    IssuerUnprotectedClaims: CustomClaims,
    IssuerPayloadClaims: Select,
    KbtPayloadClaims: CustomClaims,
    KbtProtectedClaims: CustomClaims,
    KbtUnprotectedClaims: CustomClaims,
>(
    kbt: KbtCwt<IssuerPayloadClaims, KbtPayloadClaims, IssuerProtectedClaims, IssuerUnprotectedClaims, KbtProtectedClaims, KbtUnprotectedClaims>,
    mut generic_sd_cwt_payload: Value,
    params: &VerifierParams,
    digest: &impl Fn(SdHashAlg) -> Result<Rc<dyn digest::DynDigest>, SdCwtVerifierError<Error>>,
) -> Result<
    KbtCwtVerified<IssuerPayloadClaims, KbtPayloadClaims, IssuerProtectedClaims, IssuerUnprotectedClaims, KbtProtectedClaims, KbtUnprotectedClaims>,
    SdCwtVerifierError<Error>,
> {
    let generic_sd_cwt_payload_map = generic_sd_cwt_payload.as_map().ok_or(SdCwtVerifierError::InvalidSdCwt)?;

    let kbt_protected = kbt.protected.to_value()?;

    let (mut iss, mut aud) = (None, None);

    for (k, value) in generic_sd_cwt_payload_map {
        match (k.as_integer(), value) {
            (Some(i), Value::Text(v)) if i == CwtStdLabel::Issuer => {
                iss.replace(v);
            }
            (Some(i), Value::Text(v)) if i == CwtStdLabel::Audience => {
                aud.replace(v);
            }
            _ => {}
        }
    }

    let kbt_payload = kbt.payload.try_into_value()?;

    // verify SD-KBT audience
    let expected = params.expected_kbt_audience;
    if !expected.is_empty() {
        let actual = &kbt_payload.audience;
        if !expected.iter().any(|e| actual == e) {
            return Err(SdCwtVerifierError::KbtAudienceMismatch {
                actual: actual.to_owned(),
                expected: expected.iter().map(|s| s.to_string()).collect(),
            });
        }
    }

    // verify SD-KBT cnonce
    if let Some(expected) = params.expected_cnonce {
        let actual = kbt_payload.cnonce.as_ref().map(|bb| bb.to_vec()).unwrap_or_default();
        if actual != expected {
            return Err(SdCwtVerifierError::CnonceMismatch {
                actual,
                expected: expected.to_owned(),
            });
        }
    }

    // verify SD-CWT issuer
    if let Some(expected) = params.expected_issuer {
        let actual = iss.ok_or(SdCwtVerifierError::MalformedSdCwt("Missing issuer"))?;
        if actual != expected {
            return Err(SdCwtVerifierError::IssuerMismatch {
                actual: actual.to_owned(),
                expected: expected.to_owned(),
            });
        }
    }

    // verify SD-CWT audience
    if let Some(expected) = params.expected_audience {
        if let Some(actual) = aud {
            if actual != expected {
                return Err(SdCwtVerifierError::AudienceMismatch {
                    actual: actual.to_owned(),
                    expected: expected.to_owned(),
                });
            }
        } else {
            return Err(SdCwtVerifierError::AudienceMismatch {
                actual: Default::default(),
                expected: expected.to_owned(),
            });
        }
    }

    let sd_alg = kbt_protected.kcwt.protected.to_value()?.sd_alg();

    // an absent 'sd_claims' is equivalent to no disclosure: undisclosed redacted claims still have to be removed
    let no_disclosures = SaltedArray::default();
    let disclosures = kbt_protected.kcwt.disclosures().unwrap_or(&no_disclosures);

    // now verifying the disclosures
    {
        // compute the hash of all disclosures
        let hasher = digest(sd_alg)?;
        let mut disclosures = disclosures.digested_detached_hasher(&hasher)?;
        #[cfg(feature = "backward")]
        let disclosures_size = disclosures.len();

        walk::walk_payload(hasher, &mut generic_sd_cwt_payload, &mut disclosures)?;

        // disclosures not found in the SD-CWT payload => invalid
        let orphan_disclosures = disclosures;
        #[cfg(feature = "backward")]
        if disclosures_size != orphan_disclosures.len() * 2 {
            dbg!(&orphan_disclosures.len());
            return Err(SdCwtVerifierError::OrphanDisclosure);
        }

        #[cfg(not(feature = "backward"))]
        if !orphan_disclosures.is_empty() {
            return Err(SdCwtVerifierError::OrphanDisclosure);
        }
    }

    // puncture the 'cnf' claim before deserialization
    if let Some(map) = generic_sd_cwt_payload.as_map_mut() {
        map.retain(|(k, _)| !matches!(k, Value::Integer(i) if *i == Integer::from(CWT_CLAIM_KEY_CONFIRMATION)));
    }

    // TODO: this might fail if `Self::IssuerPayloadClaims` does not support unknown claims (serde flatten etc..)
    let sd_cwt_payload = SdInnerPayload::<IssuerPayloadClaims>::from_owned_cbor_value(generic_sd_cwt_payload)?;

    // verify SD-CWT subject, once the disclosures are applied since it can be redacted
    if sd_cwt_payload.subject.as_deref() != Some(params.expected_subject) {
        return Err(SdCwtVerifierError::SubMismatch {
            actual: sd_cwt_payload.subject.unwrap_or_default(),
            expected: params.expected_subject.to_owned(),
        });
    }
    let claimset = sd_cwt_payload.extra;

    let protected = kbt.protected.try_into_value()?.try_into()?;
    let unprotected = kbt.unprotected;

    Ok(KbtCwtVerified {
        protected,
        unprotected,
        payload: kbt_payload,
        claimset,
    })
}

/// Whether the 'cnf' of an SD-CWT confirms the `expected` holder key.
///
/// The optional parameters of a COSE_Key (e.g. 'kid', 'alg' or 'key_ops') do not change the key it holds, so the keys
/// are compared through their COSE Key Thumbprint ([RFC 9679](https://www.rfc-editor.org/rfc/rfc9679)), which only
/// covers the required ones. It also makes a holder expected by its thumbprint match the full key in the SD-CWT.
fn is_same_holder(cnf: &KeyConfirmation, expected: &KeyConfirmation) -> Result<bool, cose_key::confirmation::CoseKeyConfirmationError> {
    fn thumbprint(cnf: &KeyConfirmation) -> Result<Option<KeyConfirmation>, cose_key::confirmation::CoseKeyConfirmationError> {
        Ok(match cnf {
            KeyConfirmation::CoseKey(key) => Some(KeyConfirmation::new_thumbprint(key.clone())?),
            KeyConfirmation::Thumbprint(_) => Some(cnf.clone()),
            _ => None,
        })
    }
    Ok(match (thumbprint(cnf)?, thumbprint(expected)?) {
        // constant time comparison
        (Some(cnf), Some(expected)) => cnf == expected,
        // e.g. 'kid' or encrypted key
        _ => cnf == expected,
    })
}

#[allow(clippy::type_complexity)]
fn __shallow_batch_verify_sd_kbt<
    Error: core::error::Error + Send + Sync,
    IssuerProtectedClaims: CustomClaims,
    IssuerUnprotectedClaims: CustomClaims,
    IssuerPayloadClaims: Select,
    KbtPayloadClaims: CustomClaims,
    KbtProtectedClaims: CustomClaims,
    KbtUnprotectedClaims: CustomClaims,
>(
    raw_sd_kbts: &[(&[u8], &ShallowVerifierParams, Option<&KeyConfirmation>)],
    cks: &cose_key::keyset::CoseKeySet,
) -> Vec<
    Result<
        (
            KbtCwt<IssuerPayloadClaims, KbtPayloadClaims, IssuerProtectedClaims, IssuerUnprotectedClaims, KbtProtectedClaims, KbtUnprotectedClaims>,
            Value,
        ),
        SdCwtVerifierError<Error>,
    >,
> {
    const ED25519_DALEK_SIGNATURE_LENGTH: usize = 64;

    let mut results = Vec::with_capacity(raw_sd_kbts.len());

    #[cfg(feature = "ed25519")]
    let ed25519_tbs_cell = core::iter::repeat_with(core::cell::OnceCell::new).take(raw_sd_kbts.len()).collect::<Vec<_>>();

    #[cfg(feature = "ed25519")]
    let (mut ed25519_tbs, mut ed25519_signatures, mut ed25519_verifiers) = (
        Vec::<&[u8]>::with_capacity(raw_sd_kbts.len() * 2),
        Vec::with_capacity(raw_sd_kbts.len() * 2),
        Vec::with_capacity(raw_sd_kbts.len() * 2),
    ); // we have SD-CWT and SD-KBT signatures to verify per KBT

    // index of the SD-KBT in the results along with the position of its signatures in the batch
    #[cfg(feature = "ed25519")]
    let mut ed25519_batch_ranges = Vec::<(usize, core::ops::Range<usize>)>::with_capacity(raw_sd_kbts.len());

    // the Ed25519 issuer keys, decompressed once for the whole batch
    #[cfg(feature = "ed25519")]
    let mut ed25519_issuer_verifiers = None::<Vec<ed25519_dalek::VerifyingKey>>;

    #[cfg(feature = "ed25519")]
    let ed25519_tbs_cells = ed25519_tbs_cell.iter();
    #[cfg(not(feature = "ed25519"))]
    let ed25519_tbs_cells = core::iter::empty::<core::cell::OnceCell<(Vec<u8>, Vec<u8>)>>();

    #[cfg_attr(not(feature = "ed25519"), allow(unused_variables))]
    for (&(raw_sd_kbt, params, holder_key_confirmation), ed25519_tbs_cell) in raw_sd_kbts.iter().zip(ed25519_tbs_cells) {
        #[cfg(feature = "ed25519")]
        let batch_start = ed25519_tbs.len();

        #[allow(unused_mut)]
        let mut verify = || -> Result<
            (
                KbtCwt<IssuerPayloadClaims, KbtPayloadClaims, IssuerProtectedClaims, IssuerUnprotectedClaims, KbtProtectedClaims, KbtUnprotectedClaims>,
                Value,
            ),
            SdCwtVerifierError<Error>,
        > {
            let kbt =
                KbtCwt::<IssuerPayloadClaims, KbtPayloadClaims, IssuerProtectedClaims, IssuerUnprotectedClaims, KbtProtectedClaims, KbtUnprotectedClaims>::from_cbor_bytes(
                    raw_sd_kbt,
                )?;

            let sd_cwt = &kbt.protected.to_value()?.kcwt;

            let generic_sd_cwt_payload = sd_cwt.payload.upcast_value()?;
            let generic_sd_cwt_payload_map = generic_sd_cwt_payload.as_map().ok_or(SdCwtVerifierError::InvalidSdCwt)?;

            let mut key_confirmation = None;
            let (mut iat, mut exp, mut nbf) = (None, None, None);

            for (k, value) in generic_sd_cwt_payload_map {
                match (k.as_integer(), value) {
                    (Some(i), v) if i == CwtStdLabel::KeyConfirmation => {
                        key_confirmation.replace(v);
                    }
                    (Some(i), Value::Integer(v)) if i == CwtStdLabel::IssuedAt => {
                        iat.replace(i128::from(*v) as i64);
                    }
                    (Some(i), Value::Integer(v)) if i == CwtStdLabel::ExpiresAt => {
                        exp.replace(i128::from(*v) as i64);
                    }
                    (Some(i), Value::Integer(v)) if i == CwtStdLabel::NotBefore => {
                        nbf.replace(i128::from(*v) as i64);
                    }
                    _ => {}
                }
            }

            // verify time claims of the SD-CWT
            let validation_time = params.artificial_time.map_or_else(|| elapsed_since_epoch().as_secs(), |t| t as u64);
            let sd_cwt_time = TimeClaims::new(iat, exp, nbf, params.sd_cwt_time_verification);
            verify_time_claims(validation_time, params.sd_cwt_leeway, sd_cwt_time)?;

            let key_confirmation = &key_confirmation
                .ok_or(SdCwtVerifierError::<Error>::MalformedSdCwt("Missing KeyConfirmation"))?
                .deserialized::<KeyConfirmation>()?;

            // what has been signed is built from the raw bytes, no need to re-encode the SD-CWT nor to parse COSE_Sign1s
            let kbt_tbs = cose_sign1_tbs(kbt.protected.to_bytes()?, kbt.payload.to_bytes()?)?;
            let sd_cwt_tbs = cose_sign1_tbs(sd_cwt.protected.to_bytes()?, sd_cwt.payload.to_bytes()?)?;
            let sd_cwt_alg = &*sd_cwt.protected.to_value()?.alg;

            // verify confirmation key advertised in the KBT matches the expected one if supplied
            if let Some(expected) = holder_key_confirmation
                && !is_same_holder(key_confirmation, expected)?
            {
                return Err(SdCwtVerifierError::UnexpectedKeyConfirmation);
            }

            // the 'alg' of the SD-KBT has to be the one of the key which signed it
            let kbt_alg = crate::signature_verifier::iana_alg(Some(&*kbt.protected.to_value()?.alg))?;
            if key_confirmation.alg().is_some_and(|alg| alg != kbt_alg) {
                return Err(SdCwtVerifierError::KeyConfirmationAlgorithmMismatch);
            }

            // First the Verifier must validate the SD-KBT as described in Section 7.2 of [RFC8392].
            if cfg!(feature = "ed25519")
                && let KeyConfirmation::CoseKey(key) = key_confirmation
                && key.alg() == Some(coset::iana::Algorithm::EdDSA)
                && key.crv() == Some(coset::iana::EllipticCurve::Ed25519)
                && *sd_cwt_alg == coset::Algorithm::Assigned(coset::iana::Algorithm::EdDSA)
                // only way to differentiate ed25519 from ed448 since we do not have crv
                && sd_cwt.signature.len() == ED25519_DALEK_SIGNATURE_LENGTH
            {
                #[cfg(feature = "ed25519")]
                {
                    // just for the feature scoped imports
                    let kbt_signature = ed25519_dalek::Signature::from_slice(&kbt.signature)?;
                    let sd_cwt_signature = ed25519_dalek::Signature::from_slice(&sd_cwt.signature)?;

                    // decompressing a point is expensive, so the holder key is decompressed only once
                    let holder_verifier_key = ed25519_dalek::VerifyingKey::try_from(key_confirmation)?;

                    // decompressing a point is expensive, so the issuer keys are decompressed once for all the SD-CWTs
                    if ed25519_issuer_verifiers.is_none() {
                        let verifiers = cks
                            .find_keys(&coset::iana::Algorithm::EdDSA)
                            .filter(|key| key.crv() == Some(coset::iana::EllipticCurve::Ed25519))
                            .map(ed25519_dalek::VerifyingKey::try_from)
                            .collect::<Result<Vec<_>, _>>()
                            .map_err(crate::signature_verifier::SignatureVerifierError::from)?;
                        ed25519_issuer_verifiers = Some(verifiers);
                    }
                    let issuer_verifiers = ed25519_issuer_verifiers.as_deref().unwrap_or_default();

                    // with several issuers, the one which signed this SD-CWT is unknown: its signature is verified on its
                    // own against each of them and only the SD-KBT's one goes to the batch
                    let sd_cwt_verifier = match issuer_verifiers {
                        // without a key the signatures would never make it to the batch, hence never be verified
                        [] => return Err(crate::signature_verifier::SignatureVerifierError::NoSigner.into()),
                        [verifier] => Some(*verifier),
                        verifiers => {
                            use ed25519_dalek::Verifier as _;
                            if !verifiers.iter().any(|v| v.verify(&sd_cwt_tbs, &sd_cwt_signature).is_ok()) {
                                return Err(SdCwtVerifierError::SignatureError(signature::Error::new()));
                            }
                            None
                        }
                    };

                    let (kbt_tbs, sd_cwt_tbs) = ed25519_tbs_cell.get_or_init(|| (kbt_tbs, sd_cwt_tbs));
                    ed25519_tbs.push(kbt_tbs);
                    ed25519_signatures.push(kbt_signature);
                    ed25519_verifiers.push(holder_verifier_key);
                    if let Some(sd_cwt_verifier) = sd_cwt_verifier {
                        ed25519_tbs.push(sd_cwt_tbs);
                        ed25519_signatures.push(sd_cwt_signature);
                        ed25519_verifiers.push(sd_cwt_verifier);
                    }
                }
            } else {
                crate::signature_verifier::validate_key_confirmation_signature(&kbt_tbs, &kbt.signature, key_confirmation)?;
                // After validation, the SD-CWT MUST be extracted from the kcwt header, and validated as described in Section 7.2 of [RFC8392].
                // verify signature if a verifying key supplied
                let sd_cwt_alg = crate::signature_verifier::iana_alg(Some(sd_cwt_alg))?;
                crate::signature_verifier::validate_signature(&sd_cwt_alg, &sd_cwt_tbs, &sd_cwt.signature, cks)?;
            }

            let kbt_payload = kbt.payload.to_value()?;

            // verify time claims of the SD-KBT
            let kbt_time = TimeClaims::new(
                kbt_payload.iat_or_cti.iat(),
                kbt_payload.expiration,
                kbt_payload.not_before,
                params.sd_kbt_time_verification,
            );
            verify_time_claims(validation_time, params.sd_kbt_leeway, kbt_time)?;
            // a disabled verification of a claim also disables its consistency checks
            verify_time_consistency(sd_cwt_time, params.sd_cwt_leeway, kbt_time, params.sd_kbt_leeway)?;

            Ok((kbt, generic_sd_cwt_payload))
        };

        let result = verify();

        // only keep in the batch the signatures of the SD-KBTs which passed all the other verifications
        #[cfg(feature = "ed25519")]
        if result.is_ok() {
            if ed25519_tbs.len() > batch_start {
                ed25519_batch_ranges.push((results.len(), batch_start..ed25519_tbs.len()));
            }
        } else {
            ed25519_tbs.truncate(batch_start);
            ed25519_signatures.truncate(batch_start);
            ed25519_verifiers.truncate(batch_start);
        }

        results.push(result);
    }

    #[cfg(feature = "ed25519")]
    if !ed25519_tbs.is_empty() && ed25519_dalek::verify_batch(&ed25519_tbs, &ed25519_signatures, &ed25519_verifiers).is_err() {
        // the batch does not tell which signature is invalid so each SD-KBT is verified on its own
        for (i, range) in ed25519_batch_ranges {
            let (Some(tbs), Some(signatures), Some(verifiers), Some(result)) = (
                ed25519_tbs.get(range.clone()),
                ed25519_signatures.get(range.clone()),
                ed25519_verifiers.get(range),
                results.get_mut(i),
            ) else {
                continue;
            };
            if let Err(e) = ed25519_dalek::verify_batch(tbs, signatures, verifiers) {
                *result = Err(SdCwtVerifierError::SignatureError(e));
            }
        }
    }

    results
}

#[cfg(feature = "status")]
#[allow(dead_code)]
pub trait VerifierWithStatus: Verifier {
    type Status: status_list::Status;

    #[allow(clippy::type_complexity, async_fn_in_trait)]
    async fn verify_sd_kbt_with_status(
        &self,
        raw_sd_kbt: &[u8],
        params: VerifierParams<'_>,
        status_list_params: crate::verifier::params::StatusListVerifierParams,
        // not mandatory in case the verifier does not have access to it
        holder_key_confirmation: Option<&KeyConfirmation>,
        cks: &cose_key::keyset::CoseKeySet,
        // in case the issuer of the StatusList is different from the SD-CWT issuer
        status_list_cks: &cose_key::keyset::CoseKeySet,
    ) -> Result<
        KbtCwtVerified<
            Self::IssuerPayloadClaims,
            Self::KbtPayloadClaims,
            Self::IssuerProtectedClaims,
            Self::IssuerUnprotectedClaims,
            Self::KbtProtectedClaims,
            Self::KbtUnprotectedClaims,
        >,
        SdCwtVerifierError<Self::Error>,
    > {
        use crate::verifier::error::SdCwtStatusVerifierError;

        let kbt = self.verify_sd_kbt(raw_sd_kbt, &params, holder_key_confirmation, cks)?;

        // Read the StatusClaim from the SD-CWT to know where to fetch the Status from
        // Note: no StatusList for the SD-KBT as it is self-issued by a Holder
        let status_list = &kbt.protected.issuer_sd_cwt.payload.status.status_list;
        let (idx, status_url) = (status_list.idx, &status_list.uri);

        // we then ask the Verifier to resolve the Status, so either:
        // - get it from a local in-memory cache
        // - get it from a database in case it was already set by another thread
        // - last, fetch it from Status issuer in case it's nowhere to be found
        if let Some(status_token) = self.get_status_token(status_url.as_str(), status_list_cks).await? {
            // draft-ietf-oauth-status-list-21 §5.2 and §8.3: the subject claim (sub or 2) of the
            // Status List Token MUST be equal to the uri claim in the status_list object of the
            // Referenced Token. Note: this compares the uri *as it appears in the Referenced Token*,
            // before any rewriting an implementation may do to actually fetch the token.
            if status_token.sub != *status_url {
                return Err(SdCwtStatusVerifierError::SubjectUriMismatch {
                    sub: status_token.sub.clone(),
                    uri: status_url.clone(),
                }
                .into());
            }

            // verify time claims of the StatusListToken
            let validation_time = status_list_params.artificial_time.map_or_else(|| elapsed_since_epoch().as_secs(), |t| t as u64);
            let status_token_time = TimeClaims::new(Some(status_token.iat), status_token.exp, None, status_list_params.time_verification);
            verify_time_claims(validation_time, status_list_params.leeway, status_token_time)?;

            // now let's verify the status of the SD-KBT in the StatusList
            if idx > status_token.status_list.max_index() {
                return Err(SdCwtStatusVerifierError::IndexOutOfBounds(status_url.clone()).into());
            }

            let Some(status_is_valid) = self.get_status_validity(&status_token, idx, status_url.as_str(), validation_time) else {
                return Err(SdCwtStatusVerifierError::StatusIndexNotFound(idx, status_url.clone()).into());
            };

            if !status_is_valid {
                return Err(SdCwtStatusVerifierError::StatusInvalid(status_url.clone()).into());
            }
        } else if status_list_params.ignore_status_list_not_found {
            // do nothing, just continue
        } else {
            return Err(SdCwtStatusVerifierError::StatusNotFound(status_url.clone()).into());
        };

        Ok(kbt)
    }

    /// Let's a consumer cache individual non-revoked statuses
    // the last 2 args are there to compute a cache key.
    // it returns a future in case the status is behind an async cache
    fn get_status_validity(
        &self,
        status_token: &VerifiedStatusListToken<Self::Status>,
        bit_index: status_list::BitIndex,
        _status_url: &str,
        _validation_time: u64,
    ) -> Option<bool> {
        use status_list::Status as _;
        status_token.status_list.lst().get(bit_index).map(|s| s.is_valid())
    }

    #[allow(clippy::type_complexity)]
    fn get_status_token(
        &self,
        status_url: &str,
        status_list_cks: &cose_key::keyset::CoseKeySet,
    ) -> impl Future<Output = Result<Option<std::sync::Arc<VerifiedStatusListToken<Self::Status>>>, SdCwtVerifierError<Self::Error>>> + Send;

    fn verify_status_token(
        &self,
        raw_status_token: &[u8],
        status_list_cks: &cose_key::keyset::CoseKeySet,
    ) -> Result<VerifiedStatusListToken<Self::Status>, SdCwtVerifierError<Self::Error>> {
        use coset::{CoseSign1, TaggedCborSerializable as _};

        let status_token = status_list::issuer::StatusListToken::from_cbor_bytes(raw_status_token)?;
        let status_token_sign1 = CoseSign1::from_tagged_slice(raw_status_token)?;

        // We validate the signature of the StatusListToken
        crate::signature_verifier::validate_cose_sign1_signature(&status_token_sign1, status_list_cks)
            .map_err(crate::verifier::error::SdCwtStatusVerifierError::InvalidStatusTokenSignature)?;
        Ok(VerifiedStatusListToken(status_token))
    }
}

#[cfg(feature = "status")]
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct VerifiedStatusListToken<S: status_list::Status>(status_list::issuer::StatusListToken<S>);

#[cfg(feature = "status")]
impl<S: status_list::Status> std::ops::Deref for VerifiedStatusListToken<S> {
    type Target = status_list::issuer::StatusListToken<S>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::claims::{CustomTokenClaims, Stuff};
    use crate::{
        CwtTimeError, HolderParams, Issuer, IssuerParams, Presentation, SdCwtVerifierError, StatusParams, TimeArg, Verifier, VerifierParams, elapsed_since_epoch,
        holder::Holder,
        spec::{CustomClaims, CwtAny, NoClaims, Select, decoy, sd, verified::KbtCwtVerified},
        vendor::{Ed25519Holder, Ed25519Issuer},
        verifier::{VerifierWithStatus, error::SdCwtStatusVerifierError, test_utils::HybridVerifier},
    };
    use ciborium::{Value, cbor};
    use cose_key::{confirmation::KeyConfirmation, keyset::CoseKeySet};
    use status_list::{OauthStatus, StatusList, issuer::StatusListIssuerParams};
    use std::convert::Infallible;

    wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

    #[test]
    #[wasm_bindgen_test::wasm_bindgen_test]
    fn should_verify_valid_sd_cwt() {
        let payload = CustomTokenClaims {
            name: Some("Alice Smith".into()),
            stuffs: vec![Stuff { foo: "bar".into() }],
        };
        let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let issuer_params = default_issuer_params(Some(payload), &holder_signing_key);
        let verified = verify(issuer_params, default_holder_params::<NoClaims>(), &holder_signing_key).unwrap();

        let claimset = verified.claimset.clone().unwrap();
        assert_eq!(claimset.name.as_deref(), Some("Alice Smith"));
        assert_eq!(claimset.stuffs, vec![Stuff { foo: "bar".into() }]);
        assert_eq!(verified.sd_cwt().payload.subject.as_deref(), Some(SUBJECT));

        // should work without disclosures
        let issuer_params = default_issuer_params(None::<Value>, &holder_signing_key);
        verify(issuer_params, default_holder_params::<NoClaims>(), &holder_signing_key).unwrap();
    }

    #[test]
    #[wasm_bindgen_test::wasm_bindgen_test]
    fn should_verify_signature() {
        let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let issuer_params = default_issuer_params(None::<Value>, &holder_signing_key);
        let (cks, sd_kbt, ..) = generate_sd_kbt(issuer_params.clone(), default_holder_params::<NoClaims>(), &holder_signing_key);
        let verifier = HybridVerifier::<Value, NoClaims>::default();

        // verifying Holder signature
        let holder_verifying_key_bis = ed25519_dalek::SigningKey::generate(&mut rand::rng()).verifying_key();
        std::assert_matches!(
            verifier.verify_sd_kbt(&sd_kbt, &verifier_params(), Some(&cnf(&holder_verifying_key_bis)), &cks),
            Err(SdCwtVerifierError::UnexpectedKeyConfirmation)
        );

        // the optional parameters of the expected COSE_Key do not matter, only the key does
        let KeyConfirmation::CoseKey(holder_cose_key) = cnf(&holder_signing_key.verifying_key()) else {
            unreachable!()
        };
        let mut holder_cose_key = Value::serialized(&holder_cose_key).unwrap();
        let holder_cose_key_map = holder_cose_key.as_map_mut().unwrap();
        holder_cose_key_map.retain(|(k, _)| k != &Value::from(3)); // no 'alg'
        holder_cose_key_map.push((Value::from(2), Value::Bytes(b"holder".to_vec()))); // a 'kid'
        let expected = KeyConfirmation::CoseKey(holder_cose_key.deserialized().unwrap());
        verifier.verify_sd_kbt(&sd_kbt, &verifier_params(), Some(&expected), &cks).unwrap();

        // the holder can also be expected by its COSE Key Thumbprint
        let expected = KeyConfirmation::new_thumbprint(holder_signing_key.verifying_key()).unwrap();
        verifier.verify_sd_kbt(&sd_kbt, &verifier_params(), Some(&expected), &cks).unwrap();
        let unexpected = KeyConfirmation::new_thumbprint(holder_verifying_key_bis).unwrap();
        std::assert_matches!(
            verifier.verify_sd_kbt(&sd_kbt, &verifier_params(), Some(&unexpected), &cks),
            Err(SdCwtVerifierError::UnexpectedKeyConfirmation)
        );

        // verifying Issuer signature
        let issuer_verifying_key_bis = ed25519_dalek::SigningKey::generate(&mut rand::rng()).verifying_key();
        std::assert_matches!(
            verifier.verify_sd_kbt(
                &sd_kbt,
                &Default::default(),
                Some(&cnf(&holder_signing_key.verifying_key())),
                &CoseKeySet::builder().with(&issuer_verifying_key_bis).unwrap().build()
            ),
            Err(SdCwtVerifierError::SignatureError(_))
        );
    }

    #[test]
    #[wasm_bindgen_test::wasm_bindgen_test]
    fn should_verify_batch() {
        let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let holder_verifying_key = holder_signing_key.verifying_key();
        let issuer_params = default_issuer_params(None::<Value>, &holder_signing_key);
        let (cks, sd_kbt, issuer_signing_key) = generate_sd_kbt(issuer_params.clone(), default_holder_params::<NoClaims>(), &holder_signing_key);
        // signed by another issuer, not in the keyset
        let (_, other_sd_kbt, ..) = generate_sd_kbt(issuer_params, default_holder_params::<NoClaims>(), &holder_signing_key);
        let verifier = HybridVerifier::<Value, NoClaims>::default();
        let params = verifier_params();

        let results = verifier.verify_sd_kbt_batch(&[(&sd_kbt, &params, None), (&sd_kbt, &params, Some(&cnf(&holder_verifying_key)))], &cks);
        std::assert_matches!(results.as_slice(), [Ok(_), Ok(_)]);

        // an invalid signature is attributed to the right SD-KBT
        let results = verifier.verify_sd_kbt_batch(&[(&sd_kbt, &params, None), (&other_sd_kbt, &params, None), (&sd_kbt, &params, None)], &cks);
        std::assert_matches!(results.as_slice(), [Ok(_), Err(SdCwtVerifierError::SignatureError(_)), Ok(_)]);

        // a SD-KBT failing before signature verification does not taint the others
        let holder_verifying_key_bis = ed25519_dalek::SigningKey::generate(&mut rand::rng()).verifying_key();
        let results = verifier.verify_sd_kbt_batch(&[(&sd_kbt, &params, Some(&cnf(&holder_verifying_key_bis))), (&sd_kbt, &params, None)], &cks);
        std::assert_matches!(results.as_slice(), [Err(SdCwtVerifierError::UnexpectedKeyConfirmation), Ok(_)]);

        assert!(verifier.verify_sd_kbt_batch(&[], &cks).is_empty());

        // SD-CWTs of different Ed25519 issuers are each verified with their own issuer's key
        let issuer_params = default_issuer_params(None::<Value>, &holder_signing_key);
        let (_, other_issuer_sd_kbt, other_issuer_signing_key) = generate_sd_kbt(issuer_params, default_holder_params::<NoClaims>(), &holder_signing_key);
        let issuers_cks = CoseKeySet::builder()
            .with_signing_key(&issuer_signing_key)
            .unwrap()
            .with_signing_key(&other_issuer_signing_key)
            .unwrap()
            .build();
        let results = verifier.verify_sd_kbt_batch(
            &[(&sd_kbt, &params, None), (&other_issuer_sd_kbt, &params, None), (&other_sd_kbt, &params, None)],
            &issuers_cks,
        );
        std::assert_matches!(results.as_slice(), [Ok(_), Ok(_), Err(SdCwtVerifierError::SignatureError(_))]);
        // in whichever order the keys are
        let issuers_cks = CoseKeySet::builder()
            .with_signing_key(&other_issuer_signing_key)
            .unwrap()
            .with_signing_key(&issuer_signing_key)
            .unwrap()
            .build();
        verifier.verify_sd_kbt(&sd_kbt, &params, None, &issuers_cks).unwrap();
        verifier.verify_sd_kbt(&other_issuer_sd_kbt, &params, None, &issuers_cks).unwrap();
    }

    #[test]
    #[wasm_bindgen_test::wasm_bindgen_test]
    fn should_fail_without_issuer_key() {
        use crate::signature_verifier::SignatureVerifierError;

        let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let issuer_params = default_issuer_params(None::<Value>, &holder_signing_key);
        let (_, sd_kbt, ..) = generate_sd_kbt(issuer_params, default_holder_params::<NoClaims>(), &holder_signing_key);
        let verifier = HybridVerifier::<Value, NoClaims>::default();

        let issuer_signing_key = <p256::ecdsa::SigningKey as p256::elliptic_curve::Generate>::generate_from_rng(&mut rand::rng());
        let cks = CoseKeySet::builder().with_signing_key(&issuer_signing_key).unwrap().build();
        std::assert_matches!(
            verifier.verify_sd_kbt(&sd_kbt, &verifier_params(), None, &cks),
            Err(SdCwtVerifierError::IssuerSignatureValidationError(SignatureVerifierError::NoSigner))
        );
        std::assert_matches!(
            verifier.shallow_verify_sd_kbt(&sd_kbt, &Default::default(), None, &cks),
            Err(SdCwtVerifierError::IssuerSignatureValidationError(SignatureVerifierError::NoSigner))
        );
    }

    #[test]
    #[wasm_bindgen_test::wasm_bindgen_test]
    fn should_verify_std_claims() {
        let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let holder_verifying_key = holder_signing_key.verifying_key();

        let mut issuer_params = default_issuer_params(None::<Value>, &holder_signing_key);
        issuer_params.issuer = "iss-a";
        issuer_params.subject = "sub-a".into();
        issuer_params.audience.replace("aud-a");

        let mut holder_params = default_holder_params::<NoClaims>();
        holder_params.audience = "kbt-aud-a";
        holder_params.cnonce.replace(b"kbt-cnonce-a");

        let (cks, sd_kbt, ..) = generate_sd_kbt(issuer_params.clone(), holder_params, &holder_signing_key);
        let verifier = HybridVerifier::<Value, NoClaims>::default();

        // the subject is always verified, the rest only when expected
        let base = VerifierParams {
            expected_subject: "sub-a",
            ..Default::default()
        };
        verifier.verify_sd_kbt(&sd_kbt, &base, Some(&cnf(&holder_verifying_key)), &cks).unwrap();

        // === verify SD-CWT subject
        // ok when same
        let params = VerifierParams {
            expected_subject: "sub-a",
            ..base
        };
        verifier.verify_sd_kbt(&sd_kbt, &params, Some(&cnf(&holder_verifying_key)), &cks).unwrap();
        // fail when mismatch
        let params = VerifierParams {
            expected_subject: "sub-b",
            ..base
        };
        std::assert_matches!(
        verifier.verify_sd_kbt(&sd_kbt, &params, Some(&cnf(&holder_verifying_key)), &cks),
            Err(SdCwtVerifierError::SubMismatch { expected, actual })
            if expected == "sub-b" && actual == "sub-a"
        );

        // === verify SD-CWT issuer
        // ok when same
        let params = VerifierParams {
            expected_issuer: Some("iss-a"),
            ..base
        };
        verifier.verify_sd_kbt(&sd_kbt, &params, Some(&cnf(&holder_verifying_key)), &cks).unwrap();
        // fail when mismatch
        let params = VerifierParams {
            expected_issuer: Some("iss-b"),
            ..base
        };
        std::assert_matches!(
        verifier.verify_sd_kbt(&sd_kbt, &params, Some(&cnf(&holder_verifying_key)), &cks),
            Err(SdCwtVerifierError::IssuerMismatch { expected, actual })
            if expected == "iss-b" && actual == "iss-a"
        );

        // === verify SD-CWT audience
        // ok when same
        let params = VerifierParams {
            expected_audience: Some("aud-a"),
            ..base
        };
        verifier.verify_sd_kbt(&sd_kbt, &params, Some(&cnf(&holder_verifying_key)), &cks).unwrap();
        // fail when mismatch
        let params = VerifierParams {
            expected_audience: Some("aud-b"),
            ..base
        };
        std::assert_matches!(
        verifier.verify_sd_kbt(&sd_kbt, &params, Some(&cnf(&holder_verifying_key)), &cks),
            Err(SdCwtVerifierError::AudienceMismatch { expected, actual })
            if expected == "aud-b" && actual == "aud-a"
        );

        // === verify SD-KBT audience
        // ok when same
        let params = VerifierParams {
            expected_kbt_audience: &["kbt-aud-a"],
            ..base
        };
        verifier.verify_sd_kbt(&sd_kbt, &params, Some(&cnf(&holder_verifying_key)), &cks).unwrap();
        // ok when one of many
        let params = VerifierParams {
            expected_kbt_audience: &["kbt-aud-b", "kbt-aud-a"],
            ..base
        };
        verifier.verify_sd_kbt(&sd_kbt, &params, Some(&cnf(&holder_verifying_key)), &cks).unwrap();
        // ok when empty (not verified)
        let params = VerifierParams {
            expected_kbt_audience: &[],
            ..base
        };
        verifier.verify_sd_kbt(&sd_kbt, &params, Some(&cnf(&holder_verifying_key)), &cks).unwrap();
        // fail when mismatch
        let params = VerifierParams {
            expected_kbt_audience: &["kbt-aud-b"],
            ..base
        };
        std::assert_matches!(
        verifier.verify_sd_kbt(&sd_kbt, &params, Some(&cnf(&holder_verifying_key)), &cks),
            Err(SdCwtVerifierError::KbtAudienceMismatch { expected, actual })
            if expected == ["kbt-aud-b"] && actual == "kbt-aud-a"
        );

        // === verify SD-KBT cnonce
        // ok when same
        let params = VerifierParams {
            expected_cnonce: Some(b"kbt-cnonce-a"),
            ..base
        };
        verifier.verify_sd_kbt(&sd_kbt, &params, Some(&cnf(&holder_verifying_key)), &cks).unwrap();
        // fail when mismatch
        let params = VerifierParams {
            expected_cnonce: Some(b"kbt-cnonce-b"),
            ..base
        };
        std::assert_matches!(
        verifier.verify_sd_kbt(&sd_kbt, &params, Some(&cnf(&holder_verifying_key)), &cks),
            Err(SdCwtVerifierError::CnonceMismatch { expected, actual })
            if expected == b"kbt-cnonce-b" && actual == b"kbt-cnonce-a"
        );
    }

    #[test]
    #[wasm_bindgen_test::wasm_bindgen_test]
    fn should_verify_complex() {
        let verifying = |value: Result<Value, ciborium::value::Error>| {
            let value = value.unwrap();
            let payload = cbor!({ "___claim" => value }).unwrap();
            let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
            let issuer_params = default_issuer_params(Some(payload), &holder_signing_key);
            let holder_params = default_holder_params::<NoClaims>();
            let verified = verify(issuer_params, holder_params, &holder_signing_key).unwrap();

            let claimset = verified.claimset.unwrap().into_map().unwrap();
            let (_, claim) = claimset.iter().find(|(k, _)| matches!(k, Value::Text(t) if t == "___claim")).unwrap();
            assert_eq!(claim, &value);
        };

        // simple string
        verifying(cbor!("a"));

        // nested mapping
        verifying(cbor!({ "a" => "b" }));

        // simple array
        verifying(cbor!([0, 1]));

        // nested array
        verifying(cbor!([[0, 1]]));

        // mapping in array
        verifying(cbor!([{ "a" => "b"} ]));

        // array in mapping
        verifying(cbor!({ "a" => [0, 1] }));
    }

    #[test]
    #[wasm_bindgen_test::wasm_bindgen_test]
    fn should_verify_with_decoys() {
        let payload = cbor!({
            "array" => ["a", sd!("b"), decoy!(1)],
            sd!("c") => "d",
            decoy!(2) => null,
            "map" => { "e" => "f", decoy!(3) => null, decoy!(4) => null },
        })
        .unwrap();
        let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let issuer_params = default_issuer_params(Some(payload), &holder_signing_key);
        let verified = verify(issuer_params, default_holder_params::<NoClaims>(), &holder_signing_key).unwrap();

        // the decoys are not part of the verified claims
        let expected = cbor!({ "array" => ["a", "b"], "c" => "d", "map" => { "e" => "f" } }).unwrap();
        assert_eq!(sorted(verified.claimset.unwrap()), sorted(expected));
    }

    #[test]
    #[wasm_bindgen_test::wasm_bindgen_test]
    fn should_remove_undisclosed_elements() {
        let payload = cbor!({ "array" => ["a", sd!("b")] }).unwrap();
        let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let issuer_params = default_issuer_params(Some(payload), &holder_signing_key);
        let mut holder_params = default_holder_params::<NoClaims>();
        holder_params.presentation = Presentation::None;
        let verified = verify(issuer_params, holder_params, &holder_signing_key).unwrap();

        // the redacted element is removed from the array, not left as a redacted claim element
        assert_eq!(verified.claimset.unwrap(), cbor!({ "array" => ["a"] }).unwrap());
    }

    #[test]
    #[wasm_bindgen_test::wasm_bindgen_test]
    fn should_reject_never_redacted_claims() {
        use crate::spec::CWT_CLAIM_EXPIRES_AT;

        let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let issuer_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let cks = CoseKeySet::builder().with_signing_key(&issuer_signing_key).unwrap().build();
        let verifier = HybridVerifier::<Value, NoClaims>::default();

        let present = |payload: Value| {
            let issuer_params = default_issuer_params(Some(payload), &holder_signing_key);
            let sd_cwt = Ed25519Issuer::<_>::new(issuer_signing_key.clone()).issue_cwt(&mut rand::rng(), issuer_params).unwrap();
            // a Holder would refuse it, so its validation is skipped
            let holder = Ed25519Holder::<Value>::new(holder_signing_key.clone());
            holder.new_presentation(sd_cwt.into(), default_holder_params()).unwrap().to_cbor_bytes().unwrap()
        };

        let sd_kbt = present(cbor!({ sd!(CWT_CLAIM_EXPIRES_AT) => 1 }).unwrap());
        let err = verifier
            .verify_sd_kbt(&sd_kbt, &verifier_params(), Some(&cnf(&holder_signing_key.verifying_key())), &cks)
            .unwrap_err();
        std::assert_matches!(err, SdCwtVerifierError::MustNotBeRedacted(crate::spec::SdCwtClaim::Int(CWT_CLAIM_EXPIRES_AT)));

        // only applies to the root of the payload
        let sd_kbt = present(cbor!({ "nested" => { sd!(CWT_CLAIM_EXPIRES_AT) => 1 } }).unwrap());
        verifier
            .verify_sd_kbt(&sd_kbt, &verifier_params(), Some(&cnf(&holder_signing_key.verifying_key())), &cks)
            .unwrap();
    }

    /// Tags not specific to SD-CWT are transparent: they can contain redacted claims and be redacted themselves
    /// see `safe_tag` in https://datatracker.ietf.org/doc/html/draft-ietf-spice-sd-cwt#name-cddl
    #[test]
    #[wasm_bindgen_test::wasm_bindgen_test]
    fn should_verify_redacted_claims_in_tags() {
        let tag = |v: Value| Value::Tag(1000, Box::new(v));
        let payload = cbor!({
            "map" => tag(cbor!({ sd!("a") => 1, "b" => 2 }).unwrap()),
            "array" => tag(cbor!(["c", sd!("d")]).unwrap()),
            sd!("redacted") => tag(cbor!({ sd!("e") => 3 }).unwrap()),
            "elements" => [sd!(tag(cbor!({ sd!("f") => 4 }).unwrap()))],
        })
        .unwrap();
        let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let issuer_params = default_issuer_params(Some(payload), &holder_signing_key);

        let present = |presentation| {
            let mut holder_params = default_holder_params::<NoClaims>();
            holder_params.presentation = presentation;
            sorted(verify(issuer_params.clone(), holder_params, &holder_signing_key).unwrap().claimset.unwrap())
        };

        let all = cbor!({
            "map" => tag(cbor!({ "a" => 1, "b" => 2 }).unwrap()),
            "array" => tag(cbor!(["c", "d"]).unwrap()),
            "redacted" => tag(cbor!({ "e" => 3 }).unwrap()),
            "elements" => [tag(cbor!({ "f" => 4 }).unwrap())],
        })
        .unwrap();
        assert_eq!(present(Presentation::Full), sorted(all));

        let none = cbor!({
            "map" => tag(cbor!({ "b" => 2 }).unwrap()),
            "array" => tag(cbor!(["c"]).unwrap()),
            "elements" => [],
        })
        .unwrap();
        assert_eq!(present(Presentation::None), sorted(none));

        // the path of a claim nested in a redacted one goes through the tag
        let redacted = Presentation::Path(Box::new(|path| matches!(path, [crate::CborPath::Str(l), ..] if l == "redacted")));
        let only_redacted = cbor!({
            "map" => tag(cbor!({ "b" => 2 }).unwrap()),
            "array" => tag(cbor!(["c"]).unwrap()),
            "redacted" => tag(cbor!({ "e" => 3 }).unwrap()),
            "elements" => [],
        })
        .unwrap();
        assert_eq!(present(redacted), sorted(only_redacted));

        // a path starts at the root of the payload, even through a non-redacted tagged mapping
        let only_a = Presentation::Path(Box::new(|path| path == [crate::CborPath::Str("map".into()), crate::CborPath::Str("a".into())]));
        let a = cbor!({
            "map" => tag(cbor!({ "a" => 1, "b" => 2 }).unwrap()),
            "array" => tag(cbor!(["c"]).unwrap()),
            "elements" => [],
        })
        .unwrap();
        assert_eq!(present(only_a), sorted(a));
    }

    #[test]
    #[wasm_bindgen_test::wasm_bindgen_test]
    fn should_omit_empty_sd_claims() {
        use crate::spec::key_binding::KbtCwt;

        let payload = cbor!({ sd!("a") => "b", "array" => ["c", sd!("d")] }).unwrap();
        let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let issuer_params = default_issuer_params(Some(payload), &holder_signing_key);
        let mut holder_params = default_holder_params::<NoClaims>();
        holder_params.presentation = Presentation::None;
        let (cks, sd_kbt, ..) = generate_sd_kbt(issuer_params, holder_params, &holder_signing_key);

        // an empty 'sd_claims' is invalid
        let kbt = KbtCwt::<Value>::from_cbor_bytes(&sd_kbt).unwrap();
        assert!(kbt.disclosures().unwrap().is_none());

        // undisclosed claims are removed
        let verifier = HybridVerifier::<Value, NoClaims>::default();
        let verified = verifier
            .verify_sd_kbt(&sd_kbt, &verifier_params(), Some(&cnf(&holder_signing_key.verifying_key())), &cks)
            .unwrap();
        assert_eq!(verified.claimset.unwrap(), cbor!({ "array" => ["c"] }).unwrap());
    }

    /// sorts the mappings' entries, recursively, to compare claim sets regardless of the order of disclosed claims
    fn sorted(value: Value) -> Value {
        match value {
            Value::Map(mapping) => {
                let mut mapping = mapping.into_iter().map(|(k, v)| (k, sorted(v))).collect::<Vec<_>>();
                mapping.sort_by(|(a, _), (b, _)| a.partial_cmp(b).unwrap());
                Value::Map(mapping)
            }
            Value::Array(array) => Value::Array(array.into_iter().map(sorted).collect()),
            Value::Tag(tag, v) => Value::Tag(tag, Box::new(sorted(*v))),
            v => v,
        }
    }

    #[test]
    #[wasm_bindgen_test::wasm_bindgen_test]
    fn should_be_customizable() {
        #[derive(Debug, Clone, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
        struct ExtraKbtClaims {
            pub foo: String,
        }
        let extra_kbt = ExtraKbtClaims { foo: "bar".into() };
        let payload = CustomTokenClaims {
            name: Some("Alice Smith".into()),
            stuffs: Default::default(),
        };
        let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let issuer_params = default_issuer_params(Some(payload), &holder_signing_key);

        let mut holder_params = default_holder_params::<ExtraKbtClaims>();
        holder_params.extra_kbt_payload.replace(extra_kbt);

        let verified = verify(issuer_params, holder_params, &holder_signing_key).unwrap();

        assert_eq!(verified.payload.extra.unwrap().foo, "bar".to_string());
    }

    #[tokio::test]
    #[wasm_bindgen_test::wasm_bindgen_test]
    async fn should_verify_status() {
        use status_list::issuer::StatusListIssuer;

        let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let mut issuer_params = default_issuer_params(None::<Value>, &holder_signing_key);

        let status_uri = "https://example.com/statuslists/1".parse::<url::Url>().unwrap();
        issuer_params.status.uri = status_uri.clone();
        issuer_params.status.status_list_bit_index = 64;

        let (cks, sd_kbt, issuer_signing_key) = generate_sd_kbt(issuer_params.clone(), default_holder_params::<NoClaims>(), &holder_signing_key);
        let status_list_cks = &cks; // since status_list_token is issued by the SD-KBT issuer
        let mut verifier = HybridVerifier::<Value, NoClaims>::default();

        let mut status_list = StatusList::<OauthStatus>::with_capacity(1 << 10, None);

        let status_list_issuer_params = StatusListIssuerParams {
            uri: status_uri.clone(),
            artificial_time: None,
            expiry: None,
            ttl: None,
            key_id: None,
        };
        let status_issuer = crate::vendor::Ed25519StatusListIssuer::new(issuer_signing_key);
        let status_token = status_issuer.issue_status_list_token(&status_list, status_list_issuer_params.clone()).unwrap();

        // 1. nominal case, status_token is found, status at index is valid
        verifier.insert_status_in_cache(&status_uri, status_token.to_cbor_bytes().unwrap(), &cks);

        let status_list_verifier_params = Default::default();
        let verifier_params = VerifierParams {
            expected_subject: SUBJECT,
            expected_issuer: None,
            expected_audience: None,
            expected_kbt_audience: &[],
            expected_cnonce: None,
            sd_cwt_leeway: Default::default(),
            sd_kbt_leeway: Default::default(),
            sd_cwt_time_verification: Default::default(),
            sd_kbt_time_verification: Default::default(),
            artificial_time: None,
        };
        verifier
            .verify_sd_kbt_with_status(&sd_kbt, verifier_params, status_list_verifier_params, None, &cks, status_list_cks)
            .await
            .unwrap();

        // 2. cache is empty, status_token not found
        verifier.clear_cache();
        let err = verifier
            .verify_sd_kbt_with_status(&sd_kbt, verifier_params, status_list_verifier_params, None, &cks, status_list_cks)
            .await
            .unwrap_err();
        assert!(matches!(err, SdCwtVerifierError::StatusError(e) if matches!(*e, SdCwtStatusVerifierError::StatusNotFound(ref uri) if *uri == status_uri)));

        // 3. status at index is not valid
        status_list.set(64, OauthStatus::Invalid);
        let status_token_invalid_index = status_issuer.issue_status_list_token(&status_list, status_list_issuer_params.clone()).unwrap();
        verifier.insert_status_in_cache(&status_uri, status_token_invalid_index.to_cbor_bytes().unwrap(), &cks);
        let err = verifier
            .verify_sd_kbt_with_status(&sd_kbt, verifier_params, status_list_verifier_params, None, &cks, status_list_cks)
            .await
            .unwrap_err();
        assert!(matches!(err, SdCwtVerifierError::StatusError(e) if matches!(*e, SdCwtStatusVerifierError::StatusInvalid(ref uri) if *uri == status_uri)));

        // 4. index is out of bounds
        let short_status_list = StatusList::<OauthStatus>::with_capacity(1 << 6, None);
        let short_status_token = status_issuer.issue_status_list_token(&short_status_list, status_list_issuer_params.clone()).unwrap();
        verifier.insert_status_in_cache(&status_uri, short_status_token.to_cbor_bytes().unwrap(), &cks);
        let err = verifier
            .verify_sd_kbt_with_status(&sd_kbt, verifier_params, status_list_verifier_params, None, &cks, status_list_cks)
            .await
            .unwrap_err();
        assert!(matches!(err, SdCwtVerifierError::StatusError(e) if matches!(*e, SdCwtStatusVerifierError::IndexOutOfBounds(ref uri) if *uri == status_uri)));

        // 5. ensure we don't have an off by one issue
        issuer_params.status.status_list_bit_index = 63;
        let (cks, sd_kbt, issuer_signing_key) = generate_sd_kbt(issuer_params.clone(), default_holder_params::<NoClaims>(), &holder_signing_key);
        let status_list_cks = &cks;
        let status_issuer = crate::vendor::Ed25519StatusListIssuer::new(issuer_signing_key);
        let status_token = status_issuer.issue_status_list_token(&status_list, status_list_issuer_params.clone()).unwrap();
        verifier.insert_status_in_cache(&status_uri, status_token.to_cbor_bytes().unwrap(), &cks);

        verifier
            .verify_sd_kbt_with_status(&sd_kbt, verifier_params, status_list_verifier_params, None, &cks, status_list_cks)
            .await
            .unwrap();

        // 6. should fail if status_token not signed by expected issuer
        let fake_status_token_signer = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let fake_status_list_cks = CoseKeySet::builder().with(&fake_status_token_signer.verifying_key()).unwrap().build();
        let err = verifier.verify_status_token(&status_token.to_cbor_bytes().unwrap(), &fake_status_list_cks).unwrap_err();
        assert!(matches!(err, SdCwtVerifierError::StatusError(e) if matches!(*e, SdCwtStatusVerifierError::InvalidStatusTokenSignature(_))));

        // 7. draft-ietf-oauth-status-list-21 §5.2/§8.3: the Status List Token's sub MUST equal
        // the Referenced Token's status_list uri
        let wrong_sub_params = StatusListIssuerParams {
            uri: "https://example.com/statuslists/666".parse().unwrap(),
            ..status_list_issuer_params.clone()
        };
        let wrong_sub_token = status_issuer.issue_status_list_token(&status_list, wrong_sub_params).unwrap();
        verifier.clear_cache();
        verifier.insert_status_in_cache(&status_uri, wrong_sub_token.to_cbor_bytes().unwrap(), &cks);
        let err = verifier
            .verify_sd_kbt_with_status(&sd_kbt, verifier_params, status_list_verifier_params, None, &cks, status_list_cks)
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdCwtVerifierError::StatusError(e) if matches!(*e, SdCwtStatusVerifierError::SubjectUriMismatch { ref sub, ref uri } if sub.as_str() == "https://example.com/statuslists/666" && *uri == status_uri))
        );
    }

    #[test]
    #[wasm_bindgen_test::wasm_bindgen_test]
    fn should_reject_orphan_disclosure() {
        use crate::spec::{
            Salt,
            blinded_claims::{SaltedElement, SaltedEntry},
        };

        let payload = CustomTokenClaims {
            name: Some("Alice Smith".into()),
            stuffs: vec![Stuff { foo: "bar".into() }],
        };
        let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let issuer_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let issuer = Ed25519Issuer::<_>::new(issuer_signing_key.clone());
        let issuer_params = default_issuer_params(Some(payload), &holder_signing_key);

        let sd_cwt = issuer.issue_cwt(&mut rand::rng(), issuer_params.clone()).unwrap().to_cbor_bytes().unwrap();
        let holder = Ed25519Holder::<Value>::new(holder_signing_key.clone());
        let cks = CoseKeySet::builder().with_signing_key(&issuer_signing_key).unwrap().build();
        let mut sd_cwt = holder.verify_sd_cwt(&sd_cwt, Default::default(), &cks).unwrap();

        let orphan = SaltedEntry::Element(SaltedElement {
            salt: Salt::empty(),
            value: Stuff { foo: "baz".into() }.to_cbor_value().unwrap(),
        });
        sd_cwt.sd_unprotected.sd_claims.as_mut().unwrap().push(orphan.into());

        let holder_params = default_holder_params::<NoClaims>();
        let sd_kbt = holder.new_presentation(sd_cwt, holder_params).unwrap().to_cbor_bytes().unwrap();

        let verifier = HybridVerifier::<CustomTokenClaims, NoClaims>::default();
        let err = verifier
            .verify_sd_kbt(&sd_kbt, &verifier_params(), Some(&cnf(&holder_signing_key.verifying_key())), &cks)
            .unwrap_err();
        std::assert_matches!(err, SdCwtVerifierError::OrphanDisclosure);
    }

    #[test]
    #[wasm_bindgen_test::wasm_bindgen_test]
    fn should_reject_duplicate_claim_name() {
        let payload = cbor!({sd!("dup") => "a", sd!("dup") => "b"}).unwrap();

        let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let issuer_params = default_issuer_params(Some(payload), &holder_signing_key);
        let err = verify(issuer_params, default_holder_params::<NoClaims>(), &holder_signing_key).unwrap_err();
        std::assert_matches!(err, SdCwtVerifierError::DuplicateMapKeys);

        // also when a disclosed claim collides with a non-redacted one
        let payload = cbor!({"dup" => "a", sd!("dup") => "b"}).unwrap();
        let issuer_params = default_issuer_params(Some(payload), &holder_signing_key);
        let err = verify(issuer_params, default_holder_params::<NoClaims>(), &holder_signing_key).unwrap_err();
        std::assert_matches!(err, SdCwtVerifierError::DuplicateMapKeys);
    }

    mod expected_claims {
        use super::*;

        #[test]
        #[wasm_bindgen_test::wasm_bindgen_test]
        fn kbt_cnonce() {
            let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
            let issuer_params = default_issuer_params(None::<Value>, &holder_signing_key);

            // Holder builds a presentation without a cnonce
            let mut holder_params = default_holder_params::<NoClaims>();
            holder_params.cnonce = Some(b"aaa");

            let (cks, sd_kbt, ..) = generate_sd_kbt(issuer_params, holder_params, &holder_signing_key);
            let verifier = HybridVerifier::<Value, NoClaims>::default();

            let params = VerifierParams {
                expected_cnonce: Some(b"bbb"),
                ..verifier_params()
            };
            let err = verifier.verify_sd_kbt(&sd_kbt, &params, Some(&cnf(&holder_signing_key.verifying_key())), &cks).unwrap_err();
            std::assert_matches!(err, SdCwtVerifierError::CnonceMismatch { actual, expected } if expected == b"bbb" && actual == b"aaa");
        }

        #[test]
        #[wasm_bindgen_test::wasm_bindgen_test]
        fn missing_kbt_cnonce() {
            let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
            let issuer_params = default_issuer_params(None::<Value>, &holder_signing_key);

            // Holder builds a presentation without a cnonce
            let mut holder_params = default_holder_params::<NoClaims>();
            holder_params.cnonce = None;

            let (cks, sd_kbt, ..) = generate_sd_kbt(issuer_params, holder_params, &holder_signing_key);
            let verifier = HybridVerifier::<Value, NoClaims>::default();

            let params = VerifierParams {
                expected_cnonce: Some(b"cnonce"),
                ..verifier_params()
            };
            let err = verifier.verify_sd_kbt(&sd_kbt, &params, Some(&cnf(&holder_signing_key.verifying_key())), &cks).unwrap_err();
            std::assert_matches!(err, SdCwtVerifierError::CnonceMismatch { actual, expected } if expected == b"cnonce" && actual.is_empty());
        }

        #[test]
        #[wasm_bindgen_test::wasm_bindgen_test]
        fn redacted_sub() {
            let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
            let mut issuer_params = default_issuer_params(None::<Value>, &holder_signing_key);
            issuer_params.subject = crate::Subject::Redacted(SUBJECT);
            let verifier = HybridVerifier::<Value, NoClaims>::default();

            // disclosed
            let (cks, sd_kbt, ..) = generate_sd_kbt(issuer_params.clone(), default_holder_params::<NoClaims>(), &holder_signing_key);
            verifier
                .verify_sd_kbt(&sd_kbt, &verifier_params(), Some(&cnf(&holder_signing_key.verifying_key())), &cks)
                .unwrap();
            let params = VerifierParams {
                expected_subject: "bbb",
                ..verifier_params()
            };
            let err = verifier.verify_sd_kbt(&sd_kbt, &params, Some(&cnf(&holder_signing_key.verifying_key())), &cks).unwrap_err();
            std::assert_matches!(err, SdCwtVerifierError::SubMismatch { actual, expected } if &expected == "bbb" && actual == SUBJECT);

            // not disclosed
            let mut holder_params = default_holder_params::<NoClaims>();
            holder_params.presentation = Presentation::None;
            let (cks, sd_kbt, ..) = generate_sd_kbt(issuer_params, holder_params, &holder_signing_key);
            let err = verifier
                .verify_sd_kbt(&sd_kbt, &verifier_params(), Some(&cnf(&holder_signing_key.verifying_key())), &cks)
                .unwrap_err();
            std::assert_matches!(err, SdCwtVerifierError::SubMismatch { actual, expected } if expected == SUBJECT && actual.is_empty());
        }

        #[test]
        #[wasm_bindgen_test::wasm_bindgen_test]
        fn sub() {
            let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
            let mut issuer_params = default_issuer_params(None::<Value>, &holder_signing_key);
            issuer_params.subject = "aaa".into();

            let (cks, sd_kbt, ..) = generate_sd_kbt(issuer_params, default_holder_params::<NoClaims>(), &holder_signing_key);
            let verifier = HybridVerifier::<Value, NoClaims>::default();

            let params = VerifierParams {
                expected_subject: "bbb",
                ..verifier_params()
            };
            let err = verifier.verify_sd_kbt(&sd_kbt, &params, Some(&cnf(&holder_signing_key.verifying_key())), &cks).unwrap_err();
            std::assert_matches!(err, SdCwtVerifierError::SubMismatch { actual, expected } if &expected == "bbb" && &actual == "aaa");
        }

        #[test]
        #[wasm_bindgen_test::wasm_bindgen_test]
        fn audience() {
            let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
            let mut issuer_params = default_issuer_params(None::<Value>, &holder_signing_key);
            issuer_params.audience = Some("aaa");

            let (cks, sd_kbt, ..) = generate_sd_kbt(issuer_params, default_holder_params::<NoClaims>(), &holder_signing_key);
            let verifier = HybridVerifier::<Value, NoClaims>::default();

            let params = VerifierParams {
                expected_audience: Some("bbb"),
                ..verifier_params()
            };
            let err = verifier.verify_sd_kbt(&sd_kbt, &params, Some(&cnf(&holder_signing_key.verifying_key())), &cks).unwrap_err();
            std::assert_matches!(err, SdCwtVerifierError::AudienceMismatch { actual, expected } if &expected == "bbb" && &actual == "aaa");
        }

        #[test]
        #[wasm_bindgen_test::wasm_bindgen_test]
        fn missing_aud() {
            let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
            let mut issuer_params = default_issuer_params(None::<Value>, &holder_signing_key);
            issuer_params.audience = None;

            let (cks, sd_kbt, ..) = generate_sd_kbt(issuer_params, default_holder_params::<NoClaims>(), &holder_signing_key);
            let verifier = HybridVerifier::<Value, NoClaims>::default();

            let params = VerifierParams {
                expected_audience: Some("bbb"),
                ..verifier_params()
            };
            let err = verifier.verify_sd_kbt(&sd_kbt, &params, Some(&cnf(&holder_signing_key.verifying_key())), &cks).unwrap_err();
            std::assert_matches!(err, SdCwtVerifierError::AudienceMismatch { actual, expected } if &expected == "bbb" && actual.is_empty());
        }

        #[test]
        #[wasm_bindgen_test::wasm_bindgen_test]
        fn kbt_audience() {
            let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
            let issuer_params = default_issuer_params(None::<Value>, &holder_signing_key);

            let mut holder_params = default_holder_params::<NoClaims>();
            holder_params.audience = "aaa";

            let (cks, sd_kbt, ..) = generate_sd_kbt(issuer_params, holder_params, &holder_signing_key);
            let verifier = HybridVerifier::<Value, NoClaims>::default();

            let params = VerifierParams {
                expected_kbt_audience: &["bbb"],
                ..verifier_params()
            };
            let err = verifier.verify_sd_kbt(&sd_kbt, &params, Some(&cnf(&holder_signing_key.verifying_key())), &cks).unwrap_err();
            std::assert_matches!(err, SdCwtVerifierError::KbtAudienceMismatch { actual, expected } if expected == ["bbb"] && &actual == "aaa");
        }

        #[test]
        #[wasm_bindgen_test::wasm_bindgen_test]
        fn issuer() {
            let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
            let mut issuer_params = default_issuer_params(None::<Value>, &holder_signing_key);
            issuer_params.issuer = "aaa";

            let (cks, sd_kbt, ..) = generate_sd_kbt(issuer_params, default_holder_params::<NoClaims>(), &holder_signing_key);
            let verifier = HybridVerifier::<Value, NoClaims>::default();

            let params = VerifierParams {
                expected_issuer: Some("bbb"),
                ..verifier_params()
            };
            let err = verifier.verify_sd_kbt(&sd_kbt, &params, Some(&cnf(&holder_signing_key.verifying_key())), &cks).unwrap_err();
            std::assert_matches!(err, SdCwtVerifierError::IssuerMismatch { actual, expected } if &expected == "bbb" && &actual == "aaa");
        }
    }

    mod time {
        use super::*;

        #[test]
        #[wasm_bindgen_test::wasm_bindgen_test]
        fn verify_sd_cwt_expiry() {
            let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());

            // Issuer issues an SD-CWT valid for only 5 seconds
            let mut issuer_params = default_issuer_params(None::<Value>, &holder_signing_key);
            issuer_params.expiry = Some(TimeArg::Relative(core::time::Duration::from_secs(5)));

            let (cks, sd_kbt, ..) = generate_sd_kbt(issuer_params, default_holder_params::<NoClaims>(), &holder_signing_key);
            let verifier = HybridVerifier::<Value, NoClaims>::default();
            let later = (elapsed_since_epoch().as_secs() + 20) as i64;
            let params = VerifierParams {
                artificial_time: Some(later),
                ..verifier_params()
            };
            let err = verifier.verify_sd_kbt(&sd_kbt, &params, Some(&cnf(&holder_signing_key.verifying_key())), &cks).unwrap_err();
            std::assert_matches!(err, SdCwtVerifierError::TimeError(CwtTimeError::Expired));
        }

        #[test]
        #[wasm_bindgen_test::wasm_bindgen_test]
        fn verify_sd_cwt_iat() {
            let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
            let mut issuer_params = default_issuer_params(None::<Value>, &holder_signing_key);
            issuer_params.with_issued_at = true;
            issuer_params.with_not_before = false;

            let (cks, sd_kbt, ..) = generate_sd_kbt(issuer_params, default_holder_params::<NoClaims>(), &holder_signing_key);
            let verifier = HybridVerifier::<Value, NoClaims>::default();
            let past = (elapsed_since_epoch().as_secs() - 20) as i64;
            let params = VerifierParams {
                artificial_time: Some(past),
                ..verifier_params()
            };
            let err = verifier.verify_sd_kbt(&sd_kbt, &params, Some(&cnf(&holder_signing_key.verifying_key())), &cks).unwrap_err();
            std::assert_matches!(err, SdCwtVerifierError::TimeError(CwtTimeError::ClockDrift));
        }

        #[test]
        #[wasm_bindgen_test::wasm_bindgen_test]
        fn verify_sd_cwt_nbf() {
            let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
            let mut issuer_params = default_issuer_params(None::<Value>, &holder_signing_key);
            issuer_params.with_not_before = true;
            issuer_params.with_issued_at = false;

            let (cks, sd_kbt, ..) = generate_sd_kbt(issuer_params, default_holder_params::<NoClaims>(), &holder_signing_key);
            let verifier = HybridVerifier::<Value, NoClaims>::default();
            let past = (elapsed_since_epoch().as_secs() - 20) as i64;
            let params = VerifierParams {
                artificial_time: Some(past),
                ..verifier_params()
            };
            let err = verifier.verify_sd_kbt(&sd_kbt, &params, Some(&cnf(&holder_signing_key.verifying_key())), &cks).unwrap_err();
            std::assert_matches!(err, SdCwtVerifierError::TimeError(CwtTimeError::NotValidYet));
        }

        #[test]
        #[wasm_bindgen_test::wasm_bindgen_test]
        fn verify_sd_kbt_expiry() {
            let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());

            let issuer_params = default_issuer_params(None::<Value>, &holder_signing_key);

            // SD-KBT valid for only 5 seconds
            let mut params = default_holder_params::<NoClaims>();
            params.iat_or_cti = crate::KbtIatOrCti::Iat {
                expiry: Some(TimeArg::Relative(core::time::Duration::from_secs(5))),
                with_not_before: true,
                cti: None,
            };
            let (cks, sd_kbt, ..) = generate_sd_kbt(issuer_params, params, &holder_signing_key);
            let verifier = HybridVerifier::<Value, NoClaims>::default();
            let later = (elapsed_since_epoch().as_secs() + 20) as i64;
            let params = VerifierParams {
                artificial_time: Some(later),
                ..verifier_params()
            };
            let err = verifier.verify_sd_kbt(&sd_kbt, &params, Some(&cnf(&holder_signing_key.verifying_key())), &cks).unwrap_err();
            std::assert_matches!(err, SdCwtVerifierError::TimeError(CwtTimeError::Expired));
        }

        #[test]
        #[wasm_bindgen_test::wasm_bindgen_test]
        fn verify_sd_kbt_does_not_outlive_sd_cwt() {
            let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
            let mut issuer_params = default_issuer_params(None::<Value>, &holder_signing_key);
            issuer_params.expiry = Some(TimeArg::Relative(core::time::Duration::from_secs(60)));

            let mut params = default_holder_params::<NoClaims>();
            params.iat_or_cti = crate::KbtIatOrCti::Iat {
                expiry: Some(TimeArg::Relative(core::time::Duration::from_secs(120))),
                with_not_before: true,
                cti: None,
            };
            let (cks, sd_kbt, ..) = generate_sd_kbt(issuer_params, params, &holder_signing_key);
            let verifier = HybridVerifier::<Value, NoClaims>::default();
            // the Holder caps the SD-KBT expiry to the SD-CWT one
            let verified = verifier
                .verify_sd_kbt(&sd_kbt, &verifier_params(), Some(&cnf(&holder_signing_key.verifying_key())), &cks)
                .unwrap();
            assert!(verified.payload.expiration.is_some());
            assert_eq!(verified.payload.expiration, verified.sd_cwt().payload.expiration);
        }

        #[test]
        #[wasm_bindgen_test::wasm_bindgen_test]
        fn holder_should_not_present_expired_sd_cwt() {
            let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
            let issuer_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
            let cks = CoseKeySet::builder().with_signing_key(&issuer_signing_key).unwrap().build();

            // SD-CWT expired 2s ago, which the Holder tolerates with its leeway
            let mut issuer_params = default_issuer_params(None::<Value>, &holder_signing_key);
            issuer_params.expiry = Some(TimeArg::Absolute(elapsed_since_epoch() - core::time::Duration::from_secs(2)));
            issuer_params.with_issued_at = false;
            issuer_params.with_not_before = false;
            let sd_cwt = Ed25519Issuer::<_>::new(issuer_signing_key).issue_cwt(&mut rand::rng(), issuer_params).unwrap();

            let holder = Ed25519Holder::<Value>::new(holder_signing_key);
            let leeway = core::time::Duration::from_secs(10);
            let validation_params = crate::HolderValidationParams { leeway, ..Default::default() };
            let sd_cwt = holder.verify_sd_cwt(&sd_cwt.to_cbor_bytes().unwrap(), validation_params, &cks).unwrap();

            // capping the SD-KBT expiry to the SD-CWT one would make it expire before being issued
            let mut params = default_holder_params::<NoClaims>();
            params.leeway = leeway;
            let err = holder.new_presentation(sd_cwt, params).unwrap_err();
            std::assert_matches!(err, crate::SdCwtHolderError::TimeError(CwtTimeError::Expired));
        }

        /// A Holder without an accurate clock identifies its SD-KBT with a 'cti' instead of an 'iat'
        #[test]
        #[wasm_bindgen_test::wasm_bindgen_test]
        fn verify_sd_kbt_iat_or_cti() {
            use crate::{KbtIatOrCti, spec::key_binding::IatOrCti};

            let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
            let verifier = HybridVerifier::<Value, NoClaims>::default();
            let present = |iat_or_cti| {
                let mut params = default_holder_params::<NoClaims>();
                params.iat_or_cti = iat_or_cti;
                let (cks, sd_kbt, ..) = generate_sd_kbt(default_issuer_params(None::<Value>, &holder_signing_key), params, &holder_signing_key);
                let verified = verifier
                    .verify_sd_kbt(&sd_kbt, &verifier_params(), Some(&cnf(&holder_signing_key.verifying_key())), &cks)
                    .unwrap();
                verified.payload
            };

            let payload = present(KbtIatOrCti::Cti(b"kbt-id"));
            assert_eq!(payload.iat_or_cti, IatOrCti::Cti(b"kbt-id".to_vec().into()));
            assert_eq!((payload.expiration, payload.not_before), (None, None));

            let payload = present(KbtIatOrCti::Iat {
                expiry: None,
                with_not_before: false,
                cti: Some(b"kbt-id"),
            });
            std::assert_matches!(payload.iat_or_cti, IatOrCti::Both { cti, .. } if cti.as_slice() == b"kbt-id");
        }

        #[test]
        #[wasm_bindgen_test::wasm_bindgen_test]
        fn verify_sd_kbt_nbf() {
            let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
            let mut issuer_params = default_issuer_params(None::<Value>, &holder_signing_key);
            issuer_params.expiry = None;
            issuer_params.with_issued_at = false;
            issuer_params.with_not_before = false;

            let mut params = default_holder_params::<NoClaims>();
            params.iat_or_cti = crate::KbtIatOrCti::Iat {
                expiry: None,
                with_not_before: true,
                cti: None,
            };
            let (cks, sd_kbt, ..) = generate_sd_kbt(issuer_params, params, &holder_signing_key);
            let verifier = HybridVerifier::<Value, NoClaims>::default();
            let past = (elapsed_since_epoch().as_secs() - 20) as i64;
            let params = VerifierParams {
                artificial_time: Some(past),
                ..verifier_params()
            };
            let err = verifier.verify_sd_kbt(&sd_kbt, &params, Some(&cnf(&holder_signing_key.verifying_key())), &cks).unwrap_err();
            std::assert_matches!(err, SdCwtVerifierError::TimeError(CwtTimeError::NotValidYet));
        }
    }

    fn verify<T: Select, U: CustomClaims>(
        issuer_params: IssuerParams<T>,
        holder_params: HolderParams<U>,
        holder_signing_key: &ed25519_dalek::SigningKey,
    ) -> Result<KbtCwtVerified<T, U>, SdCwtVerifierError<Infallible>> {
        let (cks, sd_kbt, ..) = generate_sd_kbt(issuer_params.clone(), holder_params, holder_signing_key);
        let verifier = HybridVerifier::<T, U>::default();
        verifier.verify_sd_kbt(&sd_kbt, &verifier_params(), Some(&cnf(&holder_signing_key.verifying_key())), &cks)
    }

    #[allow(clippy::type_complexity)]
    fn generate_sd_kbt<T: Select, U: CustomClaims>(
        issuer_params: IssuerParams<T>,
        holder_params: HolderParams<'_, U>,
        holder_signing_key: &ed25519_dalek::SigningKey,
    ) -> (CoseKeySet, Vec<u8>, ed25519_dalek::SigningKey) {
        let issuer_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());

        let issuer = Ed25519Issuer::<_>::new(issuer_signing_key.clone());

        let sd_cwt = issuer.issue_cwt(&mut rand::rng(), issuer_params).unwrap().to_cbor_bytes().unwrap();
        let holder = Ed25519Holder::<Value, U>::new(holder_signing_key.clone());
        let cks = CoseKeySet::builder().with_signing_key(&issuer_signing_key).unwrap().build();
        let sd_cwt = holder.verify_sd_cwt(&sd_cwt, Default::default(), &cks).unwrap();
        let sd_kbt = holder.new_presentation(sd_cwt, holder_params).unwrap();
        (cks, sd_kbt.to_cbor_bytes().unwrap(), issuer_signing_key)
    }

    const SUBJECT: &str = "https://example.com/u/alice.smith";

    fn cnf(holder_verifying_key: &ed25519_dalek::VerifyingKey) -> KeyConfirmation {
        KeyConfirmation::try_from(holder_verifying_key).unwrap()
    }

    fn verifier_params<'a>() -> VerifierParams<'a> {
        VerifierParams {
            expected_subject: SUBJECT,
            ..Default::default()
        }
    }

    fn default_holder_params<'a, U: CustomClaims>() -> HolderParams<'a, U> {
        HolderParams {
            presentation: Presentation::Full,
            audience: "https://example.com/r/alice-bob-group",
            cnonce: None,
            iat_or_cti: crate::KbtIatOrCti::Iat {
                expiry: Some(TimeArg::Relative(core::time::Duration::from_secs(90 * 24 * 3600))),
                with_not_before: true,
                cti: None,
            },
            extra_kbt_unprotected: None,
            extra_kbt_protected: None,
            extra_kbt_payload: None,
            artificial_time: None,
            time_verification: Default::default(),
            leeway: Default::default(),
        }
    }

    fn default_issuer_params<T: Select>(payload: Option<T>, holder_signing_key: &ed25519_dalek::SigningKey) -> IssuerParams<'_, T> {
        IssuerParams {
            protected_claims: None,
            unprotected_claims: None,
            payload,
            subject: SUBJECT.into(),
            issuer: "https://example.com/i/acme.io",
            audience: Default::default(),
            cti: Default::default(),
            cnonce: Default::default(),
            expiry: None,
            with_not_before: true,
            with_issued_at: true,
            leeway: core::time::Duration::from_secs(1),
            key_location: "https://auth.acme.io/issuer.cwk",
            holder_confirmation_key: (&holder_signing_key.verifying_key()).try_into().unwrap(),
            artificial_time: None,
            status: StatusParams {
                status_list_bit_index: 0,
                uri: "https://example.com/statuslists/1".parse().unwrap(),
            },
        }
    }

    #[allow(dead_code, unused_variables, clippy::type_complexity)]
    fn should_be_object_safe(
        verifier: Box<
            dyn Verifier<
                    IssuerProtectedClaims = NoClaims,
                    IssuerUnprotectedClaims = NoClaims,
                    IssuerPayloadClaims = NoClaims,
                    KbtProtectedClaims = NoClaims,
                    KbtUnprotectedClaims = NoClaims,
                    KbtPayloadClaims = NoClaims,
                    Error = std::convert::Infallible,
                >,
        >,
    ) {
    }
}

#[cfg(test)]
pub mod claims {
    use crate::spec::{Redact, Select};
    use ciborium::Value;

    #[derive(Default, Debug, Clone, PartialEq, serde::Serialize)]
    pub struct CustomTokenClaims {
        pub name: Option<String>,
        pub(super) stuffs: Vec<Stuff>,
    }

    impl<'de> serde::Deserialize<'de> for CustomTokenClaims {
        fn deserialize<D: serde::de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let mut token = Self::default();
            let value = Value::deserialize(deserializer)?.into_map().unwrap();
            for (k, v) in value {
                match (&k, v) {
                    (Value::Text(s), Value::Text(name)) if *s == "name" => {
                        token.name.replace(name);
                    }
                    (Value::Text(s), Value::Array(values)) if *s == "stuffs" => {
                        let values = values.into_iter().filter(|v| !matches!(v, Value::Tag(_, _))).collect::<Vec<_>>();
                        token.stuffs = Value::Array(values).deserialized().unwrap();
                    }
                    _ => {}
                }
            }
            Ok(token)
        }
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    pub(super) struct Stuff {
        pub foo: String,
    }

    impl Select for CustomTokenClaims {
        fn select(self) -> Result<Value, ciborium::value::Error> {
            let mut values = Value::serialized(&self)?.into_map().unwrap();
            for (label, value) in &mut values {
                let mut label = label;
                match (&label, value) {
                    (Value::Text(s), _) if *s == "name" => label.redact(),
                    (Value::Text(s), values) if *s == "stuffs" => {
                        values.as_array_mut().into_iter().flatten().for_each(|mut v| v.redact());
                    }
                    _ => {}
                };
            }
            Ok(Value::Map(values))
        }
    }
}

#[cfg(feature = "test-utils")]
pub mod test_utils {
    use super::*;
    use crate::spec::NoClaims;
    use status_list::OauthStatus;
    use std::collections::HashMap;
    use url::Url;

    // TODO: turn generic again
    #[allow(dead_code)]
    #[derive(Debug, Clone)]
    pub struct HybridVerifier<DisclosedClaims: CustomClaims, KbtClaims: CustomClaims = NoClaims> {
        pub status_cache: HashMap<String, std::sync::Arc<VerifiedStatusListToken<OauthStatus>>>,
        pub _marker: core::marker::PhantomData<(DisclosedClaims, KbtClaims)>,
    }

    impl<T: Select, U: CustomClaims> Default for HybridVerifier<T, U> {
        fn default() -> Self {
            Self {
                status_cache: Default::default(),
                _marker: Default::default(),
            }
        }
    }

    #[allow(unused)]
    impl<T: Select, U: CustomClaims> HybridVerifier<T, U> {
        pub(crate) fn clear_cache(&mut self) {
            self.status_cache.clear();
        }

        pub(crate) fn insert_status_in_cache(&mut self, status_url: &Url, status_token: Vec<u8>, status_list_cks: &cose_key::keyset::CoseKeySet) {
            let status_token = self.verify_status_token(&status_token, status_list_cks).unwrap();
            self.status_cache.entry(status_url.to_string()).insert_entry(status_token.into());
        }
    }

    impl<T: Select, U: CustomClaims> Verifier for HybridVerifier<T, U> {
        type Error = std::convert::Infallible;
        type IssuerProtectedClaims = NoClaims;
        type IssuerUnprotectedClaims = NoClaims;
        type IssuerPayloadClaims = T;
        type KbtPayloadClaims = U;
        type KbtProtectedClaims = NoClaims;
        type KbtUnprotectedClaims = NoClaims;
    }

    impl<T: Select, U: CustomClaims> VerifierWithStatus for HybridVerifier<T, U> {
        type Status = OauthStatus;

        fn get_status_token(
            &self,
            status_url: &str,
            _status_list_cks: &cose_key::keyset::CoseKeySet,
        ) -> impl Future<Output = Result<Option<std::sync::Arc<VerifiedStatusListToken<Self::Status>>>, SdCwtVerifierError<Self::Error>>> + Send {
            std::future::ready(self.status_cache.get(status_url).cloned().map(Ok).transpose())
        }
    }
}

#[cfg(test)]
mod backward {
    use super::*;
    use crate::{
        TimeVerification,
        snapshots::SdKbtSnapshots,
        spec::NoClaims,
        verifier::{claims::CustomTokenClaims, test_utils::HybridVerifier},
    };
    use cose_key::keyset::CoseKeySet;
    use strum::IntoEnumIterator as _;

    #[test]
    fn should_work_with_snapshot_sd_kbt() {
        for snapshot in SdKbtSnapshots::iter() {
            match snapshot {
                #[cfg(feature = "backward")]
                SdKbtSnapshots::FullDraft08 | SdKbtSnapshots::NoneDraft08 => sd_kbt_verification::<CustomTokenClaims>(&snapshot.sd_kbt()),
                SdKbtSnapshots::Full | SdKbtSnapshots::None => sd_kbt_verification::<CustomTokenClaims>(&snapshot.sd_kbt()),
            }
            .inspect_err(|err: &anyhow::Error| panic!("'{snapshot:?}' failed because: {err:?}"))
            .unwrap();
        }
    }

    #[test]
    #[cfg(feature = "backward")]
    fn should_tell_draft_08_sd_kbt() {
        for snapshot in SdKbtSnapshots::iter() {
            let sd_kbt = esdicawt_spec::key_binding::KbtCwt::<Value>::from_cbor_bytes(&snapshot.sd_kbt()).unwrap();
            let expected = match snapshot {
                SdKbtSnapshots::Full => Some(false),
                // the 'kcwt' wrapped in a bstr tells, even without any disclosure
                SdKbtSnapshots::FullDraft08 | SdKbtSnapshots::NoneDraft08 => Some(true),
                SdKbtSnapshots::None => None,
            };
            assert_eq!(sd_kbt.is_draft_08(std::rc::Rc::new(sha2::Sha256::default())), expected, "{snapshot:?}");
        }
    }

    /// Previous versions encoded an empty 'sd_claims' instead of omitting it
    #[test]
    #[cfg(feature = "backward")]
    fn should_ignore_empty_sd_claims() {
        for legacy in [
            include_str!("verifier/fixtures/sd-kbt-none-ed25519-empty-sd-claims.hex"),
            include_str!("verifier/fixtures/sd-kbt-none-ed25519-draft08-empty-sd-claims.hex"),
        ] {
            let sd_kbt = hex::decode(legacy.trim()).unwrap();
            sd_kbt_verification::<CustomTokenClaims>(&sd_kbt).unwrap();
        }
    }

    fn sd_kbt_verification<T: Select>(sd_kbt: &[u8]) -> anyhow::Result<()> {
        let mut rng = dernged::Rng::default();
        let issuer_signing_key = ed25519_dalek::SigningKey::generate(&mut rng);
        let cks = CoseKeySet::builder().with(&issuer_signing_key.verifying_key())?.build();
        let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rng);

        let verifier = HybridVerifier::<T, NoClaims>::default();
        let params = VerifierParams {
            expected_subject: "https://example.com/alice.smith",
            sd_cwt_time_verification: TimeVerification {
                verify_exp: false,
                verify_iat: false,
                verify_nbf: false,
            },
            sd_kbt_time_verification: TimeVerification {
                verify_exp: false,
                verify_iat: false,
                verify_nbf: false,
            },
            ..Default::default()
        };
        verifier.verify_sd_kbt(sd_kbt, &params, Some(&(&holder_signing_key.verifying_key()).try_into()?), &cks)?;

        Ok(())
    }
}
