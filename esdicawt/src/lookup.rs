#![allow(dead_code)]

mod blanket;
mod model;

use crate::{
    spec::{CwtAny, EsdicawtSpecError, EsdicawtSpecResult, REDACTED_CLAIM_ELEMENT_TAG, blinded_claims::SaltedEntry, redacted_claims::RedactedClaimKeys},
    verifier::walk::walk_nested,
};
use ciborium::Value;
use esdicawt_spec::blinded_claims::SaltedArrayHashing;
pub use model::{Query, QueryElement};
use std::rc::Rc;

pub trait TokenQuery {
    fn query(&self, query: Query) -> EsdicawtSpecResult<Option<Value>>;
}

/// Allows reading claims in a SD-CWT even when they are redacted. `hasher` is the one of the 'sd_alg' of the SD-CWT
pub fn query(salted_array: &mut SaltedArrayHashing, payload: &Value, mut q: Query, hasher: Rc<dyn digest::DynDigest>) -> EsdicawtSpecResult<Option<Value>> {
    q.0.reverse();
    query_inner(salted_array, payload, q.0, hasher)
}

/// Allows reading claims in a SD-CWT even when they are redacted. `hasher` is the one of the 'sd_alg' of the SD-CWT
pub fn query_encoded(salted_array: &mut SaltedArrayHashing, payload: &Value, query_cbor: &[u8], hasher: Rc<dyn digest::DynDigest>) -> EsdicawtSpecResult<Option<Value>> {
    query(salted_array, payload, Query::from_cbor_bytes(query_cbor)?, hasher)
}

/// The hasher of the 'sd_alg' of a SD-CWT among the ones enabled by the features, otherwise the token's `Hasher`
fn sd_alg_hasher<H: digest::Digest + digest::FixedOutputReset + Clone + 'static>(sd_alg: crate::spec::SdHashAlg) -> Rc<dyn digest::DynDigest> {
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
    if let Some(hasher) = crate::default_digest(sd_alg) {
        return hasher;
    }
    let _ = sd_alg;
    Rc::new(H::new())
}

// recursion is as deep as the query is long
fn query_inner(salted_array: &mut SaltedArrayHashing, payload: &Value, mut query: Vec<QueryElement>, hasher: Rc<dyn digest::DynDigest>) -> EsdicawtSpecResult<Option<Value>> {
    let mut value = match query.pop() {
        Some(QueryElement::ClaimName(claim_name)) => {
            let map = payload.as_map().ok_or(EsdicawtSpecError::LookupError("Query label not in an map"))?;
            let name_label = claim_name.to_cbor_value()?;

            // check the presence in the payload
            match map.iter().find_map(|(k, v)| (k == &name_label).then(|| v.clone())) {
                Some(v) => v,
                None => {
                    // if not in the payload, we will look in the salted array
                    const RCKS_KEY: Value = Value::Simple(RedactedClaimKeys::CWT_LABEL);
                    let Some(rcks) = map
                        .iter()
                        .find_map(|(k, v)| (k == &RCKS_KEY).then_some(v))
                        .map(|v| v.deserialized::<RedactedClaimKeys>())
                        .transpose()?
                    else {
                        return Ok(None);
                    };

                    // the other claims of this mapping are not looked up any further, so they can be removed on the way
                    let Some(value) = rcks.0.iter().find_map(|rck| match salted_array.remove_lazy(rck, &hasher)?.into_owned() {
                        SaltedEntry::Claim(sc) if sc.name == claim_name => Some(sc.value),
                        _ => None,
                    }) else {
                        return Ok(None);
                    };
                    value
                }
            }
        }
        Some(QueryElement::Index(index)) => {
            let array = payload.as_array().ok_or(EsdicawtSpecError::LookupError("Query index not in an array"))?;
            match array.get(index) {
                Some(Value::Tag(REDACTED_CLAIM_ELEMENT_TAG, searched)) => {
                    let searched = searched.as_bytes().ok_or(EsdicawtSpecError::LookupError("Redacted claim element should be a bstr"))?;
                    match salted_array.remove_lazy(searched, &hasher).map(|found| found.into_owned()) {
                        Some(SaltedEntry::Element(se)) => se.value,
                        _ => return Ok(None),
                    }
                }
                Some(v) => v.clone(),
                None => return Ok(None),
            }
        }
        _ => return Ok(None),
    };
    match &query[..] {
        [] => {
            // the looked up value is never the payload root since the query is not empty
            walk_nested::<EsdicawtSpecError>(hasher, &mut value, salted_array).map_err(|e| match e {
                crate::SdCwtVerifierError::SpecError(e) => e,
                crate::SdCwtVerifierError::CborValueError(e) => e.into(),
                _ => EsdicawtSpecError::LookupError("Cannot apply the disclosures of the looked up claim"),
            })?;
            Ok(Some(value))
        }
        _ => query_inner(salted_array, &value, query, hasher),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Holder, HolderParams, Issuer, IssuerParams, Presentation, StatusParams, Verifier,
        spec::{CustomClaims, NoClaims, SdCwtClaim, Select, SelectExt, issuance::SdCwtIssued, key_binding::KbtCwt, sd, verified::KbtCwtVerified},
        vendor::{Ed25519Holder, Ed25519Issuer},
    };
    use ciborium::cbor;
    use cose_key::keyset::CoseKeySet;

    #[test]
    fn can_query_top_level_claim() {
        let (query, expected) = (vec!["a".into()], Some("b".into()));
        test(cbor!({"a" => "b", "c" => "d"}), &query, &expected, true, false);
        test(cbor!({sd!("a") => "b", "c" => "d"}), &query, &expected, true, true);
        test(cbor!({"a" => "b", sd!("c") => "d"}), &query, &expected, true, false);
        test(cbor!({sd!("a") => "b", sd!("c") => "d"}), &query, &expected, true, true);

        let (query, expected) = (vec!["c".into()], Some("d".into()));
        test(cbor!({"a" => "b", "c" => "d"}), &query, &expected, true, false);
        test(cbor!({sd!("a") => "b", "c" => "d"}), &query, &expected, true, false);
        test(cbor!({"a" => "b", sd!("c") => "d"}), &query, &expected, true, true);
        test(cbor!({sd!("a") => "b", sd!("c") => "d"}), &query, &expected, true, true);
    }

    #[test]
    fn can_query_lower_level_claim() {
        let query = vec!["a".into(), "b".into()];
        let expected = Some("c".into());

        test(cbor!({"a" => {"b" => "c", "d" => "e"}, "b" => 1234}), &query, &expected, true, false);
        test(cbor!({"a" => {sd!("b") => "c", "d" => "e"}, "b" => 1234}), &query, &expected, true, true);
    }

    #[test]
    fn can_query_top_level_array_index() {
        let query = vec!["a".into(), 2usize.into()];
        let expected = Some("d".into());

        test(cbor!({"a" => ["b", "c", "d", "e"], "b" => 1234}), &query, &expected, true, false);
        test(cbor!({"a" => ["b", "c", sd!("d"), "e"], "b" => 1234}), &query, &expected, true, true);
    }

    #[test]
    fn should_continue_unredacted_nested() {
        let query = vec!["a".into()];
        let expected = Some(cbor!(["b", "c", "d", "e"]).unwrap());

        test(cbor!({"a" => ["b", "c", "d", "e"], "b" => 1234}), &query, &expected, false, false);
        test(cbor!({"a" => ["b", "c", sd!("d"), "e"], "b" => 1234}), &query, &expected, false, true);
    }

    #[test]
    fn can_query_inside_array_index() {
        let query = vec!["a".into(), 1usize.into(), "b".into()];
        let expected = Some("d".into());

        test(cbor!({"a" => [{"b" => "c"}, {"b" => "d", "e" => "f"}], "b" => 1234}), &query, &expected, false, false);
        test(cbor!({"a" => [{"b" => "c"}, {sd!("b") => "d", "e" => "f"}], "b" => 1234}), &query, &expected, false, true);
    }

    #[test]
    fn can_query_nested_map_with_redacted_registered_claim() {
        let query = vec!["a".into()];
        let expected = Some(cbor!({"c" => "d", 1 => "b"}).unwrap());

        test(cbor!({"a" => {sd!(1) => "b", "c" => "d"}}), &query, &expected, false, true);
        test(cbor!({sd!("a") => {sd!(1) => "b", "c" => "d"}}), &query, &expected, false, true);
    }

    /// The looked up entry is redacted, within a map within a map, and it is or it contains a redacted registered claim
    #[test]
    fn can_query_redacted_entry_in_nested_nested_map() {
        // the looked up redacted entry is a registered claim
        let query = vec!["a".into(), "b".into(), 1i64.into()];
        let expected = Some("c".into());

        test(cbor!({"a" => {"b" => {sd!(1) => "c", "d" => "e"}}}), &query, &expected, true, true);
        test(cbor!({sd!("a") => {sd!("b") => {sd!(1) => "c", "d" => "e"}}}), &query, &expected, true, true);

        // the looked up redacted entry is a map with a redacted registered claim
        let query = vec!["a".into(), "b".into(), "c".into()];
        let expected = Some(cbor!({"f" => "g", 1 => "e"}).unwrap());

        test(
            cbor!({"a" => {"b" => {sd!("c") => {sd!(1) => "e", "f" => "g"}, "d" => "h"}}}),
            &query,
            &expected,
            false,
            true,
        );
        test(
            cbor!({sd!("a") => {sd!("b") => {sd!("c") => {sd!(1) => "e", "f" => "g"}, "d" => "h"}}}),
            &query,
            &expected,
            false,
            true,
        );
    }

    /// * simple_matching: query is for a simple type (int, tstr etc...) and not an array or map
    /// * contains_redacted: does the payload contains a redacted claim AS PART OF THE QUERY RESULT
    fn test(payload: Result<Value, ciborium::value::Error>, query: &[QueryElement], expected: &Option<Value>, simple_matching: bool, contains_redacted: bool) {
        let payload = payload.unwrap().select_none().unwrap();
        let (mut sd_cwt, holder_signing_key, issuer_verifying_key) = new_sd_cwt(payload);
        let mut sd_kbt = present_sd_kbt::<Value>(&sd_cwt.to_cbor_bytes().unwrap()[..], holder_signing_key, issuer_verifying_key);
        let sd_kbt_verified = verify::<Value>(&sd_kbt.to_cbor_bytes().unwrap(), issuer_verifying_key);

        assert_eq!(sd_cwt.query(query.to_vec().into()).unwrap(), expected.clone());
        assert_eq!(sd_kbt.query(query.to_vec().into()).unwrap(), expected.clone());
        if !contains_redacted {
            assert_eq!(sd_kbt_verified.query(query.to_vec().into()).unwrap(), expected.clone());
        } else if simple_matching {
            sd_cwt.disclosures_mut().unwrap().clear();
            assert_eq!(sd_cwt.query(query.to_vec().into()).unwrap(), None);

            sd_kbt.clear_disclosures().unwrap();
            assert_eq!(sd_kbt.query(query.to_vec().into()).unwrap(), None);
        }
    }

    /// The disclosures are hashed with the 'sd_alg' of the SD-CWT (SHA-256), not with the type's Hasher
    #[test]
    fn should_query_with_the_sd_alg_hasher() {
        let (sd_cwt, ..) = new_sd_cwt(cbor!({ sd!("a") => "b", "array" => [sd!("c")] }).unwrap());
        let sd_cwt = SdCwtIssued::<Value, sha2::Sha512>::from_cbor_bytes(&sd_cwt.to_cbor_bytes().unwrap()).unwrap();
        assert_eq!(sd_cwt.query(vec!["a".into()].into()).unwrap(), Some(cbor!("b").unwrap()));
        assert_eq!(sd_cwt.query(vec!["array".into(), QueryElement::Index(0)].into()).unwrap(), Some(cbor!("c").unwrap()));
    }

    #[test]
    fn query_element_deser_should_roundtrip() {
        let elements = [
            QueryElement::Index(42),
            QueryElement::ClaimName(SdCwtClaim::Int(42.into())),
            QueryElement::ClaimName(SdCwtClaim::Tstr("hello".into())),
        ];
        for e in elements {
            let r = QueryElement::from_cbor_bytes(&e.to_cbor_bytes().unwrap()).unwrap();
            assert_eq!(e, r);
        }
    }

    fn new_sd_cwt<T: Select>(payload: T) -> (SdCwtIssued<T, sha2::Sha256>, ed25519_dalek::SigningKey, ed25519_dalek::VerifyingKey) {
        let issuer_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());

        let issuer = Ed25519Issuer::<_>::new(issuer_signing_key.clone());

        let issue_params = IssuerParams {
            protected_claims: None,
            unprotected_claims: None,
            payload: Some(payload),
            issuer: "https://example.com/i/proton.me",
            subject: "https://example.com/u/alice.smith".into(),
            audience: Default::default(),
            cti: Default::default(),
            cnonce: Default::default(),
            expiry: None,
            with_not_before: true,
            with_issued_at: true,
            leeway: core::time::Duration::from_secs(1),
            key_location: "https://auth.proton.me/issuer.cwk",
            holder_confirmation_key: (&holder_signing_key.verifying_key()).try_into().unwrap(),
            artificial_time: None,
            status: StatusParams {
                status_list_bit_index: 0,
                uri: "https://example.com/statuslists/1".parse().unwrap(),
            },
        };
        let sd_cwt = issuer.issue_cwt(&mut rand::rng(), issue_params).unwrap();
        (sd_cwt, holder_signing_key, *issuer_signing_key.as_ref())
    }

    fn present_sd_kbt<T: Select>(sd_cwt: &[u8], holder_signing_key: ed25519_dalek::SigningKey, issuer_verifying_key: ed25519_dalek::VerifyingKey) -> KbtCwt<T, sha2::Sha256> {
        let holder = Ed25519Holder::<_>::new(holder_signing_key);

        let holder_params = HolderParams {
            presentation: Presentation::Full,
            audience: "",
            cnonce: None,
            iat_or_cti: crate::KbtIatOrCti::Iat {
                expiry: None,
                with_not_before: false,
                cti: None,
            },
            artificial_time: None,
            time_verification: Default::default(),
            leeway: Default::default(),
            extra_kbt_protected: None,
            extra_kbt_unprotected: None,
            extra_kbt_payload: None,
        };
        let sd_cwt = holder
            .verify_sd_cwt(sd_cwt, Default::default(), &CoseKeySet::builder().with(&issuer_verifying_key).unwrap().build())
            .unwrap();
        holder.new_presentation(sd_cwt, holder_params).unwrap()
    }

    fn verify<T: Select>(sd_kbt: &[u8], issuer_verifying_key: ed25519_dalek::VerifyingKey) -> KbtCwtVerified<T> {
        pub struct Ed25519Verifier<T: Select, U: CustomClaims = NoClaims> {
            pub _marker: core::marker::PhantomData<(T, U)>,
        }

        #[allow(clippy::new_without_default)]
        impl<T: Select, U: CustomClaims> Ed25519Verifier<T, U> {
            pub fn new() -> Self {
                Self { _marker: Default::default() }
            }
        }

        impl<T: Select, U: CustomClaims> Verifier for Ed25519Verifier<T, U> {
            type Error = std::convert::Infallible;
            type HolderVerifier = ed25519_dalek::VerifyingKey;
            type IssuerProtectedClaims = NoClaims;
            type IssuerUnprotectedClaims = NoClaims;
            type IssuerPayloadClaims = T;
            type KbtPayloadClaims = U;
            type KbtProtectedClaims = NoClaims;
            type KbtUnprotectedClaims = NoClaims;
        }
        let verifier = Ed25519Verifier::new();
        verifier
            .verify_sd_kbt(
                sd_kbt,
                &crate::VerifierParams {
                    expected_subject: "https://example.com/u/alice.smith",
                    ..Default::default()
                },
                None,
                &CoseKeySet::builder().with(&issuer_verifying_key).unwrap().build(),
            )
            .unwrap()
    }
}

#[cfg(test)]
mod backward {
    use super::*;
    use crate::{
        snapshots::{SdCwtSnapshots, SdKbtSnapshots},
        spec::{issuance::SdCwtIssued, key_binding::KbtCwt},
        verifier::claims::CustomTokenClaims,
    };
    use strum::IntoEnumIterator as _;

    #[test]
    fn should_work_with_snapshots() {
        for snapshot in SdKbtSnapshots::iter() {
            let sd_kbt = KbtCwt::<CustomTokenClaims, sha2::Sha256>::from_cbor_bytes(&snapshot.sd_kbt()).unwrap();
            match snapshot {
                #[cfg(feature = "backward")]
                SdKbtSnapshots::FullDraft08 => sd_kbt_queries(&sd_kbt),
                SdKbtSnapshots::Full => sd_kbt_queries(&sd_kbt),
                _ => Ok(()),
            }
            .inspect_err(|err: &anyhow::Error| panic!("'{snapshot:?}' failed because: {err:?}"))
            .unwrap();
        }
        for snapshot in SdCwtSnapshots::iter() {
            let sd_cwt = SdCwtIssued::<CustomTokenClaims, sha2::Sha256>::from_cbor_bytes(&snapshot.sd_cwt()).unwrap();
            match snapshot {
                #[cfg(feature = "backward")]
                SdCwtSnapshots::FullDraft08 => sd_cwt_queries(&sd_cwt),
                SdCwtSnapshots::Full => sd_cwt_queries(&sd_cwt),
                _ => Ok(()),
            }
            .inspect_err(|err: &anyhow::Error| panic!("'{snapshot:?}' failed because: {err:?}"))
            .unwrap();
        }
    }

    fn sd_kbt_queries(cwt: &impl TokenQuery) -> anyhow::Result<()> {
        assert_eq!(cwt.query(vec!["name".into()].into())?.unwrap(), "Alice Smith".into());
        assert_eq!(cwt.query(vec!["age".into()].into())?.unwrap(), 42.into());
        assert_eq!(
            cwt.query(vec!["array".into()].into())?.unwrap(),
            vec![Value::Text("apple".into()), Value::Text("orange".into())].into()
        );
        assert_eq!(cwt.query(vec!["array".into(), 0usize.into()].into())?.unwrap(), "apple".into());
        assert_eq!(cwt.query(vec!["array".into(), 1usize.into()].into())?.unwrap(), "orange".into());
        assert_eq!(cwt.query(vec!["map".into()].into())?.unwrap(), vec![("a".into(), "b".into())].into());
        assert_eq!(cwt.query(vec!["map".into(), "a".into()].into())?.unwrap(), "b".into());
        Ok(())
    }

    fn sd_cwt_queries(cwt: &impl TokenQuery) -> anyhow::Result<()> {
        assert_eq!(cwt.query(vec!["name".into()].into())?.unwrap(), "Alice Smith".into());
        assert_eq!(cwt.query(vec!["age".into()].into())?.unwrap(), 42.into());
        assert_eq!(
            cwt.query(vec!["numbers".into()].into())?.unwrap(),
            vec![Value::Integer(0.into()), Value::Integer(1.into()), Value::Integer(2.into())].into()
        );
        assert_eq!(cwt.query(vec!["numbers".into(), 0usize.into()].into())?.unwrap(), 0.into());
        assert_eq!(cwt.query(vec!["numbers".into(), 1usize.into()].into())?.unwrap(), 1.into());
        assert_eq!(cwt.query(vec!["numbers".into(), 2usize.into()].into())?.unwrap(), 2.into());
        assert_eq!(cwt.query(vec!["inner".into()].into())?.unwrap(), vec![("a".into(), "b".into())].into());
        assert_eq!(cwt.query(vec!["inner".into(), "a".into()].into())?.unwrap(), "b".into());
        Ok(())
    }
}
