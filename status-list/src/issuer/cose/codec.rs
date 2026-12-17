use crate::{
    CborExt, Status, StatusList,
    issuer::{StatusListToken, StatusListTokenBuilder, cose::MEDIATYPE_STATUS_LIST_CWT},
};
use ciborium::Value;
use coset::Label;
use coset::{
    Algorithm, AsCborValue, CborSerializable, TaggedCborSerializable,
    cwt::{ClaimName, Timestamp},
    iana::CwtClaimName,
};

impl<St: Status> serde::Serialize for StatusListToken<St> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::Error as _;

        let mut protected_builder = coset::HeaderBuilder::new();
        if let Some(alg) = self.alg {
            protected_builder = protected_builder.algorithm(alg);
        }
        let protected = protected_builder
            .value(coset::iana::HeaderParameter::ObjectContentType as i64, Value::Text(MEDIATYPE_STATUS_LIST_CWT.to_string()))
            .build();

        let mut unprotected_builder = coset::HeaderBuilder::new();
        if let Some(kid) = self.key_id.clone() {
            unprotected_builder = unprotected_builder.key_id(kid);
        }
        let unprotected = unprotected_builder.build();

        let status_list = self
            .status_list
            .to_cbor_value()
            .map_err(|e| S::Error::custom(format!("Could not serialize status list because {e:?}")))?;

        let mut payload = coset::cwt::ClaimsSetBuilder::new()
            .subject(self.sub.to_string())
            .issued_at(Timestamp::WholeSeconds(self.iat))
            .claim(CwtClaimName::StatusList, status_list);

        if let Some(exp) = self.exp {
            payload = payload.expiration_time(Timestamp::WholeSeconds(exp));
        }

        if let Some(ttl) = self.ttl {
            payload = payload.claim(CwtClaimName::Ttl, Timestamp::WholeSeconds(ttl as i64).to_cbor_value().map_err(S::Error::custom)?)
        }

        let mut payload = payload.build();
        // the claims this crate does not parse into a dedicated field are re-emitted instead of
        // being dropped, as allowed by draft-ietf-oauth-status-list-21 §5.2
        payload.rest.extend(self.extra.iter().cloned());
        let payload = payload.to_vec().map_err(S::Error::custom)?;

        let value = coset::CoseSign1Builder::new()
            .protected(protected)
            .unprotected(unprotected)
            .payload(payload)
            .signature(self.signature.to_vec())
            .build()
            .to_cbor_value()
            .map_err(S::Error::custom)?;

        ciborium::tag::RequireExact::<_, { <coset::CoseSign1 as TaggedCborSerializable>::TAG }>(value).serialize(serializer)
    }
}

impl<'de, S: Status> serde::Deserialize<'de> for StatusListToken<S> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;

        let mut builder = StatusListTokenBuilder::default();

        let value = <Value as serde::Deserialize>::deserialize(deserializer)?;
        let Value::Tag(<coset::CoseSign1 as TaggedCborSerializable>::TAG, value) = value else {
            return Err(D::Error::custom("Invalid CoseSign1, should be tagged"));
        };
        let sign1 = coset::CoseSign1::from_cbor_value(*value).map_err(D::Error::custom)?;

        // draft-ietf-oauth-status-list-21 §5.2: the protected header MUST contain the `type` claim
        // (label 16), either as the "application/statuslist+cwt" media type, or as its registered
        // CoAP Content-Format ID (an unsigned integer) as defined in RFC 9596. A missing or
        // unexpected type makes the token non-conformant: reject it outright.
        let type_header = sign1.protected.header.rest.iter().find_map(|(l, v)| match l {
            Label::Int(l) if *l == coset::iana::HeaderParameter::ObjectContentType as i64 => Some(v),
            _ => None,
        });
        match type_header {
            Some(Value::Text(t)) if t == MEDIATYPE_STATUS_LIST_CWT => {}
            // CoAP Content-Format ID of "application/statuslist+cwt": unsigned integer (major type 0)
            Some(Value::Integer(content_format)) if *content_format >= 0i64.into() => {}
            _ => {
                return Err(D::Error::custom(
                    "Invalid CoseSign1, the protected header must carry claim 16 (type) as \
                     \"application/statuslist+cwt\" or as its CoAP Content-Format ID",
                ));
            }
        }

        sign1.protected.header.alg.inspect(|alg| {
            if let Algorithm::Assigned(alg) = alg {
                builder.alg(*alg);
            }
        });

        if !sign1.unprotected.key_id.is_empty() {
            builder.key_id(sign1.unprotected.key_id);
        }

        if let Some(payload) = &sign1.payload {
            let mut claim_set = coset::cwt::ClaimsSet::from_slice(payload).map_err(D::Error::custom)?;
            if let Some(sub) = &claim_set.subject {
                builder.sub(sub.parse().map_err(D::Error::custom)?);
            }
            if let Some(Timestamp::WholeSeconds(iat)) = &claim_set.issued_at {
                builder.iat(*iat);
            }
            if let Some(Timestamp::WholeSeconds(exp)) = &claim_set.expiration_time {
                builder.exp(*exp);
            }
            let mut extra = vec![];
            for v in claim_set.rest.drain(..) {
                match v {
                    (ClaimName::Assigned(CwtClaimName::Ttl), Value::Integer(ttl)) => {
                        builder.ttl(ttl.try_into().map_err(D::Error::custom)?);
                    }
                    (ClaimName::Assigned(CwtClaimName::StatusList), value) => {
                        let status_list = StatusList::<S>::from_cbor_value(&value).map_err(D::Error::custom)?;
                        builder.status_list(status_list);
                    }
                    // unknown claims are kept so that they survive a round-trip, as allowed by
                    // draft-ietf-oauth-status-list-21 §5.2 ("The CWT MAY contain other claims")
                    v => extra.push(v),
                }
            }
            builder.extra(extra);
        }
        builder.signature(sign1.signature.into());

        builder.build().map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RawStatus, StatusList};

    wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

    #[test]
    #[wasm_bindgen_test::wasm_bindgen_test]
    fn should_roundtrip() {
        let status_list = StatusList::<RawStatus<1>>::from_slice(&[0xB9, 0xA3], Some("https://agg.com".parse().unwrap()));
        let input = StatusListToken {
            alg: Some(coset::iana::Algorithm::EdDSA),
            key_id: None,
            sub: "https://sub.com".parse().unwrap(),
            iat: 40,
            exp: Some(41),
            ttl: Some(42),
            status_list,
            // draft-ietf-oauth-status-list-21 §5.2: "The CWT MAY contain other claims", they must
            // survive a round-trip instead of being dropped
            extra: vec![(coset::cwt::ClaimName::Text("meaning_of_life".into()), ciborium::Value::Text("42".into()))],
            signature: b"signature".to_vec().into(),
        };

        let ser = input.to_cbor_bytes().unwrap();

        coset::CoseSign1::from_tagged_slice(&ser).unwrap();

        let output = StatusListToken::from_cbor_bytes(&ser).unwrap();
        assert_eq!(input, output);
        assert_eq!(output.extra, input.extra);
    }

    // draft-ietf-oauth-status-list-21 §5.2: a Status List Token without a (valid) claim 16 in its
    // protected header MUST be rejected
    #[test]
    #[wasm_bindgen_test::wasm_bindgen_test]
    fn should_reject_wrong_type_header() {
        let status_list = StatusList::<RawStatus<1>>::from_slice(&[0xB9, 0xA3], None);
        let input = StatusListToken {
            alg: Some(coset::iana::Algorithm::EdDSA),
            key_id: None,
            sub: "https://sub.com".parse().unwrap(),
            iat: 40,
            exp: Some(41),
            ttl: Some(42),
            status_list,
            extra: vec![],
            signature: b"signature".to_vec().into(),
        };
        let ser = input.to_cbor_bytes().unwrap();

        // 1. claim 16 stripped entirely
        let token = coset::CoseSign1::from_tagged_slice(&ser).unwrap();
        let stripped = coset::CoseSign1Builder::new()
            .protected(coset::HeaderBuilder::new().algorithm(coset::iana::Algorithm::EdDSA).build())
            .unprotected(token.unprotected.clone())
            .payload(token.payload.clone().unwrap_or_default())
            .signature(token.signature)
            .build()
            .to_tagged_vec()
            .unwrap();
        assert!(stripped != ser); // sanity: we changed the token
        assert!(StatusListToken::<RawStatus<1>>::from_cbor_bytes(&stripped).is_err());
    }

    // draft-ietf-oauth-status-list-21 §5.2 with RFC 9596: claim 16 as a CoAP Content-Format ID
    // (unsigned integer) MUST be accepted
    #[test]
    #[wasm_bindgen_test::wasm_bindgen_test]
    fn should_accept_coap_content_format() {
        let status_list = StatusList::<RawStatus<1>>::from_slice(&[0xB9, 0xA3], None);
        let input = StatusListToken {
            alg: Some(coset::iana::Algorithm::EdDSA),
            key_id: None,
            sub: "https://sub.com".parse().unwrap(),
            iat: 40,
            exp: Some(41),
            ttl: Some(42),
            status_list,
            extra: vec![],
            signature: b"signature".to_vec().into(),
        };
        let ser = input.to_cbor_bytes().unwrap();
        let token = coset::CoseSign1::from_tagged_slice(&ser).unwrap();

        // swap the text media type for a compact CoAP Content-Format ID (RFC 9596)
        let coap = {
            let mut protected = token.protected.header.clone();
            let idx = protected
                .rest
                .iter()
                .position(|(l, _)| matches!(l, coset::Label::Int(l) if *l == coset::iana::HeaderParameter::ObjectContentType as i64))
                .unwrap();
            if let Some((_, content_format)) = protected.rest.get_mut(idx) {
                *content_format = Value::Integer(27000i64.into());
            }
            coset::CoseSign1Builder::new()
                .protected(protected)
                .unprotected(token.unprotected.clone())
                .payload(token.payload.clone().unwrap())
                .signature(token.signature.clone())
                .build()
                .to_tagged_vec()
                .unwrap()
        };

        // the integer form decodes fine
        let output = StatusListToken::<RawStatus<1>>::from_cbor_bytes(&coap).unwrap();
        assert_eq!(input, output);

        // but a negative integer is not a valid Content-Format ID
        let negative = {
            let mut protected = token.protected.header.clone();
            let idx = protected
                .rest
                .iter()
                .position(|(l, _)| matches!(l, coset::Label::Int(l) if *l == coset::iana::HeaderParameter::ObjectContentType as i64))
                .unwrap();
            if let Some((_, content_format)) = protected.rest.get_mut(idx) {
                *content_format = Value::Integer((-1i64).into());
            }
            coset::CoseSign1Builder::new()
                .protected(protected)
                .unprotected(token.unprotected.clone())
                .payload(token.payload.clone().unwrap())
                .signature(token.signature)
                .build()
                .to_tagged_vec()
                .unwrap()
        };
        assert!(StatusListToken::<RawStatus<1>>::from_cbor_bytes(&negative).is_err());
    }
}
