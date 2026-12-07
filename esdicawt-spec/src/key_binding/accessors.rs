use crate::{COSE_HEADER_KCWT, CustomClaims, EsdicawtSpecError, EsdicawtSpecResult, Select, issuance::SdCwtIssued, key_binding::KbtCwt};
use ciborium::Value;

impl<
    IssuerPayloadClaims: Select,
    PayloadClaims: CustomClaims,
    IssuerProtectedClaims: CustomClaims,
    IssuerUnprotectedClaims: CustomClaims,
    ProtectedClaims: CustomClaims,
    UnprotectedClaims: CustomClaims,
> KbtCwt<IssuerPayloadClaims, PayloadClaims, IssuerProtectedClaims, IssuerUnprotectedClaims, ProtectedClaims, UnprotectedClaims>
{
    /// Get the SD-CWT wrapped by this SD-KBT
    pub fn sd_cwt(&self) -> EsdicawtSpecResult<&SdCwtIssued<IssuerPayloadClaims, IssuerProtectedClaims, IssuerUnprotectedClaims>> {
        Ok(&self.protected.to_value()?.kcwt)
    }

    /// Get the SD-CWT wrapped by this SD-KBT
    pub fn generic_sd_cwt(&self) -> EsdicawtSpecResult<SdCwtIssued<Value, IssuerProtectedClaims, IssuerUnprotectedClaims>> {
        let sd_kbt_protected = self.protected.upcast_value()?;
        let kcwt = sd_kbt_protected
            .into_map()?
            .into_iter()
            .find_map(|(k, v)| matches!(k, Value::Integer(i) if i == COSE_HEADER_KCWT.into()).then_some(v))
            .ok_or(EsdicawtSpecError::ImplementationError("Invalid SD-KBT, missing kcwt"))?;

        let sd_cwt = kcwt.deserialized::<SdCwtIssued<Value, IssuerProtectedClaims, IssuerUnprotectedClaims>>();

        #[cfg(feature = "backward")]
        let sd_cwt = sd_cwt.or_else(|_| {
            kcwt.deserialized::<crate::key_binding::InlinedCbor<SdCwtIssued<Value, IssuerProtectedClaims, IssuerUnprotectedClaims>>>()?
                .try_into_value()
        });

        #[allow(clippy::needless_question_mark)]
        Ok(sd_cwt?)
    }

    /// Whether this SD-KBT comes from a draft-08 implementation, which either:
    /// * wrapped the 'kcwt' in a bstr instead of inlining the SD-CWT
    /// * or computed the Redacted Claim Hashes over the raw disclosure instead of wrapping it in a bstr. Since the whole
    ///   SD-CWT uses the same one, only the first disclosure is checked.
    ///
    /// `None` when the 'kcwt' is inlined and there is no disclosure to tell. `hasher` is the one of the 'sd_alg' of the SD-CWT.
    #[cfg(feature = "backward")]
    pub fn is_draft_08(&self, hasher: std::rc::Rc<dyn digest::DynDigest>) -> Option<bool> {
        use crate::{blinded_claims::SaltedEntry, redacted_claims::ToRedacted as _};

        let kcwt_is_bstr = self
            .protected
            .upcast_value()
            .ok()?
            .into_map()
            .ok()?
            .into_iter()
            .any(|(k, v)| matches!(k, Value::Integer(i) if i == COSE_HEADER_KCWT.into()) && v.is_bytes());
        if kcwt_is_bstr {
            return Some(true);
        }

        let disclosures = self.disclosures().ok()??;
        let first = disclosures.iter().next().transpose().ok()??;

        // the Redacted Claim Hash is either in the payload or nested in another disclosure
        let payload = self.sd_cwt().ok()?.payload.upcast_value().ok()?;
        let mut values = vec![&payload];
        for disclosure in disclosures.iter() {
            match disclosure.ok()? {
                SaltedEntry::Claim(claim) => values.push(&claim.value),
                SaltedEntry::Element(element) => values.push(&element.value),
                SaltedEntry::Decoy(_) => {}
            }
        }

        // Whether `digest` is a Redacted Claim Key or a Redacted Claim Element at any depth of `value`
        fn contains_redacted_hash(value: &Value, digest: &[u8]) -> bool {
            let is_digest = |v: &Value| matches!(v, Value::Bytes(b) if b == digest);
            match value {
                Value::Tag(crate::REDACTED_CLAIM_ELEMENT_TAG, v) => is_digest(v),
                Value::Tag(_, v) => contains_redacted_hash(v, digest),
                Value::Array(array) => array.iter().any(|v| contains_redacted_hash(v, digest)),
                Value::Map(map) => map.iter().any(|(k, v)| match k {
                    Value::Simple(crate::CWT_LABEL_REDACTED_TAG) => matches!(v, Value::Array(hashes) if hashes.iter().any(is_digest)),
                    _ => contains_redacted_hash(v, digest),
                }),
                _ => false,
            }
        }

        let is_redacted = |digest: &[u8]| values.iter().any(|v| contains_redacted_hash(v, digest));

        if is_redacted(&first.to_redacted_detached_hasher(hasher.clone()).ok()?) {
            Some(false)
        } else if is_redacted(&first.old_to_redacted_detached_hasher(hasher).ok()?) {
            Some(true)
        } else {
            None
        }
    }

    /// SD-KBT expiration, different from SD-CWT one !!!
    pub fn exp(&self) -> EsdicawtSpecResult<Option<u64>> {
        unix_time("exp", self.payload.to_value()?.expiration)
    }

    /// SD-KBT issued at, different from SD-CWT one !!!
    pub fn iat(&self) -> EsdicawtSpecResult<Option<u64>> {
        unix_time("iat", self.payload.to_value()?.iat_or_cti.iat())
    }

    /// SD-KBT CWT ID, different from SD-CWT one !!!
    pub fn cti(&self) -> EsdicawtSpecResult<Option<&[u8]>> {
        Ok(self.payload.to_value()?.iat_or_cti.cti())
    }

    /// SD-KBT not before, different from SD-CWT one !!!
    pub fn nbf(&self) -> EsdicawtSpecResult<Option<u64>> {
        unix_time("nbf", self.payload.to_value()?.not_before)
    }

    /// SD-KBT audience, different from SD-CWT one !!!
    pub fn audience(&self) -> EsdicawtSpecResult<&str> {
        Ok(&self.payload.to_value()?.audience)
    }

    /// SD-KBT client nonce, different from SD-CWT one !!!
    pub fn client_nonce(&self) -> EsdicawtSpecResult<Option<&[u8]>> {
        Ok(self.payload.to_value()?.cnonce.as_deref().map(|b| &b[..]))
    }

    /// Signature algorithm of the SD-KBT, not the SD-CWT one !!!
    pub fn alg(&self) -> Option<coset::iana::Algorithm> {
        match *self.protected.to_value().ok()?.alg {
            coset::Algorithm::Assigned(alg) => Some(alg),
            _ => None,
        }
    }

    #[cfg(feature = "status")]
    pub fn status(&self) -> EsdicawtSpecResult<Option<status_list::StatusClaim>> {
        Ok(self.sd_cwt()?.status())
    }
}

/// Time claims are signed integers, a negative one does not fit
fn unix_time(claim: &'static str, time: Option<i64>) -> EsdicawtSpecResult<Option<u64>> {
    time.map(|t| u64::try_from(t).map_err(|_| EsdicawtSpecError::NegativeTime(claim))).transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_reject_negative_time() {
        assert_eq!(unix_time("iat", None).unwrap(), None);
        assert_eq!(unix_time("iat", Some(0)).unwrap(), Some(0));
        assert_eq!(unix_time("iat", Some(i64::MAX)).unwrap(), Some(i64::MAX as u64));
        assert!(matches!(unix_time("iat", Some(-1)), Err(EsdicawtSpecError::NegativeTime("iat"))));
    }
}
