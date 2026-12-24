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

        Ok(kcwt.deserialized::<SdCwtIssued<Value, IssuerProtectedClaims, IssuerUnprotectedClaims>>()?)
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
