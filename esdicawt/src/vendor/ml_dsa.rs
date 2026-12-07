//! ML-DSA (FIPS 204) in its deterministic variant with an empty context, as COSE mandates (see
//! [RFC 9964 section 5](https://www.rfc-editor.org/rfc/rfc9964#section-5)). Keys are COSE_Keys of type AKP.

use cose_key::{
    CoseKey, CoseKeyError,
    confirmation::{CoseKeyConfirmationError, KeyConfirmation},
};
use ml_dsa::{MlDsaParams, Signature, VerifyingKey};

/// An ML-DSA verifying key usable in a 'cnf' claim.
///
/// `cose-key` converts ML-DSA keys to and from COSE_Keys but not to and from a [`KeyConfirmation`], and the orphan rule
/// forbids implementing it here on [`ml_dsa::VerifyingKey`]: this wrapper carries it instead.
#[derive(Debug, Clone)]
pub struct MlDsaVerifyingKey<P: MlDsaParams>(VerifyingKey<P>);

impl<P: MlDsaParams> MlDsaVerifyingKey<P> {
    pub const fn inner(&self) -> &VerifyingKey<P> {
        &self.0
    }
}

impl<P: MlDsaParams> From<VerifyingKey<P>> for MlDsaVerifyingKey<P> {
    fn from(key: VerifyingKey<P>) -> Self {
        Self(key)
    }
}

impl<P: MlDsaParams> PartialEq for MlDsaVerifyingKey<P> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl<P: MlDsaParams> signature::Verifier<Signature<P>> for MlDsaVerifyingKey<P> {
    fn verify(&self, msg: &[u8], signature: &Signature<P>) -> Result<(), signature::Error> {
        self.0.verify(msg, signature)
    }
}

/// See <https://www.rfc-editor.org/rfc/rfc9964#section-3>
impl<P: MlDsaParams> TryFrom<&MlDsaVerifyingKey<P>> for KeyConfirmation
where
    for<'a> CoseKey: TryFrom<&'a VerifyingKey<P>, Error = CoseKeyError>,
{
    type Error = CoseKeyConfirmationError;

    fn try_from(vk: &MlDsaVerifyingKey<P>) -> Result<Self, Self::Error> {
        Ok(Self::CoseKey(CoseKey::try_from(&vk.0)?))
    }
}

/// Only when [KeyConfirmation] is a [KeyConfirmation::CoseKey] of type AKP for the same ML-DSA parameter set
impl<P: MlDsaParams> TryFrom<&KeyConfirmation> for MlDsaVerifyingKey<P>
where
    for<'a> VerifyingKey<P>: TryFrom<&'a CoseKey, Error = CoseKeyError>,
{
    type Error = CoseKeyConfirmationError;

    fn try_from(cnf: &KeyConfirmation) -> Result<Self, Self::Error> {
        let KeyConfirmation::CoseKey(key) = cnf else {
            return Err(CoseKeyConfirmationError::NotCoseKey);
        };
        Ok(Self(VerifyingKey::try_from(key)?))
    }
}

/// Declares the issuer, the status list issuer and the holder of an ML-DSA parameter set
macro_rules! ml_dsa {
    ($feature:literal, $params:ident, $alg:ident, $issuer:ident, $status_list_issuer:ident, $holder:ident, $hasher:ty) => {
        #[cfg(feature = $feature)]
        super::cose_keys!(
            signer: ml_dsa::SigningKey<ml_dsa::$params>,
            verifier: MlDsaVerifyingKey<ml_dsa::$params>,
            signature: ml_dsa::Signature<ml_dsa::$params>,
            alg: $alg
        );

        #[cfg(feature = $feature)]
        super::vendor_issuer!(
            #[doc = concat!("Issues SD-CWTs signed with ", $feature, " (`ml-dsa`)")]
            $issuer,
            signer: ml_dsa::SigningKey<ml_dsa::$params>,
            default_hasher: $hasher
        );

        #[cfg(feature = $feature)]
        super::vendor_status_list_issuer!(
            #[doc = concat!("Issues Status List Tokens signed with ", $feature, " (`ml-dsa`)")]
            $status_list_issuer,
            signer: ml_dsa::SigningKey<ml_dsa::$params>,
            default_hasher: $hasher
        );

        #[cfg(feature = $feature)]
        super::vendor_holder!(
            #[doc = concat!("Presents SD-CWTs with SD-KBTs signed with ", $feature, " (`ml-dsa`)")]
            $holder,
            signer: ml_dsa::SigningKey<ml_dsa::$params>,
            verifier: MlDsaVerifyingKey<ml_dsa::$params>
        );
    };
}

// the default hashers grow with the strength of the parameter sets (NIST security categories 2, 3 & 5, see FIPS 204
// Table 1), the way the defaults of P-256, P-384 & P-521 are SHA-256, SHA-384 & SHA-512
ml_dsa!("ml-dsa-44", MlDsa44, ML_DSA_44, MlDsa44Issuer, MlDsa44StatusListIssuer, MlDsa44Holder, sha2::Sha256);
ml_dsa!("ml-dsa-65", MlDsa65, ML_DSA_65, MlDsa65Issuer, MlDsa65StatusListIssuer, MlDsa65Holder, sha2::Sha384);
ml_dsa!("ml-dsa-87", MlDsa87, ML_DSA_87, MlDsa87Issuer, MlDsa87StatusListIssuer, MlDsa87Holder, sha2::Sha512);
