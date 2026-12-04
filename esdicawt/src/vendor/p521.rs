use crate::coset::{self, iana, iana::EnumI64 as _};
use ciborium::Value;
use cose_key::{
    CoseKeyError,
    confirmation::{CoseKeyConfirmationError, KeyConfirmation},
};

/// Byte length of a P-521 field element, hence of each coordinate of a point
const COORDINATE_LEN: usize = 66;

/// A P-521 verifying key usable in a 'cnf' claim.
///
/// `cose-key` cannot represent P-521 keys yet, and the orphan rule forbids implementing its conversions on
/// [`p521::ecdsa::VerifyingKey`] here: this wrapper carries them instead, as a COSE_Key of type EC2 on curve P-521.
#[derive(Debug, Clone)]
pub struct P521VerifyingKey {
    key: p521::ecdsa::VerifyingKey,
    /// uncompressed SEC1 encoding, as some verifiers compare holder keys through their bytes
    sec1: Box<[u8]>,
}

impl P521VerifyingKey {
    pub const fn inner(&self) -> &p521::ecdsa::VerifyingKey {
        &self.key
    }
}

impl From<p521::ecdsa::VerifyingKey> for P521VerifyingKey {
    fn from(key: p521::ecdsa::VerifyingKey) -> Self {
        let sec1 = key.to_sec1_point(false).as_bytes().into();
        Self { key, sec1 }
    }
}

impl PartialEq for P521VerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key
    }
}

impl AsRef<[u8]> for P521VerifyingKey {
    fn as_ref(&self) -> &[u8] {
        &self.sec1
    }
}

impl signature::Verifier<p521::ecdsa::Signature> for P521VerifyingKey {
    fn verify(&self, msg: &[u8], signature: &p521::ecdsa::Signature) -> Result<(), signature::Error> {
        self.key.verify(msg, signature)
    }
}

/// See <https://www.rfc-editor.org/rfc/rfc9053.html#section-7.1.1>
impl TryFrom<&P521VerifyingKey> for KeyConfirmation {
    type Error = CoseKeyConfirmationError;

    fn try_from(vk: &P521VerifyingKey) -> Result<Self, Self::Error> {
        let point = vk.key.to_sec1_point(false);
        let (x, y) = (point.x().ok_or(CoseKeyError::MissingPoint("x"))?, point.y().ok_or(CoseKeyError::MissingPoint("y"))?);
        let key = coset::CoseKeyBuilder::new_ec2_pub_key(iana::EllipticCurve::P_521, x.to_vec(), y.to_vec())
            .algorithm(iana::Algorithm::ES512)
            .build();
        Ok(Self::CoseKey(key.into()))
    }
}

/// Only when [KeyConfirmation] is a [KeyConfirmation::CoseKey] of type EC2 on curve P-521
impl TryFrom<&KeyConfirmation> for P521VerifyingKey {
    type Error = CoseKeyConfirmationError;

    fn try_from(cnf: &KeyConfirmation) -> Result<Self, Self::Error> {
        let KeyConfirmation::CoseKey(key) = cnf else {
            return Err(CoseKeyConfirmationError::NotCoseKey);
        };
        if key.kty != coset::KeyType::Assigned(iana::KeyType::EC2) {
            return Err(CoseKeyError::InvalidKty.into());
        }
        match &key.alg {
            None | Some(coset::Algorithm::Assigned(iana::Algorithm::ES512)) => {}
            Some(coset::Algorithm::Assigned(alg)) => return Err(CoseKeyError::InvalidAlg(iana::Algorithm::ES512, *alg).into()),
            Some(alg) => return Err(CoseKeyError::UnknownAlg(alg.clone()).into()),
        }
        let param = |label: iana::Ec2KeyParameter| key.params.iter().find_map(|(l, v)| (*l == coset::Label::Int(label.to_i64())).then_some(v));
        match param(iana::Ec2KeyParameter::Crv) {
            Some(Value::Integer(crv)) if i128::from(*crv) == i128::from(iana::EllipticCurve::P_521.to_i64()) => {}
            Some(Value::Integer(crv)) => return Err(CoseKeyError::UnknownCurve(i64::try_from(*crv).unwrap_or(i64::MAX)).into()),
            _ => return Err(CoseKeyError::MissingCrv.into()),
        }
        let coordinate = |label: iana::Ec2KeyParameter, name: &'static str| match param(label) {
            Some(Value::Bytes(c)) if c.len() == COORDINATE_LEN => Ok(c.as_slice()),
            Some(Value::Bytes(c)) => Err(CoseKeyError::InvalidKeyLength(COORDINATE_LEN, c.len())),
            _ => Err(CoseKeyError::MissingPoint(name)),
        };
        let (x, y) = (coordinate(iana::Ec2KeyParameter::X, "x")?, coordinate(iana::Ec2KeyParameter::Y, "y")?);

        // uncompressed SEC1 point: 0x04 || x || y
        let mut sec1 = Vec::with_capacity(1 + 2 * COORDINATE_LEN);
        sec1.push(0x04);
        sec1.extend_from_slice(x);
        sec1.extend_from_slice(y);
        // cose-key has no error for an invalid P-521 point (it does for P-256 & P-384), hence this approximation
        let key = p521::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| CoseKeyError::MissingPoint("x, y on curve P-521"))?;
        Ok(key.into())
    }
}

super::cose_keys!(
    signer: p521::ecdsa::SigningKey,
    verifier: P521VerifyingKey,
    signature: p521::ecdsa::Signature,
    alg: ES512
);

super::vendor_issuer!(
    /// Issues SD-CWTs signed with ECDSA over P-521 (`p521`)
    ///
    /// `cose-key` cannot represent P-521 keys yet, so neither a `CoseKeySet` of this issuer nor the verification of its
    /// SD-CWTs are available
    P521Issuer,
    signer: p521::ecdsa::SigningKey,
    default_hasher: sha2::Sha512
);

super::vendor_holder!(
    /// Presents SD-CWTs with SD-KBTs signed with ECDSA over P-521 (`p521`)
    ///
    /// Bind an SD-CWT to it with `KeyConfirmation::try_from(holder.verifier())`
    P521Holder,
    signer: p521::ecdsa::SigningKey,
    verifier: P521VerifyingKey,
    default_hasher: sha2::Sha512
);
