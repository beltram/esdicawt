use crate::{signature_verifier::SignatureVerifierError, time::CwtTimeError};
use esdicawt_spec::SdHashAlg;

pub type SdCwtVerifierResult<T, CustomError> = Result<T, SdCwtVerifierError<CustomError>>;

#[derive(Debug, thiserror::Error)]
pub enum SdCwtVerifierError<CustomError: Send + Sync> {
    #[error("Expected sub to be '{expected}' but was '{actual}'")]
    SubMismatch { expected: String, actual: String },
    #[error("Expected issuer to be '{expected}' but was '{actual}'")]
    IssuerMismatch { expected: String, actual: String },
    #[error("Expected audience to be '{expected}' but was '{actual}'")]
    AudienceMismatch { expected: String, actual: String },
    #[error("Expected SD-KBT audience to be one of {expected:?} but was '{actual}'")]
    KbtAudienceMismatch { expected: Vec<String>, actual: String },
    #[error("Expected cnonce to be '{expected:x?}' but was '{actual:x?}'")]
    CnonceMismatch { expected: Vec<u8>, actual: Vec<u8> },
    #[error("Signature encoding error")]
    SignatureEncodingError,
    #[error("Signature verification error: {0}")]
    SignatureError(#[from] signature::Error),
    #[error(transparent)]
    CborSerializeError(#[from] ciborium::ser::Error<std::io::Error>),
    #[error(transparent)]
    CborDeserializeError(#[from] ciborium::de::Error<std::io::Error>),
    #[error(transparent)]
    CborValueError(#[from] ciborium::value::Error),
    #[error(transparent)]
    CoseError(#[from] esdicawt_spec::reexports::coset::CoseError),
    #[error(transparent)]
    SpecError(#[from] esdicawt_spec::EsdicawtSpecError),
    #[error("Invalid SD-CWT")]
    InvalidSdCwt,
    #[error(transparent)]
    KeyConfirmationError(#[from] cose_key::confirmation::CoseKeyConfirmationError),
    #[error(transparent)]
    IssuerSignatureValidationError(#[from] SignatureVerifierError),
    #[error(transparent)]
    TimeError(#[from] CwtTimeError),
    #[error(transparent)]
    Infallible(#[from] std::convert::Infallible),
    #[error("The type of Key Confirmation in the SD-CWT is not supported")]
    UnsupportedKeyConfirmation,
    #[error("The Key Confirmation in the SD-KBT is not the expected one")]
    UnexpectedKeyConfirmation,
    #[error("The 'alg' of the SD-KBT is not the one of the Key Confirmation in the SD-CWT")]
    KeyConfirmationAlgorithmMismatch,
    // FIXME: have tests enforcing this
    #[error("Disclosure hash collision")]
    DisclosureHashCollision,
    #[error("OrphanDisclosure")]
    OrphanDisclosure,
    #[cfg(feature = "status")]
    #[error(transparent)]
    // boxed to keep [SdCwtVerifierError] below the large-error size clippy complains about
    StatusError(Box<SdCwtStatusVerifierError>),
    #[error("SD-CWT MUST NOT contain duplicate map keys")]
    DuplicateMapKeys,
    #[error("Malformed SD-CWT because {0}")]
    MalformedSdCwt(&'static str),
    #[error("The claim {0:?} must not be redacted")]
    MustNotBeRedacted(esdicawt_spec::SdCwtClaim),
    #[error("No hasher configured by the holder for sd_alg: {0:?}")]
    HasherNotFound(SdHashAlg),
    #[error(transparent)]
    CustomError(CustomError),
    #[error("{0}")]
    ImplementationError(&'static str),
}

#[cfg(feature = "status")]
impl<CustomError: Send + Sync> From<SdCwtStatusVerifierError> for SdCwtVerifierError<CustomError> {
    fn from(e: SdCwtStatusVerifierError) -> Self {
        Self::StatusError(Box::new(e))
    }
}

#[cfg(feature = "status")]
#[derive(Debug, thiserror::Error)]
pub enum SdCwtStatusVerifierError {
    #[error("Status not found at {0:?}")]
    StatusNotFound(url::Url),
    #[error("Status at index {0} was not found at {1:?}")]
    StatusIndexNotFound(status_list::BitIndex, url::Url),
    #[error("Status for this token was deemed not valid at {0:?}")]
    StatusInvalid(url::Url),
    /// It's okay to differentiate from [StatusInvalid], the StatusList is public so this cannot be used as an oracle
    #[error("Status index out of bounds at {0:?}")]
    IndexOutOfBounds(url::Url),
    /// The `sub` (subject) claim of the Status List Token MUST be equal to the `uri` claim of the
    /// Referenced Token's `status_list` (draft-ietf-oauth-status-list-21 §5.2 and §8.3)
    #[error("Status List Token subject {sub:?} does not match the Referenced Token's status_list uri {uri:?}")]
    SubjectUriMismatch { sub: url::Url, uri: url::Url },
    #[error(transparent)]
    InvalidStatusTokenSignature(#[from] SignatureVerifierError),
}
