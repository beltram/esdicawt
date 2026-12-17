use crate::{Status, StatusBits};

/// Just an u8 with the right bounds for representing a Status
#[derive(Default, Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct RawStatus<const B: usize>(pub u8);

impl<const B: usize> Status for RawStatus<B> {
    const BITS: StatusBits = StatusBits::from_raw(B);

    fn is_valid(&self) -> bool {
        self.0 == 0
    }

    fn iter() -> impl Iterator<Item = Self> {
        (0..=Self::BITS.mask()).map(Self)
    }
}
impl<const B: usize> From<RawStatus<B>> for u8 {
    fn from(s: RawStatus<B>) -> Self {
        s.0
    }
}
impl<const B: usize> From<u8> for RawStatus<B> {
    fn from(s: u8) -> Self {
        Self(s)
    }
}

/// see https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-7.1
#[derive(Default, Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum OauthStatus {
    #[default]
    Valid,
    Invalid,
    Suspended,
    /// The Status Type value 0x03 and Status Type values in the range 0x0C until 0x0F are
    /// permanently reserved as application specific. All other Status Type values are reserved
    /// for future registration. The raw value is preserved instead of being collapsed into one
    /// variant since processing of these values is application specific
    Reserved(u8),
}

impl Status for OauthStatus {
    const BITS: StatusBits = StatusBits::from_raw(2);

    fn is_valid(&self) -> bool {
        matches!(self, Self::Valid)
    }

    fn iter() -> impl Iterator<Item = Self> {
        // the values reachable in a 2-bit StatusList: the 3 registered ones plus 0x03
        [Self::Valid, Self::Invalid, Self::Suspended, Self::Reserved(0x03)].into_iter()
    }
}

impl From<OauthStatus> for u8 {
    fn from(s: OauthStatus) -> Self {
        match s {
            OauthStatus::Valid => 0x00,
            OauthStatus::Invalid => 0x01,
            OauthStatus::Suspended => 0x02,
            OauthStatus::Reserved(raw) => raw,
        }
    }
}

impl From<u8> for OauthStatus {
    fn from(s: u8) -> Self {
        match s {
            0x00 => Self::Valid,
            0x01 => Self::Invalid,
            0x02 => Self::Suspended,
            raw => Self::Reserved(raw),
        }
    }
}

impl Status for u8 {
    const BITS: StatusBits = StatusBits::One;

    fn is_valid(&self) -> bool {
        *self == 0
    }

    fn iter() -> impl Iterator<Item = Self> {
        [0, 1].into_iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

    #[test]
    #[wasm_bindgen_test::wasm_bindgen_test]
    fn reserved_statuses_preserve_their_raw_value() {
        // 0x03 is the application-specific Status Type value reachable in a 2-bit StatusList
        assert_eq!(OauthStatus::from(0x03), OauthStatus::Reserved(0x03));
        assert_eq!(u8::from(OauthStatus::Reserved(0x03)), 0x03);
        assert!(!OauthStatus::Reserved(0x03).is_valid());

        // higher values (8-bit StatusLists, private-range values) are preserved as-is
        assert_eq!(OauthStatus::from(0xC0), OauthStatus::Reserved(0xC0));
        assert_eq!(u8::from(OauthStatus::Reserved(0xC0)), 0xC0);
    }
}
