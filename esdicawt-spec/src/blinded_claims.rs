use super::{CwtAny, EsdicawtSpecError, Salt, SdCwtClaim};
use crate::{EsdicawtSpecResult, inlined_cbor::InlinedCbor, redacted_claims::ToRedacted};
use ciborium::Value;
use serde::ser::SerializeSeq;
use std::rc::Rc;
use std::{borrow::Cow, collections::HashMap};

mod lazy_redacted;

pub use lazy_redacted::LazyRedacted;

#[derive(Clone, Eq, PartialEq, serde_tuple::Serialize_tuple, serde_tuple::Deserialize_tuple)]
pub struct SaltedElement<T: CwtAny> {
    pub salt: Salt,
    pub value: T,
}

impl<T: CwtAny> ToRedacted for SaltedElement<T> {}

impl<T: CwtAny> std::fmt::Debug for SaltedElement<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Ok(value) = self.value.to_cbor_value() {
            write!(f, "{value:?}")
        } else {
            write!(f, "???")
        }
    }
}

#[derive(Debug, Clone, serde_tuple::Serialize_tuple)]
pub struct SaltedElementRef<'a, T: CwtAny> {
    pub salt: Salt,
    pub value: &'a T,
}

impl<'a, T: CwtAny> ToRedacted for SaltedElementRef<'a, T> {}

// Do not change the order of the claims !!!
#[derive(Clone, Eq, PartialEq, serde_tuple::Serialize_tuple, serde_tuple::Deserialize_tuple)]
pub struct SaltedClaim<T: CwtAny> {
    pub salt: Salt,
    pub value: T,
    pub name: SdCwtClaim,
}

impl<T: CwtAny> ToRedacted for SaltedClaim<T> {}

impl<T: CwtAny> std::fmt::Debug for SaltedClaim<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Ok(value) = self.value.to_cbor_value() {
            write!(f, "{:?}: {value:?} [{:?}]", self.name, self.salt)
        } else {
            write!(f, "{:?}: ??? [{:?}]", self.name, self.salt)
        }
    }
}

// Do not change the order of the claims !!!
#[derive(Debug, Clone, serde_tuple::Serialize_tuple)]
pub struct SaltedClaimRef<'a, T: CwtAny> {
    pub salt: Salt,
    pub value: &'a T,
    pub name: &'a SdCwtClaim,
}

impl<'a, T: CwtAny> ToRedacted for SaltedClaimRef<'a, T> {}

/// A decoy disclosure, a single element array containing only a salt
#[derive(Debug, Clone, Copy, Eq, PartialEq, serde_tuple::Serialize_tuple, serde_tuple::Deserialize_tuple)]
pub struct Decoy {
    pub salt: Salt,
}

impl ToRedacted for Decoy {}

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum SaltedEntry<T: CwtAny> {
    Claim(SaltedClaim<T>),
    Element(SaltedElement<T>),
    Decoy(Decoy),
}

impl<T: CwtAny> SaltedEntry<T> {
    pub fn upcast(self) -> EsdicawtSpecResult<SaltedEntry<Value>> {
        Ok(match self {
            Self::Claim(SaltedClaim { salt, value, name }) => SaltedEntry::<Value>::Claim(SaltedClaim {
                salt,
                value: value.to_cbor_value()?,
                name,
            }),
            Self::Element(SaltedElement { salt, value }) => SaltedEntry::<Value>::Element(SaltedElement {
                salt,
                value: value.to_cbor_value()?,
            }),
            Self::Decoy(salt) => SaltedEntry::<Value>::Decoy(salt),
        })
    }

    pub fn salt(&self) -> Salt {
        match self {
            Self::Claim(SaltedClaim { salt, .. }) | Self::Element(SaltedElement { salt, .. }) | Self::Decoy(Decoy { salt }) => *salt,
        }
    }

    pub fn value(&self) -> Option<&T> {
        match self {
            Self::Claim(SaltedClaim { value, .. }) | Self::Element(SaltedElement { value, .. }) => Some(value),
            Self::Decoy(_) => None,
        }
    }

    pub fn name(&self) -> Option<&SdCwtClaim> {
        match self {
            Self::Claim(SaltedClaim { name, .. }) => Some(name),
            _ => None,
        }
    }
}

impl<T: CwtAny> ToRedacted for SaltedEntry<T> {}

impl<T: CwtAny> serde::Serialize for SaltedEntry<T> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Claim(SaltedClaim { salt, name, value }) => {
                let mut array = serializer.serialize_seq(Some(3))?;
                array.serialize_element(salt)?;
                array.serialize_element(value)?;
                array.serialize_element(name)?;
                array.end()
            }
            Self::Element(SaltedElement { salt, value }) => {
                let mut array = serializer.serialize_seq(Some(2))?;
                array.serialize_element(salt)?;
                array.serialize_element(value)?;
                array.end()
            }
            Self::Decoy(decoy) => decoy.serialize(serializer),
        }
    }
}

impl<'de, T: CwtAny> serde::Deserialize<'de> for SaltedEntry<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SaltedVisitor<T: CwtAny>(core::marker::PhantomData<T>);

        impl<'de, T: CwtAny> serde::de::Visitor<'de> for SaltedVisitor<T> {
            type Value = SaltedEntry<T>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                write!(formatter, "a salted disclosure")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                use serde::de::Error as _;

                let salt = seq.next_element::<Salt>()?.ok_or_else(|| A::Error::custom("Missing salt in salted"))?;
                let value = seq.next_element::<T>()?;
                let name = seq.next_element::<SdCwtClaim>()?;

                Ok(match (salt, value, name) {
                    (salt, None, None) => SaltedEntry::Decoy(Decoy { salt }),
                    (salt, Some(value), None) => SaltedEntry::Element(SaltedElement { salt, value }),
                    (salt, Some(value), Some(name)) => SaltedEntry::Claim(SaltedClaim { salt, value, name }),
                    _ => return Err(A::Error::custom("Invalid disclosure")),
                })
            }
        }

        deserializer.deserialize_seq(SaltedVisitor(Default::default()))
    }
}

impl<T: CwtAny> From<SaltedClaim<T>> for SaltedEntry<T> {
    fn from(v: SaltedClaim<T>) -> Self {
        Self::Claim(v)
    }
}

impl<T: CwtAny> From<SaltedElement<T>> for SaltedEntry<T> {
    fn from(v: SaltedElement<T>) -> Self {
        Self::Element(v)
    }
}

impl<T: CwtAny> From<Decoy> for SaltedEntry<T> {
    fn from(v: Decoy) -> Self {
        Self::Decoy(v)
    }
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(untagged, bound = "T: CwtAny")]
pub enum SaltedEntryRef<'a, T: CwtAny> {
    Claim(SaltedClaimRef<'a, T>),
    Element(SaltedElementRef<'a, T>),
    Decoy(Decoy),
}

impl<'a, T: CwtAny> ToRedacted for SaltedEntryRef<'a, T> {}

impl<'a, T: CwtAny> From<SaltedClaimRef<'a, T>> for SaltedEntryRef<'a, T> {
    fn from(v: SaltedClaimRef<'a, T>) -> Self {
        Self::Claim(v)
    }
}

impl<'a, T: CwtAny> From<SaltedElementRef<'a, T>> for SaltedEntryRef<'a, T> {
    fn from(v: SaltedElementRef<'a, T>) -> Self {
        Self::Element(v)
    }
}

impl<T: CwtAny> From<Decoy> for SaltedEntryRef<'_, T> {
    fn from(v: Decoy) -> Self {
        Self::Decoy(v)
    }
}

impl<'a, T: CwtAny> From<SaltedEntryRef<'a, T>> for SaltedEntry<T> {
    fn from(s: SaltedEntryRef<'a, T>) -> Self {
        match s {
            SaltedEntryRef::Claim(SaltedClaimRef { salt, value, name }) => Self::Claim(SaltedClaim {
                salt,
                value: value.to_owned(),
                name: name.to_owned(),
            }),
            SaltedEntryRef::Element(SaltedElementRef { salt, value }) => Self::Element(SaltedElement { salt, value: value.to_owned() }),
            SaltedEntryRef::Decoy(decoy) => Self::Decoy(decoy),
        }
    }
}

impl<'a, T: CwtAny> From<&'a SaltedEntry<T>> for SaltedEntryRef<'a, T> {
    fn from(s: &'a SaltedEntry<T>) -> Self {
        match s {
            SaltedEntry::Claim(SaltedClaim { salt, value, name }) => Self::Claim(SaltedClaimRef { salt: *salt, value, name }),
            SaltedEntry::Element(SaltedElement { salt, value }) => Self::Element(SaltedElementRef { salt: *salt, value }),
            SaltedEntry::Decoy(decoy) => Self::Decoy(*decoy),
        }
    }
}

#[derive(Default, Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SaltedArray(Vec<InlinedCbor<SaltedEntry<Value>>>);

impl SaltedArray {
    pub fn new() -> Self {
        Self(Vec::with_capacity(0))
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self(Vec::with_capacity(capacity))
    }

    /// Adds the item to the array
    pub fn push_ref_bytes<'a, T: CwtAny + 'a>(&'a mut self, salted: impl Into<SaltedEntryRef<'a, T>>) -> EsdicawtSpecResult<()> {
        self.0.push(SaltedEntry::from(salted.into()).upcast()?.into());
        Ok(())
    }

    /// Adds the item to the array and returns its Redacted Claim Hash, encoding the item only once
    pub fn push_digested<'a, H: digest::Digest, T: CwtAny + 'a>(&mut self, salted: impl Into<SaltedEntryRef<'a, T>>) -> EsdicawtSpecResult<Vec<u8>> {
        let mut raw = vec![];
        ciborium::into_writer(&salted.into(), &mut raw)?;
        let bstr = seabored::serde::to_vec(&serde_bytes::Bytes::new(&raw))?;
        self.0.push(InlinedCbor::from_bytes(raw));
        Ok(H::digest(&bstr).to_vec())
    }

    pub fn iter(&self) -> impl Iterator<Item = EsdicawtSpecResult<&SaltedEntry<Value>>> + '_ {
        self.0.iter().map(InlinedCbor::to_value)
    }

    pub fn take_into_iter(self) -> impl Iterator<Item = EsdicawtSpecResult<SaltedEntry<Value>>> {
        self.0.into_iter().map(InlinedCbor::try_into_value)
    }

    /// Returns a salted with all the digests already computed to avoid doing it many times
    pub fn digested<H: digest::Digest>(&self) -> EsdicawtSpecResult<SaltedArrayHashing<'_>> {
        self.digested_with(|bytes| H::digest(bytes).to_vec())
    }

    /// Returns a salted with all the digests already computed to avoid doing it many times
    pub fn digested_detached_hasher(&self, hasher: &Rc<dyn digest::DynDigest>) -> EsdicawtSpecResult<SaltedArrayHashing<'_>> {
        let mut hasher = hasher.box_clone();
        self.digested_with(|bytes| {
            hasher.update(bytes);
            hasher.finalize_reset().into_vec()
        })
    }

    /// Digests are computed over the disclosures bytes as received, not over a re-encoding of their decoded value
    fn digested_with(&self, mut digest: impl FnMut(&[u8]) -> Vec<u8>) -> EsdicawtSpecResult<SaltedArrayHashing<'_>> {
        #[cfg(not(feature = "backward"))]
        let expected_len = self.0.len();
        #[cfg(feature = "backward")]
        let expected_len = self.0.len() * 2;

        let mut digested = HashMap::with_capacity(expected_len);
        for salted_entry in &self.0 {
            let raw = salted_entry.to_bytes()?;
            let value = Cow::Borrowed(salted_entry.to_value()?);

            // the old digest was computed over the raw bytes without wrapping them in a bstr
            #[cfg(feature = "backward")]
            digested.insert(digest(raw), value.clone());

            let bstr = seabored::serde::to_vec(&serde_bytes::Bytes::new(raw))?;
            digested.insert(digest(&bstr), value);
        }

        if digested.len() != expected_len {
            return Err(EsdicawtSpecError::DuplicateDisclosure);
        }
        Ok(SaltedArrayHashing::SaltedArrayWithDigests(digested))
    }

    /// Returns a salted array with room to dynamically insert the digest of each salted to cache it
    pub fn to_verify(&self) -> EsdicawtSpecResult<SaltedArrayHashing<'_>> {
        Ok(SaltedArrayHashing::SaltedArrayToVerify(
            self.iter()
                .map(|d| match d {
                    Ok(salted) => Ok((Default::default(), Cow::Borrowed(salted))),
                    Err(e) => Err(e),
                })
                .collect::<EsdicawtSpecResult<Vec<_>>>()?,
        ))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl From<Vec<InlinedCbor<SaltedEntry<Value>>>> for SaltedArray {
    fn from(value: Vec<InlinedCbor<SaltedEntry<Value>>>) -> Self {
        Self(value)
    }
}

impl std::ops::Deref for SaltedArray {
    type Target = Vec<InlinedCbor<SaltedEntry<Value>>>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for SaltedArray {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

pub type SaltedArrayWithDigests<'a> = HashMap<Vec<u8>, GenericSaltedEntry<'a>>;
pub type SaltedArrayToVerify<'a> = Vec<(GenericSaltedEntry<'a>, LazyRedacted)>;

#[derive(Debug, Clone)]
pub enum SaltedArrayHashing<'a> {
    SaltedArrayWithDigests(HashMap<Vec<u8>, GenericSaltedEntry<'a>>),
    SaltedArrayToVerify(Vec<(LazyRedacted, GenericSaltedEntry<'a>)>),
}

type GenericSaltedEntry<'a> = Cow<'a, SaltedEntry<Value>>;

impl<'a> SaltedArrayHashing<'a> {
    pub fn len(&self) -> usize {
        match self {
            Self::SaltedArrayWithDigests(m) => m.len(),
            Self::SaltedArrayToVerify(v) => v.len(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn values(&'a self) -> Box<dyn Iterator<Item = &'a GenericSaltedEntry<'a>> + 'a> {
        match self {
            Self::SaltedArrayWithDigests(m) => Box::new(m.values()),
            Self::SaltedArrayToVerify(v) => Box::new(v.iter().map(|(_, v)| v)),
        }
    }

    pub fn get_unchecked(&'a self, k: &[u8]) -> Option<&'a GenericSaltedEntry<'a>> {
        match self {
            Self::SaltedArrayWithDigests(m) => m.get(k),
            Self::SaltedArrayToVerify(v) => v.iter().find_map(|(r, se)| {
                #[cfg(feature = "backward")]
                {
                    r.get().and_then(|(new, old)| if new == k || old == k { Some(se) } else { None })
                }

                #[cfg(not(feature = "backward"))]
                {
                    r.get().and_then(|b| if b == k { Some(se) } else { None })
                }
            }),
        }
    }

    pub fn get<H: digest::Digest>(&'a self, k: &[u8]) -> Option<&'a GenericSaltedEntry<'a>> {
        match self {
            Self::SaltedArrayWithDigests(m) => m.get(k),
            Self::SaltedArrayToVerify(v) => v.iter().find_map(|(r, se)| {
                r.or_init::<H>(se.as_ref());

                #[cfg(feature = "backward")]
                {
                    r.get().and_then(|(new, old)| if new == k || old == k { Some(se) } else { None })
                }

                #[cfg(not(feature = "backward"))]
                {
                    r.get().and_then(|b| if b == k { Some(se) } else { None })
                }
            }),
        }
    }

    pub fn get_lazy(&'a self, key: &[u8], hasher: &Rc<dyn digest::DynDigest>) -> Option<&'a GenericSaltedEntry<'a>> {
        match self {
            Self::SaltedArrayWithDigests(m) => m.get(key),
            Self::SaltedArrayToVerify(v) => v.iter().find_map(|(r, se)| {
                r.or_init_detached_hasher(se.as_ref(), hasher);
                #[cfg(feature = "backward")]
                {
                    r.get().and_then(|(new, old)| (new == key || old == key).then_some(se))
                }
                #[cfg(not(feature = "backward"))]
                {
                    r.get().and_then(|k| (k == key).then_some(se))
                }
            }),
        }
    }

    #[allow(dead_code)]
    pub fn remove(&mut self, key: &[u8]) -> Option<GenericSaltedEntry<'a>> {
        match self {
            Self::SaltedArrayWithDigests(m) => m.remove(key),
            Self::SaltedArrayToVerify(v) => v
                .iter()
                .position(|(r, _)| {
                    #[cfg(feature = "backward")]
                    {
                        r.get().map(|(new, old)| new == key || old == key).unwrap_or_default()
                    }
                    #[cfg(not(feature = "backward"))]
                    {
                        r.get().map(|k| k == key).unwrap_or_default()
                    }
                })
                .map(|pos| v.swap_remove(pos))
                .map(|(_, se)| se),
        }
    }

    pub fn remove_lazy(&mut self, key: &[u8], hasher: &Rc<dyn digest::DynDigest>) -> Option<GenericSaltedEntry<'a>> {
        match self {
            Self::SaltedArrayWithDigests(m) => m.remove(key),
            Self::SaltedArrayToVerify(v) => v
                .iter()
                .position(|(r, se)| {
                    r.or_init_detached_hasher(se.as_ref(), hasher);
                    #[cfg(feature = "backward")]
                    {
                        r.get().map(|(new, old)| new == key || old == key).unwrap_or_default()
                    }
                    #[cfg(not(feature = "backward"))]
                    {
                        r.get().map(|k| k == key).unwrap_or_default()
                    }
                })
                .map(|pos| v.swap_remove(pos))
                .map(|(_, se)| se),
        }
    }

    /// Single-pass counterpart of calling [`Self::remove_lazy`] once per key of `keys`: the entries are hashed at most
    /// once each and scanned only once, instead of being rescanned for every key.
    ///
    /// Every entry whose digest is one of `keys` is removed from the array, until the first one for which `is_match`
    /// returns `true`, which is removed as well and then returned.
    pub fn remove_lazy_where<M>(&mut self, keys: &[&[u8]], hasher: &Rc<dyn digest::DynDigest>, mut is_match: M) -> Option<GenericSaltedEntry<'a>>
    where
        M: FnMut(&SaltedEntry<Value>) -> bool,
    {
        let digests = keys.iter().copied().collect::<std::collections::HashSet<_>>();
        match self {
            Self::SaltedArrayWithDigests(m) => keys.iter().filter_map(|key| m.remove(*key)).find(|entry| is_match(entry.as_ref())),
            Self::SaltedArrayToVerify(v) => {
                let mut idx = 0;
                while let Some((r, se)) = v.get(idx) {
                    r.or_init_detached_hasher(se.as_ref(), hasher);
                    let in_keys = r.get().is_some_and(|digests_of_entry| {
                        #[cfg(feature = "backward")]
                        {
                            let (new, old) = digests_of_entry;
                            digests.contains(new.as_slice()) || digests.contains(old.as_slice())
                        }
                        #[cfg(not(feature = "backward"))]
                        {
                            digests.contains(digests_of_entry.as_slice())
                        }
                    });
                    if !in_keys {
                        idx += 1;
                        continue;
                    }
                    let (_, entry) = v.swap_remove(idx);
                    if is_match(entry.as_ref()) {
                        return Some(entry);
                    }
                    // the swapped-in element has not been checked yet, so `idx` is not advanced
                }
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // see https://datatracker.ietf.org/doc/html/draft-ietf-spice-sd-cwt-08#name-sha-256-hash-of-inspector_l
    #[test]
    fn should_verify_spec_salted_claim_example() {
        let salt = "bae611067bb823486797da1ebbb52f83";
        let salt = Salt(hex::decode(salt).unwrap().try_into().unwrap());
        let value = "ABCD-123456".to_string();
        let name = SdCwtClaim::Int(501);

        let salted_claim = SaltedClaim { salt, value, name };
        let salted_entry = SaltedEntry::Claim(salted_claim);
        let redacted_claim_hash = salted_entry.to_redacted::<sha2::Sha256>().unwrap();
        assert_eq!(hex::encode(&*redacted_claim_hash), "af375dc3fba1d082448642c00be7b2f7bb05c9d8fb61cfc230ddfdfb4616a693");
    }

    // see https://datatracker.ietf.org/doc/html/draft-ietf-spice-sd-cwt#name-decoy-digests
    #[test]
    fn decoy_should_be_a_single_element_array() {
        let salt = Salt(hex::decode("c1069bc056e234d64f58baff8a7b776b").unwrap().try_into().unwrap());
        let decoy = Decoy { salt };
        let expected = "8150c1069bc056e234d64f58baff8a7b776b";

        let entry = SaltedEntry::<Value>::Decoy(decoy);
        let entry_ref = SaltedEntryRef::<Value>::Decoy(decoy);
        assert_eq!(hex::encode(decoy.to_cbor_bytes().unwrap()), expected);
        assert_eq!(hex::encode(entry.to_cbor_bytes().unwrap()), expected);
        let mut entry_ref_bytes = vec![];
        ciborium::ser::into_writer(&entry_ref, &mut entry_ref_bytes).unwrap();
        assert_eq!(hex::encode(entry_ref_bytes), expected);

        // all have the same digest, the one of the decoy in the spec's example
        let digest = "3f80963a1246b412d6567f2a5ca446fd19a01dd8cfc291bed69e8c575c5abfb8";
        assert_eq!(hex::encode(&*decoy.to_redacted::<sha2::Sha256>().unwrap()), digest);
        assert_eq!(hex::encode(&*entry.to_redacted::<sha2::Sha256>().unwrap()), digest);
        assert_eq!(hex::encode(&*entry_ref.to_redacted::<sha2::Sha256>().unwrap()), digest);

        // roundtrip
        let bytes = hex::decode(expected).unwrap();
        assert_eq!(Decoy::from_cbor_bytes(&bytes).unwrap(), decoy);
        assert_eq!(SaltedEntry::<Value>::from_cbor_bytes(&bytes).unwrap(), entry);

        // a disclosure is only a decoy when it contains nothing but a salt
        let element = SaltedEntry::Element(SaltedElement { salt, value: Value::Bool(true) }).to_cbor_bytes().unwrap();
        std::assert_matches!(SaltedEntry::<Value>::from_cbor_bytes(&element).unwrap(), SaltedEntry::Element(_));
    }
}
