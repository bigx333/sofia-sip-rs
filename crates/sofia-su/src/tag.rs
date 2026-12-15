//! Typed tag lists for option and parameter passing.
//!
//! Upstream Sofia represents extensible function arguments as varargs lists
//! of tag pointers and integer values.  That representation depends on C
//! varargs and raw pointers, so this crate exposes the same idea as a
//! typed, owned map-like list: each [`TagKey`] carries a phantom Rust type,
//! while values are stored in the owned [`TagValue`] enum.

use std::any::TypeId;
use std::fmt;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;

use crate::time::SuTime;

/// Typed key identifying one tag entry.
///
/// Keys are zero-sized and inexpensive to copy.  Equality includes both
/// the textual name and the Rust value type, preventing accidental
/// collisions between two subsystems that reuse a name for different data.
#[derive(PartialEq, Eq, Hash)]
pub struct TagKey<T: 'static> {
    name: &'static str,
    marker: PhantomData<fn() -> T>,
}

impl<T: 'static> TagKey<T> {
    /// Creates a typed key with a stable textual name.
    pub const fn new(name: &'static str) -> Self {
        Self {
            name,
            marker: PhantomData,
        }
    }

    /// Returns the stable textual name.
    pub const fn name(&self) -> &'static str {
        self.name
    }

    fn untyped(&self) -> TagKeyId {
        TagKeyId {
            name: self.name,
            type_id: TypeId::of::<T>(),
            type_name: std::any::type_name::<T>(),
        }
    }
}

impl<T: 'static> Clone for TagKey<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: 'static> Copy for TagKey<T> {}

impl<T: 'static> fmt::Debug for TagKey<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TagKey")
            .field("name", &self.name)
            .field("type", &std::any::type_name::<T>())
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct TagKeyId {
    name: &'static str,
    type_id: TypeId,
    type_name: &'static str,
}

/// Owned value stored in a [`TagList`].
///
/// `Null` corresponds to Sofia's terminating/null tag value.  `Skip` is
/// retained for filtered/copied lists where an entry should be ignored by
/// downstream consumers.
#[derive(Clone, Debug, PartialEq)]
pub enum TagValue {
    /// Null/missing value.
    Null,
    /// Entry should be skipped by consumers.
    Skip,
    /// Boolean value.
    Bool(bool),
    /// Signed integer value.
    I64(i64),
    /// Unsigned integer value.
    U64(u64),
    /// Pointer-sized unsigned integer value.
    Usize(usize),
    /// Owned UTF-8 string value.
    String(String),
    /// Owned binary value using the workspace's standard `Bytes` type.
    Bytes(Bytes),
    /// Socket address value.
    SocketAddr(SocketAddr),
    /// Sofia timestamp value.
    SuTime(SuTime),
    /// Duration value.
    Duration(Duration),
}

impl TagValue {
    /// Returns true for [`TagValue::Null`].
    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    /// Returns true for [`TagValue::Skip`].
    pub fn is_skip(&self) -> bool {
        matches!(self, Self::Skip)
    }

    /// Returns a boolean value when present.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }

    /// Returns a signed integer value when present.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::I64(value) => Some(*value),
            _ => None,
        }
    }

    /// Returns an unsigned integer value when present.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::U64(value) => Some(*value),
            _ => None,
        }
    }

    /// Returns a string value when present.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(value) => Some(value),
            _ => None,
        }
    }

    /// Returns binary data when present.
    pub fn as_bytes(&self) -> Option<&Bytes> {
        match self {
            Self::Bytes(value) => Some(value),
            _ => None,
        }
    }
}

/// Conversion trait connecting a typed key to its representation in
/// [`TagValue`].
///
/// Implementations are provided for the primitive and protocol-oriented
/// types represented by the enum.
pub trait TagValueType: Sized + 'static {
    /// Converts this value into a tag value.
    fn into_tag_value(self) -> TagValue;
    /// Attempts to extract this type from a tag value.
    fn from_tag_value(value: &TagValue) -> Option<Self>;
}

impl TagValueType for () {
    fn into_tag_value(self) -> TagValue {
        TagValue::Null
    }

    fn from_tag_value(value: &TagValue) -> Option<Self> {
        matches!(value, TagValue::Null).then_some(())
    }
}

impl TagValueType for bool {
    fn into_tag_value(self) -> TagValue {
        TagValue::Bool(self)
    }

    fn from_tag_value(value: &TagValue) -> Option<Self> {
        value.as_bool()
    }
}

macro_rules! signed_tag_type {
    ($($ty:ty),* $(,)?) => {
        $(
            impl TagValueType for $ty {
                fn into_tag_value(self) -> TagValue {
                    TagValue::I64(i64::from(self))
                }

                fn from_tag_value(value: &TagValue) -> Option<Self> {
                    value.as_i64().and_then(|value| <$ty>::try_from(value).ok())
                }
            }
        )*
    };
}

macro_rules! unsigned_tag_type {
    ($($ty:ty),* $(,)?) => {
        $(
            impl TagValueType for $ty {
                fn into_tag_value(self) -> TagValue {
                    TagValue::U64(u64::from(self))
                }

                fn from_tag_value(value: &TagValue) -> Option<Self> {
                    value.as_u64().and_then(|value| <$ty>::try_from(value).ok())
                }
            }
        )*
    };
}

signed_tag_type!(i8, i16, i32, i64);
unsigned_tag_type!(u8, u16, u32, u64);

impl TagValueType for isize {
    fn into_tag_value(self) -> TagValue {
        TagValue::I64(self as i64)
    }

    fn from_tag_value(value: &TagValue) -> Option<Self> {
        value.as_i64().and_then(|value| isize::try_from(value).ok())
    }
}

impl TagValueType for usize {
    fn into_tag_value(self) -> TagValue {
        TagValue::Usize(self)
    }

    fn from_tag_value(value: &TagValue) -> Option<Self> {
        match value {
            TagValue::Usize(value) => Some(*value),
            _ => None,
        }
    }
}

impl TagValueType for String {
    fn into_tag_value(self) -> TagValue {
        TagValue::String(self)
    }

    fn from_tag_value(value: &TagValue) -> Option<Self> {
        value.as_str().map(str::to_owned)
    }
}

impl TagValueType for Bytes {
    fn into_tag_value(self) -> TagValue {
        TagValue::Bytes(self)
    }

    fn from_tag_value(value: &TagValue) -> Option<Self> {
        value.as_bytes().cloned()
    }
}

impl TagValueType for SocketAddr {
    fn into_tag_value(self) -> TagValue {
        TagValue::SocketAddr(self)
    }

    fn from_tag_value(value: &TagValue) -> Option<Self> {
        match value {
            TagValue::SocketAddr(value) => Some(*value),
            _ => None,
        }
    }
}

impl TagValueType for SuTime {
    fn into_tag_value(self) -> TagValue {
        TagValue::SuTime(self)
    }

    fn from_tag_value(value: &TagValue) -> Option<Self> {
        match value {
            TagValue::SuTime(value) => Some(*value),
            _ => None,
        }
    }
}

impl TagValueType for Duration {
    fn into_tag_value(self) -> TagValue {
        TagValue::Duration(self)
    }

    fn from_tag_value(value: &TagValue) -> Option<Self> {
        match value {
            TagValue::Duration(value) => Some(*value),
            _ => None,
        }
    }
}

/// Borrowed view of one entry in a [`TagList`].
#[derive(Clone, Copy, Debug)]
pub struct TagEntry<'a> {
    /// Stable textual key name.
    pub name: &'static str,
    /// Rust type name associated with the key.
    pub type_name: &'static str,
    /// Stored value.
    pub value: &'a TagValue,
}

/// Ordered, owned collection of typed tag entries.
///
/// Unlike a `HashMap`, iteration preserves insertion order.  Inserting the
/// same typed key again replaces its value in place.  Different Rust types
/// using the same textual name are distinct keys.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TagList {
    entries: Vec<(TagKeyId, TagValue)>,
}

impl TagList {
    /// Creates an empty tag list.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty list with space for at least `capacity` entries.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Vec::with_capacity(capacity),
        }
    }

    /// Number of entries in insertion order.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns true when the list is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Inserts or replaces a typed value.
    ///
    /// Returns the previous typed value when the key was already present.
    pub fn insert<T>(&mut self, key: TagKey<T>, value: T) -> Option<T>
    where
        T: TagValueType,
    {
        let key_id = key.untyped();
        let value = value.into_tag_value();
        if let Some((_, old)) = self
            .entries
            .iter_mut()
            .find(|(entry_key, _)| *entry_key == key_id)
        {
            let old = std::mem::replace(old, value);
            return T::from_tag_value(&old);
        }
        self.entries.push((key_id, value));
        None
    }

    /// Inserts a null-valued tag.
    pub fn insert_null(&mut self, key: TagKey<()>) {
        self.insert(key, ());
    }

    /// Inserts a skip marker corresponding to upstream `TAG_SKIP`.
    pub fn insert_skip(&mut self, key: TagKey<()>) {
        let key_id = key.untyped();
        if let Some((_, old)) = self
            .entries
            .iter_mut()
            .find(|(entry_key, _)| *entry_key == key_id)
        {
            *old = TagValue::Skip;
        } else {
            self.entries.push((key_id, TagValue::Skip));
        }
    }

    /// Returns a cloned typed value for `key`, if present and type-correct.
    pub fn get<T>(&self, key: TagKey<T>) -> Option<T>
    where
        T: TagValueType,
    {
        let key_id = key.untyped();
        self.entries
            .iter()
            .find(|(entry_key, _)| *entry_key == key_id)
            .and_then(|(_, value)| T::from_tag_value(value))
    }

    /// Returns the raw value for a typed key.
    pub fn get_value<T>(&self, key: TagKey<T>) -> Option<&TagValue>
    where
        T: TagValueType,
    {
        let key_id = key.untyped();
        self.entries
            .iter()
            .find(|(entry_key, _)| *entry_key == key_id)
            .map(|(_, value)| value)
    }

    /// Returns true if the typed key is present.
    pub fn contains<T>(&self, key: TagKey<T>) -> bool
    where
        T: TagValueType,
    {
        self.get_value(key).is_some()
    }

    /// Removes a typed key and returns its typed value if present.
    pub fn remove<T>(&mut self, key: TagKey<T>) -> Option<T>
    where
        T: TagValueType,
    {
        let key_id = key.untyped();
        let index = self
            .entries
            .iter()
            .position(|(entry_key, _)| *entry_key == key_id)?;
        let (_, value) = self.entries.remove(index);
        T::from_tag_value(&value)
    }

    /// Iterates entries in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = TagEntry<'_>> {
        self.entries.iter().map(|(key, value)| TagEntry {
            name: key.name,
            type_name: key.type_name,
            value,
        })
    }

    /// Retains entries matching a predicate over name, type, and value.
    pub fn filter<F>(&mut self, mut predicate: F)
    where
        F: FnMut(&'static str, &'static str, &TagValue) -> bool,
    {
        self.entries
            .retain(|(key, value)| predicate(key.name, key.type_name, value));
    }

    /// Removes all entries whose value is [`TagValue::Skip`].
    pub fn remove_skipped(&mut self) {
        self.entries.retain(|(_, value)| !value.is_skip());
    }

    /// Returns a filtered copy in insertion order.
    pub fn filtered<F>(&self, mut predicate: F) -> Self
    where
        F: FnMut(&'static str, &'static str, &TagValue) -> bool,
    {
        let mut copy = self.clone();
        copy.filter(|name, type_name, value| predicate(name, type_name, value));
        copy
    }
}

impl<T> FromIterator<(TagKey<T>, T)> for TagList
where
    T: TagValueType,
{
    fn from_iter<I: IntoIterator<Item = (TagKey<T>, T)>>(iter: I) -> Self {
        let mut list = Self::new();
        for (key, value) in iter {
            list.insert(key, value);
        }
        list
    }
}
