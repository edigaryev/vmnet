use xpc::message::{self, DictionaryBuilder, ValueRef};

#[derive(Debug, Clone, PartialEq)]
pub enum XpcData {
    Uint64(u64),
    String(String),
    Bool(bool),
    Uuid(uuid::Uuid),
}

impl XpcData {
    /// Reads a value, or returns `None` if it's of a type that no parameter has.
    pub fn from_value(value: ValueRef<'_>) -> Option<Self> {
        match value {
            ValueRef::Uint64(value) => Some(Self::Uint64(value.value())),
            ValueRef::String(value) => Some(Self::String(value.to_string())),
            ValueRef::Bool(value) => Some(Self::Bool(value.value())),
            ValueRef::Uuid(value) => Some(Self::Uuid(uuid::Uuid::from_bytes(*value.as_bytes()))),
            _ => None,
        }
    }

    /// Adds the value to a dictionary that's being built.
    pub fn insert_into(self, dictionary: DictionaryBuilder, key: &str) -> DictionaryBuilder {
        match self {
            Self::Uint64(value) => dictionary.try_insert(key, value),
            Self::String(value) => dictionary.try_insert(key, value),
            Self::Bool(value) => dictionary.try_insert(key, value),
            Self::Uuid(value) => dictionary.try_insert(key, message::Uuid::new(value.into_bytes())),
        }
        .expect("vmnet parameters shouldn't contain NUL bytes")
    }
}

impl From<bool> for XpcData {
    fn from(val: bool) -> Self {
        XpcData::Bool(val)
    }
}

impl From<u64> for XpcData {
    fn from(val: u64) -> Self {
        XpcData::Uint64(val)
    }
}

impl From<String> for XpcData {
    fn from(val: String) -> Self {
        XpcData::String(val)
    }
}

impl From<uuid::Uuid> for XpcData {
    fn from(val: uuid::Uuid) -> Self {
        XpcData::Uuid(val)
    }
}
