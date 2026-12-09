//! The server's answer to a sign-in as a value that is wiped from memory when it is dropped.

use std::fmt;

use serde::de::{DeserializeOwned, DeserializeSeed, IgnoredAny, MapAccess, Visitor};
use serde::Deserializer;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::PasskeyError;

/// A secret piece of text (a token). The memory is overwritten with zeros when the value is
/// dropped; it cannot be cloned, and `Debug` does not show it.
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    /// Takes over `text`; it is wiped when this value is dropped.
    pub fn new(text: String) -> Self {
        Self(Zeroizing::new(text))
    }

    /// The secret itself. Every copy made of it is the caller's to protect.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(<redacted>)")
    }
}

/// The server's own answer to a successful sign-in (the application's session: a token, a custom
/// token, a next step) as the JSON text the server sent.
///
/// Unlike a [`serde_json::Value`], the memory is overwritten with zeros when the value is
/// dropped; it cannot be cloned, and `Debug` does not show it.
///
/// **What this covers.** The copy this library hands out, and the buffer the bundled
/// `ReqwestTransport` read the answer into. Not covered: copies inside the HTTP and TLS stack,
/// inside a browser, in the JSON parser's scratch space for a string with escapes, and every copy
/// the application makes with [`expose_json`](Self::expose_json), [`parse`](Self::parse) into a
/// type that does not wipe itself, or [`to_value`](Self::to_value).
pub struct SecretAnswer(Zeroizing<String>);

impl SecretAnswer {
    /// `json` must be JSON text; it is wiped when this value is dropped.
    pub(crate) fn new(json: Zeroizing<String>) -> Self {
        Self(json)
    }

    /// The answer as the JSON text the server sent.
    pub fn expose_json(&self) -> &str {
        &self.0
    }

    /// Reads the answer into the application's own type. Use fields that wipe themselves
    /// ([`SecretString`] can be deserialized) for the secrets.
    pub fn parse<T: DeserializeOwned>(&self) -> Result<T, PasskeyError> {
        serde_json::from_str(&self.0).map_err(|_| {
            // The parser's text can quote the answer; it is not passed on.
            PasskeyError::invalid_response("The server's answer does not have the expected shape.")
        })
    }

    /// The text at `path`, a `/`-separated list of object keys such as `/firebase/customToken`
    /// (no array indexes, no escapes), as a value that is wiped on drop. `None` when the path
    /// does not lead to a string.
    pub fn text(&self, path: &str) -> Option<SecretString> {
        let keys: Vec<&str> = path.strip_prefix('/')?.split('/').collect();
        let mut deserializer = serde_json::Deserializer::from_str(&self.0);
        At(&keys).deserialize(&mut deserializer).ok().flatten()
    }

    /// The answer as a [`serde_json::Value`]. **The value is an ordinary copy that is not wiped.**
    pub fn to_value(&self) -> Result<Value, PasskeyError> {
        self.parse()
    }
}

impl fmt::Debug for SecretAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretAnswer(<redacted>)")
    }
}

impl<'de> serde::Deserialize<'de> for SecretString {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::new)
    }
}

/// Finds the string at a path of object keys without building the rest of the document.
struct At<'a>(&'a [&'a str]);

impl<'de> DeserializeSeed<'de> for At<'_> {
    type Value = Option<SecretString>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for At<'_> {
    type Value = Option<SecretString>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_str<E>(self, text: &str) -> Result<Self::Value, E> {
        Ok(self
            .0
            .is_empty()
            .then(|| SecretString::new(text.to_owned())))
    }

    fn visit_string<E>(self, text: String) -> Result<Self::Value, E> {
        let text = SecretString::new(text);
        Ok(self.0.is_empty().then_some(text))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let (mut found, mut matched) = (None, false);
        while let Some(key) = map.next_key::<String>()? {
            match self.0.split_first() {
                // Should a key be repeated, the first one counts.
                Some((wanted, rest)) if *wanted == key && !matched => {
                    matched = true;
                    found = map.next_value_seed(At(rest))?;
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(found)
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(None)
    }
}
